// Package filter is tlog's filter: words that all have to match a request.
package filter

import (
	"fmt"
	"hash/maphash"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/infrahackers/tlog/internal/geo"
	"github.com/infrahackers/tlog/internal/logs"
)

// Help describes the filter words, for tlog help filter.
const Help = `The filter: words that all have to match a request.

    status:404  status:4xx  status:400-403  status:4xx,5xx   the status sent to the visitor
    host:shop.*  path:/wp-*  method:POST                     wildcards (*, ? and [a-z]) on the whole value;
                                                             host and method ignore case
    route:shop-1  route:none                                 the router, or none for requests that matched no route
    client:203.0.113.7  client:203.0.113.0/24  client:home   an address, a network, or the home addresses
                                                             (--home, and the private ones such as 10.0.0.0/8)
    country:NL  country:NL,DE  country:none                  the client's country, or none for an address without
                                                             one; needs a country database (tlog help)
    asn:64496  asn:AS64496,AS64497  asn:"*example*"  asn:none
                                                             the client's provider: its AS number, or its
                                                             organisation with wildcards, ignoring case; none
                                                             for an address without one; needs an ASN database
    ua:bot  ua:~^python                                      in the user agent, ignoring case; ~ for a regex
    ref:search                                               in the referrer, ignoring case
    slow:1s  slow:250ms                                      took at least this long
    since:2h  since:today  until:2026-12-22T14:00            a time range: 30m, 2h, 7d, today, yesterday or a date
    other words                                              in the host, path, client or agent, ignoring case

A leading - turns a word around (-client:home, -status:2xx); values with spaces go in quotes (ua:"Mozilla/5.0 (X11").

One word isn't about the requests but about the findings of Patterns (the tab, and tlog patterns):

    kind:scanner  kind:login-attempts  kind:AI-crawler       the kind of a finding, as its Kind column has it,
    kind:*crawler  kind:scanner,scraper  -kind:script        ignoring case, with - for a space (quotes get lost
                                                             in a shell);
                                                             wildcards; commas: any of them; several words:
                                                             all of them, as for the other words
    kind:small-scans  -kind:small-scans                      the small scanners a line each, where they're one
                                                             line when there are many; or all but them
    kind:small-bots  -kind:small-bots                        the same for the other bots with few requests

It leaves the requests as they are: the list, the summary and the groups don't change with it.

Only the requests that the filter asks for are read and kept: those from since: on (by list, summary, top and
patterns: up to until:) that match its other words; a file that was last written before since: isn't opened. The
browser reads with the filter of that moment, and says so in the top bar (read with status:5xx). It reads the log
again when a later filter asks for earlier requests, or no longer has one of those words.

In the browser, f or / edits the filter, with a list under it of what can be filtered on: ↓ and Enter open a
field's most common values in what's shown, where typing narrows them or is a value of your own, Enter adds the
word and Ctrl+N adds it turned around. In the line itself, Tab completes a field's name and then its values, a
word that can't be used turns red with the reason under it, Alt+← and Alt+→ go word by word, and Ctrl+W removes
a word.
`

// rule is one word of a filter. It looks at the request itself (its status, how long it took), or at its texts.
type rule struct {
	negate  bool
	request func(r *logs.Request) bool
	line    func(l *logs.Line) bool // the same question, of a request that's being read
	texts   []look
}

// look is a question about some of a request's texts: the word matches when one of them does. As the answer for a
// text is the same for every request that has it, it's asked once for each different text.
type look struct {
	fields []logs.Field
	match  func(string) bool
}

func texts(match func(string) bool, fields ...logs.Field) rule {
	return rule{texts: []look{{fields, match}}}
}

// Filter is a parsed filter. Since and Until are Unix nanoseconds, 0 when not set.
type Filter struct {
	Text         string
	Since, Until int64
	Countries    bool     // it asks for countries, which takes a country database
	Providers    bool     // it asks for providers (asn:), which takes an ASN database
	written      []string // the words of Text, as Split gives them
	words        []rule
	kinds        []kindWord
}

// Kinds are the names of the kinds of findings that kind: can ask for, as they're shown. Package patterns, which
// has the kinds, sets them; while there are none, any name is taken.
var Kinds []string

// kindWord is one kind: word, with the kinds of its value. Such words don't look at requests: they choose among
// the findings.
type kindWord struct {
	negate bool
	match  []*regexp.Regexp // any of them
}

// kindName writes the name of a kind as it's compared: with a - for each space.
func kindName(name string) string { return strings.ReplaceAll(strings.TrimSpace(name), " ", "-") }

// kindWords reads the value of a kind: word: one or more kinds with commas between them.
func kindWords(value string, negate bool) (kindWord, error) {
	word := kindWord{negate: negate}
	for _, part := range strings.Split(value, ",") {
		pattern := kindName(part)
		if pattern == "" {
			return word, errorf("kind: needs a value")
		}
		re, err := Wildcard(pattern, true)
		if err != nil {
			return word, errorf("not a pattern: %q", part)
		}
		known := len(Kinds) == 0 || strings.ContainsAny(pattern, "*?[")
		for _, name := range Kinds {
			known = known || re.MatchString(kindName(name))
		}
		if !known {
			names := make([]string, len(Kinds))
			for i, name := range Kinds {
				names[i] = kindName(name)
			}
			return word, errorf("kind: no kind %q; the kinds are %s", strings.TrimSpace(part), strings.Join(names, ", "))
		}
		word.match = append(word.match, re)
	}
	return word, nil
}

// spaceInKind makes the error of a kind that there isn't say what was meant when the next word completes a kind
// with a space in its name: kind:many agents, mostly because a shell took the quotes of -f kind:"many agents"
// away. Otherwise it gives err back.
func spaceInKind(err error, value string, rest []string) error {
	if len(rest) == 0 || strings.Contains(value, ",") {
		return err
	}
	name := value + " " + rest[0]
	if _, other := kindWords(name, false); other != nil || strings.ContainsAny(name, "*?[") {
		return err
	}
	return errorf("kind: no kind %q, but %q is one: write kind:%s, with a - for the space (a shell takes the "+
		"quotes of kind:%q away)", value, name, kindName(name), name)
}

// HasKinds reports whether the filter has kind: words, and so shows only some of the findings.
func (f *Filter) HasKinds() bool { return len(f.kinds) > 0 }

// Kind reports whether the filter's kind: words leave findings of this kind in. As with the other words, each
// has to match: one of the kinds of a word (with commas: any of them), and none of a word turned around with a -.
// A finding can answer to more than one name (a small scanner is a scanner and one of the small scans): a word
// matches it when it matches one of its names.
func (f *Filter) Kind(names ...string) bool {
	for _, w := range f.kinds {
		if w.matches(names) == w.negate {
			return false
		}
	}
	return true
}

// matches reports whether one of the kinds of a word is one of these names.
func (w *kindWord) matches(names []string) bool {
	for _, name := range names {
		name = kindName(name)
		if slices.ContainsFunc(w.match, func(re *regexp.Regexp) bool { return re.MatchString(name) }) {
			return true
		}
	}
	return false
}

// Asks reports whether a kind: word that isn't turned around asks for this name: whether it's named, by itself
// or by a wildcard, not only left in.
func (f *Filter) Asks(name string) bool {
	return slices.ContainsFunc(f.kinds, func(w kindWord) bool { return !w.negate && w.matches([]string{name}) })
}

// KindsTogether reports whether the filter has more than one kind: word that isn't turned around. A finding has
// one kind, so that shows findings only when their wildcards overlap: kind:a,b is what asks for either.
func (f *Filter) KindsTogether() bool {
	n := 0
	for _, w := range f.kinds {
		if !w.negate {
			n++
		}
	}
	return n > 1
}

// KindWords gives the filter's kind: words as they were written, for telling what's shown.
func (f *Filter) KindWords() string {
	var kinds []string
	for _, word := range f.written {
		if key, _, colon := strings.Cut(strings.TrimPrefix(word, "-"), ":"); colon && strings.EqualFold(key, "kind") {
			kinds = append(kinds, word)
		}
	}
	return Join(kinds)
}

// Matcher is a filter on one log. It remembers what it found out about the log's texts, so it's for one user at
// a time.
type Matcher struct {
	filter *Filter
	log    *logs.Log
	asked  [][]answers // for each word, for each of its looks
}

// answers are the answers for the texts, by their number: whether it's known, and what it is.
type answers struct{ known, yes []uint64 }

// On makes the filter ready for a log.
func (f *Filter) On(log *logs.Log) *Matcher {
	m := &Matcher{filter: f, log: log, asked: make([][]answers, len(f.words))}
	for i, w := range f.words {
		m.asked[i] = make([]answers, len(w.texts))
	}
	return m
}

// Span is the part of the log that's in the filter's times: the places from and up to to.
func (m *Matcher) Span() (from, to int) {
	to = m.log.Len()
	if m.filter.Since != 0 {
		from = m.log.From(m.filter.Since)
	}
	if m.filter.Until != 0 {
		to = m.log.From(m.filter.Until)
	}
	return from, max(to, from)
}

// All gives the places in the log of the requests that match, oldest first.
func (m *Matcher) All() []uint32 {
	from, to := m.Span()
	var places []uint32
	for i := from; i < to; i++ {
		if m.Match(m.log.At(i)) {
			places = append(places, uint32(i))
		}
	}
	return places
}

// Match reports whether a request of the log matches all words.
func (m *Matcher) Match(r *logs.Request) bool {
	f := m.filter
	if f.Since != 0 && r.Time() < f.Since {
		return false
	}
	if f.Until != 0 && r.Time() >= f.Until {
		return false
	}
	for i := range f.words {
		w := &f.words[i]
		if m.holds(i, w, r) == w.negate {
			return false
		}
	}
	return true
}

func (m *Matcher) holds(i int, w *rule, r *logs.Request) bool {
	if w.request != nil {
		return w.request(r)
	}
	for j := range w.texts {
		l := &w.texts[j]
		for _, field := range l.fields {
			if m.asked[i][j].is(m.log.ID(r, field), l.match, m.log.Strings) {
				return true
			}
		}
	}
	return false
}

func (a *answers) is(id uint32, match func(string) bool, table *logs.Table) bool {
	at, bit := int(id>>6), uint64(1)<<(id&63)
	if at >= len(a.known) {
		size := max(table.Len()/64+1, at+1)
		a.known = append(a.known, make([]uint64, size-len(a.known))...)
		a.yes = append(a.yes, make([]uint64, size-len(a.yes))...)
	}
	if a.known[at]&bit == 0 {
		a.known[at] |= bit
		if match(table.Text(id)) {
			a.yes[at] |= bit
		}
	}
	return a.yes[at]&bit != 0
}

// Reading gives what logs.Read asks to keep only the requests that match the filter's words while it reads, so
// that the others take no memory: for each reader a question of its own. The words about times aren't in it:
// Read has those itself. Nor are the kind: words, which aren't about requests. country gives the country of a
// client, as the log is read with; nil without a country database. asn gives the provider of a client in the
// same way.
//
// It's nil when the filter has no words to ask.
func (f *Filter) Reading(country, asn func(client string) string) func() func(*logs.Line) bool {
	if len(f.words) == 0 {
		return nil
	}
	none := func(string) string { return "" }
	if country == nil {
		country = none
	}
	if asn == nil {
		asn = none
	}
	return func() func(*logs.Line) bool {
		// What a reader found out about the texts it saw last: the answer for a text is the same each time.
		asked := make([][]seen, len(f.words))
		for i, w := range f.words {
			asked[i] = make([]seen, len(w.texts))
			for j, l := range w.texts {
				asked[i][j] = seen{seed: maphash.MakeSeed(), match: l.match}
				switch {
				case len(l.fields) == 1 && l.fields[0] == logs.Country:
					asked[i][j].match = func(client string) bool { return l.match(country(client)) }
				case len(l.fields) == 1 && l.fields[0] == logs.ASN:
					asked[i][j].match = func(client string) bool { return l.match(asn(client)) }
				}
			}
		}
		return func(line *logs.Line) bool {
			for i := range f.words {
				w := &f.words[i]
				holds := false
				if w.line != nil {
					holds = w.line(line)
				} else {
				looks:
					for j := range w.texts {
						for _, field := range w.texts[j].fields {
							if field == logs.Country || field == logs.ASN {
								field = logs.Client // asked of the client: see above
							}
							if asked[i][j].is(line.Text(field)) {
								holds = true
								break looks
							}
						}
					}
				}
				if holds == w.negate {
					return false
				}
			}
			return true
		}
	}
}

// seen is the answers of one look for the texts that one reader saw last.
type seen struct {
	seed  maphash.Seed
	match func(string) bool
	slots [1 << seenBits]struct {
		text       string
		known, yes bool
	}
}

const seenBits = 10

func (s *seen) is(text []byte) bool {
	slot := &s.slots[maphash.Bytes(s.seed, text)&(1<<seenBits-1)]
	if !slot.known || slot.text != string(text) {
		slot.text, slot.known = string(text), true
		slot.yes = s.match(slot.text)
	}
	return slot.yes
}

// requestWord reports whether a word of a filter is about the requests themselves: not about the times that
// are read, and not about the findings.
func requestWord(word string) bool {
	if len(word) > 1 {
		word = strings.TrimPrefix(word, "-")
	}
	key, _, colon := strings.Cut(word, ":")
	key = strings.ToLower(key)
	return !colon || key != "kind" && key != "since" && key != "until"
}

// OnlyKinds reports whether words, such as a finding's filter, are all kind: words: they choose findings and
// leave the requests as they are.
func OnlyKinds(words string) bool {
	split, err := Split(words)
	if err != nil || len(split) == 0 {
		return false
	}
	for _, word := range split {
		key, _, colon := strings.Cut(strings.TrimPrefix(word, "-"), ":")
		if !colon || !strings.EqualFold(key, "kind") {
			return false
		}
	}
	return true
}

// ReadingWords are the words that Reading asks about, as they were written: what a log that was read with them
// has left out the others for.
func (f *Filter) ReadingWords() string {
	return Join(slices.DeleteFunc(slices.Clone(f.written), func(word string) bool { return !requestWord(word) }))
}

// Within reports whether the filter asks everything that the words of another reading asked, and so shows
// nothing that a log read with those doesn't have. A word counts when it's written the same.
func (f *Filter) Within(readingWords string) bool {
	read, _ := Split(readingWords)
	for _, word := range read {
		if !slices.Contains(f.written, word) {
			return false
		}
	}
	return true
}

// NoCountries is why a filter or a field that asks for countries can't be used without a country database.
const NoCountries = "needs a country database: give one with --geoip FILE or TLOG_GEOIP (tlog help)"

// NoProviders is NoCountries for the providers, and the ASN database.
const NoProviders = "needs an ASN database: give one with --asn FILE or TLOG_ASN (tlog help)"

// Error is a filter that can't be used, with why.
type Error struct{ Message string }

func (e *Error) Error() string { return e.Message }

func errorf(format string, args ...any) error { return &Error{fmt.Sprintf(format, args...)} }

// ParseNetworks reads comma- or space-separated addresses and networks, such as TLOG_HOME.
func ParseNetworks(text string) ([]netip.Prefix, error) {
	var networks []netip.Prefix
	for _, part := range strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		network, err := ParseNetwork(part)
		if err != nil {
			return nil, errorf("not an address or network: %s", part)
		}
		networks = append(networks, network)
	}
	return networks, nil
}

// Private are the networks that aren't on the internet: the private ones of IPv4 (10/8, 172.16/12, 192.168/16),
// loopback (127/8, ::1) and IPv6's unique local addresses (fc00::/7). A client from one of them is a server of
// your own, or a proxy in front of it: they're part of the home addresses unless -private says otherwise. Not
// the shared address space for carrier-grade NAT (100.64.0.0/10): a provider's customers can come from it, and
// a VPN that uses it is yours only when you say so (--home 100.64.0.0/10).
var Private = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("::1/128"), netip.MustParsePrefix("fc00::/7"),
}

// PrivateOff is the word in the home addresses that leaves out the Private networks.
const PrivateOff = "-private"

// HomeNetworks reads the home addresses as ParseNetworks does (TLOG_HOME, --home), and adds the Private networks,
// unless one of the words is -private.
func HomeNetworks(text string) ([]netip.Prefix, error) {
	var parts []string
	private := true
	for _, part := range strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ' ' || r == '	' }) {
		if strings.EqualFold(part, PrivateOff) {
			private = false
			continue
		}
		parts = append(parts, part)
	}
	networks, err := ParseNetworks(strings.Join(parts, ","))
	if err != nil {
		return nil, err
	}
	if private {
		networks = append(networks, Private...)
	}
	return networks, nil
}

// ParseNetwork reads an address (as a network of one) or a network; host bits are allowed. An IPv4 address
// written as IPv6 (::ffff:203.0.113.7) is the IPv4 address, as the addresses of the log are when they're
// compared, and so is such a network of /96 or narrower: ::ffff:203.0.113.0/120 is 203.0.113.0/24. A wider one
// stays IPv6, as it's written.
func ParseNetwork(text string) (netip.Prefix, error) {
	if strings.Contains(text, "/") {
		prefix, err := netip.ParsePrefix(text)
		if err != nil {
			return netip.Prefix{}, err
		}
		if address := prefix.Addr(); address.Is4In6() && prefix.Bits() >= 96 {
			prefix = netip.PrefixFrom(address.Unmap(), prefix.Bits()-96)
		}
		return prefix.Masked(), nil
	}
	address, err := netip.ParseAddr(text)
	if err != nil {
		return netip.Prefix{}, err
	}
	address = address.Unmap().WithZone("")
	return netip.PrefixFrom(address, address.BitLen()), nil
}

// InNetworks reports whether a client address is in one of the networks.
func InNetworks(client string, networks []netip.Prefix) bool {
	address, err := netip.ParseAddr(client)
	if err != nil {
		return false
	}
	address = address.Unmap().WithZone("")
	for _, network := range networks {
		if network.Contains(address) {
			return true
		}
	}
	return false
}

var (
	classRE    = regexp.MustCompile(`^[1-5]xx$`)
	rangeRE    = regexp.MustCompile(`^(\d{3})-(\d{3})$`)
	codeRE     = regexp.MustCompile(`^\d{3}$`)
	durationRE = regexp.MustCompile(`^(\d+(?:\.\d+)?)(ms|s|m)$`)
	agoRE      = regexp.MustCompile(`^(\d+)([mhd])$`)
)

func statusTest(value string) (rule, error) {
	type span struct{ low, high uint16 }
	var spans []span
	for part := range strings.SplitSeq(value, ",") {
		part = strings.ToLower(strings.TrimSpace(part))
		switch {
		case classRE.MatchString(part):
			low := uint16(part[0]-'0') * 100
			spans = append(spans, span{low, low + 99})
		case rangeRE.MatchString(part):
			m := rangeRE.FindStringSubmatch(part)
			low, _ := strconv.Atoi(m[1])
			high, _ := strconv.Atoi(m[2])
			if low > high {
				return rule{}, errorf("status: %q goes down: write the lower status first, as in %s-%s", part, m[2], m[1])
			}
			spans = append(spans, span{uint16(low), uint16(high)})
		case codeRE.MatchString(part):
			code, _ := strconv.Atoi(part)
			spans = append(spans, span{uint16(code), uint16(code)})
		default:
			return rule{}, errorf("status: %q is not a status, a class such as 4xx or a range such as 400-403", part)
		}
	}
	in := func(status uint16) bool {
		for _, s := range spans {
			if s.low <= status && status <= s.high {
				return true
			}
		}
		return false
	}
	return rule{
		request: func(r *logs.Request) bool { return in(r.Status) },
		line:    func(l *logs.Line) bool { return in(l.Status()) },
	}, nil
}

// Wildcard turns a pattern with *, ? and [...] (as in a shell) into a regular expression for the whole value. As in
// a shell, * and ? also match a line end.
func Wildcard(pattern string, ignoreCase bool) (*regexp.Regexp, error) {
	var b strings.Builder
	b.WriteString("(?s)")
	if ignoreCase {
		b.WriteString("(?i)")
	}
	b.WriteString("^")
	for i := 0; i < len(pattern); {
		c, size := utf8.DecodeRuneInString(pattern[i:])
		switch c {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		case '[':
			// A class, as in a shell: [abc], [a-z], [!abc]; a ] right at the start is part of it.
			j := i + 1
			if j < len(pattern) && pattern[j] == '!' {
				j++
			}
			if j < len(pattern) && pattern[j] == ']' {
				j++
			}
			end := strings.IndexByte(pattern[j:], ']')
			if end < 0 {
				b.WriteString(`\[`)
				break
			}
			end += j
			class := pattern[i+1 : end]
			b.WriteString("[")
			if strings.HasPrefix(class, "!") {
				b.WriteString("^")
				class = class[1:]
			}
			b.WriteString(strings.NewReplacer(`\`, `\\`, `[`, `\[`, `]`, `\]`, `^`, `\^`).Replace(class))
			b.WriteString("]")
			size = end + 1 - i
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
		i += size
	}
	b.WriteString("$")
	return regexp.Compile(b.String())
}

func wildcardTest(field logs.Field, pattern string, ignoreCase bool) (rule, error) {
	re, err := Wildcard(pattern, ignoreCase)
	if err != nil {
		return rule{}, errorf("not a pattern: %q", pattern)
	}
	return texts(re.MatchString, field), nil
}

// ContainsFold reports whether sub (in lower case) is in s, ignoring case.
func ContainsFold(s, lowerSub string) bool {
	if lowerSub == "" {
		return true
	}
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return strings.Contains(strings.ToLower(s), lowerSub)
		}
	}
	n := len(lowerSub)
	for i := 0; i+n <= len(s); i++ {
		match := true
		for j := 0; j < n; j++ {
			c := s[i+j]
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != lowerSub[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func containsTest(field logs.Field, value string) (rule, error) {
	if expression, ok := strings.CutPrefix(value, "~"); ok {
		re, err := regexp.Compile("(?i)" + expression)
		if err != nil {
			return rule{}, errorf("not a regex: %q (%v)", expression, err)
		}
		return texts(re.MatchString, field), nil
	}
	needle := strings.ToLower(value)
	return texts(func(s string) bool { return ContainsFold(s, needle) }, field), nil
}

// longest is the longest time a filter can name: more is a slip of the keyboard, and wouldn't fit in a duration.
const longest = 100 * 365 * 24 * time.Hour

// DurationOf reads a duration such as 250ms, 1s, 0.5m.
func DurationOf(value string) (time.Duration, error) {
	m := durationRE.FindStringSubmatch(strings.ToLower(strings.TrimSpace(value)))
	if m == nil {
		return 0, errorf("slow: %q is not a duration such as 250ms, 1s or 2m", value)
	}
	number, _ := strconv.ParseFloat(m[1], 64)
	unit := map[string]time.Duration{"ms": time.Millisecond, "s": time.Second, "m": time.Minute}[m[2]]
	if number*float64(unit) > float64(longest) {
		return 0, errorf("slow: %q is longer than any request", value)
	}
	return time.Duration(number * float64(unit)), nil
}

// Moment reads a time in a filter: 30m, 2h or 7d ago, today, yesterday, or a local date and time.
func Moment(value string, now time.Time) (time.Time, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if m := agoRE.FindStringSubmatch(value); m != nil {
		number, err := strconv.Atoi(m[1])
		unit := map[string]time.Duration{"m": time.Minute, "h": time.Hour, "d": 24 * time.Hour}[m[2]]
		if err != nil || number > int(longest/unit) {
			return time.Time{}, errorf("%q is longer ago than any log", value)
		}
		return now.Add(-time.Duration(number) * unit), nil
	}
	local := now.Local()
	today := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, time.Local)
	switch value {
	case "today":
		return today, nil
	case "yesterday":
		return today.AddDate(0, 0, -1), nil
	}
	text := strings.Replace(strings.ToUpper(value), " ", "T", 1)
	for _, layout := range []string{"2006-01-02", "2006-01-02T15", "2006-01-02T15:04", "2006-01-02T15:04:05"} {
		if t, err := time.ParseInLocation(layout, text, time.Local); err == nil {
			return t, nil
		}
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04Z07:00"} {
		if t, err := time.Parse(layout, text); err == nil {
			return t, nil
		}
	}
	return time.Time{}, errorf("%q is not a time such as 2h, 7d, today, yesterday or 2026-12-22T14:00", value)
}

func textTest(value string) rule {
	needle := strings.ToLower(value)
	// The client too ignores case: an IPv6 address can be logged in capitals.
	return texts(func(s string) bool { return ContainsFold(s, needle) }, logs.Host, logs.Path, logs.Agent, logs.Client)
}

func clientTest(value string, home []netip.Prefix) (rule, error) {
	networks := home
	if strings.EqualFold(value, "home") {
		if len(home) == 0 {
			return rule{}, errorf("client:home: no home addresses are set (TLOG_HOME or --home)")
		}
	} else {
		network, err := ParseNetwork(value)
		if err != nil {
			return rule{}, errorf("client: %q is not an address or network", value)
		}
		networks = []netip.Prefix{network}
	}
	return texts(func(client string) bool { return InNetworks(client, networks) }, logs.Client), nil
}

// countryTest matches the codes of countries, and none for a client without one.
func countryTest(value string) (rule, error) {
	wanted := map[string]bool{}
	for part := range strings.SplitSeq(value, ",") {
		code := strings.ToUpper(strings.TrimSpace(part))
		switch {
		case strings.EqualFold(code, "none"):
			wanted[""] = true
		case geo.Code(code):
			wanted[code] = true
		default:
			return rule{}, errorf("country: %q is not a country's code such as NL, or none", part)
		}
	}
	return texts(func(code string) bool { return wanted[code] }, logs.Country), nil
}

// asnTest matches providers, as geo.Provider writes them: by their number (64496 or AS64496), or by their
// organisation with wildcards, ignoring case; none for a client without one. Commas: any of them.
func asnTest(value string) (rule, error) {
	numbers := map[uint64]bool{}
	var names []*regexp.Regexp
	none := false
	for part := range strings.SplitSeq(value, ",") {
		part = strings.TrimSpace(part)
		digits := part
		if len(part) > 2 && strings.EqualFold(part[:2], "AS") {
			digits = part[2:]
		}
		switch n, err := strconv.ParseUint(digits, 10, 32); {
		case part == "":
			return rule{}, errorf("asn: needs a value: a number such as AS64496, an organisation, or none")
		case strings.EqualFold(part, "none"):
			none = true
		case err == nil && n > 0:
			numbers[n] = true
		default:
			re, err := Wildcard(part, true)
			if err != nil {
				return rule{}, errorf("asn: %q is not a pattern", part)
			}
			names = append(names, re)
		}
	}
	return texts(func(provider string) bool {
		if provider == "" {
			return none
		}
		if numbers[geo.ProviderNumber(provider)] {
			return true
		}
		name := geo.ProviderName(provider)
		return slices.ContainsFunc(names, func(re *regexp.Regexp) bool { return re.MatchString(name) })
	}, logs.ASN), nil
}

var fields = map[string]logs.Field{
	"host": logs.Host, "path": logs.Path, "method": logs.Method, "route": logs.Router, "ua": logs.Agent,
	"ref": logs.Referrer,
}

var keys = map[string]bool{
	"status": true, "host": true, "path": true, "method": true, "route": true, "client": true, "ua": true,
	"ref": true, "slow": true, "since": true, "until": true, "country": true, "asn": true, "kind": true,
}

func test(key, value string, home []netip.Prefix) (rule, error) {
	switch key {
	case "status":
		return statusTest(value)
	case "host", "method":
		return wildcardTest(fields[key], value, true)
	case "path":
		return wildcardTest(fields[key], value, false)
	case "route":
		if strings.EqualFold(value, "none") {
			return rule{request: (*logs.Request).NoRoute, line: (*logs.Line).NoRoute}, nil
		}
		return wildcardTest(fields[key], value, true)
	case "client":
		return clientTest(value, home)
	case "country":
		return countryTest(value)
	case "asn":
		return asnTest(value)
	case "ua", "ref":
		return containsTest(fields[key], value)
	default: // slow
		threshold, err := DurationOf(value)
		if err != nil {
			return rule{}, err
		}
		return rule{
			request: func(r *logs.Request) bool { return r.Duration() >= threshold },
			line:    func(l *logs.Line) bool { return l.Duration() >= threshold },
		}, nil
	}
}

// Parse reads a filter. now is the time that since:2h and the like count back from.
func Parse(text string, now time.Time, home []netip.Prefix) (*Filter, error) {
	words, err := Split(text)
	if err != nil {
		return nil, err
	}
	result := &Filter{Text: strings.TrimSpace(text), written: words}
	for i, word := range words {
		negate := strings.HasPrefix(word, "-") && len(word) > 1
		if negate {
			word = word[1:]
		}
		key, value, colon := strings.Cut(word, ":")
		key = strings.ToLower(key)
		var t rule
		switch {
		case !colon || !keys[key]:
			t = textTest(word)
		case value == "":
			return nil, errorf("%s: needs a value", key)
		case key == "kind":
			kind, err := kindWords(value, negate)
			if err != nil {
				return nil, spaceInKind(err, value, words[i+1:])
			}
			result.kinds = append(result.kinds, kind)
			continue
		case key == "since" || key == "until":
			if negate {
				return nil, errorf("-%s: can't be turned around; use the other one", key)
			}
			moment, err := Moment(value, now)
			if err != nil {
				return nil, err
			}
			if key == "since" {
				result.Since = moment.UnixNano()
			} else {
				result.Until = moment.UnixNano()
			}
			continue
		default:
			if t, err = test(key, value, home); err != nil {
				return nil, err
			}
			result.Countries = result.Countries || key == "country"
			result.Providers = result.Providers || key == "asn"
		}
		t.negate = negate
		result.words = append(result.words, t)
	}
	return result, nil
}

// Toggle gives the filter text with this word taken out when it's there, or added when it isn't.
func Toggle(text, word string) string {
	words, err := Split(text)
	if err != nil {
		return text
	}
	kept := make([]string, 0, len(words)+1)
	found := false
	for _, w := range words {
		if w == word {
			found = true
		} else {
			kept = append(kept, w)
		}
	}
	if !found {
		kept = append(kept, word)
	}
	return Join(kept)
}

// Add gives the filter text with these words added, leaving out those that are there already.
func Add(text string, words ...string) string {
	have, err := Split(text)
	if err != nil {
		return text
	}
	for _, word := range words {
		found := false
		for _, w := range have {
			found = found || w == word
		}
		if !found {
			have = append(have, word)
		}
	}
	return Join(have)
}
