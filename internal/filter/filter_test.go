package filter

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/infrahackers/tlog/internal/logs"
)

var (
	now  = time.Date(2026, 12, 23, 14, 0, 0, 0, time.Local)
	home = must(ParseNetworks("198.51.100.200, 2001:db8:1::/48"))
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func request(change func(r *logs.Record)) *logs.Record {
	r := &logs.Record{
		Time: now.Add(-10 * time.Minute).UnixNano(), Client: "192.0.2.1", Status: 200, Method: "GET",
		Host: "shop.example.org", Path: "/cart", Router: "shop-1", Duration: 12 * time.Millisecond,
		Agent: "Mozilla/5.0 (X11)",
	}
	if change != nil {
		change(r)
	}
	return r
}

func check(t *testing.T, text string, want bool, change func(r *logs.Record)) {
	t.Helper()
	f, err := Parse(text, now, home)
	if err != nil {
		t.Fatalf("%q: %v", text, err)
	}
	log := logs.Of(*request(change))
	if got := f.On(log).Match(log.At(0)); got != want {
		t.Errorf("%q: got %v, want %v", text, got, want)
	}
}

func status(n int) func(*logs.Record)         { return func(r *logs.Record) { r.Status = n } }
func path(p string) func(*logs.Record)        { return func(r *logs.Record) { r.Path = p } }
func client(c string) func(*logs.Record)      { return func(r *logs.Record) { r.Client = c } }
func took(d time.Duration) func(*logs.Record) { return func(r *logs.Record) { r.Duration = d } }
func ago(d time.Duration) func(*logs.Record) {
	return func(r *logs.Record) { r.Time = now.Add(-d).UnixNano() }
}
func noRouter() func(*logs.Record)         { return func(r *logs.Record) { r.Router = "" } }
func referrer(s string) func(*logs.Record) { return func(r *logs.Record) { r.Referrer = s } }

func TestStatus(t *testing.T) {
	check(t, "", true, nil)
	check(t, "status:200", true, nil)
	check(t, "status:404", false, nil)
	check(t, "status:4xx", true, status(404))
	check(t, "status:4xx,5xx", true, status(502))
	check(t, "status:400-403", true, status(403))
	check(t, "status:400-403", false, status(404))
	check(t, "-status:2xx", true, status(301))
}

func TestWildcards(t *testing.T) {
	check(t, "host:shop.*", true, nil)
	check(t, "host:SHOP.EXAMPLE.ORG", true, nil)
	check(t, "host:shop", false, nil)
	check(t, "path:/c*", true, nil)
	check(t, "path:/C*", false, nil) // paths keep their case
	check(t, "method:get", true, nil)
	check(t, "path:/a[?]b", true, path("/a?b"))
	check(t, "path:/a[?]b", false, path("/axb"))
	check(t, "path:/x[!0-9]", true, path("/xa"))
	check(t, "path:/x[!0-9]", false, path("/x5"))
	check(t, "path:/a[[]b", true, path("/a[b"))
	check(t, "path:/a[b", true, path("/a[b")) // a [ without ] is itself
	check(t, "path:/a.b", false, path("/axb"))
	check(t, "path:/a?b", true, path("/a\nb")) // as in a shell, ? and * match a line end too
	check(t, "path:/a*", true, path("/a\nb"))
}

// A regular expression from RegexLiteral matches the text itself, and has only characters that can be typed.
func TestRegexLiteral(t *testing.T) {
	for _, text := range []string{"plain (x)", "esc\x1b[31m", "line\nend\ttab", "bad \xff byte", "\ufffd", "\u202e"} {
		expression := RegexLiteral(text)
		for _, c := range expression {
			if !Typeable(c) {
				t.Errorf("%q: %q has %q", text, expression, c)
			}
		}
		check(t, "ua:~^"+Quote(expression)+"$", true, func(r *logs.Record) { r.Agent = text })
	}
}

func TestRoute(t *testing.T) {
	check(t, "route:shop-*", true, nil)
	check(t, "route:none", false, nil)
	check(t, "route:none", true, noRouter())
	check(t, "-route:none", true, nil)
}

func TestClient(t *testing.T) {
	check(t, "client:192.0.2.1", true, nil)
	check(t, "client:192.0.2.0/24", true, nil)
	check(t, "client:192.0.2.9/24", true, nil)
	check(t, "client:192.0.3.0/24", false, nil)
	check(t, "client:home", true, client("198.51.100.200"))
	check(t, "client:home", true, client("2001:db8:1::5"))
	check(t, "-client:home", true, nil)
	check(t, "client:192.0.2.0/24", false, client("not an address"))
	check(t, "client:198.51.100.200", true, client("::ffff:198.51.100.200"))
	// An IPv4 address written as IPv6 is the IPv4 address, in the filter as in the log.
	check(t, "client:::ffff:192.0.2.1", true, nil)
	check(t, "client:::ffff:192.0.2.1", true, client("::ffff:192.0.2.1"))
	check(t, "client:::FFFF:192.0.2.1", true, nil)
	check(t, "client:::ffff:192.0.2.0/120", true, nil)
	check(t, "client:::ffff:192.0.2.0/120", true, client("::ffff:192.0.2.77"))
	check(t, "client:::ffff:192.0.2.0/120", false, client("192.0.3.1"))
	check(t, "-client:::ffff:192.0.2.1", false, nil)
	check(t, "-client:::ffff:192.0.2.1", false, client("::ffff:192.0.2.1"))
	check(t, "-client:::ffff:192.0.2.0/120", false, nil)
	check(t, "-client:::ffff:192.0.2.1", true, client("192.0.2.2"))
}

// A word of its own finds a client whatever the case it's written in, in the log or in the filter.
func TestClientIgnoresCase(t *testing.T) {
	check(t, "2001:db8::ab", true, client("2001:DB8::AB"))
	check(t, "2001:DB8::AB", true, client("2001:db8::ab"))
	check(t, "2001:db8::ac", false, client("2001:DB8::AB"))
}

func TestMappedNetworks(t *testing.T) {
	for text, want := range map[string]string{
		"::ffff:203.0.113.7":     "203.0.113.7/32",
		"::ffff:203.0.113.0/120": "203.0.113.0/24",
		"::ffff:203.0.113.9/120": "203.0.113.0/24",
		"::ffff:203.0.113.7/128": "203.0.113.7/32",
		"::ffff:0.0.0.0/96":      "0.0.0.0/0",
		"::ffff:0:0/80":          "::/80", // wider than /96: IPv6, as written
		"203.0.113.7":            "203.0.113.7/32",
		"2001:db8::1":            "2001:db8::1/128",
	} {
		got, err := ParseNetwork(text)
		if err != nil || got.String() != want {
			t.Errorf("%s: %v %v, not %s", text, got, err, want)
		}
	}
	networks := must(ParseNetworks("::ffff:203.0.113.7, ::ffff:198.51.100.0/120"))
	for client, want := range map[string]bool{
		"203.0.113.7": true, "::ffff:203.0.113.7": true, "198.51.100.9": true, "::ffff:198.51.100.9": true, "203.0.113.8": false,
	} {
		if InNetworks(client, networks) != want {
			t.Errorf("home %s: not %v", client, want)
		}
	}
}

func TestAgentAndReferrer(t *testing.T) {
	check(t, "ua:x11", true, nil)
	check(t, "ua:~^mozilla", true, nil)
	check(t, "ua:~bot$", false, nil)
	check(t, `ua:"Mozilla/5.0 (X11"`, true, nil)
	check(t, "ref:search", true, referrer("https://search.example.com/"))
	check(t, "ua:é", true, func(r *logs.Record) { r.Agent = "CAFÉ" })
}

func TestSlow(t *testing.T) {
	check(t, "slow:10ms", true, nil)
	check(t, "slow:1s", false, nil)
	check(t, "slow:1s", true, took(30*time.Second))
	check(t, "slow:0.5m", true, took(30*time.Second))
}

func TestTime(t *testing.T) {
	check(t, "since:1h", true, nil)
	check(t, "since:5m", false, nil)
	check(t, "since:today", true, nil)
	check(t, "since:today", false, ago(24*time.Hour))
	check(t, "since:yesterday", true, ago(24*time.Hour))
	check(t, "since:2026-12-23 until:2026-12-23T13:55", true, nil)
	check(t, "until:'2026-12-23 13:45'", false, nil)
}

func TestWords(t *testing.T) {
	check(t, "cart", true, nil)
	check(t, "EXAMPLE", true, nil)
	check(t, "192.0.2", true, nil)
	check(t, "wp-login", false, nil)
	check(t, "-wp-login", true, nil)
	check(t, "cart status:2xx -client:home", true, nil)
	check(t, "-", true, func(r *logs.Record) { r.Path = "/a-b" })
}

func TestErrors(t *testing.T) {
	for _, text := range []string{"status:abc", "status:", "slow:fast", "since:soon", "-since:2h", "client:nonsense",
		"ua:~(", `ua:"open`, "slow:99999999999999999999s", "slow:9999999999999m", "since:99999999999999999999d",
		"since:999999999999d", "until:40000d", "status:500-400"} {
		var unusable *Error
		if _, err := Parse(text, now, home); !errors.As(err, &unusable) {
			t.Errorf("%q: %v", text, err)
		}
	}
	if _, err := Parse("client:home", now, nil); err == nil {
		t.Error("client:home without home addresses")
	}
	if _, err := ParseNetworks("198.51.100.200, nonsense"); err == nil {
		t.Error("nonsense is no network")
	}
}

func TestWords_SplitAndJoin(t *testing.T) {
	cases := map[string][]string{
		`a b`:                   {"a", "b"},
		`ua:"Mozilla/5.0 (X11"`: {"ua:Mozilla/5.0 (X11"},
		`'a b' c\ d`:            {"a b", "c d"},
		`x"y z"`:                {"xy z"},
		`"a\"b"`:                {`a"b`},
		`''`:                    {""},
	}
	for text, want := range cases {
		got, err := Split(text)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("Split(%q) = %q, %v", text, got, err)
		}
		if back := must(Split(Join(got))); !slices.Equal(back, got) {
			t.Errorf("Join(%q) = %q does not split back", got, Join(got))
		}
	}
	if Quote("host:shop.example.org") != "host:shop.example.org" || Quote("a b") != "'a b'" || Quote("it's") != `'it'"'"'s'` {
		t.Error("Quote")
	}
}

func TestToggleAndAdd(t *testing.T) {
	cases := [][3]string{
		{"", "status:4xx", "status:4xx"},
		{"host:x status:4xx", "status:4xx", "host:x"},
		{"host:x", "ua:a b", "host:x 'ua:a b'"},
		{`ua:"open`, "x", `ua:"open`},
	}
	for _, c := range cases {
		if got := Toggle(c[0], c[1]); got != c[2] {
			t.Errorf("Toggle(%q, %q) = %q", c[0], c[1], got)
		}
	}
	if got := Add("host:x", "host:x", "status:4xx"); got != "host:x status:4xx" {
		t.Errorf("Add: %q", got)
	}
}

// many are requests whose texts come back, also as another field of another request.
func many() []logs.Record {
	texts := []string{"", "192.0.2.1", "198.51.100.200", "2001:db8:1::7", "shop.example.org", "SHOP.example.org", "/cart", "/Cart",
		"GET", "get", "bot", "Bot/1.0", "/192.0.2.1", "shop-1", "curl/8.0 (bot)"}
	var records []logs.Record
	for i := range 600 {
		pick := func(n int) string { return texts[(i*n+i/7)%len(texts)] }
		records = append(records, logs.Record{
			Time: now.Add(time.Duration(i-600) * time.Minute).UnixNano(), Client: pick(1), Method: pick(2), Host: pick(3),
			Path: pick(5), Router: pick(7), Agent: pick(11), Referrer: pick(13), Status: 200 + 100*(i%4) + i%3,
			Duration: time.Duration(i) * time.Millisecond, Kind: logs.Kind(i / 400),
		})
	}
	return records
}

// A filter on a log, which asks about each different text once, matches the requests that match on their own.
func TestOnALog(t *testing.T) {
	records := many()
	log := logs.Of(records...)
	var alone []*logs.Log // each request in a log of its own
	for _, record := range records {
		alone = append(alone, logs.Of(record))
	}
	for _, text := range []string{"", "bot", "-bot", "192.0.2.1", "shop", "GET", "ua:bot", "ua:~^bot", "-ua:~(?-i)Bot", "ref:shop",
		"client:192.0.2.0/24", "-client:home", "client:home status:4xx", "host:shop.*", "-host:SHOP.*", "path:/cart", "path:/[cC]art",
		"method:get", "route:none", "-route:none", "route:shop-?", "route:", "status:200-302 slow:100ms", "since:5h", "until:2h",
		"since:8h until:1h -status:2xx bot", "since:2026-12-23T13:00 -path:/cart get", "until:2020-01-01", "since:2030-01-01"} {
		f, err := Parse(text, now, home)
		if err != nil {
			if text != "route:" {
				t.Errorf("%q: %v", text, err)
			}
			continue
		}
		var want []uint32
		for i, one := range alone {
			if f.On(one).Match(one.At(0)) {
				want = append(want, uint32(i))
			}
		}
		matcher := f.On(log)
		if got := matcher.All(); !slices.Equal(got, want) {
			t.Errorf("%q: %d requests match, %d on their own", text, len(got), len(want))
		}
		if got := matcher.All(); !slices.Equal(got, want) {
			t.Errorf("%q: another answer the second time", text)
		}
		if from, to := matcher.Span(); from > to || len(want) > 0 && (from > int(want[0]) || to <= int(want[len(want)-1])) {
			t.Errorf("%q: looks at %d to %d", text, from, to)
		}
	}
}

func BenchmarkMatch(b *testing.B) {
	var records []logs.Record
	for i := range 200000 {
		records = append(records, logs.Record{
			Time: int64(i), Client: fmt.Sprint("192.0.2.", i%250), Host: "www.example.org", Path: fmt.Sprint("/page/", i%5000),
			Agent: fmt.Sprint("Mozilla/5.0 (X11; Linux x86_64) Firefox/", i%60), Status: 200, Kind: logs.Traefik,
		})
	}
	log := logs.Of(records...)
	for _, text := range []string{"status:2xx", "ua:~fire.*4", "-client:192.0.2.0/25 path:/page/1*", "page"} {
		f := must(Parse(text, now, nil))
		b.Run(text, func(b *testing.B) {
			for b.Loop() {
				f.On(log).All()
			}
		})
	}
}

func TestCountry(t *testing.T) {
	in := func(code string) func(*logs.Record) { return func(r *logs.Record) { r.Country = code } }
	check(t, "country:NL", true, in("NL"))
	check(t, "country:nl", true, in("NL"))
	check(t, "country:DE", false, in("NL"))
	check(t, "country:DE,nl", true, in("NL"))
	check(t, "country:DE country:NL", false, in("NL")) // words all have to match
	check(t, "-country:NL", false, in("NL"))
	check(t, "-country:NL", true, in("DE"))
	check(t, "-country:NL", true, nil)
	check(t, "country:none", true, nil)
	check(t, "country:None,DE", true, nil)
	check(t, "country:none", false, in("NL"))
	check(t, "-country:none", true, in("NL"))
	check(t, "country:NL status:200", true, in("NL"))
	check(t, "country:NL status:404", false, in("NL"))
	for _, text := range []string{"country:", "country:NLD", "country:N1", "country:NL,", "country:é"} {
		if _, err := Parse(text, now, home); err == nil {
			t.Errorf("%q was read", text)
		}
	}
	if f := must(Parse("status:200 -country:nl", now, home)); !f.Countries {
		t.Error("a filter with country: doesn't say that it asks for countries")
	}
	if f := must(Parse("status:200 countryside", now, home)); f.Countries {
		t.Error("a filter without country: says that it asks for countries")
	}
}

func TestASN(t *testing.T) {
	in := func(provider string) func(*logs.Record) { return func(r *logs.Record) { r.ASN = provider } }
	example := in("AS64496 Example Networks")
	check(t, "asn:64496", true, example)
	check(t, "asn:AS64496", true, example)
	check(t, "asn:as64496", true, example)
	check(t, "asn:6449", false, example) // a number is the whole number
	check(t, "asn:64497,64496", true, example)
	check(t, "asn:64497", false, example)
	check(t, "asn:*example*", true, example)
	check(t, "asn:EXAMPLE*", true, example)
	check(t, "asn:example", false, example) // a name is the whole name, as for the other wildcards
	check(t, `asn:"Example Networks"`, true, example)
	check(t, "asn:Example-Networks", false, example)
	check(t, "asn:AS64496*", false, example) // a pattern is about the name, not the number
	check(t, "asn:*net*,64497", true, example)
	check(t, "-asn:64496", false, example)
	check(t, "-asn:64496", true, in("AS64497"))
	check(t, "-asn:64496", true, nil)
	check(t, "asn:none", true, nil)
	check(t, "asn:none", false, example)
	check(t, "asn:None,64496", true, example)
	check(t, "-asn:none", true, example)
	check(t, "asn:*", false, nil) // no provider has no name either
	check(t, "asn:64497", true, in("AS64497"))
	check(t, "asn:*", true, in("AS64497"))
	check(t, "asn:64496 status:404", false, example)
	for _, text := range []string{"asn:", "asn:64496,", "asn:,x", "asn: "} {
		if _, err := Parse(text, now, home); err == nil {
			t.Errorf("%q was read", text)
		}
	}
	if f := must(Parse("status:200 -asn:64496", now, home)); !f.Providers || f.Countries {
		t.Error("a filter with asn: doesn't say that it asks for providers")
	}
	if f := must(Parse("status:200 asnwer", now, home)); f.Providers {
		t.Error("a filter without asn: says that it asks for providers")
	}
}

func TestKinds(t *testing.T) {
	defer func(before []string) { Kinds = before }(Kinds)
	Kinds = []string{"scanner", "login attempts", "AI crawler", "SEO crawler", "search crawler", "script", "long URLs"}
	for text, want := range map[string][]string{
		"":                                   Kinds,
		"status:4xx host:shop.*":             Kinds,
		"kind:scanner":                       {"scanner"},
		"KIND:Scanner":                       {"scanner"},
		`kind:"login attempts"`:              {"login attempts"},
		"kind:'Login Attempts'":              {"login attempts"},
		"kind:login-attempts":                {"login attempts"},
		"kind:ai-crawler":                    {"AI crawler"},
		"kind:long-urls":                     {"long URLs"},
		"kind:*crawler":                      {"AI crawler", "SEO crawler", "search crawler"},
		"kind:s*":                            {"scanner", "SEO crawler", "search crawler", "script"},
		"kind:s?anner":                       {"scanner"},
		"kind:*-crawler -kind:seo-crawler":   {"AI crawler", "search crawler"},
		"kind:scanner kind:login-attempts":   nil, // both: a finding has one kind
		"kind:*crawler kind:ai*":             {"AI crawler"},
		"kind:scanner,login-attempts":        {"scanner", "login attempts"},
		`kind:script,"long urls" status:4xx`: {"script", "long URLs"},
		"-kind:script":                       {"scanner", "login attempts", "AI crawler", "SEO crawler", "search crawler", "long URLs"},
		"-kind:script -kind:*crawler":        {"scanner", "login attempts", "long URLs"},
		"-kind:script,*crawler,long-urls":    {"scanner", "login attempts"},
		"kind:scanner -kind:scanner":         nil,
		"kind:x*":                            nil,
		"kind:scanner since:2h -client:home": {"scanner"},
		"kind:scanner,script -kind:s*pt":     {"scanner"},
	} {
		f, err := Parse(text, now, home)
		if err != nil {
			t.Errorf("%q: %v", text, err)
			continue
		}
		var got []string
		for _, kind := range Kinds {
			if f.Kind(kind) {
				got = append(got, kind)
			}
		}
		if !slices.Equal(got, want) || f.HasKinds() != (text != "" && text != "status:4xx host:shop.*") {
			t.Errorf("%q leaves %v, not %v", text, got, want)
		}
	}
	// A kind that there isn't is said, with the kinds that there are; a pattern that fits none is just empty.
	for _, text := range []string{"kind:scaner", "kind:", "-kind:", "kind:scanner,", "kind:scanner,nothing", "-kind:login", "kind:crawler"} {
		var unusable *Error
		if _, err := Parse(text, now, home); !errors.As(err, &unusable) {
			t.Errorf("%q: %v", text, err)
		}
	}
	_, err := Parse("kind:scaner", now, home)
	if want := `kind: no kind "scaner"; the kinds are scanner, login-attempts, AI-crawler, SEO-crawler, search-crawler, script, long-URLs`; err == nil || err.Error() != want {
		t.Errorf("%v", err)
	}
	// A name with a space whose quotes were lost, as a shell does with -f kind:"login attempts": the error says how.
	_, err = Parse("kind:login attempts", now, home)
	if want := `kind: no kind "login", but "login attempts" is one: write kind:login-attempts, with a - for the space ` +
		`(a shell takes the quotes of kind:"login attempts" away)`; err == nil || err.Error() != want {
		t.Errorf("%v", err)
	}
	if _, err := Parse("kind:scaner attempts", now, home); err == nil || strings.Contains(err.Error(), "a shell") {
		t.Errorf("%v", err)
	}
	// The words as they were written, for showing; and requests don't see them.
	f := must(Parse(`status:4xx kind:"login attempts" host:kind:x -Kind:script kind`, now, home))
	if got := f.KindWords(); got != "'kind:login attempts' -Kind:script" {
		t.Errorf("%q", got)
	}
	check(t, "kind:scanner", true, nil)
	check(t, "-kind:scanner", true, nil)
	check(t, "kind:scanner status:404", false, nil)
	check(t, "kind:scanner kind", false, nil)
	// Without a list of kinds, any name is taken.
	Kinds = nil
	if f, err := Parse("kind:anything", now, home); err != nil || !f.Kind("anything") || f.Kind("scanner") {
		t.Errorf("%v", err)
	}
}

func TestKindsTogether(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	for text, want := range map[string]bool{
		"kind:scanner":                      false,
		"kind:scanner,scraper":              false,
		"kind:scanner -kind:scraper":        false,
		"-kind:script -kind:*crawler":       false,
		"kind:scanner kind:scraper":         true,
		"kind:*crawler kind:ai* status:4xx": true,
		"status:4xx":                        false,
	} {
		f, err := Parse(text, now, nil)
		if err != nil || f.KindsTogether() != want {
			t.Errorf("%q: %v %v", text, f.KindsTogether(), err)
		}
	}
}

// The home addresses have the private networks in them, unless -private leaves them out.
func TestHomeNetworks(t *testing.T) {
	home := must(HomeNetworks("198.51.100.200"))
	for client, want := range map[string]bool{
		"198.51.100.200": true, "10.0.0.17": true, "172.16.0.1": true, "172.31.255.254": true, "192.168.1.1": true,
		"127.0.0.1": true, "::1": true, "fd00::1": true, "::ffff:10.0.0.8": true,
		"203.0.113.7": false, "172.32.0.1": false, "100.64.0.1": false, "2001:db8::1": false,
	} {
		if InNetworks(client, home) != want {
			t.Errorf("%s: home is %v", client, !want)
		}
	}
	if home := must(HomeNetworks("")); !InNetworks("10.0.0.1", home) || InNetworks("203.0.113.7", home) {
		t.Errorf("without home addresses: %v", home)
	}
	for _, text := range []string{"198.51.100.200,-private", "-PRIVATE 198.51.100.200"} {
		home := must(HomeNetworks(text))
		if InNetworks("10.0.0.1", home) || !InNetworks("198.51.100.200", home) {
			t.Errorf("%q: %v", text, home)
		}
	}
	if _, err := HomeNetworks("-private, nonsense"); err == nil {
		t.Error("nonsense is no network")
	}
}
