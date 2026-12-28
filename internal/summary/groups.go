package summary

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/infrahackers/tlog/internal/filter"
	"github.com/infrahackers/tlog/internal/geo"
	"github.com/infrahackers/tlog/internal/logs"
)

// Fields are what requests can be grouped by, in the order g goes through them.
var Fields = []string{"client", "network", "country", "asn", "host", "path", "route", "agent", "status"}

// FieldNames are what the fields are called on screen; see FieldName for a network of another width.
var FieldNames = map[string]string{
	"client":  "client",
	"network": "client network (/24, IPv6 /48)",
	"country": "country",
	"asn":     "provider (AS)",
	"host":    "host",
	"path":    "path",
	"route":   "route",
	"agent":   "agent",
	"status":  "status",
}

// NoRouter is the route of requests from a log without routes, such as nginx's.
const NoRouter = "\x00nginx"

// GroupLimit is how many groups are kept, the busiest.
const GroupLimit = 1000

// Group is the requests with one value of a field.
type Group struct {
	Value       string
	Requests    int
	Statuses    [4]int // 2xx, 3xx, 4xx, 5xx
	Hosts       int
	First, Last int64
}

// Widths are how wide a network can be, the narrowest first: for IPv4, and the IPv6 width that goes with it.
// The first is what "network" means by itself.
var Widths = [][2]int{{24, 48}, {20, 40}, {16, 32}, {12, 32}, {8, 32}}

// Network is the /24 (IPv4) or /48 (IPv6) of an address; anything else stays as it is.
func Network(client string) string { return NetworkOf(client, Widths[0][0], Widths[0][1]) }

// NetworkOf is the network of an address with a width for IPv4 and one for IPv6; anything else stays as it is.
func NetworkOf(client string, bits4, bits6 int) string {
	address, err := netip.ParseAddr(client)
	if err != nil {
		return client
	}
	address = address.Unmap().WithZone("")
	bits := bits6
	if address.Is4() {
		bits = bits4
	}
	prefix, err := address.Prefix(bits)
	if err != nil {
		return client
	}
	return prefix.String()
}

// NetworkField is the field that groups by networks of a width: "network" for the usual one, "network/16" for
// one of Widths, and "network/16,40" for an IPv6 width that isn't the one that goes with the IPv4 one.
func NetworkField(bits4, bits6 int) string {
	for i, w := range Widths {
		if w[0] == bits4 && w[1] == bits6 {
			if i == 0 {
				return "network"
			}
			return "network/" + strconv.Itoa(bits4)
		}
	}
	return "network/" + strconv.Itoa(bits4) + "," + strconv.Itoa(bits6)
}

// ParseField reads a field to group by. For a network it gives the widths too: network is /24 and /48,
// network/16 is /16 with the IPv6 width that goes with it (/32), and network/16,40 names both.
func ParseField(by string) (field string, bits4, bits6 int, ok bool) {
	field, width, wide := strings.Cut(by, "/")
	if _, known := FieldNames[field]; !known || wide && field != "network" {
		return "", 0, 0, false
	}
	if field != "network" || !wide {
		return field, Widths[0][0], Widths[0][1], true
	}
	four, six, both := strings.Cut(width, ",")
	for _, w := range Widths {
		if strconv.Itoa(w[0]) != four {
			continue
		}
		if !both {
			return field, w[0], w[1], true
		}
		for _, other := range Widths {
			if strconv.Itoa(other[1]) == six {
				return field, w[0], other[1], true
			}
		}
	}
	return "", 0, 0, false
}

// FieldName is what a field is called on screen, a network with its widths.
func FieldName(by string) string {
	field, bits4, bits6, ok := ParseField(by)
	if !ok {
		return by
	}
	if field == "network" {
		return fmt.Sprintf("client network (/%d, IPv6 /%d)", bits4, bits6)
	}
	return FieldNames[field]
}

// FieldHelp says what top can group by, for when it's asked for something else.
const FieldHelp = "client, network (or network/20, /16, /12, /8; network/16,40 to choose the IPv6 width of 48, 40 or 32 too), " +
	"country, asn, host, path, route, agent, status"

// grouper finds the group of each request, and counts the requests of each. The groups are numbered as they're
// first seen; which group a text belongs to is found out once for each different text.
//
// A group takes little until it's known to be shown: a value and a count. What's shown of it besides (statuses,
// hosts, times) is counted for the groups that are kept, in a second round over the requests where there's one
// (GroupBy), or else for every group from the start (Counter, while reading).
type grouper struct {
	log      *logs.Log
	field    string
	network  func(string) string
	lookup   func(string) string // a client's country or provider, while reading; nil for the log's own
	byText   []uint32            // for a text's number, its group, counted from 1
	byName   map[string]uint32   // for what isn't one of the log's texts (a network, a status), its group
	statusOf [600]uint32         // for a status, its group
	values   []uint32            // of each group: the number of its text, or named|its place in names
	names    []string
	requests []uint32  // of each group
	whole    bool      // every group is tallied from the start: while reading
	tallies  []tallied // of each group, while reading
}

// named marks a group's value as one of names.
const named = 1 << 31

// tallied is what's shown of a group besides its value and requests.
type tallied struct {
	statuses    [4]uint32
	first, last int64
	host        uint32              // its first host
	started     bool                // it has a request
	hosts       map[uint32]struct{} // its hosts, when there's more than one
}

// newGrouper groups by a field that ParseField takes. lookup gives the country of a client, or for the field asn
// its provider, for counting while reading, when the log doesn't have them yet; nil for the log's own.
func newGrouper(log *logs.Log, by string, lookup func(string) string) *grouper {
	g := &grouper{log: log, field: by, network: Network, lookup: lookup, byName: map[string]uint32{}}
	if field, bits4, bits6, ok := ParseField(by); ok && field == "network" {
		g.field = field
		if bits4 != Widths[0][0] || bits6 != Widths[0][1] {
			g.network = func(client string) string { return NetworkOf(client, bits4, bits6) }
		}
	}
	return g
}

// room makes room for a log's texts: size is its Table's Len.
func (g *grouper) room(size int) {
	if len(g.byText) < size {
		g.byText = append(g.byText, make([]uint32, size-len(g.byText))...)
	}
}

func (g *grouper) add(value uint32) uint32 {
	g.values = append(g.values, value)
	g.requests = append(g.requests, 0)
	if g.whole {
		g.tallies = append(g.tallies, tallied{})
	}
	return uint32(len(g.values))
}

func (g *grouper) named(name string) uint32 {
	n, ok := g.byName[name]
	if !ok {
		g.names = append(g.names, name)
		n = g.add(named | uint32(len(g.names)-1))
		g.byName[name] = n
	}
	return n
}

// text is the group of a text: the one with name's answer for it, or with the text itself.
func (g *grouper) text(id uint32, name func(string) string) uint32 {
	if int(id) >= len(g.byText) {
		g.room(g.log.Strings.Len())
	}
	n := g.byText[id]
	if n == 0 {
		if name != nil {
			n = g.named(name(g.log.Text(id)))
		} else {
			n = g.add(id)
		}
		g.byText[id] = n
	}
	return n
}

// status is the group of a status.
func (g *grouper) status(status uint16) uint32 {
	if int(status) < len(g.statusOf) && g.statusOf[status] != 0 {
		return g.statusOf[status]
	}
	n := g.named(strconv.Itoa(int(status)))
	if int(status) < len(g.statusOf) {
		g.statusOf[status] = n
	}
	return n
}

// value is a group's value.
func (g *grouper) value(n uint32) string {
	if v := g.values[n-1]; v&named != 0 {
		return g.names[v&^named]
	}
	return g.log.Text(g.values[n-1])
}

// group is the group of a request, counted from 1.
func (g *grouper) group(r *logs.Request) uint32 {
	log := g.log
	switch g.field {
	case "client":
		return g.text(r.Client, nil)
	case "network":
		return g.text(r.Client, g.network)
	case "country":
		if g.lookup != nil {
			return g.text(r.Client, g.lookup)
		}
		return g.text(log.Country(r), nil)
	case "asn":
		if g.lookup != nil {
			return g.text(r.Client, g.lookup)
		}
		return g.text(log.ASN(r), nil)
	case "host":
		return g.text(r.Host, nil)
	case "path":
		return g.text(r.Path, nil)
	case "route":
		switch {
		case r.Kind() != logs.Traefik:
			return g.named(NoRouter)
		case log.Router(r) == 0:
			return g.named("")
		}
		return g.text(log.Router(r), nil)
	case "agent":
		return g.text(r.Agent, nil)
	case "method": // this and the referrer aren't in Fields: the filter's menu counts them
		return g.text(log.Method(r), nil)
	case "referrer":
		return g.text(r.Referrer, nil)
	}
	return g.status(r.Status)
}

// count counts a request in its group, all of it: for while reading.
func (g *grouper) count(r *logs.Request) {
	n := g.group(r)
	g.requests[n-1]++
	g.tallies[n-1].add(r)
}

// GroupBy groups requests of a log by a field; view has their places. It gives the groups with the most requests
// first, at most limit, and how many groups there are in all.
//
// It counts the requests of each group first, and the rest only for the groups it gives, in a second round: there
// can be as many groups as requests, such as of paths.
func GroupBy(log *logs.Log, view []uint32, by string, limit int) ([]Group, int) {
	groups, count, _ := GroupWatched(log, view, by, limit, nil)
	return groups, count
}

// WatchEvery is how many requests GroupWatched goes through between two questions to carryOn.
const WatchEvery = 1 << 14

// GroupWatched is GroupBy that asks carryOn, every WatchEvery requests of each round and between them, whether to
// go on, as for a memory limit. When it says no, it stops there: no groups, and ok is false. A nil carryOn is
// never asked. It's asked from the goroutine that GroupWatched is called in.
func GroupWatched(log *logs.Log, view []uint32, by string, limit int, carryOn func() bool) (groups []Group, count int, ok bool) {
	w := watch(carryOn)
	c := countBy(log, view, by, limit, w)
	if !w.on(0) {
		return nil, 0, false
	}
	kept, tallies := c.keep(), make([]tallied, len(c.best))
	if len(c.best) > 0 {
		for i, at := range view {
			if !w.on(i) {
				return nil, 0, false
			}
			r := log.At(int(at))
			if k := kept[c.group(r)-1]; k != 0 {
				tallies[k-1].add(r)
			}
		}
	}
	groups = make([]Group, len(c.best))
	for i, n := range c.best {
		groups[i] = tallies[i].group(c.value(n), c.requests[i])
	}
	return groups, c.count, true
}

// watcher asks a carryOn whether to go on, every WatchEvery requests; once it said no, it stays no.
type watcher struct {
	carryOn func() bool
	stopped bool
}

func watch(carryOn func() bool) *watcher {
	if carryOn == nil {
		return nil
	}
	return &watcher{carryOn: carryOn}
}

// on is called with the place in a round of each request: false when it's not to be gone on with.
func (w *watcher) on(i int) bool {
	if w == nil {
		return true
	}
	if !w.stopped && i%WatchEvery == 0 && !w.carryOn() {
		w.stopped = true
	}
	return !w.stopped
}

// CountBy groups requests of a log by a field as GroupBy does, but counts only their requests: the Value and
// Requests of each group are set, nothing else. It takes one round over the requests where GroupBy takes two.
func CountBy(log *logs.Log, view []uint32, by string, limit int) ([]Group, int) {
	c := countBy(log, view, by, limit, nil)
	groups := make([]Group, len(c.best))
	for i, n := range c.best {
		groups[i] = Group{Value: c.value(n), Requests: int(c.requests[i])}
	}
	return groups, c.count
}

// counts is what countBy found: the groups with the most requests (best, by their numbers from 1) with their
// requests, and how many groups there are.
type counts struct {
	best     []uint32
	requests []uint32 // of each of best
	count    int
	group    func(r *logs.Request) uint32 // the number of a request's group
	value    func(n uint32) string        // a group's value
	// of has a place for each group number; keep turns it into which of best a group is, from 1.
	of []uint32
}

// countBy counts the requests of each group in a view, and picks the ones with the most.
//
// A field whose value is one of the log's texts (a client, a path) is counted in a list with a place for each text,
// by its number: four bytes for each text, and nothing for each group. Other fields have their groups numbered as
// they're found (a grouper). w is asked whether to go on as it counts; when it says no, what's counted is of part
// of the view.
func countBy(log *logs.Log, view []uint32, by string, limit int, w *watcher) *counts {
	c := &counts{}
	if text := textField(log, by); text != nil {
		per := make([]uint32, log.Strings.Len())
		for i, at := range view {
			if !w.on(i) {
				break
			}
			per[text(log.At(int(at)))]++
		}
		for _, n := range per {
			if n != 0 {
				c.count++
			}
		}
		c.group = func(r *logs.Request) uint32 { return text(r) + 1 }
		c.value = func(n uint32) string { return log.Text(n - 1) }
		c.best = best(len(per), limit, func(n uint32) uint32 { return per[n-1] }, c.value)
		c.of = per
	} else {
		g := newGrouper(log, by, nil)
		for i, at := range view {
			if !w.on(i) {
				break
			}
			g.requests[g.group(log.At(int(at)))-1]++
		}
		c.count, c.group, c.value, c.best = len(g.values), g.group, g.value, g.best(limit)
		c.of = g.requests
	}
	c.requests = make([]uint32, len(c.best))
	for i, n := range c.best {
		c.requests[i] = c.of[n-1]
	}
	return c
}

// keep gives, for each group number, which of best it is, counted from 1; 0 for one that isn't kept. It takes the
// place of the counts.
func (c *counts) keep() []uint32 {
	kept := c.of
	clear(kept)
	for i, n := range c.best {
		kept[n-1] = uint32(i + 1)
	}
	return kept
}

// textField gives, for a field whose value is one of the log's texts, the number of that text of a request; nil for
// another field.
func textField(log *logs.Log, by string) func(r *logs.Request) uint32 {
	switch by {
	case "client":
		return func(r *logs.Request) uint32 { return r.Client }
	case "country":
		return log.Country
	case "asn":
		return log.ASN
	case "host":
		return func(r *logs.Request) uint32 { return r.Host }
	case "path":
		return func(r *logs.Request) uint32 { return r.Path }
	case "agent":
		return func(r *logs.Request) uint32 { return r.Agent }
	case "method":
		return log.Method
	case "referrer":
		return func(r *logs.Request) uint32 { return r.Referrer }
	}
	return nil
}

// add counts a request in what's shown of its group.
func (t *tallied) add(r *logs.Request) {
	when := r.Time()
	if !t.started {
		t.first, t.last, t.host, t.started = when, when, r.Host, true
	}
	if r.Status >= 200 && r.Status < 600 {
		t.statuses[r.Status/100-2]++
	}
	if r.Host != t.host {
		if t.hosts == nil {
			t.hosts = map[uint32]struct{}{t.host: {}}
		}
		t.hosts[r.Host] = struct{}{}
	}
	t.first = min(t.first, when)
	t.last = max(t.last, when)
}

// best gives the groups with the most requests, at most limit: their numbers.
func (g *grouper) best(limit int) []uint32 {
	return best(len(g.values), limit, func(n uint32) uint32 { return g.requests[n-1] }, g.value)
}

// best gives, of the groups numbered 1 to n, those with the most requests, at most limit; equal ones by their
// value. A group without requests isn't one.
func best(n, limit int, requests func(n uint32) uint32, value func(n uint32) string) []uint32 {
	// The busiest, without sorting them all: there can be as many groups as requests.
	order := func(a, b uint32) int {
		return cmp.Or(cmp.Compare(requests(b), requests(a)), cmp.Compare(value(a), value(b)))
	}
	limit = max(limit, 0)
	best := make([]uint32, 0, limit+1)
	for i := uint32(1); int(i) <= n; i++ {
		if requests(i) == 0 || len(best) == limit && (limit == 0 || order(i, best[limit-1]) >= 0) {
			continue
		}
		at, _ := slices.BinarySearchFunc(best, i, order)
		best = slices.Insert(best, at, i)
		best = best[:min(len(best), limit)]
	}
	return best
}

// group is the group with what was tallied of it.
func (t *tallied) group(value string, requests uint32) Group {
	g := Group{Value: value, Requests: int(requests), Hosts: max(len(t.hosts), 1), First: t.first, Last: t.last}
	for j, s := range t.statuses {
		g.Statuses[j] = int(s)
	}
	return g
}

// Literal turns a value into a wildcard pattern that only matches itself, but for a character that can't be typed
// (filter.Typeable), which is a ? in it: the filter stays the same when it's edited.
func Literal(value string) string {
	var b strings.Builder
	for _, c := range value {
		switch {
		case c == '*' || c == '?' || c == '[':
			b.WriteString("[" + string(c) + "]")
		case !filter.Typeable(c):
			b.WriteByte('?')
		default:
			b.WriteRune(c)
		}
	}
	return b.String()
}

// Term is the filter word for one value of a field, already quoted; "" when there's none (an empty agent, or a
// client that isn't an address).
func Term(by, value string) string {
	var word string
	if field, _, _, ok := ParseField(by); ok {
		by = field
	}
	switch by {
	case "client", "network":
		if _, err := filter.ParseNetwork(value); err != nil {
			return ""
		}
		word = "client:" + value
	case "country":
		if value == "" {
			value = "none"
		}
		word = "country:" + value
	case "asn":
		// By its number: the organisation's name can have spaces, commas and wildcards in it.
		word = "asn:none"
		if n := geo.ProviderNumber(value); n > 0 {
			word = "asn:AS" + strconv.FormatUint(n, 10)
		} else if value != "" {
			return ""
		}
	case "host":
		word = "host:" + Literal(value)
		if value == "" {
			word = "route:none"
		}
	case "path":
		if value == "" {
			return ""
		}
		word = "path:" + Literal(value)
	case "route":
		if value == NoRouter {
			return ""
		}
		word = "route:" + Literal(value)
		if value == "" {
			word = "route:none"
		}
	case "agent":
		if value == "" {
			return ""
		}
		word = "ua:~(?-i)^" + filter.RegexLiteral(value) + "$" // this agent, not the same in another case
	default:
		if len(value) != 3 {
			return ""
		}
		word = "status:" + value
	}
	return filter.Quote(word)
}
