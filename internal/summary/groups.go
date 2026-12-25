package summary

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/infrahackers/tlog/internal/filter"
	"github.com/infrahackers/tlog/internal/logs"
)

// Fields are what requests can be grouped by, in the order g goes through them.
var Fields = []string{"client", "network", "country", "host", "path", "route", "agent", "status"}

// FieldNames are what the fields are called on screen; see FieldName for a network of another width.
var FieldNames = map[string]string{
	"client":  "client",
	"network": "client network (/24, IPv6 /48)",
	"country": "country",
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
	"country, host, path, route, agent, status"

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
	country  func(string) string // a client's country, while reading; nil for the log's own
	byText   []uint32            // for a text's number, its group, counted from 1
	byName   map[string]uint32   // for what isn't one of the log's texts (a network, a status), its group
	statusOf [600]uint32         // for a status, its group
	values   []uint32            // of each group: the number of its text, or named|its place in names
	names    []string
	requests []uint32  // of each group
	whole    bool      // every group is tallied from the start: while reading
	tallies  []tallied // of each group while reading; of the groups that are kept in a second round
	kept     []uint32  // in a second round: for each group, its place in tallies, from 1; 0 when it isn't kept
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

// newGrouper groups by a field that ParseField takes. country gives the country of a client, for counting while
// reading, when the log doesn't have them yet; nil for the log's own.
func newGrouper(log *logs.Log, by string, country func(string) string) *grouper {
	g := &grouper{log: log, field: by, network: Network, country: country, byName: map[string]uint32{}}
	if field, bits4, bits6, ok := ParseField(by); ok && field == "network" {
		g.field = field
		if bits4 != Widths[0][0] || bits6 != Widths[0][1] {
			g.network = func(client string) string { return NetworkOf(client, bits4, bits6) }
		}
	}
	g.room(log.Strings.Len())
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
		if g.country != nil {
			return g.text(r.Client, g.country)
		}
		return g.text(log.Country(r), nil)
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
	g := newGrouper(log, by, nil)
	for _, at := range view {
		g.requests[g.group(log.At(int(at)))-1]++
	}
	best := g.best(limit)
	g.kept = make([]uint32, len(g.values))
	g.tallies = make([]tallied, len(best))
	for i, n := range best {
		g.kept[n-1] = uint32(i + 1)
	}
	if len(best) > 0 {
		for _, at := range view {
			r := log.At(int(at))
			if i := g.kept[g.group(r)-1]; i != 0 {
				g.tallies[i-1].add(r)
			}
		}
	}
	return g.groups(best, func(n uint32) *tallied { return &g.tallies[g.kept[n-1]-1] }), len(g.values)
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
	// The busiest, without sorting them all: there can be as many groups as requests.
	order := func(a, b uint32) int {
		return cmp.Or(cmp.Compare(g.requests[b-1], g.requests[a-1]), cmp.Compare(g.value(a), g.value(b)))
	}
	limit = max(limit, 0)
	best := make([]uint32, 0, limit+1)
	for n := uint32(1); int(n) <= len(g.values); n++ {
		if len(best) == limit && (limit == 0 || order(n, best[limit-1]) >= 0) {
			continue
		}
		at, _ := slices.BinarySearchFunc(best, n, order)
		best = slices.Insert(best, at, n)
		best = best[:min(len(best), limit)]
	}
	return best
}

// groups gives the groups with these numbers; of is what was tallied of each.
func (g *grouper) groups(numbers []uint32, of func(n uint32) *tallied) []Group {
	out := make([]Group, len(numbers))
	for i, n := range numbers {
		t := of(n)
		out[i] = Group{Value: g.value(n), Requests: int(g.requests[n-1]), Hosts: max(len(t.hosts), 1), First: t.first, Last: t.last}
		for j, s := range t.statuses {
			out[i].Statuses[j] = int(s)
		}
	}
	return out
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
