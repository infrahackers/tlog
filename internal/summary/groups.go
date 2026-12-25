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
	host        uint32              // its first host
	hosts       map[uint32]struct{} // its hosts, when there's more than one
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

// grouper finds the group of each request. The groups are numbered as they're first seen; which group a text
// belongs to is found out once for each different text.
type grouper struct {
	log    *logs.Log
	groups []Group
	byText []uint32          // for a text's number, its group, counted from 1
	byName map[string]uint32 // for what isn't one of the log's texts (a network, a status), its group
}

func (g *grouper) named(name string) uint32 {
	n, ok := g.byName[name]
	if !ok {
		g.groups = append(g.groups, Group{Value: name})
		n = uint32(len(g.groups))
		g.byName[name] = n
	}
	return n
}

// text is the group of a text: the one with name's answer for it, or with the text itself.
func (g *grouper) text(id uint32, name func(string) string) *Group {
	n := g.byText[id]
	if n == 0 {
		if name != nil {
			n = g.named(name(g.log.Text(id)))
		} else {
			g.groups = append(g.groups, Group{Value: g.log.Text(id)})
			n = uint32(len(g.groups))
		}
		g.byText[id] = n
	}
	return &g.groups[n-1]
}

// GroupBy groups requests of a log by a field; view has their places. It gives the groups with the most requests
// first, at most limit, and how many groups there are in all.
func GroupBy(log *logs.Log, view []uint32, by string, limit int) ([]Group, int) {
	g := &grouper{log: log, byText: make([]uint32, log.Strings.Len()), byName: map[string]uint32{}}
	var statuses [600]uint32
	network := Network
	if field, bits4, bits6, ok := ParseField(by); ok && field == "network" {
		by = field
		if bits4 != Widths[0][0] || bits6 != Widths[0][1] {
			network = func(client string) string { return NetworkOf(client, bits4, bits6) }
		}
	}
	for _, at := range view {
		r := log.At(int(at))
		var group *Group
		switch by {
		case "client":
			group = g.text(r.Client, nil)
		case "network":
			group = g.text(r.Client, network)
		case "country":
			group = g.text(log.Country(r), nil)
		case "host":
			group = g.text(r.Host, nil)
		case "path":
			group = g.text(r.Path, nil)
		case "route":
			if r.Kind() != logs.Traefik {
				group = &g.groups[g.named(NoRouter)-1]
			} else if log.Router(r) == 0 {
				group = &g.groups[g.named("")-1]
			} else {
				group = g.text(log.Router(r), nil)
			}
		case "agent":
			group = g.text(r.Agent, nil)
		case "method": // this and the referrer aren't in Fields: the filter's menu counts them
			group = g.text(log.Method(r), nil)
		case "referrer":
			group = g.text(r.Referrer, nil)
		default:
			group = g.status(r.Status, &statuses)
		}
		group.add(r)
	}
	return g.best(limit)
}

// status is the group of a status; statuses keeps those that were seen.
func (g *grouper) status(status uint16, statuses *[600]uint32) *Group {
	if int(status) < len(statuses) && statuses[status] != 0 {
		return &g.groups[statuses[status]-1]
	}
	n := g.named(strconv.Itoa(int(status)))
	if int(status) < len(statuses) {
		statuses[status] = n
	}
	return &g.groups[n-1]
}

// add counts a request in its group.
func (group *Group) add(r *logs.Request) {
	if group.Requests == 0 {
		group.First, group.Last, group.host, group.Hosts = r.Time(), r.Time(), r.Host, 1
	}
	group.Requests++
	if r.Status >= 200 && r.Status < 600 {
		group.Statuses[r.Status/100-2]++
	}
	if r.Host != group.host {
		if group.hosts == nil {
			group.hosts = map[uint32]struct{}{group.host: {}}
		}
		group.hosts[r.Host] = struct{}{}
		group.Hosts = len(group.hosts)
	}
	group.First = min(group.First, r.Time())
	group.Last = max(group.Last, r.Time())
}

// best gives the groups with the most requests, at most limit, and how many there are.
func (g *grouper) best(limit int) ([]Group, int) {
	// The busiest, without sorting them all: there can be as many groups as requests.
	order := func(a, b *Group) int {
		return cmp.Or(cmp.Compare(b.Requests, a.Requests), cmp.Compare(a.Value, b.Value))
	}
	limit = max(limit, 0)
	best := make([]*Group, 0, limit+1)
	for i := range g.groups {
		group := &g.groups[i]
		group.host, group.hosts = 0, nil
		if len(best) == limit && (limit == 0 || order(group, best[limit-1]) >= 0) {
			continue
		}
		at, _ := slices.BinarySearchFunc(best, group, order)
		best = slices.Insert(best, at, group)
		best = best[:min(len(best), limit)]
	}
	out := make([]Group, len(best))
	for i, group := range best {
		out[i] = *group
	}
	return out, len(g.groups)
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
