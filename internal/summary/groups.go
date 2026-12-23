package summary

import (
	"cmp"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/infrahackers/tlog/internal/filter"
	"github.com/infrahackers/tlog/internal/logs"
)

// Fields are what requests can be grouped by, in the order g goes through them.
var Fields = []string{"client", "network", "country", "host", "path", "route", "agent", "status"}

// FieldNames are what the fields are called on screen.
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

// Network is the /24 (IPv4) or /48 (IPv6) of an address; anything else stays as it is.
func Network(client string) string {
	address, err := netip.ParseAddr(client)
	if err != nil {
		return client
	}
	address = address.Unmap().WithZone("")
	bits := 48
	if address.Is4() {
		bits = 24
	}
	prefix, _ := address.Prefix(bits)
	return prefix.String()
}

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
	for _, at := range view {
		r := log.At(int(at))
		var group *Group
		switch by {
		case "client":
			group = g.text(r.Client, nil)
		case "network":
			group = g.text(r.Client, Network)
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
			if int(r.Status) < len(statuses) && statuses[r.Status] != 0 {
				group = &g.groups[statuses[r.Status]-1]
				break
			}
			n := g.named(strconv.Itoa(int(r.Status)))
			if int(r.Status) < len(statuses) {
				statuses[r.Status] = n
			}
			group = &g.groups[n-1]
		}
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

// Literal turns a value into a wildcard pattern that only matches itself.
func Literal(value string) string {
	var b strings.Builder
	for _, c := range value {
		if c == '*' || c == '?' || c == '[' {
			b.WriteString("[" + string(c) + "]")
		} else {
			b.WriteRune(c)
		}
	}
	return b.String()
}

// Term is the filter word for one value of a field, already quoted; "" when there's none (an empty agent, or a
// client that isn't an address).
func Term(by, value string) string {
	var word string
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
		word = "ua:~(?-i)^" + regexp.QuoteMeta(value) + "$" // this agent, not the same in another case
	default:
		if len(value) != 3 {
			return ""
		}
		word = "status:" + value
	}
	return filter.Quote(word)
}
