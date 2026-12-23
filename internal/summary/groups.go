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
var Fields = []string{"client", "network", "host", "path", "route", "agent", "status"}

// FieldNames are what the fields are called on screen.
var FieldNames = map[string]string{
	"client":  "client",
	"network": "client network (/24, IPv6 /48)",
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
	hosts       map[string]struct{}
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

func key(by string) func(*logs.Request) string {
	switch by {
	case "client", "network":
		return func(r *logs.Request) string { return r.Client }
	case "host":
		return func(r *logs.Request) string { return r.Host }
	case "path":
		return func(r *logs.Request) string { return r.Path }
	case "route":
		return func(r *logs.Request) string {
			if r.Kind != logs.Traefik {
				return NoRouter
			}
			return r.Router
		}
	case "agent":
		return func(r *logs.Request) string { return r.Agent }
	}
	return func(r *logs.Request) string { return strconv.Itoa(r.Status) }
}

// GroupBy groups the requests by a field: the groups with the most requests first, at most limit, and how many
// groups there are in all.
func GroupBy(requests []*logs.Request, by string, limit int) ([]Group, int) {
	value := key(by)
	networks := map[string]string{}
	groups := map[string]*Group{}
	for _, r := range requests {
		v := value(r)
		if by == "network" {
			n, ok := networks[v]
			if !ok {
				n = Network(v)
				networks[v] = n
			}
			v = n
		}
		g := groups[v]
		if g == nil {
			g = &Group{Value: v, First: r.Time, Last: r.Time, hosts: map[string]struct{}{}}
			groups[v] = g
		}
		g.Requests++
		if r.Status >= 200 && r.Status < 600 {
			g.Statuses[r.Status/100-2]++
		}
		g.hosts[r.Host] = struct{}{}
		g.First = min(g.First, r.Time)
		g.Last = max(g.Last, r.Time)
	}
	out := make([]Group, 0, len(groups))
	for _, g := range groups {
		g.Hosts = len(g.hosts)
		g.hosts = nil
		out = append(out, *g)
	}
	slices.SortFunc(out, func(a, b Group) int {
		return cmp.Or(cmp.Compare(b.Requests, a.Requests), cmp.Compare(a.Value, b.Value))
	})
	return out[:min(limit, len(out))], len(out)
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
