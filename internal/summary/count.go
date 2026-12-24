package summary

import (
	"math"
	"slices"
	"sync"
	"time"

	"github.com/infrahackers/tlog/internal/logs"
)

// Counter counts requests as a log is read (logs.Options.Count), for a summary or for the groups of one field, so
// that the log doesn't have to keep them: what it takes grows with the number of different texts, not with the
// number of requests. It gives the same as Make and GroupBy would of all the requests that were read, in
// whatever order they come.
type Counter struct {
	mu  sync.Mutex
	log *logs.Log
	by  string // the field to group by; "" for a summary

	// For a summary.
	n           int
	first, last int64
	minutes     map[int64]*[3]int // by the start of each minute: the requests, the 4xx and the 5xx
	minute      int64             // the last minute that was counted, and its counts
	inMinute    *[3]int
	statuses    [len(classes)]int
	noRoute     int
	hosts       []uint32 // by a text's number
	agents      []uint32
	errorPaths  []uint32
	clients     []clientCounts
	hostAt      []uint32 // for a host's number, its place in hostClasses, from 1
	hostClasses [][4]int
	// pairs has a path and a client (path<<32 | client) for each 4xx: how many clients got a 4xx on a path. It's
	// sorted and made unique each time it has doubled, so it takes about as much as there are different pairs.
	pairs  []uint64
	unique int

	// For groups.
	grouper  *grouper
	field    string
	network  func(string) string
	country  func(string) string
	statusOf [600]uint32
}

type clientCounts struct{ requests, errors, noRoute uint32 }

// CountSummary is a Counter for Make.
func CountSummary() *Counter {
	return &Counter{minutes: map[int64]*[3]int{}, minute: math.MinInt64}
}

// CountGroups is a Counter for GroupBy, by a field that ParseField takes. country gives the code of a client's
// country, as the log is read with; for the field country only.
func CountGroups(by string, country func(client string) string) *Counter {
	c := &Counter{by: by, field: by, network: Network, country: country}
	if field, bits4, bits6, ok := ParseField(by); ok && field == "network" {
		c.field = field
		if bits4 != Widths[0][0] || bits6 != Widths[0][1] {
			c.network = func(client string) string { return NetworkOf(client, bits4, bits6) }
		}
	}
	return c
}

// Count is for logs.Options.Count.
func (c *Counter) Count(log *logs.Log, requests []logs.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.log = log
	if c.by != "" {
		c.group(log, requests)
		return
	}
	size := log.Strings.Len()
	if len(c.hosts) < size {
		// With room to spare: the table grows while it's read.
		size += size / 4
		for _, list := range []*[]uint32{&c.hosts, &c.agents, &c.errorPaths, &c.hostAt} {
			*list = append(*list, make([]uint32, size-len(*list))...)
		}
		c.clients = append(c.clients, make([]clientCounts, size-len(c.clients))...)
	}
	for i := range requests {
		r := &requests[i]
		when := r.Time()
		if c.n == 0 {
			c.first, c.last = when, when
		}
		c.n++
		c.first, c.last = min(c.first, when), max(c.last, when)
		if minute := when - when%int64(time.Minute); minute != c.minute {
			c.minute, c.inMinute = minute, c.minutes[minute]
			if c.inMinute == nil {
				c.inMinute = new([3]int)
				c.minutes[minute] = c.inMinute
			}
		}
		class := class(r.Status)
		c.inMinute[0]++
		if class == errors || class == errors+1 {
			c.inMinute[1+class-errors]++
		}
		c.statuses[class]++
		c.hosts[r.Host]++
		if class < 4 {
			at := c.hostAt[r.Host]
			if at == 0 {
				c.hostClasses = append(c.hostClasses, [4]int{})
				at = uint32(len(c.hostClasses))
				c.hostAt[r.Host] = at
			}
			c.hostClasses[at-1][class]++
		}
		c.agents[r.Agent]++
		cl := &c.clients[r.Client]
		cl.requests++
		if class == errors {
			cl.errors++
			c.errorPaths[r.Path]++
			c.pairs = append(c.pairs, uint64(r.Path)<<32|uint64(r.Client))
		}
		if r.NoRoute() {
			cl.noRoute++
			c.noRoute++
		}
	}
	if len(c.pairs) >= 2*max(c.unique, 1<<16) {
		c.compact()
	}
}

// compact sorts the pairs and leaves each once.
func (c *Counter) compact() {
	slices.Sort(c.pairs)
	c.pairs = slices.Compact(c.pairs)
	c.unique = len(c.pairs)
}

// Summary sums up what was counted, as Make does: isHome tells the home addresses, top is how many of each list.
// log is the log that was read: it has the texts.
func (c *Counter) Summary(log *logs.Log, isHome func(string) bool, top int) Summary {
	s := Summary{Total: c.n, Bucket: time.Hour, Statuses: map[string]int{}}
	for _, class := range Classes {
		s.Statuses[class] = 0
	}
	if c.n == 0 {
		return s
	}
	first, last := c.first, c.last
	s.First, s.Last = time.Unix(0, first), time.Unix(0, last)
	span := max(time.Duration(last-first), time.Second)
	s.Bucket = (span/(MaxBuckets*day) + 1) * day
	for _, size := range Buckets {
		if span/size <= MaxBuckets {
			s.Bucket = size
			break
		}
	}
	bucket := int64(s.Bucket)
	start := first - first%bucket
	s.Timeline = make([]int, (last-start)/bucket+1)
	s.Errors = [2][]int{make([]int, len(s.Timeline)), make([]int, len(s.Timeline))}
	for minute, n := range c.minutes {
		// A bucket is whole minutes from the start, so a minute is in one bucket.
		at := (minute - start) / bucket
		s.Timeline[at] += n[0]
		s.Errors[0][at] += n[1]
		s.Errors[1][at] += n[2]
	}
	for i, n := range c.statuses {
		if n > 0 {
			s.Statuses[classes[i]] = n
		}
	}
	s.NoRoute = c.noRoute
	table := log.Strings
	for _, h := range most(c.hosts, table, min(top, math.MaxUint16)) {
		s.Hosts = append(s.Hosts, Count{table.Text(h.id), int(h.n)})
		var classes [4]int
		if at := c.hostAt[h.id]; at != 0 {
			classes = c.hostClasses[at-1]
		}
		s.HostClasses = append(s.HostClasses, classes)
	}
	if s.HostClasses == nil {
		s.HostClasses = [][4]int{}
	}
	for _, a := range most(c.agents, table, top) {
		s.Agents = append(s.Agents, Count{table.Text(a.id), int(a.n)})
	}
	requests := make([]uint32, len(c.clients))
	for id := range c.clients {
		requests[id] = c.clients[id].requests
	}
	if log.Countries() {
		// The countries are found first: their codes can be new texts.
		for id, n := range requests {
			if n > 0 {
				log.Place(uint32(id))
			}
		}
		countries := make([]uint32, table.Len())
		for id, n := range requests {
			if n > 0 {
				countries[log.Place(uint32(id))] += n
			}
		}
		s.Countries = []Count{}
		for _, country := range most(countries, table, top) {
			s.Countries = append(s.Countries, Count{table.Text(country.id), int(country.n)})
		}
	}
	for _, cl := range most(requests, table, top) {
		n, client := c.clients[cl.id], table.Text(cl.id)
		s.Clients = append(s.Clients, Client{client, int(n.requests), int(n.errors), int(n.noRoute), isHome(client)})
	}
	paths := most(c.errorPaths, table, top)
	if len(paths) > 0 {
		c.compact()
		for _, p := range paths {
			from, _ := slices.BinarySearch(c.pairs, uint64(p.id)<<32)
			to, _ := slices.BinarySearch(c.pairs, uint64(p.id+1)<<32)
			s.ErrorPaths = append(s.ErrorPaths, ErrorPath{table.Text(p.id), int(p.n), to - from})
		}
	}
	return s
}

// group counts requests in their groups, as GroupBy does.
func (c *Counter) group(log *logs.Log, requests []logs.Request) {
	if c.grouper == nil {
		c.grouper = &grouper{log: log, byName: map[string]uint32{}}
	}
	g := c.grouper
	if size := log.Strings.Len(); len(g.byText) < size {
		g.byText = append(g.byText, make([]uint32, size+size/4-len(g.byText))...)
	}
	for i := range requests {
		r := &requests[i]
		var group *Group
		switch c.field {
		case "client":
			group = g.text(r.Client, nil)
		case "network":
			group = g.text(r.Client, c.network)
		case "country":
			group = g.text(r.Client, c.country)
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
		case "method":
			group = g.text(log.Method(r), nil)
		case "referrer":
			group = g.text(r.Referrer, nil)
		default:
			group = g.status(r.Status, &c.statusOf)
		}
		group.add(r)
	}
}

// Groups gives the groups, as GroupBy does: the most requests first, at most limit, and how many there are.
func (c *Counter) Groups(limit int) ([]Group, int) {
	if c.grouper == nil {
		return []Group{}, 0
	}
	return c.grouper.best(limit)
}
