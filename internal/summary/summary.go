// Package summary tells what's going on in a set of requests: requests over time, status classes, and the top hosts,
// clients, paths with 4xx and agents. It also groups requests by one field.
package summary

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/infrahackers/tlog/internal/logs"
	"github.com/infrahackers/tlog/internal/pairs"
)

// Buckets are the sizes for the requests over time; the smallest that gives at most MaxBuckets is used, and for
// more than MaxBuckets days as many whole days as it takes.
var Buckets = []time.Duration{
	time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour, 3 * time.Hour, 6 * time.Hour, 24 * time.Hour,
}

const day = 24 * time.Hour

const (
	MaxBuckets = 96
	// A client that looks like a scanner: this many requests at least, and almost all of them 4xx or without a
	// route.
	ScannerRequests = 20
	ScannerShare    = 0.9
)

// Classes are the status classes, in the order they're shown.
var Classes = []string{"2xx", "3xx", "4xx", "5xx", "other"}

// Class is the status class of a status: 2xx and so on, or "other".
func Class(status int) string {
	if status >= 100 && status <= 599 {
		return fmt.Sprintf("%dxx", status/100)
	}
	return "other"
}

// Count is a value and how often it was seen.
type Count struct {
	Value string
	N     int
}

// Client is one of the busiest clients.
type Client struct {
	Client   string
	Requests int
	Errors   int // 4xx
	NoRoute  int
	Home     bool
}

// Scanner reports whether a client looks like a scanner.
func (c Client) Scanner() bool {
	if c.Home || c.Requests < ScannerRequests {
		return false
	}
	return float64(max(c.Errors, c.NoRoute)) >= ScannerShare*float64(c.Requests)
}

// ErrorPath is one of the paths with the most 4xx.
type ErrorPath struct {
	Path    string
	N       int
	Clients int
}

// Summary of a set of requests.
type Summary struct {
	Total       int
	First, Last time.Time
	Bucket      time.Duration
	Timeline    []int
	Errors      [2][]int // the 4xx and the 5xx of the timeline: as many as Timeline has
	Statuses    map[string]int
	NoRoute     int
	Hosts       []Count  // "" for requests without a host
	HostClasses [][4]int // of each of Hosts: its 2xx, 3xx, 4xx and 5xx
	Clients     []Client
	ErrorPaths  []ErrorPath
	Agents      []Count
	Countries   []Count // by code, "" for requests of clients without a country; nil without a country database
}

// classes are the names of the status classes as they're counted: Classes, and 1xx, which isn't shown.
var classes = [...]string{"2xx", "3xx", "4xx", "5xx", "other", "1xx"}

const errors = 2 // 4xx in classes

// class is the place of a status in classes.
func class(status uint16) int {
	switch {
	case status >= 200 && status <= 599:
		return int(status/100) - 2
	case status >= 100 && status < 200:
		return 5
	}
	return 4
}

// Add counts one more request in the totals (statuses and no route), as when following.
func (s *Summary) Add(r *logs.Request) { s.count(r, 1) }

// Remove takes a request out of the totals again.
func (s *Summary) Remove(r *logs.Request) { s.count(r, -1) }

func (s *Summary) count(r *logs.Request, n int) {
	s.Total += n
	s.Statuses[classes[class(r.Status)]] += n
	if r.NoRoute() {
		s.NoRoute += n
	}
}

// ranked is a text, by its number, and how often it was seen.
type ranked struct{ id, n uint32 }

// most gives the n texts that were counted most; equal counts by their text. counts has a place for each number.
func most(counts []uint32, table *logs.Table, n int) []ranked {
	if n <= 0 {
		return nil
	}
	best := make([]ranked, 0, n+1)
	order := func(a, b ranked) int {
		return cmp.Or(cmp.Compare(b.n, a.n), cmp.Compare(table.Text(a.id), table.Text(b.id)))
	}
	for id, count := range counts {
		if count == 0 {
			continue
		}
		r := ranked{uint32(id), count}
		if len(best) == n && order(r, best[n-1]) >= 0 {
			continue
		}
		at, _ := slices.BinarySearchFunc(best, r, order)
		best = slices.Insert(best, at, r)
		best = best[:min(len(best), n)]
	}
	return best
}

// Make sums up requests of a log: view has their places, oldest first. isHome tells the home addresses; top is
// how many of each list.
//
// It counts per different text, in lists with a place for each of the log's texts, so it takes as long for a
// million requests of a hundred clients as for those of a hundred thousand.
func Make(log *logs.Log, view []uint32, isHome func(string) bool, top int) Summary {
	t := newTally()
	t.room(log.Strings.Len())
	for _, at := range view {
		t.add(log.At(int(at)))
	}
	var countryOf func(uint32) uint32
	if log.Countries() {
		countryOf = log.CountryOf
	}
	return t.summary(log.Strings, countryOf, isHome, top)
}

// tally counts requests for a summary, in whatever order they come: those of a view (Make), and those that are
// read (Counter).
type tally struct {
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
	// pairs has a path and a client for each 4xx: how many clients got a 4xx on a path.
	pairs pairs.Set
}

type clientCounts struct{ requests, errors, noRoute uint32 }

func newTally() *tally {
	return &tally{minutes: map[int64]*[3]int{}, minute: math.MinInt64}
}

// room makes room for a log's texts: size is its Table's Len.
func (t *tally) room(size int) {
	if len(t.hosts) >= size {
		return
	}
	for _, list := range []*[]uint32{&t.hosts, &t.agents, &t.errorPaths, &t.hostAt} {
		*list = append(*list, make([]uint32, size-len(*list))...)
	}
	t.clients = append(t.clients, make([]clientCounts, size-len(t.clients))...)
}

// add counts a request.
func (t *tally) add(r *logs.Request) {
	when := r.Time()
	if t.n == 0 {
		t.first, t.last = when, when
	}
	t.n++
	t.first, t.last = min(t.first, when), max(t.last, when)
	if minute := when - when%int64(time.Minute); minute != t.minute {
		t.minute, t.inMinute = minute, t.minutes[minute]
		if t.inMinute == nil {
			t.inMinute = new([3]int)
			t.minutes[minute] = t.inMinute
		}
	}
	class := class(r.Status)
	t.inMinute[0]++
	if class == errors || class == errors+1 {
		t.inMinute[1+class-errors]++
	}
	t.statuses[class]++
	t.hosts[r.Host]++
	if class < 4 {
		at := t.hostAt[r.Host]
		if at == 0 {
			t.hostClasses = append(t.hostClasses, [4]int{})
			at = uint32(len(t.hostClasses))
			t.hostAt[r.Host] = at
		}
		t.hostClasses[at-1][class]++
	}
	t.agents[r.Agent]++
	cl := &t.clients[r.Client]
	cl.requests++
	if class == errors {
		cl.errors++
		t.errorPaths[r.Path]++
		t.pairs.Add(r.Path, r.Client)
	}
	if r.NoRoute() {
		cl.noRoute++
		t.noRoute++
	}
}

// summary sums up what was counted: table has the texts, countryOf gives the number of the country of a client
// (nil without countries), isHome tells the home addresses, top is how many of each list.
func (t *tally) summary(table *logs.Table, countryOf func(client uint32) uint32, isHome func(string) bool, top int) Summary {
	s := Summary{Total: t.n, Bucket: time.Hour, Statuses: map[string]int{}}
	for _, class := range Classes {
		s.Statuses[class] = 0
	}
	if t.n == 0 {
		return s
	}
	first, last := t.first, t.last
	s.First, s.Last = time.Unix(0, first), time.Unix(0, last)
	s.Bucket = bucketFor(time.Duration(last - first))
	bucket := int64(s.Bucket)
	start := first - first%bucket
	s.Timeline = make([]int, (last-start)/bucket+1)
	s.Errors = [2][]int{make([]int, len(s.Timeline)), make([]int, len(s.Timeline))}
	for minute, n := range t.minutes {
		// A bucket is whole minutes from the start, so a minute is in one bucket.
		at := (minute - start) / bucket
		s.Timeline[at] += n[0]
		s.Errors[0][at] += n[1]
		s.Errors[1][at] += n[2]
	}
	for i, n := range t.statuses {
		if n > 0 {
			s.Statuses[classes[i]] = n
		}
	}
	s.NoRoute = t.noRoute
	for _, h := range most(t.hosts, table, min(top, math.MaxUint16)) {
		s.Hosts = append(s.Hosts, Count{table.Text(h.id), int(h.n)})
		var classes [4]int
		if at := t.hostAt[h.id]; at != 0 {
			classes = t.hostClasses[at-1]
		}
		s.HostClasses = append(s.HostClasses, classes)
	}
	if s.HostClasses == nil {
		s.HostClasses = [][4]int{}
	}
	for _, a := range most(t.agents, table, top) {
		s.Agents = append(s.Agents, Count{table.Text(a.id), int(a.n)})
	}
	requests := make([]uint32, len(t.clients))
	for id := range t.clients {
		requests[id] = t.clients[id].requests
	}
	if countryOf != nil {
		// The countries are found first: their codes can be new texts.
		for id, n := range requests {
			if n > 0 {
				countryOf(uint32(id))
			}
		}
		countries := make([]uint32, table.Len())
		for id, n := range requests {
			if n > 0 {
				countries[countryOf(uint32(id))] += n
			}
		}
		s.Countries = []Count{}
		for _, country := range most(countries, table, top) {
			s.Countries = append(s.Countries, Count{table.Text(country.id), int(country.n)})
		}
	}
	for _, cl := range most(requests, table, top) {
		n, client := t.clients[cl.id], table.Text(cl.id)
		s.Clients = append(s.Clients, Client{client, int(n.requests), int(n.errors), int(n.noRoute), isHome(client)})
	}
	for _, p := range most(t.errorPaths, table, top) {
		s.ErrorPaths = append(s.ErrorPaths, ErrorPath{table.Text(p.id), int(p.n), t.pairs.Count(p.id)})
	}
	return s
}

// bucketFor is the size of the buckets for requests over a span of time: the smallest of Buckets that gives at
// most MaxBuckets, and for more than MaxBuckets days as many whole days as it takes.
func bucketFor(span time.Duration) time.Duration {
	span = max(span, time.Second)
	for _, size := range Buckets {
		if span/size <= MaxBuckets {
			return size
		}
	}
	return (span/(MaxBuckets*day) + 1) * day
}

// BucketName names a bucket size: 5 min, 3 h, day, 4 days.
func BucketName(d time.Duration) string {
	switch {
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d.Minutes()))
	case d < day:
		return fmt.Sprintf("%d h", int(d.Hours()))
	case d > day:
		return fmt.Sprintf("%d days", int(d/day))
	}
	return "day"
}
