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
	s := Summary{Total: len(view), Bucket: time.Hour, Statuses: map[string]int{}}
	for _, class := range Classes {
		s.Statuses[class] = 0
	}
	if len(view) == 0 {
		return s
	}
	first, last := log.At(int(view[0])).Time(), log.At(int(view[len(view)-1])).Time()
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

	table := log.Strings
	size := table.Len()
	hosts, agents, errorPaths := make([]uint32, size), make([]uint32, size), make([]uint32, size)
	type counts struct{ requests, errors, noRoute uint32 }
	clients := make([]counts, size)
	var statuses [len(classes)]int
	for _, at := range view {
		r := log.At(int(at))
		at := (r.Time() - start) / bucket
		s.Timeline[at]++
		class := class(r.Status)
		statuses[class]++
		if class == errors || class == errors+1 {
			s.Errors[class-errors][at]++
		}
		hosts[r.Host]++
		agents[r.Agent]++
		c := &clients[r.Client]
		c.requests++
		if class == errors {
			c.errors++
			errorPaths[r.Path]++
		}
		if r.NoRoute() {
			c.noRoute++
			s.NoRoute++
		}
	}
	for i, n := range statuses {
		if n > 0 {
			s.Statuses[classes[i]] = n
		}
	}
	// The classes of these few hosts are counted in a second round over the requests: two bytes for each text to
	// tell which host is which, where counting every host's classes in the first round would take sixteen.
	which := make([]uint16, size)
	for i, h := range most(hosts, table, min(top, math.MaxUint16)) {
		s.Hosts = append(s.Hosts, Count{table.Text(h.id), int(h.n)})
		which[h.id] = uint16(i + 1)
	}
	s.HostClasses = make([][4]int, len(s.Hosts))
	for _, at := range view {
		r := log.At(int(at))
		if i, class := which[r.Host], class(r.Status); i != 0 && class < 4 {
			s.HostClasses[i-1][class]++
		}
	}
	for _, a := range most(agents, table, top) {
		s.Agents = append(s.Agents, Count{table.Text(a.id), int(a.n)})
	}
	requests := make([]uint32, size)
	for id := range clients {
		requests[id] = clients[id].requests
	}
	if log.Countries() {
		// A client has one country, so the countries are counted from the clients.
		countries := hosts // from here on
		clear(countries)
		for id, n := range requests {
			if n > 0 {
				countries[log.CountryOf(uint32(id))] += n
			}
		}
		s.Countries = []Count{}
		for _, c := range most(countries, table, top) {
			s.Countries = append(s.Countries, Count{table.Text(c.id), int(c.n)})
		}
	}
	for _, c := range most(requests, table, top) {
		n, client := clients[c.id], table.Text(c.id)
		s.Clients = append(s.Clients, Client{client, int(n.requests), int(n.errors), int(n.noRoute), isHome(client)})
	}
	// How many clients got a 4xx on a path: only for the paths that are shown, so in a second round.
	paths := most(errorPaths, table, top)
	seen := make([]map[uint32]struct{}, len(paths))
	shown := errorPaths // from here on: which of paths a path is, counted from 1
	clear(shown)
	for i, p := range paths {
		seen[i], shown[p.id] = map[uint32]struct{}{}, uint32(i+1)
	}
	if len(paths) > 0 {
		for _, at := range view {
			if r := log.At(int(at)); shown[r.Path] != 0 && class(r.Status) == errors {
				seen[shown[r.Path]-1][r.Client] = struct{}{}
			}
		}
	}
	for i, p := range paths {
		s.ErrorPaths = append(s.ErrorPaths, ErrorPath{table.Text(p.id), int(p.n), len(seen[i])})
	}
	return s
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
