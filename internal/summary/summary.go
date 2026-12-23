// Package summary tells what's going on in a set of requests: requests over time, status classes, and the top hosts,
// clients, paths with 4xx and agents. It also groups requests by one field.
package summary

import (
	"cmp"
	"fmt"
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
	Statuses    map[string]int
	NoRoute     int
	Hosts       []Count // "" for requests without a host
	Clients     []Client
	ErrorPaths  []ErrorPath
	Agents      []Count
}

// Add counts one more request in the totals (statuses and no route), as when following.
func (s *Summary) Add(r *logs.Request) {
	s.Total++
	s.Statuses[Class(r.Status)]++
	if r.NoRoute() {
		s.NoRoute++
	}
}

// Make sums up requests, oldest first. isHome tells the home addresses; top is how many of each list.
func Make(requests []*logs.Request, isHome func(string) bool, top int) Summary {
	s := Summary{Total: len(requests), Bucket: time.Hour, Statuses: map[string]int{}}
	for _, class := range Classes {
		s.Statuses[class] = 0
	}
	if len(requests) == 0 {
		return s
	}
	first, last := requests[0].Time, requests[len(requests)-1].Time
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

	hosts := map[string]int{}
	agents := map[string]int{}
	type counts struct{ requests, errors, noRoute int }
	clients := map[string]*counts{}
	errorPaths := map[string]int{}
	errorClients := map[string]map[string]struct{}{}
	for _, r := range requests {
		s.Timeline[(r.Time-start)/bucket]++
		class := Class(r.Status)
		s.Statuses[class]++
		hosts[r.Host]++
		agents[r.Agent]++
		c := clients[r.Client]
		if c == nil {
			c = &counts{}
			clients[r.Client] = c
		}
		c.requests++
		if class == "4xx" {
			c.errors++
			errorPaths[r.Path]++
			seen := errorClients[r.Path]
			if seen == nil {
				seen = map[string]struct{}{}
				errorClients[r.Path] = seen
			}
			seen[r.Client] = struct{}{}
		}
		if r.NoRoute() {
			c.noRoute++
			s.NoRoute++
		}
	}
	s.Hosts = Top(hosts, top)
	s.Agents = Top(agents, top)
	for _, c := range Top(mapCounts(clients, func(c *counts) int { return c.requests }), top) {
		n := clients[c.Value]
		s.Clients = append(s.Clients, Client{c.Value, n.requests, n.errors, n.noRoute, isHome(c.Value)})
	}
	for _, p := range Top(errorPaths, top) {
		s.ErrorPaths = append(s.ErrorPaths, ErrorPath{p.Value, p.N, len(errorClients[p.Value])})
	}
	return s
}

func mapCounts[T any](m map[string]T, n func(T) int) map[string]int {
	out := make(map[string]int, len(m))
	for k, v := range m {
		out[k] = n(v)
	}
	return out
}

// Top gives the values seen most, at most n; equal counts by value.
func Top(counts map[string]int, n int) []Count {
	out := make([]Count, 0, len(counts))
	for value, count := range counts {
		out = append(out, Count{value, count})
	}
	slices.SortFunc(out, func(a, b Count) int {
		return cmp.Or(cmp.Compare(b.N, a.N), cmp.Compare(a.Value, b.Value))
	})
	return out[:min(n, len(out))]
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
