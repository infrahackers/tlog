package summary

import (
	"cmp"
	"math/rand/v2"
	"reflect"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/infrahackers/tlog/internal/logs"
	"github.com/infrahackers/tlog/internal/sample"
)

// made is a log of made-up requests of both kinds, with what its requests are written out.
func made(t *testing.T) (*logs.Log, []logs.Record) {
	rng := rand.New(rand.NewPCG(7, 7))
	day := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	var records []logs.Record
	for _, line := range append(sample.DayOf(day, 3000, rng, sample.Line), sample.DayOf(day, 1000, rng, sample.NginxLine)...) {
		record, ok := logs.Parse([]byte(line))
		if !ok {
			t.Fatalf("not a request: %s", line)
		}
		if rng.IntN(50) == 0 {
			record.Status = []int{0, 99, 101, 600, 999}[rng.IntN(5)]
		}
		records = append(records, record)
	}
	log := logs.Of(records...)
	records = records[:0]
	for i := range log.Len() {
		records = append(records, log.Record(log.At(i)))
	}
	return log, records
}

// top gives the values counted most, at most n; equal counts by value.
func top(counts map[string]int, n int) []Count {
	out := make([]Count, 0, len(counts))
	for value, count := range counts {
		out = append(out, Count{value, count})
	}
	slices.SortFunc(out, func(a, b Count) int { return cmp.Or(cmp.Compare(b.N, a.N), cmp.Compare(a.Value, b.Value)) })
	return out[:min(n, len(out))]
}

// plain sums requests up in the plainest way: a count for each text.
func plain(requests []logs.Record, isHome func(string) bool, n int) Summary {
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
	start := first - first%int64(s.Bucket)
	s.Timeline = make([]int, (last-start)/int64(s.Bucket)+1)
	s.Errors = [2][]int{make([]int, len(s.Timeline)), make([]int, len(s.Timeline))}
	hostClasses := map[string][4]int{}
	hosts, agents, clients, errors, noRoute, paths := map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{},
		map[string]int{}, map[string]int{}
	pathClients := map[string]map[string]bool{}
	for _, r := range requests {
		s.Timeline[(r.Time-start)/int64(s.Bucket)]++
		class := Class(r.Status)
		s.Statuses[class]++
		hosts[r.Host]++
		if i := slices.Index([]string{"2xx", "3xx", "4xx", "5xx"}, class); i >= 0 {
			classes := hostClasses[r.Host]
			classes[i]++
			hostClasses[r.Host] = classes
			if i >= 2 {
				s.Errors[i-2][(r.Time-start)/int64(s.Bucket)]++
			}
		}
		agents[r.Agent]++
		clients[r.Client]++
		if class == "4xx" {
			errors[r.Client]++
			paths[r.Path]++
			if pathClients[r.Path] == nil {
				pathClients[r.Path] = map[string]bool{}
			}
			pathClients[r.Path][r.Client] = true
		}
		if r.NoRoute() {
			noRoute[r.Client]++
			s.NoRoute++
		}
	}
	s.Hosts, s.Agents = top(hosts, n), top(agents, n)
	s.HostClasses = make([][4]int, len(s.Hosts))
	for i, h := range s.Hosts {
		s.HostClasses[i] = hostClasses[h.Value]
	}
	for _, c := range top(clients, n) {
		s.Clients = append(s.Clients, Client{c.Value, c.N, errors[c.Value], noRoute[c.Value], isHome(c.Value)})
	}
	for _, p := range top(paths, n) {
		s.ErrorPaths = append(s.ErrorPaths, ErrorPath{p.Value, p.N, len(pathClients[p.Value])})
	}
	return s
}

// plainGroups groups requests in the plainest way.
func plainGroups(requests []logs.Record, by string, limit int) ([]Group, int) {
	groups := map[string]*Group{}
	hosts := map[string]map[string]bool{}
	for _, r := range requests {
		value := map[string]string{"client": r.Client, "network": Network(r.Client), "host": r.Host, "path": r.Path,
			"route": r.Router, "agent": r.Agent, "status": strconv.Itoa(r.Status), "method": r.Method,
			"referrer": r.Referrer}[by]
		if by == "route" && r.Kind != logs.Traefik {
			value = NoRouter
		}
		g := groups[value]
		if g == nil {
			g = &Group{Value: value, First: r.Time, Last: r.Time}
			groups[value], hosts[value] = g, map[string]bool{}
		}
		g.Requests++
		if r.Status >= 200 && r.Status < 600 {
			g.Statuses[r.Status/100-2]++
		}
		hosts[value][r.Host] = true
		g.Hosts = len(hosts[value])
		g.First, g.Last = min(g.First, r.Time), max(g.Last, r.Time)
	}
	out := make([]Group, 0, len(groups))
	for _, g := range groups {
		out = append(out, *g)
	}
	slices.SortFunc(out, func(a, b Group) int {
		return cmp.Or(cmp.Compare(b.Requests, a.Requests), cmp.Compare(a.Value, b.Value))
	})
	return out[:min(limit, len(out))], len(out)
}

// The summary and the groups, which count per different text, are what counting per request gives: for all
// requests, and for any part of them.
func TestAsCountedPlainly(t *testing.T) {
	log, records := made(t)
	rng := rand.New(rand.NewPCG(9, 9))
	isHome := func(client string) bool { return client == sample.Home }
	for round := range 12 {
		var view []uint32
		var part []logs.Record
		for i, record := range records {
			if round == 0 || rng.IntN(round*round) == 0 {
				view, part = append(view, uint32(i)), append(part, record)
			}
		}
		for _, n := range []int{10, 3, 1} {
			if got, want := Make(log, view, isHome, n), plain(part, isHome, n); !reflect.DeepEqual(got, want) {
				t.Fatalf("round %d, the %d most: the summary of %d requests is\n%+v\ncounted plainly it's\n%+v", round, n, len(view), got, want)
			}
		}
		for _, by := range append(slices.Clone(Fields), "method", "referrer") {
			for _, limit := range []int{GroupLimit, 5, 1, 0} {
				got, count := GroupBy(log, view, by, limit)
				want, wantCount := plainGroups(part, by, limit)
				if count != wantCount || !reflect.DeepEqual(got, want) {
					t.Fatalf("round %d, by %s, limit %d: %d groups of %d, plainly %d of %d", round, by, limit, len(got), count,
						len(want), wantCount)
				}
				// CountBy gives the same groups, with only their requests.
				for i := range want {
					want[i] = Group{Value: want[i].Value, Requests: want[i].Requests}
				}
				if got, count := CountBy(log, view, by, limit); count != wantCount || !slices.Equal(got, want) {
					t.Fatalf("round %d, by %s, limit %d: counted only %d groups of %d, plainly %d of %d", round, by, limit,
						len(got), count, len(want), wantCount)
				}
			}
		}
	}
}
