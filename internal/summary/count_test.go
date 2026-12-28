package summary

import (
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/infrahackers/tlog/internal/logs"
	"github.com/infrahackers/tlog/internal/sample"
)

// countIn counts the requests of a view as reading would: in batches, out of order, as several readers hand them.
func countIn(c *Counter, log *logs.Log, view []uint32, rng *rand.Rand) {
	order := append([]uint32(nil), view...)
	rng.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
	for len(order) > 0 {
		n := min(len(order), 1+rng.IntN(300))
		batch := make([]logs.Request, n)
		for i, at := range order[:n] {
			batch[i] = *log.At(int(at))
		}
		c.Count(log, batch)
		order = order[n:]
	}
}

// What's counted while reading is what Make and GroupBy give of the requests that were kept: for all requests,
// for parts of them, with and without countries and providers.
func TestCountedAsMade(t *testing.T) {
	log, records := made(t)
	// The same log with countries: a client's country by its last digit.
	country := func(client string) string {
		switch {
		case strings.HasSuffix(client, "1"), strings.HasSuffix(client, "4"):
			return "NL"
		case strings.HasSuffix(client, "2"):
			return "DE"
		}
		return ""
	}
	// And a provider by its last digit too.
	asn := func(client string) string {
		switch {
		case strings.HasSuffix(client, "1"), strings.HasSuffix(client, "3"):
			return "AS64496 Example Networks"
		case strings.HasSuffix(client, "4"):
			return "AS64497"
		}
		return ""
	}
	placed := make([]logs.Record, len(records))
	for i, r := range records {
		r.Country, r.ASN = country(r.Client), asn(r.Client)
		placed[i] = r
	}
	rng := rand.New(rand.NewPCG(3, 3))
	isHome := func(client string) bool { return client == sample.Home }
	for _, log := range []*logs.Log{log, logs.Of(placed...)} {
		for round := range 8 {
			var view []uint32
			for i := range records {
				if round == 0 || rng.IntN(round*round) == 0 {
					view = append(view, uint32(i))
				}
			}
			if round == 7 {
				view = nil
			}
			c := CountSummary()
			countIn(c, log, view, rng)
			for _, n := range []int{10, 3} {
				if got, want := c.Summary(log, isHome, n), Make(log, view, isHome, n); !reflect.DeepEqual(got, want) {
					t.Fatalf("round %d, the %d most of %d requests: counted\n%+v\nmade\n%+v", round, n, len(view), got, want)
				}
			}
			fields := append(Fields, "network/16", "network/8", "network/16,40", "method", "referrer")
			for _, by := range fields {
				if by == "country" && !log.Countries() || by == "asn" && !log.Providers() {
					continue
				}
				lookup := country
				if by == "asn" {
					lookup = asn
				}
				c := CountGroups(by, lookup)
				countIn(c, log, view, rng)
				for _, limit := range []int{100, 5, 1} {
					got, count := c.Groups(limit)
					want, wantCount := GroupBy(log, view, by, limit)
					if count != wantCount || !reflect.DeepEqual(got, want) {
						t.Fatalf("round %d, by %s, limit %d: counted %d groups of %d\n%+v\nmade %d of %d\n%+v", round, by, limit,
							len(got), count, got, len(want), wantCount, want)
					}
				}
			}
		}
	}
}

// A timeline over more than the days of MaxBuckets has buckets of several days, which counting by the minute
// fills as well.
func TestCountedLongTimeline(t *testing.T) {
	var records []logs.Record
	start := time.Date(2026, 3, 1, 13, 37, 0, 0, time.UTC)
	for i := range 400 {
		records = append(records, logs.Record{Time: start.Add(time.Duration(i)*13*time.Hour).UnixNano() + int64(i),
			Client: "192.0.2.1", Host: "www.example.org", Path: "/", Status: 200 + i%4*100, Kind: logs.Traefik, Router: "web1"})
	}
	log := logs.Of(records...)
	view := make([]uint32, log.Len())
	for i := range view {
		view[i] = uint32(i)
	}
	c := CountSummary()
	countIn(c, log, view, rand.New(rand.NewPCG(1, 1)))
	got, want := c.Summary(log, func(string) bool { return false }, 10), Make(log, view, func(string) bool { return false }, 10)
	if !reflect.DeepEqual(got, want) || want.Bucket <= 24*time.Hour {
		t.Errorf("counted\n%+v\nmade\n%+v", got, want)
	}
}
