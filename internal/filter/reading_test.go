package filter

import (
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/infrahackers/tlog/internal/logs"
	"github.com/infrahackers/tlog/internal/sample"
)

// writeOut writes all requests of a log out.
func writeOut(log *logs.Log, places []uint32) []logs.Record {
	out := []logs.Record{}
	for _, at := range places {
		out = append(out, log.Record(log.At(int(at))))
	}
	return out
}

func everything(log *logs.Log) []uint32 {
	places := make([]uint32, log.Len())
	for i := range places {
		places[i] = uint32(i)
	}
	return places
}

// A log that's read with a filter has the requests that the filter finds in the whole log, and no others: for
// every kind of word, turned around or not, from Traefik and from nginx, and also for what's followed later.
func TestReadingIsAsFiltering(t *testing.T) {
	t.Parallel()
	// A country for some clients, as a country database would give.
	country := func(client string) string {
		switch {
		case strings.HasSuffix(client, "1") || strings.HasSuffix(client, "a"):
			return "NL"
		case strings.HasSuffix(client, "2"), strings.HasSuffix(client, "7"):
			return "DE"
		}
		return ""
	}
	// And a provider, as an ASN database would.
	asn := func(client string) string {
		switch {
		case strings.HasSuffix(client, "1") || strings.HasSuffix(client, "b"):
			return "AS64496 Example Networks"
		case strings.HasSuffix(client, "3"):
			return "AS64497"
		}
		return ""
	}
	day := now.AddDate(0, 0, -1)
	rng := rand.New(rand.NewPCG(4, 4))
	lines := append(sample.Day(day, 2500, rng), sample.DayOf(day, 1500, rng, sample.NginxLine)...)
	for i := range 300 { // some that the sample doesn't have: slow, without a router, with a referrer
		lines = append(lines, sample.Line(day.Add(-1), fmt.Sprintf("2001:db8:1::%x", i%20), "SHOP.example.org", []string{"", "shop-2"}[i%2],
			[]string{"POST", "get", "PROPFIND"}[i%3], fmt.Sprintf("/Cart/%d?q=%d", i%7, i), 200+i%5*100+i%3, "Bot/1.0 (curl)",
			[]string{"", "https://shop.example.org/", "https://search.example.net/?q=x"}[i%3], rng))
	}
	lines = append(lines, "not a request", `{"another":"JSON"}`)
	later := sample.Day(now, 400, rng)
	path := filepath.Join(t.TempDir(), "access.log")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	inputs := []logs.Input{{Path: path}}

	texts := []string{"", "bot", "-bot", "192.0.2", "shop", "GET", "ua:bot", "ua:~^bot", "-ua:~(?-i)Bot", "ref:shop", "-ref:search",
		"client:192.0.2.0/24", "client:home", "-client:home", "client:home status:4xx", "host:shop.*", "-host:SHOP.*", "path:/cart*",
		"path:/[cC]art*", "-path:/*", "method:get", "-method:p*", "route:none", "-route:none", "route:shop-?", "-route:*1",
		"status:200-302 slow:10ms", "-status:2xx,3xx", "slow:0.5ms", "-slow:20ms", "slow:29s", "country:NL", "-country:NL",
		"country:none,DE status:2xx", "-country:none e", "asn:64496", "-asn:AS64496", "asn:*example*,as64497", "asn:none status:2xx", "status:599", "kind:scanner status:4xx", "since:20h -status:2xx bot",
		"since:30h until:16h -path:/cart get", "until:2020-01-01 status:2xx", "since:2030-01-01 -e", `ua:"Mozilla/5.0 (X11" -ref:~^$`}
	type reading struct {
		filter *Filter
		log    *logs.Log
	}
	var read []reading
	wholes := map[[2]int64]*logs.Log{}
	for _, text := range texts {
		f, err := Parse(text, now, home)
		if err != nil {
			t.Fatalf("%q: %v", text, err)
		}
		// What's read without the words, in the same times: once for each of those.
		whole := wholes[[2]int64{f.Since, f.Until}]
		if whole == nil {
			if whole, err = logs.Read(inputs, nil, logs.Options{Since: f.Since, Until: f.Until, Country: country, ASN: asn}); err != nil {
				t.Fatal(err)
			}
			wholes[[2]int64{f.Since, f.Until}] = whole
		}
		want := writeOut(whole, f.On(whole).All())
		log, err := logs.Read(inputs, nil, logs.Options{
			Since: f.Since, Until: f.Until, Country: country, ASN: asn, Keep: f.Reading(country, asn), Kept: f.ReadingWords(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if got := writeOut(log, everything(log)); !slices.Equal(got, want) {
			t.Errorf("%q: %d requests read, %d match in the whole log", text, len(got), len(want))
		}
		if got := writeOut(log, f.On(log).All()); !slices.Equal(got, want) {
			t.Errorf("%q: the filter leaves %d of what it read, not %d", text, len(got), len(want))
		}
		if log.Routes != whole.Routes || log.Skipped != whole.Skipped {
			t.Errorf("%q: routes %v and %d lines skipped, not %v and %d", text, log.Routes, log.Skipped, whole.Routes, whole.Skipped)
		}
		if words := f.ReadingWords(); log.Kept != words && f.Reading(country, asn) != nil || strings.Contains(words, "since") ||
			strings.Contains(words, "kind:") || (f.Reading(country, asn) == nil) != (words == "") {
			t.Errorf("%q: read with %q, of %q", text, log.Kept, words)
		}
		if len(want) > 0 && len(want) < whole.Len() && log.Strings.Len() >= whole.Strings.Len() {
			t.Errorf("%q: %d texts kept for %d requests, as many as for all %d", text, log.Strings.Len(), len(want), whole.Len())
		}
		read = append(read, reading{f, log})
	}
	// What's added later is read with the same words.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(strings.Join(later, "\n") + "\n")
	f.Close()
	for _, r := range read {
		whole := wholes[[2]int64{r.filter.Since, r.filter.Until}]
		if err := whole.Follow(func(from, before int) {}); err != nil {
			t.Fatal(err)
		}
		want := writeOut(whole, r.filter.On(whole).All())
		if err := r.log.Follow(func(from, before int) {}); err != nil {
			t.Fatal(err)
		}
		if got := writeOut(r.log, everything(r.log)); !slices.Equal(got, want) {
			t.Errorf("%q: %d requests after following, %d match in the whole log", r.filter.Text, len(got), len(want))
		}
	}
}

func TestWithin(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		read, now string
		within    bool
	}{
		{"", "", true}, {"", "status:4xx bot", true}, {"status:4xx", "status:4xx", true}, {"status:4xx", "bot status:4xx -ua:x", true},
		{"status:4xx", "", false}, {"status:4xx", "status:404", false}, {"status:4xx bot", "status:4xx", false},
		{"-ua:bot", "ua:bot", false}, {`ua:"a b"`, `x ua:'a b'`, true}, {"status:4xx", "since:2h kind:scanner", false},
		{"bot", "since:2h kind:scanner bot", true}, {"host:a host:b", "host:b host:a", true},
	} {
		f, err := Parse(c.now, now, home)
		if err != nil {
			t.Fatal(err)
		}
		if got := f.Within(must(Parse(c.read, now, home)).ReadingWords()); got != c.within {
			t.Errorf("%q within %q: %v", c.now, c.read, got)
		}
	}
	if got := must(Parse(`since:2h  Status:4xx kind:"AI crawler" -ua:"a b" until:1h x`, now, home)).ReadingWords(); got != `Status:4xx '-ua:a b' x` {
		t.Errorf("%q", got)
	}
}

// An IPv4 address written as IPv6, in the filter or in the log, is the IPv4 address, also while reading and while
// loading from the cache.
func TestReadingMapped(t *testing.T) {
	t.Parallel()
	day := now.AddDate(0, 0, -1)
	rng := rand.New(rand.NewPCG(5, 5))
	var lines []string
	for i, c := range []string{"203.0.113.7", "::ffff:203.0.113.7", "203.0.113.9", "::ffff:203.0.113.200", "198.51.100.1", "2001:db8::7"} {
		for j := range i + 1 {
			lines = append(lines, sample.Line(day.Add(time.Duration(10*i+j)*time.Second), c, "www.example.org", "web1", "GET", "/", 200,
				"Mozilla/5.0", "", rng))
		}
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cache := logs.NewCache(filepath.Join(dir, "cache"), 0)
	for text, want := range map[string]int{
		"client:203.0.113.7": 3, "client:::ffff:203.0.113.7": 3, "client:::ffff:203.0.113.0/120": 10,
		"client:203.0.113.0/24": 10, "-client:::ffff:203.0.113.7": 18, "-client:::ffff:203.0.113.0/120": 11,
		"client:home": 3, "-client:home": 18,
	} {
		f, err := Parse(text, now, must(ParseNetworks("::ffff:203.0.113.7")))
		if err != nil {
			t.Fatalf("%q: %v", text, err)
		}
		for _, round := range []string{"without the cache", "into the cache", "from the cache"} {
			options := logs.Options{Keep: f.Reading(nil, nil), Kept: f.ReadingWords()}
			if round != "without the cache" {
				options.Cache = cache
			}
			log, err := logs.Read([]logs.Input{{Path: path}}, nil, options)
			if err != nil {
				t.Fatal(err)
			}
			if log.Len() != want || len(f.On(log).All()) != want {
				t.Errorf("%q, %s: %d requests read, %d match, not %d", text, round, log.Len(), len(f.On(log).All()), want)
			}
		}
	}
}
