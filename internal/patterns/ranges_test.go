package patterns

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/infrahackers/tlog/internal/filter"
	"github.com/infrahackers/tlog/internal/logs"
)

// The addresses here are of 198.18.0.0/15, which is set aside for tests: the documentation ranges are a /24 each,
// and these tests need addresses all over a /16. For IPv6 they're of 2001:db8::/32 and 3fff::/20.

// probes is a client that asks for two attack paths: too little to be a scanner by itself.
func probes(seconds int, client string) []logs.Record {
	return []logs.Record{request(seconds, client, "GET", "/.env", 404, browser), request(seconds+1, client, "GET", "/.git/config", 404, browser)}
}

// visits is a client that reads n pages, as visitors do.
func visits(seconds int, client string, n int) (out []logs.Record) {
	for i := range n {
		out = append(out, request(seconds+i, client, "GET", fmt.Sprintf("/page/%d", i%7), 200, browser))
	}
	return out
}

func together4(clients ...string) []logs.Record { return apart(10, clients...) }

// apart is clients that each probe a little, the one this many seconds after the other.
func apart(seconds int, clients ...string) (out []logs.Record) {
	for i, client := range clients {
		out = append(out, probes(i*seconds, client)...)
	}
	return out
}

// whos are the findings as who and why, sorted.
func whos(found []Finding) (out []string) {
	for _, f := range found {
		out = append(out, f.Who+": "+f.Reason)
	}
	slices.Sort(out)
	return out
}

func TestWiderRanges(t *testing.T) {
	const why = "2 paths, %d × 4xx, 2 attack paths, in %s"
	for name, c := range map[string]struct {
		records []logs.Record
		want    []string
	}{
		// As it was: three addresses of one /24 are that /24.
		"a /24": {together4("198.18.1.1", "198.18.1.2", "198.18.1.3"),
			[]string{"198.18.1.0/24: 3 addresses: " + fmt.Sprintf(why, 6, "21 s")}},
		// One in each /24 of a /20: that /20, and not the /16 it's in.
		"a /20": {together4("198.18.1.1", "198.18.2.1", "198.18.15.1", "198.18.9.1"),
			[]string{"198.18.0.0/20: 4 networks, 4 addresses: " + fmt.Sprintf(why, 8, "31 s")}},
		// A wider range takes four: three are easily found in a provider's range.
		"three in a /20": {together4("198.18.1.1", "198.18.2.1", "198.18.15.1"), nil},
		// All over a /16.
		"a /16": {together4("198.18.1.1", "198.18.40.1", "198.18.77.1", "198.18.201.9"),
			[]string{"198.18.0.0/16: 4 networks, 4 addresses: " + fmt.Sprintf(why, 8, "31 s")}},
		// Two /24s that each are a finding, and one address more, in a /16: one finding, not three.
		"networks in a /16": {together4("198.18.1.1", "198.18.1.2", "198.18.1.3", "198.18.90.1", "198.18.90.2", "198.18.90.3", "198.18.200.1"),
			[]string{"198.18.0.0/16: 3 networks, 7 addresses: " + fmt.Sprintf(why, 14, "61 s")}},
		// Never wider than a /16: the same in the /16 beside it is another finding, and two in each are none.
		"two /16s": {together4("198.18.1.1", "198.18.40.1", "198.18.77.1", "198.18.99.1", "198.19.1.1", "198.19.40.1", "198.19.77.1", "198.19.99.1"),
			[]string{"198.18.0.0/16: 4 networks, 4 addresses: " + fmt.Sprintf(why, 8, "31 s"),
				"198.19.0.0/16: 4 networks, 4 addresses: " + fmt.Sprintf(why, 8, "31 s")}},
		"three in each of two /16s": {together4("198.18.1.1", "198.18.40.1", "198.18.50.1", "198.19.1.1", "198.19.40.1", "198.19.50.1"), nil},
		// Two addresses aren't enough, however far apart.
		"two addresses": {together4("198.18.1.1", "198.18.40.1"), nil},
		// A /16 that visitors are in too isn't theirs: by the addresses (4 of 7 isn't two in three) ...
		"visitors in the /16": {append(together4("198.18.1.1", "198.18.40.1", "198.18.77.1", "198.18.99.1"),
			append(visits(100, "198.18.3.3", 1), append(visits(100, "198.18.150.3", 1), visits(100, "198.18.151.3", 1)...)...)...), nil},
		// ... or by the requests: one visitor who reads more than the four ask for.
		"a busy visitor in the /16": {append(together4("198.18.1.1", "198.18.40.1", "198.18.77.1", "198.18.99.1"), visits(100, "198.18.3.3", 9)...), nil},
		// One visitor who reads a little is a neighbour: it stays their range.
		"a neighbour": {append(together4("198.18.1.1", "198.18.40.1", "198.18.77.1", "198.18.99.1"), visits(100, "198.18.3.3", 8)...),
			[]string{"198.18.0.0/16: 4 networks, 4 addresses: " + fmt.Sprintf(why, 8, "31 s")}},
		// Visitors all over the /16, and a /20 in it that's theirs: the /20.
		"a /20 in a busy /16": {append(together4("198.18.1.1", "198.18.2.1", "198.18.3.1", "198.18.4.1"),
			append(visits(100, "198.18.100.3", 30), visits(100, "198.18.200.3", 30)...)...),
			[]string{"198.18.0.0/20: 4 networks, 4 addresses: " + fmt.Sprintf(why, 8, "31 s")}},
		// Visitors in the /20, and a /24 in it that has three: the /24 as it always was, with the others left out.
		"a /24 in a busy /20": {append(together4("198.18.1.1", "198.18.1.2", "198.18.1.3", "198.18.2.1"),
			append(visits(100, "198.18.3.3", 30), visits(100, "198.18.4.3", 30)...)...),
			[]string{"198.18.1.0/24: 3 addresses: " + fmt.Sprintf(why, 6, "21 s")}},
		// A home address in the range: it's never one of theirs. 198.51.100.200 is home in these tests, so the
		// same in its /16 stays apart.
		"home in the /16": {append(together4("198.51.1.1", "198.51.40.1", "198.51.77.1", "198.51.99.1"), visits(100, "198.51.100.200", 1)...), nil},
		// The addresses of a wider range started together: four that each started two hours after the other are
		// unrelated scanners that happen to be in the range of one provider.
		"started apart": {apart(7200, "198.18.1.1", "198.18.40.1", "198.18.77.1", "198.18.99.1"), nil},
		// Five that started together, and two that came a day later: the five are the range.
		"and two later": {append(together4("198.18.1.1", "198.18.40.1", "198.18.77.1", "198.18.99.1", "198.18.120.1"),
			apart(86400, "198.18.200.1", "198.18.130.1", "198.18.140.1")[2:]...),
			[]string{"198.18.0.0/16: 5 networks, 5 addresses: " + fmt.Sprintf(why, 10, "41 s")}},
		// A job that starts an address every ten minutes is one, however long it takes.
		"a slow start": {apart(600, "198.18.1.1", "198.18.40.1", "198.18.77.1", "198.18.99.1", "198.18.120.1", "198.18.140.1"),
			[]string{"198.18.0.0/16: 6 networks, 6 addresses: " + fmt.Sprintf(why, 12, "50 min")}},
		// IPv6: a /48 as it was, a /40, a /32, and no wider.
		"a /48": {together4("2001:db8:5:1::1", "2001:db8:5:2::1", "2001:db8:5:3::1"),
			[]string{"2001:db8:5::/48: 3 addresses: " + fmt.Sprintf(why, 6, "21 s")}},
		"a /40": {together4("2001:db8:4001::1", "2001:db8:4002::1", "2001:db8:40ff::1", "2001:db8:4010::1"),
			[]string{"2001:db8:4000::/40: 4 networks, 4 addresses: " + fmt.Sprintf(why, 8, "31 s")}},
		"a /32": {together4("2001:db8:1::1", "2001:db8:4002::1", "2001:db8:ff00::1", "2001:db8:9900::1"),
			[]string{"2001:db8::/32: 4 networks, 4 addresses: " + fmt.Sprintf(why, 8, "31 s")}},
		"two /32s": {together4("3fff:1:1::1", "3fff:1:4002::1", "3fff:1:5002::1", "3fff:2:1::1", "3fff:2:4002::1", "3fff:2:5002::1"), nil},
		"visitors in the /32": {append(together4("2001:db8:1::1", "2001:db8:4002::1", "2001:db8:ff00::1", "2001:db8:9900::1"),
			append(visits(100, "2001:db8:7::1", 9), visits(100, "2001:db8:8::1", 9)...)...), nil},
		// An IPv4 address written as IPv6 is the IPv4 address.
		"mapped": {together4("::ffff:198.18.1.1", "198.18.2.1", "198.18.15.1", "198.18.9.1"),
			[]string{"198.18.0.0/20: 4 networks, 4 addresses: " + fmt.Sprintf(why, 8, "31 s")}},
	} {
		log := logs.Of(sorted(c.records)...)
		found := Find(log, all(log), func(client string) bool { return client == "198.51.100.200" })
		var scanners []Finding
		for _, f := range found {
			if f.Kind == Scanner {
				scanners = append(scanners, f)
			}
		}
		if got := whos(scanners); !slices.Equal(got, c.want) {
			t.Errorf("%s:\n got %q\nwant %q", name, got, c.want)
		}
		for _, f := range scanners {
			// It scores as a network does, and its filter shows its requests.
			chosen, err := filter.Parse(f.Filter, noon, nil)
			if err != nil {
				t.Fatalf("%s: %q: %v", name, f.Filter, err)
			}
			if n := len(chosen.On(log).All()); f.Filter != "client:"+f.Who || n < f.Requests {
				t.Errorf("%s: %q shows %d requests, the finding has %d", name, f.Filter, n, f.Requests)
			}
			if f.Score != score(Scanner, f.Requests*4, true) { // each request is a miss and a hit, which counts three times
				t.Errorf("%s: scores %.1f", name, f.Score)
			}
		}
	}
}

// Login attempts and scrapers find their range the same way; a burst is about one minute of a /24, and stays so.
func TestWiderRangesOfOtherKinds(t *testing.T) {
	var records []logs.Record
	for i, client := range []string{"198.18.1.1", "198.18.40.1", "198.18.77.1", "198.18.201.9"} {
		for j := range 5 {
			records = append(records, request(i*10+j, client, "POST", "/wp-login.php", 401, browser))
		}
	}
	got := find(Logins, sorted(records)...)
	if len(got) != 1 || got[0].Who != "198.18.0.0/16" || got[0].Reason != "4 networks, 4 addresses: 20 POSTs to a login page, 20 failed, in 34 s" ||
		got[0].Addresses != 4 || got[0].Filter != "client:198.18.0.0/16 method:POST" || got[0].Score != score(Logins, 20, true) {
		t.Errorf("login attempts: %+v", got)
	}
	// Each alone has too few to be a finding.
	if got := find(Logins, records[:5]...); got != nil {
		t.Errorf("one of them: %+v", got)
	}

	// Four addresses in four /24s of a /20 that each read 40 pages, steadily.
	records = nil
	for i, client := range []string{"198.18.1.1", "198.18.2.1", "198.18.3.1", "198.18.4.1"} {
		for j := range 40 {
			records = append(records, at(time.Duration(j)*10*time.Second+time.Duration(i)*time.Second, client, "shop.example.org",
				fmt.Sprintf("/product/%d", i*100+j), 200, browser, ""))
		}
	}
	got = find(Scraper, sorted(records)...)
	if len(got) != 1 || got[0].Who != "198.18.0.0/20" || !strings.HasPrefix(got[0].Reason, "4 networks, 4 addresses: 160 pages, 0 assets, no referrer") ||
		got[0].Addresses != 4 || got[0].Filter != "client:198.18.0.0/20" || got[0].Score != score(Scraper, 160, true) {
		t.Errorf("scrapers: %+v", got)
	}
	// With visitors in that /20 it isn't theirs, and none of them reads enough to be one alone.
	for i := range 3 {
		for j := range 100 {
			records = append(records, at(time.Duration(j)*7*time.Second, fmt.Sprintf("198.18.9.%d", i+1), "shop.example.org",
				fmt.Sprintf("/product/%d", j%9), 200, browser, "https://shop.example.org/"))
		}
	}
	if got := find(Scraper, sorted(records)...); got != nil {
		t.Errorf("scrapers among visitors: %+v", got)
	}

	// Two /24s that each have a burst in the same minute are two findings.
	records = nil
	for i := range 400 {
		records = append(records, at(time.Duration(i)*140*time.Millisecond, fmt.Sprintf("198.18.%d.%d", 1+i%2, 1+i%10/2), "www.example.org",
			"/static/app.css", 200, browser, ""))
	}
	for c := range BurstClients {
		for i := range 12 {
			records = append(records, at(time.Duration(i)*20*time.Second, fmt.Sprintf("192.0.2.%d", c+1), "www.example.org", "/static/app.css", 200, browser, ""))
		}
	}
	found := find(Burst, sorted(records)...)
	if got := whos(found); len(got) != 2 || !strings.HasPrefix(got[0], "198.18.1.0/24: 5 addresses: ") || !strings.HasPrefix(got[1], "198.18.2.0/24: 5 addresses: ") {
		t.Errorf("bursts: %q", got)
	}
}

// What was seen in a range is counted once, however many kinds ask about it.
func TestRangesAreLookedUpOnce(t *testing.T) {
	log := logs.Of(sorted(append(together4("198.18.1.1", "198.18.40.1", "198.18.77.1", "198.18.99.1"), visits(50, "198.18.3.3", 2)...))...)
	table := log.Strings
	var clients []client
	seen := map[uint32]int{}
	for _, at := range all(log) {
		r := log.At(int(at))
		if _, ok := seen[r.Client]; !ok {
			seen[r.Client] = len(clients)
			clients = append(clients, client{id: r.Client})
		}
		clients[seen[r.Client]].requests++
	}
	r := &ranger{table: table, clients: clients}
	var doing []uint32
	for i := range clients {
		if table.Text(clients[i].id) != "198.18.3.3" {
			doing = append(doing, uint32(i))
		}
	}
	for range 2 {
		got := r.group(doing)
		if len(got) != 1 || got[0].name != "198.18.0.0/16" || got[0].networks != 4 || len(got[0].members) != 4 {
			t.Fatalf("%+v", got)
		}
		for prefix, all := range r.seen {
			if prefix.String() != "198.18.0.0/16" || all.addresses != 5 || all.requests != 10 || all.home {
				t.Errorf("%s: %+v", prefix, all)
			}
		}
	}
	if got := (&ranger{table: table, clients: clients}).group(nil); got != nil {
		t.Errorf("nobody: %+v", got)
	}
}

// More findings than are given: how many there are is told, of every kind and of the kinds that were asked for.
func TestMoreThanTheLimit(t *testing.T) {
	log := logOf(t, Scanners(noon, Limit+100))
	view := all(log)
	if found := Find(log, view, nobody); len(found) != Limit || found[0].Kind != Scanner || found[0].Who != "3fff:1::1" {
		t.Errorf("Find: %d findings, the first %+v", len(found), found[0])
	}
	if found, n := FindKinds(log, view, nobody, nil); len(found) != Limit || n != Limit+101 {
		t.Errorf("FindKinds: %d of %d", len(found), n)
	}
	scanners, err := filter.Parse("kind:scanner", noon, nil)
	if err != nil {
		t.Fatal(err)
	}
	logins, _ := filter.Parse("kind:login-attempts", noon, nil)
	for _, c := range []struct {
		chosen *filter.Filter
		limit  int
		found  int
		counts Counts
	}{
		{nil, 0, Limit + 101, Counts{Limit + 101, Limit + 101}}, {nil, Limit, Limit, Counts{Limit + 101, Limit + 101}},
		{nil, 10, 10, Counts{Limit + 101, Limit + 101}}, {nil, 5000, Limit + 101, Counts{Limit + 101, Limit + 101}},
		{scanners, 0, Limit + 100, Counts{Limit + 101, Limit + 100}}, {scanners, Limit, Limit, Counts{Limit + 101, Limit + 100}},
		{logins, 10, 1, Counts{Limit + 101, 1}}, {logins, 0, 1, Counts{Limit + 101, 1}},
	} {
		found, counts := FindUpTo(log, view, nobody, c.chosen, c.limit, nil)
		if len(found) != c.found || counts != c.counts {
			t.Errorf("limit %d: %d findings, %+v", c.limit, len(found), counts)
		}
		for i := range found {
			if i > 0 && found[i].Score > found[i-1].Score {
				t.Fatalf("limit %d: finding %d scores more than the one before", c.limit, i)
			}
		}
	}
	// Each scanner is by itself: they're a /32 apart.
	for _, f := range Find(log, view, nobody) {
		if f.Addresses != 1 {
			t.Fatalf("%+v", f)
		}
	}
}
