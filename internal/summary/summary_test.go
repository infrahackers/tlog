package summary

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/infrahackers/tlog/internal/filter"
	"github.com/infrahackers/tlog/internal/logs"
)

var start = time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)

func request(minutes int, client string, status int, path, router string) logs.Record {
	return logs.Record{
		Time: start.Add(time.Duration(minutes) * time.Minute).UnixNano(), Client: client, Status: status,
		Method: "GET", Host: "a.example", Path: path, Router: router, Agent: "x",
	}
}

// all are the places of all requests of a log.
func all(log *logs.Log) []uint32 {
	view := make([]uint32, log.Len())
	for i := range view {
		view[i] = uint32(i)
	}
	return view
}

func nobody(string) bool { return false }

func TestMake(t *testing.T) {
	var requests []logs.Record
	for i := range 25 {
		requests = append(requests, request(i, "203.0.113.7", 404, fmt.Sprintf("/probe%d", i%3), "site"))
	}
	requests = append(requests, request(30, "198.51.100.200", 200, "/", "site"), request(40, "192.0.2.1", 502, "/", ""))
	log := logs.Of(requests...)
	s := Make(log, all(log), func(c string) bool { return c == "198.51.100.200" }, 10)
	if s.Total != 27 || s.Statuses["4xx"] != 25 || s.Statuses["2xx"] != 1 || s.Statuses["5xx"] != 1 || s.NoRoute != 1 {
		t.Errorf("counts: %+v", s)
	}
	if s.Bucket != time.Minute || len(s.Timeline) != 41 {
		t.Errorf("timeline: %v, %d", s.Bucket, len(s.Timeline))
	}
	// The errors over time: the 4xx in the first 25 minutes, the one 5xx in the last.
	if e := s.Errors; len(e[0]) != 41 || len(e[1]) != 41 || e[0][0] != 1 || e[0][24] != 1 || e[0][25] != 0 || e[1][40] != 1 || e[1][0] != 0 {
		t.Errorf("errors over time: %v", e)
	}
	// And per host: the one host has them all.
	if len(s.Hosts) != 1 || s.Hosts[0].Value != "a.example" || len(s.HostClasses) != 1 || s.HostClasses[0] != [4]int{1, 0, 25, 1} {
		t.Errorf("hosts: %v, their classes %v", s.Hosts, s.HostClasses)
	}
	if c := s.Clients[0]; c.Client != "203.0.113.7" || !c.Scanner() || c.Errors != 25 {
		t.Errorf("scanner: %+v", c)
	}
	if c := s.Clients[2]; c.Client != "198.51.100.200" || !c.Home || c.Scanner() { // equal counts by address
		t.Errorf("home: %+v", c)
	}
	if p := s.ErrorPaths[0]; p.Path != "/probe0" || p.N != 9 || p.Clients != 1 {
		t.Errorf("paths: %+v", s.ErrorPaths)
	}
	empty := Make(log, nil, nobody, 10)
	if empty.Total != 0 || empty.Statuses["2xx"] != 0 {
		t.Errorf("empty: %+v", empty)
	}
	empty.Add(log.At(0))
	if empty.Total != 1 || empty.Statuses["4xx"] != 1 {
		t.Errorf("add: %+v", empty)
	}
	if empty.Remove(log.At(0)); empty.Total != 0 || empty.Statuses["4xx"] != 0 {
		t.Errorf("remove: %+v", empty)
	}
}

func TestBuckets(t *testing.T) {
	month := []logs.Record{request(0, "a", 200, "/", "r"), request(31*24*60-1, "a", 200, "/", "r")}
	log := logs.Of(month...)
	s := Make(log, all(log), nobody, 10)
	if s.Bucket != 24*time.Hour || len(s.Timeline) > 32 {
		t.Errorf("a month: %v, %d bars", s.Bucket, len(s.Timeline))
	}
	// Requests that are years apart (a damaged line, or old files) don't make the timeline longer.
	years := []logs.Record{request(0, "a", 200, "/", "r"), request(20*365*24*60, "a", 200, "/", "r")}
	log = logs.Of(years...)
	s = Make(log, all(log), nobody, 10)
	if s.Bucket != 77*24*time.Hour || len(s.Timeline) > MaxBuckets+1 || s.Timeline[len(s.Timeline)-1] != 1 {
		t.Errorf("twenty years: %v, %d bars", s.Bucket, len(s.Timeline))
	}
	far := []logs.Record{{Time: 0}, {Time: time.Date(2261, 12, 31, 0, 0, 0, 0, time.UTC).UnixNano()}}
	log = logs.Of(far...)
	if s = Make(log, all(log), nobody, 10); len(s.Timeline) > MaxBuckets+1 {
		t.Errorf("1970 to 2261: %d bars", len(s.Timeline))
	}
	for d, want := range map[time.Duration]string{5 * time.Minute: "5 min", 3 * time.Hour: "3 h", 24 * time.Hour: "day",
		77 * 24 * time.Hour: "77 days"} {
		if BucketName(d) != want {
			t.Errorf("%v: %s", d, BucketName(d))
		}
	}
}

func TestNetwork(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.77": "192.0.2.0/24", "2001:db8:1:2::5": "2001:db8:1::/48", "::ffff:192.0.2.1": "192.0.2.0/24",
		"not an address": "not an address",
	} {
		if got := Network(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}

func TestGroupBy(t *testing.T) {
	requests := []logs.Record{
		request(10, "192.0.2.1", 200, "/", "r"),
		request(30, "192.0.2.2", 404, "/", "r"),
		request(20, "192.0.2.1", 503, "/", "r"),
		request(5, "198.51.100.1", 301, "/", "r"),
	}
	requests[1].Host = "b.example"
	log := logs.Of(requests...)
	rows, count := GroupBy(log, all(log), "network", GroupLimit)
	if count != 2 || rows[0].Value != "192.0.2.0/24" || rows[0].Requests != 3 || rows[0].Statuses != [4]int{1, 0, 1, 1} ||
		rows[0].Hosts != 2 || rows[0].First != requests[0].Time || rows[0].Last != requests[1].Time {
		t.Errorf("%+v", rows)
	}
	rows, count = GroupBy(log, all(log), "client", 1)
	if len(rows) != 1 || count != 3 || rows[0].Value != "192.0.2.1" {
		t.Errorf("limit: %+v %d", rows, count)
	}
}

// GroupWatched asks whether to go on every WatchEvery requests of each round and between them; when it's told
// no, it gives nothing. Told yes, it gives what GroupBy does.
func TestGroupWatched(t *testing.T) {
	requests := make([]logs.Record, 2*WatchEvery+5)
	for i := range requests {
		requests[i] = request(i%600, fmt.Sprintf("192.0.2.%d", i%200), 200+i%4*100, fmt.Sprintf("/%d", i%300), "r")
	}
	log := logs.Of(requests...)
	for _, by := range []string{"path", "network"} { // a text of the log, and a grouper
		want, wantCount := GroupBy(log, all(log), by, 10)
		asked := 0
		got, count, ok := GroupWatched(log, all(log), by, 10, func() bool { asked++; return true })
		// Three times in each of the two rounds, and once between them.
		if !ok || count != wantCount || !slices.Equal(got, want) || asked != 7 {
			t.Errorf("%s: ok %v, %d groups, asked %d times", by, ok, count, asked)
		}
		for at := 1; at <= 7; at++ {
			asked = 0
			got, count, ok = GroupWatched(log, all(log), by, 10, func() bool { asked++; return asked < at })
			if ok || got != nil || count != 0 || asked != at {
				t.Errorf("%s, no at %d: ok %v, %d groups, asked %d times", by, at, ok, count, asked)
			}
		}
	}
}

// Every term matches exactly the requests of its group.
func TestTermsMatchTheirGroup(t *testing.T) {
	requests := []logs.Record{
		request(1, "192.0.2.1", 200, "/a*b[1]", "r"),
		request(2, "192.0.2.1", 200, "/other", "r"),
		request(3, "192.0.2.1", 404, "/x", ""),
		request(4, "2001:db8::5", 200, "/it's here", "shop-1"),
		request(5, "192.0.2.1", 200, "/", "r"),
		request(6, "192.0.2.1", 200, "/", "r"),
	}
	requests[2].Host = "192.0.2.10"
	requests[4].Agent = "Mozilla/5.0 (X11) Firefox/140.0"
	requests[5].Agent = "Mozilla/5.0 (X11) Firefox/140.0 extra"
	requests[0].Agent = "mozilla/5.0 (x11) firefox/140.0"
	log := logs.Of(requests...)
	for _, by := range Fields {
		rows, _ := GroupBy(log, all(log), by, GroupLimit)
		for _, g := range rows {
			term := Term(by, g.Value)
			if term == "" {
				continue
			}
			f, err := filter.Parse(term, time.Now(), nil)
			if err != nil {
				t.Fatalf("%s %q: %q: %v", by, g.Value, term, err)
			}
			if n := len(f.On(log).All()); n != g.Requests {
				t.Errorf("%s %q: %q matches %d, not %d", by, g.Value, term, n, g.Requests)
			}
		}
	}
	for _, c := range [][2]string{{"agent", ""}, {"client", "garbage"}, {"path", ""}, {"status", "0"}} {
		if Term(c[0], c[1]) != "" {
			t.Errorf("%v: %q", c, Term(c[0], c[1]))
		}
	}
}

// A term for a value with characters that the filter line can't keep (control characters, U+FFFD) has none of them,
// so that editing the filter doesn't change it, and it still matches the requests of its group.
func TestTermsOfControlCharacters(t *testing.T) {
	odd := []string{"/a\x1b[31mb\u202ec", "/x\ny", "/t\tab", "/bad\xffbyte", "/r\ufffd"}
	var requests []logs.Record
	for i, value := range odd {
		r := request(i, "192.0.2.1", 200, value, value)
		r.Host, r.Agent = "h"+value, "agent"+value
		requests = append(requests, r)
		// The same without the odd character, which a filter that lost it would match too.
		plain := strings.Map(func(c rune) rune {
			if filter.Typeable(c) {
				return c
			}
			return -1
		}, value)
		r = request(i, "192.0.2.2", 200, plain, plain)
		r.Host, r.Agent = "h"+plain, "agent"+plain
		requests = append(requests, r)
	}
	log := logs.Of(requests...)
	for _, by := range []string{"host", "path", "route", "agent"} {
		rows, _ := GroupBy(log, all(log), by, GroupLimit)
		for _, g := range rows {
			term := Term(by, g.Value)
			if strings.ContainsFunc(term, func(c rune) bool { return !filter.Typeable(c) }) {
				t.Errorf("%s %q: %q can't be typed", by, g.Value, term)
			}
			f, err := filter.Parse(term, time.Now(), nil)
			if err != nil {
				t.Fatalf("%s %q: %q: %v", by, g.Value, term, err)
			}
			if n := len(f.On(log).All()); n != g.Requests {
				t.Errorf("%s %q: %q matches %d, not %d", by, g.Value, term, n, g.Requests)
			}
		}
	}
}

func TestCountries(t *testing.T) {
	requests := []logs.Record{
		request(1, "192.0.2.1", 200, "/", "r"), request(2, "192.0.2.1", 404, "/", "r"), request(3, "192.0.2.2", 200, "/", "r"),
		request(4, "198.51.100.1", 200, "/", "r"), request(5, "10.0.0.1", 200, "/", "r"), request(6, "10.0.0.2", 500, "/", "r"),
	}
	if s := Make(logs.Of(requests...), []uint32{0, 1, 2, 3, 4, 5}, nobody, 10); s.Countries != nil {
		t.Errorf("countries without a database: %v", s.Countries)
	}
	for i, code := range []string{"NL", "NL", "NL", "DE"} {
		requests[i].Country = code
	}
	log := logs.Of(requests...)
	s := Make(log, all(log), nobody, 10)
	if want := []Count{{"NL", 3}, {"", 2}, {"DE", 1}}; !reflect.DeepEqual(s.Countries, want) {
		t.Errorf("%v", s.Countries)
	}
	if s := Make(log, []uint32{3, 4}, nobody, 1); !reflect.DeepEqual(s.Countries, []Count{{"", 1}}) {
		t.Errorf("a part, the top 1: %v", s.Countries)
	}
	rows, count := GroupBy(log, all(log), "country", GroupLimit)
	if count != 3 || rows[0].Value != "NL" || rows[0].Requests != 3 || rows[0].Statuses != [4]int{2, 0, 1, 0} ||
		rows[1].Value != "" || rows[1].Requests != 2 || rows[2].Value != "DE" {
		t.Errorf("%+v", rows)
	}
	for _, g := range rows {
		f, err := filter.Parse(Term("country", g.Value), time.Now(), nil)
		if err != nil || len(f.On(log).All()) != g.Requests {
			t.Errorf("%q: %v", Term("country", g.Value), err)
		}
	}
	if Term("country", "") != "country:none" || Term("country", "NL") != "country:NL" {
		t.Error(Term("country", ""), Term("country", "NL"))
	}
}

// Grouped by provider, each group's term matches its requests: by the number, whatever the name has in it.
func TestProviders(t *testing.T) {
	requests := []logs.Record{
		request(1, "192.0.2.1", 200, "/", "r"), request(2, "192.0.2.1", 404, "/", "r"), request(3, "192.0.2.2", 200, "/", "r"),
		request(4, "198.51.100.1", 200, "/", "r"), request(5, "10.0.0.1", 200, "/", "r"), request(6, "203.0.113.1", 500, "/", "r"),
	}
	for i, provider := range []string{"AS64496 Example Networks", "AS64496 Example Networks", "AS64496 Example Networks",
		"AS64497", "", "AS64498 Example, Hosting* [x]"} {
		requests[i].ASN = provider
	}
	log := logs.Of(requests...)
	rows, count := GroupBy(log, all(log), "asn", GroupLimit)
	if count != 4 || rows[0].Value != "AS64496 Example Networks" || rows[0].Requests != 3 || rows[0].Statuses != [4]int{2, 0, 1, 0} {
		t.Errorf("%+v", rows)
	}
	for _, g := range rows {
		f, err := filter.Parse(Term("asn", g.Value), time.Now(), nil)
		if err != nil || len(f.On(log).All()) != g.Requests || !f.Providers {
			t.Errorf("%q: %v", Term("asn", g.Value), err)
		}
	}
	for value, want := range map[string]string{"": "asn:none", "AS64497": "asn:AS64497", "AS64498 Example, Hosting* [x]": "asn:AS64498",
		"garbage": ""} {
		if got := Term("asn", value); got != want {
			t.Errorf("%q: %q, not %q", value, got, want)
		}
	}
	if FieldName("asn") != "provider (AS)" {
		t.Error(FieldName("asn"))
	}
}

// A network can be wider than a /24: the widths are in the field, and each group's term matches its requests.
func TestWiderNetworks(t *testing.T) {
	for _, c := range []struct {
		by           string
		field        string
		bits4, bits6 int
		ok           bool
	}{
		{"network", "network", 24, 48, true}, {"network/24", "network", 24, 48, true}, {"network/20", "network", 20, 40, true},
		{"network/16", "network", 16, 32, true}, {"network/12", "network", 12, 32, true}, {"network/8", "network", 8, 32, true},
		{"network/16,40", "network", 16, 40, true}, {"network/24,32", "network", 24, 32, true}, {"client", "client", 24, 48, true},
		{"network/17", "", 0, 0, false}, {"network/16,41", "", 0, 0, false}, {"network/", "", 0, 0, false},
		{"network/16,", "", 0, 0, false}, {"network/016", "", 0, 0, false}, {"host/16", "", 0, 0, false}, {"county", "", 0, 0, false},
		{"", "", 0, 0, false},
	} {
		if field, bits4, bits6, ok := ParseField(c.by); field != c.field || bits4 != c.bits4 || bits6 != c.bits6 || ok != c.ok {
			t.Errorf("%q: %q /%d /%d %v", c.by, field, bits4, bits6, ok)
		}
	}
	// A field and its widths go there and back; the usual width has the plain name.
	for by, want := range map[string]string{"network": "network", "network/24": "network", "network/24,48": "network",
		"network/16": "network/16", "network/16,32": "network/16", "network/16,40": "network/16,40", "network/8": "network/8"} {
		_, bits4, bits6, _ := ParseField(by)
		if got := NetworkField(bits4, bits6); got != want {
			t.Errorf("%q: %q", by, got)
		}
	}
	if got := FieldName("network/16"); got != "client network (/16, IPv6 /32)" {
		t.Error(got)
	}
	if got := FieldName("network"); got != FieldNames["network"] {
		t.Error(got)
	}
	for client, want := range map[string]string{"203.0.113.7": "203.0.0.0/16", "2001:db8:1:2::3": "2001:db8::/32",
		"::ffff:203.0.113.7": "203.0.0.0/16", "unix": "unix", "": ""} {
		if got := NetworkOf(client, 16, 32); got != want {
			t.Errorf("%q: %q", client, got)
		}
	}

	log := logs.Of(
		request(1, "10.1.1.1", 200, "/", "r"), request(2, "10.1.2.1", 404, "/", "r"), request(3, "10.1.17.1", 200, "/", "r"),
		request(4, "10.2.1.1", 200, "/", "r"), request(5, "100.64.1.1", 200, "/", "r"),
		request(6, "2001:db8:1::1", 200, "/", "r"), request(7, "2001:db8:2::1", 200, "/", "r"), request(8, "2001:db8:100::1", 200, "/", "r"),
		request(9, "3fff:1::1", 200, "/", "r"))
	for by, want := range map[string][]string{
		"network":       {"10.1.1.0/24", "10.1.17.0/24", "10.1.2.0/24", "10.2.1.0/24", "100.64.1.0/24", "2001:db8:1::/48", "2001:db8:100::/48", "2001:db8:2::/48", "3fff:1::/48"},
		"network/20":    {"10.1.0.0/20", "2001:db8::/40", "10.1.16.0/20", "10.2.0.0/20", "100.64.0.0/20", "2001:db8:100::/40", "3fff:1::/40"},
		"network/16":    {"10.1.0.0/16", "2001:db8::/32", "10.2.0.0/16", "100.64.0.0/16", "3fff:1::/32"},
		"network/8":     {"10.0.0.0/8", "2001:db8::/32", "100.0.0.0/8", "3fff:1::/32"},
		"network/16,48": {"10.1.0.0/16", "10.2.0.0/16", "100.64.0.0/16", "2001:db8:1::/48", "2001:db8:100::/48", "2001:db8:2::/48", "3fff:1::/48"},
		"network/24,32": {"2001:db8::/32", "10.1.1.0/24", "10.1.17.0/24", "10.1.2.0/24", "10.2.1.0/24", "100.64.1.0/24", "3fff:1::/32"},
	} {
		rows, count := GroupBy(log, all(log), by, GroupLimit)
		var got []string
		for _, g := range rows {
			got = append(got, g.Value)
			f, err := filter.Parse(Term(by, g.Value), time.Now(), nil)
			if err != nil {
				t.Fatalf("%s %s: %v", by, g.Value, err)
			}
			if n := len(f.On(log).All()); n != g.Requests {
				t.Errorf("%s %s: %q matches %d, not %d", by, g.Value, Term(by, g.Value), n, g.Requests)
			}
		}
		slices.Sort(got)
		slices.Sort(want)
		if count != len(want) || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %d %v", by, count, got)
		}
	}
}
