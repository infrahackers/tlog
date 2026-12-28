package patterns

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/infrahackers/tlog/internal/filter"
	"github.com/infrahackers/tlog/internal/logs"
)

// on is a request to a host.
func on(host string, r logs.Record) logs.Record {
	r.Host = host
	return r
}

// A probe path that missed on a host that has that software isn't a probe: the host answered its other paths.
func TestProbesOnAHostThatHasTheSoftware(t *testing.T) {
	editor := request(0, "192.0.2.1", "GET", "/wp-admin/", 200, browser)
	gone := []string{"/wp-content/plugins/old-slider/a.js", "/wp-content/plugins/old-form/b.css", "/xmlrpc.php"}
	var records []logs.Record
	for i, path := range gone {
		records = append(records, request(10+i, "203.0.113.7", "GET", path, 404, browser))
	}
	if got := find(Scanner, append(records, editor)...); got != nil {
		t.Errorf("missing plugins on a WordPress site: %+v", got)
	}
	// Without the editor, or on another host, they're probes.
	if got := find(Scanner, records...); len(got) != 1 {
		t.Errorf("on a host without it: %+v", got)
	}
	if got := find(Scanner, append(records, on("blog.example.net", editor))...); len(got) != 1 {
		t.Errorf("the software is on another host: %+v", got)
	}
	// Software of another program isn't excused.
	other := []logs.Record{editor}
	for i, path := range []string{"/phpmyadmin/", "/pma/index.php", "/cgi-bin/a.cgi"} {
		other = append(other, request(10+i, "203.0.113.7", "GET", path, 404, browser))
	}
	if got := find(Scanner, other...); len(got) != 1 || !strings.Contains(got[0].Reason, "3 attack paths") {
		t.Errorf("other software: %+v", got)
	}
	// A host that answers everything with a 2xx has nothing by that: here the attack paths got a 200 too.
	spa := append([]logs.Record{}, records...)
	spa = append(spa, editor)
	for i := range AnswersAttacks {
		spa = append(spa, request(20+i, "192.0.2.2", "GET", fmt.Sprintf("/.env.%d", i), 200, browser))
	}
	got := find(Scanner, spa...)
	if len(got) != 2 || got[0].Who != "192.0.2.2" && got[1].Who != "192.0.2.2" {
		t.Errorf("a host that answers everything: %+v", got)
	}
	for _, f := range got {
		if f.Who == "203.0.113.7" && !strings.Contains(f.Reason, "3 attack paths") {
			t.Errorf("a host that answers everything: %+v", f)
		}
	}
}

// Mail clients ask for their settings on every host they know; that's not a probe.
func TestMailDiscovery(t *testing.T) {
	var records []logs.Record
	for i := range 20 {
		records = append(records, request(i, "192.0.2.3", "POST", "/autodiscover/autodiscover.xml", 404, "Microsoft Office/16.0"),
			request(i, "192.0.2.4", "GET", "/Autodiscover/Autodiscover.xml?x=1", 404, browser))
	}
	if got := find(Scanner, records...); got != nil {
		t.Errorf("mail clients: %+v", got)
	}
}

// A client that names itself a crawler follows old links: its probe misses don't count, its attack paths do.
func TestCrawlersFollowOldLinks(t *testing.T) {
	const bot = "Mozilla/5.0 (compatible; ExampleBot/2.1)"
	var records []logs.Record
	for i, path := range []string{"/wp-content/plugins/old-slider/a.png", "/wp-admin/b", "/xmlrpc.php", "/administrator/"} {
		records = append(records, request(i, "192.0.2.5", "GET", path, 404, bot))
	}
	if got := find(Scanner, records...); got != nil {
		t.Errorf("a crawler that follows old links: %+v", got)
	}
	for i, path := range []string{"/.env", "/.git/config", "/a/../../etc/passwd"} {
		records = append(records, request(10+i, "192.0.2.5", "GET", path, 404, bot))
	}
	if got := find(Scanner, records...); len(got) != 1 || !strings.Contains(got[0].Reason, ", 3 attack paths") {
		t.Errorf("a crawler that asks for attack paths: %+v", got)
	}
}

// 401, 407, 408, 429 and 499 don't say that a path isn't there.
func TestAnswersThatSayNothingOfThePath(t *testing.T) {
	for _, status := range []int{401, 407, 408, 429, 499} {
		var records []logs.Record
		for i, path := range []string{"/wp-login.php", "/phpmyadmin/", "/cgi-bin/a", "/server-status"} {
			records = append(records, request(i, "192.0.2.6", "GET", path, status, browser))
		}
		for i := range 2 * ScanPaths {
			records = append(records, request(10+i, "192.0.2.7", "GET", fmt.Sprintf("/page-%d", i), status, browser))
		}
		if got := find(Scanner, records...); got != nil {
			t.Errorf("%d: %+v", status, got)
		}
	}
	// A 403 on a probe path does: it isn't allowed. Unless the client is refused nearly everything: see
	// TestRefused.
	var records []logs.Record
	for i, path := range []string{"/wp-login.php", "/phpmyadmin/", "/cgi-bin/a"} {
		records = append(records, request(i, "192.0.2.6", "GET", path, 403, browser),
			request(10+i, "192.0.2.6", "GET", fmt.Sprintf("/page-%d", i), 200, browser))
	}
	if got := find(Scanner, records...); len(got) != 1 {
		t.Errorf("403: %+v", got)
	}
}

// Each probe path has the bit of its program, and the programs fit in the bits.
func TestSoftware(t *testing.T) {
	seen := map[uint32]bool{}
	for _, probe := range ProbePaths {
		if softwareBits[probe] == 0 {
			t.Errorf("%q has no program", probe)
		}
		seen[softwareBits[probe]] = true
	}
	for _, program := range Software {
		for _, path := range program {
			if softwareBits[path] != softwareBits[program[0]] || !Probe(path+"x") {
				t.Errorf("%q isn't a probe path of its program", path)
			}
		}
	}
	if len(seen) > 32 || software("/blog/wp-login.php?x=/phpmyadmin") != softwareBits["/wp-login.php"] {
		t.Errorf("%d programs; %b", len(seen), software("/blog/wp-login.php?x=/phpmyadmin"))
	}
}

// What was refused (403, 429, 444) isn't missing: who is mostly refused is in one refused finding, not a scanner.
func TestRefused(t *testing.T) {
	var records []logs.Record
	for i := range 20 {
		path := fmt.Sprintf("/page-%d", i)
		records = append(records, request(i, "192.0.2.10", "GET", path, 403, browser),
			request(i, "203.0.113.10", "GET", path, 444, browser))
	}
	for i := range 30 {
		records = append(records, request(i, "198.51.100.10", "GET", fmt.Sprintf("/page-%d", i), []int{429, 429, 429, 429, 429, 200}[i%6], browser))
	}
	if got := find(Scanner, records...); got != nil {
		t.Errorf("refused, as scanners: %+v", got)
	}
	got := find(Refused, records...)
	if len(got) != 1 || got[0].Who != "3 addresses" || got[0].Requests != 70 || got[0].Addresses != 3 ||
		got[0].Reason != "70 requests, 65 of them refused (403 × 20, 429 × 25, 444 × 20)" ||
		got[0].Score != score(Refused, 65, false) || got[0].Filter != "status:403,429,444" {
		t.Fatalf("refused: %+v", got)
	}
	log := logs.Of(records...)
	if chosen, err := filter.Parse(got[0].Filter, noon, nil); err != nil || len(chosen.On(log).All()) != 65 {
		t.Errorf("the filter %q: %v", got[0].Filter, err)
	}
	// Too few, or not mostly, isn't refused: half of the requests isn't more than half.
	few := slices.DeleteFunc(slices.Clone(records), func(r logs.Record) bool { return r.Client != "192.0.2.10" })[:RefusedRequests-1]
	half := slices.Clone(records[:0:0])
	for i := range 2 * RefusedRequests {
		half = append(half, request(i, "192.0.2.11", "GET", fmt.Sprintf("/page-%d", i), []int{403, 200}[i%2], browser))
	}
	if got := find(Refused, append(few, half...)...); got != nil {
		t.Errorf("too few, or half: %+v", got)
	}
	// Attack paths count whatever the answer, a 403 too: that's a scanner, and not refused.
	for i, path := range []string{"/.env", "/.git/config", "/a/../../etc/passwd"} {
		records = append(records, request(100+i, "192.0.2.10", "GET", path, 403, browser))
	}
	if got := find(Scanner, records...); len(got) != 1 || got[0].Who != "192.0.2.10" || !strings.Contains(got[0].Reason, "3 attack paths") {
		t.Errorf("attack paths that were refused: %+v", got)
	}
	if got := find(Refused, records...); len(got) != 1 || got[0].Who != "2 addresses" {
		t.Errorf("refused, beside the scanner: %+v", got)
	}
	// Many missing paths are only those that aren't there: 404 and 410, and no route.
	var mixed []logs.Record
	for i := range ScanPaths {
		mixed = append(mixed, request(i, "192.0.2.12", "GET", fmt.Sprintf("/old-%d", i), []int{404, 410, 403}[i%3], browser))
	}
	if got := find(Scanner, mixed...); got != nil {
		t.Errorf("404, 410 and 403: %+v", got)
	}
	for i := range mixed {
		mixed[i].Status = []int{404, 410}[i%2]
	}
	if got := find(Scanner, mixed...); len(got) != 1 {
		t.Errorf("404 and 410: %+v", got)
	}
}

// A shop that cuts long product names short with .. has no attack paths: only .. as a whole segment is one.
func TestNamesCutShort(t *testing.T) {
	var records []logs.Record
	for i, path := range []string{"/Some-Product-Name-2008-../ABC123", "/Category/Brand/Model-01.93-../", "/Model-T15.../",
		"/Other-Name-..", "/Category/Long-Name-Of-A-Th../X1"} {
		records = append(records, request(i, "192.0.2.20", "GET", path, 200, browser), request(i, "192.0.2.21", "GET", path, 404, browser))
	}
	if got := find(Scanner, records...); got != nil {
		t.Errorf("names cut short: %+v", got)
	}
	for i, path := range []string{"/index.php?file=../../../../var/www/html/x.conf", "/../../a/b", "/a/..\\..\\b"} {
		records = append(records, request(10+i, "192.0.2.22", "GET", path, 200, browser))
	}
	if got := find(Scanner, records...); len(got) != 1 || got[0].Who != "192.0.2.22" {
		t.Errorf("out of the folder: %+v", got)
	}
}

// An attack path answered with a 2xx may have got what it was after: that scanner scores three times as much. Not
// on a host that answers everything with a 2xx.
func TestServed(t *testing.T) {
	kit := func(client string, env int) (out []logs.Record) {
		for i, path := range []string{"/.env", "/.git/config", "/.aws/credentials", "/backup.sql"} {
			status := 404
			if i == 0 {
				status = env
			}
			out = append(out, request(i, client, "GET", path, status, browser))
		}
		return out
	}
	got := find(Scanner, kit("192.0.2.30", 200)...)
	if len(got) != 1 || got[0].Reason != "4 paths, 3 × 4xx, 4 attack paths, 1 answered with a 2xx, in 3 s" ||
		got[0].Score != math.Round(score(Scanner, 3+3*4, false)*ServedBonus*10)/10 {
		t.Errorf("served: %+v", got)
	}
	if got := find(Scanner, kit("192.0.2.30", 404)...); len(got) != 1 || strings.Contains(got[0].Reason, "2xx") ||
		got[0].Score != score(Scanner, 4+3*4, false) {
		t.Errorf("not served: %+v", got)
	}
	// On a host that answers everything, a 2xx is nothing.
	var everything []logs.Record
	for i := range AnswersAttacks {
		everything = append(everything, request(i, "192.0.2.31", "GET", fmt.Sprintf("/.env.%d", i), 200, browser))
	}
	for _, f := range find(Scanner, append(kit("192.0.2.30", 200), everything...)...) {
		if strings.Contains(f.Reason, "2xx") {
			t.Errorf("a host that answers everything: %+v", f)
		}
	}
	// A redirect isn't an answer.
	if got := find(Scanner, kit("192.0.2.30", 301)...); len(got) != 1 || strings.Contains(got[0].Reason, "2xx") {
		t.Errorf("a redirect: %+v", got)
	}
}

// Small scanners, when there are many, are one finding: each is the same line, and they hide what matters.
func TestSmallScans(t *testing.T) {
	small := func(n int) (out []logs.Record) {
		for i := range n {
			for j, path := range []string{"/.env", "/.git/config", "/.aws/credentials"} {
				out = append(out, request(i*10+j, fmt.Sprintf("3fff:%x::1", i+1), "GET", path, 404, browser))
			}
		}
		return out
	}
	if got := find(Scanner, small(SmallScans-1)...); len(got) != SmallScans-1 {
		t.Errorf("a few small ones: %d findings", len(got))
	}
	records := small(SmallScans + 2)
	got := find(Scanner, records...)
	if len(got) != 1 || got[0].Who != "12 addresses" || got[0].Addresses != 12 || got[0].Requests != 36 ||
		got[0].Reason != "small scans, nothing answered with a 2xx: 12 scanners, 36 requests" ||
		got[0].Score != score(Scanner, 3+3*3, false) || got[0].Filter != SmallScansWord || !got[0].Small || got[0].First != noon.UnixNano() ||
		got[0].Last != noon.Add(112*time.Second).UnixNano() {
		t.Fatalf("many small ones: %+v", got)
	}
	// One that got an answer, and one that isn't small, stay findings of their own.
	records = append(records, request(200, "192.0.2.40", "GET", "/.env", 200, browser), request(201, "192.0.2.40", "GET", "/.git/config", 404, browser),
		request(202, "192.0.2.40", "GET", "/.aws/credentials", 404, browser))
	for i := range SmallScan {
		records = append(records, request(300+i, "192.0.2.41", "GET", fmt.Sprintf("/old-%d", i), 404, browser))
	}
	got = find(Scanner, records...)
	if whos := whos(got); len(got) != 3 || whos[0] != "12 addresses: small scans, nothing answered with a 2xx: 12 scanners, 36 requests" ||
		!strings.HasPrefix(whos[1], "192.0.2.40: ") || !strings.HasPrefix(whos[2], "192.0.2.41: ") {
		t.Errorf("beside a big one and an answered one: %q", whos)
	}
	for _, f := range got {
		if f.Small != (f.Who == "12 addresses") {
			t.Errorf("which are small: %+v", f)
		}
	}
}

// kind:small-scans shows the small scanners a line each, so that each has its own filter; kind:scanner keeps them
// one line, and -kind:small-scans leaves them out.
func TestSmallScansWord(t *testing.T) {
	var records []logs.Record
	for i := range SmallScans + 2 {
		for j, path := range []string{"/.env", "/.git/config", "/.aws/credentials"} {
			records = append(records, request(i*10+j, fmt.Sprintf("3fff:%x::1", i+1), "GET", path, 404, browser))
		}
	}
	records = append(records, request(200, "192.0.2.40", "GET", "/.env", 200, browser), request(201, "192.0.2.40", "GET", "/.git/config", 404, browser),
		request(202, "192.0.2.40", "GET", "/.aws/credentials", 404, browser))
	log := logs.Of(records...)
	scanners := func(text string) (out []Finding) {
		chosen, err := filter.Parse(text, noon, nil)
		if err != nil {
			t.Fatalf("%q: %v", text, err)
		}
		found, _ := FindKinds(log, all(log), nobody, chosen)
		for _, f := range found {
			if f.Kind == Scanner {
				out = append(out, f)
			}
		}
		return out
	}
	got := scanners("kind:small-scans")
	if len(got) != SmallScans+2 {
		t.Fatalf("kind:small-scans: %d findings, %+v", len(got), whos(got))
	}
	for _, f := range got {
		if !f.Small || f.Addresses != 1 || f.Filter != "client:"+f.Who || f.Requests != 3 {
			t.Errorf("kind:small-scans: %+v", f)
		}
	}
	for text, want := range map[string]int{
		"kind:\"small scans\"": SmallScans + 2, "kind:SMALL-SCANS": SmallScans + 2, "kind:small-scans,scanner": 2, "kind:scanner": 2,
		"": 2, "-kind:small-scans": 1, "-kind:small-scans kind:scanner": 1, "kind:scan*": 2, "kind:small-scans -kind:scanner": 0,
	} {
		if got := scanners(text); len(got) != want {
			t.Errorf("%q: %d scanner findings, not %d: %q", text, len(got), want, whos(got))
		}
	}
	// Scores and the rest are as they are without the word.
	plain := scanners("")
	for _, f := range plain {
		if f.Who == "192.0.2.40" && f.Small {
			t.Errorf("an answered one is no small scan: %+v", f)
		}
	}
	if !filter.OnlyKinds(SmallScansWord) || filter.OnlyKinds("client:192.0.2.1") || filter.OnlyKinds("") ||
		!filter.OnlyKinds("kind:a -kind:b") || filter.OnlyKinds("kind:a status:4xx") {
		t.Error("OnlyKinds")
	}
}

// A scanner's why says on how many days it came, or how long its one visit took; and its attack paths are only
// what counted.
func TestScannerWhy(t *testing.T) {
	kit := func(seconds int) []logs.Record {
		return []logs.Record{request(seconds, "192.0.2.50", "GET", "/.env", 404, browser), request(seconds+11, "192.0.2.50", "GET", "/.git/config", 404, browser)}
	}
	once := append(kit(0), request(5, "192.0.2.50", "GET", "/.aws/credentials", 404, browser))
	if got := find(Scanner, once...); len(got) != 1 || !strings.HasSuffix(got[0].Reason, ", in 11 s") {
		t.Errorf("one visit: %+v", got)
	}
	twice := append(kit(0), kit(6*24*3600)...)
	if got := find(Scanner, twice...); len(got) != 1 || !strings.HasSuffix(got[0].Reason, ", on 2 days") {
		t.Errorf("two visits six days apart: %+v", got)
	}
	daily := append(append(kit(0), kit(24*3600)...), kit(2*24*3600)...)
	if got := find(Scanner, daily...); len(got) != 1 || !strings.HasSuffix(got[0].Reason, ", on 3 days") {
		t.Errorf("every day: %+v", got)
	}
	// A probe path that the host has the software of doesn't count as an attack path.
	has := append(once, request(20, "192.0.2.50", "GET", "/wp-admin/x", 404, browser), request(21, "192.0.2.1", "GET", "/wp-login.php", 200, browser))
	if got := find(Scanner, has...); len(got) != 1 || !strings.Contains(got[0].Reason, "4 paths, 4 × 4xx, 3 attack paths") {
		t.Errorf("a probe path that didn't count: %+v", got)
	}
}

// Thousands of 404s on hundreds of paths are a scanner, also when it asks for enough that's there to stay under
// ScanShare. One missing asset asked for with each page isn't, and neither are thousands of 429s.
func TestScanErrors(t *testing.T) {
	var records []logs.Record
	for i := range 1400 {
		path, status := fmt.Sprintf("/catalog/item-%d", i%280), 404
		if i%5 == 0 {
			path, status = fmt.Sprintf("/catalog/page-%d", i%100), 200
		}
		records = append(records, request(i, "203.0.113.7", "GET", path, status, browser))
	}
	got := find(Scanner, records...)
	if len(got) != 1 || got[0].Who != "203.0.113.7" ||
		!strings.Contains(got[0].Reason, ", 1,120 not there on 224 paths, 80 % of its requests") {
		t.Errorf("%+v", got)
	}
	if got := find(Scanner, records[:1200]...); got != nil {
		t.Errorf("under ScanErrors: %+v", got)
	}
	asset := slices.Clone(records)
	for i := range asset {
		if asset[i].Status == 404 {
			asset[i].Path = "/static/missing.js"
		}
	}
	if got := find(Scanner, asset...); got != nil {
		t.Errorf("one missing asset: %+v", got)
	}
	limited := slices.Clone(records)
	for i := range limited {
		if limited[i].Status == 404 {
			limited[i].Status = 429
		}
	}
	if got := find(Scanner, limited...); got != nil {
		t.Errorf("slowed down: %+v", got)
	}
}
