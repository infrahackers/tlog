package patterns

import (
	"bytes"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/infrahackers/tlog/internal/filter"
	"github.com/infrahackers/tlog/internal/logs"
)

// withoutSource leaves out what only --measure keeps, and what only fold needs, to compare findings with those of
// Find.
func withoutSource(found []Finding) []Finding {
	out := slices.Clone(found)
	for i := range out {
		out[i].src, out[i].clients, out[i].agents = nil, nil, nil
	}
	return out
}

// Loose, the rounds count more than the limits pick, for --measure; the findings are the same as Find's.
func TestLooseFindsTheSame(t *testing.T) {
	scanners := logOf(t, Scanners(noon, 400))
	for name, log := range map[string]*logs.Log{"demo": demoLog(), "scanners": scanners, "many paths": manyPaths()} {
		want, _ := findAll(log, all(log), nobody, nil, unfolding{})
		j, ok := newJudge(log, all(log), nobody, nil, true)
		if !ok {
			t.Fatal("stopped")
		}
		got, ok := j.judge(&defaults, newObserver())
		got = fold(got, &defaults)
		sortFindings(got)
		if !ok || fmt.Sprint(withoutSource(got)) != fmt.Sprint(want) {
			t.Errorf("%s: loose finds\n%v\nnot\n%v", name, got, want)
		}
		// The same limits again, from what was kept: the same once more.
		again, _ := j.judge(&defaults, nil)
		again = fold(again, &defaults)
		sortFindings(again)
		if fmt.Sprint(withoutSource(again)) != fmt.Sprint(want) {
			t.Errorf("%s: again finds\n%v", name, again)
		}
	}
}

// texts are the clients, hosts, paths and agents of a log.
func texts(log *logs.Log) map[string]bool {
	out := map[string]bool{}
	for i := range log.Len() {
		r := log.At(i)
		for _, id := range []uint32{r.Client, r.Host, r.Path, r.Agent} {
			out[log.Strings.Text(id)] = true
		}
	}
	return out
}

// What --measure prints has no address, host, path or agent of the log in it: it's to be shared.
func TestMeasureSharesNothing(t *testing.T) {
	log := demoLog()
	m, ok := MeasureWatched(log, all(log), nobody, nil, nil, nil)
	if !ok {
		t.Fatal("stopped")
	}
	var out bytes.Buffer
	if err := m.Write(&out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for s := range texts(log) {
		// Short ones, such as "/", are in any text.
		if len(s) >= 4 && strings.Contains(text, s) {
			t.Errorf("%q is in what --measure prints", s)
		}
	}
	for _, re := range []string{`\d+\.\d+\.\d+\.\d+`, `[0-9a-f]+:[0-9a-f]*:`, `example`, `\.(org|net|com)\b`} {
		if found := regexp.MustCompile(re).FindString(text); found != "" {
			t.Errorf("%s: %q is in what --measure prints", re, found)
		}
	}
	for _, want := range []string{"\nScanAttacks = 3, at least\n", "← the threshold", "\nQuietShare = 0.1, at most\n",
		"Looked at 34,", "\n  scanners: ", " at 3 (now), ", "\nP5, a bonus of 10 % ", "\n  all  "} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in\n%s", want, text)
		}
	}
	if len(m.Rules) != int(knobCount) || len(m.Kinds) == 0 {
		t.Errorf("%d rules, %d kinds", len(m.Rules), len(m.Kinds))
	}
}

// A scanner with two attack paths is just under ScanAttacks: --measure counts it at 2, and --near names it.
func TestMeasureAndNear(t *testing.T) {
	var records []logs.Record
	for i, path := range []string{"/.env", "/.git/config", "/.env", "/.git/config"} {
		records = append(records, request(i, "203.0.113.5", "GET", path, 404, browser))
	}
	records = append(records, request(10, "198.51.100.9", "GET", "/.env", 404, browser),
		request(11, "198.51.100.9", "GET", "/.aws/credentials", 404, browser))
	for i := range 20 {
		records = append(records, request(20+i, fmt.Sprintf("192.0.2.%d", i+1), "GET", "/", 200, browser))
	}
	log := logs.Of(records...)
	if got := find(Scanner, records...); len(got) != 1 || got[0].Who != "203.0.113.5" {
		t.Fatalf("scanners: %+v", got)
	}
	m, ok := MeasureWatched(log, all(log), nobody, nil, nil, nil)
	if !ok {
		t.Fatal("stopped")
	}
	r := m.Rules[kScanAttacks]
	if r.Steps != [3]Step{{"2", 2}, {"3", 1}, {"4", 1}} {
		t.Errorf("steps: %+v", r.Steps)
	}
	counts := map[string]int{}
	for _, b := range r.Buckets {
		counts[b.Label] = b.N[0]
	}
	if counts["2"] != 1 || counts["4"] != 1 || counts["3"] != 0 {
		t.Errorf("buckets: %+v", r.Buckets)
	}
	near, ok := NearWatched(log, all(log), nobody, nil, nil, nil)
	if !ok || len(near) != 1 || near[0].Who != "198.51.100.9" || !strings.HasPrefix(near[0].Reason, "near ScanAttacks 2, now 3: ") {
		t.Errorf("near: %+v", near)
	}
	// kind: words choose them.
	chosen, err := filter.Parse("kind:scraper", noon, nil)
	if err != nil {
		t.Fatal(err)
	}
	if near, _ := NearWatched(log, all(log), nobody, chosen, nil, nil); len(near) != 0 {
		t.Errorf("near scrapers: %+v", near)
	}
}

// The days of a finding are the UTC dates of its requests, and the bonus for them is only measured.
func TestDays(t *testing.T) {
	var records []logs.Record
	for d := range 3 {
		for i, path := range []string{"/.env", "/.git/config", "/wp-config.php.bak"} {
			r := request(i, "203.0.113.5", "GET", path, 404, "curl/8.0")
			r.Time = time.Date(2026, 12, 20+2*d, 23, 59, 0, 0, time.UTC).Add(time.Duration(i) * time.Second).UnixNano()
			records = append(records, r)
		}
	}
	log := logs.Of(records...)
	m, ok := MeasureWatched(log, all(log), nobody, nil, nil, nil)
	if !ok {
		t.Fatal("stopped")
	}
	got := map[string][5]int{}
	for _, k := range m.Kinds {
		got[k.Kind] = k.Days
	}
	// The scanner, and the script that curl is: their requests are on 3 dates, each just before midnight.
	if got["scanner"] != [5]int{0, 0, 1, 0, 0} || got["script"] != [5]int{0, 0, 1, 0, 0} || m.Days != 5 {
		t.Errorf("days: %+v, %d dates", m.Kinds, m.Days)
	}
	if find(Scanner, records...)[0].Score != score(Scanner, 9+3*9, false) {
		t.Error("the bonus is in the score")
	}

	for days, want := range map[int]float64{0: 10, 1: 10, 2: 11, 3: 12, 5: 14, 6: 15, 30: 15} {
		if got := dayBonus(10, days); got != want {
			t.Errorf("%d days: %.1f, not %.1f", days, got, want)
		}
	}
	// One that's seen on many days moves up past those that score a little more.
	var found []Finding
	var days []int
	for i := range 25 {
		found = append(found, Finding{Kind: Scanner, Score: float64(100 - i)})
		days = append(days, 1)
	}
	found = append(found, Finding{Kind: Logins, Score: 70})
	days = append(days, 8)
	kinds := kindDays(found, days)
	if len(kinds) != 2 || kinds[1].In != [2]int{1, 0} || kinds[0].Out != [2]int{1, 0} || kinds[1].Days != [5]int{0, 0, 0, 0, 1} {
		t.Errorf("%+v", kinds)
	}
}

// The buckets are around the threshold, and a value is in the one it's in.
func TestBuckets(t *testing.T) {
	labels := func(id knobID) (out []string) {
		for _, b := range knobs[id].buckets() {
			if b.threshold {
				out = append(out, "*"+b.label)
			} else {
				out = append(out, b.label)
			}
		}
		return out
	}
	for id, want := range map[knobID]string{
		kScanAttacks: "0 1 2 *3 4 5–6 7–30 >30",
		kLoginPosts:  "0 1–5 6–8 9 *10 11 12–20 21–100 >100",
		kLoginShare:  "<0.175 0.175–0.35 0.35–0.7 *≥0.7",
		kScrapePages: "<25 25–50 50–100 *100–200 200–400 400–1,000 ≥1,000",
		kQuietShare:  "0 ≤0.01 0.01–0.025 0.025–0.05 *0.05–0.1 0.1–0.2 0.2–0.4 >0.4",
	} {
		if got := strings.Join(labels(id), " "); got != want {
			t.Errorf("%s: %q, not %q", knobs[id].name, got, want)
		}
	}
	b := knobs[kQuietShare].buckets()
	for v, want := range map[float64]string{0: "0", 0.1: "0.05–0.1", 0.11: "0.1–0.2", 3: ">0.4"} {
		if got := b[bucketOf(b, v, true)].label; got != want {
			t.Errorf("%g: %s, not %s", v, got, want)
		}
	}
	for id, want := range map[knobID][2]float64{
		kScanAttacks: {2, 4}, kScanShare: {0.45, 0.95}, kSmallScan: {50, 200}, kQuietShare: {0.2, 0.05},
		kAgentRequests: {10, 2.5}, kTogether: {2, 4},
	} {
		if looser, stricter := knobs[id].steps(); [2]float64{looser, stricter} != want {
			t.Errorf("%s: %g and %g", knobs[id].name, looser, stricter)
		}
	}
}

// Asked to stop, --measure and --near stop.
func TestMeasureStops(t *testing.T) {
	log := demoLog()
	for _, at := range []int{1, 5, 30} {
		asked := 0
		carryOn := func() bool { asked++; return asked < at }
		if m, ok := MeasureWatched(log, all(log), nobody, nil, nil, carryOn); ok || m != nil {
			t.Errorf("measure, stopped at %d: %v", at, ok)
		}
		asked = 0
		if near, ok := NearWatched(log, all(log), nobody, nil, nil, carryOn); ok || near != nil {
			t.Errorf("near, stopped at %d: %v", at, ok)
		}
	}
}
