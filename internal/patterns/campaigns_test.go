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

// scanOf is a small scan from an address of a provider: four attack paths, the first at a time after noon.
func scanOf(after time.Duration, client, provider string) (out []logs.Record) {
	for i, path := range []string{"/.env", "/.git/config", "/.aws/credentials", "/.env.bak"} {
		r := at(after+time.Duration(i)*time.Second, client, "www.example.org", path, 404, browser, "")
		r.ASN = provider
		out = append(out, r)
	}
	return out
}

// visitors are forty addresses in the same /32 as the campaigns, with twelve requests each in four minutes: the
// range is not the campaign's, and they're the usual clients that a burst is compared with.
func visitors() (out []logs.Record) {
	for c := range 40 {
		for i := range 12 {
			out = append(out, at(time.Duration(i)*20*time.Second, fmt.Sprintf("2001:db8:ff%02x::1", c), "www.example.org", "/", 200, browser, ""))
		}
	}
	return out
}

// Addresses of a provider all over its ranges that each scan, in the same hour, are one finding; fewer, without an
// ASN database, or with as many in every hour, they stay what they were.
func TestCampaigns(t *testing.T) {
	const cloud = "AS64496 Example Cloud"
	campaign := func(n int, provider string) (out []logs.Record) {
		out = visitors()
		for i := range n {
			out = append(out, scanOf(time.Duration(i)*2*time.Minute, fmt.Sprintf("2001:db8:%x::1", (i+1)<<8), provider)...)
		}
		return out
	}
	records := campaign(ProviderTogether+2, cloud)
	got := find(Scanner, sorted(records)...)
	from := noon.Local()
	if len(got) != 1 || got[0].Who != cloud || got[0].Provider != "" || got[0].Addresses != 12 || got[0].Requests != 48 ||
		got[0].Small || got[0].Reason != "12 addresses in 12 networks: scanners, 4 attack paths each, none answered with a 2xx, 48 requests, within 23 min" ||
		got[0].Filter != fmt.Sprintf("asn:AS64496 since:%s until:%s", from.Format("2006-01-02T15:04"), from.Add(23*time.Minute).Format("2006-01-02T15:04")) ||
		got[0].Score != score(Scanner, 12*(4+3*4), true) {
		t.Errorf("a campaign: %+v", got)
	}
	// Enter on it shows its requests.
	log := logs.Of(sorted(records)...)
	if chosen, err := filter.Parse(got[0].Filter, noon, nil); err != nil || len(chosen.On(log).All()) != 48 {
		t.Errorf("%q: %v", got[0].Filter, err)
	}
	// Nine are small scanners, each by itself.
	if got := find(Scanner, sorted(campaign(ProviderTogether-1, cloud))...); len(got) != ProviderTogether-1 || got[0].Addresses != 1 {
		t.Errorf("nine: %+v", got)
	}
	// Without an ASN database nothing is a campaign: they're the small scans.
	small := func(got []Finding) bool {
		return len(got) == 1 && got[0].Small && got[0].Addresses == ProviderTogether+2
	}
	if got := find(Scanner, sorted(campaign(ProviderTogether+2, ""))...); !small(got) {
		t.Errorf("without providers: %+v", got)
	}
	// Two providers aren't one.
	mixed := campaign(ProviderTogether+2, cloud)
	for i := range mixed {
		if mixed[i].ASN != "" && mixed[i].Time < noon.Add(12*time.Minute).UnixNano() {
			mixed[i].ASN = "AS64497 Example Hosting"
		}
	}
	if got := find(Scanner, sorted(mixed)...); !small(got) {
		t.Errorf("two providers: %+v", got)
	}
	// A provider with ten scanners in every hour of a day has no campaign: that's its usual.
	daily := visitors()
	for i := range 240 {
		daily = append(daily, scanOf(time.Duration(i)*6*time.Minute, fmt.Sprintf("2001:db8:%x:%x::1", i/200+1, i%200), cloud)...)
	}
	if got := find(Scanner, sorted(daily)...); slices.ContainsFunc(got, func(f Finding) bool { return f.Who == cloud }) {
		t.Errorf("every hour: %+v", got)
	}
}

// Bursts of a provider's addresses all over its ranges, in the same hour, are one finding too.
func TestBurstCampaign(t *testing.T) {
	records := visitors()
	for a := range 12 {
		for i := range 300 {
			r := at(time.Hour+time.Duration(a)*3*time.Minute+time.Duration(i)*100*time.Millisecond, fmt.Sprintf("2001:db8:%x::1", (a+1)<<8),
				"www.example.org", "/", 200, browser, "")
			r.ASN = "AS64496 Example Cloud"
			records = append(records, r)
		}
	}
	got := find(Burst, sorted(records)...)
	if len(got) != 1 || got[0].Who != "AS64496 Example Cloud" || got[0].Addresses != 12 || got[0].Requests != 3600 ||
		!strings.HasPrefix(got[0].Reason, "12 addresses in 12 networks: 300 requests in 1 min each, 3,600 in all, within ") ||
		got[0].Score != score(Burst, 3600, true) {
		t.Errorf("%+v", got)
	}
}

// A campaign that goes on for hours is one finding, as long as each next address starts within ProviderWindow of
// the one before; an address after it that's in no window of ten isn't in it, and a campaign two hours later is
// another.
func TestCampaignOfHours(t *testing.T) {
	const cloud = "AS64496 Example Cloud"
	records := visitors()
	addresses := 0
	scan := func(after time.Duration, n int) {
		for range n {
			addresses++
			records = append(records, scanOf(after, fmt.Sprintf("2001:db8:%x::1", addresses<<8), cloud)...)
			after += 6 * time.Minute
		}
	}
	scan(0, 30)                         // ten an hour, for three hours
	scan(3*time.Hour+44*time.Minute, 1) // fifty minutes after the last: by itself
	scan(8*time.Hour, 12)               // another, hours later
	// A day of other requests, so that the usual is low.
	records = append(records, at(30*time.Hour, "2001:db8:ff00::1", "www.example.org", "/", 200, browser, ""))
	got := find(Scanner, sorted(records)...)
	slices.SortFunc(got, func(a, b Finding) int { return int(a.First - b.First) })
	if len(got) != 3 || got[0].Addresses != 30 || got[0].Who != cloud ||
		!strings.HasSuffix(got[0].Reason, ", within 2 h 55 min") || got[1].Addresses != 1 || got[2].Addresses != 12 {
		for _, f := range got {
			t.Logf("%s %d %s", f.Who, f.Addresses, f.Reason)
		}
		t.Fatalf("%d findings", len(got))
	}
	from := time.Unix(0, got[0].First).Local()
	if got[0].Filter != fmt.Sprintf("asn:AS64496 since:%s until:%s", from.Format("2006-01-02T15:04"),
		from.Add(175*time.Minute).Format("2006-01-02T15:04")) {
		t.Errorf("its filter: %s", got[0].Filter)
	}
}

// The usual of a provider is the median of its other windows, as counting them by hand gives.
func TestUsualFrom(t *testing.T) {
	seed := uint64(7)
	next := func(n int) int {
		seed = seed*6364136223846793005 + 1442695040888963407
		return int(seed>>33) % n
	}
	for range 200 {
		windows, window := 1+next(12), int64(time.Hour)
		var found []Finding
		var list []int
		for range next(40) {
			list = append(list, len(found))
			found = append(found, Finding{First: int64(next(windows)) * window})
		}
		p := newPerWindow(found, list, 0, int64(windows-1)*window, window)
		for w := range windows {
			var others []int
			for o := range windows {
				if o != w && o != w+1 {
					others = append(others, p.count[o])
				}
			}
			want := 0.0
			if len(others) > 0 {
				slices.Sort(others)
				want = float64(others[len(others)/2])
			}
			if got := p.usualFrom(int64(w) * window); got != want {
				t.Fatalf("%d windows %v, window %d: %v, not %v", windows, p.count, w, got, want)
			}
		}
	}
}

// A provider's usual is its median window, so that a campaign doesn't raise it: after an evening campaign, its
// twelve in a morning hour are one too. Unrelated scanners spread over days, three an hour, are none.
func TestUsualIsTheMedian(t *testing.T) {
	const cloud = "AS64496 Example Cloud"
	addresses := 0
	scanner := func(after time.Duration) []logs.Record {
		addresses++
		return scanOf(after, fmt.Sprintf("3fff:%x::1", addresses), cloud) // 3fff::/20 is for documentation too
	}
	records := visitors()
	for i := range 70 {
		records = append(records, scanner(6*time.Hour+time.Duration(i)*150*time.Second)...)
	}
	for i := range 12 {
		records = append(records, scanner(20*time.Hour+time.Duration(i)*3*time.Minute)...)
	}
	records = append(records, at(26*time.Hour, "2001:db8:ff00::1", "www.example.org", "/", 200, browser, ""))
	got := find(Scanner, sorted(records)...)
	slices.SortFunc(got, func(a, b Finding) int { return int(a.First - b.First) })
	if len(got) != 2 || got[0].Addresses != 70 || got[1].Addresses != 12 || got[1].Who != cloud {
		for _, f := range got {
			t.Logf("%s %d %s", f.Who, f.Addresses, f.Reason)
		}
		t.Errorf("%d findings", len(got))
	}

	// Three an hour on average, at random, for 70 hours: in some hours more, never a campaign.
	records, addresses = visitors(), 0
	seed := uint64(1)
	for range 210 {
		seed = seed*6364136223846793005 + 1442695040888963407
		records = append(records, scanner(time.Duration(seed>>33%uint64(70*time.Hour/time.Second))*time.Second)...)
	}
	if got := find(Scanner, sorted(records)...); slices.ContainsFunc(got, func(f Finding) bool { return f.Who == cloud }) {
		t.Errorf("three an hour: %+v", got)
	}
}
