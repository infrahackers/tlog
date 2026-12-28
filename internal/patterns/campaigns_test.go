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
