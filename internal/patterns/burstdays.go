package patterns

import (
	"cmp"
	"fmt"
	"maps"
	"math"
	"net/netip"
	"slices"
	"time"

	"github.com/infrahackers/tlog/internal/filter"
	"github.com/infrahackers/tlog/internal/format"
)

// The bursts of one network within a day are one finding: a /24 with a burst of two addresses and four of single
// addresses, hours apart in one night, was five lines that each said a little of the same.
const (
	// BurstDayGap is how long after the one before a network's next burst may come to be in the same finding. Not
	// BurstGap's minutes: those make one burst of addresses that take turns, and these are bursts that come back
	// in the hours of one night or one working day. Twelve hours, so that the bursts of one night (23:00 to 06:00)
	// are one, and those of the next night, seventeen hours later, another.
	BurstDayGap = 12 * time.Hour
	// BurstDaySpan is how long from the first of them a finding goes on at most: a day, so that a network that's
	// busy every few hours all week has a finding for each day, and its why can say from when to when by the clock.
	BurstDaySpan = 24 * time.Hour
)

// networkOf is the network a burst finding is about: the one it names, or that of the address it names, a /24
// (/48).
func networkOf(who string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(who); err == nil {
		return p.Masked(), true
	}
	a, family, ok := address(who)
	if !ok {
		return netip.Prefix{}, false
	}
	p, err := a.Prefix(widths[family][0])
	return p, err == nil
}

// burstDays makes the bursts of one network that come within BurstDayGap of each other, within BurstDaySpan of the
// first, one finding: those of single addresses and of the network, and of its narrower networks and addresses for a
// wider range that has a burst. A provider's campaign stays as it is. It scores as the biggest of them, as a network
// does: by its biggest burst and not by them all, so that a network that's busy all day doesn't outrank a real
// burst.
func (f *firstRound) burstDays(found []Finding) []Finding {
	prefix := map[int]netip.Prefix{}
	var wide []netip.Prefix
	for i := range found {
		x := &found[i]
		if x.Kind != Burst || x.campaign {
			continue
		}
		p, ok := networkOf(x.Who)
		if !ok {
			continue
		}
		prefix[i] = p
		if b := p.Bits(); p.Addr().Is4() && b < widths[0][0] || !p.Addr().Is4() && b < widths[1][0] {
			wide = append(wide, p)
		}
	}
	// Each in the widest range with a burst that it's in.
	by := map[netip.Prefix][]int{}
	for i, p := range prefix {
		in := p
		for _, w := range wide {
			if w.Bits() < in.Bits() && w.Contains(p.Addr()) {
				in = w
			}
		}
		by[in] = append(by[in], i)
	}
	gap, span := int64(f.lim.burstDayGap), int64(BurstDaySpan)
	taken := make([]bool, len(found))
	var more []Finding
	for _, network := range slices.SortedFunc(maps.Keys(by), func(a, b netip.Prefix) int {
		return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
	}) {
		list := by[network]
		if len(list) < 2 {
			continue
		}
		slices.SortFunc(list, func(a, b int) int { return cmp.Or(cmp.Compare(found[a].First, found[b].First), a-b) })
		for i := 1; i < len(list); i++ {
			f.obs.add(kBurstDayGap, float64(found[list[i]].First-found[list[i-1]].First)/float64(time.Hour), false)
		}
		from := 0
		for i := 1; i <= len(list); i++ {
			if i < len(list) && found[list[i]].First-found[list[i-1]].First <= gap &&
				found[list[i]].First-found[list[from]].First < span {
				continue
			}
			if i-from >= 2 {
				for _, m := range list[from:i] {
					taken[m] = true
				}
				more = append(more, f.burstDay(found, list[from:i], network.String()))
			}
			from = i
		}
	}
	if len(more) == 0 {
		return found
	}
	out := make([]Finding, 0, len(found))
	for i := range found {
		if !taken[i] {
			out = append(out, found[i])
		}
	}
	return append(out, more...)
}

// burstDay is the one finding for the bursts of a network within a day.
func (f *firstRound) burstDay(found []Finding, members []int, network string) Finding {
	d := Finding{Kind: Burst, Who: network, First: math.MaxInt64, agents: map[uint32]int{}}
	most := 0
	country, provider := found[members[0]].Country, found[members[0]].Provider
	for _, m := range members {
		x := &found[m]
		d.Requests += x.Requests
		d.Addresses += x.Addresses
		d.First, d.Last = min(d.First, x.First), max(d.Last, x.Last)
		most = max(most, x.Requests)
		addAgents(d.agents, x.agents)
		if x.Country != country {
			country = ""
		}
		if x.Provider != provider {
			provider = ""
		}
	}
	d.Country, d.Provider = country, provider
	d.Score = score(Burst, most, true)
	clock := func(t int64) string { return time.Unix(0, t).Format("15:04") }
	d.Reason = fmt.Sprintf("%d bursts between %s and %s, %s in their minutes, the biggest %s", len(members),
		clock(d.First), clock(found[members[len(members)-1]].First), format.Plural(d.Requests, "request"),
		format.Comma(most))
	f.nameAgent(&d)
	from := d.First / minute * minute
	d.Filter = filter.Join(append([]string{"client:" + network}, span(from, (d.Last/minute+1)*minute-from)...))
	return d
}
