package patterns

import (
	"cmp"
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
	"time"

	"github.com/infrahackers/tlog/internal/filter"
	"github.com/infrahackers/tlog/internal/format"
	"github.com/infrahackers/tlog/internal/geo"
	"github.com/infrahackers/tlog/internal/summary"
)

// A campaign of a provider: addresses all over its ranges that do the same in the same hour, each a scanner or
// each a burst, in so many networks that no network or wider range of them is a finding. It takes an ASN database,
// and without one nothing changes.
const (
	// ProviderTogether is how many of a provider's addresses, each by itself a scanner (without a 2xx for an attack
	// path) or a burst, within ProviderWindow from the first of them, make a campaign. A large provider has a few
	// unrelated scanners in any hour; ten acting alike in one hour is a campaign, and it's the number from which
	// small scanners are one line too (SmallScans).
	ProviderTogether = 10
	// ProviderWindow is how long from the first of them the others have to start in, for a campaign to begin: a
	// window, so that a large provider with scanners all day doesn't chain them into one. Once it has begun, a
	// campaign goes on as long as the next address that's in such a window starts at most ProviderWindow after
	// the one before: a campaign of three hours is one finding, not one for each hour. The addresses in between
	// that are in no such window (a large provider's unrelated scanners) aren't in it.
	ProviderWindow = time.Hour
	// ProviderFactor is how many times its usual a provider has to have in that window. Its usual is the median of
	// its scanners (or bursts) per ProviderWindow, over the requests looked at, and at least 1: a large provider
	// with scanners all day has ten in an hour now and then, unrelated, and a campaign is far more than its usual
	// hour. The median, as for an overload, so that a campaign doesn't raise its own usual: a provider whose
	// evening campaign made its average 3 an hour still has a usual of 1 when most of its hours have none, and its
	// ten in a morning hour are a campaign too. At least 1, so that a provider that's usually not there needs
	// ProviderTogether, as it always did.
	ProviderFactor = 5
)

// campaigns makes the findings about single addresses that are a provider's campaign into one finding each:
// those that are scanners, without a 2xx for an attack path, or bursts, of one provider, by ProviderWindow (see
// there). The others are kept as they are.
//
// from and to are the first and the last request that are looked at.
func (f *firstRound) campaigns(found []Finding, from, to int64) []Finding {
	if !f.log.Providers() {
		return found
	}
	type key struct {
		provider string
		kind     Kind
	}
	by := map[key][]int{}
	for i := range found {
		x := &found[i]
		if (x.Kind == Scanner && x.served == 0 || x.Kind == Burst) && x.Addresses == 1 && x.Provider != "" &&
			!x.campaign {
			k := key{x.Provider, x.Kind}
			by[k] = append(by[k], i)
		}
	}
	window := int64(f.lim.providerWindow)
	taken := make([]bool, len(found))
	var more []Finding
	keys := slices.SortedFunc(maps.Keys(by), func(a, b key) int {
		return cmp.Or(cmp.Compare(a.provider, b.provider), cmp.Compare(a.kind, b.kind))
	})
	for _, k := range keys {
		list := by[k]
		if len(list) < 2 {
			continue
		}
		slices.SortStableFunc(list, func(a, b int) int { return cmp.Compare(found[a].First, found[b].First) })
		// The windows of ProviderWindow from each of them that are enough for a campaign: those in one are in it.
		in := make([]bool, len(list))
		per := newPerWindow(found, list, from, to, window)
		most, factor := 0, 0.0
		for i, j := 0, 0; i < len(list); i++ {
			for j < len(list) && found[list[j]].First < found[list[i]].First+window {
				j++
			}
			// Its usual: the median of the other windows.
			n, usual := j-i, max(per.usualFrom(found[list[i]].First), 1)
			if n >= most {
				most, factor = n, float64(n)/usual
			}
			if n >= f.lim.providerTogether && float64(n) >= f.lim.providerFactor*usual {
				for m := i; m < j; m++ {
					in[m] = true
				}
			}
		}
		if len(list) >= f.lim.providerTogether {
			for i := 1; i < len(list); i++ {
				f.obs.add(kProviderWindow, float64(found[list[i]].First-found[list[i-1]].First)/float64(minute), false)
			}
		}
		// A campaign goes on while the next one that's in a window starts at most ProviderWindow after the one
		// before.
		var members []int
		last := int64(0)
		for i, m := range list {
			if !in[i] {
				continue
			}
			if len(members) > 0 && found[m].First-last > window {
				more = append(more, f.campaign(found, members, k.provider, k.kind))
				members = nil
			}
			members, last = append(members, m), found[m].First
			taken[m] = true
		}
		if len(members) > 0 {
			more = append(more, f.campaign(found, members, k.provider, k.kind))
		}
		if factor >= f.lim.providerFactor {
			f.obs.add(kProviderTogether, float64(most), false)
		}
		if most >= f.lim.providerTogether {
			f.obs.add(kProviderFactor, factor, false)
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

// perWindow is how many findings of a provider start in each ProviderWindow of the time that's looked at, from
// its start, for their median.
type perWindow struct {
	from, window int64
	windows      int
	count        map[int]int // by window, of those that have any
	sorted       []int       // the counts of those, lowest first
}

func newPerWindow(found []Finding, list []int, from, to, window int64) *perWindow {
	p := &perWindow{from: from, window: window, windows: int((to-from)/window) + 1, count: map[int]int{}}
	for _, m := range list {
		p.count[p.of(found[m].First)]++
	}
	p.sorted = slices.Sorted(maps.Values(p.count))
	return p
}

// of is the window a time is in.
func (p *perWindow) of(t int64) int { return int(min(max(t-p.from, 0)/p.window, int64(p.windows-1))) }

// usualFrom is the median per window of the other windows: all but the two that a window from t overlaps. With
// none left it's 0.
func (p *perWindow) usualFrom(t int64) float64 {
	w := p.of(t)
	left := []int{p.count[w]}
	if w+1 < p.windows {
		left = append(left, p.count[w+1])
	}
	n := p.windows - len(left)
	if n <= 0 {
		return 0
	}
	zeros := p.windows - len(p.sorted)
	at := func(i int) int { // in all windows, lowest first
		if i < zeros {
			return 0
		}
		return p.sorted[i-zeros]
	}
	// Where the two that are left out are in that order, and the one in the middle of the rest.
	var out []int
	for _, v := range left {
		i := 0 // the first 0
		if v > 0 {
			i, _ = slices.BinarySearch(p.sorted, v)
			i += zeros
		}
		if len(out) > 0 && v == left[0] {
			i = out[0] + 1 // the same count twice: the next one of it
		}
		out = append(out, i)
	}
	slices.Sort(out)
	k := n / 2
	for _, i := range out {
		if k >= i {
			k++
		}
	}
	return float64(at(k))
}

// campaign is the one finding for the findings of a provider's campaign.
func (f *firstRound) campaign(found []Finding, members []int, provider string, kind Kind) Finding {
	c := Finding{Kind: kind, Who: provider, Addresses: len(members), First: math.MaxInt64, campaign: true}
	networks := map[string]struct{}{}
	least, most, size := math.MaxInt, 0, 0
	country := found[members[0]].Country
	for _, m := range members {
		x := &found[m]
		c.Requests += x.Requests
		c.First, c.Last = min(c.First, x.First), max(c.Last, x.Last)
		networks[summary.Network(x.Who)] = struct{}{}
		if x.Country != country {
			country = ""
		}
		n := x.Requests // the requests in a burst's minute
		if x.agents != nil {
			if c.agents == nil {
				c.agents = map[uint32]int{}
			}
			addAgents(c.agents, x.agents)
		}
		if kind == Scanner {
			n, size = x.attackPaths, size+x.size
		}
		least, most = min(least, n), max(most, n)
		if x.src != nil {
			if c.src == nil {
				c.src = &source{}
			}
			c.src.clients = append(c.src.clients, x.src.clients...)
		}
	}
	c.Country = country
	each := format.Comma(most)
	if least != most {
		each = format.Comma(least) + "–" + each
	}
	from := c.First / minute * minute
	took := tookLong((c.Last/minute+1)*minute - from)
	acting := fmt.Sprintf("%s in %s: ", format.Plural(len(members), "address"), format.Plural(len(networks), "network"))
	if kind == Scanner {
		c.size = size
		c.Score = score(Scanner, size, true)
		attacks := ""
		if most > 0 {
			attacks = fmt.Sprintf(", %s attack paths each", each)
		}
		c.Reason = fmt.Sprintf("%sscanners%s, none answered with a 2xx, %s, within %s", acting, attacks,
			format.Plural(c.Requests, "request"), took)
	} else {
		c.Score = score(Burst, c.Requests, true)
		c.Reason = fmt.Sprintf("%s%s requests in 1 min each, %s in all, within %s", acting, each, format.Comma(c.Requests), took)
		f.nameAgent(&c)
	}
	c.Filter = filter.Join(append([]string{"asn:AS" + strconv.FormatUint(geo.ProviderNumber(provider), 10)},
		span(from, (c.Last/minute+1)*minute-from)...))
	return c
}
