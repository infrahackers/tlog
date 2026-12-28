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
	// ProviderFactor is how many times its usual a provider has to have in that window: the scanners (or bursts)
	// of that provider in the rest of the requests looked at, per ProviderWindow. A large provider with scanners
	// all day has ten in an hour now and then, unrelated; a campaign is far more than its usual hour.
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
	windows := max(float64(to-from)/float64(window), 1) // in the requests looked at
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
		most, factor := 0, 0.0
		for i, j := 0, 0; i < len(list); i++ {
			for j < len(list) && found[list[j]].First < found[list[i]].First+window {
				j++
			}
			// Its usual: the others, over the rest of the time.
			n := j - i
			usual := float64(len(list)-n) / max(windows-1, 1)
			if n >= most {
				most, factor = n, float64(n)/max(usual, 1)
			}
			if n >= f.lim.providerTogether && float64(n) >= f.lim.providerFactor*max(usual, 1) {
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
	}
	c.Filter = filter.Join(append([]string{"asn:AS" + strconv.FormatUint(geo.ProviderNumber(provider), 10)},
		span(from, (c.Last/minute+1)*minute-from)...))
	return c
}
