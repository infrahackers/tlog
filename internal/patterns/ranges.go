package patterns

import (
	"net/netip"
	"slices"
	"time"

	"github.com/infrahackers/tlog/internal/format"
	"github.com/infrahackers/tlog/internal/logs"
)

// How wide the network of addresses that act together is. They're looked for in a /24 (a /48 for IPv6) first, as
// that's what one customer of a provider mostly has. A scanner with addresses all over a provider's range has one
// or two in each /24, and so stayed under every threshold: its range is found by going wider a step at a time.
const (
	// WideAddresses is the share of the addresses seen in a wider range that have to be doing it, and
	// WideRequests the share of the range's requests that have to be theirs. A finding names its range, Enter
	// filters on it, and it may end up blocked: so the range has to be theirs, not one they share with visitors.
	// Two in three of the addresses allows for a neighbour or two that happen to do something else. Half of the
	// requests is the lower of the two, because one visitor asks for many more pages than a scanner needs: where
	// the others in the range ask for more than the addresses doing it, the range isn't theirs.
	WideAddresses = 2.0 / 3
	WideRequests  = 1.0 / 2
	// WideTogether is how many addresses a wider range takes, one more than a /24: in a provider's range, three
	// unrelated scanners are easily found.
	WideTogether = Together + 1
	// WideGap is how long apart the addresses of a wider range may start, the one after the other: those that a
	// job is spread over start within minutes of each other, and unrelated scanners in a provider's range come
	// and go over days. The addresses are put in order of their first request, and a gap of more than this
	// splits them; the largest group that's left is the range's. A gap and not a window, so that a job that takes
	// an hour or more to start all its addresses is still one.
	WideGap = 15 * time.Minute
)

// widths are the networks that addresses can act together in, the narrowest first: for IPv4 and for IPv6. Never
// wider than a /16 or a /32, which is what a provider has: wider than that says nothing about who it is.
var widths = [2][3]int{{24, 20, 16}, {48, 40, 32}}

// together is addresses that do the same: those of one network, or one by itself.
type together struct {
	name     string   // the network; "" for one address by itself
	members  []uint32 // the places of its clients
	networks int      // how many of the narrowest networks they're in; more than 1 for a wider range
}

// about is what was seen in a wider range, of everybody.
type about struct {
	addresses, requests int
	home                bool // one of the home addresses is in it
}

// ranger finds the networks of addresses that act together.
type ranger struct {
	table   *logs.Table
	clients []client
	seen    map[netip.Prefix]*about // the wider ranges that were asked about
	lim     *limits                 // Together and WideTogether; the defaults when nil
}

// limits are its limits.
func (r *ranger) limits() *limits {
	if r.lim == nil {
		return &defaults
	}
	return r.lim
}

// narrowest counts, for each of the narrowest networks (a /24, a /48), how many of the clients doing something
// are in it.
func (r *ranger) narrowest(doing []uint32) map[netip.Prefix]int {
	in := map[netip.Prefix]int{}
	for _, c := range doing {
		if a, family, ok := address(r.table.Text(r.clients[c].id)); ok {
			prefix, _ := a.Prefix(widths[family][0])
			in[prefix]++
		}
	}
	return in
}

func address(text string) (netip.Addr, int, bool) {
	a, err := netip.ParseAddr(text)
	if err != nil {
		return a, 0, false
	}
	a = a.Unmap().WithZone("")
	if a.Is4() {
		return a, 0, true
	}
	return a, 1, true
}

// group puts the clients that each do some of one thing together by their network, and gives the rest back as
// they are, one by one. A network is as wide as the addresses doing it reach, and no wider:
//
//   - In a /24 (/48) it takes Together addresses, as it always did; TogetherAttacks when each of them asked for
//     attack paths.
//   - A wider range takes WideTogether addresses that started together (see WideGap), in at least two of the
//     networks a step narrower: with one, that one says it more exactly. And the range has to be theirs:
//     WideAddresses of the addresses seen in it are doing it, with WideRequests of its requests, and none of the
//     home addresses is in it.
//   - The widest range that does is the one, and the narrower ones in it aren't findings beside it. Those of its
//     addresses that didn't start with the others can be in a narrower one.
func (r *ranger) group(doing []uint32) (out []together) {
	return r.groupWhen(doing, nil)
}

// timing is when the addresses of a network have to have done something to have done it together: those that did
// it at most gap after the one before are together, in the order of at (see started).
type timing struct {
	at  func(c uint32) int64
	gap int64
}

// startedTiming is the timing of group: the addresses of a wider range started together (WideGap); in a /24 (/48) it
// doesn't matter when.
var startedTiming = &timing{gap: int64(WideGap)}

// groupWhen is group with when the addresses have to have done it, at every width; nil for group's timing.
func (r *ranger) groupWhen(doing []uint32, w *timing) (out []together) {
	least, wide := r.limits().together, r.limits().wideTogether()
	wider := w
	if wider == nil {
		wider = startedTiming
	}
	type place struct {
		address netip.Addr
		family  int
	}
	places := make(map[uint32]place, len(doing))
	var levels [3]map[netip.Prefix][]uint32
	for l := range levels {
		levels[l] = map[netip.Prefix][]uint32{}
	}
	for _, c := range doing {
		a, family, ok := address(r.table.Text(r.clients[c].id))
		if !ok {
			continue
		}
		places[c] = place{a, family}
		for l := range levels {
			prefix, _ := a.Prefix(widths[family][l])
			levels[l][prefix] = append(levels[l][prefix], c)
		}
	}
	// The wider ranges with enough addresses, in more than one narrower network.
	networks := func(members []uint32, level int) int {
		in := map[netip.Prefix]struct{}{}
		for _, c := range members {
			prefix, _ := places[c].address.Prefix(widths[places[c].family][level])
			in[prefix] = struct{}{}
		}
		return len(in)
	}
	var ask []netip.Prefix
	for l := 1; l < len(levels); l++ {
		for prefix, members := range levels[l] {
			if len(members) >= wide {
				members = r.started(members, wider)
			}
			if len(members) < wide || networks(members, l-1) < 2 {
				delete(levels[l], prefix)
				continue
			}
			levels[l][prefix] = members
			if r.seen[prefix] == nil {
				ask = append(ask, prefix)
			}
		}
	}
	r.look(ask)
	theirs := func(prefix netip.Prefix, members []uint32) bool {
		all := r.seen[prefix]
		requests := 0
		for _, c := range members {
			requests += int(r.clients[c].requests)
		}
		return !all.home && float64(len(members)) >= WideAddresses*float64(all.addresses) &&
			float64(requests) >= WideRequests*float64(all.requests)
	}
	taken := map[uint32]bool{}
	for l := len(levels) - 1; l >= 0; l-- {
		for prefix, members := range levels[l] {
			members = slices.DeleteFunc(members, func(c uint32) bool { return taken[c] })
			if l == 0 && w != nil && len(members) >= 2 {
				members = r.started(members, w)
			}
			if l == 0 && !r.enough(members, least) ||
				l > 0 && (len(members) < wide || networks(members, l-1) < 2 || !theirs(prefix, members)) {
				continue
			}
			for _, c := range members {
				taken[c] = true
			}
			out = append(out, together{name: prefix.String(), members: members, networks: networks(members, 0)})
		}
	}
	for _, c := range doing {
		if !taken[c] {
			out = append(out, together{members: []uint32{c}})
		}
	}
	return out
}

// enough reports whether the addresses of a /24 (/48) are enough to act together: Together of them, or
// TogetherAttacks when each of them asked for attack paths. One address is never a network.
func (r *ranger) enough(members []uint32, least int) bool {
	if len(members) >= least {
		return true
	}
	if len(members) < max(r.limits().togetherAttacks, 2) {
		return false
	}
	for _, c := range members {
		if r.clients[c].attacks == 0 {
			return false
		}
	}
	return true
}

// started gives the largest group of addresses that did it together: in the order of when they did (their first
// request, unless w says otherwise), with no more than w's gap between the one and the next. Of two as large, the
// first.
func (r *ranger) started(members []uint32, w *timing) []uint32 {
	at := w.at
	if at == nil {
		at = func(c uint32) int64 { return r.clients[c].first }
	}
	sorted := slices.Clone(members)
	slices.SortFunc(sorted, func(a, b uint32) int {
		if d := at(a) - at(b); d != 0 {
			return int(d>>63 | 1)
		}
		return int(a) - int(b)
	})
	var best []uint32
	from := 0
	for i := 1; i <= len(sorted); i++ {
		if i == len(sorted) || at(sorted[i])-at(sorted[i-1]) > w.gap {
			if i-from > len(best) {
				best = sorted[from:i]
			}
			from = i
		}
	}
	return best
}

// look counts what was seen in wider ranges: every address in them and its requests, whatever it did. It reads
// all the clients once, and only when there's a range to ask about.
func (r *ranger) look(ranges []netip.Prefix) {
	if len(ranges) == 0 {
		return
	}
	if r.seen == nil {
		r.seen = map[netip.Prefix]*about{}
	}
	var bits [2][]int // the widths that are asked about, for IPv4 and IPv6
	for _, prefix := range ranges {
		r.seen[prefix] = &about{}
		family := 1
		if prefix.Addr().Is4() {
			family = 0
		}
		bits[family] = appendOnce(bits[family], prefix.Bits())
	}
	asked := make(map[netip.Prefix]*about, len(ranges))
	for _, prefix := range ranges {
		asked[prefix] = r.seen[prefix]
	}
	for i := range r.clients {
		c := &r.clients[i]
		a, family, ok := address(r.table.Text(c.id))
		if !ok {
			continue
		}
		for _, width := range bits[family] {
			prefix, _ := a.Prefix(width)
			all := asked[prefix]
			if all == nil {
				continue
			}
			if c.home {
				all.home = true
				continue
			}
			all.addresses++
			all.requests += int(c.requests)
		}
	}
}

func appendOnce(list []int, n int) []int {
	for _, have := range list {
		if have == n {
			return list
		}
	}
	return append(list, n)
}

// acting is how a finding says that it's about several addresses: of one network, or of a wider range.
func (t *together) acting() string {
	switch {
	case t.name == "":
		return ""
	case t.networks > 1:
		return format.Comma(t.networks) + " networks, " + format.Comma(len(t.members)) + " addresses: "
	}
	return format.Comma(len(t.members)) + " addresses: "
}
