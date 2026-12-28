package patterns

import (
	"bufio"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/infrahackers/tlog/internal/filter"
	"github.com/infrahackers/tlog/internal/format"
	"github.com/infrahackers/tlog/internal/logs"
	"github.com/infrahackers/tlog/internal/pairs"
)

// This file is tlog patterns --measure and --near: how the thresholds fit a log. --measure gives counts only, so
// that what it prints can be shared: no address, network, host, path, agent, country or provider, not even the
// most of one. --near gives what's just under a threshold, as findings, to look at where the log is.
//
// Both use the rules themselves, never a copy of them: the rules tell an observer what they measure, and are
// run again with a threshold a step lower and higher (see judge).

// knobID is a threshold that --measure looks at.
type knobID uint8

const (
	kScanAttacks knobID = iota
	kScanPaths
	kScanShare
	kScanErrors
	kRefusedRequests
	kRefusedShare
	kLoginPosts
	kLoginShare
	kTogether
	kTogetherAttacks
	kAgentCount
	kAgentRequests
	kLongRequests
	kAddressHostMin
	kSmallScan
	kSmallScans
	kSmallBot
	kScrapePages
	kScrapeTime
	kScrapeAssets
	kScrapeReferrers
	kScrapeSpread
	kBurstRequests
	kBurstFactor
	kBurstOthers
	kBurstGap
	kBurstAddresses
	kBurstDayGap
	kOverRequests
	kOverFactor
	kOverBad
	kOverShare
	kQuietUsual
	kQuietShare
	kProviderTogether
	kProviderWindow
	kProviderFactor
	knobCount
)

// knob is a threshold, what it measures and what it decides.
type knob struct {
	name     string // its constant
	what     string // what the rule measures, and of whom; "" when there's nothing to put in buckets
	of       string // what the buckets count
	networks bool   // the buckets count networks of addresses apart
	atMost   bool   // a finding has at most this; else at least
	share    bool   // a value from 0 to 1
	whole    bool   // whole numbers
	get      func(*limits) float64
	set      func(*limits, float64)
	counts   string                                 // what count counts
	note     func(m *Measurement) string            // what it is, for one without buckets (what is "")
	count    func(found []Finding, lim *limits) int // of the findings of limits, small scanners a line each
}

func ofKind(kinds ...Kind) func([]Finding, *limits) int {
	return func(found []Finding, _ *limits) (n int) {
		for i := range found {
			if slices.Contains(kinds, found[i].Kind) {
				n++
			}
		}
		return n
	}
}

// refusedAddresses counts the addresses of the refused finding.
func refusedAddresses(found []Finding, _ *limits) (n int) {
	for i := range found {
		if found[i].Kind == Refused {
			n += found[i].Addresses
		}
	}
	return n
}

// networkFindings counts the findings about networks of addresses that act together.
func networkFindings(found []Finding, _ *limits) (n int) {
	for i := range found {
		switch found[i].Kind {
		case Scanner, Logins, Scraper, Burst:
			if strings.Contains(found[i].Who, "/") {
				n++
			}
		}
	}
	return n
}

// botLines counts the lines of other bots as they're shown: the small ones in one when there are enough.
func botLines(found []Finding, lim *limits) int {
	return ofKind(OtherBot)(fold(slices.Clone(found), lim), lim)
}

// scannerLines counts the lines of scanners as they're shown: the small ones in one when there are enough.
func scannerLines(found []Finding, lim *limits) int {
	return ofKind(Scanner)(fold(slices.Clone(found), lim), lim)
}

func intKnob(get func(*limits) *int) (func(*limits) float64, func(*limits, float64)) {
	return func(l *limits) float64 { return float64(*get(l)) },
		func(l *limits, v float64) { *get(l) = int(math.Round(v)) }
}

func floatKnob(get func(*limits) *float64) (func(*limits) float64, func(*limits, float64)) {
	return func(l *limits) float64 { return *get(l) }, func(l *limits, v float64) { *get(l) = v }
}

// knobs are the thresholds that --measure looks at, in the order it prints them.
var knobs = func() (k [knobCount]knob) {
	whole := func(id knobID, name, what, of string, networks bool, get func(*limits) *int, counts string,
		count func([]Finding, *limits) int) {
		g, s := intKnob(get)
		k[id] = knob{name: name, what: what, of: of, networks: networks, whole: true, get: g, set: s, counts: counts, count: count}
	}
	ratio := func(id knobID, name, what, of string, networks, atMost, share bool, get func(*limits) *float64,
		counts string, count func([]Finding, *limits) int) {
		g, s := floatKnob(get)
		k[id] = knob{name: name, what: what, of: of, networks: networks, atMost: atMost, share: share, get: g, set: s,
			counts: counts, count: count}
	}
	scanners, clients := ofKind(Scanner), "clients"
	whole(kScanAttacks, "ScanAttacks", "scanner: requests for attack paths (and probe paths that count), of each who may scan",
		clients, true, func(l *limits) *int { return &l.scanAttacks }, "scanners", scanners)
	whole(kScanPaths, "ScanPaths", "scanner: different paths, of who has ScanShare or more of them not there",
		clients, true, func(l *limits) *int { return &l.scanPaths }, "scanners", scanners)
	ratio(kScanShare, "ScanShare", "scanner: share of the requests not there, of who has ScanPaths different paths",
		clients, true, false, true, func(l *limits) *float64 { return &l.scanShare }, "scanners", scanners)
	whole(kScanErrors, "ScanErrors", "scanner: requests not there (404, 410, no route), of who has ScanPaths paths not there and is under ScanShare",
		clients, true, func(l *limits) *int { return &l.scanErrors }, "scanners", scanners)
	whole(kRefusedRequests, "RefusedRequests", "refused: requests refused, of who isn't a scanner and is refused more than RefusedShare",
		clients, true, func(l *limits) *int { return &l.refusedRequests }, "addresses in the refused finding", refusedAddresses)
	ratio(kRefusedShare, "RefusedShare", "refused: share refused, of who isn't a scanner and has RefusedRequests refused (more than the share)",
		clients, true, false, true, func(l *limits) *float64 { return &l.refusedShare }, "addresses in the refused finding", refusedAddresses)
	whole(kLoginPosts, "LoginPosts", "login attempts: POSTs to a login page, of who failed LoginShare of them",
		clients, true, func(l *limits) *int { return &l.loginPosts }, "findings", ofKind(Logins))
	ratio(kLoginShare, "LoginShare", "login attempts: share failed, of who has LoginPosts POSTs",
		clients, true, false, true, func(l *limits) *float64 { return &l.loginShare }, "findings", ofKind(Logins))
	whole(kTogether, "Together", "networks (/24, /48) by how many of their addresses may scan or try logins",
		"networks", false, func(l *limits) *int { return &l.together }, "findings about networks", networkFindings)
	whole(kTogetherAttacks, "TogetherAttacks", "networks (/24, /48) by how many of their addresses ask for attack paths, of those that may scan",
		"networks", false, func(l *limits) *int { return &l.togetherAttacks }, "findings about networks", networkFindings)
	whole(kAgentCount, "AgentCount", "many agents: different agents of one address in its busiest hour, with at most AgentRequests requests each",
		clients, false, func(l *limits) *int { return &l.agentCount }, "findings", ofKind(ManyAgents))
	ratio(kAgentRequests, "AgentRequests", "many agents: requests per agent in its busiest hour, of who has AgentCount agents in it",
		clients, false, true, false, func(l *limits) *float64 { return &l.agentRequests }, "findings", ofKind(ManyAgents))
	whole(kLongRequests, "LongRequests", "long URLs: URLs of more than 1,024 characters, of each client that has one",
		clients, false, func(l *limits) *int { return &l.longRequests }, "findings", ofKind(LongURLs))
	whole(kAddressHostMin, "AddressHostMin", "address as host: requests, of each address that's asked for as host",
		"hosts", false, func(l *limits) *int { return &l.addressHostMin }, "findings", ofKind(AddressHost))
	whole(kSmallScan, "SmallScan", "small scans: what a scanner without a 2xx scores by (misses + 3 × hits); under it, it's small",
		"scanners", true, func(l *limits) *int { return &l.smallScan }, "scanner lines", scannerLines)
	whole(kSmallScans, "SmallScans", "", "", false, func(l *limits) *int { return &l.smallScans }, "scanner lines", scannerLines)
	k[kSmallScans].note = func(m *Measurement) string {
		return "small scanners, and small bots, are one line from this many; there are " + format.Comma(m.SmallScanners) +
			" small scanners and " + format.Comma(m.SmallBots) + " small bots now"
	}
	whole(kSmallBot, "SmallBot", "small bots: requests of each other bot; under it, it's small",
		"bots", false, func(l *limits) *int { return &l.smallBot }, "other bot lines", botLines)
	whole(kScrapePages, "ScrapePages", "scraper: different pages, of each who reads at a steady pace",
		clients, true, func(l *limits) *int { return &l.scrapePages }, "findings", ofKind(Scraper))
	k[kScrapeTime] = knob{name: "ScrapeTime", what: "scraper: minutes it read for, of who has ScrapePages pages", of: clients,
		networks: true, get: func(l *limits) float64 { return l.scrapeTime.Minutes() },
		set:    func(l *limits, v float64) { l.scrapeTime = time.Duration(v * float64(time.Minute)) },
		counts: "findings", count: ofKind(Scraper)}
	ratio(kScrapeAssets, "ScrapeAssets", "scraper: share of assets next to the pages, of who has ScrapePages pages and is steady",
		clients, false, true, true, func(l *limits) *float64 { return &l.scrapeAssets }, "findings", ofKind(Scraper))
	ratio(kScrapeReferrers, "ScrapeReferrers", "scraper: share of pages with a referrer, of who has ScrapePages pages and is steady",
		clients, false, true, true, func(l *limits) *float64 { return &l.scrapeReferrers }, "findings", ofKind(Scraper))
	ratio(kScrapeSpread, "ScrapeSpread", "scraper: spread of the time between pages over its average, of who has ScrapePages pages",
		clients, false, true, false, func(l *limits) *float64 { return &l.scrapeSpread }, "findings", ofKind(Scraper))
	whole(kBurstRequests, "BurstRequests", "burst: requests in its busiest minute, of who is far above its usual or the others",
		clients, true, func(l *limits) *int { return &l.burstRequests }, "findings", ofKind(Burst))
	ratio(kBurstFactor, "BurstFactor", "burst: busiest minute over its usual minute, of who has BurstRequests in it",
		clients, true, false, false, func(l *limits) *float64 { return &l.burstFactor }, "findings", ofKind(Burst))
	ratio(kBurstOthers, "BurstOthers", "burst: busiest minute over that of a usual client, of who has BurstRequests and no usual of its own",
		clients, false, false, false, func(l *limits) *float64 { return &l.burstOthers }, "findings", ofKind(Burst))
	k[kBurstGap] = knob{name: "BurstGap", what: "burst: minutes from the busiest minute of an address with a burst to that of the one before it in its network",
		of: "addresses", atMost: true, get: func(l *limits) float64 { return l.burstGap.Minutes() },
		set:    func(l *limits, v float64) { l.burstGap = time.Duration(v * float64(time.Minute)) },
		counts: "findings", count: ofKind(Burst)}
	whole(kBurstAddresses, "BurstAddresses", "burst: addresses in the minute of a network with the most, of who is far above its usual or has none",
		"networks", false, func(l *limits) *int { return &l.burstAddresses }, "findings", ofKind(Burst))
	k[kBurstDayGap] = knob{name: "BurstDayGap", what: "burst: hours from a burst of a network (or of one of its addresses) to the one before it, of the networks with two or more",
		of: "bursts", atMost: true, get: func(l *limits) float64 { return l.burstDayGap.Hours() },
		set:    func(l *limits, v float64) { l.burstDayGap = time.Duration(v * float64(time.Hour)) },
		counts: "findings", count: ofKind(Burst)}
	whole(kOverRequests, "OverRequests", "overload: requests in an hour, of the hours with OverFactor times the usual",
		"host hours", false, func(l *limits) *int { return &l.overRequests }, "findings", ofKind(Overload))
	ratio(kOverFactor, "OverFactor", "overload: requests in an hour over the usual, of the hours with OverRequests",
		"host hours", false, false, false, func(l *limits) *float64 { return &l.overFactor }, "findings", ofKind(Overload))
	whole(kOverBad, "OverBad", "overload: 5xx or slow answers in an hour, of the hours with OverShare and OverFactor times the usual share",
		"host hours", false, func(l *limits) *int { return &l.overBad }, "findings", ofKind(Overload))
	ratio(kOverShare, "OverShare", "overload: share of 5xx or slow answers in an hour, of the hours with OverBad of them",
		"host hours", false, false, true, func(l *limits) *float64 { return &l.overShare }, "findings", ofKind(Overload))
	whole(kQuietUsual, "QuietUsual", "quiet: the usual requests of an hour, of the hours with at most QuietShare of it",
		"host hours", false, func(l *limits) *int { return &l.quietUsual }, "findings", ofKind(Quiet))
	ratio(kQuietShare, "QuietShare", "quiet: requests in an hour over the usual, of the hours with QuietUsual or more usually",
		"host hours", false, true, true, func(l *limits) *float64 { return &l.quietShare }, "findings", ofKind(Quiet))
	whole(kProviderTogether, "ProviderTogether", "provider campaigns: the most addresses of one provider within ProviderWindow, each a scanner or each a burst, of each provider and kind with ProviderFactor times its usual",
		"providers", false, func(l *limits) *int { return &l.providerTogether }, "findings", campaigns)
	k[kProviderWindow] = knob{name: "ProviderWindow", what: "provider campaigns: minutes from the first request of an address (a scanner or a burst) to that of the one before it, of each provider and kind with ProviderTogether such addresses",
		of: "addresses", atMost: true, get: func(l *limits) float64 { return l.providerWindow.Minutes() },
		set:    func(l *limits, v float64) { l.providerWindow = time.Duration(v * float64(time.Minute)) },
		counts: "findings", count: campaigns}
	ratio(kProviderFactor, "ProviderFactor", "provider campaigns: the most within ProviderWindow over its usual, of each provider and kind with ProviderTogether in it",
		"providers", false, false, false, func(l *limits) *float64 { return &l.providerFactor }, "findings", campaigns)
	return k
}()

// campaigns counts the findings about a provider's campaign.
func campaigns(found []Finding, _ *limits) (n int) {
	for i := range found {
		if found[i].campaign {
			n++
		}
	}
	return n
}

// unitSteps reports whether a knob goes a step of 1 at a time; others go half and twice as much.
func (k *knob) unitSteps() bool { return k.whole && k.get(&defaults) < 20 }

// steps are the threshold one step looser (more findings) and one step stricter (fewer). A step is 1 for small
// whole numbers, and half or twice as much for the others; a share that would go over 1 goes halfway to it.
func (k *knob) steps() (looser, stricter float64) {
	t := k.get(&defaults)
	var down, up float64
	if k.unitSteps() {
		down, up = max(t-1, 1), t+1
	} else {
		down, up = t/2, t*2
		if k.whole {
			down, up = math.Round(down), math.Round(up)
		}
		if k.share && up >= 1 {
			up = (1 + t) / 2
		}
	}
	if k.atMost {
		return up, down
	}
	return down, up
}

// bucket is a range of values: from lo to hi, with lo in it for a threshold of at least, and hi for at most.
type bucket struct {
	lo, hi    float64
	label     string
	threshold bool // the bucket that the threshold starts (or, for at most, ends)
}

// buckets are the ranges a knob's values are counted in, around its threshold.
func (k *knob) buckets() []bucket {
	t := k.get(&defaults)
	inf := math.Inf(1)
	if k.unitSteps() {
		n := int(t)
		var out []bucket
		add := func(lo, hi int) {
			if lo > hi {
				return
			}
			label := strconv.Itoa(lo)
			if hi > lo {
				label += "–" + strconv.Itoa(hi)
			}
			out = append(out, bucket{lo: float64(lo), hi: float64(hi) + 1, label: label, threshold: lo == n})
		}
		add(0, 0)
		if n <= 6 {
			for i := 1; i < n; i++ {
				add(i, i)
			}
		} else {
			add(1, n/2)
			add(n/2+1, n-2)
			add(n-1, n-1)
		}
		add(n, n)
		add(n+1, n+1)
		add(n+2, 2*n)
		add(2*n+1, 10*n)
		out = append(out, bucket{lo: float64(10*n + 1), hi: inf, label: ">" + strconv.Itoa(10*n)})
		return out
	}
	num := func(v float64) string {
		if k.whole {
			return format.Comma(int(math.Ceil(v)))
		}
		return strconv.FormatFloat(v, 'g', 3, 64)
	}
	var edges []float64
	if k.atMost {
		edges = []float64{t / 10, t / 4, t / 2, t, 2 * t, 4 * t}
	} else {
		edges = []float64{t / 4, t / 2, t, 2 * t, 4 * t, 10 * t}
	}
	if k.share {
		edges = slices.DeleteFunc(edges, func(e float64) bool { return e >= 1 && e != t })
	}
	var out []bucket
	if k.atMost {
		out = append(out, bucket{lo: math.Inf(-1), hi: 0, label: "0"})
		lo := 0.0
		for _, e := range edges {
			out = append(out, bucket{lo: lo, hi: e, label: rangeLabel(lo, e, num, true), threshold: e == t})
			lo = e
		}
		out = append(out, bucket{lo: lo, hi: inf, label: ">" + num(lo)})
		return out
	}
	lo := math.Inf(-1)
	for _, e := range edges {
		label := "<" + num(e)
		if !math.IsInf(lo, -1) {
			label = rangeLabel(lo, e, num, false)
		}
		out = append(out, bucket{lo: lo, hi: e, label: label, threshold: lo == t})
		lo = e
	}
	out = append(out, bucket{lo: lo, hi: inf, label: "≥" + num(lo), threshold: lo == t})
	return out
}

// rangeLabel writes a range of values; whole numbers as the numbers in it.
func rangeLabel(lo, hi float64, num func(float64) string, atMost bool) string {
	if atMost {
		if lo == 0 {
			return "≤" + num(hi)
		}
		return num(lo) + "–" + num(hi)
	}
	return num(lo) + "–" + num(hi)
}

// bucketOf gives the bucket of a value.
func bucketOf(buckets []bucket, v float64, atMost bool) int {
	for i, b := range buckets {
		if atMost && v > b.lo && v <= b.hi || !atMost && v >= b.lo && v < b.hi {
			return i
		}
	}
	return len(buckets) - 1
}

// observer counts what the rules measure, in the buckets of each knob: of clients and of networks apart. A nil
// one counts nothing, which is how Find runs.
type observer struct {
	buckets [knobCount][]bucket
	counts  [knobCount][][2]int
}

func newObserver() *observer {
	o := &observer{}
	for id := range knobs {
		if knobs[id].what != "" {
			o.buckets[id] = knobs[id].buckets()
			o.counts[id] = make([][2]int, len(o.buckets[id]))
		}
	}
	return o
}

func (o *observer) add(id knobID, v float64, network bool) {
	if o == nil || o.buckets[id] == nil {
		return
	}
	i := 0
	if network {
		i = 1
	}
	o.counts[id][bucketOf(o.buckets[id], v, knobs[id].atMost)][i]++
}

// observeTogether counts the narrowest networks by how many of their addresses may scan or try logins.
func (f *firstRound) observeTogether(scanning, trying []uint32) {
	if f.obs == nil {
		return
	}
	doing := slices.Compact(slices.Sorted(slices.Values(append(slices.Clone(scanning), trying...))))
	for _, n := range f.ranges.narrowest(doing) {
		f.obs.add(kTogether, float64(n), false)
	}
	attacking := slices.DeleteFunc(slices.Clone(scanning), func(c uint32) bool { return f.clients[c].attacks == 0 })
	for _, n := range f.ranges.narrowest(attacking) {
		f.obs.add(kTogetherAttacks, float64(n), false)
	}
}

// source is whose requests a finding is about, for counting its days: its clients, or the requests of an agent's
// group, a method, a host that's an address, or those without a route. A finding of a minute or an hour has none.
type source struct {
	clients             []uint32 // their texts
	group, method, host uint32
	groups              []uint32 // more agents' groups, for the one line of the small bots
	noRoute             bool
}

// source is the source of clients, when the rules are measured; nil otherwise, so that Find keeps nothing.
func (f *firstRound) source(members []*client) *source {
	if f.obs == nil {
		return nil
	}
	s := &source{clients: make([]uint32, len(members))}
	for i, c := range members {
		s.clients[i] = c.id
	}
	return s
}

// sourceOf is a source that set fills in, when the rules are measured; nil otherwise.
func (f *firstRound) sourceOf(set func(*source)) *source {
	if f.obs == nil {
		return nil
	}
	s := &source{}
	set(s)
	return s
}

// The bonus that --measure tries for findings that are seen on more than one day (P5): DayBonus more for each day
// after the first, at most DayBonusMost times the score. It's only measured: Find doesn't use it.
const (
	DayBonus     = 0.1
	DayBonusMost = 1.5
)

// dayBonus is a score with the bonus for the days it was seen on.
func dayBonus(score float64, days int) float64 {
	return math.Round(score*min(1+DayBonus*float64(max(days-1, 0)), DayBonusMost)*10) / 10
}

// The tops that --measure counts the moves in and out of.
var tops = [2]int{20, 100}

// Measurement is what tlog patterns --measure prints: counts and ranges only.
type Measurement struct {
	Requests, Clients, Days int // what was looked at: requests, clients (not the home ones), UTC dates
	Rules                   []RuleMeasure
	SmallScanners           int // how many small scanners there are
	SmallBots               int // and small bots
	Kinds                   []KindDays
	Chosen                  string // the kind: words that chose the kinds, "" for all
}

// RuleMeasure is one threshold: how its values spread, and how many findings it gives a step lower and higher.
type RuleMeasure struct {
	Name, What, Of string
	AtMost         bool
	Networks       bool // Buckets count networks apart, in their second number
	Buckets        []Bucket
	Counts         string  // what the findings are counted as
	Note           string  // what it is, when it has no buckets
	Steps          [3]Step // looser, now, stricter
}

// Bucket is a range of values and how many there are in it: of clients (or what the rule counts), and of networks.
type Bucket struct {
	Label     string
	Threshold bool
	N         [2]int
}

// Step is a threshold and how many findings it gives.
type Step struct {
	Value    string
	Findings int
}

// KindDays is, for a kind, how many findings are seen on how many UTC days, and how many would move in and out of
// the top 20 and the top 100 with a bonus for the days.
type KindDays struct {
	Kind     string
	Findings int
	Days     [5]int // on 1, 2, 3, 4 to 7 and more than 7 days
	In, Out  [2]int // per top: findings that move in and out of it
}

// MeasureWatched measures the thresholds on requests of a log, as FindWatched finds: view has their places,
// isHome tells the home addresses, chosen's kind: words choose the kinds of the days, report and carryOn are as
// for FindWatched. ok is false when carryOn said not to go on.
func MeasureWatched(log *logs.Log, view []uint32, isHome func(string) bool, chosen *filter.Filter,
	report func(Progress), carryOn func() bool) (m *Measurement, ok bool) {
	m = &Measurement{}
	if chosen != nil {
		m.Chosen = chosen.KindWords()
	}
	if len(view) == 0 {
		return m, true
	}
	p := newProgress(report, carryOn, len(view))
	j, ok := newJudge(log, view, isHome, p, true)
	if !ok {
		return nil, false
	}
	obs := newObserver()
	base, ok := j.judge(&defaults, obs)
	if !ok {
		return nil, false
	}
	m.Requests = len(view)
	for i := range j.f.clients {
		if !j.f.clients[i].home {
			m.Clients++
		}
	}
	m.Days = int(dayOf(log.At(int(view[len(view)-1])).Time()) - dayOf(log.At(int(view[0])).Time()) + 1)
	for i := range base {
		if base[i].Small {
			m.SmallScanners++
		}
		if base[i].SmallBot {
			m.SmallBots++
		}
	}

	for id := range knobs {
		k := &knobs[id]
		r := RuleMeasure{Name: k.name, What: k.what, Of: k.of, AtMost: k.atMost, Networks: k.networks, Counts: k.counts}
		if k.note != nil {
			r.Note = k.note(m)
		}
		for i, b := range obs.buckets[id] {
			r.Buckets = append(r.Buckets, Bucket{Label: b.label, Threshold: b.threshold, N: obs.counts[id][i]})
		}
		looser, stricter := k.steps()
		for i, v := range []float64{looser, k.get(&defaults), stricter} {
			lim := defaults
			k.set(&lim, v)
			found := base
			if i != 1 {
				if found, ok = j.judge(&lim, nil); !ok {
					return nil, false
				}
			}
			r.Steps[i] = Step{Value: k.value(&lim), Findings: k.count(found, &lim)}
		}
		m.Rules = append(m.Rules, r)
	}

	shown := fold(base, &defaults)
	if chosen != nil && chosen.HasKinds() {
		shown = slices.DeleteFunc(shown, func(f Finding) bool { return !chosen.Kind(f.Names()...) })
	}
	sortFindings(shown)
	days, ok := j.days(shown)
	if !ok {
		return nil, false
	}
	m.Kinds = kindDays(shown, days)
	p.end()
	return m, true
}

// value writes a knob's threshold in limits.
func (k *knob) value(lim *limits) string {
	v := k.get(lim)
	if k.whole {
		return format.Comma(int(math.Round(v)))
	}
	return strconv.FormatFloat(v, 'g', 3, 64)
}

const day = int64(24 * time.Hour)

// dayOf is the UTC date of a time, as a number of days.
func dayOf(t int64) int64 {
	if t < 0 {
		return (t+1)/day - 1
	}
	return t / day
}

// days counts, for each finding, the UTC dates of its requests: those of its source in a round over the
// requests, and for a finding of a minute or an hour from its first and last. ok is false when p said not to go
// on.
func (j *judge) days(found []Finding) (days []int, ok bool) {
	days = make([]int, len(found))
	clients, groups, methods, hosts := map[uint32][]uint32{}, map[uint32][]uint32{}, map[uint32][]uint32{}, map[uint32][]uint32{}
	var noRoute []uint32
	for i := range found {
		s := found[i].src
		switch {
		case s == nil:
			days[i] = int(dayOf(found[i].Last) - dayOf(found[i].First) + 1)
		case s.noRoute:
			noRoute = append(noRoute, uint32(i))
		case s.group != 0 || len(s.groups) > 0:
			for _, g := range append([]uint32{s.group}, s.groups...) {
				if g != 0 {
					groups[g] = append(groups[g], uint32(i))
				}
			}
		case s.method != 0:
			methods[s.method] = append(methods[s.method], uint32(i))
		case s.host != 0:
			hosts[s.host] = append(hosts[s.host], uint32(i))
		default:
			for _, c := range s.clients {
				clients[c] = append(clients[c], uint32(i))
			}
		}
	}
	var seen pairs.Set // a finding and a date
	log, p := j.log, j.p
	for n, place := range j.view {
		if n&(progressStep-1) == 0 && !p.at(len(j.view)) {
			return nil, false
		}
		r := log.At(int(place))
		d := uint32(dayOf(r.Time()))
		add := func(of []uint32) {
			for _, i := range of {
				seen.Add(i, d)
			}
		}
		add(clients[r.Client])
		if g := j.f.groupOf[r.Agent]; g > 1 {
			add(groups[g])
		}
		add(methods[log.Method(r)])
		if r.NoRoute() {
			add(noRoute)
		} else {
			add(hosts[r.Host])
		}
	}
	seen.Each(func(i uint32, n int) { days[i] = n })
	return days, true
}

// kindDays counts the days of findings per kind, and what a bonus for the days would move in and out of the tops.
// found is ranked.
func kindDays(found []Finding, days []int) []KindDays {
	order := make([]int, len(found))
	for i := range order {
		order[i] = i
	}
	bonus := make([]float64, len(found))
	for i := range found {
		bonus[i] = dayBonus(found[i].Score, days[i])
	}
	slices.SortStableFunc(order, func(a, b int) int {
		switch {
		case bonus[a] > bonus[b]:
			return -1
		case bonus[a] < bonus[b]:
			return 1
		}
		return a - b // as they were ranked
	})
	rankWith := make([]int, len(found))
	for rank, i := range order {
		rankWith[i] = rank
	}
	place := map[Kind]int{} // of a kind in out
	var out []KindDays
	for i := range found {
		k := found[i].Kind
		if _, ok := place[k]; !ok {
			place[k] = len(out)
			out = append(out, KindDays{Kind: k.String()})
		}
		kd := &out[place[k]]
		kd.Findings++
		switch d := days[i]; {
		case d <= 1:
			kd.Days[0]++
		case d <= 3:
			kd.Days[d-1]++
		case d <= 7:
			kd.Days[3]++
		default:
			kd.Days[4]++
		}
		for t, top := range tops {
			before, after := i < top, rankWith[i] < top
			if after && !before {
				kd.In[t]++
			}
			if before && !after {
				kd.Out[t]++
			}
		}
	}
	return out
}

// Write prints the measurement: a block for each threshold, and the days of the findings.
func (m *Measurement) Write(out io.Writer) error {
	w := bufio.NewWriter(out)
	fmt.Fprintln(w, "tlog patterns --measure: counts and ranges only, no addresses, networks, hosts, paths, agents,")
	fmt.Fprintln(w, "countries or providers.")
	fmt.Fprintf(w, "Looked at %s from %s, on %s (UTC).\n", format.Plural(m.Requests, "request"),
		format.Plural(m.Clients, "client"), format.Plural(m.Days, "date"))
	fmt.Fprintln(w, "For each threshold: how what it measures spreads around it, and how many findings it gives as it")
	fmt.Fprintln(w, "is and a step looser and stricter. A range such as 5–10 has its lower end in it for a threshold")
	fmt.Fprintln(w, "of at least, and its upper end for one of at most. Addresses are those by themselves, networks")
	fmt.Fprintln(w, "those whose addresses act together.")
	for _, r := range m.Rules {
		fmt.Fprintln(w)
		if r.What == "" {
			fmt.Fprintf(w, "%s = %s\n  %s\n", r.Name, r.Steps[1].Value, r.Note)
		} else {
			least := "at least"
			if r.AtMost {
				least = "at most"
			}
			fmt.Fprintf(w, "%s = %s, %s\n  %s\n", r.Name, r.Steps[1].Value, least, r.What)
			rows := [][]string{{"value", r.Of}}
			if r.Networks {
				rows[0] = []string{"value", "addresses", "networks"}
			}
			var marks []string
			for _, b := range r.Buckets {
				if b.N == [2]int{} && b.Label == "0" {
					continue // none at 0, which most rules can't have
				}
				row := []string{b.Label, format.Comma(b.N[0])}
				if r.Networks {
					row = append(row, format.Comma(b.N[1]))
				}
				rows = append(rows, row)
				mark := ""
				if b.Threshold {
					mark = "← the threshold"
				}
				marks = append(marks, mark)
			}
			writeTable(w, rows, append([]string{""}, marks...))
		}
		fmt.Fprintf(w, "  %s: %s at %s, %s at %s (now), %s at %s\n", r.Counts,
			format.Comma(r.Steps[0].Findings), r.Steps[0].Value, format.Comma(r.Steps[1].Findings), r.Steps[1].Value,
			format.Comma(r.Steps[2].Findings), r.Steps[2].Value)
	}

	fmt.Fprintln(w)
	fmt.Fprintf(w, "P5, a bonus of %.0f %% for each UTC date after the first that a finding is seen on, at most ×%.1f\n",
		DayBonus*100, DayBonusMost)
	fmt.Fprintln(w, "  measured only, not in the scores: the findings as tlog patterns prints them, on how many dates")
	fmt.Fprintf(w, "  their requests are, and how many the bonus would move into and out of the top %d and the top %d", tops[0], tops[1])
	if m.Chosen != "" {
		fmt.Fprintf(w, " (%s)", m.Chosen)
	}
	fmt.Fprintln(w)
	rows := [][]string{{"kind", "findings", "1 date", "2", "3", "4–7", ">7", fmt.Sprintf("top %d in", tops[0]), "out",
		fmt.Sprintf("top %d in", tops[1]), "out"}}
	total := KindDays{Kind: "all"}
	row := func(k KindDays) []string {
		out := []string{k.Kind, format.Comma(k.Findings)}
		for _, n := range k.Days {
			out = append(out, format.Comma(n))
		}
		for t := range tops {
			out = append(out, format.Comma(k.In[t]), format.Comma(k.Out[t]))
		}
		return out
	}
	for _, k := range m.Kinds {
		rows = append(rows, row(k))
		total.Findings += k.Findings
		for i := range k.Days {
			total.Days[i] += k.Days[i]
		}
		for t := range tops {
			total.In[t] += k.In[t]
			total.Out[t] += k.Out[t]
		}
	}
	writeTable(w, append(rows, row(total)), nil)
	return w.Flush()
}

// writeTable writes rows indented, the first column to the left and the others to the right, each as wide as it
// takes; with a mark after a row when there's one.
func writeTable(w io.Writer, rows [][]string, marks []string) {
	var widths []int
	for _, row := range rows {
		for i, cell := range row {
			if i == len(widths) {
				widths = append(widths, 0)
			}
			widths[i] = max(widths[i], utf8.RuneCountInString(cell))
		}
	}
	for r, row := range rows {
		line := " "
		for i, cell := range row {
			pad := strings.Repeat(" ", widths[i]-utf8.RuneCountInString(cell))
			if i == 0 {
				line += " " + cell + pad
			} else {
				line += "  " + pad + cell
			}
		}
		if r < len(marks) && marks[r] != "" {
			line += "  " + marks[r]
		}
		fmt.Fprintln(w, line)
	}
}

// NearWatched gives what's just under a threshold: the findings that a threshold one step looser gives, and that
// the thresholds as they are don't. Each says in its reason which thresholds it's near ("near ScanAttacks 2, now
// 3: "), the small scanners a line each. chosen's kind: words choose the kinds; the rest is as for FindWatched.
func NearWatched(log *logs.Log, view []uint32, isHome func(string) bool, chosen *filter.Filter,
	report func(Progress), carryOn func() bool) (near []Finding, ok bool) {
	if len(view) == 0 {
		return nil, true
	}
	p := newProgress(report, carryOn, len(view))
	j, ok := newJudge(log, view, isHome, p, true)
	if !ok {
		return nil, false
	}
	base, ok := j.judge(&defaults, nil)
	if !ok {
		return nil, false
	}
	// A finding is shown when it's a line of its own: not one of the small scanners in their one line.
	key := func(f *Finding) string { return fmt.Sprintf("%d %s", f.Kind, f.Who) }
	shown := func(found []Finding, lim *limits) map[string]bool {
		_, _, scans, bots := folds(found, lim)
		out := map[string]bool{}
		for i := range found {
			if !(scans && found[i].Small || bots && found[i].SmallBot) {
				out[key(&found[i])] = true
			}
		}
		return out
	}
	have := shown(base, &defaults)
	why := map[string][]string{}
	var order []string
	found := map[string]Finding{}
	for id := range knobs {
		k := &knobs[id]
		looser, _ := k.steps()
		lim := defaults
		k.set(&lim, looser)
		more, ok := j.judge(&lim, nil)
		if !ok {
			return nil, false
		}
		lines := shown(more, &lim)
		for _, f := range more {
			name := key(&f)
			if have[name] || !lines[name] || chosen != nil && chosen.HasKinds() && !chosen.Kind(f.Names()...) {
				continue
			}
			if _, ok := found[name]; !ok {
				found[name] = f
				order = append(order, name)
			}
			why[name] = append(why[name], fmt.Sprintf("%s %s, now %s", k.name, k.value(&lim), k.value(&defaults)))
		}
	}
	for _, name := range order {
		f := found[name]
		f.Reason = "near " + strings.Join(why[name], "; ") + ": " + f.Reason
		near = append(near, f)
	}
	sortFindings(near)
	p.end()
	return near, true
}
