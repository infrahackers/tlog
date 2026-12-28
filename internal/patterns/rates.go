package patterns

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/infrahackers/tlog/internal/filter"
	"github.com/infrahackers/tlog/internal/format"
	"github.com/infrahackers/tlog/internal/logs"
	"github.com/infrahackers/tlog/internal/pairs"
	"github.com/infrahackers/tlog/internal/summary"
)

// This file has the kinds that take knowing what's usual: a scraper's pace, a client's rate per minute, a host's
// requests per hour. What's usual is only ever taken from the requests that are looked at, so with a filter or a
// since: that leaves little, there's little to compare with: then a finding is left out, or says what it was
// compared with. Nothing is made up.
//
// Minutes and hours are those of the requests' own times, counted in UTC; they're shown in local time.

// The thresholds.
const (
	// A scraper: this many different pages, with at most this share of assets next to them and of pages with a
	// referrer, for at least this long, at a steady pace: the spread of the time between two pages (its standard
	// deviation) is at most this many times its average. A loop with a fixed pause is far under 1, one with a
	// random pause about 1, and people read in fits and starts. On busy servers the clients between 1 and 2 were
	// scrapers too. A break of more than ScrapePause isn't counted as time between pages: a scraper that runs each
	// night is as steady as one that runs once.
	ScrapePages     = 100
	ScrapeAssets    = 0.05
	ScrapeReferrers = 0.2
	ScrapeTime      = 5 * time.Minute
	ScrapeSpread    = 2.0
	ScrapePause     = 10 * time.Minute
	ScrapeMember    = 20 // pages of each address of a network that scrapes together
	// A burst: this many requests in one minute, and this many times the average of its other minutes, of which
	// it has to have BurstMinutes. A client that hasn't is compared with the others, when there are BurstClients
	// of them with ten requests or more: BurstOthers times the busiest minute of the one in the middle.
	BurstRequests = 60
	BurstFactor   = 10
	BurstMinutes  = 5
	BurstOthers   = 20
	BurstEach     = 5 // for the addresses of a network together: each of them this many times that minute
	BurstClients  = 20
	// Addresses of a network that each have a burst are one finding, the network's, when Together of them have
	// theirs at most BurstGap after the one before: a campaign spread over the addresses of a /24 had them all
	// within five minutes, each one a line by itself. A gap and not a window, so that one that goes from address to
	// address for longer is still one; a burst is rare, and unrelated ones in one network seldom come this close.
	BurstGap = 10 * time.Minute
	// A network with this many addresses in one minute, and BurstFactor times its usual addresses in a minute, has
	// a burst too: rotating proxies send one request each from tens of addresses of one /24 in the same minute,
	// which no address and no count of requests shows. One without minutes of its own to compare with is compared
	// with the others, as a client is: BurstOthers times the most addresses in a minute of the network in the
	// middle, of the BurstClients networks or more with ten requests or more.
	BurstAddresses = 20
	// A host is overloaded in an hour with this many requests and this many times the usual; or with this many
	// 5xx (or slow answers: SlowAnswer or longer), this share of its requests, and this many times the usual share.
	// It's quiet with at most QuietShare of the usual, when that's QuietUsual or more.
	OverRequests = 300
	OverFactor   = 5
	OverBad      = 20
	OverShare    = 0.05
	SlowAnswer   = time.Second
	QuietUsual   = 50
	QuietShare   = 0.1
	// What's usual in an hour is what the host had in that hour on the other days, when there are OtherDays of
	// them; else its median hour, when MedianHours are loaded; else there's nothing to say.
	OtherDays   = 2
	MedianHours = 6
	// MaxHours is how many hours of a host are kept: over a year. A line with a time that's far off can't make
	// that more.
	MaxHours = 400 * 24
)

const (
	minute = int64(time.Minute)
	hour   = int64(time.Hour)
)

// rate is how fast one client, or one network, asks.
type rate struct {
	minute    int64 // the minute it's in
	inMinute  uint32
	peak      uint32 // the most in one minute
	peakAt    int64  // that minute
	peakFrom  uint32 // from how many addresses, for a network
	fromNow   uint32 // addresses in the minute it's in
	from      uint64 // addresses in each of its minutes, added up: for a network
	crowd     uint32 // the most addresses in one minute, for a network
	crowdAt   int64  // that minute
	crowdOf   uint32 // the requests in it
	minutes   uint32 // minutes with requests
	requests  uint32
	first     int64
	last      int64
	addresses uint32
}

func (r *rate) add(t int64) {
	m := t / minute
	if m != r.minute || r.requests == 0 {
		r.close()
		r.minute, r.inMinute, r.fromNow = m, 0, 0
		r.minutes++
	}
	if r.requests == 0 {
		r.first = t
	}
	r.requests++
	r.inMinute++
	r.last = t
}

func (r *rate) close() {
	if r.inMinute > r.peak {
		r.peak, r.peakAt, r.peakFrom = r.inMinute, r.minute, r.fromNow
	}
	if r.fromNow > r.crowd {
		r.crowd, r.crowdAt, r.crowdOf = r.fromNow, r.minute, r.inMinute
	}
	r.from += uint64(r.fromNow)
	r.fromNow = 0
}

// usual is its average in its other minutes; ok is false when it has too few of them.
func (r *rate) usual() (perMinute float64, ok bool) {
	if r.minutes <= BurstMinutes {
		return 0, false
	}
	return float64(r.requests-r.peak) / float64(r.minutes-1), true
}

// reader is how one client reads pages.
type reader struct {
	rate
	network  uint32 // its network, counted from 1
	seenAt   int64  // the minute it was last counted in for its network
	pages    uint32
	assets   uint32
	referred uint32 // pages with a referrer
	lastPage int64
	gaps     uint32  // times between two pages, breaks left out
	gapSum   float64 // in seconds
	gapSq    float64
	actor    uint32 // who its different pages are counted for, counted from 1
}

// steady reports whether it reads at a steady pace, and may so be a scraper or part of one.
func (r *reader) steady(least uint32, lim *limits) bool {
	if r.pages < least || r.gaps < 5 || float64(r.assets) > lim.scrapeAssets*float64(r.pages) ||
		float64(r.referred) > lim.scrapeReferrers*float64(r.pages) {
		return false
	}
	mean, spread := r.timing()
	return spread <= lim.scrapeSpread*mean
}

// timing is the average time between two of its pages, and the spread of it (its standard deviation), in seconds.
func (r *reader) timing() (mean, spread float64) {
	mean = r.gapSum / float64(max(r.gaps, 1))
	return mean, math.Sqrt(max(r.gapSq/float64(max(r.gaps, 1))-mean*mean, 0))
}

// observe tells obs how a reader with enough pages to be a scraper reads: its share of assets, of referrers, and
// its spread against its average, each when the other two are within their limits.
func (r *reader) observe(obs *observer, lim *limits) {
	if obs == nil || r.pages < uint32(lim.scrapePages) || r.gaps < 5 {
		return
	}
	assets, referred := float64(r.assets)/float64(r.pages), float64(r.referred)/float64(r.pages)
	mean, spread := r.timing()
	ratio := 0.0
	if spread > 0 {
		ratio = spread / max(mean, 1e-9)
	}
	okAssets := float64(r.assets) <= lim.scrapeAssets*float64(r.pages)
	okReferred := float64(r.referred) <= lim.scrapeReferrers*float64(r.pages)
	okSpread := spread <= lim.scrapeSpread*mean
	if okReferred && okSpread {
		obs.add(kScrapeAssets, assets, false)
	}
	if okAssets && okSpread {
		obs.add(kScrapeReferrers, referred, false)
	}
	if okAssets && okReferred {
		obs.add(kScrapeSpread, ratio, false)
	}
}

// hours is what a host got, hour by hour from its first.
type hours struct {
	id    uint32
	first int64 // its first hour
	total uint32
	hours []inHour
}

type inHour struct{ requests, failed, slow uint32 }

// rates is what the round over the requests in the order of their times counted: for each client only where it
// is, the minute it's in and when its last page was, and for each host its hours. Nothing is kept for each
// request. It doesn't depend on the limits: rates.findings judges it.
type rates struct {
	log       *logs.Log
	view      []uint32
	f         *firstRound
	readers   []reader
	networks  []rate
	networkOf map[string]uint32
	hosts     []hours
	scraped   map[scrapeKey][]*scrapeActor // the scrapers' pages, kept for other limits when the judge is loose
	// The agents of a client's or a network's requests in a minute, by their group: for a burst's why, kept for
	// other limits.
	clientAgents, networkAgents map[[2]int64]map[uint32]int
}

// countRates goes through the requests once more, for the scrapers, the bursts and the hosts that are overloaded
// or quiet; nil when p said not to go on.
func countRates(log *logs.Log, view []uint32, f *firstRound, p *progress) *rates {
	table, index, clients, paths, methods := log.Strings, f.index, f.clients, f.paths, f.methods
	rt := &rates{log: log, view: view, f: f, readers: make([]reader, len(clients)), networkOf: map[string]uint32{},
		scraped: map[scrapeKey][]*scrapeActor{}}
	readers, networkOf := rt.readers, rt.networkOf
	hostIndex := make([]uint32, table.Len())

	if !p.start(2) {
		return nil
	}
	for i, at := range view {
		if i&(progressStep-1) == 0 && !p.at(i) {
			return nil
		}
		r := log.At(int(at))
		ci := index[r.Client] - 1
		c := &clients[ci]
		if c.home {
			continue
		}
		rd := &readers[ci]
		if rd.network == 0 {
			name := summary.Network(table.Text(r.Client))
			n := networkOf[name]
			if n == 0 {
				rt.networks = append(rt.networks, rate{})
				n = uint32(len(rt.networks))
				networkOf[name] = n
			}
			rd.network = n
			rt.networks[n-1].addresses++
		}
		rd.add(r.Time())
		network := &rt.networks[rd.network-1]
		network.add(r.Time())
		if m := r.Time() / minute; rd.seenAt != m || rd.requests == 1 {
			rd.seenAt = m
			network.fromNow++
		}

		// Pages and what comes with them.
		path := paths[r.Path]
		switch {
		case path&pathAsset != 0:
			rd.assets++
		case path&(pathData|pathAttack|pathProbe) == 0 && methods[log.Method(r)] == 1 && r.Status >= 200 && r.Status < 400:
			rd.pages++
			if r.Referrer != 0 {
				rd.referred++
			}
			if gap := r.Time() - rd.lastPage; rd.pages > 1 && gap >= 0 && gap <= int64(ScrapePause) {
				seconds := float64(gap) / float64(time.Second)
				rd.gaps++
				rd.gapSum += seconds
				rd.gapSq += seconds * seconds
			}
			rd.lastPage = r.Time()
		}

		// The host's hour. Names without a route aren't hosts that are served here.
		if r.NoRoute() {
			continue
		}
		hi := hostIndex[r.Host]
		if hi == 0 {
			rt.hosts = append(rt.hosts, hours{id: r.Host, first: r.Time() / hour})
			hi = uint32(len(rt.hosts))
			hostIndex[r.Host] = hi
		}
		h := &rt.hosts[hi-1]
		nth := r.Time()/hour - h.first
		if nth < 0 || nth >= MaxHours {
			continue // a time before the one before it, or far off: not what a log has
		}
		for int64(len(h.hours)) <= nth {
			h.hours = append(h.hours, inHour{})
		}
		in := &h.hours[nth]
		h.total++
		in.requests++
		if r.Status >= 500 && r.Status < 600 {
			in.failed++
		}
		if r.Duration() >= SlowAnswer {
			in.slow++
		}
	}
	for i := range readers {
		readers[i].close()
	}
	for i := range rt.networks {
		rt.networks[i].close()
	}
	return rt
}

// findings are the scrapers, the bursts and the hosts that are overloaded or quiet, by limits; ok is false when p
// said not to go on.
func (rt *rates) findings(lim *limits, obs *observer, p *progress) (found []Finding, ok bool) {
	scraping, ok := rt.scrapers(lim, obs, p)
	if !ok {
		return nil, false
	}
	found = append(found, scraping...)
	found = append(found, rt.bursts(lim, obs)...)
	first, last := rt.log.At(int(rt.view[0])).Time(), rt.log.At(int(rt.view[len(rt.view)-1])).Time()
	for i := range rt.hosts {
		found = append(found, hostFindings(rt.log.Strings, &rt.hosts[i], first, last, lim, obs)...)
	}
	return found, true
}

// scrapeActor is who may scrape: a client by itself, or three of a network that each read a little this way.
type scrapeActor struct {
	together
	pages int // different ones
}

// scrapers gives the clients, and the networks of clients, that read many pages as no person does.
func (rt *rates) scrapers(lim *limits, obs *observer, p *progress) (found []Finding, ok bool) {
	f, readers, clients := rt.f, rt.readers, rt.f.clients
	table := rt.log.Strings
	actors, counted := rt.scraped[lim.scrapeKey()]
	if !counted {
		var reading []uint32
		for i := range readers {
			if rd := &readers[i]; !clients[i].crawler && !clients[i].home {
				rd.observe(obs, lim)
				if rd.steady(ScrapeMember, lim) {
					reading = append(reading, uint32(i))
				}
			}
		}
		// Loose, every steady reader's pages are counted, for --measure: fewer than ScrapePages are never a
		// scraper anyway, as its different pages are at most its pages.
		for _, t := range f.ranges.group(reading) {
			if t.name != "" || f.loose || readers[t.members[0]].pages >= uint32(lim.scrapePages) {
				actors = append(actors, &scrapeActor{together: t})
			}
		}
		if len(actors) > 0 && !rt.pages(actors, p) {
			return nil, false
		}
		if f.loose {
			rt.scraped[lim.scrapeKey()] = actors
		}
	}
	for _, a := range actors {
		f.obs.add(kScrapePages, float64(a.pages), a.name != "")
		if a.pages < lim.scrapePages {
			continue
		}
		var members []*client
		var assets, referred, pages, requests int
		var perSecond, active float64
		first, last := int64(math.MaxInt64), int64(0)
		for _, m := range a.members {
			rd := &readers[m]
			members = append(members, &clients[m])
			assets, referred, pages, requests = assets+int(rd.assets), referred+int(rd.referred), pages+int(rd.pages),
				requests+int(rd.requests)
			if rd.gapSum > 0 {
				perSecond += float64(rd.gaps) / rd.gapSum
			}
			active = max(active, rd.gapSum)
			first, last = min(first, rd.first), max(last, rd.last)
		}
		f.obs.add(kScrapeTime, active/60, a.name != "")
		if active < lim.scrapeTime.Seconds() {
			continue
		}
		name, together := a.name, a.acting()
		if name == "" {
			name = table.Text(clients[a.members[0]].id)
		}
		referrer := "no referrer"
		if referred > 0 {
			referrer = fmt.Sprintf("a referrer on %s", share(referred, pages))
		}
		found = append(found, Finding{
			Kind: Scraper, Who: name, Country: f.country(members), Provider: f.provider(members),
			Reason: fmt.Sprintf("%s%s, %s, %s, %s, for %s", together, format.Plural(a.pages, "page"), format.Plural(assets, "asset"),
				referrer, pace(perSecond), Took(int64(active*float64(time.Second)))),
			Score: score(Scraper, a.pages, a.name != ""), Requests: requests, Addresses: len(members), First: first,
			Last: last, Filter: summary.Term("client", name), src: f.source(members),
		})
	}
	return found, true
}

// pages counts the different pages of who may scrape: a round over their requests only. false when p said not to
// go on.
func (rt *rates) pages(actors []*scrapeActor, p *progress) bool {
	log, readers, index, paths, methods := rt.log, rt.readers, rt.f.index, rt.f.paths, rt.f.methods
	for i := range readers {
		readers[i].actor = 0
	}
	for i, a := range actors {
		for _, m := range a.members {
			readers[m].actor = uint32(i + 1)
		}
	}
	var pages pairs.Set
	if !p.start(3) {
		return false
	}
	for i, at := range rt.view {
		if i&(progressStep-1) == 0 && !p.at(i) {
			return false
		}
		r := log.At(int(at))
		ci := index[r.Client] - 1
		if a := readers[ci].actor; a != 0 && paths[r.Path]&(pathAsset|pathData|pathAttack|pathProbe) == 0 &&
			methods[log.Method(r)] == 1 && r.Status >= 200 && r.Status < 400 {
			pages.Add(a, r.Path)
		}
	}
	pages.Each(func(a uint32, n int) { actors[a-1].pages = n })
	return true
}

// pace writes a rate as people say it: 3 per s, or 1 per 2 s.
func pace(perSecond float64) string {
	switch {
	case perSecond <= 0:
		return "no pace"
	case perSecond >= 1.5:
		return fmt.Sprintf("%.0f per s", perSecond)
	case 1/perSecond < 90:
		return fmt.Sprintf("1 per %.0f s", 1/perSecond)
	}
	return fmt.Sprintf("1 per %.0f min", 1/perSecond/60)
}

// share writes a part of a whole as a percentage: 12 %, 0.4 %.
func share(part, whole int) string {
	if whole == 0 {
		return "0 %"
	}
	p := 100 * float64(part) / float64(whole)
	if p > 0 && p < 9.95 {
		return fmt.Sprintf("%.1f %%", p)
	}
	return fmt.Sprintf("%.0f %%", p)
}

// times writes how many times as much something is: 14×, 2.5×.
func times(ratio float64) string {
	if ratio < 9.95 {
		return fmt.Sprintf("%.1f×", ratio)
	}
	return fmt.Sprintf("%s×", format.Comma(int(math.Round(ratio))))
}

// span gives the filter words for a minute or an hour from a time on: in local time, as the filter
// reads them.
func span(from, length int64) []string {
	const layout = "2006-01-02T15:04"
	return []string{"since:" + time.Unix(0, from).Format(layout), "until:" + time.Unix(0, from+length).Format(layout)}
}

// bursts gives the clients and networks with a minute far above what's usual.
func (rt *rates) bursts(lim *limits, obs *observer) []Finding {
	table, f, clients, readers, networks := rt.log.Strings, rt.f, rt.f.clients, rt.readers, rt.networks
	// What the others do at most in a minute: the busiest minute of the client in the middle.
	var peaks []uint32
	for i := range readers {
		if !clients[i].home && readers[i].requests >= 10 {
			peaks = append(peaks, readers[i].peak)
		}
	}
	others := 0.0
	if len(peaks) >= BurstClients {
		slices.Sort(peaks)
		others = float64(peaks[len(peaks)/2])
	}
	// burst tells whether a rate has one, and writes why. A network without minutes of its own to compare with
	// is compared with the others by what each of its addresses did, as a network of visitors is busier than one.
	burst := func(r *rate, network bool) (reason string, ok bool) {
		enough := int(r.peak) >= lim.burstRequests
		in := fmt.Sprintf("%s in 1 min", format.Plural(int(r.peak), "request"))
		if usual, known := r.usual(); known {
			far := float64(r.peak) >= lim.burstFactor*max(usual, 1)
			if enough {
				obs.add(kBurstFactor, float64(r.peak)/max(usual, 1), network)
			}
			if far {
				obs.add(kBurstRequests, float64(r.peak), network)
			}
			if !enough || !far {
				return "", false
			}
			return fmt.Sprintf("%s, %s its usual (%.0f per min)", in, times(float64(r.peak)/max(usual, 1)), max(usual, 1)), true
		}
		each, per, factor := float64(r.peak), "", lim.burstOthers
		if network {
			each, per, factor = each/float64(max(r.peakFrom, 1)), "each ", BurstEach
		}
		far := others != 0 && each >= factor*others
		if enough && others != 0 && !network {
			obs.add(kBurstOthers, each/others, false)
		}
		if far {
			obs.add(kBurstRequests, float64(r.peak), network)
		}
		if !enough || !far {
			return "", false
		}
		return fmt.Sprintf("%s, %s%s the busiest minute of a usual client here (%.0f)", in, per, times(each/others), others), true
	}
	var found []Finding
	sharesPeak := make([]bool, len(networks)) // one of its addresses has a burst in the same minute
	var bursting []uint32
	reasons := map[uint32]string{}
	for i := range readers {
		if clients[i].home {
			continue
		}
		rd := &readers[i]
		reason, ok := burst(&rd.rate, false)
		if !ok {
			continue
		}
		if network := &networks[rd.network-1]; network.peakAt == rd.peakAt {
			sharesPeak[rd.network-1] = true
		}
		bursting = append(bursting, uint32(i))
		reasons[uint32(i)] = reason
	}
	rt.observeGaps(bursting, obs)
	// Addresses of a network that each have a burst, one after the other: the network is the finding.
	folded := make([]bool, len(networks)) // one of its addresses is in a network's finding
	peakOf := func(c uint32) int64 { return readers[c].peakAt * minute }
	for _, t := range f.ranges.groupWhen(bursting, &timing{at: peakOf, gap: int64(lim.burstGap)}) {
		if t.name == "" {
			rd := &readers[t.members[0]]
			c := &clients[t.members[0]]
			name := table.Text(c.id)
			at := rd.peakAt * minute
			found = append(found, Finding{
				Kind: Burst, Who: name, Country: f.country([]*client{c}), Provider: f.provider([]*client{c}),
				Reason: reasons[t.members[0]], Score: score(Burst, int(rd.peak), false), Requests: int(rd.peak),
				Addresses: 1, First: at, Last: at + minute - 1,
				Filter: filter.Join(append([]string{"client:" + name}, span(at, minute)...)),
				agents: rt.agentsOfClient(t.members[0]),
			})
			continue
		}
		var members []*client
		requests, least, most := 0, uint32(math.MaxUint32), uint32(0)
		first, last := int64(math.MaxInt64), int64(0)
		agents := map[uint32]int{}
		for _, m := range t.members {
			rd := &readers[m]
			members = append(members, &clients[m])
			addAgents(agents, rt.agentsOfClient(m))
			requests += int(rd.peak)
			least, most = min(least, rd.peak), max(most, rd.peak)
			first, last = min(first, rd.peakAt*minute), max(last, rd.peakAt*minute+minute)
			folded[rd.network-1] = true
		}
		each := format.Comma(int(most))
		if least != most {
			each = format.Comma(int(least)) + "–" + each
		}
		found = append(found, Finding{
			Kind: Burst, Who: t.name, Country: f.country(members), Provider: f.provider(members),
			Reason: fmt.Sprintf("%s%s requests in 1 min each, %s in all, within %s", t.acting(), each,
				format.Comma(requests), Took(last-first)),
			Score: score(Burst, requests, true), Requests: requests, Addresses: len(members), First: first, Last: last - 1,
			Filter: filter.Join(append([]string{"client:" + t.name}, span(first, last-first)...)),
			agents: agents,
		})
	}
	// Networks whose addresses do it together, where it isn't one of them by itself: many requests in a minute,
	// or many addresses.

	var most []uint32
	for i := range networks {
		if networks[i].requests >= 10 {
			most = append(most, networks[i].crowd)
		}
	}
	crowds := 0.0 // the most addresses in a minute of the network in the middle
	if len(most) >= BurstClients {
		slices.Sort(most)
		crowds = float64(most[len(most)/2])
	}
	members := map[uint32][]*client{}
	of := func(n uint32) []*client {
		if members[n] == nil {
			for i := range readers {
				if readers[i].network == n {
					members[n] = append(members[n], &clients[i])
				}
			}
		}
		return members[n]
	}
	for name, n := range rt.networkOf {
		network := &networks[n-1]
		if folded[n-1] {
			continue
		}
		reason, ok := burst(network, true)
		if ok && !sharesPeak[n-1] && int(network.peakFrom) >= lim.together {
			at := network.peakAt * minute
			found = append(found, Finding{
				Kind: Burst, Who: name, Country: f.country(of(n)), Provider: f.provider(of(n)),
				Reason: fmt.Sprintf("%s addresses: %s", format.Comma(int(network.peakFrom)), reason),
				Score:  score(Burst, int(network.peak), true), Requests: int(network.peak), Addresses: int(network.peakFrom),
				First: at, Last: at + minute - 1,
				Filter: filter.Join(append([]string{"client:" + name}, span(at, minute)...)),
				agents: rt.agentsOfNetwork(n, network.peakAt),
			})
			continue
		}
		if reason, ok := crowded(network, crowds, lim, obs); ok {
			at := network.crowdAt * minute
			found = append(found, Finding{
				Kind: Burst, Who: name, Country: f.country(of(n)), Provider: f.provider(of(n)), Reason: reason,
				Score: score(Burst, int(network.crowdOf), true), Requests: int(network.crowdOf),
				Addresses: int(network.crowd), First: at, Last: at + minute - 1,
				Filter: filter.Join(append([]string{"client:" + name}, span(at, minute)...)),
				agents: rt.agentsOfNetwork(n, network.crowdAt),
			})
		}
	}
	for i := range found {
		f.nameAgent(&found[i])
	}
	return found
}

// agentsOfClient counts the agents of a client's requests in its busiest minute, by their group.
func (rt *rates) agentsOfClient(c uint32) map[uint32]int {
	m := rt.readers[c].peakAt
	key := [2]int64{int64(c), m}
	if a, ok := rt.clientAgents[key]; ok {
		return a
	}
	a := rt.agentsIn(m, func(ci uint32) bool { return ci == c })
	if rt.clientAgents == nil {
		rt.clientAgents = map[[2]int64]map[uint32]int{}
	}
	rt.clientAgents[key] = a
	return a
}

// agentsOfNetwork counts the agents of a network's requests in a minute, by their group.
func (rt *rates) agentsOfNetwork(n uint32, m int64) map[uint32]int {
	key := [2]int64{int64(n), m}
	if a, ok := rt.networkAgents[key]; ok {
		return a
	}
	a := rt.agentsIn(m, func(ci uint32) bool { return rt.readers[ci].network == n })
	if rt.networkAgents == nil {
		rt.networkAgents = map[[2]int64]map[uint32]int{}
	}
	rt.networkAgents[key] = a
	return a
}

// agentsIn counts the agents of the requests in a minute of the clients that of says, by their group (1 for an
// agent that isn't recognised). The requests are in the order of their times, so only that minute's are read.
func (rt *rates) agentsIn(m int64, of func(ci uint32) bool) map[uint32]int {
	log, view, f := rt.log, rt.view, rt.f
	from, to := m*minute, (m+1)*minute
	i, _ := slices.BinarySearchFunc(view, from, func(at uint32, t int64) int { return cmp.Compare(log.At(int(at)).Time(), t) })
	out := map[uint32]int{}
	for ; i < len(view); i++ {
		r := log.At(int(view[i]))
		if r.Time() >= to {
			break
		}
		ci := f.index[r.Client] - 1
		if f.clients[ci].home || !of(ci) {
			continue
		}
		out[max(f.groupOf[r.Agent], 1)]++
	}
	return out
}

// addAgents adds the counts of agents to those in to.
func addAgents(to, agents map[uint32]int) {
	for g, n := range agents {
		to[g] += n
	}
}

// AgentShare is the share of a burst's requests that one agent has to have for its why to name it: the name of
// a crawler, a link preview, a monitor, a script or a tool, as its own line has it. A browser's agent says
// nothing, as anyone can send it, and isn't named.
const AgentShare = 0.8

// nameAgent ends a burst's why with the agent that made AgentShare or more of its requests, when that's one that's
// recognised: "… · facebookexternalhit".
func (f *firstRound) nameAgent(x *Finding) {
	total, most, group := 0, 0, uint32(0)
	for g, n := range x.agents {
		total += n
		if g > 1 && (n > most || n == most && g < group) {
			most, group = n, g
		}
	}
	if group > 1 && float64(most) >= AgentShare*float64(total) {
		x.Reason += " · " + f.groups[group].name
	}
}

// crowded tells whether a network had a minute with far more addresses than usual, or than the others (the most
// of the one in the middle; 0 when there are too few), and writes why.
func crowded(network *rate, others float64, lim *limits, obs *observer) (reason string, ok bool) {
	crowd := float64(network.crowd)
	var far bool
	var usual string
	if network.minutes > BurstMinutes {
		perMinute := max(float64(network.from-uint64(network.crowd))/float64(network.minutes-1), 1)
		far = crowd >= lim.burstFactor*perMinute
		usual = fmt.Sprintf("%s its usual (%.0f per min)", times(crowd/perMinute), perMinute)
	} else {
		far = others != 0 && crowd >= lim.burstOthers*others
		usual = fmt.Sprintf("%s the most of a usual network here (%.0f)", times(crowd/max(others, 1)), others)
	}
	if far && network.crowd >= 2 {
		obs.add(kBurstAddresses, float64(network.crowd), false)
	}
	if !far || int(network.crowd) < lim.burstAddresses {
		return "", false
	}
	return fmt.Sprintf("%s addresses in 1 min, with %s, %s", format.Comma(int(network.crowd)),
		format.Plural(int(network.crowdOf), "request"), usual), true
}

// observeGaps tells obs, for each network with two or more addresses that have a burst, how far apart their
// bursts are: the minutes from each to the one before it.
func (rt *rates) observeGaps(bursting []uint32, obs *observer) {
	if obs == nil {
		return
	}
	byNetwork := map[uint32][]int64{}
	for _, c := range bursting {
		rd := &rt.readers[c]
		byNetwork[rd.network] = append(byNetwork[rd.network], rd.peakAt)
	}
	for _, peaks := range byNetwork {
		slices.Sort(peaks)
		for i := 1; i < len(peaks); i++ {
			obs.add(kBurstGap, float64(peaks[i]-peaks[i-1]), false)
		}
	}
}

// hostFindings gives the hour in which a host was most overloaded, and the last one in which it was quiet. first
// and last are the times of the first and the last request that are looked at: the hours they're in aren't whole.
func hostFindings(table *logs.Table, h *hours, first, last int64, lim *limits, obs *observer) []Finding {
	if h.total < uint32(lim.overBad) {
		return nil // too little for anything to stand out
	}
	firstHour, lastHour := first/hour, min(last/hour, h.first+MaxHours-1)
	for h.first+int64(len(h.hours)) <= lastHour {
		h.hours = append(h.hours, inHour{}) // nothing since its last request
	}
	// The whole hours, to take what's usual from: not the first one that's looked at, nor the last.
	whole := func(at int64) bool { return at > firstHour && at < lastHour }
	var all []uint32
	for i, in := range h.hours {
		if whole(h.first + int64(i)) {
			all = append(all, in.requests)
		}
	}
	// usual gives what the host usually has in an hour: from the same hour on the other days since its first
	// request (the days before, and those after when an earlier day is looked at), or else from its median hour.
	usual := func(at int64) (in inHour, requests float64, what string, ok bool) {
		var same []uint32
		for other := h.first + (at-h.first)%24; other < h.first+int64(len(h.hours)); other += 24 {
			if other != at && whole(other) {
				day := h.hours[other-h.first]
				same = append(same, day.requests)
				in.requests, in.failed, in.slow = in.requests+day.requests, in.failed+day.failed, in.slow+day.slow
			}
		}
		if len(same) >= OtherDays {
			return in, median(same), "its usual", true
		}
		in = inHour{}
		others := make([]uint32, 0, len(all))
		for i, hr := range h.hours {
			if other := h.first + int64(i); other != at && whole(other) {
				others = append(others, hr.requests)
				in.requests, in.failed, in.slow = in.requests+hr.requests, in.failed+hr.failed, in.slow+hr.slow
			}
		}
		if len(others) >= MedianHours {
			return in, median(others), "its median hour", true
		}
		return in, 0, "", false
	}
	name := table.Text(h.id)
	finding := func(kind Kind, at int64, reason string, n, requests int) Finding {
		from := at * hour
		return Finding{
			Kind: kind, Who: format.OrDash(name), Reason: reason, Score: score(kind, n, false), Requests: requests, Addresses: 0,
			First: max(from, first), Last: min(from+hour-1, last),
			Filter: filter.Join(append([]string{"host:" + summary.Literal(name)}, span(from, hour)...)),
		}
	}
	var found []Finding
	var worst Finding
	quietFor := 0
	var quiet Finding
	for i, in := range h.hours {
		at := h.first + int64(i)
		was, requests, what, ok := usual(at)
		if !ok {
			quietFor = 0
			continue
		}
		clock := time.Unix(0, at*hour).Format("15:04")
		// Overloaded: far more requests, or far more of them that failed or were slow.
		var why []string
		n := 0
		if in.requests >= uint32(lim.overRequests) {
			obs.add(kOverFactor, float64(in.requests)/max(requests, 1), false)
		}
		if float64(in.requests) >= lim.overFactor*max(requests, 1) {
			obs.add(kOverRequests, float64(in.requests), false)
		}
		if in.requests >= uint32(lim.overRequests) && float64(in.requests) >= lim.overFactor*max(requests, 1) {
			why = append(why, fmt.Sprintf("%s %s at %s (%s, usually %s)", times(float64(in.requests)/max(requests, 1)), what,
				clock, format.Plural(int(in.requests), "request"), format.Comma(int(math.Round(requests)))))
			n = int(in.requests)
		}
		for _, bad := range []struct {
			name      string
			now, then uint32
		}{{"5xx", in.failed, was.failed}, {"slow", in.slow, was.slow}} {
			part, before := float64(bad.now)/float64(max(in.requests, 1)), float64(bad.then)/float64(max(was.requests, 1))
			if part >= lim.overShare && part >= lim.overFactor*before {
				obs.add(kOverBad, float64(bad.now), false)
			}
			if bad.now >= uint32(lim.overBad) && part >= lim.overFactor*before {
				obs.add(kOverShare, part, false)
			}
			if bad.now < uint32(lim.overBad) || part < lim.overShare || part < lim.overFactor*before {
				continue
			}
			if len(why) == 0 {
				why = append(why, fmt.Sprintf("%s at %s", format.Plural(int(in.requests), "request"), clock))
			}
			why = append(why, fmt.Sprintf("%s %s (usually %s)", bad.name, share(int(bad.now), int(in.requests)),
				share(int(bad.then), int(was.requests))))
			n = max(n, int(bad.now))
		}
		if len(why) > 0 {
			reason := why[0]
			for _, more := range why[1:] {
				reason += ", " + more
			}
			if what == "its median hour" && n != int(in.requests) {
				reason += ", against its other hours"
			}
			if f := finding(Overload, at, reason, n, int(in.requests)); f.Score > worst.Score {
				worst = f
			}
		}
		// Quiet: next to nothing where there's usually a lot. Only against the same hour on earlier days (a
		// night is quiet next to a median hour), and only for a whole hour.
		if what == "its usual" && whole(at) {
			if requests >= float64(lim.quietUsual) {
				obs.add(kQuietShare, float64(in.requests)/requests, false)
			}
			if float64(in.requests) <= lim.quietShare*requests {
				obs.add(kQuietUsual, requests, false)
			}
		}
		if what == "its usual" && whole(at) && requests >= float64(lim.quietUsual) && float64(in.requests) <= lim.quietShare*requests {
			quietFor++
			reason := fmt.Sprintf("%s at %s, usually %s", format.Plural(int(in.requests), "request"), clock,
				format.Comma(int(math.Round(requests))))
			if quietFor > 1 {
				reason += fmt.Sprintf(", quiet for %d h", quietFor)
			}
			quiet = finding(Quiet, at, reason, int(math.Round(requests))-int(in.requests), int(in.requests))
		} else {
			quietFor = 0
		}
	}
	if worst.Kind != 0 {
		found = append(found, worst)
	}
	if quiet.Kind != 0 {
		found = append(found, quiet)
	}
	return found
}

// median is the value in the middle; of an even number, the average of the two in the middle.
func median(values []uint32) float64 {
	if len(values) == 0 {
		return 0
	}
	sorted := slices.Sorted(slices.Values(values))
	mid := len(sorted) / 2
	if len(sorted)%2 == 1 {
		return float64(sorted[mid])
	}
	return (float64(sorted[mid-1]) + float64(sorted[mid])) / 2
}
