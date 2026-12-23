package patterns

import (
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/infrahackers/tlog/internal/filter"
	"github.com/infrahackers/tlog/internal/logs"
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
	// deviation) is at most this many times its average. People read in fits and starts, which is a spread well
	// over 1; a loop with a pause is far under it. A break of more than ScrapePause isn't counted as time between
	// pages: a scraper that runs each night is as steady as one that runs once.
	ScrapePages     = 100
	ScrapeAssets    = 0.05
	ScrapeReferrers = 0.2
	ScrapeTime      = 5 * time.Minute
	ScrapeSpread    = 1.0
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
	minute     int64 // the minute it's in
	inMinute   uint32
	peak       uint32 // the most in one minute
	peakAt     int64  // that minute
	peakFrom   uint32 // from how many addresses, for a network
	fromNow    uint32 // addresses in the minute it's in
	minutes    uint32 // minutes with requests
	requests   uint32
	first      int64
	last       int64
	addresses  uint32
	sharesPeak bool // one of its addresses has a burst in the same minute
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
func (r *reader) steady(least uint32) bool {
	if r.pages < least || r.gaps < 5 || float64(r.assets) > ScrapeAssets*float64(r.pages) ||
		float64(r.referred) > ScrapeReferrers*float64(r.pages) {
		return false
	}
	mean := r.gapSum / float64(r.gaps)
	spread := math.Sqrt(max(r.gapSq/float64(r.gaps)-mean*mean, 0))
	return spread <= ScrapeSpread*mean
}

// hours is what a host got, hour by hour from its first.
type hours struct {
	id    uint32
	first int64 // its first hour
	total uint32
	hours []inHour
}

type inHour struct{ requests, failed, slow uint32 }

// baselines finds the scrapers, the bursts and the hosts that are overloaded or quiet. It goes through the
// requests once more, in the order of their times, and keeps for each client only where it is: the minute it's
// in, when its last page was. Nothing is kept for each request.
func baselines(log *logs.Log, view []uint32, index []uint32, clients []client, paths, methods []uint8,
	country func([]*client) string, p *progress) []Finding {
	table := log.Strings
	readers := make([]reader, len(clients))
	var networks []rate
	networkOf := map[string]uint32{}
	hostIndex := make([]uint32, table.Len())
	var hosts []hours

	p.start(2)
	for i, at := range view {
		if i&(progressStep-1) == 0 {
			p.at(i)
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
				networks = append(networks, rate{})
				n = uint32(len(networks))
				networkOf[name] = n
			}
			rd.network = n
			networks[n-1].addresses++
		}
		rd.add(r.Time())
		network := &networks[rd.network-1]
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
			hosts = append(hosts, hours{id: r.Host, first: r.Time() / hour})
			hi = uint32(len(hosts))
			hostIndex[r.Host] = hi
		}
		h := &hosts[hi-1]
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
	for i := range networks {
		networks[i].close()
	}

	var found []Finding
	found = append(found, scrapers(log, view, index, clients, readers, paths, methods, networkOf, country, p)...)
	found = append(found, bursts(table, clients, readers, networks, networkOf, country)...)
	first, last := log.At(int(view[0])).Time(), log.At(int(view[len(view)-1])).Time()
	for i := range hosts {
		found = append(found, hostFindings(table, &hosts[i], first, last)...)
	}
	return found
}

// scrapers gives the clients, and the networks of clients, that read many pages as no person does.
func scrapers(log *logs.Log, view []uint32, index []uint32, clients []client, readers []reader, paths, methods []uint8,
	networkOf map[string]uint32, country func([]*client) string, p *progress) []Finding {
	table := log.Strings
	// Who may be one: a client by itself, or three of a network that each read a little this way.
	byNetwork := map[uint32][]uint32{}
	for i := range readers {
		if rd := &readers[i]; !clients[i].crawler && !clients[i].home && rd.steady(ScrapeMember) {
			byNetwork[rd.network] = append(byNetwork[rd.network], uint32(i))
		}
	}
	names := make([]string, len(networkOf))
	for name, n := range networkOf {
		names[n-1] = name
	}
	type actor struct {
		members []uint32
		network string
		pages   int // different ones
	}
	var actors []*actor
	for network, members := range byNetwork {
		if len(members) >= Together {
			actors = append(actors, &actor{members: members, network: names[network-1]})
			continue
		}
		for _, m := range members {
			if readers[m].pages >= ScrapePages {
				actors = append(actors, &actor{members: []uint32{m}})
			}
		}
	}
	if len(actors) == 0 {
		return nil
	}
	for i, a := range actors {
		for _, m := range a.members {
			readers[m].actor = uint32(i + 1)
		}
	}
	// Their different pages: a second round, over their requests only.
	var pairs []uint64
	p.start(3)
	for i, at := range view {
		if i&(progressStep-1) == 0 {
			p.at(i)
		}
		r := log.At(int(at))
		ci := index[r.Client] - 1
		if a := readers[ci].actor; a != 0 && paths[r.Path]&(pathAsset|pathData|pathAttack|pathProbe) == 0 &&
			methods[log.Method(r)] == 1 && r.Status >= 200 && r.Status < 400 {
			pairs = append(pairs, uint64(a)<<32|uint64(r.Path))
		}
	}
	slices.Sort(pairs)
	for i, pair := range pairs {
		if i == 0 || pair != pairs[i-1] {
			actors[pair>>32-1].pages++
		}
	}
	var found []Finding
	for _, a := range actors {
		if a.pages < ScrapePages {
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
		if active < ScrapeTime.Seconds() {
			continue
		}
		name, together := a.network, ""
		if name == "" {
			name = table.Text(clients[a.members[0]].id)
		} else {
			together = fmt.Sprintf("%s addresses: ", comma(len(members)))
		}
		referrer := "no referrer"
		if referred > 0 {
			referrer = fmt.Sprintf("a referrer on %s", share(referred, pages))
		}
		found = append(found, Finding{
			Kind: Scraper, Who: name, Country: country(members),
			Reason: fmt.Sprintf("%s%s, %s, %s, %s, for %s", together, plural(a.pages, "page"), plural(assets, "asset"),
				referrer, pace(perSecond), Took(int64(active*float64(time.Second)))),
			Score: score(Scraper, a.pages, a.network != ""), Requests: requests, Addresses: len(members), First: first,
			Last: last, Filter: summary.Term("client", name),
		})
	}
	return found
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
	return fmt.Sprintf("%s×", comma(int(math.Round(ratio))))
}

// span gives the filter words for a minute or an hour from a time on: in local time, as the filter
// reads them.
func span(from, length int64) []string {
	const layout = "2006-01-02T15:04"
	return []string{"since:" + time.Unix(0, from).Format(layout), "until:" + time.Unix(0, from+length).Format(layout)}
}

// bursts gives the clients and networks with a minute far above what's usual.
func bursts(table *logs.Table, clients []client, readers []reader, networks []rate, networkOf map[string]uint32,
	country func([]*client) string) []Finding {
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
		if r.peak < BurstRequests {
			return "", false
		}
		in := fmt.Sprintf("%s in 1 min", plural(int(r.peak), "request"))
		if usual, known := r.usual(); known {
			if float64(r.peak) < BurstFactor*max(usual, 1) {
				return "", false
			}
			return fmt.Sprintf("%s, %s its usual (%.0f per min)", in, times(float64(r.peak)/max(usual, 1)), max(usual, 1)), true
		}
		each, per, factor := float64(r.peak), "", float64(BurstOthers)
		if network {
			each, per, factor = each/float64(max(r.peakFrom, 1)), "each ", BurstEach
		}
		if others == 0 || each < factor*others {
			return "", false
		}
		return fmt.Sprintf("%s, %s%s the busiest minute of a usual client here (%.0f)", in, per, times(each/others), others), true
	}
	var found []Finding
	for i := range readers {
		rd := &readers[i]
		reason, ok := burst(&rd.rate, false)
		if !ok || clients[i].home {
			continue
		}
		if network := &networks[rd.network-1]; network.peakAt == rd.peakAt {
			network.sharesPeak = true
		}
		name := table.Text(clients[i].id)
		at := rd.peakAt * minute
		found = append(found, Finding{
			Kind: Burst, Who: name, Country: country([]*client{&clients[i]}), Reason: reason,
			Score: score(Burst, int(rd.peak), false), Requests: int(rd.peak), Addresses: 1, First: at, Last: at + minute - 1,
			Filter: filter.Join(append([]string{"client:" + name}, span(at, minute)...)),
		})
	}
	// Networks whose addresses do it together, where it isn't one of them by itself.
	members := map[uint32][]*client{}
	for name, n := range networkOf {
		network := &networks[n-1]
		reason, ok := burst(network, true)
		if !ok || network.sharesPeak || network.peakFrom < Together {
			continue
		}
		if members[n] == nil {
			for i := range readers {
				if readers[i].network == n {
					members[n] = append(members[n], &clients[i])
				}
			}
		}
		at := network.peakAt * minute
		found = append(found, Finding{
			Kind: Burst, Who: name, Country: country(members[n]),
			Reason: fmt.Sprintf("%s addresses: %s", comma(int(network.peakFrom)), reason),
			Score:  score(Burst, int(network.peak), true), Requests: int(network.peak), Addresses: int(network.peakFrom),
			First: at, Last: at + minute - 1,
			Filter: filter.Join(append([]string{"client:" + name}, span(at, minute)...)),
		})
	}
	return found
}

// hostFindings gives the hour in which a host was most overloaded, and the last one in which it was quiet. first
// and last are the times of the first and the last request that are looked at: the hours they're in aren't whole.
func hostFindings(table *logs.Table, h *hours, first, last int64) []Finding {
	if h.total < OverBad {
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
			Kind: kind, Who: orDash(name), Reason: reason, Score: score(kind, n, false), Requests: requests, Addresses: 0,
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
		if in.requests >= OverRequests && float64(in.requests) >= OverFactor*max(requests, 1) {
			why = append(why, fmt.Sprintf("%s %s at %s (%s, usually %s)", times(float64(in.requests)/max(requests, 1)), what,
				clock, plural(int(in.requests), "request"), comma(int(math.Round(requests)))))
			n = int(in.requests)
		}
		for _, bad := range []struct {
			name      string
			now, then uint32
		}{{"5xx", in.failed, was.failed}, {"slow", in.slow, was.slow}} {
			part, before := float64(bad.now)/float64(max(in.requests, 1)), float64(bad.then)/float64(max(was.requests, 1))
			if bad.now < OverBad || part < OverShare || part < OverFactor*before {
				continue
			}
			if len(why) == 0 {
				why = append(why, fmt.Sprintf("%s at %s", plural(int(in.requests), "request"), clock))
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
		if what == "its usual" && whole(at) && requests >= QuietUsual && float64(in.requests) <= QuietShare*requests {
			quietFor++
			reason := fmt.Sprintf("%s at %s, usually %s", plural(int(in.requests), "request"), clock,
				comma(int(math.Round(requests))))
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
