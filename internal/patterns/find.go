package patterns

import (
	"cmp"
	"fmt"
	"maps"
	"math"
	"math/bits"
	"slices"
	"strings"
	"time"

	"github.com/infrahackers/tlog/internal/filter"
	"github.com/infrahackers/tlog/internal/format"
	"github.com/infrahackers/tlog/internal/logs"
	"github.com/infrahackers/tlog/internal/pairs"
	"github.com/infrahackers/tlog/internal/summary"
)

// findAll finds everything, in up to four rounds over the requests: what each client did (firstRound); the
// different paths and agents of those that may scan or change their agent (secondRound); and in rates, the
// rates and the pages of scrapers. ok is false when p said not to go on. unfold gives the small scanners, or the
// small bots, a finding each, also when there are many.
func findAll(log *logs.Log, view []uint32, isHome func(string) bool, p *progress, unfold unfolding) (found []Finding, ok bool) {
	if len(view) == 0 {
		return nil, true
	}
	j, ok := newJudge(log, view, isHome, p, false)
	if !ok {
		return nil, false
	}
	if found, ok = j.judge(&defaults, nil); !ok {
		return nil, false
	}
	found = foldSome(found, &defaults, unfold)
	for i := range found {
		found[i].clients, found[i].agents = nil, nil // only for fold and the why
	}
	sortFindings(found)
	return found, true
}

// sortFindings ranks findings: the highest score first.
func sortFindings(found []Finding) {
	slices.SortFunc(found, func(a, b Finding) int {
		return cmp.Or(cmp.Compare(b.Score, a.Score), cmp.Compare(b.Requests, a.Requests), cmp.Compare(a.Kind, b.Kind),
			cmp.Compare(a.Who, b.Who))
	})
}

// judge finds with limits, on what the first round counted. That round doesn't depend on the limits, and is done
// once; what does is done again for other limits, and kept when it can be used again for more of them.
type judge struct {
	log  *logs.Log
	view []uint32
	p    *progress
	f    *firstRound
	// loose counts everyone who may be a scanner or change agents in the second round, and every steady reader's
	// pages, not only those that the limits pick: for --measure, which looks at what's under a threshold too, and
	// finds with other limits on the same counts. What the limits don't pick is measured, never a finding.
	loose   bool
	seconds map[secondKey]*seconds
	rates   *rates
}

// seconds is what the second round counted for a secondKey.
type seconds struct {
	s                *secondRound
	logins           []*actor
	scanning, trying []uint32
}

// newJudge does the first round; ok is false when p said not to go on.
func newJudge(log *logs.Log, view []uint32, isHome func(string) bool, p *progress, loose bool) (*judge, bool) {
	j := &judge{log: log, view: view, p: p, f: newFirstRound(log, isHome), loose: loose, seconds: map[secondKey]*seconds{}}
	j.f.loose = loose
	return j, j.f.run(view, p)
}

// judge gives the findings for limits, small scanners a finding each and in no order; obs, when it isn't nil, is
// told the values that the rules measure. ok is false when p said not to go on.
func (j *judge) judge(lim *limits, obs *observer) (found []Finding, ok bool) {
	f := j.f
	f.lim, f.obs, f.ranges.lim = lim, obs, lim
	key := lim.secondKey()
	sec := j.seconds[key]
	if sec == nil {
		for i := range f.clients {
			f.clients[i].actor, f.clients[i].window = 0, 0
		}
		sec = &seconds{}
		var measured []uint32
		sec.scanning, sec.trying, measured = f.suspects()
		sec.logins = f.acting(sec.trying)
		actors := f.acting(sec.scanning)
		for _, c := range measured {
			actors = append(actors, &actor{together: together{members: []uint32{c}}, members: []*client{&f.clients[c]},
				measured: true})
		}
		sec.s = f.secondRound(actors)
		if !sec.s.run(f, j.view, j.p) {
			return nil, false
		}
		if j.loose {
			j.seconds[key] = sec
		}
	}
	f.observeTogether(sec.scanning, sec.trying)
	found = append(found, f.scanners(sec.s.counted)...)
	found = append(found, f.logins(sec.logins)...)
	found = append(found, f.manyAgents(sec.s.changing)...)
	found = append(found, f.findings()...)

	// What takes knowing what's usual: scrapers, bursts, and hosts that are overloaded or quiet.
	if j.rates == nil {
		if j.rates = countRates(j.log, j.view, f, j.p); j.rates == nil {
			return nil, false
		}
	}
	more, ok := j.rates.findings(lim, obs, j.p)
	if !ok || j.p.halted() {
		return nil, false
	}
	first, last := j.log.At(int(j.view[0])).Time(), j.log.At(int(j.view[len(j.view)-1])).Time()
	return f.burstDays(f.campaigns(append(found, more...), first, last)), true
}

// firstRound is what the first round over the requests finds: what each client did, and what each different
// path, method, agent and host is, which is asked once for each.
type firstRound struct {
	log    *logs.Log
	table  *logs.Table
	isHome func(string) bool
	ranges *ranger

	index        []uint32 // a client's place in clients, counted from 1
	clients      []client
	paths        []uint8           // what a path is
	groupOf      []uint32          // an agent's group, counted from 2; 1 for none
	agentBit     []uint8           // an agent's bit in agentBits, counted from 1; 0 when it isn't known yet
	methods      []uint8           // 1 for a usual method, 2 for POST, 3 for an odd one
	hostKinds    []uint8           // 1 for a name, 2 for an address
	groups       []agents          // the first two aren't groups
	byName       map[string]uint32 // a group by its kind and name
	odd          map[uint32]*few   // by method
	asHost       map[uint32]*few   // by host that's an address
	noRoute      few
	noRouteHosts map[uint32]int
	hosts        *hostAnswers

	lim   *limits   // the thresholds: defaults, but for --measure
	obs   *observer // told what the rules measure, for --measure; nil otherwise
	loose bool      // see judge
}

func newFirstRound(log *logs.Log, isHome func(string) bool) *firstRound {
	table := log.Strings
	size := table.Len()
	f := &firstRound{
		log: log, table: table, isHome: isHome,
		index: make([]uint32, size), clients: make([]client, 0, 1024), paths: make([]uint8, size),
		groupOf: make([]uint32, size), agentBit: make([]uint8, size), methods: make([]uint8, size),
		hostKinds: make([]uint8, size), groups: []agents{{}, {}}, byName: map[string]uint32{},
		odd: map[uint32]*few{}, asHost: map[uint32]*few{}, noRouteHosts: map[uint32]int{},
		hosts: &hostAnswers{table: table, by: map[uint32]*answers{}, programs: map[uint32]uint32{}},
		lim:   &defaults,
	}
	f.ranges = &ranger{table: table, lim: f.lim}
	return f
}

// run goes through the requests; false when p said not to go on.
func (f *firstRound) run(view []uint32, p *progress) bool {
	if !p.start(0) {
		return false
	}
	for i, at := range view {
		if i&(progressStep-1) == 0 && !p.at(i) {
			return false
		}
		f.add(f.log.At(int(at)))
	}
	f.ranges.clients = f.clients
	return true
}

// add counts a request.
func (f *firstRound) add(r *logs.Request) {
	table, log := f.table, f.log
	ci := f.index[r.Client]
	if ci == 0 {
		f.clients = append(f.clients, client{id: r.Client, first: r.Time(), home: f.isHome(table.Text(r.Client))})
		ci = uint32(len(f.clients))
		f.index[r.Client] = ci
	}
	c := &f.clients[ci-1]
	if c.home {
		return
	}
	c.requests++
	c.last = r.Time()

	path := f.paths[r.Path]
	if path == 0 {
		path = classify(table.Text(r.Path))
		f.paths[r.Path] = path
	}
	method := f.methods[log.Method(r)]
	if method == 0 {
		method = methodKind(table.Text(log.Method(r)))
		f.methods[log.Method(r)] = method
	}
	missed := r.NoRoute()
	if r.Status >= 400 && r.Status < 500 {
		c.errors++
		missed = missed || missing(r.Status)
		if refusal(r.Status) >= 0 {
			c.refused++
		}
	}
	if r.NoRoute() || r.Status == 404 || r.Status == 410 {
		c.notThere++
	}
	if path&(pathAttack|pathProbe) != 0 && !r.NoRoute() {
		f.hosts.add(r, path)
	}
	if missed {
		c.missed++
	}
	if path&pathAttack != 0 || path&pathProbe != 0 && missed {
		c.attacks++
	}
	if path&pathLong != 0 {
		c.long++
	}
	// A login: a POST to a login page that's there. One that got a 200 failed when the next thing the client
	// does is try again, or nothing: after a login that worked, a browser asks for the next page.
	if path&pathLogin != 0 && method == 2 && !r.NoRoute() && r.Status != 404 && r.Status != 405 {
		if c.pending {
			c.failed++
		}
		c.posts++
		c.pending = r.Status == 200
		if r.Status == 401 || r.Status == 403 || r.Status == 429 {
			c.failed++
		}
	} else {
		c.pending = false
	}

	if r.Agent != c.lastAgent || c.requests == 1 {
		c.lastAgent = r.Agent
		c.agentChange++
		bit := f.agentBit[r.Agent]
		if bit == 0 {
			// By its text, not its number: the numbers depend on the order the texts were first seen in, which
			// isn't the same each time a log is read.
			bit = uint8(textHash(table.Text(r.Agent))*0x9e3779b97f4a7c15>>58) + 1
			f.agentBit[r.Agent] = bit
		}
		c.agentBits |= 1 << (bit - 1)
	}
	f.agent(r, c)

	if method == 3 {
		odd := f.odd[log.Method(r)]
		if odd == nil {
			odd = &few{}
			f.odd[log.Method(r)] = odd
		}
		odd.add(r)
	}
	if r.NoRoute() {
		c.noRoute++
		f.noRoute.add(r)
		f.noRouteHosts[r.Host]++
		return
	}
	host := f.hostKinds[r.Host]
	if host == 0 {
		host = 1
		if isAddress(table.Text(r.Host)) {
			host = 2
		}
		f.hostKinds[r.Host] = host
	}
	if host == 2 {
		as := f.asHost[r.Host]
		if as == nil {
			as = &few{}
			f.asHost[r.Host] = as
		}
		as.add(r)
	}
}

// agent counts a request in the group of its agent: a crawler, a library, a tool.
func (f *firstRound) agent(r *logs.Request, c *client) {
	g := f.groupOf[r.Agent]
	if g == 0 {
		g = 1
		if kind, name, word, ok := Recognise(f.table.Text(r.Agent)); ok {
			key := string(rune(kind)) + strings.ToLower(name)
			if g = f.byName[key]; g == 0 {
				f.groups = append(f.groups, agents{kind: kind, name: name, word: word, first: r.Time(),
					clients: map[uint32]struct{}{}, hosts: map[uint32]struct{}{}})
				g = uint32(len(f.groups) - 1)
				f.byName[key] = g
			}
		}
		f.groupOf[r.Agent] = g
	}
	if g <= 1 {
		c.group = g
		return
	}
	group := &f.groups[g]
	group.requests++
	group.last = r.Time()
	if c.group != g {
		c.group = g
		group.clients[r.Client] = struct{}{}
		switch group.kind {
		case AICrawler, SEOCrawler, SearchCrawler, OtherBot, LinkPreview, Monitor:
			c.crawler = true
		}
	}
	if group.lastHost != r.Host || group.requests == 1 {
		group.lastHost = r.Host
		group.hosts[r.Host] = struct{}{}
	}
}

// suspects gives the clients that may be scanners, and those that may try logins, by their place in clients. A
// login that got a 200 and was the client's last request failed.
//
// Loose, measured are the other clients that can have ScanPaths paths that weren't there: for --measure to see
// who's under ScanErrors. They're counted by themselves, and never a finding: in a network with the suspects they'd
// make other findings than Find's.
func (f *firstRound) suspects() (scanning, trying, measured []uint32) {
	errors := uint32(f.lim.scanErrors)
	for i := range f.clients {
		c := &f.clients[i]
		if c.pending {
			c.failed++
			c.pending = false
		}
		if c.home {
			continue
		}
		if c.attacks > 0 || c.missed >= 3 && float64(c.missed) >= f.lim.scanShare*float64(c.requests) ||
			c.refused >= 3 && float64(c.refused) > f.lim.refusedShare*float64(c.requests) || c.notThere >= errors {
			scanning = append(scanning, uint32(i))
		} else if f.loose && c.notThere >= uint32(f.lim.scanPaths) {
			measured = append(measured, uint32(i))
		}
		if c.posts > 0 && c.failed > 0 {
			trying = append(trying, uint32(i))
		}
	}
	return scanning, trying, measured
}

// acting puts clients that do something together: one by itself, or those of a network that each do some of it.
func (f *firstRound) acting(doing []uint32) (actors []*actor) {
	for _, t := range f.ranges.group(doing) {
		a := &actor{together: t}
		for _, m := range t.members {
			a.members = append(a.members, &f.clients[m])
		}
		actors = append(actors, a)
	}
	return actors
}

// country is the code of the country of clients, when they have the same one; "" otherwise.
func (f *firstRound) country(members []*client) string {
	if !f.log.Countries() {
		return ""
	}
	return f.shared(members, f.log.CountryOf)
}

// provider is the provider of clients ("AS64496 Example Networks"), when they have the same one; "" otherwise.
func (f *firstRound) provider(members []*client) string {
	if !f.log.Providers() {
		return ""
	}
	return f.shared(members, f.log.ASNOf)
}

// shared is the text of what clients have the same of; "" when they differ.
func (f *firstRound) shared(members []*client, of func(client uint32) uint32) string {
	id := of(members[0].id)
	for _, m := range members[1:] {
		if of(m.id) != id {
			return ""
		}
	}
	return f.table.Text(id)
}

// who names an actor, with the filter word for it.
func (f *firstRound) who(a *actor) (name, word string) {
	name = a.name
	if name == "" {
		name = f.table.Text(a.members[0].id)
	}
	return name, summary.Term("client", name)
}

// spanOf is from the first to the last request of an actor.
func spanOf(a *actor) (first, last int64) {
	first, last = a.members[0].first, a.members[0].last
	for _, c := range a.members[1:] {
		first, last = min(first, c.first), max(last, c.last)
	}
	return first, last
}

// sum adds up a count of the members of an actor.
func sum(a *actor, of func(*client) uint32) (n int) {
	for _, c := range a.members {
		n += int(of(c))
	}
	return n
}

func requestsOf(c *client) uint32 { return c.requests }
func missedOf(c *client) uint32   { return c.missed }
func notThereOf(c *client) uint32 { return c.notThere }
func refusedOf(c *client) uint32  { return c.refused }
func attacksOf(c *client) uint32  { return c.attacks }

// secondRound counts, in a second round over the requests and for a few clients only, the different paths of
// those that have enough requests to be a scanner, and the different agents of the clients that change theirs a
// lot.
type secondRound struct {
	counted                         []*actor  // who may scan; its clients' actor is its place in it, from 1
	changing                        []*actor  // one client each, that's changing; its window is its place in it, from 1
	actorPaths, hitPaths, missPaths pairs.Set // who and what, each once
}

// secondRound picks who it counts: who the limits pick, or when it's loose all who may scan and who changed
// agent a few times.
func (f *firstRound) secondRound(actors []*actor) *secondRound {
	s := &secondRound{}
	for _, a := range actors {
		if f.loose || f.picks(a) {
			s.counted = append(s.counted, a)
			for _, c := range a.members {
				c.actor = uint32(len(s.counted))
			}
		}
	}
	for i := range f.clients {
		if c := &f.clients[i]; !c.home && (f.picksAgents(c) || f.loose && c.agentChange >= looseChanges &&
			bits.OnesCount64(c.agentBits) >= 2) {
			s.changing = append(s.changing, &actor{members: []*client{c}, agentHour: &agentWindow{}})
			c.window = uint32(len(s.changing))
		}
	}
	return s
}

// looseChanges is how often a client has to change agent for --measure to count its agents.
const looseChanges = 3

// picks reports whether an actor has enough requests to be a scanner, or one of the refused: then its paths are
// counted.
func (f *firstRound) picks(a *actor) bool {
	return sum(a, attacksOf) >= f.lim.scanAttacks || sum(a, missedOf) >= f.lim.scanPaths ||
		sum(a, refusedOf) >= f.lim.refusedRequests
}

// picksAgents reports whether a client's agents are counted: when it can have enough of them. It has at most as
// many as it changed agent, and at least as many as it has bits. A few fewer bits will do, as two agents can
// share one. Its requests per agent aren't asked here: they're those of its busiest hour, and that can have far
// fewer than all of its requests.
func (f *firstRound) picksAgents(c *client) bool {
	return c.agentChange >= uint32(f.lim.agentCount) && bits.OnesCount64(c.agentBits) >= f.lim.agentCount*6/10
}

// run goes through the requests, when there's anyone to count; false when p said not to go on.
func (s *secondRound) run(f *firstRound, view []uint32, p *progress) bool {
	if len(s.counted) == 0 && len(s.changing) == 0 {
		return true
	}
	if !p.start(1) {
		return false
	}
	for i, at := range view {
		if i&(progressStep-1) == 0 && !p.at(i) {
			return false
		}
		s.add(f, f.log.At(int(at)))
	}
	s.actorPaths.Each(func(a uint32, n int) { s.counted[a-1].paths = n })
	s.hitPaths.Each(func(a uint32, n int) { s.counted[a-1].attackPaths = n })
	s.missPaths.Each(func(a uint32, n int) { s.counted[a-1].missPaths = n })
	for _, a := range s.changing {
		a.agents = a.agentHour.most
		a.agentHour.times, a.agentHour.agents, a.agentHour.count = nil, nil, nil
	}
	return true
}

// add counts a request.
func (s *secondRound) add(f *firstRound, r *logs.Request) {
	c := &f.clients[f.index[r.Client]-1]
	if c.actor != 0 {
		s.actorPaths.Add(c.actor, r.Path)
		if r.NoRoute() || r.Status == 404 || r.Status == 410 {
			s.missPaths.Add(c.actor, r.Path)
		}
		a := s.counted[c.actor-1]
		if t := r.Time(); t >= a.dayEnd {
			a.days++
			y, m, d := time.Unix(0, t).Date()
			a.dayEnd = time.Date(y, m, d+1, 0, 0, 0, 0, time.Local).UnixNano()
		}
		if class := f.paths[r.Path]; class&(pathAttack|pathProbe) != 0 && hit(r, class, c, f.hosts, f.lim) {
			a.hits++
			s.hitPaths.Add(c.actor, r.Path)
			if class&pathAttack != 0 && r.Status >= 200 && r.Status < 300 && !r.NoRoute() &&
				!f.hosts.everything(r.Host) {
				a.served++
			}
		}
		if i := refusal(r.Status); i >= 0 {
			a.refused[i]++
		}
	}
	if c.window != 0 {
		s.changing[c.window-1].agentHour.add(r.Time(), r.Agent)
	}
}

// scanners are the findings of who scans, each scanner by itself (see fold for the small ones); and of who is
// mostly refused without being a scanner.
func (f *firstRound) scanners(counted []*actor) (found []Finding) {
	lim := f.lim
	var refusals struct {
		addresses, requests int
		refused             [3]int
		first, last         int64
		members             []*client
	}
	for _, a := range counted {
		hits, misses, all := a.hits, sum(a, missedOf), sum(a, requestsOf)
		notThere, network := float64(sum(a, notThereOf)), a.name != ""
		byShare := a.paths >= lim.scanPaths && notThere >= lim.scanShare*float64(all)
		if a.missPaths >= lim.scanPaths && !byShare && hits < lim.scanAttacks {
			f.obs.add(kScanErrors, notThere, network)
		}
		if a.measured {
			continue
		}
		f.obs.add(kScanAttacks, float64(hits), network)
		if notThere >= lim.scanShare*float64(all) {
			f.obs.add(kScanPaths, float64(a.paths), network)
		}
		if a.paths >= lim.scanPaths {
			f.obs.add(kScanShare, notThere/float64(max(all, 1)), network)
		}
		// Many that weren't there, on many paths, whatever the share.
		byVolume := notThere >= float64(lim.scanErrors) && a.missPaths >= lim.scanPaths
		picked := !f.loose || f.picks(a) // loose, the limits may not have counted it: measured only
		if hits < lim.scanAttacks && !byShare && !byVolume {
			// Not a scanner. Mostly refused, it's one of the addresses of the refused finding.
			n := sum(a, refusedOf)
			if float64(n) > lim.refusedShare*float64(all) {
				f.obs.add(kRefusedRequests, float64(n), network)
			}
			if n >= lim.refusedRequests {
				f.obs.add(kRefusedShare, float64(n)/float64(max(all, 1)), network)
			}
			if picked && n >= lim.refusedRequests && float64(n) > lim.refusedShare*float64(all) {
				first, last := spanOf(a)
				if refusals.addresses == 0 || first < refusals.first {
					refusals.first = first
				}
				refusals.last = max(refusals.last, last)
				refusals.addresses += len(a.members)
				refusals.requests += all
				for i, n := range a.refused {
					refusals.refused[i] += n
				}
				if f.obs != nil {
					refusals.members = append(refusals.members, a.members...)
				}
			}
			continue
		}
		if !picked {
			continue
		}
		first, last := spanOf(a)
		name, word := f.who(a)
		reason := fmt.Sprintf("%s%s, %s × 4xx", a.acting(), format.Plural(a.paths, "path"),
			format.Comma(sum(a, func(c *client) uint32 { return c.errors })))
		if n := sum(a, func(c *client) uint32 { return c.noRoute }); n > 0 {
			reason += fmt.Sprintf(", %s × no route", format.Comma(n))
		}
		if a.attackPaths > 0 {
			reason += ", " + format.Plural(a.attackPaths, "attack path")
		}
		if hits < lim.scanAttacks && !byShare {
			reason += fmt.Sprintf(", %s not there on %s, %s of its requests", format.Comma(int(notThere)),
				format.Plural(a.missPaths, "path"), share(int(notThere), all))
		}
		size := misses + 3*hits
		s := score(Scanner, size, network)
		if a.served > 0 {
			reason += fmt.Sprintf(", %s answered with a 2xx", format.Comma(a.served))
			s = math.Round(s*ServedBonus*10) / 10
		} else {
			f.obs.add(kSmallScan, float64(size), network)
		}
		found = append(found, Finding{
			Kind: Scanner, Who: name, Country: f.country(a.members), Provider: f.provider(a.members), Reason: reason + ", " + when(first, last, a.days),
			Score: s, Requests: all, Addresses: len(a.members),
			First: first, Last: last, Filter: word,
			Small: a.served == 0 && size < lim.smallScan, size: size, served: a.served, attackPaths: a.attackPaths,
			src: f.source(a.members),
		})
	}
	if refusals.addresses > 0 {
		n, counts := 0, ""
		for i, status := range refusals.refused {
			n += status
			if status > 0 {
				counts += fmt.Sprintf(", %d × %s", refusedStatuses[i], format.Comma(status))
			}
		}
		found = append(found, Finding{
			Kind: Refused, Who: format.Plural(refusals.addresses, "address"),
			Reason: fmt.Sprintf("%s, %s of them refused (%s)", format.Plural(refusals.requests, "request"), format.Comma(n), counts[2:]),
			Score:  score(Refused, n, false), Requests: refusals.requests, Addresses: refusals.addresses,
			First: refusals.first, Last: refusals.last, Filter: "status:403,429,444", src: f.source(refusals.members),
		})
	}
	return found
}

// folds counts the small scanners and the small bots, and reports whether fold makes each of them one finding.
func folds(found []Finding, lim *limits) (scans, bots int, foldScans, foldBots bool) {
	for i := range found {
		switch {
		case found[i].Small:
			scans++
		case found[i].SmallBot:
			bots++
		}
	}
	return scans, bots, scans >= lim.smallScans, bots >= lim.smallScans
}

// unfolding says which of the small ones are a finding each, also when there are many.
type unfolding struct{ scans, bots bool }

// fold makes the small scanners one finding, when there are SmallScans of them or more: a server on the internet
// gets thousands, and each would be a line that hides those that matter. Its filter is the word that shows them a
// line each, and it scores as the largest of them. The same for the small bots: other bots with fewer than
// SmallBot requests, of which a server gets hundreds.
func fold(found []Finding, lim *limits) []Finding { return foldSome(found, lim, unfolding{}) }

// foldSome is fold, but for what unfold gives a finding each.
func foldSome(found []Finding, lim *limits, unfold unfolding) []Finding {
	scans, bots, foldScans, foldBots := folds(found, lim)
	foldScans, foldBots = foldScans && !unfold.scans, foldBots && !unfold.bots
	if !foldScans && !foldBots {
		return found
	}
	out := make([]Finding, 0, len(found))
	scan := Finding{Kind: Scanner, Filter: SmallScansWord, Small: true, Many: scans}
	bot := Finding{Kind: OtherBot, Filter: SmallBotsWord, SmallBot: true, Many: bots}
	largest, largestBot := 0, 0 // what the one lines score by
	addresses := map[uint32]struct{}{}
	add := func(one *Finding, s *Finding) {
		if one.Requests == 0 {
			one.First, one.Last = s.First, s.Last
		}
		one.Requests += s.Requests
		one.First, one.Last = min(one.First, s.First), max(one.Last, s.Last)
		if s.src != nil {
			if one.src == nil {
				one.src = &source{}
			}
			one.src.clients = append(one.src.clients, s.src.clients...)
			if s.src.group != 0 {
				one.src.groups = append(one.src.groups, s.src.group)
			}
		}
	}
	for i := range found {
		s := &found[i]
		switch {
		case s.Small && foldScans:
			add(&scan, s)
			scan.Addresses += s.Addresses
			largest = max(largest, s.size)
		case s.SmallBot && foldBots:
			add(&bot, s)
			maps.Copy(addresses, s.clients)
			largestBot = max(largestBot, s.Requests)
		default:
			out = append(out, *s)
		}
	}
	if foldScans {
		scan.Score, scan.size = score(Scanner, largest, false), largest
		scan.Who = format.Plural(scan.Addresses, "address")
		scan.Reason = fmt.Sprintf("small scans, nothing answered with a 2xx: %s, %s", format.Plural(scans, "scanner"),
			format.Plural(scan.Requests, "request"))
		out = append(out, scan)
	}
	if foldBots {
		bot.Addresses = len(addresses)
		bot.Score = score(OtherBot, largestBot, false)
		bot.Who = format.Plural(bots, "bot")
		bot.Reason = fmt.Sprintf("small bots, under %s requests each: %s, %s from %s", format.Comma(lim.smallBot),
			format.Plural(bots, "bot"), format.Plural(bot.Requests, "request"), format.Plural(bot.Addresses, "address"))
		out = append(out, bot)
	}
	return out
}

// logins are the findings of who tries logins, and fails at most of them.
func (f *firstRound) logins(logins []*actor) (found []Finding) {
	for _, a := range logins {
		posts, failed := sum(a, func(c *client) uint32 { return c.posts }), sum(a, func(c *client) uint32 { return c.failed })
		if float64(failed) >= f.lim.loginShare*float64(posts) {
			f.obs.add(kLoginPosts, float64(posts), a.name != "")
		}
		if posts >= f.lim.loginPosts {
			f.obs.add(kLoginShare, float64(failed)/float64(posts), a.name != "")
		}
		if posts < f.lim.loginPosts || float64(failed) < f.lim.loginShare*float64(posts) {
			continue
		}
		first, last := spanOf(a)
		name, word := f.who(a)
		found = append(found, Finding{
			Kind: Logins, Who: name, Country: f.country(a.members), Provider: f.provider(a.members),
			Reason: fmt.Sprintf("%s%s to a login page, %s failed, in %s", a.acting(), format.Plural(posts, "POST"), format.Comma(failed),
				Took(last-first)),
			Score: score(Logins, failed, a.name != ""), Requests: posts, Addresses: len(a.members),
			First: first, Last: last, Filter: filter.Add(word, "method:POST"), src: f.source(a.members),
		})
	}
	return found
}

// manyAgents are the findings of clients with many different agents in one hour: their busiest one.
func (f *firstRound) manyAgents(changing []*actor) (found []Finding) {
	for _, a := range changing {
		c, w := a.members[0], a.agentHour
		perAgent := float64(w.requests) / float64(max(a.agents, 1))
		if perAgent <= f.lim.agentRequests {
			f.obs.add(kAgentCount, float64(a.agents), false)
		}
		if a.agents >= f.lim.agentCount {
			f.obs.add(kAgentRequests, perAgent, false)
		}
		if a.agents < f.lim.agentCount || float64(w.requests) > f.lim.agentRequests*float64(a.agents) || !f.picksAgents(c) {
			continue
		}
		name, word := f.who(a)
		reason := fmt.Sprintf("%s different agents in %s", format.Comma(a.agents), format.Plural(w.requests, "request"))
		filterWords := word
		if time.Duration(c.last-c.first) < time.Hour {
			reason += ", in " + Took(c.last-c.first) // all it did
		} else {
			// Its busiest hour, which Enter shows: from its first minute to the end of its last.
			from := w.first / minute * minute
			reason += fmt.Sprintf(" in its busiest hour (%s), of %s %s", Took(w.last-w.first), format.Plural(int(c.requests), "request"),
				when(c.first, c.last, clockDays(c.first, c.last)))
			filterWords = filter.Join(append([]string{word}, span(from, (w.last/minute+1)*minute-from)...))
		}
		found = append(found, Finding{
			Kind: ManyAgents, Who: name, Country: f.country(a.members), Provider: f.provider(a.members), Reason: reason,
			Score: score(ManyAgents, a.agents, false), Requests: w.requests, Addresses: 1, First: w.first,
			Last: w.last, Filter: filterWords, src: f.source(a.members),
		})
	}
	return found
}

// clockDays counts the days of the clock here from first to last, both in it.
func clockDays(first, last int64) int {
	y, m, d := time.Unix(0, first).Date()
	start := time.Date(y, m, d, 0, 0, 0, 0, time.Local)
	y, m, d = time.Unix(0, last).Date()
	return int(math.Round(time.Date(y, m, d, 0, 0, 0, 0, time.Local).Sub(start).Hours()/24)) + 1
}

// findings are what the first round finds by itself: long URLs, the agents, odd methods, and requests for hosts
// that aren't there or that are an address.
func (f *firstRound) findings() (found []Finding) {
	table := f.table
	for i := range f.clients {
		c := &f.clients[i]
		if c.long > 0 && !c.home {
			f.obs.add(kLongRequests, float64(c.long), false)
		}
		if c.long < uint32(f.lim.longRequests) || c.home {
			continue
		}
		name, word := f.who(&actor{members: []*client{c}})
		found = append(found, Finding{
			Kind: LongURLs, Who: name, Country: f.country([]*client{c}), Provider: f.provider([]*client{c}),
			Reason: fmt.Sprintf("%s URLs of more than %s characters, in %s", format.Comma(int(c.long)), format.Comma(LongPath),
				format.Plural(int(c.requests), "request")),
			Score: score(LongURLs, int(c.long), false), Requests: int(c.long), Addresses: 1, First: c.first, Last: c.last,
			Filter: word, src: f.source([]*client{c}),
		})
	}

	// The agents: one finding for each crawler, library and tool, over all its addresses.
	for i := range f.groups[2:] {
		g := &f.groups[i+2]
		reason := fmt.Sprintf("%s from %s, to %s", format.Plural(g.requests, "request"), format.Plural(len(g.clients), "address"),
			format.Plural(len(g.hosts), "host"))
		x := Finding{
			Kind: g.kind, Who: g.name, Reason: reason, Score: score(g.kind, g.requests, false), Requests: g.requests,
			Addresses: len(g.clients), First: g.first, Last: g.last, Filter: filter.Quote("ua:" + g.word),
			src: f.sourceOf(func(s *source) { s.group = uint32(i + 2) }),
		}
		if g.kind == OtherBot {
			f.obs.add(kSmallBot, float64(g.requests), false)
			x.SmallBot, x.clients = g.requests < f.lim.smallBot, g.clients
		}
		found = append(found, x)
	}

	// Odd requests.
	for id, odd := range f.odd {
		method := table.Text(id)
		found = append(found, Finding{
			Kind: OddMethod, Who: method,
			Reason: fmt.Sprintf("%s from %s", format.Plural(odd.requests, "request"), format.Plural(len(odd.clients), "address")),
			Score:  score(OddMethod, odd.requests, false), Requests: odd.requests, Addresses: len(odd.clients), First: odd.first,
			Last: odd.last, Filter: filter.Quote("method:" + summary.Literal(method)),
			src: f.sourceOf(func(s *source) { s.method = id }),
		})
	}
	if f.noRoute.requests > 0 {
		most, n := uint32(0), 0
		for host, count := range f.noRouteHosts {
			if count > n || count == n && table.Text(host) < table.Text(most) {
				most, n = host, count
			}
		}
		reason := fmt.Sprintf("%s from %s, for %s", format.Plural(f.noRoute.requests, "request"),
			format.Plural(len(f.noRoute.clients), "address"), format.Plural(len(f.noRouteHosts), "name"))
		if len(f.noRouteHosts) > 1 {
			reason += fmt.Sprintf(", most for %s", format.OrDash(table.Text(most)))
		}
		found = append(found, Finding{
			Kind: UnknownHost, Who: format.OrDash(table.Text(most)), Reason: reason,
			Score: score(UnknownHost, f.noRoute.requests, false), Requests: f.noRoute.requests,
			Addresses: len(f.noRoute.clients), First: f.noRoute.first, Last: f.noRoute.last, Filter: "route:none",
			src: f.sourceOf(func(s *source) { s.noRoute = true }),
		})
	}
	for id, as := range f.asHost {
		f.obs.add(kAddressHostMin, float64(as.requests), false)
		if as.requests < f.lim.addressHostMin {
			continue
		}
		host := table.Text(id)
		found = append(found, Finding{
			Kind: AddressHost, Who: host,
			Reason: fmt.Sprintf("%s from %s", format.Plural(as.requests, "request"), format.Plural(len(as.clients), "address")),
			Score:  score(AddressHost, as.requests, false), Requests: as.requests, Addresses: len(as.clients), First: as.first,
			Last: as.last, Filter: summary.Term("host", host),
			src: f.sourceOf(func(s *source) { s.host = id }),
		})
	}
	return found
}
