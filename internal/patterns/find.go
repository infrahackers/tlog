package patterns

import (
	"cmp"
	"fmt"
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
// different paths and agents of those that may scan or change their agent (secondRound); and in baselines, the
// rates and the pages of scrapers. ok is false when p said not to go on. unfold gives the small scanners a finding
// each, also when there are many.
func findAll(log *logs.Log, view []uint32, isHome func(string) bool, p *progress, unfold bool) (found []Finding, ok bool) {
	if len(view) == 0 {
		return nil, true
	}
	f := newFirstRound(log, isHome)
	if !f.run(view, p) {
		return nil, false
	}
	scanning, trying := f.suspects()
	actors, logins := f.acting(scanning), f.acting(trying)
	s := f.secondRound(actors)
	if !s.run(f, view, p) {
		return nil, false
	}
	found = append(found, f.scanners(s.counted, unfold)...)
	found = append(found, f.logins(logins)...)
	found = append(found, f.manyAgents(s.changing)...)
	found = append(found, f.findings()...)

	// What takes knowing what's usual: scrapers, bursts, and hosts that are overloaded or quiet.
	found = append(found, baselines(log, view, f.index, f.clients, f.paths, f.methods, f.ranges, f.country, f.provider, p)...)
	if p.halted() {
		return nil, false
	}
	slices.SortFunc(found, func(a, b Finding) int {
		return cmp.Or(cmp.Compare(b.Score, a.Score), cmp.Compare(b.Requests, a.Requests), cmp.Compare(a.Kind, b.Kind),
			cmp.Compare(a.Who, b.Who))
	})
	return found, true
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
	}
	f.ranges = &ranger{table: table}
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
		case AICrawler, SEOCrawler, SearchCrawler, OtherBot:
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
func (f *firstRound) suspects() (scanning, trying []uint32) {
	for i := range f.clients {
		c := &f.clients[i]
		if c.pending {
			c.failed++
			c.pending = false
		}
		if c.home {
			continue
		}
		if c.attacks > 0 || c.missed >= 3 && float64(c.missed) >= ScanShare*float64(c.requests) ||
			c.refused >= 3 && float64(c.refused) > RefusedShare*float64(c.requests) {
			scanning = append(scanning, uint32(i))
		}
		if c.posts > 0 && c.failed > 0 {
			trying = append(trying, uint32(i))
		}
	}
	return scanning, trying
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
	counted                          []*actor  // who may scan; its clients' actor is its place in it, from 1
	changing                         []*actor  // one client each, that's changing
	actorPaths, hitPaths, agentPairs pairs.Set // who and what, each once
}

// secondRound picks who it counts.
func (f *firstRound) secondRound(actors []*actor) *secondRound {
	s := &secondRound{}
	for _, a := range actors {
		if sum(a, attacksOf) >= ScanAttacks || sum(a, missedOf) >= ScanPaths || sum(a, refusedOf) >= RefusedRequests {
			s.counted = append(s.counted, a)
			for _, c := range a.members {
				c.actor = uint32(len(s.counted))
			}
		}
	}
	for i := range f.clients {
		// Its agents are counted when it can have enough of them: it has at most as many as it changed agent,
		// and at least as many as it has bits. A few fewer bits will do, as two agents can share one.
		if c := &f.clients[i]; !c.home && c.agentChange >= AgentCount && c.requests <= AgentRequests*c.agentChange &&
			bits.OnesCount64(c.agentBits) >= AgentCount*6/10 {
			s.changing = append(s.changing, &actor{members: []*client{c}})
			c.changing = true
		}
	}
	return s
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
	byClient := map[uint32]*actor{}
	for _, a := range s.changing {
		byClient[f.index[a.members[0].id]] = a
	}
	s.agentPairs.Each(func(client uint32, n int) { byClient[client].agents = n })
	return true
}

// add counts a request.
func (s *secondRound) add(f *firstRound, r *logs.Request) {
	c := &f.clients[f.index[r.Client]-1]
	if c.actor != 0 {
		s.actorPaths.Add(c.actor, r.Path)
		a := s.counted[c.actor-1]
		if t := r.Time(); t >= a.dayEnd {
			a.days++
			y, m, d := time.Unix(0, t).Date()
			a.dayEnd = time.Date(y, m, d+1, 0, 0, 0, 0, time.Local).UnixNano()
		}
		if class := f.paths[r.Path]; class&(pathAttack|pathProbe) != 0 && hit(r, class, c, f.hosts) {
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
	if c.changing {
		s.agentPairs.Add(f.index[r.Client], r.Agent)
	}
}

// scanners are the findings of who scans: each scanner, or one line for many small ones unless unfold says to give
// them a line each; and of who is mostly refused without being a scanner.
func (f *firstRound) scanners(counted []*actor, unfold bool) (found []Finding) {
	var small []Finding // the small scanners
	smallest := 0       // the most of those: what the one line for them scores
	var refusals struct {
		addresses, requests int
		refused             [3]int
		first, last         int64
	}
	for _, a := range counted {
		hits, misses, all := a.hits, sum(a, missedOf), sum(a, requestsOf)
		if hits < ScanAttacks && (a.paths < ScanPaths || float64(sum(a, notThereOf)) < ScanShare*float64(all)) {
			// Not a scanner. Mostly refused, it's one of the addresses of the refused finding.
			if n := sum(a, refusedOf); n >= RefusedRequests && float64(n) > RefusedShare*float64(all) {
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
			}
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
		s := score(Scanner, misses+3*hits, a.name != "")
		if a.served > 0 {
			reason += fmt.Sprintf(", %s answered with a 2xx", format.Comma(a.served))
			s = math.Round(s*ServedBonus*10) / 10
		}
		finding := Finding{
			Kind: Scanner, Who: name, Country: f.country(a.members), Provider: f.provider(a.members), Reason: reason + ", " + when(first, last, a.days),
			Score: s, Requests: all, Addresses: len(a.members),
			First: first, Last: last, Filter: word,
		}
		if a.served == 0 && misses+3*hits < SmallScan {
			finding.Small = true
			small = append(small, finding)
			smallest = max(smallest, misses+3*hits)
		} else {
			found = append(found, finding)
		}
	}
	if len(small) < SmallScans || unfold {
		found = append(found, small...)
	} else {
		// One line for all of them. Its filter is the word that shows them a line each.
		one := Finding{Kind: Scanner, Score: score(Scanner, smallest, false), First: small[0].First, Last: small[0].Last,
			Filter: SmallScansWord, Small: true}
		for _, s := range small {
			one.Requests += s.Requests
			one.Addresses += s.Addresses
			one.First, one.Last = min(one.First, s.First), max(one.Last, s.Last)
		}
		one.Who = format.Plural(one.Addresses, "address")
		one.Reason = fmt.Sprintf("small scans, nothing answered with a 2xx: %s, %s", format.Plural(len(small), "scanner"),
			format.Plural(one.Requests, "request"))
		found = append(found, one)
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
			First: refusals.first, Last: refusals.last, Filter: "status:403,429,444",
		})
	}
	return found
}

// logins are the findings of who tries logins, and fails at most of them.
func (f *firstRound) logins(logins []*actor) (found []Finding) {
	for _, a := range logins {
		posts, failed := sum(a, func(c *client) uint32 { return c.posts }), sum(a, func(c *client) uint32 { return c.failed })
		if posts < LoginPosts || float64(failed) < LoginShare*float64(posts) {
			continue
		}
		first, last := spanOf(a)
		name, word := f.who(a)
		found = append(found, Finding{
			Kind: Logins, Who: name, Country: f.country(a.members), Provider: f.provider(a.members),
			Reason: fmt.Sprintf("%s%s to a login page, %s failed, in %s", a.acting(), format.Plural(posts, "POST"), format.Comma(failed),
				Took(last-first)),
			Score: score(Logins, failed, a.name != ""), Requests: posts, Addresses: len(a.members),
			First: first, Last: last, Filter: filter.Add(word, "method:POST"),
		})
	}
	return found
}

// manyAgents are the findings of clients with many different agents.
func (f *firstRound) manyAgents(changing []*actor) (found []Finding) {
	for _, a := range changing {
		c := a.members[0]
		if a.agents < AgentCount || int(c.requests) > AgentRequests*a.agents {
			continue
		}
		name, word := f.who(a)
		found = append(found, Finding{
			Kind: ManyAgents, Who: name, Country: f.country(a.members), Provider: f.provider(a.members),
			Reason: fmt.Sprintf("%s different agents in %s, in %s", format.Comma(a.agents), format.Plural(int(c.requests), "request"),
				Took(c.last-c.first)),
			Score: score(ManyAgents, a.agents, false), Requests: int(c.requests), Addresses: 1, First: c.first,
			Last: c.last, Filter: word,
		})
	}
	return found
}

// findings are what the first round finds by itself: long URLs, the agents, odd methods, and requests for hosts
// that aren't there or that are an address.
func (f *firstRound) findings() (found []Finding) {
	table := f.table
	for i := range f.clients {
		c := &f.clients[i]
		if c.long < LongRequests || c.home {
			continue
		}
		name, word := f.who(&actor{members: []*client{c}})
		found = append(found, Finding{
			Kind: LongURLs, Who: name, Country: f.country([]*client{c}), Provider: f.provider([]*client{c}),
			Reason: fmt.Sprintf("%s URLs of more than %s characters, in %s", format.Comma(int(c.long)), format.Comma(LongPath),
				format.Plural(int(c.requests), "request")),
			Score: score(LongURLs, int(c.long), false), Requests: int(c.long), Addresses: 1, First: c.first, Last: c.last,
			Filter: word,
		})
	}

	// The agents: one finding for each crawler, library and tool, over all its addresses.
	for i := range f.groups[2:] {
		g := &f.groups[i+2]
		reason := fmt.Sprintf("%s from %s, to %s", format.Plural(g.requests, "request"), format.Plural(len(g.clients), "address"),
			format.Plural(len(g.hosts), "host"))
		found = append(found, Finding{
			Kind: g.kind, Who: g.name, Reason: reason, Score: score(g.kind, g.requests, false), Requests: g.requests,
			Addresses: len(g.clients), First: g.first, Last: g.last, Filter: filter.Quote("ua:" + g.word),
		})
	}

	// Odd requests.
	for id, odd := range f.odd {
		method := table.Text(id)
		found = append(found, Finding{
			Kind: OddMethod, Who: method,
			Reason: fmt.Sprintf("%s from %s", format.Plural(odd.requests, "request"), format.Plural(len(odd.clients), "address")),
			Score:  score(OddMethod, odd.requests, false), Requests: odd.requests, Addresses: len(odd.clients), First: odd.first,
			Last: odd.last, Filter: filter.Quote("method:" + summary.Literal(method)),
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
		})
	}
	for id, as := range f.asHost {
		if as.requests < AddressHostMin {
			continue
		}
		host := table.Text(id)
		found = append(found, Finding{
			Kind: AddressHost, Who: host,
			Reason: fmt.Sprintf("%s from %s", format.Plural(as.requests, "request"), format.Plural(len(as.clients), "address")),
			Score:  score(AddressHost, as.requests, false), Requests: as.requests, Addresses: len(as.clients), First: as.first,
			Last: as.last, Filter: summary.Term("host", host),
		})
	}
	return found
}
