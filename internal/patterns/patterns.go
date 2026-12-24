// Package patterns looks for traffic that stands out in a set of requests: scanners, crawlers, login attempts and
// odd requests. Each thing it finds is a Finding: who, why in numbers, and the filter that shows the requests
// behind it.
//
// These are rules of thumb on what the log holds, not proof: a finding says what a client did, and is worth a
// look. What the rules are and where they're wrong is with each Kind.
package patterns

import (
	"cmp"
	"fmt"
	"math"
	"math/bits"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/infrahackers/tlog/internal/filter"
	"github.com/infrahackers/tlog/internal/logs"
	"github.com/infrahackers/tlog/internal/summary"
)

// Kind is what a finding is about.
type Kind uint8

const (
	_ Kind = iota
	Scanner
	Logins
	Overload
	Scraper
	Burst
	Quiet
	ScanTool
	ManyAgents
	OddMethod
	LongURLs
	UnknownHost
	AddressHost
	AICrawler
	SEOCrawler
	SearchCrawler
	OtherBot
	Script
	NoAgentKind
	OldBrowserKind
	Refused
	kinds
)

// About describes a kind: its name on screen, how much it weighs in the score, and what it means.
type About struct {
	Name   string
	Weight float64
	Means  string
}

// Kinds describes each kind.
var Kinds = [kinds]About{
	Scanner: {"scanner", 10, "asks for attack paths (/.env, /.git/, ../ and the like), for software the site doesn't" +
		" have (wp-login.php and such that got a 4xx), or for many different paths that nearly all aren't there"},
	Logins: {"login attempts", 9, "many POSTs to a login page that failed: a 401, 403 or 429, or a 200 that the" +
		" client didn't follow up with any other request"},
	Overload: {"overload", 8, "a host with far more requests in an hour than it usually has in that hour, or far more" +
		" 5xx or slow answers; usual is the same hour on the other days, or its median hour when fewer than two" +
		" such days are loaded"},
	Scraper: {"scraper", 7, "reads many different pages at a steady pace, without the style sheets, scripts and" +
		" pictures a browser loads with them and mostly without a referrer; crawlers that name themselves are left" +
		" to their own kind"},
	Burst: {"burst", 6, "a client, or the addresses of a network together, with far more requests in one minute" +
		" than in its other minutes, or than other clients ever have"},
	Quiet: {"quiet", 6, "a host that's usually busy in an hour and got next to nothing: it may be down, or" +
		" unreachable"},
	ScanTool: {"scan tool", 8, "the agent is that of a program made to look for weak spots"},
	ManyAgents: {"many agents", 5, "one address with many different agents and few requests with each: an agent" +
		" that's made up anew each time; a large office or a proxy can look the same"},
	OddMethod:   {"odd method", 5, "a method that sites rarely use, such as CONNECT, PROPFIND or TRACE"},
	LongURLs:    {"long URLs", 5, "URLs of more than 1,024 characters: often an attempt to overflow or to inject"},
	UnknownHost: {"unknown host", 4, "requests that matched no route: a bare address or a name that isn't served here"},
	AddressHost: {"address as host", 3, "requests to the server's address in place of a site's name, as scanners" +
		" that go by address do"},
	AICrawler:  {"AI crawler", 4, "names itself as a crawler or fetcher of an AI service; anyone can send that name"},
	SEOCrawler: {"SEO crawler", 3, "names itself as a crawler of a service that maps links and ranks sites"},
	Script: {"script", 3, "the agent of a library or a command-line tool: a script, honest (a health check, an API" +
		" client) or not"},
	NoAgentKind:    {"no agent", 3, "requests without a user agent, which no browser sends"},
	SearchCrawler:  {"search crawler", 2, "names itself as a search engine's crawler; anyone can send that name"},
	OtherBot:       {"other bot", 2, "calls itself a bot, a crawler or a spider, or has a URL in its agent"},
	OldBrowserKind: {"old browser", 2, "the agent of a browser from years ago: mostly scripts with a copied agent"},
	Refused: {"refused", 2, "addresses whose requests were mostly refused (403, 429 or nginx's 444) and that aren't" +
		" scanners: blocked or slowed down, which is what was asked for; all of them in one finding"},
}

func (k Kind) String() string { return Kinds[k].Name }

// The thresholds: from when something is a finding.
const (
	// A scanner: this many requests for attack paths (or for probe paths that got a 4xx), or this many different
	// paths with this share of its requests answered with a 4xx or without a route. The share is the one the
	// summary marks a possible scanner with.
	ScanAttacks = 3
	ScanPaths   = 15
	ScanShare   = summary.ScannerShare
	// Refused: who isn't a scanner and has this many requests refused (403, 429 or 444), more than half of its
	// requests, is one of the addresses of the one refused finding. The same number as the different paths of a
	// scanner, so that what used to look like one is in it.
	RefusedRequests = ScanPaths
	RefusedShare    = 0.5
	// Login attempts: this many POSTs to a login page, this share of them failed.
	LoginPosts = 10
	LoginShare = 0.7
	// Several addresses act together when this many of one network each do some of it: then the network is the
	// finding, with its addresses' numbers added up. A network is a /24 (a /48 for IPv6), or a wider range that's
	// theirs, up to a /16 (a /32): see ranger.
	Together = 3
	// Many agents: this many different ones from one address, with on average at most this many requests each.
	AgentCount     = 10
	AgentRequests  = 5
	LongRequests   = 3  // this many very long URLs from one client
	AddressHostMin = 10 // this many requests to one address as host
	// A small scanner is one with less than SmallScan (its misses plus three for each hit: what it scores by), and
	// nothing answered with a 2xx. When there are SmallScans or more, they're one finding together: a server on
	// the internet gets thousands, and each of them is the same one line that hides those that matter. Below
	// SmallScan a scanner scores 30 at most, 36 as a network.
	SmallScan  = 100
	SmallScans = 10
	// TogetherBonus is how much more a finding about a network scores than one about a single address.
	TogetherBonus = 1.2
	// ServedBonus is how many times a scanner scores when a host answered one of its attack paths with a 2xx (and
	// doesn't answer everything): it may have got what it was after, which is what most needs a look.
	ServedBonus = 3
	// Limit is how many findings are given at most, the highest scores, unless another number is asked for.
	Limit = 500
)

// Finding is one thing that stands out.
type Finding struct {
	Kind      Kind
	Who       string  // a client, a network, a crawler's name, a method or a host
	Country   string  // of a client, or of a network whose addresses share it; "" otherwise and without a database
	Reason    string  // in numbers
	Score     float64 // see score
	Requests  int     // how many requests it's about
	Addresses int     // from how many clients
	First     int64   // the first and last of those requests, Unix nanoseconds
	Last      int64
	Filter    string // the filter words that show the requests behind it; added to the filter they were found in
}

// score ranks a finding: the weight of its kind, times one more than the number of digits (the base-10 logarithm)
// of n, how much of it there is. What n counts differs per kind: for a scanner its misses plus three for each
// attack path, for login attempts the failed ones, for agents and odd requests the requests. So ten times as
// much adds one weight: a scanner (weight 10) with 99 misses scores 30, an AI crawler (4) with 100,000 requests
// 24. A finding about a network of addresses that act together scores a fifth more.
func score(kind Kind, n int, together bool) float64 {
	s := Kinds[kind].Weight * (1 + math.Log10(float64(max(n, 1))))
	if together {
		s *= TogetherBonus
	}
	return math.Round(s*10) / 10
}

// client is what one client did.
type client struct {
	id          uint32 // its text
	requests    uint32
	errors      uint32 // 4xx
	noRoute     uint32
	missed      uint32 // no route, or a 4xx that can say that a path isn't there: see missing
	notThere    uint32 // no route, 404 or 410: what isn't there
	refused     uint32 // 403, 429 or 444: what was refused
	attacks     uint32 // requests for attack paths, and for probe paths that missed: a first count, see actor.hits
	posts       uint32 // POSTs to a login page that's there
	failed      uint32 // of those
	long        uint32
	agentChange uint32 // how often its agent differed from its last one
	agentBits   uint64 // a bit for each agent it had, of 64: at least as many agents as bits
	lastAgent   uint32
	group       uint32 // the agent group of its last request
	crawler     bool   // it named itself as a crawler or a bot
	actor       uint32 // who its paths are counted for, counted from 1
	first, last int64
	pending     bool // its last request was a login that got a 200: failed, unless something else follows
	home        bool
	changing    bool // its different agents are counted
}

// agents is a group of requests by their agent: one crawler, one library, the old browsers.
type agents struct {
	kind        Kind
	name, word  string
	requests    int
	first, last int64
	clients     map[uint32]struct{}
	hosts       map[uint32]struct{}
	lastHost    uint32
}

// few is a count with the clients it came from, for what's rare.
type few struct {
	requests    int
	first, last int64
	clients     map[uint32]struct{}
}

func (f *few) add(r *logs.Request) {
	if f.requests == 0 {
		f.first, f.clients = r.Time(), map[uint32]struct{}{}
	}
	f.requests++
	f.last = r.Time()
	f.clients[r.Client] = struct{}{}
}

// actor is who scans or tries logins: one client, or the clients of a network that act together.
type actor struct {
	together    // its network, when it's one
	members     []*client
	paths       int    // different paths
	attackPaths int    // different ones of those that are hits
	agents      int    // different agents, for one client that changes them
	hits        int    // requests for attack paths, and for probe paths that missed and count: see hit
	refused     [3]int // its requests that got a 403, a 429 or a 444
	served      int    // requests for attack paths answered with a 2xx, by a host that doesn't answer everything
	days        int    // the days, of the clock here, that it was seen on
	dayEnd      int64  // the end of the last of those days
}

// answers is what a host answered to attack and probe paths: what software it has, and whether it answers
// everything.
type answers struct {
	attacks, served uint32 // requests for attack paths, and of those the ones answered with a 2xx
	has             uint32 // the programs of the probe paths it answered with a 2xx: see Software
}

// What says that a host answers every path with a 2xx, as a site that is one page of script does: then a 2xx says
// nothing about what it has. With fewer requests for attack paths than AnswersAttacks, a 2xx is taken as it is.
const (
	AnswersAttacks  = 4 // this many requests for attack paths, and half of them or more got a 2xx
	AnswersPrograms = 5 // or a 2xx for the probe paths of this many programs
)

// hostAnswers keeps answers by host.
type hostAnswers struct {
	table    *logs.Table
	by       map[uint32]*answers
	programs map[uint32]uint32 // of a path, by its text
}

func (h *hostAnswers) add(r *logs.Request, class uint8) {
	a := h.by[r.Host]
	if a == nil {
		a = &answers{}
		h.by[r.Host] = a
	}
	served := r.Status >= 200 && r.Status < 300
	switch {
	case class&pathAttack != 0:
		a.attacks++
		if served {
			a.served++
		}
	case served:
		a.has |= h.of(r.Path)
	}
}

// of gives the programs of a path's probe paths.
func (h *hostAnswers) of(path uint32) uint32 {
	p, ok := h.programs[path]
	if !ok {
		p = software(h.table.Text(path))
		h.programs[path] = p
	}
	return p
}

// everything reports whether a host answers every path with a 2xx, as far as can be told.
func (h *hostAnswers) everything(host uint32) bool {
	a := h.by[host]
	return a != nil && (a.attacks >= AnswersAttacks && 2*a.served >= a.attacks || bits.OnesCount32(a.has) >= AnswersPrograms)
}

// has reports whether a host has the software of a probe path: it answered a path of it with a 2xx, and it doesn't
// answer everything.
func (h *hostAnswers) has(host, path uint32) bool {
	a := h.by[host]
	return a != nil && a.has&h.of(path) != 0 && !h.everything(host)
}

// refusedStatuses are the answers that refuse a request: forbidden, too many, and nginx's closing without an answer.
var refusedStatuses = [3]uint16{403, 429, 444}

// refusal gives the place of a status in refusedStatuses, or -1.
func refusal(status uint16) int {
	switch status {
	case 403:
		return 0
	case 429:
		return 1
	case 444:
		return 2
	}
	return -1
}

// missing reports whether a 4xx can say that what was asked for isn't there, or isn't allowed. 401 and 407 ask to
// log in, 408 and 499 are a client that went away, and 429 one that has to slow down: none of them says that the
// path isn't there.
func missing(status uint16) bool {
	switch status {
	case 401, 407, 408, 429, 499:
		return false
	}
	return status >= 400 && status < 500
}

// Find looks for what stands out in requests of a log: view has their places, oldest first. isHome tells the home
// addresses, which are left out. The findings are ranked, the highest score first.
//
// Like the summary it counts per different text, and asks what a path or an agent is once for each different one.
// Different paths per client are only counted, in a second round, for the clients that may be scanners.
func Find(log *logs.Log, view []uint32, isHome func(string) bool) []Finding {
	found := findAll(log, view, isHome, nil)
	return found[:min(len(found), Limit)]
}

// FindKinds is Find for the kinds that a filter's kind: words leave in. all is how many findings there are of
// every kind, also when that's more than are given.
func FindKinds(log *logs.Log, view []uint32, isHome func(string) bool, chosen *filter.Filter) (found []Finding, all int) {
	return FindReporting(log, view, isHome, chosen, nil)
}

// FindReporting is FindKinds that tells report how far it is while it looks: at most every ProgressEvery, from
// the goroutine it's called in, and once more when it's done. A nil report is told nothing.
func FindReporting(log *logs.Log, view []uint32, isHome func(string) bool, chosen *filter.Filter,
	report func(Progress)) (found []Finding, all int) {
	found, counts := FindUpTo(log, view, isHome, chosen, Limit, report)
	return found, counts.All
}

// Counts is how many findings there are, whatever number of them is given.
type Counts struct {
	All    int // of every kind
	Chosen int // of the kinds that the filter's kind: words leave in; all of them without such words
}

// FindUpTo is FindReporting that gives at most limit findings, the highest scores; all of them with a limit of 0.
// The counts are of all there are, so that leaving some out is never silent.
func FindUpTo(log *logs.Log, view []uint32, isHome func(string) bool, chosen *filter.Filter, limit int,
	report func(Progress)) (found []Finding, counts Counts) {
	found, counts, _ = FindWatched(log, view, isHome, chosen, limit, report, nil)
	return found, counts
}

// FindWatched is FindUpTo that asks carryOn, every so many requests and between its rounds, whether to go on, as
// for a memory limit. When it says no, Find stops there: no findings, and ok is false. A nil carryOn is never
// asked. It's asked from the goroutine that Find is called in.
func FindWatched(log *logs.Log, view []uint32, isHome func(string) bool, chosen *filter.Filter, limit int,
	report func(Progress), carryOn func() bool) (found []Finding, counts Counts, ok bool) {
	p := newProgress(report, carryOn, len(view))
	defer func() {
		if r := recover(); r != nil {
			if _, is := r.(stopped); !is {
				panic(r)
			}
			found, counts, ok = nil, Counts{}, false
		}
	}()
	found = findAll(log, view, isHome, p)
	p.end()
	counts.All = len(found)
	if chosen != nil && chosen.HasKinds() {
		found = slices.DeleteFunc(found, func(f Finding) bool { return !chosen.Kind(f.Kind.String()) })
	}
	counts.Chosen = len(found)
	if limit > 0 {
		found = found[:min(len(found), limit)]
	}
	return found, counts, true
}

func init() {
	for _, kind := range Kinds[1:] {
		filter.Kinds = append(filter.Kinds, kind.Name)
	}
}

func findAll(log *logs.Log, view []uint32, isHome func(string) bool, p *progress) []Finding {
	if len(view) == 0 {
		return nil
	}
	table := log.Strings
	size := table.Len()
	index := make([]uint32, size) // a client's place in clients, counted from 1
	clients := make([]client, 0, 1024)
	paths := make([]uint8, size)     // what a path is
	groupOf := make([]uint32, size)  // an agent's group, counted from 2; 1 for none
	agentBit := make([]uint8, size)  // an agent's bit in agentBits, counted from 1; 0 when it isn't known yet
	methods := make([]uint8, size)   // 1 for a usual method, 2 for POST, 3 for an odd one
	hostKinds := make([]uint8, size) // 1 for a name, 2 for an address
	groups := []agents{{}, {}}       // the first two aren't groups
	byName := map[string]uint32{}    // a group by its kind and name
	odd := map[uint32]*few{}         // by method
	asHost := map[uint32]*few{}      // by host that's an address
	noRoute := few{}
	noRouteHosts := map[uint32]int{}
	hosts := &hostAnswers{table: table, by: map[uint32]*answers{}, programs: map[uint32]uint32{}}

	p.start(0)
	for i, at := range view {
		if i&(progressStep-1) == 0 {
			p.at(i)
		}
		r := log.At(int(at))
		ci := index[r.Client]
		if ci == 0 {
			clients = append(clients, client{id: r.Client, first: r.Time(), home: isHome(table.Text(r.Client))})
			ci = uint32(len(clients))
			index[r.Client] = ci
		}
		c := &clients[ci-1]
		if c.home {
			continue
		}
		c.requests++
		c.last = r.Time()

		path := paths[r.Path]
		if path == 0 {
			path = classify(table.Text(r.Path))
			paths[r.Path] = path
		}
		method := methods[log.Method(r)]
		if method == 0 {
			method = methodKind(table.Text(log.Method(r)))
			methods[log.Method(r)] = method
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
			hosts.add(r, path)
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
			bit := agentBit[r.Agent]
			if bit == 0 {
				// By its text, not its number: the numbers depend on the order the texts were first seen in, which
				// isn't the same each time a log is read.
				bit = uint8(textHash(table.Text(r.Agent))*0x9e3779b97f4a7c15>>58) + 1
				agentBit[r.Agent] = bit
			}
			c.agentBits |= 1 << (bit - 1)
		}
		g := groupOf[r.Agent]
		if g == 0 {
			g = 1
			if kind, name, word, ok := Recognise(table.Text(r.Agent)); ok {
				key := string(rune(kind)) + strings.ToLower(name)
				if g = byName[key]; g == 0 {
					groups = append(groups, agents{kind: kind, name: name, word: word, first: r.Time(),
						clients: map[uint32]struct{}{}, hosts: map[uint32]struct{}{}})
					g = uint32(len(groups) - 1)
					byName[key] = g
				}
			}
			groupOf[r.Agent] = g
		}
		if g > 1 {
			group := &groups[g]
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
		} else {
			c.group = g
		}

		if method == 3 {
			f := odd[log.Method(r)]
			if f == nil {
				f = &few{}
				odd[log.Method(r)] = f
			}
			f.add(r)
		}
		if r.NoRoute() {
			c.noRoute++
			noRoute.add(r)
			noRouteHosts[r.Host]++
		} else {
			host := hostKinds[r.Host]
			if host == 0 {
				host = 1
				if isAddress(table.Text(r.Host)) {
					host = 2
				}
				hostKinds[r.Host] = host
			}
			if host == 2 {
				f := asHost[r.Host]
				if f == nil {
					f = &few{}
					asHost[r.Host] = f
				}
				f.add(r)
			}
		}
	}

	var found []Finding
	country := func(members []*client) string {
		if !log.Countries() {
			return ""
		}
		code := log.CountryOf(members[0].id)
		for _, m := range members[1:] {
			if log.CountryOf(m.id) != code {
				return ""
			}
		}
		return table.Text(code)
	}

	// Who may be a scanner, or try logins: clients, or the clients of a network that each do some of it.
	scans := func(c *client) bool {
		return c.attacks > 0 || c.missed >= 3 && float64(c.missed) >= ScanShare*float64(c.requests) ||
			c.refused >= 3 && float64(c.refused) > RefusedShare*float64(c.requests)
	}
	tries := func(c *client) bool { return c.posts > 0 && c.failed > 0 }
	var scanning, trying []uint32
	for i := range clients {
		c := &clients[i]
		if c.pending {
			c.failed++
			c.pending = false
		}
		if c.home {
			continue
		}
		if scans(c) {
			scanning = append(scanning, uint32(i))
		}
		if tries(c) {
			trying = append(trying, uint32(i))
		}
	}
	ranges := &ranger{table: table, clients: clients}
	acting := func(doing []uint32) (actors []*actor) {
		for _, t := range ranges.group(doing) {
			a := &actor{together: t}
			for _, m := range t.members {
				a.members = append(a.members, &clients[m])
			}
			actors = append(actors, a)
		}
		return actors
	}
	actors, logins := acting(scanning), acting(trying)
	// The different paths of those that have enough requests to be a scanner, and the different agents of the
	// clients that change theirs a lot: a second round over the requests, for these clients only.
	sum := func(a *actor, of func(*client) uint32) (n int) {
		for _, c := range a.members {
			n += int(of(c))
		}
		return n
	}
	requests := func(c *client) uint32 { return c.requests }
	missed := func(c *client) uint32 { return c.missed }
	notThere := func(c *client) uint32 { return c.notThere }
	refused := func(c *client) uint32 { return c.refused }
	attacks := func(c *client) uint32 { return c.attacks }
	var counted []*actor
	for _, a := range actors {
		if sum(a, attacks) >= ScanAttacks || sum(a, missed) >= ScanPaths || sum(a, refused) >= RefusedRequests {
			counted = append(counted, a)
			for _, c := range a.members {
				c.actor = uint32(len(counted))
			}
		}
	}
	var changing []*actor
	for i := range clients {
		// Its agents are counted when it can have enough of them: it has at most as many as it changed agent,
		// and at least as many as it has bits. A few fewer bits will do, as two agents can share one.
		if c := &clients[i]; !c.home && c.agentChange >= AgentCount && c.requests <= AgentRequests*c.agentChange &&
			bits.OnesCount64(c.agentBits) >= AgentCount*6/10 {
			changing = append(changing, &actor{members: []*client{c}})
			c.changing = true
		}
	}
	if len(counted) > 0 || len(changing) > 0 {
		// Each pair of who and what once: the pairs are sorted, which is quicker than keeping a set of them.
		var pairs, hitPairs, agentPairs []uint64
		p.start(1)
		for i, at := range view {
			if i&(progressStep-1) == 0 {
				p.at(i)
			}
			r := log.At(int(at))
			c := &clients[index[r.Client]-1]
			if c.actor != 0 {
				pair := uint64(c.actor)<<32 | uint64(r.Path)
				pairs = append(pairs, pair)
				a := counted[c.actor-1]
				if t := r.Time(); t >= a.dayEnd {
					a.days++
					y, m, d := time.Unix(0, t).Date()
					a.dayEnd = time.Date(y, m, d+1, 0, 0, 0, 0, time.Local).UnixNano()
				}
				if class := paths[r.Path]; class&(pathAttack|pathProbe) != 0 && hit(r, class, c, hosts) {
					a.hits++
					hitPairs = append(hitPairs, pair)
					if class&pathAttack != 0 && r.Status >= 200 && r.Status < 300 && !r.NoRoute() &&
						!hosts.everything(r.Host) {
						a.served++
					}
				}
				if i := refusal(r.Status); i >= 0 {
					a.refused[i]++
				}
			}
			if c.changing {
				agentPairs = append(agentPairs, uint64(index[r.Client])<<32|uint64(r.Agent))
			}
		}
		slices.Sort(pairs)
		for i, pair := range pairs {
			if i == 0 || pair != pairs[i-1] {
				counted[pair>>32-1].paths++
			}
		}
		slices.Sort(hitPairs)
		for i, pair := range hitPairs {
			if i == 0 || pair != hitPairs[i-1] {
				counted[pair>>32-1].attackPaths++
			}
		}
		byClient := map[uint32]*actor{}
		for _, a := range changing {
			byClient[index[a.members[0].id]] = a
		}
		slices.Sort(agentPairs)
		for i, pair := range agentPairs {
			if i == 0 || pair != agentPairs[i-1] {
				byClient[uint32(pair>>32)].agents++
			}
		}
	}

	who := func(a *actor) (name, word string) {
		name = a.name
		if name == "" {
			name = table.Text(a.members[0].id)
		}
		return name, summary.Term("client", name)
	}
	span := func(a *actor) (first, last int64) {
		first, last = a.members[0].first, a.members[0].last
		for _, c := range a.members[1:] {
			first, last = min(first, c.first), max(last, c.last)
		}
		return first, last
	}
	together := func(a *actor) string { return a.acting() }
	var small []Finding // the small scanners
	smallest := 0       // the most of those: what the one line for them scores
	var refusals struct {
		addresses, requests int
		refused             [3]int
		first, last         int64
	}
	for _, a := range counted {
		hits, misses, all := a.hits, sum(a, missed), sum(a, requests)
		if hits < ScanAttacks && (a.paths < ScanPaths || float64(sum(a, notThere)) < ScanShare*float64(all)) {
			// Not a scanner. Mostly refused, it's one of the addresses of the refused finding.
			if n := sum(a, refused); n >= RefusedRequests && float64(n) > RefusedShare*float64(all) {
				first, last := span(a)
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
		first, last := span(a)
		name, word := who(a)
		reason := fmt.Sprintf("%s%s, %s × 4xx", together(a), plural(a.paths, "path"),
			comma(sum(a, func(c *client) uint32 { return c.errors })))
		if n := sum(a, func(c *client) uint32 { return c.noRoute }); n > 0 {
			reason += fmt.Sprintf(", %s × no route", comma(n))
		}
		if a.attackPaths > 0 {
			reason += ", " + plural(a.attackPaths, "attack path")
		}
		s := score(Scanner, misses+3*hits, a.name != "")
		if a.served > 0 {
			reason += fmt.Sprintf(", %s answered with a 2xx", comma(a.served))
			s = math.Round(s*ServedBonus*10) / 10
		}
		f := Finding{
			Kind: Scanner, Who: name, Country: country(a.members), Reason: reason + ", " + when(first, last, a.days),
			Score: s, Requests: all, Addresses: len(a.members),
			First: first, Last: last, Filter: word,
		}
		if a.served == 0 && misses+3*hits < SmallScan {
			small = append(small, f)
			smallest = max(smallest, misses+3*hits)
		} else {
			found = append(found, f)
		}
	}
	if len(small) < SmallScans {
		found = append(found, small...)
	} else {
		// One line for all of them.
		f := Finding{Kind: Scanner, Score: score(Scanner, smallest, false), First: small[0].First, Last: small[0].Last}
		for _, s := range small {
			f.Requests += s.Requests
			f.Addresses += s.Addresses
			f.First, f.Last = min(f.First, s.First), max(f.Last, s.Last)
		}
		f.Who = plural(f.Addresses, "address")
		f.Reason = fmt.Sprintf("small scans, nothing answered with a 2xx: %s, %s", plural(len(small), "scanner"),
			plural(f.Requests, "request"))
		found = append(found, f)
	}
	if refusals.addresses > 0 {
		n, counts := 0, ""
		for i, status := range refusals.refused {
			n += status
			if status > 0 {
				counts += fmt.Sprintf(", %d × %s", refusedStatuses[i], comma(status))
			}
		}
		found = append(found, Finding{
			Kind: Refused, Who: plural(refusals.addresses, "address"),
			Reason: fmt.Sprintf("%s, %s of them refused (%s)", plural(refusals.requests, "request"), comma(n), counts[2:]),
			Score:  score(Refused, n, false), Requests: refusals.requests, Addresses: refusals.addresses,
			First: refusals.first, Last: refusals.last, Filter: "status:403,429,444",
		})
	}
	for _, a := range logins {
		posts, failed := sum(a, func(c *client) uint32 { return c.posts }), sum(a, func(c *client) uint32 { return c.failed })
		if posts < LoginPosts || float64(failed) < LoginShare*float64(posts) {
			continue
		}
		first, last := span(a)
		name, word := who(a)
		found = append(found, Finding{
			Kind: Logins, Who: name, Country: country(a.members),
			Reason: fmt.Sprintf("%s%s to a login page, %s failed, in %s", together(a), plural(posts, "POST"), comma(failed),
				Took(last-first)),
			Score: score(Logins, failed, a.name != ""), Requests: posts, Addresses: len(a.members),
			First: first, Last: last, Filter: filter.Add(word, "method:POST"),
		})
	}
	for _, a := range changing {
		c := a.members[0]
		if a.agents < AgentCount || int(c.requests) > AgentRequests*a.agents {
			continue
		}
		name, word := who(a)
		found = append(found, Finding{
			Kind: ManyAgents, Who: name, Country: country(a.members),
			Reason: fmt.Sprintf("%s different agents in %s, in %s", comma(a.agents), plural(int(c.requests), "request"),
				Took(c.last-c.first)),
			Score: score(ManyAgents, a.agents, false), Requests: int(c.requests), Addresses: 1, First: c.first,
			Last: c.last, Filter: word,
		})
	}
	for i := range clients {
		c := &clients[i]
		if c.long < LongRequests || c.home {
			continue
		}
		name, word := who(&actor{members: []*client{c}})
		found = append(found, Finding{
			Kind: LongURLs, Who: name, Country: country([]*client{c}),
			Reason: fmt.Sprintf("%s URLs of more than %s characters, in %s", comma(int(c.long)), comma(LongPath),
				plural(int(c.requests), "request")),
			Score: score(LongURLs, int(c.long), false), Requests: int(c.long), Addresses: 1, First: c.first, Last: c.last,
			Filter: word,
		})
	}

	// The agents: one finding for each crawler, library and tool, over all its addresses.
	for i := range groups[2:] {
		g := &groups[i+2]
		reason := fmt.Sprintf("%s from %s, to %s", plural(g.requests, "request"), plural(len(g.clients), "address"),
			plural(len(g.hosts), "host"))
		found = append(found, Finding{
			Kind: g.kind, Who: g.name, Reason: reason, Score: score(g.kind, g.requests, false), Requests: g.requests,
			Addresses: len(g.clients), First: g.first, Last: g.last, Filter: filter.Quote("ua:" + g.word),
		})
	}

	// Odd requests.
	for id, f := range odd {
		method := table.Text(id)
		found = append(found, Finding{
			Kind: OddMethod, Who: method,
			Reason: fmt.Sprintf("%s from %s", plural(f.requests, "request"), plural(len(f.clients), "address")),
			Score:  score(OddMethod, f.requests, false), Requests: f.requests, Addresses: len(f.clients), First: f.first,
			Last: f.last, Filter: filter.Quote("method:" + summary.Literal(method)),
		})
	}
	if noRoute.requests > 0 {
		most, n := uint32(0), 0
		for host, count := range noRouteHosts {
			if count > n || count == n && table.Text(host) < table.Text(most) {
				most, n = host, count
			}
		}
		reason := fmt.Sprintf("%s from %s, for %s", plural(noRoute.requests, "request"),
			plural(len(noRoute.clients), "address"), plural(len(noRouteHosts), "name"))
		if len(noRouteHosts) > 1 {
			reason += fmt.Sprintf(", most for %s", orDash(table.Text(most)))
		}
		found = append(found, Finding{
			Kind: UnknownHost, Who: orDash(table.Text(most)), Reason: reason,
			Score: score(UnknownHost, noRoute.requests, false), Requests: noRoute.requests,
			Addresses: len(noRoute.clients), First: noRoute.first, Last: noRoute.last, Filter: "route:none",
		})
	}
	for id, f := range asHost {
		if f.requests < AddressHostMin {
			continue
		}
		host := table.Text(id)
		found = append(found, Finding{
			Kind: AddressHost, Who: host,
			Reason: fmt.Sprintf("%s from %s", plural(f.requests, "request"), plural(len(f.clients), "address")),
			Score:  score(AddressHost, f.requests, false), Requests: f.requests, Addresses: len(f.clients), First: f.first,
			Last: f.last, Filter: summary.Term("host", host),
		})
	}

	// What takes knowing what's usual: scrapers, bursts, and hosts that are overloaded or quiet.
	found = append(found, baselines(log, view, index, clients, paths, methods, ranges, country, p)...)

	slices.SortFunc(found, func(a, b Finding) int {
		return cmp.Or(cmp.Compare(b.Score, a.Score), cmp.Compare(b.Requests, a.Requests), cmp.Compare(a.Kind, b.Kind),
			cmp.Compare(a.Who, b.Who))
	})
	return found
}

// hit reports whether a request for an attack or a probe path counts for a scanner. An attack path always does,
// whatever the answer. A probe path does when it missed (see missing), but not on a host that has that software,
// and not when the client names itself as a crawler: a crawler follows old links to plugins that are gone.
func hit(r *logs.Request, class uint8, c *client, hosts *hostAnswers) bool {
	if class&pathAttack != 0 {
		return true
	}
	if !r.NoRoute() && !missing(r.Status) || c.crawler {
		return false
	}
	// A client that's mostly refused is refused its probe paths as well: that's no answer about them.
	if refusal(r.Status) >= 0 && float64(c.refused) > RefusedShare*float64(c.requests) {
		return false
	}
	return r.NoRoute() || !hosts.has(r.Host, r.Path)
}

// methodKind is 2 for POST, 1 for the other methods that sites use, and 3 for the rest.
func methodKind(method string) uint8 {
	switch strings.ToUpper(method) {
	case "POST":
		return 2
	case "GET", "HEAD", "PUT", "PATCH", "DELETE", "OPTIONS", "":
		return 1
	}
	return 3
}

// isAddress reports whether a host is an address, with or without a port.
func isAddress(host string) bool {
	if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return true
	}
	if address, err := netip.ParseAddrPort(host); err == nil {
		return address.IsValid()
	}
	return false
}

// when writes when something was: in how long, for one visit, and on how many days when it took a day or more.
// Two visits six days apart are on 2 days, not in 6 days.
func when(first, last int64, days int) string {
	if time.Duration(last-first) < 24*time.Hour || days < 2 {
		return "in " + Took(last-first)
	}
	return fmt.Sprintf("on %d days", days)
}

// Took writes how long something took, in one unit: 40 s, 4 min, 3 h, 2 days.
func Took(nanoseconds int64) string {
	d := time.Duration(nanoseconds)
	switch {
	case d < time.Second:
		return "under a second"
	case d < 2*time.Minute:
		return fmt.Sprintf("%d s", int(d.Seconds()))
	case d < 2*time.Hour:
		return fmt.Sprintf("%d min", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h", int(d.Hours()))
	}
	return fmt.Sprintf("%d days", int(d.Hours()/24))
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	if strings.HasSuffix(what, "ss") {
		return comma(n) + " " + what + "es"
	}
	return comma(n) + " " + what + "s"
}

func comma(n int) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// textHash is FNV-1a of a text: the same in each run.
func textHash(text string) uint64 {
	h := uint64(14695981039346656037)
	for i := 0; i < len(text); i++ {
		h = (h ^ uint64(text[i])) * 1099511628211
	}
	return h
}
