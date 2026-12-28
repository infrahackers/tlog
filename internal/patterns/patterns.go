// Package patterns looks for traffic that stands out in a set of requests: scanners, crawlers, login attempts and
// odd requests. Each thing it finds is a Finding: who, why in numbers, and the filter that shows the requests
// behind it.
//
// These are rules of thumb on what the log holds, not proof: a finding says what a client did, and is worth a
// look. What the rules are and where they're wrong is with each Kind.
package patterns

import (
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
	LinkPreview
	Monitor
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
		" have (wp-login.php and such that got a 4xx), or for many different paths that nearly all aren't there, or" +
		" that are thousands of 404s; with an ASN database also a provider whose addresses each scan in the same hour"},
	Logins: {"login attempts", 9, "many POSTs to a login page that failed: a 401, 403 or 429, or a 200 that the" +
		" client didn't follow up with any other request"},
	Overload: {"overload", 8, "a host with far more requests in an hour than it usually has in that hour, or far more" +
		" 5xx or slow answers; usual is the same hour on the other days, or its median hour when fewer than two" +
		" such days are loaded"},
	Scraper: {"scraper", 7, "reads many different pages at a steady pace, without the style sheets, scripts and" +
		" pictures a browser loads with them and mostly without a referrer; crawlers that name themselves are left" +
		" to their own kind"},
	Burst: {"burst", 6, "a client, or the addresses of a network together, with far more requests in one minute" +
		" than in its other minutes, or than other clients ever have; addresses of a network with a burst each," +
		" within minutes, are one; so are tens of a network's addresses in one minute, and with an ASN database a" +
		" provider's addresses with a burst each in the same hour; and a network's bursts within a day"},
	Quiet: {"quiet", 6, "a host that's usually busy in an hour and got next to nothing: it may be down, or" +
		" unreachable"},
	ScanTool: {"scan tool", 8, "the agent is that of a program made to look for weak spots"},
	ManyAgents: {"many agents", 5, "one address with many different agents in one hour, its busiest, and few" +
		" requests with each: an agent that's made up anew each time; a large office or a proxy can look the same"},
	OddMethod:   {"odd method", 5, "a method that sites rarely use, such as CONNECT, PROPFIND or TRACE"},
	LongURLs:    {"long URLs", 5, "URLs of more than 1,024 characters: often an attempt to overflow or to inject"},
	UnknownHost: {"unknown host", 4, "requests that matched no route: a bare address or a name that isn't served here"},
	AddressHost: {"address as host", 3, "requests to the server's address in place of a site's name, as scanners" +
		" that go by address do"},
	AICrawler:  {"AI crawler", 4, "names itself as a crawler or fetcher of an AI service; anyone can send that name"},
	SEOCrawler: {"SEO crawler", 3, "names itself as a crawler of a service that maps links and ranks sites"},
	Script: {"script", 3, "the agent of a library or a command-line tool: a script, honest (a health check, an API" +
		" client) or not"},
	NoAgentKind:   {"no agent", 3, "requests without a user agent, which no browser sends"},
	SearchCrawler: {"search crawler", 2, "names itself as a search engine's crawler; anyone can send that name"},
	OtherBot:      {"other bot", 2, "calls itself a bot, a crawler or a spider, or has a URL in its agent"},
	LinkPreview: {"link preview", 2, "names itself as the fetcher of a chat app or a social network that shows a" +
		" preview of a link that was shared; a link shared widely brings them in bursts"},
	Monitor: {"monitor", 1, "names itself as an uptime or synthetic monitoring service that checks that a site" +
		" answers: mostly one that the site's owner set up"},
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
	// Or this many requests that weren't there (404, 410 or no route), on ScanPaths different paths that weren't,
	// whatever their share: a scanner that also asks for pages that are there can have thousands of 404s on
	// hundreds of paths and stay under ScanShare. Refused requests (403, 429, 444) don't count, as the share
	// doesn't count them either: being refused says nothing about the path, and those clients are the refused
	// finding's. ScanPaths of them so that one missing asset, asked for with each page, isn't a scanner.
	ScanErrors = 1000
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
	// TogetherAttacks is how many it takes when each of them asks for attack paths (see actor.hits): two
	// addresses of a network with tens of attack paths each are one scanner, not two that happen to be neighbours.
	// Visitors don't ask for those, so two is enough there; for the rest it stays Together.
	TogetherAttacks = 2
	// Many agents: this many different ones from one address in an hour (its busiest: the hour with the most),
	// with on average at most this many requests each in it. Agents that are made up anew come by the tens in
	// seconds to minutes; a proxy's, a link preview's or a carrier's address has as many over days.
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
	// SmallScansName is what kind: calls the small scanners, and the one line for them: kind:small-scans shows
	// them a line each, so that each can be looked at, and -kind:small-scans leaves them out. It's no kind of its
	// own: they're scanners, and kind:scanner shows them too, in the one line.
	SmallScansName = "small scans"
	SmallScansWord = "kind:small-scans"
	// A small bot is an other bot with fewer than SmallBot requests. When there are SmallScans or more, they're one
	// finding together, as the small scans are: a busy server gets a long tail of hundreds of bots with a few to a
	// few hundred requests each, of which each is a line that says next to nothing. Below SmallBot an other bot
	// scores under 6; with 100 and more it's seen a lot, and stays a line of its own. kind:small-bots shows them a
	// line each, and -kind:small-bots leaves them out; they're other bots, and kind:other-bot shows them too, in
	// the one line.
	SmallBot      = 100
	SmallBotsName = "small bots"
	SmallBotsWord = "kind:small-bots"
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
	Provider  string  // the same for its provider, as "AS64496 Example Networks"; "" without an ASN database
	Reason    string  // in numbers
	Score     float64 // see score
	Requests  int     // how many requests it's about
	Addresses int     // from how many clients
	First     int64   // the first and last of those requests, Unix nanoseconds
	Last      int64
	Filter    string // the filter words that show the requests behind it; added to the filter they were found in
	// Small is a small scanner, or the one line for many of them: what kind:small-scans asks for. The one line's
	// Filter is that word, as no filter can name thousands of addresses. SmallBot is the same for the small bots
	// (kind:small-bots).
	Small, SmallBot bool
	Many            int // for the one line of many small ones: how many it has

	size        int                 // what a scanner scores by: its misses plus three for each hit
	served      int                 // a scanner's attack paths that were answered with a 2xx
	attackPaths int                 // a scanner's different attack paths
	campaign    bool                // about a provider's campaign: see campaigns
	clients     map[uint32]struct{} // an other bot's, for the one line of the small bots; nil once it's folded
	agents      map[uint32]int      // a burst's requests by the group of their agent, for its why; nil once it's found
	src         *source             // whose requests it's about, for --measure; nil otherwise
}

// Why is the reason, with the provider after it when there's one: where it comes from helps to judge it.
func (f *Finding) Why() string {
	if f.Provider == "" {
		return f.Reason
	}
	return f.Reason + " · " + f.Provider
}

// Names are the names that kind: words can choose a finding by: its kind's, and for a small scanner that of the
// small scans too.
func (f *Finding) Names() []string {
	if f.Small {
		return []string{f.Kind.String(), SmallScansName}
	}
	if f.SmallBot {
		return []string{f.Kind.String(), SmallBotsName}
	}
	return []string{f.Kind.String()}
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
	window      uint32 // its place in secondRound.windows, from 1, when its different agents are counted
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
	paths       int          // different paths
	missPaths   int          // different ones of those that weren't there: no route, 404 or 410
	attackPaths int          // different ones of those that are hits
	agents      int          // different agents in its busiest hour, for one client that changes them
	agentHour   *agentWindow // where its agents are counted, for one client that changes them
	hits        int          // requests for attack paths, and for probe paths that missed and count: see hit
	refused     [3]int       // its requests that got a 403, a 429 or a 444
	served      int          // requests for attack paths answered with a 2xx, by a host that doesn't answer everything
	days        int          // the days, of the clock here, that it was seen on
	dayEnd      int64        // the end of the last of those days
	measured    bool         // only measured, for --measure: see suspects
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
	found, _ := findAll(log, view, isHome, nil, unfolding{})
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
//
// Many small scanners are one finding, unless the filter asks for the small scans by name and not for all
// scanners (kind:small-scans, not kind:scanner): then they're a finding each, whose filter shows its requests. The
// same for the small bots (kind:small-bots, not kind:other-bot).
func FindWatched(log *logs.Log, view []uint32, isHome func(string) bool, chosen *filter.Filter, limit int,
	report func(Progress), carryOn func() bool) (found []Finding, counts Counts, ok bool) {
	p := newProgress(report, carryOn, len(view))
	unfold := unfolding{
		scans: chosen != nil && chosen.Asks(SmallScansName) && !chosen.Asks(Scanner.String()),
		bots:  chosen != nil && chosen.Asks(SmallBotsName) && !chosen.Asks(OtherBot.String()),
	}
	if found, ok = findAll(log, view, isHome, p, unfold); !ok {
		return nil, Counts{}, false
	}
	p.end()
	counts.All = len(found)
	if chosen != nil && chosen.HasKinds() {
		found = slices.DeleteFunc(found, func(f Finding) bool { return !chosen.Kind(f.Names()...) })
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
	filter.Kinds = append(filter.Kinds, SmallScansName, SmallBotsName)
}

// hit reports whether a request for an attack or a probe path counts for a scanner. An attack path always does,
// whatever the answer. A probe path does when it missed (see missing), but not on a host that has that software,
// and not when the client names itself as a crawler: a crawler follows old links to plugins that are gone.
func hit(r *logs.Request, class uint8, c *client, hosts *hostAnswers, lim *limits) bool {
	if class&pathAttack != 0 {
		return true
	}
	if !r.NoRoute() && !missing(r.Status) || c.crawler {
		return false
	}
	// A client that's mostly refused is refused its probe paths as well: that's no answer about them.
	if refusal(r.Status) >= 0 && float64(c.refused) > lim.refusedShare*float64(c.requests) {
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

// textHash is FNV-1a of a text: the same in each run.
func textHash(text string) uint64 {
	h := uint64(14695981039346656037)
	for i := 0; i < len(text); i++ {
		h = (h ^ uint64(text[i])) * 1099511628211
	}
	return h
}

// tookLong is Took with the minutes after the hours, from 2 h to 2 days: 3 h 10 min. A campaign that went on for
// hours is told more exactly than in hours.
func tookLong(nanoseconds int64) string {
	d := time.Duration(nanoseconds)
	if d < 2*time.Hour || d >= 48*time.Hour {
		return Took(nanoseconds)
	}
	h, m := int(d.Hours()), int(d.Minutes())%60
	if m == 0 {
		return fmt.Sprintf("%d h", h)
	}
	return fmt.Sprintf("%d h %d min", h, m)
}
