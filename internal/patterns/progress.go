package patterns

import "time"

// Progress tells how far looking for patterns is.
type Progress struct {
	Done, Total int    // steps of work; Done never goes back, and ends at Total
	Pass        string // what is looked at now
}

// ProgressEvery is how often at most a round tells how far it is.
const ProgressEvery = 100 * time.Millisecond

var progressEvery = ProgressEvery // the tests have none

// The rounds over the requests, with how much work a request is in each, so that the bar moves evenly: measured
// on logs of 1 and 3 million requests, where the first round took 47 to 64 % of the time, the second 14 to 24 %
// and the third 12 to 39 %. A round that isn't needed is skipped, which the bar jumps over.
var passes = [...]struct {
	name   string
	weight int
}{
	{"clients and agents", 10},
	{"paths of scanners", 3},
	{"rates of hosts and clients", 5},
	{"pages of scrapers", 2},
}

// progressStep is how many requests go by between two looks at the clock.
const progressStep = 1 << 14

// progress tells a callback how far a round of Find is, and asks carryOn whether to go on. A nil one tells and
// asks nothing.
type progress struct {
	report      func(Progress)
	carryOn     func() bool
	requests    int
	base, total int
	weight      int
	pass        string
	done        int
	last        time.Time
	stopped     bool // carryOn said not to go on
}

func newProgress(report func(Progress), carryOn func() bool, requests int) *progress {
	if report == nil && carryOn == nil {
		return nil
	}
	if report == nil {
		report = func(Progress) {}
	}
	p := &progress{report: report, carryOn: carryOn, requests: requests, last: time.Now()}
	for _, pass := range passes {
		p.total += pass.weight * requests
	}
	return p
}

// start begins a round over the requests; false when it's not to be gone on with (see at).
func (p *progress) start(pass int) bool {
	if p == nil {
		return true
	}
	p.base = 0
	for _, before := range passes[:pass] {
		p.base += before.weight * p.requests
	}
	p.weight, p.pass = passes[pass].weight, passes[pass].name
	return p.at(0)
}

// at is called every progressStep requests of a round, with how many it has done. It's false when carryOn says
// not to go on, and from then on: the round stops there, and so does Find.
func (p *progress) at(requests int) bool {
	if p == nil {
		return true
	}
	if p.stopped || p.carryOn != nil && !p.carryOn() {
		p.stopped = true
		return false
	}
	p.done = max(p.done, p.base+p.weight*requests)
	if now := time.Now(); now.Sub(p.last) >= progressEvery {
		p.last = now
		p.report(Progress{Done: p.done, Total: p.total, Pass: p.pass})
	}
	return true
}

// halted reports whether at said not to go on.
func (p *progress) halted() bool { return p != nil && p.stopped }

// end tells that all is done.
func (p *progress) end() {
	if p != nil {
		p.done = p.total
		p.report(Progress{Done: p.total, Total: p.total, Pass: p.pass})
	}
}
