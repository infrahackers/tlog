package ui

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/infrahackers/tlog/internal/logs"
	"github.com/infrahackers/tlog/internal/memory"
)

// The memory limit: when tlog as a whole would take, or takes, more memory than the limit, it doesn't read on
// without asking. Before reading that's told from the sizes of the files, while reading from what the process
// has.

// These are how the limit is kept; the tests have their own.
var (
	heapUsed   = memory.Used
	applyLimit = memory.Limit.Apply
	liftLimit  = memory.Lift
)

// answer is what was chosen when asked about the memory.
type answer int

const (
	answerRead answer = iota // read it all, without a limit for this once
	answerStop               // keep what's read so far
)

// askMsg asks whether to read what takes more memory than the limit, or to go on with what comes after.
type askMsg struct {
	load   int
	during bool   // while reading or after it, not before
	what   string // what comes after reading: "looking for patterns", "grouping by path"; "" for reading
	text   string
	reply  chan answer
}

// guard watches the memory of one round of reading, and of what's done with the log it read after: looking for
// patterns and Group by. free is set once it was agreed to go past the limit, for this log.
type guard struct {
	limit memory.Limit
	load  int
	ch    chan tea.Msg // of the reading
	ctx   context.Context
	free  atomic.Bool
	// asking is held while a question is put: what's done after reading can ask from more than one goroutine.
	asking sync.Mutex
	// noQuery is set when the paths are read without their query strings.
	noQuery bool
}

// ask puts the question, through ch, to whoever is at the keys, and waits for the answer; ok is false when
// reading was stopped meanwhile, or another round started. When it was agreed to go past the limit while the
// question waited for another, it isn't asked.
func (g *guard) ask(ch chan<- tea.Msg, during bool, what, text string) (answer, bool) {
	g.asking.Lock()
	defer g.asking.Unlock()
	if g.free.Load() {
		return answerRead, true
	}
	reply := make(chan answer, 1)
	select {
	case ch <- askMsg{g.load, during, what, text, reply}:
	case <-g.ctx.Done():
		return 0, false
	}
	select {
	case a := <-reply:
		if a == answerRead {
			g.free.Store(true)
			liftLimit()
		}
		return a, true
	case <-g.ctx.Done():
		return 0, false
	}
}

// before asks, when reading the inputs would take more than the limit, whether to read them; false for no. What
// the cache has of them is counted by its requests.
func (g *guard) before(inputs []logs.Input, since int64, cache *logs.Cache) bool {
	text := g.limit.Needs(inputs, since, cache, g.noQuery, false)
	if text == "" {
		return true
	}
	a, ok := g.ask(g.ch, false, "", text)
	return ok && a == answerRead
}

// over and stop are for logs.Read: whether more is in use than may be, and what to do then.
func (g *guard) over() bool { return !g.free.Load() && g.limit.Over(heapUsed()) }

func (g *guard) stop(p logs.Progress) logs.Decision {
	if a, ok := g.ask(g.ch, true, "", memory.PastWhileReading(heapUsed(), g.limit, p)); ok && a == answerStop {
		return logs.Stop
	}
	return logs.GoOn
}

// after is for what's done with the log after reading it, what ("looking for patterns", "grouping by path"): it
// gives the carryOn of patterns.FindWatched and summary.GroupWatched. Past the limit that asks through ch, as
// reading does, whether to go on; once it was agreed to go past the limit for this log, it doesn't ask again.
// Without a guard or a limit it's nil, which isn't asked.
func (g *guard) after(ch chan<- tea.Msg, what string) func() bool {
	if g == nil || g.limit.Bytes <= 0 {
		return nil
	}
	return func() bool {
		if g.free.Load() || !g.limit.Over(heapUsed()) {
			return true
		}
		text := memory.PastAfter(heapUsed(), g.limit, strings.ToUpper(what[:1])+what[1:])
		a, ok := g.ask(ch, true, what, text)
		return ok && a == answerRead
	}
}

// askKey handles a key while the memory is asked about.
func (m *Model) askKey(k string) tea.Cmd {
	ask := m.ask
	again := func(rangeName string) tea.Cmd {
		// Only the last day or week: the time range says so, and the older files aren't read.
		for i, r := range Ranges {
			if r.Since == rangeName {
				m.rangeIndex = i
			}
		}
		m.ask = nil
		return m.load()
	}
	switch {
	case k == "q":
		return tea.Quit
	case !ask.during && k == "enter", ask.during && k == "c":
		ask.reply <- answerRead
		if ask.what != "" {
			m.unlimited = true // for this log, as when it was agreed while reading
		}
	case !ask.during && k == "2":
		return again("24h")
	case !ask.during && k == "7":
		return again("7d")
	case ask.during && k == "s":
		ask.reply <- answerStop
	default:
		return nil
	}
	m.ask = nil
	m.status = "reading…"
	if ask.what != "" {
		m.status = "" // the tab says how far it is
	}
	return nil
}

// askView is the question, in the place of the lists.
func (m *Model) askView() []string {
	width := max(min(m.width-4, 96), 20)
	lines := []string{"", bold.Render("  Memory")}
	for _, line := range wrap(m.ask.text, width) {
		lines = append(lines, "  "+line)
	}
	lines = append(lines, "")
	choices := [][2]string{{"enter", "read them anyway"}, {"2", "only the last 24 hours"}, {"7", "only the last 7 days"}, {"q", "quit"}}
	switch {
	case m.ask.what != "":
		choices = [][2]string{{"c", "continue, without a limit for this log"},
			{"s", "stop " + m.ask.what + ", and show nothing of it"}, {"q", "quit"}}
	case m.ask.during:
		choices = [][2]string{{"c", "continue, without a limit for this once"},
			{"s", "stop reading, and show what is read so far"}, {"q", "quit"}}
	}
	for _, c := range choices {
		lines = append(lines, "  "+keyName.Render(fmt.Sprintf("%-6s", c[0]))+c[1])
	}
	lines = append(lines, "")
	for _, line := range wrap("A higher limit: tlog --max-memory 2G (0 for none), or TLOG_MAX_MEMORY.", width) {
		lines = append(lines, muted.Render("  "+line))
	}
	return lines
}

// askKeys are the keys of the question, for the keys line.
func (m *Model) askKeys() [][2]string {
	switch {
	case m.ask.what != "":
		return [][2]string{{"c", "Continue"}, {"s", "Stop"}, {"q", "Quit"}}
	case m.ask.during:
		return [][2]string{{"c", "Continue"}, {"s", "Stop and show"}, {"q", "Quit"}}
	}
	return [][2]string{{"enter", "Read anyway"}, {"2", "Last 24 h"}, {"7", "Last 7 days"}, {"q", "Quit"}}
}

// MemoryEvery is how often the top bar's memory is looked at again when nothing else happens, and MemoryNear
// is the share of the limit from which it's shown as a warning.
const (
	MemoryEvery = 5 * time.Second
	MemoryNear  = 0.8
)

type memoryMsg struct{}

// measure looks at how much memory tlog takes, for the top bar: the figure that the limit is about.
func (m *Model) measure() { m.used = heapUsed() }

// memoryTick has the memory looked at again in a while; not in the tests, which have no timers.
func (m *Model) memoryTick() tea.Cmd {
	if m.every == 0 {
		return nil
	}
	return tea.Tick(MemoryEvery, func(time.Time) tea.Msg { return memoryMsg{} })
}

// memoryText is the memory in the top bar: "245 MB of 512 MB", or "245 MB" without a limit.
func (m *Model) memoryText() string {
	switch {
	case m.used <= 0:
		return ""
	case m.cfg.Memory.Bytes > 0:
		return memory.Size(m.used) + " of " + memory.Size(m.cfg.Memory.Bytes)
	}
	return memory.Size(m.used)
}

// memoryNear reports whether tlog takes more than MemoryNear of the limit.
func (m *Model) memoryNear() bool {
	return m.cfg.Memory.Bytes > 0 && float64(m.used) > MemoryNear*float64(m.cfg.Memory.Bytes)
}

// incomplete says in the top bar that not everything was read.
const incomplete = "INCOMPLETE: stopped at the memory limit"

// stoppedView says in a tab that what it shows, what ("looking for patterns"), was stopped at the memory limit:
// nothing of it shows, as what part of the requests gives isn't what all of them give.
func (m *Model) stoppedView(what string) []string {
	text := strings.ToUpper(what[:1]) + what[1:] + " was stopped at the memory limit, so nothing of it shows: what part" +
		" of the requests gives isn't what all of them give. Coming back to this tab, or another filter, tries again;" +
		" a narrower filter looks at fewer requests, and tlog --max-memory 2G (0 for none) raises the limit."
	lines := []string{""}
	for _, line := range wrap(text, max(min(m.width-4, 96), 20)) {
		lines = append(lines, "  "+line)
	}
	return lines
}

// followedTooFar stops following when the log has grown past the limit, and says so once.
func (m *Model) followedTooFar() bool {
	if m.unlimited || !m.cfg.Memory.Over(heapUsed()) {
		return false
	}
	m.following = false
	m.notice = fmt.Sprintf("following stopped: tlog takes %s of memory by now, more than %s; --max-memory raises it", memory.Size(heapUsed()),
		m.cfg.Memory)
	return true
}
