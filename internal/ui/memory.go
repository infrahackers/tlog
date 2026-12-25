package ui

import (
	"context"
	"fmt"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/infrahackers/tlog/internal/format"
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

// askMsg asks whether to read what takes more memory than the limit.
type askMsg struct {
	load   int
	during bool // while reading, not before
	text   string
	reply  chan answer
}

// MemoryNeeded says that reading these inputs would take more than the limit: "These 9 files are 3.4 GB; to
// read them tlog takes about 1.7 GB of memory, more than the limit of 450 MB (900 MB available)."
func MemoryNeeded(sizes logs.Sizes, limit memory.Limit) string {
	these, them := fmt.Sprintf("These %d files are", sizes.Files), "them"
	if sizes.Files == 1 {
		these, them = "This file is", "it"
	}
	text := fmt.Sprintf("%s %s; to read %s tlog takes about %s of memory, more than %s.", these, memory.Size(sizes.Bytes),
		them, memory.Size(sizes.Memory()), limit)
	if sizes.Unknown {
		text += " Standard input comes on top of that."
	}
	return text
}

// MemoryUsed says that tlog takes more than the limit by now: "Reading has tlog at 460 MB of memory by
// now, more than the limit of 450 MB (900 MB available); 3 of 9 files and 2,000,000 requests are read."
func MemoryUsed(used int64, limit memory.Limit, p logs.Progress) string {
	files := "files"
	if p.Inputs == 1 {
		files = "file"
	}
	return fmt.Sprintf("Reading has tlog at %s of memory by now, more than %s; %d of %d %s and %s requests are read.", memory.Size(used),
		limit, p.Done, p.Inputs, files, format.Comma(p.Requests))
}

// MemoryAfter says that what comes after reading has tlog past the limit: "Looking for patterns has tlog at 460
// MB of memory by now, more than the limit of 450 MB (900 MB available)."
func MemoryAfter(used int64, limit memory.Limit, what string) string {
	return fmt.Sprintf("%s has tlog at %s of memory by now, more than %s.", what, memory.Size(used), limit)
}

// MemoryRemedy is how to not run into the limit.
const MemoryRemedy = "Read less with -f since:24h, or raise the limit with --max-memory 2G (0 for none) or TLOG_MAX_MEMORY."

// guard watches the memory of one round of reading. free is set once it was agreed to go past the limit.
type guard struct {
	limit memory.Limit
	load  int
	ch    chan tea.Msg
	ctx   context.Context
	free  bool
	// noQuery is set when the paths are read without their query strings.
	noQuery bool
}

// ask puts the question to whoever is at the keys, and waits for the answer; ok is false when reading was
// stopped meanwhile.
func (g *guard) ask(during bool, text string) (answer, bool) {
	reply := make(chan answer, 1)
	select {
	case g.ch <- askMsg{g.load, during, text, reply}:
	case <-g.ctx.Done():
		return 0, false
	}
	select {
	case a := <-reply:
		if a == answerRead {
			g.free = true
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
	if g.limit.Bytes <= 0 {
		return true
	}
	sizes := logs.MeasureWith(inputs, since, cache, g.noQuery)
	if sizes.Files == 0 || !g.limit.Over(sizes.Memory()) {
		return true
	}
	a, ok := g.ask(false, MemoryNeeded(sizes, g.limit))
	return ok && a == answerRead
}

// over and stop are for logs.Read: whether more is in use than may be, and what to do then.
func (g *guard) over() bool { return !g.free && g.limit.Over(heapUsed()) }

func (g *guard) stop(p logs.Progress) logs.Decision {
	if a, ok := g.ask(true, MemoryUsed(heapUsed(), g.limit, p)); ok && a == answerStop {
		return logs.Stop
	}
	return logs.GoOn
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
	if m.ask.during {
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
	if m.ask.during {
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
