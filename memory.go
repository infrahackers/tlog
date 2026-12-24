package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"

	"github.com/charmbracelet/x/term"

	"github.com/infrahackers/tlog/internal/logs"
	"github.com/infrahackers/tlog/internal/memory"
	"github.com/infrahackers/tlog/internal/ui"
)

// These are how the commands keep to the memory limit; the tests have their own.
var (
	limitOf    = memory.Of
	heapUsed   = memory.Used
	applyLimit = memory.Limit.Apply
	liftLimit  = memory.Lift
	setGC      = debug.SetGCPercent
	// console gives where to ask someone: standard input and standard error when both are a terminal, and else
	// the terminal that tlog was started from (/dev/tty, as sudo and ssh use it), which is there when only a
	// pipe or a file is in the way: zcat access.log-*.gz | tlog list -. Without one, as from cron, in is nil.
	console = func(stdin io.Reader, stderr io.Writer) (in io.Reader, out io.Writer, done func()) {
		if in, ok := stdin.(*os.File); ok && term.IsTerminal(in.Fd()) {
			if out, ok := stderr.(*os.File); ok && term.IsTerminal(out.Fd()) {
				return stdin, stderr, func() {}
			}
		}
		tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
		if err != nil {
			return nil, nil, func() {}
		}
		if !term.IsTerminal(tty.Fd()) {
			tty.Close()
			return nil, nil, func() {}
		}
		return tty, tty, func() { tty.Close() }
	}
)

// watcher keeps a command to the memory limit: before reading by what the inputs would take, while reading by
// what is in use. On a terminal it asks; without one it stops, with what to do about it.
type watcher struct {
	limit  memory.Limit
	stdin  io.Reader
	stderr io.Writer
	bar    *readingBar
	// Where to ask, looked for when there's something to ask: in is nil when there's nobody.
	looked bool
	in     *bufio.Reader
	out    io.Writer
	done   func()
	free   bool // it was agreed to go past the limit
	// noQuery is set when the paths are read without their query strings.
	noQuery bool
	failed  string // why it stopped; "" when it didn't, or was told to quit
	quit    bool
}

func newWatcher(limit memory.Limit, stdin io.Reader, stderr io.Writer, bar *readingBar) *watcher {
	return &watcher{limit: limit, stdin: stdin, stderr: stderr, bar: bar}
}

// someone reports whether there's a terminal to ask at, and finds it the first time.
func (w *watcher) someone() bool {
	if !w.looked {
		w.looked = true
		in, out, done := console(w.stdin, w.stderr)
		if w.done = done; in != nil {
			w.in, w.out = bufio.NewReader(in), out
		}
	}
	return w.in != nil
}

// close lets go of the terminal, when one was opened to ask.
func (w *watcher) close() {
	if w.done != nil {
		w.done()
		w.done = nil
	}
}

// answer reads a line from the terminal: its first letter, in lower case; "" for none.
func (w *watcher) answer() string {
	line, _ := w.in.ReadString('\n')
	line = strings.ToLower(strings.TrimSpace(line))
	if line == "" {
		return ""
	}
	return line[:1]
}

// before looks at how much reading the inputs would take, with what the cache knows of them; false when they
// aren't to be read. counted is set when the requests are counted while reading, and not kept.
func (w *watcher) before(inputs []logs.Input, since int64, cache *logs.Cache, counted bool) bool {
	if w.limit.Bytes <= 0 {
		return true
	}
	sizes := logs.MeasureWith(inputs, since, cache, w.noQuery)
	sizes.Counted = counted
	if sizes.Files == 0 || !w.limit.Over(sizes.Memory()) {
		return true
	}
	text := ui.MemoryNeeded(sizes, w.limit)
	if !w.someone() {
		fmt.Fprintf(w.stderr, "tlog: %s %s\n", text, ui.MemoryRemedy)
		return false
	}
	fmt.Fprintf(w.out, "tlog: %s\n%s\nRead anyway? [y/N] ", text, ui.MemoryRemedy)
	if w.answer() != "y" {
		return false
	}
	w.free = true
	liftLimit()
	return true
}

// over and ask are for logs.Read.
func (w *watcher) over() bool { return !w.free && w.limit.Over(heapUsed()) }

func (w *watcher) ask(p logs.Progress) logs.Decision {
	w.bar.clear()
	text := ui.MemoryUsed(heapUsed(), w.limit, p)
	if !w.someone() {
		w.failed = text + " " + ui.MemoryRemedy
		return logs.Stop
	}
	fmt.Fprintf(w.out, "tlog: %s\n%s\nc continue without a limit, s stop and print what is read so far, q quit [c/s/Q] ", text,
		ui.MemoryRemedy)
	switch w.answer() {
	case "c":
		w.free = true
		liftLimit()
		return logs.GoOn
	case "s":
		return logs.Stop
	}
	w.quit = true
	return logs.Stop
}

// carryOn is for what comes after reading, tlog patterns' looking: whether to go on when it has tlog past the
// limit. It asks once, at a terminal; without one, it stops, with what to do about it. Once it was agreed to go
// past the limit, it doesn't ask.
func (w *watcher) carryOn() bool {
	if w.quit || w.failed != "" {
		return false
	}
	if w.free || !w.limit.Over(heapUsed()) {
		return true
	}
	w.bar.clear()
	text := ui.MemoryAfter(heapUsed(), w.limit, "Looking for patterns")
	if !w.someone() {
		w.failed = text + " " + ui.MemoryRemedy
		return false
	}
	fmt.Fprintf(w.out, "tlog: %s\n%s\nc continue without a limit, q quit [c/Q] ", text, ui.MemoryRemedy)
	if w.answer() == "c" {
		w.free = true
		liftLimit()
		return true
	}
	w.quit = true
	return false
}
