package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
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
	// onTerminal reports whether someone is there to ask: standard input and standard error are a terminal.
	onTerminal = func(stdin io.Reader, stderr io.Writer) bool {
		in, ok := stdin.(*os.File)
		out, also := stderr.(*os.File)
		return ok && also && term.IsTerminal(in.Fd()) && term.IsTerminal(out.Fd())
	}
)

// watcher keeps a command to the memory limit: before reading by what the inputs would take, while reading by
// what is in use. On a terminal it asks; without one it stops, with what to do about it.
type watcher struct {
	limit    memory.Limit
	terminal bool
	stdin    *bufio.Reader
	stderr   io.Writer
	bar      *readingBar
	free     bool   // it was agreed to go past the limit
	failed   string // why it stopped; "" when it didn't, or was told to quit
	quit     bool
}

func newWatcher(limit memory.Limit, stdin io.Reader, stderr io.Writer, bar *readingBar) *watcher {
	w := &watcher{limit: limit, stderr: stderr, bar: bar, terminal: onTerminal(stdin, stderr)}
	if w.terminal {
		w.stdin = bufio.NewReader(stdin)
	}
	return w
}

// answer reads a line from the terminal: its first letter, in lower case; "" for none.
func (w *watcher) answer() string {
	line, _ := w.stdin.ReadString('\n')
	line = strings.ToLower(strings.TrimSpace(line))
	if line == "" {
		return ""
	}
	return line[:1]
}

// before looks at how much reading the inputs would take; false when they aren't to be read.
func (w *watcher) before(inputs []logs.Input, since int64) bool {
	if w.limit.Bytes <= 0 {
		return true
	}
	sizes := logs.Measure(inputs, since)
	if sizes.Files == 0 || !w.limit.Over(sizes.Memory()) {
		return true
	}
	text := ui.MemoryNeeded(sizes, w.limit)
	if !w.terminal {
		fmt.Fprintf(w.stderr, "tlog: %s %s\n", text, ui.MemoryRemedy)
		return false
	}
	fmt.Fprintf(w.stderr, "tlog: %s\n%s\nRead anyway? [y/N] ", text, ui.MemoryRemedy)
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
	if !w.terminal {
		w.failed = text + " " + ui.MemoryRemedy
		return logs.Stop
	}
	fmt.Fprintf(w.stderr, "tlog: %s\n%s\nc continue without a limit, s stop and print what is read so far, q quit [c/s/Q] ", text,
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
