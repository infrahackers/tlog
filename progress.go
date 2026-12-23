package main

import (
	"fmt"
	"io"
	"os"
	"time"

	"github.com/charmbracelet/x/ansi"
	"github.com/charmbracelet/x/term"

	"github.com/infrahackers/tlog/internal/logs"
	"github.com/infrahackers/tlog/internal/patterns"
	"github.com/infrahackers/tlog/internal/ui"
)

// barDelay is how long reading takes before the commands show how far it is: a quick read shows nothing.
const barDelay = 300 * time.Millisecond

// readingBar shows on standard error how far reading is, on one line that it writes over, and clears it once
// done, so the output starts on a clean line. Only on a terminal: written to a file or a pipe, it stays away.
type readingBar struct {
	w     io.Writer
	width int
	start time.Time
	shown bool
}

// newReadingBar gives a bar for stderr, or nil when that isn't a terminal.
func newReadingBar(stderr io.Writer) *readingBar {
	f, ok := stderr.(*os.File)
	if !ok || os.Getenv("TERM") == "dumb" {
		return nil
	}
	width, _, err := term.GetSize(f.Fd())
	if err != nil || width < 20 {
		return nil
	}
	return &readingBar{w: f, width: width, start: time.Now()}
}

func (b *readingBar) show(p logs.Progress) { b.write(ui.Reading(p)) }

// looking shows how far looking for patterns is, in the place of how far reading was.
func (b *readingBar) looking(p patterns.Progress) { b.write(ui.Looking(p)) }

func (b *readingBar) write(text string) {
	if b == nil || time.Since(b.start) < barDelay {
		return
	}
	// One cell less than the width, so the line never wraps and \r goes back to its start.
	fmt.Fprintf(b.w, "\r%s\x1b[K", ansi.Truncate(text, b.width-1, ""))
	b.shown = true
}

func (b *readingBar) clear() {
	if b != nil && b.shown {
		fmt.Fprint(b.w, "\r\x1b[K")
		b.shown = false
	}
}
