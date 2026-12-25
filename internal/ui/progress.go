package ui

import (
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/infrahackers/tlog/internal/format"
	"github.com/infrahackers/tlog/internal/logs"
	"github.com/infrahackers/tlog/internal/patterns"
)

// barWidth is how many cells the progress bar takes.
const barWidth = 24

// Reading tells how far reading is, with a bar when the size of what's read is known:
// "reading ████████░░░░░░░░░░░░░░░░  35 % · 2 of 7 files · 1,234,567 requests".
func Reading(p logs.Progress) string {
	var b strings.Builder
	b.WriteString("reading")
	if p.Size > 0 {
		share := min(float64(p.Read)/float64(p.Size), 1)
		full := int(share * barWidth)
		fmt.Fprintf(&b, " %s%s %3d %%", strings.Repeat("█", full), strings.Repeat("░", barWidth-full), int(share*100))
	}
	files := "files"
	if p.Inputs == 1 {
		files = "file"
	}
	fmt.Fprintf(&b, " · %d of %d %s · %s requests", p.Done, p.Inputs, files, format.Comma(p.Requests))
	return b.String()
}

// unknown is a share that isn't known: of a file whose size isn't, or of work that has yet to say.
const unknown = -1

// ReadShare is how much of what's read is done, in whole percents; unknown without the sizes, as from a pipe.
func ReadShare(p logs.Progress) int {
	if p.Size <= 0 {
		return unknown
	}
	return int(min(float64(p.Read)/float64(p.Size), 1) * 100)
}

// LookShare is how much of looking for patterns is done, in whole percents; unknown until it says.
func LookShare(p patterns.Progress) int {
	if p.Total <= 0 {
		return unknown
	}
	return int(min(max(float64(p.Done)/float64(p.Total), 0), 1) * 100)
}

// progressBar is the terminal's own progress bar, where it has one: in its tab, its title bar or the dock. It
// shows while the log is read and while patterns are looked for, so that work that takes a while is also seen
// when tlog isn't in view. While the memory is asked about it's a warning, standing still. A terminal without
// one ignores it.
func (m *Model) progressBar() *tea.ProgressBar {
	bar := func(share int) *tea.ProgressBar {
		if share == unknown {
			return tea.NewProgressBar(tea.ProgressBarIndeterminate, 0)
		}
		return tea.NewProgressBar(tea.ProgressBarDefault, share)
	}
	switch {
	case m.ask != nil:
		return tea.NewProgressBar(tea.ProgressBarWarning, max(m.readShare, 0))
	case m.loading:
		return bar(m.readShare)
	case m.looking != "":
		return bar(m.lookShare)
	}
	return nil
}

// Looking tells how far looking for patterns is, with a bar once that's known:
// "looking for patterns ██████████░░░░░░░░░░░░░░  42 % · rates of hosts and clients".
func Looking(p patterns.Progress) string {
	if p.Total <= 0 {
		return "looking for patterns…"
	}
	share := min(max(float64(p.Done)/float64(p.Total), 0), 1)
	full := int(share * barWidth)
	return fmt.Sprintf("looking for patterns %s%s %3d %% · %s", strings.Repeat("█", full), strings.Repeat("░", barWidth-full),
		int(share*100), p.Pass)
}
