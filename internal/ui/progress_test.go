package ui

import (
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/infrahackers/tlog/internal/logs"
	"github.com/infrahackers/tlog/internal/patterns"
)

func TestShares(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		p    logs.Progress
		want int
	}{{logs.Progress{}, unknown}, {logs.Progress{Read: 41, Size: 100}, 41}, {logs.Progress{Read: 300, Size: 100}, 100},
		{logs.Progress{Read: 5}, unknown}} {
		if got := ReadShare(c.p); got != c.want {
			t.Errorf("%+v: %d", c.p, got)
		}
	}
	for _, c := range []struct {
		p    patterns.Progress
		want int
	}{{patterns.Progress{}, unknown}, {patterns.Progress{Done: 3, Total: 7}, 42}, {patterns.Progress{Done: 9, Total: 7}, 100},
		{patterns.Progress{Done: -1, Total: 7}, 0}} {
		if got := LookShare(c.p); got != c.want {
			t.Errorf("%+v: %d", c.p, got)
		}
	}
}

// The terminal's own progress bar shows while the log is read and while patterns are looked for, and is gone
// when there's nothing to wait for.
func TestTerminalProgressBar(t *testing.T) {
	t.Parallel()
	bar := func(m *Model) tea.ProgressBar {
		if b := m.View().ProgressBar; b != nil {
			return *b
		}
		return tea.ProgressBar{}
	}
	// A log that's read: nothing to wait for.
	m, _ := browser(t, "")
	if got := bar(m); got != (tea.ProgressBar{}) {
		t.Errorf("after reading: %+v", got)
	}
	// Reading again: how far isn't known until the first sizes are.
	m.load()
	if got := bar(m); got.State != tea.ProgressBarIndeterminate {
		t.Errorf("at the start of reading: %+v", got)
	}
	m.Update(progressMsg{load: m.loadID, text: "reading", share: 41})
	if got := bar(m); got != (tea.ProgressBar{State: tea.ProgressBarDefault, Value: 41}) {
		t.Errorf("while reading: %+v", got)
	}
	// Progress of a reading that was given up doesn't move it.
	m.Update(progressMsg{load: m.loadID - 1, text: "reading", share: 90})
	if got := bar(m); got.Value != 41 {
		t.Errorf("of an older reading: %+v", got)
	}
	// Asked about the memory, it stands still as a warning.
	m.Update(askMsg{load: m.loadID, text: "too much", during: true})
	if got := bar(m); got != (tea.ProgressBar{State: tea.ProgressBarWarning, Value: 41}) {
		t.Errorf("while asked: %+v", got)
	}
	m.cancel()

	// Looking for patterns, once that says how far it is.
	m, _ = browser(t, "")
	m.Update(lookingMsg{gen: m.gen, find: m.findID, text: Looking(patterns.Progress{}), share: unknown})
	if got := bar(m); got.State != tea.ProgressBarIndeterminate {
		t.Errorf("looking, not known how far: %+v", got)
	}
	m.Update(lookingMsg{gen: m.gen, find: m.findID, text: "looking", share: 42})
	if got := bar(m); got != (tea.ProgressBar{State: tea.ProgressBarDefault, Value: 42}) {
		t.Errorf("looking: %+v", got)
	}
	m.Update(patternsMsg{gen: m.gen, find: m.findID})
	if got := bar(m); got != (tea.ProgressBar{}) {
		t.Errorf("after looking: %+v", got)
	}
}
