package ui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/infrahackers/tlog/internal/filter"
	"github.com/infrahackers/tlog/internal/logs"
	"github.com/infrahackers/tlog/internal/patterns"
)

func TestLooking(t *testing.T) {
	t.Parallel()
	if got := Looking(patterns.Progress{}); got != "looking for patterns…" {
		t.Errorf("%q", got)
	}
	got := Looking(patterns.Progress{Done: 42, Total: 100, Pass: "rates of hosts and clients"})
	if want := "looking for patterns ██████████░░░░░░░░░░░░░░  42 % · rates of hosts and clients"; got != want {
		t.Errorf("%q", got)
	}
	if got := Looking(patterns.Progress{Done: 7, Total: 5, Pass: "x"}); !strings.Contains(got, "100 %") {
		t.Errorf("%q", got)
	}
}

// slowFind makes looking for patterns wait: it tells how far it is, and goes on when it's let go.
func slowFind(t *testing.T) (started, release chan struct{}) {
	started, release = make(chan struct{}, 8), make(chan struct{})
	real := findKinds
	findKinds = func(log *logs.Log, view []uint32, isHome func(string) bool, chosen *filter.Filter,
		report func(patterns.Progress), carryOn func() bool) ([]patterns.Finding, patterns.Counts, bool) {
		report(patterns.Progress{Done: 42, Total: 100, Pass: "rates of hosts and clients"})
		started <- struct{}{}
		<-release
		return real(log, view, isHome, chosen, nil, carryOn)
	}
	t.Cleanup(func() { findKinds = real })
	return started, release
}

// step runs a command and gives its message to the model, once: what comes of it is given back.
func step(m *Model, cmd tea.Cmd) tea.Cmd {
	_, next := m.Update(cmd())
	return next
}

// While a slow round of looking for patterns runs, the tab and the top bar show how far it is; not after.
func TestPatternsBar(t *testing.T) {
	m, _ := browserOn(t, "", writeDemo)
	resize(m, 120, 32)
	started, release := slowFind(t)
	const bar = "looking for patterns ██████████░░░░░░░░░░░░░░  42 % · rates of hosts and clients"

	cmd := m.showTab(tabPatterns)
	if s := screen(m); !strings.Contains(s, "\n  looking for patterns…") || strings.Contains(strings.Split(s, "\n")[0], "looking") {
		t.Fatalf("before it's known how far:\n%s", s)
	}
	<-started
	cmd = step(m, cmd) // how far it is
	s := screen(m)
	if !strings.Contains(strings.Split(s, "\n")[0], "· "+bar[:len("looking for patterns ██████████░░░░░░░░░░░░░░  42 %")]) || !strings.Contains(s, "\n  "+bar) {
		t.Fatalf("no bar:\n%s", s)
	}
	release <- struct{}{}
	for cmd != nil {
		cmd = step(m, cmd)
	}
	if s := screen(m); strings.Contains(s, "looking for") || len(m.found) != 24 || !strings.Contains(s, "Patterns · 24 findings") {
		t.Fatalf("after: %d findings\n%s", len(m.found), s)
	}

	// A newer filter takes the place of the bar: what the round before tells isn't shown, nor what it found.
	m.tab = tabRequests
	cmd = m.showTab(tabPatterns)
	if cmd != nil {
		t.Fatal("looked again for the same filter")
	}
	m.foundGen = -1 // as after reading again
	old := m.showTab(tabPatterns)
	<-started
	filtering := m.setFilter("kind:scanner")
	if m.looking != "" {
		t.Errorf("the bar of the round before: %q", m.looking)
	}
	old = step(m, old) // how far the old round is
	if s := screen(m); m.looking != "" || strings.Contains(s, "42 %") {
		t.Fatalf("the old round's bar:\n%s", s)
	}
	// The new filter is there, and looks for itself.
	var newer tea.Cmd
	for _, msg := range flatten(filtering) {
		if _, c := m.Update(msg); c != nil {
			newer = c
		}
	}
	if newer == nil {
		t.Fatal("the new filter doesn't look for patterns")
	}
	<-started
	newer = step(m, newer)
	if s := screen(m); !strings.Contains(s, "\n  "+bar) {
		t.Fatalf("no bar for the new filter:\n%s", s)
	}
	release <- struct{}{}
	release <- struct{}{}
	for old != nil {
		old = step(m, old)
	}
	if m.looking == "" || m.foundOf == m.gen+1 {
		t.Errorf("the old round ended the new one's bar: %q", m.looking)
	}
	for newer != nil {
		newer = step(m, newer)
	}
	if s := screen(m); m.looking != "" || strings.Contains(s, "looking for") || !strings.Contains(s, "of 24 findings, kind:scanner") {
		t.Fatalf("after the new filter:\n%s", s)
	}
}

// flatten runs a command and what it's a batch of, and gives the messages.
func flatten(cmd tea.Cmd) []tea.Msg {
	if cmd == nil {
		return nil
	}
	switch msg := cmd().(type) {
	case tea.BatchMsg:
		var out []tea.Msg
		for _, c := range msg {
			out = append(out, flatten(c)...)
		}
		return out
	case nil:
		return nil
	default:
		return []tea.Msg{msg}
	}
}
