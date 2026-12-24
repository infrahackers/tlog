package ui

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/infrahackers/tlog/internal/patterns"

	"github.com/infrahackers/tlog/internal/summary"
)

// Grouped by network, + and - make the networks wider and narrower; the width is in the title and above the
// column, and Enter filters on the network as wide as it's shown.
func TestWiderNetworks(t *testing.T) {
	t.Parallel()
	m, _ := browser(t, "")
	press(m, "g")
	// Not for another field: nothing changes, and the keys aren't offered.
	press(m, "+")
	if s := screen(m); m.groupWide != 0 || m.groupBy() != "client" || strings.Contains(s, "Wider") || strings.Contains(s, "wider") {
		t.Fatalf("+ on clients: %d %s\n%s", m.groupWide, m.groupBy(), s)
	}
	press(m, "g")
	narrow := len(m.groups)
	s := screen(m)
	lines := strings.Split(s, "\n")
	if m.groupBy() != "network" || !strings.Contains(lines[3], "Grouped by client network (/24, IPv6 /48)") ||
		!strings.Contains(lines[3], "+ - wider, narrower") || !strings.HasPrefix(lines[4], " Network /24, IPv6 /48 ") ||
		!strings.Contains(lines[len(lines)-1], "g Next field  + Wider  esc Back") {
		t.Fatalf("by network:\n%s", s)
	}
	// Narrower than the narrowest there's nothing.
	press(m, "-")
	if m.groupWide != 0 {
		t.Error("narrower than a /24")
	}
	// Each step, with = for + too.
	for i, key := range []string{"+", "=", "+", "+"} {
		press(m, "down", key)
		w := summary.Widths[i+1]
		s = screen(m)
		lines = strings.Split(s, "\n")
		if m.groupWide != i+1 || m.groupList.cursor != 0 || len(m.groups) > narrow || len(m.groups) == 0 {
			t.Fatalf("after %d times: width %d, cursor %d, %d groups", i+1, m.groupWide, m.groupList.cursor, len(m.groups))
		}
		title := "(/" + itoa(w[0]) + ", IPv6 /" + itoa(w[1]) + ")"
		if !strings.Contains(lines[3], title) || !strings.HasPrefix(lines[4], " Network /"+itoa(w[0])+", IPv6 /"+itoa(w[1])+" ") {
			t.Errorf("width %d:\n%s", i+1, s)
		}
		for _, g := range m.groups {
			if !strings.HasSuffix(g.Value, "/"+itoa(w[0])) && !strings.HasSuffix(g.Value, "/"+itoa(w[1])) {
				t.Errorf("width %d: %s", i+1, g.Value)
			}
		}
		requests := 0
		for _, g := range m.groups {
			requests += g.Requests
		}
		if requests != len(m.view) {
			t.Errorf("width %d: %d requests in the groups, of %d", i+1, requests, len(m.view))
		}
	}
	// At the widest only narrower is offered, and wider does nothing.
	press(m, "+")
	if s = screen(m); m.groupWide != len(summary.Widths)-1 || strings.Contains(s, "+ Wider") || !strings.Contains(s, "- Narrower") {
		t.Errorf("the widest:\n%s", s)
	}
	press(m, "-", "-")
	if s = screen(m); m.groupWide != 2 || !strings.Contains(s, "+ Wider  - Narrower") || !strings.Contains(s, "(/16, IPv6 /32)") {
		t.Errorf("back to a /16:\n%s", s)
	}
	// Enter filters on the /16, and shows its requests.
	want := m.groups[0]
	press(m, "enter")
	if m.tab != tabRequests || m.filterText != "client:"+want.Value || len(m.view) != want.Requests {
		t.Errorf("enter: tab %d, %q, %d requests of %d", m.tab, m.filterText, len(m.view), want.Requests)
	}
	// The width stays while tlog runs: back in Group by it's a /16 still, and g leaves it be for the next time.
	press(m, "g")
	if m.groupBy() != "network/16" || len(m.groups) != 1 {
		t.Errorf("back: %s, %d groups", m.groupBy(), len(m.groups))
	}
	// The help has the keys.
	press(m, "?")
	if s = screen(m); !strings.Contains(s, "+  -") || !strings.Contains(s, "wider networks (/24, /20, /16, /12, /8; IPv6 /48, /40, /32)") {
		t.Errorf("the help:\n%s", s)
	}
	// In a narrow window the keys line still fits.
	press(m, "esc")
	resize(m, 60, 20)
	for _, line := range strings.Split(screen(m), "\n") {
		if len([]rune(line)) > 60 {
			t.Errorf("%q is wider than the window", line)
		}
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

// More findings than the list holds: the title says how many there are, also of the kinds that are asked for.
func TestMoreFindingsThanShown(t *testing.T) {
	t.Parallel()
	many := func(folder string, _, _ int, today time.Time, _ uint64) error {
		lines := patterns.Scanners(today, patterns.Limit+100)
		return os.WriteFile(filepath.Join(folder, "access.log"), []byte(strings.Join(lines, "\n")+"\n"), 0o644)
	}
	m, _ := browserOn(t, "", many)
	press(m, "p")
	title := func() string { return strings.Split(screen(m), "\n")[3] }
	if got := title(); len(m.found) != patterns.Limit || m.foundChosen != patterns.Limit+101 ||
		!strings.HasPrefix(got, " Patterns · 500 of 601 findings, the highest scores · ") {
		t.Errorf("%d of %d: %q", len(m.found), m.foundChosen, got)
	}
	// The last of the list is the last of those that are shown.
	press(m, "end")
	if m.foundList.cursor != patterns.Limit-1 {
		t.Errorf("the cursor is at %d", m.foundList.cursor)
	}
	// With kind: words it's of what those leave: one of the 601 is a login attempt.
	press(m, "f")
	typeText(m, "kind:scanner")
	press(m, "enter")
	run(m, nil)
	if m.tab != tabPatterns {
		press(m, "p")
	}
	if got := title(); len(m.found) != patterns.Limit || m.foundChosen != patterns.Limit+100 || m.foundAll != patterns.Limit+101 ||
		!strings.HasPrefix(got, " Patterns · 500 of 600 findings of kind:scanner, the highest scores") {
		t.Errorf("%d of %d of %d: %q", len(m.found), m.foundChosen, m.foundAll, got)
	}
	// Kinds that fit: the title as it always was.
	press(m, "x", "f")
	typeText(m, "kind:login-attempts")
	press(m, "enter")
	run(m, nil)
	if m.tab != tabPatterns {
		press(m, "p")
	}
	if got := title(); len(m.found) != 1 || !strings.HasPrefix(got, " Patterns · 1 of 601 findings, kind:login-attempts") {
		t.Errorf("%d: %q", len(m.found), got)
	}
}
