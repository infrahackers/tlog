package ui

import (
	"fmt"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/colorprofile"
	"github.com/charmbracelet/x/ansi"

	"github.com/infrahackers/tlog/internal/logs"
	"github.com/infrahackers/tlog/internal/patterns"
)

// ? shows the help from anywhere but the filter line: the keys, what the colours mean, and the kinds of findings.
func TestHelp(t *testing.T) {
	t.Parallel()
	m, _ := browserOn(t, "", writeDemo)
	resize(m, 120, 60)
	if s := screen(m); !strings.HasSuffix(strings.TrimRight(s, " "), "? Help") {
		t.Fatalf("no ? Help at the end of the keys:\n%s", s)
	}
	press(m, "?")
	s := screen(m)
	for _, want := range []string{"Help · keys, colours and the kinds of findings", "? or esc goes back", "Move", "Look at", "Filter",
		"In the details", "The log", "the filter: choose from a menu, or type its words", "Colours and marks", "from 250 ms yellow",
		"░ 2xx, ▒ 3xx, ▓ 4xx, █ 5xx", "Kinds of findings", "esc Back  ↑↓ Scroll  q Close"} {
		if !strings.Contains(s, want) {
			t.Errorf("no %q in\n%s", want, s)
		}
	}
	if !m.help || strings.Contains(s, "Host / path") || strings.Contains(s, "enter Details") {
		t.Errorf("the requests show under the help:\n%s", s)
	}
	// Every key the browser has is in it, and every kind of finding.
	for _, key := range []string{"s", "g", "p", "f  /", "x", "4  5", "n", "t", "F", "r", "q", "?", "enter", "esc", "c  h  p"} {
		if !strings.Contains(s, "\n  "+fit(key, helpKeyWidth, false)+" ") {
			t.Errorf("no key %q in the help", key)
		}
	}
	lines, kinds := m.helpLines()
	if got := ansi.Strip(lines[kinds]); got != "  Kinds of findings" {
		t.Errorf("the kinds start at %q", got)
	}
	all := ansi.Strip(strings.Join(lines, "\n"))
	for kind := patterns.Kind(1); int(kind) < len(patterns.Kinds); kind++ {
		if !strings.Contains(all, "\n  "+fit(patterns.Kinds[kind].Name, helpKeyWidth, false)+" ") {
			t.Errorf("no %s in the help", patterns.Kinds[kind].Name)
		}
	}
	// The examples are drawn as the lists draw them, in the look's colours; without colour the words say it all.
	content := m.View().Content
	for _, want := range []string{m.look.yellow.Render("4xx"), m.look.red.Render("5xx"), muted.Render("GET  Mozilla/5.0"), noRoute.Render("· no route ·"),
		m.look.red.Render("█"), m.look.red.Render("scanner")} {
		if !strings.Contains(content, want) {
			t.Errorf("no %q in the help", want)
		}
	}
	if plain := ansi.Strip(as(colorprofile.ASCII, content)); plain != s {
		t.Error("without colour the help has other words")
	}
	// Its keys: the lists' own don't work while it shows, and ?, esc, enter and q close it.
	press(m, "s", "g", "4", "f")
	if !m.help || m.tab != tabRequests || m.filterText != "" || m.editing {
		t.Errorf("a key went past the help: tab %d, filter %q, editing %v", m.tab, m.filterText, m.editing)
	}
	for _, key := range []string{"?", "esc", "enter", "q"} {
		press(m, key)
		if m.help {
			t.Errorf("%s doesn't close the help", key)
		}
		press(m, "?")
	}
	press(m, "esc")

	// In a low window it scrolls, and stops at its ends.
	resize(m, 100, 20)
	press(m, "?")
	if s := screen(m); !strings.Contains(s, "↑ ↓ for the rest") || !strings.Contains(s, "Move") || strings.Contains(s, "Rules of thumb") || m.helpTop != 0 {
		t.Errorf("the start in a low window:\n%s", s)
	}
	press(m, "up", "down", "down", "pgdown")
	if m.helpTop != 2+m.helpRoom() {
		t.Errorf("at line %d", m.helpTop)
	}
	press(m, "end", "down", "pgdown")
	lines, _ = m.helpLines()
	if s := screen(m); m.helpTop != len(lines)-m.helpRoom() || !strings.Contains(s, "Rules of thumb, not proof") || strings.Contains(s, "Move") {
		t.Errorf("the end, at line %d of %d:\n%s", m.helpTop, len(lines), s)
	}
	for _, line := range strings.Split(screen(m), "\n") {
		if ansi.StringWidth(line) > 100 {
			t.Errorf("%q is wider than the window", line)
		}
	}
	run(m, func() tea.Msg { return tea.MouseWheelMsg{Button: tea.MouseWheelUp} })
	if m.helpTop != len(lines)-m.helpRoom()-3 {
		t.Errorf("the wheel: line %d", m.helpTop)
	}
	press(m, "home", "esc")
	if m.help || m.helpTop != 0 {
		t.Error("not closed")
	}

	// From Patterns it opens at the kinds of findings; the rest is above them.
	press(m, "p", "?")
	if s := strings.Split(screen(m), "\n"); strings.TrimSpace(s[5]) != "Kinds of findings" || !strings.HasPrefix(s[6], "  scanner ") {
		t.Errorf("from Patterns:\n%s", strings.Join(s, "\n"))
	}
	press(m, "esc")
	if m.help || m.tab != tabPatterns {
		t.Errorf("esc: help %v, tab %d", m.help, m.tab)
	}
	// From the details too, where it's among the keys; closing it leaves the details open.
	press(m, "esc", "enter")
	run(m, nil)
	if s := screen(m); m.details == nil || !strings.Contains(s, "r Raw JSON  ? Help") {
		t.Fatalf("the details:\n%s", s)
	}
	press(m, "?")
	if s := screen(m); !m.help || !strings.Contains(s, "Move") {
		t.Errorf("no help from the details:\n%s", s)
	}
	press(m, "esc")
	if m.help || m.details == nil {
		t.Error("the details closed with the help")
	}
	// In the filter line a ? is a character like any other.
	press(m, "esc", "f")
	typeText(m, "path:/a?b")
	if m.help || m.input.Value() != "path:/a?b" {
		t.Errorf("in the filter line: help %v, %q", m.help, m.input.Value())
	}
}

// The tabs have their keys beside their names; a click on one shows it, wherever in it the click is.
func TestTabsWithKeys(t *testing.T) {
	t.Parallel()
	m, _ := browser(t, "")
	tabs := func() string { return strings.Split(m.View().Content, "\n")[2] }
	if got := ansi.Strip(tabs()); got != "  Requests  s Summary  g Group by  p Patterns " {
		t.Errorf("%q", got)
	}
	if got := tabs(); !strings.Contains(got, cursor.Render("Requests ")) || !strings.Contains(got, keyName.Render("s")) {
		t.Errorf("at the start: %q", got)
	}
	click := func(x int) { run(m, func() tea.Msg { return tea.MouseClickMsg{X: x, Y: 2, Button: tea.MouseLeft} }) }
	line := ansi.Strip(tabs())
	for name, want := range map[string]tab{"s Summary": tabSummary, "g Group by": tabGroups, "p Patterns": tabPatterns, "Requests": tabRequests} {
		at := strings.Index(line, name)
		for _, x := range []int{at - 1, at, at + len(name) - 1, at + len(name)} {
			m.tab = tabRequests
			if want == tabRequests {
				m.tab = tabSummary
			}
			click(x)
			if m.tab != want {
				t.Errorf("a click at %d, on %q: tab %d", x, name, m.tab)
			}
		}
	}
	// The tab that shows is reversed, with its key.
	press(m, "esc", "g")
	if got := tabs(); !strings.Contains(got, cursor.Bold(true).Render("g")+cursor.Render(" ")+cursor.Render("Group by ")) {
		t.Errorf("on Group by: %q", got)
	}
}

// The findings have their score as a bar in the kind's colour too, and under them the one with the cursor in full
// where a Why doesn't fit its column.
func TestFindingsInFull(t *testing.T) {
	t.Parallel()
	m, _ := browserOn(t, "", writeDemo)
	resize(m, 120, 40)
	press(m, "p")
	lines := strings.Split(m.View().Content, "\n")
	first := m.found[0]
	// The first has the highest score, so a whole bar; the cursor is on it, and its kind keeps its colour.
	if got := ansi.Strip(lines[5]); !strings.HasPrefix(got, "  "+fit(f1(first.Score), 4, true)+"       "+first.Kind.String()) {
		t.Errorf("the first finding: %q", got)
	}
	if !strings.Contains(lines[5], m.look.kind(first.Kind).Reverse(true).Render(first.Kind.String())) ||
		!strings.Contains(lines[5], m.look.kind(first.Kind).Bold(false).Reverse(true).Render("     ")) {
		t.Errorf("the kind and the bar on the cursor's row: %q", lines[5])
	}
	// Off the cursor's row the bar is of blocks.
	press(m, "down")
	lines = strings.Split(m.View().Content, "\n")
	if got := ansi.Strip(lines[5]); !strings.HasPrefix(got, "  "+fit(f1(first.Score), 4, true)+" █████ "+first.Kind.String()) {
		t.Errorf("the first finding, off the cursor: %q", got)
	}
	press(m, "up")
	lines = strings.Split(m.View().Content, "\n")
	if second := m.found[1]; !strings.Contains(lines[6], m.look.kind(second.Kind).Bold(false).Render(shareBar(int(second.Score*10), int(first.Score*10), scoreWidth))) ||
		!strings.Contains(lines[6], muted.Render(fit(f1(second.Score), 5, true))) {
		t.Errorf("the second finding: %q", lines[6])
	}
	// A Why is cut short at this width, so there are three lines for the whole of the cursor's.
	long := -1
	for i, f := range m.found {
		if len(f.Reason) > 70 && long < 0 {
			long = i
		}
	}
	if long < 0 || m.foundWhole() != 3 || m.foundHeight() != m.contentHeight()-5 {
		t.Fatalf("no long Why (%d), or no room for it: %d lines, %d findings shown", long, m.foundWhole(), m.foundHeight())
	}
	for range long {
		press(m, "down")
	}
	f := m.found[long]
	plain := strings.Split(screen(m), "\n")
	under := strings.Join(plain[len(plain)-5:len(plain)-2], "\n")
	if !strings.HasPrefix(under, " ───") || !strings.Contains(strings.Join(strings.Fields(under), " "), f.Kind.String()+" · "+f.Who+" · "+f.Reason) {
		t.Errorf("the whole finding:\n%s\nwant %s", under, f.Reason)
	}
	if !strings.Contains(plain[5+long], "…") {
		t.Errorf("its row isn't cut short: %q", plain[5+long])
	}
	// The list ends above it, and a click still lands on its row.
	press(m, "end")
	if s := screen(m); m.foundList.cursor != len(m.found)-1 || !strings.Contains(s, m.found[len(m.found)-1].Reason) {
		t.Errorf("the last finding:\n%s", s)
	}
	run(m, func() tea.Msg { return tea.MouseClickMsg{X: 10, Y: 5, Button: tea.MouseLeft} })
	if m.foundList.cursor != m.foundList.top {
		t.Errorf("a click on the first row: cursor %d, top %d", m.foundList.cursor, m.foundList.top)
	}
	run(m, func() tea.Msg { return tea.MouseClickMsg{X: 10, Y: 5 + m.foundHeight(), Button: tea.MouseLeft} })
	if m.foundList.cursor != m.foundList.top {
		t.Error("a click under the list moved the cursor")
	}
	// Wide enough for every Why, the lines go to the list; under 100 columns there's no bar.
	resize(m, 220, 40)
	if s := screen(m); m.foundWhole() != 0 || strings.Contains(s, "───") {
		t.Errorf("a wide window:\n%s", s)
	}
	resize(m, 90, 40)
	if got := strings.Split(screen(m), "\n")[5]; strings.Contains(got, "█") || m.foundWhole() != 3 {
		t.Errorf("a narrow window: %q", got)
	}
}

func f1(score float64) string { return fmt.Sprintf("%.1f", score) }

// The help says where the cache is, or that it's off.
func TestHelpCache(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, c := range []struct {
		cache *logs.Cache
		want  []string
	}{
		{nil, []string{"The cache", "--no-cache", "the cache is off"}},
		{logs.NewCache(dir, 1<<30), []string{"The cache", "--no-cache", "TLOG_CACHE=off", dir, "at most 1.0 GB", "log data", "remove the folder"}},
	} {
		m := New(Config{Cache: c.cache})
		m.width = 400
		lines, _ := m.helpLines()
		all := ansi.Strip(strings.Join(lines, "\n"))
		for _, want := range c.want {
			if !strings.Contains(all, want) {
				t.Errorf("no %q in\n%s", want, all)
			}
		}
	}
}
