package ui

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/infrahackers/tlog/internal/patterns"
	"github.com/infrahackers/tlog/internal/sample"
)

func TestPatterns(t *testing.T) {
	t.Parallel()
	m, _ := browserOn(t, "", writeDemo, withCountries(t, nil))
	run(m, func() tea.Msg { return tea.WindowSizeMsg{Width: 120, Height: 30} })
	if !strings.Contains(screen(m), "p Patterns") {
		t.Fatalf("no key for the tab:\n%s", screen(m))
	}
	press(m, "p")
	s := screen(m)
	if os.Getenv("TLOG_SHOW") != "" {
		t.Log("\n" + s)
	}
	for _, want := range []string{"Patterns · 24 findings", "overload", "scraper", "300 pages, 0 assets, no referrer, 1 per 2 s, for 9 min",
		"burst", "240 requests in 1 min, 240× its usual (1 per min)", "quiet", "usually 150", "scanner", "203.0.113.7", "DE", "38 paths, 38 × 4xx, 8 attack paths, in 3 min",
		"login attempts", "AI crawler", "240 requests from 12 addresses, to 4 hosts", "enter Requests", "? Help", "q Quit"} {
		if !strings.Contains(s, want) {
			t.Errorf("no %q in\n%s", want, s)
		}
	}
	// The tab's own key is in the tabs line, not among the keys.
	if lines := strings.Split(s, "\n"); m.tab != tabPatterns || len(m.found) != 24 || !strings.Contains(lines[2], "p Patterns") ||
		strings.Contains(lines[len(lines)-1], "Patterns") {
		t.Fatalf("tab %d, %d findings", m.tab, len(m.found))
	}
	// The kinds, and back.
	press(m, "?")
	if s := screen(m); !strings.Contains(s, "the kinds of findings") || !strings.Contains(s, "↑ ↓ for the rest") ||
		!strings.Contains(s, "scraper") || strings.Contains(s, "203.0.113.7") || strings.Contains(s, "Rules of thumb") {
		t.Errorf("the kinds:\n%s", s)
	}
	press(m, "up", "down", "end")
	if s := screen(m); !strings.Contains(s, "Rules of thumb") || !strings.Contains(s, "old browser") || strings.Contains(s, "login attempts") {
		t.Errorf("the end of the kinds:\n%s", s)
	}
	run(m, func() tea.Msg { return tea.WindowSizeMsg{Width: 120, Height: 60} })
	if s := screen(m); !strings.Contains(s, "Rules of thumb") || !strings.Contains(s, "login attempts") || !strings.Contains(s, "Kinds of findings") {
		t.Errorf("the kinds in a high window:\n%s", s)
	}
	// They're the end of the help: above them are the keys and what the colours mean.
	press(m, "home")
	if s := screen(m); !strings.Contains(s, "Move") || !strings.Contains(s, "Colours and marks") || strings.Contains(s, "Rules of thumb") {
		t.Errorf("the start of the help:\n%s", s)
	}
	press(m, "end")
	run(m, func() tea.Msg { return tea.WindowSizeMsg{Width: 120, Height: 30} })
	if os.Getenv("TLOG_SHOW") != "" {
		t.Log("\n" + screen(m))
	}
	press(m, "down", "enter") // nothing to choose there
	if m.tab != tabPatterns || m.filterText != "" || m.help {
		t.Fatalf("tab %d, %q", m.tab, m.filterText)
	}
	// Enter shows the requests behind a finding: the fifth is the scanner.
	press(m, "down", "down", "down", "down")
	f := m.found[m.foundList.cursor]
	if f.Kind != patterns.Scanner || f.Who != "203.0.113.7" {
		t.Fatalf("%+v", f)
	}
	press(m, "enter")
	if m.tab != tabRequests || m.filterText != "client:203.0.113.7" || len(m.view) != f.Requests {
		t.Fatalf("tab %d, %q, %d requests, not %d", m.tab, m.filterText, len(m.view), f.Requests)
	}
	// The findings follow the filter: of this client, the scanner and its tool are left.
	press(m, "p")
	if len(m.found) != 2 || m.found[0].Kind != patterns.Scanner || m.found[1].Kind != patterns.ScanTool || m.foundList.cursor != 1 {
		t.Fatalf("%+v", m.found)
	}
	press(m, "home", "down", "enter")
	if m.filterText != "client:203.0.113.7 ua:zgrab" || len(m.view) != f.Requests {
		t.Errorf("%q, %d requests", m.filterText, len(m.view))
	}
	// Each finding's filter can be used, and shows its requests.
	m, _ = browserOn(t, "", writeDemo)
	for i := range 24 {
		press(m, "p", "home")
		for range i {
			press(m, "down")
		}
		if len(m.found) != 24 || m.tab != tabPatterns {
			t.Fatalf("%d findings on tab %d", len(m.found), m.tab)
		}
		f := m.found[i]
		press(m, "enter")
		if m.notice != "" || m.tab != tabRequests || len(m.view) != f.Requests {
			t.Errorf("%s %s: %q shows %d requests, not %d (%s)", f.Kind, f.Who, m.filterText, len(m.view), f.Requests, m.notice)
		}
		run(m, m.setFilter(""))
	}
	// p again goes back to the requests; a filter with nothing in it has no findings.
	m, _ = browserOn(t, "status:599", writeDemo)
	press(m, "p")
	if s := screen(m); !strings.Contains(s, "0 findings") || !strings.Contains(s, "Nothing stands out") {
		t.Errorf("no requests:\n%s", s)
	}
	press(m, "enter", "p")
	if m.tab != tabRequests {
		t.Error("p doesn't go back")
	}
	// Without a country database there's no country column; a narrow window keeps the start of each line.
	m, _ = browserOn(t, "", writeDemo)
	run(m, func() tea.Msg { return tea.WindowSizeMsg{Width: 70, Height: 12} })
	press(m, "p")
	if s := screen(m); strings.Contains(s, " CC ") || !strings.Contains(s, "scanner") || strings.Contains(s, " Last ") ||
		!strings.HasSuffix(strings.TrimRight(strings.Split(s, "\n")[5], " "), "…") {
		t.Errorf("a narrow window:\n%s", s)
	}
	press(m, "end")
	if m.foundList.cursor != 23 || !strings.Contains(screen(m), "old browser") {
		t.Errorf("the last finding:\n%s", screen(m))
	}
}

// The visitors and scanners of the sample log: the scanners are found, the visitors aren't.
func TestPatternsOnSample(t *testing.T) {
	t.Parallel()
	m, _ := browser(t, "")
	press(m, "p")
	scanners := map[string]bool{}
	for _, f := range m.found {
		if f.Kind == patterns.Scanner {
			scanners[f.Who] = true
		}
		if strings.HasPrefix(f.Who, "192.0.2.") && f.Kind != patterns.UnknownHost || f.Who == sample.Home {
			t.Errorf("a visitor: %+v", f)
		}
	}
	// Two of them are in one network, and ask for attack paths: that network is the finding.
	for _, scanner := range []string{"203.0.113.0/24", sample.Scanners[2]} {
		if !scanners[scanner] {
			t.Errorf("%s isn't found: %v", scanner, scanners)
		}
	}
	// The one that asks for the same page of a name without a route is in the finding about those.
	if !slices.ContainsFunc(m.found, func(f patterns.Finding) bool {
		return f.Kind == patterns.UnknownHost && f.Who == sample.NoRouteHost && f.Addresses == 1
	}) {
		t.Errorf("no finding for the host without a route: %+v", m.found)
	}
}

func TestPatternsOfAKind(t *testing.T) {
	t.Parallel()
	m, _ := browserOn(t, "", writeDemo)
	run(m, func() tea.Msg { return tea.WindowSizeMsg{Width: 120, Height: 30} })
	everything := len(m.view)
	press(m, "p")
	if len(m.found) != 24 {
		t.Fatalf("%d findings", len(m.found))
	}
	run(m, m.setFilter("kind:scanner,login-attempts"))
	s := screen(m)
	if len(m.found) != 5 || m.foundAll != 24 || m.tab != tabPatterns ||
		!strings.Contains(s, "Patterns · 5 of 24 findings, kind:scanner,login-attempts") || strings.Contains(s, "scraper") ||
		strings.Contains(s, "kind: is for Patterns") {
		t.Fatalf("%d of %d\n%s", len(m.found), m.foundAll, s)
	}
	for _, f := range m.found {
		if f.Kind != patterns.Scanner && f.Kind != patterns.Logins {
			t.Errorf("%s", f.Kind)
		}
	}
	// The requests aren't chosen by it, and say so, in each of the other tabs.
	if len(m.view) != everything {
		t.Errorf("%d requests, not %d", len(m.view), everything)
	}
	for _, key := range []string{"s", "g", "esc"} {
		press(m, key)
		if s := screen(m); m.tab == tabPatterns || len(m.view) != everything || !strings.Contains(s, "kind: is for Patterns, not the requests") {
			t.Errorf("after %s on tab %d:\n%s", key, m.tab, s)
		}
	}
	// Enter on a finding keeps the kinds, so that p comes back to them.
	press(m, "p", "home", "down", "down", "down", "enter")
	if m.tab != tabRequests || m.filterText != "kind:scanner,login-attempts client:203.0.113.7" || len(m.view) != 38 {
		t.Fatalf("%q shows %d requests on tab %d", m.filterText, len(m.view), m.tab)
	}
	press(m, "p")
	if s := screen(m); len(m.found) != 1 || m.foundAll != 2 || !strings.Contains(s, "Patterns · 1 of 2 findings, kind:scanner,login-attempts") {
		t.Errorf("%d of %d\n%s", len(m.found), m.foundAll, s)
	}
	// Wildcards, a kind left out, quotes, and one that there's nothing of.
	for text, want := range map[string]string{
		"kind:*crawler":               "Patterns · 4 of 24 findings, 'kind:*crawler'",
		"-kind:*crawler -kind:script": "Patterns · 18 of 24 findings, '-kind:*crawler' -kind:script",
		`kind:"AI crawler"`:           "Patterns · 2 of 24 findings, 'kind:AI crawler'",
		"kind:x*":                     "No findings of this kind; without the kind: words there are 24.",
		"kind:scanner kind:scraper":   "two kind: words match none; kind:a,b shows either.",
		"kind:scanner status:599":     "Nothing stands out in these requests.",
	} {
		run(m, m.setFilter(text))
		if s := screen(m); m.notice != "" || !strings.Contains(s, want) {
			t.Errorf("%q: no %q (%s) in\n%s", text, want, m.notice, s)
		}
	}
	// A kind that there isn't is an error, and what was shown stays.
	run(m, m.setFilter("kind:*crawler"))
	press(m, "f")
	typeText(m, " kind:scaner")
	press(m, "enter")
	if s := screen(m); !strings.Contains(m.notice, `no kind "scaner"; the kinds are scanner, login-attempts,`) || len(m.found) != 4 ||
		!strings.Contains(s, "no kind") {
		t.Errorf("%q, %d findings\n%s", m.notice, len(m.found), s)
	}
	// x clears it with the rest.
	press(m, "esc", "esc", "x")
	if m.filterText != "" || len(m.found) != 24 || !strings.Contains(screen(m), "Patterns · 24 findings in the requests") {
		t.Errorf("%q, %d findings\n%s", m.filterText, len(m.found), screen(m))
	}
}

// writeSmallScans writes a log of twelve small scanners, each in a network of its own (3fff::/20 is for
// documentation), each three requests for attack paths that got a 404.
func writeSmallScans(dir string, _, _ int, today time.Time, _ uint64) error {
	at := today.Add(-time.Hour)
	var lines []string
	for i := range patterns.SmallScans + 2 {
		for j, path := range []string{"/.env", "/.git/config", "/.aws/credentials"} {
			lines = append(lines, sample.Line(at.Add(time.Duration(i*10+j)*time.Second), fmt.Sprintf("3fff:%x::1", i+1),
				"shop.example.org", "shop-1", "GET", path, 404, "Mozilla/5.0", "", nil))
		}
	}
	return os.WriteFile(filepath.Join(dir, "access.log"), []byte(strings.Join(lines, "\n")+"\n"), 0o644)
}

// Enter on the one line of the small scans shows them a line each, in the tab; Enter on one of those shows its
// requests.
func TestSmallScansEnter(t *testing.T) {
	t.Parallel()
	m, _ := browserOn(t, "", writeSmallScans)
	run(m, func() tea.Msg { return tea.WindowSizeMsg{Width: 120, Height: 30} })
	press(m, "p")
	if len(m.found) != 1 || !m.found[0].Small || m.found[0].Filter != patterns.SmallScansWord {
		t.Fatalf("%+v", m.found)
	}
	press(m, "enter")
	if m.tab != tabPatterns || m.filterText != patterns.SmallScansWord || len(m.found) != patterns.SmallScans+2 {
		t.Fatalf("tab %d, %q, %d findings", m.tab, m.filterText, len(m.found))
	}
	if s := screen(m); !strings.Contains(s, "12 of 12 findings, kind:small-scans") || !strings.Contains(s, "3fff:1::1 ") {
		t.Errorf("the small scans:\n%s", s)
	}
	f := m.found[m.foundList.cursor]
	press(m, "enter")
	if m.tab != tabRequests || m.filterText != "kind:small-scans "+f.Filter || len(m.view) != 3 {
		t.Errorf("tab %d, %q, %d requests", m.tab, m.filterText, len(m.view))
	}
	// The menu of kinds has them, with how many scanners they are.
	m, _ = browserOn(t, "", writeSmallScans)
	press(m, "p")
	if rows := m.menuRows("kind", ""); !slices.ContainsFunc(rows, func(r menuRow) bool {
		return r.word == patterns.SmallScansWord && r.count == "12"
	}) {
		t.Errorf("the kinds' menu: %+v", rows)
	}
}
