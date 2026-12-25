package ui

import (
	"fmt"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/infrahackers/tlog/internal/format"
	"github.com/infrahackers/tlog/internal/summary"
)

func resize(m *Model, width, height int) {
	run(m, func() tea.Msg { return tea.WindowSizeMsg{Width: width, Height: height} })
}

// fieldNames are the names of the menu's fields, in its order.
func fieldNames(m *Model) string {
	var names []string
	for _, f := range m.menuFields() {
		names = append(names, f.name)
	}
	return strings.Join(names, " ")
}

// openField opens the filter's menu on a field.
func openField(t *testing.T, m *Model, name string) {
	t.Helper()
	if !m.editing {
		press(m, "f")
	}
	for m.menu.inField {
		press(m, "esc")
	}
	if !m.menu.open {
		press(m, "down")
	}
	for range len(m.menuFields()) {
		press(m, "up")
	}
	for i, f := range m.menuFields() {
		press(m, "down")
		if f.name == name {
			press(m, "enter")
			if !m.menu.inField || m.menu.list.cursor != 0 || i != strings.Count(fieldNames(m)[:strings.Index(fieldNames(m), name)], " ") {
				t.Fatalf("%s isn't open: %+v", name, m.menu)
			}
			return
		}
	}
	t.Fatalf("no field %s in %s", name, fieldNames(m))
}

func TestMenuFields(t *testing.T) {
	t.Parallel()
	m, _ := browser(t, "status:4xx")
	resize(m, 120, 32)
	press(m, "f")
	s := screen(m)
	if !m.editing || !m.menu.open || m.menu.list.cursor != -1 ||
		fieldNames(m) != "Status Host Path Client Method Agent Referrer Route Time Slow Kind" {
		t.Fatalf("%s: %+v", fieldNames(m), m.menu)
	}
	for _, want := range []string{
		"Filter on", "Status    4xx 149 · 404 127 · 403 22", "Host      shop.example.org · www.example.org · 192.0.2.10",
		"Path      / · /.aws/credentials", "Client    198.51.100.9 · ", "Method    GET 149", "Agent     Mozilla/5.0 zgrab/0.x · curl/8.0",
		"Referrer  https://search.example.com/", "Route     shop-1 · site-1 · none (no route matched)", "Time      since:1h",
		"Slow      slow:1s · slow:5s", "Kind      for Patterns, not the requests",
		"enter Apply  ↓ Fields  esc Close  tab Complete  alt+←→ Word  ctrl+w Delete word",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("no %q in\n%s", want, s)
		}
	}
	if strings.Contains(s, "Time           Client") || strings.Contains(s, "Country") {
		t.Errorf("the requests, or countries, under the menu:\n%s", s)
	}
	// ↓ goes into the fields and ↑ back to the filter line; Enter there applies the filter, as it did.
	press(m, "down", "down")
	if s := screen(m); m.menu.list.cursor != 1 || !strings.Contains(s, "enter Open  ↑↓ Field  esc Close") {
		t.Errorf("%d\n%s", m.menu.list.cursor, s)
	}
	press(m, "up", "up", "up")
	typeText(m, " -client:home")
	if m.menu.list.cursor != -1 || m.input.Value() != "status:4xx -client:home" {
		t.Fatalf("%d %q", m.menu.list.cursor, m.input.Value())
	}
	press(m, "enter")
	if m.editing || m.menu.open || m.filterText != "status:4xx -client:home" || !strings.Contains(screen(m), "Time           Client") {
		t.Errorf("%q editing %v\n%s", m.filterText, m.editing, screen(m))
	}
	// With a country database there's a country, and nginx has no routes; / opens it too, and so does a click.
	m, _ = browserOn(t, "", writeSample, withCountries(t, nil))
	press(m, "/")
	if s := screen(m); !strings.Contains(fieldNames(m), "Client Country Method") || !strings.Contains(s, "Country   NL ") {
		t.Errorf("%s\n%s", fieldNames(m), s)
	}
	m, _ = browserOn(t, "", writeNginx)
	run(m, func() tea.Msg { return tea.MouseClickMsg{X: 5, Y: 1, Button: tea.MouseLeft} })
	if !m.menu.open || strings.Contains(fieldNames(m), "Route") {
		t.Errorf("nginx: %s", fieldNames(m))
	}
	// A click on a field goes to it, a second one opens it; in the menu the lists under it don't take clicks.
	click := func() { run(m, func() tea.Msg { return tea.MouseClickMsg{X: 5, Y: 5, Button: tea.MouseLeft} }) }
	click()
	if m.menu.list.cursor != 1 || m.menu.inField || m.details != nil {
		t.Errorf("a click: %+v", m.menu)
	}
	click()
	if !m.menu.inField || m.menu.field != "host" {
		t.Errorf("a double click: %+v", m.menu)
	}
}

func TestMenuValues(t *testing.T) {
	t.Parallel()
	m, _ := browser(t, "status:4xx")
	resize(m, 120, 32)
	openField(t, m, "Host")
	// The hosts of what's in view, the most common first, with how many requests: what Group by counts.
	groups, count := summary.GroupBy(m.log, m.view, "host", 100)
	rows := m.menuRows("host", "")
	if len(rows) != count || count != 5 {
		t.Fatalf("%d rows, %d hosts", len(rows), count)
	}
	s := screen(m)
	for i, g := range groups {
		if rows[i].label != g.Value || rows[i].count != format.Comma(g.Requests) || rows[i].word != "host:"+g.Value ||
			!strings.Contains(s, fmt.Sprintf("%-16s %10s", g.Value, format.Comma(g.Requests))) {
			t.Errorf("row %d: %+v, and the group %s %d\n%s", i, rows[i], g.Value, g.Requests, s)
		}
	}
	if !strings.Contains(s, "Host:   · 5 values") || !strings.Contains(s, "enter Add  ctrl+n Add as not  ↑↓ Value  esc Fields") {
		t.Errorf("the values:\n%s", s)
	}
	// Typing narrows them, and is a value of its own too: last, when a value fits it.
	typeText(m, "Shop")
	if s := screen(m); m.input.Value() != "status:4xx" || !strings.Contains(s, "Host: Shop  · 2 values") ||
		!strings.Contains(s, "shop.example.org") || strings.Contains(s, "www.example.org") || !strings.Contains(s, "host:Shop") ||
		!strings.Contains(s, "as typed") {
		t.Errorf("narrowed:\n%s", s)
	}
	press(m, "enter")
	if m.filterText != "status:4xx host:shop.example.org" || !m.editing || !m.menu.open || m.menu.inField || m.menu.list.cursor != -1 ||
		m.input.Position() != len(m.filterText) {
		t.Fatalf("%q: %+v", m.filterText, m.menu)
	}
	for _, r := range inView(m) {
		if r.Host != "shop.example.org" || r.Status < 400 {
			t.Fatalf("%s %d in view", r.Host, r.Status)
		}
	}
	// The values are counted again for what's in view now.
	if s := screen(m); !strings.Contains(s, "Host      shop.example.org\n") || !strings.Contains(s, "Route     shop-1\n") {
		t.Errorf("the fields after it:\n%s", s)
	}
	// Ctrl+N adds a value turned around; one with spaces is quoted.
	openField(t, m, "Agent")
	press(m, "down", "ctrl+n")
	if want := "status:4xx host:shop.example.org -ua:curl/8.0"; m.filterText != want {
		t.Fatalf("%q", m.filterText)
	}
	openField(t, m, "Agent")
	typeText(m, "example")
	press(m, "enter")
	if want := "status:4xx host:shop.example.org -ua:curl/8.0 'ua:Mozilla/5.0 (compatible; ExampleBot/2.1)'"; m.filterText != want {
		t.Fatalf("%q", m.filterText)
	}
	for _, r := range inView(m) {
		if !strings.Contains(r.Agent, "ExampleBot") {
			t.Fatalf("%s in view", r.Agent)
		}
	}
	// Enter on the filter line applies and closes, as before.
	press(m, "enter")
	if m.editing || m.menu.open {
		t.Errorf("still editing")
	}
}

func TestMenuOwnValues(t *testing.T) {
	t.Parallel()
	m, _ := browser(t, "")
	resize(m, 120, 32)
	// A pattern is a value of its own, and goes first: it's what Enter adds.
	openField(t, m, "Host")
	typeText(m, "shop.*")
	if rows := m.menuRows("host", "shop.*"); len(rows) != 2 || !rows[0].typed || rows[0].word != "host:shop.*" || rows[1].label != "shop.example.org" {
		t.Fatalf("%+v", rows)
	}
	press(m, "enter")
	openField(t, m, "Path")
	typeText(m, "/wp-*")
	press(m, "enter")
	// The statuses: the classes that are in view first, then the codes.
	openField(t, m, "Status")
	if rows := m.menuRows("status", ""); len(rows) < 2 || rows[0].label != "4xx" || rows[0].word != "status:4xx" ||
		rows[1].label != "404" && rows[1].label != "403" {
		t.Fatalf("the statuses in %d requests: %+v", len(m.view), rows)
	}
	openField(t, m, "Client")
	typeText(m, "203.0.113.0/24")
	press(m, "ctrl+n")
	openField(t, m, "Status")
	typeText(m, "4xx,5xx")
	press(m, "enter")
	if want := "'host:shop.*' 'path:/wp-*' -client:203.0.113.0/24 status:4xx,5xx"; m.filterText != want {
		t.Fatalf("%q", m.filterText)
	}
	// A value that can't be used says why, and isn't added.
	openField(t, m, "Status")
	typeText(m, "abc")
	if s := screen(m); !strings.Contains(s, `status:abc`) || !strings.Contains(s, `"abc" is not a status`) {
		t.Errorf("a wrong status:\n%s", s)
	}
	press(m, "enter")
	if !m.menu.inField || !strings.Contains(m.notice, "is not a status") || strings.Contains(m.filterText, "abc") {
		t.Errorf("%q, %q", m.filterText, m.notice)
	}
	// Backspace takes what was typed away, and then goes back to the fields; so does Esc.
	press(m, "backspace", "backspace", "backspace")
	if !m.menu.inField || m.menu.typed != "" {
		t.Errorf("%+v", m.menu)
	}
	press(m, "backspace")
	if m.menu.inField || m.menuFields()[m.menu.list.cursor].name != "Status" {
		t.Errorf("%+v", m.menu)
	}
	// Time has since: and until:, of which a filter has one each; they can't be turned around.
	run(m, m.setFilter(""))
	openField(t, m, "Time")
	if s := screen(m); !strings.Contains(s, "since:24h") || !strings.Contains(s, "until:today") {
		t.Errorf("time:\n%s", s)
	}
	press(m, "down", "enter")
	openField(t, m, "Time")
	typeText(m, "2h")
	press(m, "ctrl+n")
	if m.filterText != "since:24h" || !strings.Contains(m.notice, "can't be turned around") {
		t.Errorf("%q, %q", m.filterText, m.notice)
	}
	press(m, "enter")
	if m.filterText != "since:2h" {
		t.Errorf("%q", m.filterText)
	}
	openField(t, m, "Time")
	typeText(m, "2026-12-23T10:00")
	press(m, "down", "enter")
	if m.filterText != "since:2h until:2026-12-23T10:00" {
		t.Errorf("%q", m.filterText)
	}
	// Slow, and the kinds, with a - for a space; several kinds with commas are typed.
	run(m, m.setFilter(""))
	openField(t, m, "Slow")
	press(m, "down", "enter")
	openField(t, m, "Kind")
	if s := screen(m); !strings.Contains(s, "login-attempts") || !strings.Contains(s, "for Patterns, not the requests") {
		t.Errorf("kinds:\n%s", s)
	}
	typeText(m, "ai")
	press(m, "enter")
	openField(t, m, "Kind")
	typeText(m, "nothing")
	if s := screen(m); !strings.Contains(s, `no kind "nothing"`) {
		t.Errorf("a wrong kind:\n%s", s)
	}
	press(m, "ctrl+u")
	typeText(m, "scanner,scraper")
	press(m, "ctrl+n")
	if m.filterText != "slow:5s kind:ai-crawler -kind:scanner,scraper" {
		t.Errorf("%q", m.filterText)
	}
	// With a word in the line that can't be used yet, the value is added and the line kept to put right.
	run(m, m.setFilter(""))
	press(m, "esc", "esc", "f")
	typeText(m, "status:abc")
	openField(t, m, "Method")
	press(m, "enter")
	if m.filterText != "" || m.input.Value() != "status:abc method:GET" || !m.editing {
		t.Errorf("%q, %q", m.filterText, m.input.Value())
	}
}

func TestCompletion(t *testing.T) {
	t.Parallel()
	m, _ := browser(t, "")
	resize(m, 120, 32)
	press(m, "f")
	// A field's name.
	typeText(m, "ho")
	press(m, "tab")
	if m.input.Value() != "host:" {
		t.Fatalf("%q", m.input.Value())
	}
	// Its values, from what's in view: those that start with what's typed first; Tab goes on, Shift+Tab back.
	typeText(m, "e")
	press(m, "tab")
	if m.input.Value() != "host:shop.example.org" || !strings.Contains(m.notice, "1 of 4 that fit") {
		t.Fatalf("%q, %q", m.input.Value(), m.notice)
	}
	press(m, "ctrl+w")
	typeText(m, "host:w")
	press(m, "tab")
	if m.input.Value() != "host:www.example.org" || m.input.Position() != len("host:www.example.org") {
		t.Fatalf("%q", m.input.Value())
	}
	press(m, "ctrl+w")
	typeText(m, "host:")
	press(m, "tab")
	first := m.input.Value()
	press(m, "tab")
	second := m.input.Value()
	press(m, "shift+tab")
	hosts, _ := summary.GroupBy(m.log, m.view, "host", 100) // the most common first
	if len(hosts) != 5 || first != "host:"+hosts[0].Value || second != "host:"+hosts[1].Value || m.input.Value() != first {
		t.Errorf("%q, %q, %q", first, second, m.input.Value())
	}
	press(m, "shift+tab")
	if m.input.Value() != "host:"+hosts[4].Value {
		t.Errorf("back from the first: %q", m.input.Value())
	}
	// Several names: Tab goes through them. A - stays, and a value with spaces is quoted.
	press(m, "ctrl+w")
	typeText(m, "-s")
	press(m, "tab")
	one := m.input.Value()
	press(m, "tab")
	two := m.input.Value()
	press(m, "tab")
	if one != "-status:" || two != "-since:" || m.input.Value() != "-slow:" {
		t.Errorf("%q, %q, %q", one, two, m.input.Value())
	}
	press(m, "ctrl+w")
	typeText(m, "status:4xx -ua:exa")
	press(m, "tab")
	if want := "status:4xx -'ua:Mozilla/5.0 (compatible; ExampleBot/2.1)'"; m.input.Value() != want {
		t.Errorf("%q", m.input.Value())
	}
	press(m, "enter")
	if m.editing || m.notice != "" || len(m.view) == 0 {
		t.Fatalf("%q: %q", m.input.Value(), m.notice)
	}
	for _, r := range inView(m) {
		if strings.Contains(r.Agent, "ExampleBot") || r.Status < 400 || r.Status > 499 {
			t.Fatalf("%s %d in view", r.Agent, r.Status)
		}
	}
	// In the middle of the line, the word at the cursor is the one that's completed.
	run(m, m.setFilter(""))
	press(m, "f")
	typeText(m, "meth status:4xx")
	press(m, "ctrl+a", "alt+right", "tab")
	if m.input.Value() != "method: status:4xx" || m.input.Position() != len("method:") {
		t.Errorf("%q at %d", m.input.Value(), m.input.Position())
	}
	typeText(m, "p")
	press(m, "tab")
	if m.input.Value() != "method:POST status:4xx" {
		t.Errorf("%q", m.input.Value())
	}
	// Nothing that fits, a name that isn't one, and the words the menu has itself.
	run(m, m.setFilter(""))
	press(m, "esc", "esc", "f")
	typeText(m, "host:zzz")
	press(m, "tab")
	if m.input.Value() != "host:zzz" || !strings.Contains(m.notice, "nothing in view fits host:zzz") {
		t.Errorf("%q, %q", m.input.Value(), m.notice)
	}
	press(m, "ctrl+w")
	typeText(m, "country")
	press(m, "tab")
	if m.input.Value() != "country" {
		t.Errorf("country without a database: %q", m.input.Value())
	}
	press(m, "ctrl+w")
	typeText(m, "kind:log")
	press(m, "tab")
	typeText(m, " until:")
	press(m, "tab")
	typeText(m, " slow:")
	press(m, "tab")
	if m.input.Value() != "kind:login-attempts until:1h slow:1s" {
		t.Errorf("%q", m.input.Value())
	}
}

func TestWrongWordsShow(t *testing.T) {
	t.Parallel()
	m, _ := browser(t, "status:4xx")
	resize(m, 120, 32)
	press(m, "f")
	typeText(m, " status:abc host:shop.*")
	s := screen(m)
	lines := strings.Split(s, "\n")
	if lines[1] != "filter: status:4xx status:abc host:shop.* " ||
		!strings.HasPrefix(lines[2], ` status: "abc" is not a status, a class such as 4xx or a range such as 400-403`) {
		t.Fatalf("%q\n%q", lines[1], lines[2])
	}
	// Only that word is red.
	raw := strings.Split(m.View().Content, "\n")[1]
	if !strings.Contains(raw, "31") || m.look.red.Render("s") == bold.Render("s") {
		t.Fatalf("no red in %q", raw)
	}
	var reds strings.Builder
	for _, c := range "status:4xx status:abc host:shop.*" {
		_ = c
	}
	for i, piece := range strings.Split(raw, "\x1b[") {
		if i > 0 && strings.Contains(strings.SplitN(piece, "m", 2)[0], "31") {
			reds.WriteString(strings.SplitN(piece, "m", 2)[1])
		}
	}
	if reds.String() != "status:abc" {
		t.Errorf("in red: %q", reds.String())
	}
	if m.filterText != "status:4xx" || len(m.view) != 149 {
		t.Errorf("applied before Enter: %q", m.filterText)
	}
	// Put right, the reason goes and the tabs are back.
	press(m, "alt+left", "alt+left", "alt+right", "backspace", "backspace", "backspace")
	typeText(m, "404")
	if s := screen(m); m.input.Value() != "status:4xx status:404 host:shop.*" || strings.Contains(s, "is not a status") ||
		!strings.Contains(strings.Split(s, "\n")[2], "Requests  s Summary") {
		t.Errorf("%q\n%s", m.input.Value(), s)
	}
	// A quote that isn't closed, a home that isn't known, and a kind that there isn't.
	for text, want := range map[string]string{
		` ua:"Mozilla`: "close the quote", " client:nothing": "client:", " kind:scaner": `no kind "scaner"`, " -since:2h": "can't be turned around",
		" country:NL": "needs a country database",
	} {
		press(m, "ctrl+u")
		typeText(m, "status:4xx"+text)
		if line := strings.Split(screen(m), "\n")[2]; !strings.Contains(line, want) {
			t.Errorf("%q: %q", text, line)
		}
	}
	// A long line shows the part with the cursor.
	resize(m, 60, 20)
	press(m, "ctrl+u")
	typeText(m, strings.Repeat("host:a.example.org ", 6)+"status:abc")
	line := strings.Split(screen(m), "\n")[1]
	if ansi.StringWidth(line) > 60 || !strings.HasPrefix(line, "filter: ") || !strings.HasSuffix(strings.TrimRight(line, " "), "status:abc") {
		t.Errorf("%q", line)
	}
	press(m, "ctrl+a")
	if line := strings.Split(screen(m), "\n")[1]; !strings.HasPrefix(line, "filter: host:a.example.org host:a") {
		t.Errorf("%q", line)
	}
}

func TestWords(t *testing.T) {
	t.Parallel()
	m, _ := browser(t, "")
	press(m, "f")
	text := `status:4xx ua:"Mozilla/5.0 (X11" 'path:/a b' -client:home`
	typeText(m, text)
	// Word by word, where a word in quotes is one word.
	var back []int
	for range 5 {
		press(m, "alt+left")
		back = append(back, m.input.Position())
	}
	if fmt.Sprint(back) != "[45 33 11 0 0]" {
		t.Errorf("back: %v", back)
	}
	var on []int
	for _, key := range []string{"alt+right", "ctrl+right", "alt+f", "alt+right", "alt+right"} {
		press(m, key)
		on = append(on, m.input.Position())
	}
	if fmt.Sprint(on) != "[10 32 44 57 57]" {
		t.Errorf("on: %v", on)
	}
	press(m, "ctrl+left", "alt+b")
	if m.input.Position() != 33 {
		t.Errorf("%d", m.input.Position())
	}
	// Ctrl+W takes the whole word away that the cursor is in, at its start, or after.
	press(m, "right", "right", "ctrl+w")
	if m.input.Value() != `status:4xx ua:"Mozilla/5.0 (X11" -client:home` || m.input.Position() != 33 {
		t.Errorf("%q at %d", m.input.Value(), m.input.Position())
	}
	press(m, "ctrl+w")
	if m.input.Value() != `status:4xx ua:"Mozilla/5.0 (X11"` || m.input.Position() != 32 {
		t.Errorf("%q at %d", m.input.Value(), m.input.Position())
	}
	press(m, "ctrl+w")
	if m.input.Value() != "status:4xx" {
		t.Errorf("%q", m.input.Value())
	}
	typeText(m, "  host:a")
	press(m, "left", "left", "left", "left", "left", "left", "left", "ctrl+w")
	if m.input.Value() != "host:a" || m.input.Position() != 0 {
		t.Errorf("after a word: %q at %d", m.input.Value(), m.input.Position())
	}
	press(m, "alt+backspace", "ctrl+w")
	if m.input.Value() != "" {
		t.Errorf("%q", m.input.Value())
	}
	if s := screen(m); !strings.Contains(s, "alt+←→ Word  ctrl+w Delete word") {
		t.Errorf("the keys:\n%s", s)
	}
}

func TestEscGoesBack(t *testing.T) {
	t.Parallel()
	m, _ := browserOn(t, "", writeDemo)
	for _, key := range []string{"s", "g", "p"} {
		press(m, key)
		if s := screen(m); m.tab == tabRequests || !strings.Contains(s, "esc Back") {
			t.Fatalf("%s: tab %d\n%s", key, m.tab, s)
		}
		press(m, "esc")
		if m.tab != tabRequests {
			t.Errorf("esc after %s: tab %d", key, m.tab)
		}
	}
	// In Patterns it closes the kinds first; in the requests it does nothing.
	press(m, "p", "?", "esc")
	if m.tab != tabPatterns || m.help {
		t.Errorf("tab %d, help %v", m.tab, m.help)
	}
	press(m, "esc", "esc")
	if m.tab != tabRequests || m.details != nil {
		t.Errorf("tab %d", m.tab)
	}
}

// In a small window everything stays inside it: the menu scrolls, and the keys line leaves out what's needed least.
func TestSmallWindows(t *testing.T) {
	t.Parallel()
	for _, size := range [][2]int{{120, 32}, {80, 24}, {60, 20}, {40, 10}} {
		m, _ := browserOn(t, "status:4xx", writeDemo)
		resize(m, size[0], size[1])
		inside := func(what string) string {
			t.Helper()
			s := screen(m)
			lines := strings.Split(s, "\n")
			if len(lines) != size[1] {
				t.Errorf("%dx%d %s: %d lines", size[0], size[1], what, len(lines))
			}
			for _, line := range lines {
				if ansi.StringWidth(line) > size[0] {
					t.Errorf("%dx%d %s: %q is %d wide", size[0], size[1], what, line, ansi.StringWidth(line))
				}
			}
			keys := strings.TrimRight(lines[len(lines)-1], " ")
			if m.keysView() != ansi.Truncate(m.keysView(), size[0], "") {
				t.Errorf("%dx%d %s: the keys are cut: %q", size[0], size[1], what, keys)
			}
			return s
		}
		for _, key := range []string{"", "s", "g", "p"} {
			if key != "" {
				press(m, key)
			}
			// The keys end with the help, which says how many keys the line has no room for.
			if s := strings.TrimRight(inside("tab "+key), " "); !strings.HasSuffix(s, "? Help") && !strings.HasSuffix(s, " more keys") &&
				!strings.HasSuffix(s, " more key") {
				t.Errorf("%dx%d: no ? Help at the end of the keys:\n%s", size[0], size[1], s)
			}
			if key != "" {
				press(m, "esc")
			}
		}
		press(m, "f")
		inside("the fields")
		// The last field comes into view, and the first again.
		for range len(m.menuFields()) {
			press(m, "down")
		}
		if s := inside("the last field"); !strings.Contains(s, " Kind ") || m.menu.list.cursor != len(m.menuFields())-1 {
			t.Errorf("%dx%d: no Kind in\n%s", size[0], size[1], s)
		}
		press(m, "pgup", "pgup", "pgup", "down")
		if s := inside("the first field"); !strings.Contains(s, " Status ") {
			t.Errorf("%dx%d: no Status in\n%s", size[0], size[1], s)
		}
		openField(t, m, "Path")
		press(m, "pgdown", "pgdown", "down", "down")
		s := inside("the paths")
		rows := m.menuRows("path", "")
		if at := m.menu.list.cursor; at < 2 || !strings.Contains(s, ansi.Truncate(rows[at].label, size[0]-16, "")[:5]) {
			t.Errorf("%dx%d: the path at the cursor (%d, %s) isn't in\n%s", size[0], size[1], at, rows[at].label, s)
		}
		typeText(m, strings.TrimPrefix(rows[1].label, "/"))
		inside("narrowed")
		press(m, "enter")
		if !strings.Contains(m.filterText, "path:/") || m.menu.inField {
			t.Errorf("%dx%d: %q", size[0], size[1], m.filterText)
		}
		inside("after adding")
	}
	// At 120 wide with a filter, the keys are all there: those of the tabs are in the tabs line.
	m, _ := browser(t, "status:4xx")
	resize(m, 120, 32)
	lines := strings.Split(screen(m), "\n")
	if got := strings.TrimSpace(lines[31]); got != "enter Details  f Filter  x Clear  4 4xx  5 5xx  n No route  t Time  F Follow  r Reload  q Quit  ? Help" {
		t.Errorf("%q", got)
	}
	if got := strings.TrimSpace(lines[2]); got != "Requests  s Summary  g Group by  p Patterns" {
		t.Errorf("the tabs: %q", got)
	}
	// Narrower, the help says how many keys there's no room for; they still work.
	resize(m, 80, 24)
	if got := strings.TrimSpace(strings.Split(screen(m), "\n")[23]); got != "enter Details  f Filter  x Clear  4 4xx  t Time  q Quit  ? Help, 4 more keys" {
		t.Errorf("at 80 wide: %q", got)
	}
	resize(m, 30, 24)
	if got := strings.TrimSpace(strings.Split(screen(m), "\n")[23]); got != "enter Details  ? Help" {
		t.Errorf("at 30 wide: %q", got)
	}
}
