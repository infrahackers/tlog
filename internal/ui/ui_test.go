package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/infrahackers/tlog/internal/filter"
	"github.com/infrahackers/tlog/internal/logs"
	"github.com/infrahackers/tlog/internal/sample"
	"github.com/infrahackers/tlog/internal/summary"
)

// browser opens the browser on three days of made-up requests, 300 a day, and waits until they're read.
func browser(t *testing.T, filterText string) (*Model, string) {
	t.Helper()
	return browserOn(t, filterText, sample.Write)
}

func browserOn(t *testing.T, filterText string, write func(string, int, int, time.Time, uint64) error) (*Model, string) {
	t.Helper()
	dir := t.TempDir()
	if err := write(dir, 300, 3, time.Now(), 1); err != nil {
		t.Fatal(err)
	}
	home, _ := filter.ParseNetworks(sample.Home)
	m := New(Config{
		Inputs: func() ([]logs.Input, error) { return logs.Inputs([]string{dir}) },
		Folder: true, Home: home, Name: "web1", Filter: filterText,
	})
	m.every = 0
	run(m, func() tea.Msg { return tea.WindowSizeMsg{Width: 130, Height: 40} })
	run(m, m.Init())
	return m, dir
}

// run carries out a command and what follows from it, as Bubble Tea would, without timers.
func run(m *Model, cmd tea.Cmd) {
	queue := []tea.Cmd{cmd}
	for len(queue) > 0 {
		c := queue[0]
		queue = queue[1:]
		if c == nil {
			continue
		}
		switch msg := c().(type) {
		case nil, tea.QuitMsg:
		case tea.BatchMsg:
			queue = append(queue, msg...)
		default:
			_, next := m.Update(msg)
			queue = append(queue, next)
		}
	}
}

// shown is the request on a row of the list, written out.
func shown(m *Model, row int) logs.Record { return m.log.Record(m.row(row)) }

// inView are the requests in the filter, written out.
func inView(m *Model) []logs.Record {
	var out []logs.Record
	for row := range m.view {
		out = append(out, shown(m, row))
	}
	return out
}

func key(k string) tea.KeyPressMsg {
	codes := map[string]rune{"enter": tea.KeyEnter, "esc": tea.KeyEscape, "up": tea.KeyUp, "down": tea.KeyDown,
		"home": tea.KeyHome, "end": tea.KeyEnd, "pgdown": tea.KeyPgDown, "pgup": tea.KeyPgUp, "tab": tea.KeyTab,
		"backspace": tea.KeyBackspace}
	if code, ok := codes[k]; ok {
		return tea.KeyPressMsg{Code: code}
	}
	r := []rune(k)[0]
	return tea.KeyPressMsg{Code: r, Text: k}
}

func press(m *Model, keys ...string) {
	for _, k := range keys {
		run(m, func() tea.Msg { return key(k) })
	}
}

func typeText(m *Model, text string) {
	for _, r := range text {
		press(m, string(r))
	}
}

func screen(m *Model) string { return ansi.Strip(m.View().Content) }

func TestRequestsNewestFirst(t *testing.T) {
	m, _ := browser(t, "")
	if len(m.view) != 900 || shown(m, 0).Time < shown(m, 899).Time {
		t.Fatalf("%d requests", len(m.view))
	}
	s := screen(m)
	for _, want := range []string{"900 requests in today and 2 days", "skipped 3 lines", "Host / path", "Agent"} {
		if !strings.Contains(s, want) {
			t.Errorf("no %q in\n%s", want, s)
		}
	}
	if lines := strings.Split(s, "\n"); len(lines) != 40 {
		t.Errorf("%d lines", len(lines))
	}
	press(m, "down", "down", "end")
	if m.requests.cursor != 899 {
		t.Errorf("cursor %d", m.requests.cursor)
	}
	press(m, "home", "pgdown")
	if m.requests.cursor < 10 {
		t.Errorf("cursor %d", m.requests.cursor)
	}
}

func TestQuickKeysAndFilter(t *testing.T) {
	m, _ := browser(t, "")
	press(m, "4")
	for _, r := range inView(m) {
		if r.Status < 400 || r.Status >= 500 {
			t.Fatalf("%d in 4xx", r.Status)
		}
	}
	press(m, "4", "n")
	if m.filterText != "route:none" || len(m.view) == 0 || shown(m, 0).Router != "" {
		t.Errorf("%q", m.filterText)
	}
	press(m, "n", "f")
	typeText(m, "ua:zgrab")
	press(m, "enter")
	if m.filterText != "ua:zgrab" || m.editing {
		t.Errorf("%q editing %v", m.filterText, m.editing)
	}
	for _, r := range inView(m) {
		if !strings.Contains(r.Agent, "zgrab") {
			t.Fatalf("%q", r.Agent)
		}
	}
	press(m, "/")
	typeText(m, " status:abc")
	press(m, "enter")
	if !m.editing || !strings.Contains(m.notice, "abc") || m.filterText != "ua:zgrab" {
		t.Errorf("a wrong filter: editing %v, %q, %q", m.editing, m.notice, m.filterText)
	}
	press(m, "esc")
	if m.editing || m.input.Value() != "ua:zgrab" {
		t.Errorf("esc: %q", m.input.Value())
	}
}

func TestTimeRange(t *testing.T) {
	m, _ := browser(t, "")
	press(m, "t")
	if !strings.Contains(screen(m), "last 24 h") || len(m.view) >= 900 {
		t.Errorf("%d requests", len(m.view))
	}
}

func TestSummaryAndDrillDown(t *testing.T) {
	m, _ := browser(t, "")
	press(m, "s")
	s := screen(m)
	for _, want := range []string{"Requests per", "Status", "Client", "scanner?", "home", "Path with most 4xx", "▇"} {
		if !strings.Contains(s, want) {
			t.Errorf("no %q in\n%s", want, s)
		}
	}
	press(m, "tab", "tab", "down", "enter") // the clients: the second busiest
	client := m.summary.Clients[0].Client
	if m.tab != tabRequests || m.filterText != "client:"+client {
		t.Fatalf("tab %d, %q", m.tab, m.filterText)
	}
	for _, r := range inView(m) {
		if r.Client != client {
			t.Fatalf("%s", r.Client)
		}
	}
}

func TestGroupBy(t *testing.T) {
	m, _ := browser(t, "")
	press(m, "g")
	if m.tab != tabGroups || len(m.groups) < 10 || !strings.Contains(screen(m), "Grouped by client") {
		t.Fatalf("tab %d, %d groups\n%s", m.tab, len(m.groups), screen(m))
	}
	press(m, "g")
	if !strings.Contains(screen(m), "client network") {
		t.Fatal(screen(m))
	}
	busiest := m.groups[0].Value
	if !strings.HasSuffix(busiest, "/24") && !strings.HasSuffix(busiest, "/48") {
		t.Fatal(busiest)
	}
	press(m, "enter")
	if m.tab != tabRequests || m.filterText != "client:"+busiest {
		t.Fatalf("%q", m.filterText)
	}
	press(m, "g")
	if len(m.groups) != 1 { // follows the filter
		t.Errorf("%d groups", len(m.groups))
	}
}

func TestDetails(t *testing.T) {
	m, _ := browser(t, "")
	r := shown(m, 0)
	press(m, "enter")
	if m.details == nil {
		t.Fatal("no details")
	}
	s := screen(m)
	for _, want := range []string{"HTTP/2.0", "websecure", "entry point", r.Client} {
		if !strings.Contains(s, want) {
			t.Errorf("no %q in\n%s", want, s)
		}
	}
	press(m, "r")
	if !strings.Contains(screen(m), `"RequestProtocol": "HTTP/2.0"`) {
		t.Error(screen(m))
	}
	press(m, "r", "c")
	if m.details != nil || m.filterText != "client:"+r.Client {
		t.Errorf("%q", m.filterText)
	}
	press(m, "enter", "esc")
	if m.details != nil {
		t.Error("esc")
	}
	rows := DetailRows(&logs.Record{Client: "192.0.2.1", Status: 404}, nil)
	if !strings.Contains(rows[len(rows)-1][1], "no longer in the log files") || rows[4][1] != "no route matched" {
		t.Errorf("%v", rows)
	}
}

func TestFollow(t *testing.T) {
	m, dir := browser(t, "status:5xx")
	before, fives := len(m.view), m.summary.Statuses["5xx"]
	press(m, "down", "down")
	current := shown(m, m.requests.cursor)
	press(m, "F")
	if !m.following || !strings.Contains(screen(m), "following") || m.requests.cursor != 0 {
		t.Fatal("not following")
	}
	press(m, "down", "down")
	// After the newest request: the sample's today runs to midnight.
	later := time.Unix(0, m.log.At(m.log.Len()-1).Time).Add(time.Second)
	f, _ := os.OpenFile(filepath.Join(dir, "access.log"), os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(sample.Line(later, "192.0.2.9", "shop.example.org", "shop-1", "GET", "/new-5xx", 503, "x", "", nil) + "\n")
	f.WriteString(sample.Line(later, "192.0.2.9", "shop.example.org", "shop-1", "GET", "/new-200", 200, "x", "", nil) + "\n")
	f.Close()
	run(m, func() tea.Msg { return tickMsg{} })
	if len(m.view) != before+1 || shown(m, 0).Path != "/new-5xx" || m.summary.Statuses["5xx"] != fives+1 {
		t.Errorf("%d shown, newest %s", len(m.view), shown(m, 0).Path)
	}
	if m.log.Len() != 902 { // both, though only one is shown
		t.Errorf("%d requests", m.log.Len())
	}
	if shown(m, m.requests.cursor) != current {
		t.Error("the cursor moved off its request")
	}
	press(m, "F")
	if m.following {
		t.Error("still following")
	}
}

func TestClean(t *testing.T) {
	if Clean("/a\x1b[31mb\u0085") != `/a\x1b[31mb\x85` || Clean("/fine/é") != "/fine/é" {
		t.Error(Clean("/a\x1b[31mb\u0085"))
	}
	for text, want := range map[string]string{
		"a\u009b2Jb\x7f":                `a\x9b2Jb\x7f`,                // CSI as one character, and DEL
		"/\u202egnp.exe":                `/\u202egnp.exe`,              // the writing direction turned around
		"a\u200bb\ufeffc\u2028d\u00a0e": `a\u200bb\ufeffc\u2028d\xa0e`, // no width, a line separator, a space that isn't one
		"x\U000e0001y":                  `x\U000e0001y`,                // a tag character
		"tab\there":                     `tab\x09here`,
		"日本語 ok ✓ 😀":                    "日本語 ok ✓ 😀",
		"bad\xffbyte":                   "bad\ufffdbyte",
	} {
		if got := Clean(text); got != want {
			t.Errorf("%q: %s, want %s", text, got, want)
		}
	}
}

func TestColumnsFit(t *testing.T) {
	for _, width := range []int{60, 80, 120, 200} {
		for _, long := range []bool{false, true} {
			total := 0
			for _, c := range Columns(width, long, true, Fits{}) {
				total += c.width + 1
			}
			if total-1 > max(width, 90) {
				t.Errorf("%d: %d", width, total-1)
			}
		}
	}
	has := func(width int) bool {
		for _, c := range Columns(width, false, true, Fits{}) {
			if c.title == "Agent" {
				return true
			}
		}
		return false
	}
	if !has(160) || has(80) {
		t.Error("agent column")
	}
}

func TestNginx(t *testing.T) {
	m, _ := browserOn(t, "", sample.WriteNginx)
	s := screen(m)
	if len(m.view) != 900 || strings.Contains(s, "Route") || strings.Contains(s, "no route") || strings.Contains(s, "No route") {
		t.Fatalf("%d requests\n%s", len(m.view), s)
	}
	press(m, "n")
	if m.filterText != "" || !strings.Contains(m.notice, "no routes") {
		t.Errorf("n: %q %q", m.filterText, m.notice)
	}
	press(m, "enter")
	s = screen(m)
	for _, want := range []string{"forwarded", "proxy", "::ffff:10.0.0.8", "when it ended"} {
		if !strings.Contains(s, want) {
			t.Errorf("no %q in\n%s", want, s)
		}
	}
	press(m, "esc", "g", "g", "g", "g", "g") // client, network, host, path, then past route
	if summary.Fields[m.groupField] != "agent" {
		t.Errorf("g goes past route: %s", summary.Fields[m.groupField])
	}
	press(m, "s")
	if strings.Contains(screen(m), "no route") {
		t.Error(screen(m))
	}
}

func TestClientWidth(t *testing.T) {
	long := "2a02:a44b:5755:0:d8d:7fd:4a51:54c5"
	width := func(width int, fits Fits, title string) int {
		for _, c := range Columns(width, false, true, fits) {
			if c.title == title {
				return c.width
			}
		}
		return 0
	}
	if w := width(130, Fits{11, 3}, "Client"); w != 15 {
		t.Errorf("IPv4: %d", w)
	}
	if w := width(130, Fits{len(long), 3}, "Client"); w != len(long) {
		t.Errorf("IPv6: %d", w)
	}
	if w := width(200, Fits{60, 3}, "Client"); w != 39 {
		t.Errorf("at most 39: %d", w)
	}
	if w := width(90, Fits{len(long), 3}, "Client"); w >= len(long) || w < 15 {
		t.Errorf("narrow: %d", w)
	}
	if a, b := width(130, Fits{15, 8}, "Method"), width(130, Fits{15, 40}, "Method"); a != 8 || b != 10 {
		t.Errorf("method: %d %d", a, b)
	}
	if w := width(80, Fits{39, 10}, "Method"); w != 6 {
		t.Errorf("method narrow: %d", w)
	}
	if got := fitMiddle(long, 20); got != "2a02:a44b:…4a51:54c5" {
		t.Errorf("%q", got)
	}
	if got := fitMiddle("192.0.2.1", 15); got != "192.0.2.1      " {
		t.Errorf("%q", got)
	}

	m, dir := browser(t, "")
	f, _ := os.OpenFile(filepath.Join(dir, "access.log"), os.O_APPEND|os.O_WRONLY, 0)
	later := time.Unix(0, m.log.At(m.log.Len()-1).Time).Add(time.Second)
	f.WriteString(sample.Line(later, long, "shop.example.org", "shop-1", "PROPFIND", "/", 200, "x", "", nil) + "\n")
	f.Close()
	press(m, "r")
	if s := screen(m); !strings.Contains(s, long+" ") || !strings.Contains(s, "PROPFIND ") {
		t.Errorf("the whole address or method isn't shown\n%s", s)
	}
}
