package ui

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/infrahackers/tlog/internal/filter"
	"github.com/infrahackers/tlog/internal/geo"
	"github.com/infrahackers/tlog/internal/logs"
	"github.com/infrahackers/tlog/internal/mmdb/mmdbtest"
	"github.com/infrahackers/tlog/internal/sample"
	"github.com/infrahackers/tlog/internal/summary"
)

// browser opens the browser on three days of made-up requests, 300 a day, and waits until they're read.
func browser(t *testing.T, filterText string) (*Model, string) {
	t.Helper()
	return browserOn(t, filterText, writeSample)
}

func browserOn(t *testing.T, filterText string, write writer,
	change ...func(*Config)) (*Model, string) {
	t.Helper()
	dir := t.TempDir()
	if err := write(dir, 300, 3, time.Now(), 1); err != nil {
		t.Fatal(err)
	}
	home, _ := filter.ParseNetworks(sample.Home)
	cfg := Config{
		Inputs: func() ([]logs.Input, error) { return logs.Inputs([]string{dir}) },
		Folder: true, Home: home, Name: "web1", Filter: filterText,
	}
	for _, c := range change {
		c(&cfg)
	}
	m := New(cfg)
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
	codes["left"], codes["right"], codes["space"] = tea.KeyLeft, tea.KeyRight, tea.KeySpace
	var mod tea.KeyMod
	for prefix, m := range map[string]tea.KeyMod{"ctrl+": tea.ModCtrl, "alt+": tea.ModAlt, "shift+": tea.ModShift} {
		if rest, ok := strings.CutPrefix(k, prefix); ok && rest != "" {
			k, mod = rest, m
		}
	}
	if code, ok := codes[k]; ok {
		return tea.KeyPressMsg{Code: code, Mod: mod}
	}
	if mod != 0 {
		return tea.KeyPressMsg{Code: []rune(k)[0], Mod: mod}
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
	t.Parallel()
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
	t.Parallel()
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
	// Esc closes the menu of fields first, and then leaves the filter as it was.
	press(m, "esc")
	if !m.editing || m.menu.open || m.input.Value() != "ua:zgrab status:abc" {
		t.Errorf("the first esc: editing %v, %q", m.editing, m.input.Value())
	}
	press(m, "esc")
	if m.editing || m.input.Value() != "ua:zgrab" {
		t.Errorf("esc: %q", m.input.Value())
	}
}

func TestTimeRange(t *testing.T) {
	t.Parallel()
	m, _ := browser(t, "")
	press(m, "t")
	if !strings.Contains(screen(m), "last 24 h") || len(m.view) >= 900 {
		t.Errorf("%d requests", len(m.view))
	}
}

func TestSummaryAndDrillDown(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	later := time.Unix(0, m.log.At(m.log.Len()-1).Time()).Add(time.Second)
	f, _ := os.OpenFile(filepath.Join(dir, "access.log"), os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(sample.Line(later, "192.0.2.9", "shop.example.org", "shop-1", "GET", "/new-5xx", 503, "x", "", nil) + "\n")
	f.WriteString(sample.Line(later, "192.0.2.9", "shop.example.org", "shop-1", "GET", "/new-200", 200, "x", "", nil) + "\n")
	f.Close()
	run(m, func() tea.Msg { return tickMsg{} })
	if len(m.view) != before+1 || shown(m, 0).Path != "/new-5xx" || m.summary.Statuses["5xx"] != fives+1 {
		t.Errorf("%d shown, newest %s", len(m.view), shown(m, 0).Path)
	}
	if m.log.Len() != before+1 || m.log.Kept != "status:5xx" { // what's followed is read with the filter too
		t.Errorf("%d requests, read with %q", m.log.Len(), m.log.Kept)
	}
	if shown(m, m.requests.cursor) != current {
		t.Error("the cursor moved off its request")
	}
	press(m, "F")
	if m.following {
		t.Error("still following")
	}
}

// The followed files are read in the background, one read at a time, and what was read is put in the log on the
// browser's own loop: when the log is being read by something else, at a next tick; when following stopped or the
// log was read again meanwhile, not at all, and it's read again.
func TestFollowInTheBackground(t *testing.T) {
	t.Parallel()
	m, dir := browser(t, "")
	before := m.log.Len()
	later := time.Unix(0, m.log.At(before-1).Time()).Add(time.Second)
	write := func(path string) {
		f, _ := os.OpenFile(filepath.Join(dir, "access.log"), os.O_APPEND|os.O_WRONLY, 0)
		f.WriteString(sample.Line(later, "192.0.2.9", "shop.example.org", "shop-1", "GET", path, 200, "x", "", nil) + "\n")
		f.Close()
	}
	press(m, "F")
	write("/one")
	_, read := m.Update(tickMsg{})
	if read == nil {
		t.Fatal("nothing is read")
	}
	if _, again := m.Update(tickMsg{}); again != nil || m.log.Len() != before {
		t.Fatal("a second read while one is on its way, or the log changed before the read was handed over")
	}
	msg := read()
	done := m.log.Reading() // grouping, say
	run(m, func() tea.Msg { return msg })
	if m.log.Len() != before || m.unadded == nil {
		t.Fatalf("%d requests while the log is being read", m.log.Len())
	}
	done()
	run(m, func() tea.Msg { return tickMsg{} })
	if m.log.Len() != before+1 || m.unadded != nil || shown(m, 0).Path != "/one" {
		t.Fatalf("%d requests after the read was let go", m.log.Len())
	}
	// Stopped while reading: nothing is added, and it's read again when following starts again.
	write("/two")
	_, read = m.Update(tickMsg{})
	press(m, "F")
	run(m, read)
	if m.log.Len() != before+1 {
		t.Fatalf("%d requests after following stopped", m.log.Len())
	}
	press(m, "F")
	run(m, func() tea.Msg { return tickMsg{} })
	if m.log.Len() != before+2 || shown(m, 0).Path != "/two" || len(m.view) != before+2 {
		t.Fatalf("%d requests, %d shown, newest %s", m.log.Len(), len(m.view), shown(m, 0).Path)
	}
	// Read again meanwhile: what was read of the old log is left.
	write("/three")
	_, read = m.Update(tickMsg{})
	old := m.log
	press(m, "r")
	run(m, read)
	if m.log == old || m.log.Len() != before+3 || len(m.view) != before+3 {
		t.Fatalf("%d requests, %d shown", m.log.Len(), len(m.view))
	}
}

// A request followed into a filter that had none is counted before the summary is made again, without its times:
// the Summary tab shows it, and doesn't fall over the empty timeline.
func TestFollowIntoAnEmptySummary(t *testing.T) {
	t.Parallel()
	m, dir := browser(t, "path:/not-yet")
	if len(m.view) != 0 {
		t.Fatalf("%d shown", len(m.view))
	}
	press(m, "F", "s")
	later := time.Now() // nothing was read to come after: the log is read with the filter
	f, _ := os.OpenFile(filepath.Join(dir, "access.log"), os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(sample.Line(later, "192.0.2.9", "shop.example.org", "shop-1", "GET", "/not-yet", 503, "x", "", nil) + "\n")
	f.Close()
	_, read := m.Update(tickMsg{})
	m.Update(read()) // without what follows from it: the summary isn't made again yet
	if m.summary.Total != 1 || len(m.summary.Timeline) != 0 {
		t.Fatalf("total %d, timeline %d", m.summary.Total, len(m.summary.Timeline))
	}
	if s := screen(m); !strings.Contains(s, "Requests: 1") {
		t.Errorf("no count in\n%s", s)
	}
}

func TestClean(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
	for _, width := range []int{60, 80, 120, 200} {
		for _, long := range []bool{false, true} {
			total := 0
			for _, c := range Columns(width, long, true, false, Fits{}) {
				total += c.width + 1
			}
			if total-1 > max(width, 90) {
				t.Errorf("%d: %d", width, total-1)
			}
		}
	}
	has := func(width int) bool {
		for _, c := range Columns(width, false, true, false, Fits{}) {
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
	t.Parallel()
	m, _ := browserOn(t, "", writeNginx)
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
	t.Parallel()
	long := "2a02:a44b:5755:0:d8d:7fd:4a51:54c5"
	width := func(width int, fits Fits, title string) int {
		for _, c := range Columns(width, false, true, false, fits) {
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
	later := time.Unix(0, m.log.At(m.log.Len()-1).Time()).Add(time.Second)
	f.WriteString(sample.Line(later, long, "shop.example.org", "shop-1", "PROPFIND", "/", 200, "x", "", nil) + "\n")
	f.Close()
	press(m, "r")
	if s := screen(m); !strings.Contains(s, long+" ") || !strings.Contains(s, "PROPFIND ") {
		t.Errorf("the whole address or method isn't shown\n%s", s)
	}
}

// withCountries gives the browser a country database for the made-up clients: most in NL, the scanners in DE (with
// a name) and the IPv6 ones in FR; the home address has none.
func withCountries(t *testing.T, meta map[string]any) func(*Config) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "country.mmdb")
	os.WriteFile(path, mmdbtest.File{Metadata: meta, Records: map[string]any{
		"192.0.2.0/24": mmdbtest.Country("NL", ""), "203.0.113.0/24": mmdbtest.Country("DE", "Germany"),
		"2001:db8::/32": mmdbtest.Country("FR", "France"),
	}}.Bytes(), 0o644)
	countries, note, err := geo.Find(path)
	if err != nil {
		t.Fatal(err)
	}
	return func(cfg *Config) { cfg.Countries, cfg.Notice = countries, note }
}

func TestCountries(t *testing.T) {
	t.Parallel()
	dbip := map[string]any{"database_type": "DBIP-Country-Lite", "build_epoch": uint64(time.Now().Add(-100 * 24 * time.Hour).Unix())}
	m, _ := browserOn(t, "", writeSample, withCountries(t, dbip))
	s := screen(m)
	for _, want := range []string{" CC ", "IP Geolocation by DB-IP", "100 days old"} {
		if !strings.Contains(s, want) {
			t.Errorf("no %q in\n%s", want, s)
		}
	}
	for row := range 30 {
		r := shown(m, row)
		want := map[bool]string{true: "NL", false: ""}[strings.HasPrefix(r.Client, "192.0.2.")]
		if strings.HasPrefix(r.Client, "203.0.113.") {
			want = "DE"
		} else if strings.HasPrefix(r.Client, "2001:db8:") {
			want = "FR"
		}
		if r.Country != want {
			t.Fatalf("%s is in %q, not %q", r.Client, r.Country, want)
		}
	}
	// The filter word, and the details.
	press(m, "f")
	typeText(m, "country:de")
	press(m, "enter")
	if len(m.view) == 0 || strings.Contains(screen(m), "days old") {
		t.Fatalf("%d requests\n%s", len(m.view), screen(m))
	}
	for _, r := range inView(m) {
		if r.Country != "DE" {
			t.Fatalf("%s in %q", r.Client, r.Country)
		}
	}
	press(m, "enter")
	if s := screen(m); !strings.Contains(s, "country") || !strings.Contains(s, "DE  Germany") {
		t.Errorf("the details:\n%s", s)
	}
	press(m, "esc", "f")
	for range len("country:de") {
		press(m, "backspace")
	}
	typeText(m, "country:none")
	press(m, "enter")
	if len(m.view) == 0 {
		t.Fatal("no requests without a country")
	}
	for _, r := range inView(m) {
		if r.Country != "" {
			t.Fatalf("%s in %q", r.Client, r.Country)
		}
	}
	press(m, "f")
	for range len("country:none") {
		press(m, "backspace")
	}
	press(m, "enter")
	// The summary has the countries, and Enter on one filters on it.
	total := len(m.view)
	press(m, "s")
	if s := screen(m); !strings.Contains(s, "Country") || !strings.Contains(s, "DE  Germany") || !strings.Contains(s, "none") ||
		!strings.Contains(s, "IP Geolocation by DB-IP") {
		t.Fatalf("the summary:\n%s", s)
	}
	if len(m.summary.Countries) != 4 || m.summary.Countries[0].Value != "NL" {
		t.Fatalf("%v", m.summary.Countries)
	}
	press(m, "tab", "tab", "tab", "tab", "tab", "enter")
	if m.tab != tabRequests || m.filterText != "country:NL" || len(m.view) != m.summary.Countries[0].N || len(m.view) >= total {
		t.Fatalf("%q, %d of %d requests", m.filterText, len(m.view), total)
	}
	// Group by country, after the network; Enter on "none" filters on it.
	press(m, "f")
	for range len("country:NL") {
		press(m, "backspace")
	}
	press(m, "enter", "g", "g", "g")
	if s := screen(m); !strings.Contains(s, "Grouped by country") || len(m.groups) != 4 || !strings.Contains(s, "DE  Germany") {
		t.Fatalf("%d groups\n%s", len(m.groups), s)
	}
	for i, g := range m.groups {
		if g.Value == "" {
			for range i {
				press(m, "down")
			}
			press(m, "enter")
			if m.filterText != "country:none" || len(m.view) != g.Requests {
				t.Errorf("%q, %d requests, not %d", m.filterText, len(m.view), g.Requests)
			}
		}
	}

	// Another database is named as it names itself, and a narrow window has no country column.
	m, _ = browserOn(t, "", writeSample, withCountries(t, nil))
	if s := screen(m); !strings.Contains(s, "countries: A database for the tests") || strings.Contains(s, "DB-IP") {
		t.Errorf("another database:\n%s", s)
	}
	run(m, func() tea.Msg { return tea.WindowSizeMsg{Width: 70, Height: 30} })
	if s := screen(m); strings.Contains(s, " CC ") || !strings.Contains(s, "Host / path") {
		t.Errorf("a narrow window:\n%s", s)
	}
}

// withProviders gives the browser an ASN database for the made-up clients, with the documentation's numbers: the
// most in AS64496, the scanners in AS64497 (without a name) and the IPv6 ones in AS64498; the home address has none.
func withProviders(t *testing.T, meta map[string]any) func(*Config) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "asn.mmdb")
	os.WriteFile(path, mmdbtest.File{Metadata: meta, Records: map[string]any{
		"192.0.2.0/24": mmdbtest.ASN(64496, "Example Networks"), "203.0.113.0/24": mmdbtest.ASN(64497, ""),
		"2001:db8::/32": mmdbtest.ASN(64498, "Example IPv6 Networks"),
	}}.Bytes(), 0o644)
	providers, note, err := geo.FindASN(path)
	if err != nil {
		t.Fatal(err)
	}
	return func(cfg *Config) {
		cfg.Providers = providers
		cfg.Notice = strings.Join(slices.DeleteFunc([]string{cfg.Notice, note}, func(s string) bool { return s == "" }), "; ")
	}
}

// With an ASN database: the provider in the details, asn: in the filter, Group by provider, and the credit once
// for both of DB-IP's databases.
func TestProviders(t *testing.T) {
	t.Parallel()
	m, _ := browserOn(t, "", writeSample, withCountries(t, map[string]any{"database_type": "DBIP-Country-Lite"}),
		withProviders(t, map[string]any{"database_type": "DBIP-ASN-Lite (compat=GeoLite2-ASN)"}))
	if s := screen(m); strings.Count(s, "IP Geolocation by DB-IP") != 1 {
		t.Errorf("the credit:\n%s", s)
	}
	for row := range 30 {
		r := shown(m, row)
		want := map[bool]string{true: "AS64496 Example Networks", false: ""}[strings.HasPrefix(r.Client, "192.0.2.")]
		if strings.HasPrefix(r.Client, "203.0.113.") {
			want = "AS64497"
		} else if strings.HasPrefix(r.Client, "2001:db8:") {
			want = "AS64498 Example IPv6 Networks"
		}
		if r.ASN != want {
			t.Fatalf("%s is in %q, not %q", r.Client, r.ASN, want)
		}
	}
	press(m, "f")
	typeText(m, "asn:64497")
	press(m, "enter")
	if len(m.view) == 0 {
		t.Fatalf("no requests\n%s", screen(m))
	}
	for _, r := range inView(m) {
		if r.ASN != "AS64497" {
			t.Fatalf("%s in %q", r.Client, r.ASN)
		}
	}
	press(m, "enter")
	if s := screen(m); !strings.Contains(s, "provider     AS64497") || !strings.Contains(s, "country      DE  Germany") {
		t.Errorf("the details:\n%s", s)
	}
	press(m, "esc")
	run(m, m.setFilter(`asn:"*ipv6*"`))
	for _, r := range inView(m) {
		if !strings.HasPrefix(r.Client, "2001:db8:") {
			t.Fatalf("%s for asn:*ipv6*", r.Client)
		}
	}
	// Group by provider, after the country; Enter on one filters on its number.
	run(m, m.setFilter(""))
	press(m, "g", "g", "g", "g")
	if s := screen(m); !strings.Contains(s, "Grouped by provider (AS)") || len(m.groups) != 4 || !strings.Contains(s, "AS64496 Example Networks") {
		t.Fatalf("%d groups\n%s", len(m.groups), s)
	}
	g := m.groups[m.groupList.cursor]
	press(m, "enter")
	if m.tab != tabRequests || m.filterText != summary.Term("asn", g.Value) || len(m.view) != g.Requests {
		t.Errorf("%q, %d requests, not %d", m.filterText, len(m.view), g.Requests)
	}
	// The filter's menu has them, and Tab completes the word.
	run(m, m.setFilter(""))
	if f := m.menuField("asn"); f.name != "Provider" {
		t.Errorf("the menu: %+v", f)
	}
	press(m, "f")
	typeText(m, "as")
	press(m, "tab")
	if m.input.Value() != "asn:" {
		t.Errorf("completed to %q", m.input.Value())
	}
}

// Without an ASN database, asn: and Group by provider say how to give one.
func TestNoProviders(t *testing.T) {
	t.Parallel()
	m, _ := browser(t, "")
	press(m, "f")
	typeText(m, "asn:64496")
	press(m, "enter")
	if s := screen(m); !strings.Contains(s, "needs an ASN database") || !strings.Contains(s, "--asn") || m.filterText != "" {
		t.Errorf("%q\n%s", m.filterText, s)
	}
	press(m, "esc", "esc", "g")
	for range len(summary.Fields) + 1 {
		if strings.Contains(screen(m), "by provider") {
			t.Fatal("grouped by provider without a database")
		}
		press(m, "g")
	}
	if m.menuField("asn").key != "" {
		t.Error("a menu field for the providers")
	}
}

// Without a country database nothing shows countries, and asking for them says how to give one.
func TestNoCountries(t *testing.T) {
	t.Parallel()
	m, _ := browser(t, "")
	if s := screen(m); strings.Contains(s, " CC ") || strings.Contains(s, "DB-IP") || strings.Contains(s, "countries") {
		t.Errorf("countries without a database:\n%s", s)
	}
	press(m, "f")
	typeText(m, "country:NL")
	press(m, "enter")
	if s := screen(m); !strings.Contains(s, "needs a country database") || !strings.Contains(s, "--geoip") || m.filterText != "" {
		t.Errorf("%q\n%s", m.filterText, s)
	}
	press(m, "esc", "esc", "s")
	if s := screen(m); strings.Contains(s, "Country") || len(m.sections()) != 5 {
		t.Errorf("the summary:\n%s", s)
	}
	press(m, "g")
	for range len(summary.Fields) + 1 {
		if strings.Contains(screen(m), "by country") {
			t.Fatal("grouped by country without a database")
		}
		press(m, "g")
	}
	press(m, "enter", "enter") // a group, then a request
	if s := screen(m); m.details == nil || strings.Contains(s, "country") {
		t.Errorf("the details:\n%s", s)
	}
	m, _ = browser(t, "country:NL")
	if !strings.Contains(screen(m), "needs a country database") {
		t.Error(screen(m))
	}
}

func TestClearFilter(t *testing.T) {
	t.Parallel()
	m, _ := browser(t, "status:4xx host:shop.*")
	press(m, "t")
	if !strings.Contains(m.keysView(), "Clear") {
		t.Errorf("no x in the keys: %s", ansi.Strip(m.keysView()))
	}
	press(m, "x")
	if m.filterText != "" || m.rangeIndex != 0 || m.input.Value() != "" {
		t.Errorf("not cleared: %q, range %d", m.filterText, m.rangeIndex)
	}
	if strings.Contains(m.keysView(), "Clear") {
		t.Errorf("x in the keys without a filter: %s", ansi.Strip(m.keysView()))
	}
	press(m, "x") // nothing to clear: nothing happens
	if m.filterText != "" || m.notice != "" {
		t.Errorf("%q %q", m.filterText, m.notice)
	}
}

func TestReading(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		p    logs.Progress
		want string
	}{
		{logs.Progress{Done: 2, Inputs: 7, Requests: 1234567, Read: 35, Size: 100}, "reading ████████░░░░░░░░░░░░░░░░  35 % · 2 of 7 files · 1,234,567 requests"},
		{logs.Progress{Done: 1, Inputs: 1, Requests: 10, Read: 120, Size: 100}, "reading ████████████████████████ 100 % · 1 of 1 file · 10 requests"},
		{logs.Progress{Done: 0, Inputs: 1, Requests: 5}, "reading · 0 of 1 file · 5 requests"},
	} {
		if got := Reading(c.p); got != c.want {
			t.Errorf("%+v:\n got %s\nwant %s", c.p, got, c.want)
		}
	}
}

// The lists of requests and of groups take the same keys, and a double click on a row is Enter there.
func TestListKeysAndClicks(t *testing.T) {
	t.Parallel()
	m, _ := browser(t, "")
	click := func(y int) { run(m, func() tea.Msg { return tea.MouseClickMsg{X: 10, Y: y, Button: tea.MouseLeft} }) }
	for _, l := range []struct {
		tab  string
		list *list
		rows func() int
	}{{"", &m.requests, func() int { return len(m.view) }}, {"g", &m.groupList, func() int { return len(m.groups) }}} {
		if l.tab != "" {
			press(m, l.tab)
		}
		rows := l.rows()
		if rows < 3 {
			t.Fatalf("%q: %d rows", l.tab, rows)
		}
		press(m, "end")
		if l.list.cursor != rows-1 {
			t.Errorf("%q, end: %d of %d", l.tab, l.list.cursor, rows)
		}
		press(m, "home", "down", "j", "k")
		if l.list.cursor != 1 {
			t.Errorf("%q, home, down, j, k: %d", l.tab, l.list.cursor)
		}
		press(m, "pgdown", "pgup")
		if l.list.cursor != 1 {
			t.Errorf("%q, a page down and up: %d", l.tab, l.list.cursor)
		}
	}
	press(m, "esc") // back to the requests
	m.requests.cursor, m.requests.top = 0, 0
	click(5)
	if m.requests.cursor != 1 || m.details != nil {
		t.Fatalf("a click: cursor %d, details %v", m.requests.cursor, m.details != nil)
	}
	click(5)
	if m.details == nil {
		t.Fatal("a double click didn't open the details")
	}
	press(m, "esc", "g")
	m.groupList.cursor, m.groupList.top = 0, 0
	value := m.groups[2].Value
	click(7)
	click(7)
	if !strings.Contains(m.filterText, value) {
		t.Errorf("a double click on %q: filter %q", value, m.filterText)
	}
}
