package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/infrahackers/tlog/internal/logs"
	"github.com/infrahackers/tlog/internal/sample"
)

// browserWith opens the browser on a folder with these lines as its access.log.
func browserWith(t *testing.T, lines ...string) (*Model, string) {
	t.Helper()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "access.log"), []byte(strings.Join(lines, "\n")+"\n"), 0o644)
	m := New(Config{Inputs: func() ([]logs.Input, error) { return logs.Inputs([]string{dir}) }, Folder: true, Name: "web1"})
	m.every = 0
	run(m, func() tea.Msg { return tea.WindowSizeMsg{Width: 140, Height: 40} })
	run(m, m.Init())
	return m, dir
}

// Nothing from the log reaches the screen as it is when it could steer the terminal or mislead the reader: not
// in the list, not in the details and not in the raw JSON.
func TestNoControlsOnScreen(t *testing.T) {
	t.Parallel()
	// U+009B is CSI as one character; with U+202E what follows is shown right to left.
	m, _ := browserWith(t, `{"StartUTC":"2026-12-22T10:00:00Z","ClientHost":"192.0.2.1","DownstreamStatus":200,`+
		"\"RequestPath\":\"/a\u009b2Jb\x7fc\u202egnp.exe\u200b\",\"request_User-Agent\":\"x\u009b31m\\u001b[2J\"}")
	if len(m.view) != 1 {
		t.Fatalf("%d requests", len(m.view))
	}
	for _, keys := range [][]string{nil, {"enter"}, {"r"}} {
		press(m, keys...)
		content := m.View().Content
		for _, bad := range []string{"\u009b", "\x7f", "\u202e", "\u200b", "\x1b[2J"} {
			if strings.Contains(content, bad) {
				t.Errorf("after %v: %q is on the screen", keys, bad)
			}
		}
		if !strings.Contains(content, `\x9b2Jb\x7fc\u202egnp.exe\u200b`) {
			t.Errorf("after %v: the path isn't shown escaped", keys)
		}
	}
}

// The details show a path that was cut in the list as its line has it.
func TestDetailsOfLongPath(t *testing.T) {
	t.Parallel()
	path := "/" + strings.Repeat("a", logs.MaxText) + "/the-end"
	m, dir := browserWith(t, sample.Line(time.Now(), "192.0.2.1", "www.example.org", "site-1", "GET", path, 200, "x", "", nil))
	if r := shown(m, 0); !strings.HasSuffix(r.Path, logs.Cut) || len(r.Path) > logs.MaxText+len(logs.Cut) {
		t.Fatalf("a path of %d bytes is kept", len(r.Path))
	}
	press(m, "enter")
	if m.details == nil || m.details.reading || m.details.data == nil {
		t.Fatalf("%+v", m.details)
	}
	rows := detailRows(&m.details.record, m.details.data, false)
	if !strings.HasSuffix(rows[2][1], "/the-end  HTTP/2.0") {
		t.Errorf("request: …%s", rows[2][1][len(rows[2][1])-40:])
	}
	// While its line is read, the details don't say that it's gone; when it is gone, they do.
	os.Remove(filepath.Join(dir, "access.log"))
	press(m, "esc")
	cmd := m.openDetails()
	if s := screen(m); !m.details.reading || strings.Contains(s, "no longer in the log files") {
		t.Error(s)
	}
	run(m, cmd)
	if s := screen(m); m.details.reading || !strings.Contains(s, "no longer in the log files") || !strings.Contains(s, logs.Cut) {
		t.Error(s)
	}
}

// The details show a method and a host that were cut while reading as their line has them, as a path.
func TestDetailsOfLongHostAndMethod(t *testing.T) {
	t.Parallel()
	method, host := strings.Repeat("M", logs.MaxMethod)+"-END", strings.Repeat("h", logs.MaxHost)+".example.org"
	m, _ := browserWith(t, sample.Line(time.Now(), "192.0.2.1", host, "site-1", method, "/", 200, "x", "", nil))
	if r := shown(m, 0); r.Method != method[:logs.MaxMethod]+logs.Cut || r.Host != host[:logs.MaxHost]+logs.Cut {
		t.Fatalf("a method of %d bytes and a host of %d are kept", len(r.Method), len(r.Host))
	}
	press(m, "enter")
	if m.details == nil || m.details.reading || m.details.data == nil {
		t.Fatalf("%+v", m.details)
	}
	rows := detailRows(&m.details.record, m.details.data, false)
	if want := method + " " + host + "/  HTTP/2.0"; rows[2][1] != want {
		t.Errorf("request: %q", rows[2][1])
	}
}

func TestClickBelowTheList(t *testing.T) {
	t.Parallel()
	m, _ := browser(t, "")
	run(m, func() tea.Msg { return tea.WindowSizeMsg{Width: 120, Height: 20} })
	last := 4 + m.listHeight() - 1
	m.Update(tea.MouseClickMsg{X: 5, Y: last, Button: tea.MouseLeft})
	if m.requests.cursor != m.listHeight()-1 {
		t.Fatalf("the last row: cursor %d", m.requests.cursor)
	}
	for y := last + 1; y < 20; y++ { // the counts and the keys
		m.Update(tea.MouseClickMsg{X: 5, Y: y, Button: tea.MouseLeft})
		if m.requests.cursor != m.listHeight()-1 {
			t.Errorf("a click on line %d moved the cursor to %d", y, m.requests.cursor)
		}
	}
	press(m, "g")
	m.Update(tea.MouseClickMsg{X: 5, Y: 19, Button: tea.MouseLeft})
	if m.groupList.cursor != 0 {
		t.Errorf("a click on the keys moved the groups' cursor to %d", m.groupList.cursor)
	}
}

// What was followed on the Requests tab is in the summary's lists when the summary is opened.
func TestSummaryAfterFollowing(t *testing.T) {
	t.Parallel()
	m, dir := browser(t, "")
	press(m, "F")
	later := time.Unix(0, m.log.At(m.log.Len()-1).Time()).Add(time.Second)
	f, _ := os.OpenFile(filepath.Join(dir, "access.log"), os.O_APPEND|os.O_WRONLY, 0)
	for range 400 {
		f.WriteString(sample.Line(later, "192.0.2.99", "new.example.org", "new-1", "GET", "/", 200, "x", "", nil) + "\n")
	}
	f.Close()
	run(m, func() tea.Msg { return tickMsg{} })
	if !m.stale || m.summary.Total != 1300 || m.summary.Hosts[0].Value == "new.example.org" {
		t.Fatalf("stale %v, %d requests, busiest host %s", m.stale, m.summary.Total, m.summary.Hosts[0].Value)
	}
	press(m, "s")
	if m.stale || m.summary.Hosts[0].Value != "new.example.org" || m.summary.Hosts[0].N != 400 {
		t.Errorf("stale %v, busiest host %+v", m.stale, m.summary.Hosts[0])
	}
}

// r while the log is being read doesn't start reading it once more.
func TestOneLoadAtATime(t *testing.T) {
	t.Parallel()
	m, _ := browser(t, "")
	first := m.load()
	id := m.loadID
	if cmd := m.key(key("r")); cmd != nil || m.loadID != id || m.notice != "still reading" {
		t.Errorf("a second load: %d after %d, %q", m.loadID, id, m.notice)
	}
	run(m, first)
	if m.loading {
		t.Fatal("still loading")
	}
	if cmd := m.key(key("r")); cmd == nil || m.loadID != id+1 {
		t.Error("no load after the first was done")
	}
}

// A file that couldn't be read whole is told about, and the rest is shown.
func TestNotesAreShown(t *testing.T) {
	t.Parallel()
	m, dir := browser(t, "")
	os.WriteFile(filepath.Join(dir, "access.log-20200101.gz"), []byte("not gzip"), 0o644)
	press(m, "r")
	if s := screen(m); !strings.Contains(s, "access.log-20200101.gz") || len(m.view) != 900 {
		t.Errorf("%d requests\n%s", len(m.view), s)
	}
}
