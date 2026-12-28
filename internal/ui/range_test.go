package ui

import (
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/infrahackers/tlog/internal/format"
	"github.com/infrahackers/tlog/internal/logs"
	"github.com/infrahackers/tlog/internal/sample"
)

// Only what's in the filter's times is read. When the filter or the time range then starts earlier, the log is
// read again, and not when it starts later.
func TestReadsTheTimesOfTheFilter(t *testing.T) {
	t.Parallel()
	m, dir := browser(t, "since:today")
	today := m.log.Len()
	if today == 0 || today >= 900 || m.log.Since == 0 || len(m.view) != today || !strings.Contains(screen(m), ", read from ") {
		t.Fatalf("%d requests read, %d shown\n%s", today, len(m.view), screen(m))
	}
	loads := m.loadID
	if typeFilter(m, "since:today status:4xx"); m.loadID != loads || m.log.Len() != today {
		t.Error("read again for a filter in the same times")
	}
	if typeFilter(m, "since:1h"); m.loadID != loads {
		t.Error("read again for a filter that starts later")
	}
	if typeFilter(m, "since:yesterday"); m.loadID != loads+1 || m.log.Len() <= today || m.log.Len() >= 900 || len(m.view) != m.log.Len() {
		t.Errorf("for yesterday: read %d times, %d requests, %d shown", m.loadID, m.log.Len(), len(m.view))
	}
	if typeFilter(m, ""); m.loadID != loads+2 || m.log.Len() != 900 || len(m.view) != 900 || m.log.Since != 0 ||
		strings.Contains(screen(m), "read from") {
		t.Errorf("for everything: read %d times, %d requests\n%s", m.loadID, m.log.Len(), screen(m))
	}
	// The time range of t counts too: it's read for the range, and again when the range is taken away.
	press(m, "t")
	if m.loadID != loads+2 || m.log.Len() != 900 {
		t.Error("read again for a time range in what's there")
	}
	press(m, "r")
	day := m.log.Len()
	if day >= 900 || m.log.Since == 0 || len(m.view) != day {
		t.Errorf("r in the last 24 h: %d requests read", day)
	}
	for Ranges[m.rangeIndex].Name != "last 7 days" {
		press(m, "t")
	}
	if m.log.Len() != 900 || len(m.view) != 900 {
		t.Errorf("7 days: %d requests read, %d shown", m.log.Len(), len(m.view))
	}
	// A file that was last written before those times isn't read at all, and the bar counts the ones that were.
	old := time.Now().Add(-72 * time.Hour)
	days, _ := filepath.Glob(filepath.Join(dir, "access.log-*"))
	for _, name := range days {
		os.Chtimes(name, old, old)
	}
	typeFilter(m, "since:today")
	press(m, "r")
	if m.log.Older != 2 || m.log.Len() == 0 || m.log.Len() > today || !strings.Contains(screen(m), "requests today, read from") {
		t.Errorf("%d files not read, %d requests\n%s", m.log.Older, m.log.Len(), strings.SplitN(screen(m), "\n", 2)[0])
	}
}

func typeFilter(m *Model, text string) {
	press(m, "f")
	m.input.SetValue(text)
	press(m, "enter")
}

// Standard input can't be read again, so all of it is kept.
func TestStandardInputIsReadWhole(t *testing.T) {
	t.Parallel()
	lines := sample.Day(time.Now().AddDate(0, 0, -3), 100, rand.New(rand.NewPCG(1, 1)))
	m := New(Config{
		Inputs: func() ([]logs.Input, error) { return logs.Inputs([]string{"-"}) }, Stdin: strings.NewReader(strings.Join(lines, "\n")),
		Filter: "since:today",
	})
	m.every = 0
	run(m, m.Init())
	if m.log.Len() != 100 || m.log.Since != 0 || len(m.view) != 0 {
		t.Errorf("%d requests read, %d shown", m.log.Len(), len(m.view))
	}
	if typeFilter(m, ""); len(m.view) != 100 || m.loadID != 1 {
		t.Errorf("%d shown after reading %d times", len(m.view), m.loadID)
	}
}

// While the log is read again there's no log, so that two don't have to fit in memory; one that then can't be
// read leaves tlog open.
func TestReadingAgainLetsGo(t *testing.T) {
	t.Parallel()
	m, dir := browser(t, "")
	press(m, "g", "enter")
	cmd := m.load()
	if s := screen(m); m.log != nil || m.view != nil || m.matcher != nil || m.groups != nil || !strings.Contains(s, "reading…") {
		t.Fatalf("the log is still there\n%s", s)
	}
	press(m, "down", "enter", "s", "g", "F") // nothing to move in or to open
	run(m, func() tea.Msg { return tickMsg{} })
	run(m, cmd)
	if m.log == nil || len(m.view) == 0 || len(m.view) >= 900 {
		t.Fatalf("not read again: %d shown", len(m.view))
	}
	os.Chmod(filepath.Join(dir, "access.log"), 0)
	defer os.Chmod(filepath.Join(dir, "access.log"), 0o644)
	if os.Getuid() == 0 {
		t.Skip("root reads everything")
	}
	press(m, "r")
	if s := screen(m); m.log != nil || m.err != nil || !strings.Contains(s, "permission denied") || !strings.Contains(s, "couldn't be read") {
		t.Fatalf("a log that can't be read:\n%s", s)
	}
	os.Chmod(filepath.Join(dir, "access.log"), 0o644)
	if press(m, "r"); m.log == nil || len(m.view) == 0 {
		t.Error("not read again after that")
	}
}

// A request that's followed can have started before ones that are there already: it's put in its place, with the
// cursor still on its request, also when that's one that moved.
func TestFollowedInBetween(t *testing.T) {
	t.Parallel()
	m, dir := browser(t, "")
	last := m.log.At(m.log.Len() - 1).Time()
	add := func(at time.Time, path string) {
		t.Helper()
		f, _ := os.OpenFile(filepath.Join(dir, "access.log"), os.O_APPEND|os.O_WRONLY, 0)
		f.WriteString(sample.Line(at, "192.0.2.9", "shop.example.org", "shop-1", "GET", path, 200, "x", "", nil) + "\n")
		f.Close()
		run(m, func() tea.Msg { return tickMsg{} })
		for row := range len(m.view) - 1 {
			if a, b := m.row(row), m.row(row+1); a.Time() < b.Time() {
				t.Fatalf("after %s: row %d is older than the one below it", path, row)
			}
		}
	}
	press(m, "F", "down", "down")
	third := shown(m, 2)
	add(time.Unix(0, last).Add(time.Second), "/newest")
	if len(m.view) != 901 || shown(m, 0).Path != "/newest" || shown(m, m.requests.cursor) != third || m.requests.cursor != 3 {
		t.Fatalf("%d shown, the cursor on row %d", len(m.view), m.requests.cursor)
	}
	// Before the request under the cursor, which moves up in the log for it.
	add(time.Unix(0, third.Time).Add(-time.Millisecond), "/in-between")
	if len(m.view) != 902 || shown(m, 4).Path != "/in-between" || shown(m, m.requests.cursor) != third || m.requests.cursor != 3 {
		t.Fatalf("%d shown, the cursor on row %d, on %s", len(m.view), m.requests.cursor, shown(m, m.requests.cursor).Path)
	}
	add(time.Unix(0, shown(m, 1).Time).Add(-time.Millisecond), "/second")
	if shown(m, 2).Path != "/second" || shown(m, m.requests.cursor) != third || m.requests.cursor != 4 || m.summary.Total != 903 {
		t.Fatalf("the cursor on row %d, on %s; %d in the summary", m.requests.cursor, shown(m, m.requests.cursor).Path, m.summary.Total)
	}
	// With a filter, only what's in it is shown, and the others still count as requests of the log.
	press(m, "home")
	typeFilter(m, "path:/in-between")
	add(time.Unix(0, last).Add(-time.Hour), "/in-between")
	add(time.Unix(0, last).Add(-time.Hour), "/else")
	if len(m.view) != 2 || m.log.Len() != 905 {
		t.Fatalf("%d shown of %d", len(m.view), m.log.Len())
	}
	press(m, "enter")
	if run(m, nil); m.details == nil || m.details.data == nil || m.details.data["RequestPath"] != "/in-between" {
		t.Errorf("the details of a request that moved: %+v", m.details)
	}
}

// While something reads the log in the background, following waits; and what was filtered before the log grew is
// filtered again.
func TestFollowWaitsForReaders(t *testing.T) {
	t.Parallel()
	m, dir := browser(t, "")
	press(m, "F")
	f, _ := os.OpenFile(filepath.Join(dir, "access.log"), os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(sample.Line(time.Now().Add(48*time.Hour), "192.0.2.9", "shop.example.org", "shop-1", "GET", "/new", 200, "x", "", nil) + "\n")
	f.Close()
	done := m.log.Reading()
	if run(m, func() tea.Msg { return tickMsg{} }); m.log.Len() != 900 || len(m.view) != 900 {
		t.Fatalf("followed while the log was read: %d requests", m.log.Len())
	}
	filtering := m.apply() // filters the 900
	msg := filtering()
	done()
	if run(m, func() tea.Msg { return tickMsg{} }); m.log.Len() != 901 || len(m.view) != 901 {
		t.Fatalf("not followed: %d requests, %d shown", m.log.Len(), len(m.view))
	}
	if run(m, func() tea.Msg { return msg }); len(m.view) != 901 || shown(m, 0).Path != "/new" || m.summary.Total != 901 {
		t.Errorf("%d shown after a filter from before, %d in the summary", len(m.view), m.summary.Total)
	}
}

// The sizes aren't kept with a request: the details have them from its line.
func TestSizesFromTheLine(t *testing.T) {
	t.Parallel()
	m, _ := browser(t, "")
	press(m, "enter")
	size := ""
	for _, row := range detailRows(&m.details.record, m.details.data, false) {
		if row[0] == "size" {
			size = row[1]
		}
	}
	if want := "response " + format.Comma(int(m.details.data["DownstreamContentSize"].(float64))) + " B"; !strings.HasSuffix(size, want) {
		t.Errorf("size %q, the line has %s", size, want)
	}
	for _, row := range detailRows(&m.details.record, nil, true) {
		if row[0] == "size" {
			t.Errorf("a size without the line: %s", row[1])
		}
	}
	nginx := logs.Record{Kind: logs.Nginx}
	for _, data := range []map[string]any{{"bytes": "1003"}, {"bytes": 1003.0}} {
		if rows := detailRows(&nginx, data, false); rows[len(rows)-3] != [2]string{"size", "response 1,003 B"} {
			t.Errorf("nginx, bytes as %T: %v", data["bytes"], rows)
		}
	}
}

// Filtering and grouping go on in the background while the log is followed, as in the real browser: neither sees
// a log that's half changed, and in the end everything is shown.
func TestFollowWhileFilteringAndGrouping(t *testing.T) {
	t.Parallel()
	m, dir := browser(t, "")
	press(m, "F")
	f, _ := os.OpenFile(filepath.Join(dir, "access.log"), os.O_APPEND|os.O_WRONLY, 0)
	defer f.Close()
	last := time.Unix(0, m.log.At(m.log.Len()-1).Time())
	pending := make(chan tea.Msg, 100)
	background := func(cmd tea.Cmd) {
		if cmd != nil {
			go func() { pending <- cmd() }()
		}
	}
	waiting := 0
	for round := range 60 {
		at := last.Add(time.Duration(round-30) * time.Minute) // also before what's there
		f.WriteString(sample.Line(at, "192.0.2.9", "shop.example.org", "shop-1", "GET", "/new", 200, "x", "", nil) + "\n")
		background(m.apply())
		background(m.makeGroups())
		waiting += 2
		if _, read := m.Update(tickMsg{}); read != nil {
			background(read) // the files are read beside the rest
			waiting++
		}
		m.View()
		for waiting > 0 {
			select {
			case msg := <-pending:
				waiting--
				if _, next := m.Update(msg); next != nil {
					background(next)
					waiting++
				}
				continue
			default:
			}
			break
		}
	}
	for ; waiting > 0; waiting-- {
		run(m, func() tea.Msg { return <-pending })
	}
	// What was read but not yet added, while the log was being read, goes in at a tick; what came after it is read
	// at the next.
	run(m, func() tea.Msg { return tickMsg{} })
	run(m, func() tea.Msg { return tickMsg{} })
	run(m, m.apply())
	if m.log.Len() != 960 || len(m.view) != 960 || m.summary.Total != 960 {
		t.Errorf("%d requests, %d shown, %d in the summary", m.log.Len(), len(m.view), m.summary.Total)
	}
	for row := range len(m.view) - 1 {
		if m.row(row).Time() < m.row(row+1).Time() {
			t.Fatalf("row %d is older than the one below it", row)
		}
	}
}
