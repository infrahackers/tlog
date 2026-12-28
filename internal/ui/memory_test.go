package ui

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/infrahackers/tlog/internal/logs"
	"github.com/infrahackers/tlog/internal/memory"
	"github.com/infrahackers/tlog/internal/sample"
)

// limited makes the browser keep to a memory limit, with a heap of its own; it gives how often the limit was
// lifted.
func limited(t *testing.T, used *int64) (lifted *int) {
	oldUsed, oldApply, oldLift := heapUsed, applyLimit, liftLimit
	lifted = new(int)
	heapUsed = func() int64 { return *used }
	applyLimit = func(memory.Limit) {}
	liftLimit = func() { *lifted++ }
	t.Cleanup(func() { heapUsed, applyLimit, liftLimit = oldUsed, oldApply, oldLift })
	return lifted
}

// flat is a screen on one line, with single spaces: for texts that are wrapped.
func flat(s string) string { return strings.Join(strings.Fields(s), " ") }

// untilAsked carries out commands as run does, until the memory is asked about or nothing is left; it gives
// what's left to do.
func untilAsked(m *Model, queue ...tea.Cmd) []tea.Cmd {
	for len(queue) > 0 && m.ask == nil {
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
	return queue
}

// sampleFolder is a folder with today's log and two rotated days, last written a day and two days ago.
func sampleFolder(t *testing.T) (Config, string) {
	dir := t.TempDir()
	if err := writeSample(dir, 300, 3, time.Now(), 1); err != nil {
		t.Fatal(err)
	}
	files, _ := logs.Folder(dir)
	if len(files) != 3 {
		t.Fatalf("%d files", len(files))
	}
	for i, file := range files[:2] {
		at := time.Now().Add(-time.Duration(2-i)*24*time.Hour - time.Hour)
		if err := os.Chtimes(file, at, at); err != nil {
			t.Fatal(err)
		}
	}
	return Config{Inputs: func() ([]logs.Input, error) { return logs.Inputs([]string{dir}) }, Folder: true, Name: "web1"}, dir
}

// Before reading what would take more than the limit, the browser asks; each choice does what it says.
func TestMemoryAskedBefore(t *testing.T) {
	used := int64(1 << 20)
	lifted := limited(t, &used)
	cfg, _ := sampleFolder(t)
	cfg.Memory = memory.Limit{Bytes: 8 << 20, Available: 16 << 20} // less than tlog takes whatever it reads
	start := func(width, height int) (*Model, []tea.Cmd) {
		m := New(cfg)
		m.every = 0
		resize(m, width, height)
		return m, untilAsked(m, m.Init())
	}

	m, rest := start(120, 32)
	if m.ask == nil || m.ask.during || m.log != nil {
		t.Fatalf("not asked: %+v", m.ask)
	}
	s := screen(m)
	for _, want := range []string{
		"These 3 files are ", "; to read them tlog takes about 16 MB of memory, more than the limit of 8 MB (16 MB available).",
		"enter read them anyway", "2 only the last 24 hours", "7 only the last 7 days", "q quit", "--max-memory 2G (0 for none)",
		"waiting for your answer", "enter Read anyway 2 Last 24 h 7 Last 7 days q Quit",
	} {
		if !strings.Contains(flat(s), want) {
			t.Errorf("no %q in\n%s", want, s)
		}
	}
	if os.Getenv("TLOG_SHOW") != "" {
		t.Log("\n" + s)
	}
	// Other keys do nothing; Enter reads it all, without a limit for this once.
	press(m, "f", "x", "s", "c", "r", "F")
	if m.ask == nil || m.editing || m.tab != tabRequests || m.following {
		t.Fatal("another key did something")
	}
	press(m, "enter")
	if rest = untilAsked(m, rest...); m.ask != nil || m.log == nil || m.log.Len() != 900 || !m.unlimited || *lifted != 1 || m.log.Stopped {
		t.Fatalf("after enter: %+v, lifted %d", m.ask, *lifted)
	}
	if s := screen(m); strings.Contains(s, "Memory") || strings.Contains(s, "INCOMPLETE") || !strings.Contains(s, "enter Details") {
		t.Errorf("after reading:\n%s", s)
	}
	// Reading again asks again.
	if rest = untilAsked(m, m.key(tea.KeyPressMsg{Code: 'r', Text: "r"})); m.ask == nil || m.unlimited {
		t.Fatal("r didn't ask")
	}

	// 2: only the last 24 hours, which is one file; that's asked about too here, as the limit is so low.
	if cmd := m.key(tea.KeyPressMsg{Code: '2', Text: "2"}); cmd == nil || Ranges[m.rangeIndex].Since != "24h" || m.ask != nil {
		t.Fatalf("2: range %q", Ranges[m.rangeIndex].Name)
	} else if rest = untilAsked(m, cmd); m.ask == nil || !strings.Contains(m.ask.text, "This file is ") ||
		!strings.Contains(m.ask.text, "to read it tlog takes about") {
		t.Fatalf("after 2: %+v", m.ask)
	}
	press(m, "enter")
	untilAsked(m, rest...)
	if m.log == nil || m.log.Older != 2 || m.log.Since == 0 || m.log.Len() == 0 || m.log.Len() > 300 || !strings.Contains(screen(m), "last 24 h") {
		t.Fatalf("the last 24 hours: %d requests, %d files left out\n%s", m.log.Len(), m.log.Older, screen(m))
	}

	// 7: the last 7 days, here all three files.
	m, rest = start(80, 24)
	s = screen(m)
	for _, line := range strings.Split(s, "\n") {
		if ansi.StringWidth(line) > 80 {
			t.Errorf("%q is wider than the window", line)
		}
	}
	if !strings.Contains(flat(s), "more than the limit of 8 MB (16 MB available)") || !strings.Contains(flat(s), "7 only the last 7 days") {
		t.Errorf("at 80 columns:\n%s", s)
	}
	if os.Getenv("TLOG_SHOW") != "" {
		t.Log("\n" + s)
	}
	cmd := m.key(tea.KeyPressMsg{Code: '7', Text: "7"})
	if rest = untilAsked(m, cmd); m.ask == nil || Ranges[m.rangeIndex].Since != "7d" || !strings.Contains(m.ask.text, "These 3 files") {
		t.Fatalf("after 7: %+v", m.ask)
	}
	// q quits.
	if cmd := m.key(tea.KeyPressMsg{Code: 'q', Text: "q"}); cmd == nil {
		t.Fatal("q does nothing")
	} else if _, ok := cmd().(tea.QuitMsg); !ok {
		t.Error("q doesn't quit")
	}

	// A limit that's high enough, and no limit, ask nothing.
	for _, limit := range []memory.Limit{{Bytes: 512 << 20}, {}} {
		cfg.Memory = limit
		m, _ = start(120, 32)
		if m.ask != nil || m.log == nil || m.log.Len() != 900 || m.unlimited || *lifted != 2 {
			t.Errorf("limit %d: asked %v, lifted %d", limit.Bytes, m.ask != nil, *lifted)
		}
	}
}

// halves gives a text in two parts, the second when it's let go.
type halves struct {
	parts [2]string
	at    int
	gone  chan struct{}
}

func (h *halves) Read(p []byte) (int, error) {
	if h.at == 1 {
		<-h.gone
	}
	if h.at == 2 {
		return 0, io.EOF
	}
	n := copy(p, h.parts[h.at])
	if h.parts[h.at] = h.parts[h.at][n:]; h.parts[h.at] == "" {
		h.at++
	}
	return n, nil
}

// While reading takes more than the limit, it waits for an answer: to go on, or to show what there is.
func TestMemoryAskedWhileReading(t *testing.T) {
	used := int64(200 << 20)
	lifted := limited(t, &used)
	var lines []string
	at := time.Now().Add(-time.Hour)
	for i := range 3000 {
		lines = append(lines, sample.Line(at.Add(time.Duration(i)*time.Second), "192.0.2.9", "shop.example.org", "shop-1", "GET", "/page", 200, "x", "", nil))
	}
	half := strings.Join(lines, "\n") + "\n"
	for _, key := range []string{"c", "s"} {
		in := &halves{parts: [2]string{half, half}, gone: make(chan struct{})}
		m := New(Config{
			Inputs: func() ([]logs.Input, error) { return logs.Inputs([]string{"-"}) }, Stdin: in, Name: "web1",
			Memory: memory.Limit{Bytes: 100 << 20, Available: 200 << 20},
		})
		m.every = 0
		resize(m, 120, 32)
		rest := untilAsked(m, m.Init())
		if m.ask == nil || !m.ask.during {
			t.Fatalf("not asked: %+v", m.ask)
		}
		s := screen(m)
		for _, want := range []string{
			"Reading has tlog at 200 MB of memory by now, more than the limit of 100 MB (200 MB available); 0 of 1 file and ", " requests are read.",
			"c continue, without a limit for this once", "s stop reading, and show what is read so far", "q quit",
			"c Continue s Stop and show q Quit",
		} {
			if !strings.Contains(flat(s), want) {
				t.Errorf("no %q in\n%s", want, s)
			}
		}
		if os.Getenv("TLOG_SHOW") != "" {
			t.Log("\n" + s)
		}
		close(in.gone)
		press(m, "enter", "2", "7", "x") // not keys of this question
		if m.ask == nil {
			t.Fatal("another key answered")
		}
		press(m, key)
		rest = untilAsked(m, rest...)
		if m.ask != nil || m.log == nil || len(rest) != 0 {
			t.Fatalf("%s: no log", key)
		}
		s = screen(m)
		switch key {
		case "c":
			if m.log.Len() != 6000 || m.log.Stopped || !m.unlimited || *lifted != 1 || strings.Contains(s, "INCOMPLETE") {
				t.Errorf("continue: %d requests, lifted %d\n%s", m.log.Len(), *lifted, s)
			}
		case "s":
			if m.log.Len() == 0 || m.log.Len() >= 3000 || !m.log.Stopped || m.unlimited || *lifted != 1 ||
				!strings.Contains(strings.Split(s, "\n")[0], "INCOMPLETE: stopped at the memory limit") ||
				!strings.Contains(s, "reading was stopped at the memory limit: this is not the whole log") {
				t.Errorf("stop: %d requests, lifted %d\n%s", m.log.Len(), *lifted, s)
			}
			// It stays said after the notice is gone, and such a log isn't followed.
			press(m, "down", "F")
			if s := screen(m); m.following || !strings.Contains(s, "INCOMPLETE") || !strings.Contains(s, "nothing to follow: reading was stopped") {
				t.Errorf("after F:\n%s", s)
			}
		}
	}
}

// Following that takes the log past the limit stops, and says so once.
func TestFollowStopsAtTheLimit(t *testing.T) {
	used := int64(10 << 20)
	limited(t, &used)
	m, dir := browserOn(t, "", writeSample, func(c *Config) { c.Memory = memory.Limit{Bytes: 100 << 20, Available: 200 << 20} })
	if m.ask != nil || m.log == nil {
		t.Fatal("asked, or nothing read")
	}
	add := func(path string) {
		t.Helper()
		later := time.Unix(0, m.log.At(m.log.Len()-1).Time()).Add(time.Second)
		f, err := os.OpenFile(filepath.Join(dir, "access.log"), os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString(sample.Line(later, "192.0.2.9", "shop.example.org", "shop-1", "GET", path, 200, "x", "", nil) + "\n")
		f.Close()
		run(m, func() tea.Msg { return tickMsg{} })
	}
	press(m, "F")
	add("/one")
	if !m.following || m.log.Len() != 901 || m.notice != "" {
		t.Fatalf("under the limit: following %v, %q", m.following, m.notice)
	}
	used = 150 << 20
	add("/two")
	s := screen(m)
	if m.following || m.log.Len() != 902 || shown(m, 0).Path != "/two" ||
		!strings.Contains(s, "following stopped: tlog takes 150 MB of memory by now, more than the limit of 100 MB (200 MB available); --max-memory raises it") {
		t.Fatalf("past the limit: following %v\n%s", m.following, s)
	}
	// It doesn't come back by itself, and what was added stays.
	add("/three")
	if m.following || m.log.Len() != 902 {
		t.Errorf("following %v, %d requests", m.following, m.log.Len())
	}
}

// The top bar says how much memory tlog takes, of how much it may: the figure that the limit is about.
func TestMemoryInTheTopBar(t *testing.T) {
	used := int64(38 << 20)
	limited(t, &used)
	withLimit := func(bytes int64) func(*Config) { return func(c *Config) { c.Memory = memory.Limit{Bytes: bytes} } }
	top := func(m *Model) string { return strings.TrimRight(strings.Split(screen(m), "\n")[0], " ") }
	m, _ := browserOn(t, "", writeSample, withLimit(512<<20))
	resize(m, 120, 32)
	if got := top(m); got != " tlog — web1 · 900 requests in today and 2 days · all days · 38 MB of 512 MB" {
		t.Errorf("%q", got)
	}
	warning := barLine.Foreground(m.look.yellow.GetForeground()).Render("38 MB of 512 MB")
	if strings.Contains(m.View().Content, warning) || barLine.Render("x") == barLine.Foreground(m.look.yellow.GetForeground()).Render("x") {
		t.Error("a warning at 38 MB of 512 MB, or no colour to warn with")
	}
	// It's looked at again every while, and when something happens; above 80 % of the limit it's yellow.
	used = 409 << 20
	run(m, func() tea.Msg { return memoryMsg{} })
	if got := top(m); !strings.HasSuffix(got, "· all days · 409 MB of 512 MB") || m.memoryNear() {
		t.Errorf("at 80 %%: %q, near %v", got, m.memoryNear())
	}
	used = 450 << 20
	press(m, "s") // nothing that changes the memory
	if got := top(m); !strings.HasSuffix(got, "409 MB of 512 MB") {
		t.Errorf("%q", got)
	}
	press(m, "4") // filters again
	if got := top(m); !strings.HasSuffix(got, "· all days · 450 MB of 512 MB") || !m.memoryNear() ||
		!strings.Contains(m.View().Content, barLine.Foreground(m.look.yellow.GetForeground()).Render("450 MB of 512 MB")) {
		t.Errorf("above 80 %%: %q\n%q", got, strings.Split(m.View().Content, "\n")[0])
	}
	// Following comes after it, and looks at it at each tick.
	press(m, "F")
	used = 455 << 20
	run(m, func() tea.Msg { return tickMsg{} })
	if got := top(m); !strings.HasSuffix(got, "· all days · 455 MB of 512 MB · following") {
		t.Errorf("%q", got)
	}
	// In a narrow window it's the first to go: the rest is as it was without it.
	for width := 20; width <= 130; width++ {
		resize(m, width, 32)
		got := top(m)
		m.used = 0
		without := top(m)
		m.used = used
		if !strings.Contains(got, "455 MB") && got != without {
			t.Fatalf("width %d: %q without the memory, %q before there was one", width, got, without)
		}
		if ansi.StringWidth(got) > width {
			t.Fatalf("width %d: %q is wider", width, got)
		}
	}
	resize(m, 70, 32)
	if got := top(m); strings.Contains(got, "MB") || !strings.Contains(got, "all days · following") {
		t.Errorf("at 70 columns: %q", got)
	}
	// Without a limit there's only what it takes, and never a warning.
	used = 3 << 30
	m, _ = browserOn(t, "", writeSample, withLimit(0))
	resize(m, 120, 32)
	if got := top(m); got != " tlog — web1 · 900 requests in today and 2 days · all days · 3.0 GB" || m.memoryNear() {
		t.Errorf("without a limit: %q", got)
	}
	// While reading it's there with the bar of how far reading is.
	used = 100 << 20
	_, _ = m.Update(progressMsg{load: m.loadID, text: "reading ████"})
	if got := top(m); !strings.HasSuffix(got, "· all days · 100 MB · reading ████") {
		t.Errorf("while reading: %q", got)
	}
}

// Looking for patterns and Group by keep to the limit as reading does: past it they ask, and stopped they show
// nothing of what they found, but say why. Once it was agreed to go past the limit, the log isn't asked about
// again.
func TestMemoryAskedAfterReading(t *testing.T) {
	used := int64(10 << 20)
	lifted := limited(t, &used)
	m, _ := browserOn(t, "", writeSample, func(c *Config) { c.Memory = memory.Limit{Bytes: 100 << 20, Available: 200 << 20} })
	if m.ask != nil || m.log == nil {
		t.Fatal("asked, or nothing read")
	}
	used = 200 << 20
	ask := func(t *testing.T, cmd tea.Cmd, text string) []tea.Cmd {
		t.Helper()
		rest := untilAsked(m, cmd)
		if m.ask == nil || !m.ask.during {
			t.Fatalf("not asked: %+v", m.ask)
		}
		s := screen(m)
		for _, want := range []string{
			text + " has tlog at 200 MB of memory by now, more than the limit of 100 MB (200 MB available).",
			"c continue, without a limit for this log", "s stop " + strings.ToLower(text[:1]) + text[1:] + ", and show nothing of it",
			"q quit", "c Continue s Stop q Quit", "waiting for your answer",
		} {
			if !strings.Contains(flat(s), want) {
				t.Errorf("no %q in\n%s", want, s)
			}
		}
		if os.Getenv("TLOG_SHOW") != "" {
			t.Log("\n" + s)
		}
		press(m, "enter", "2", "7", "x") // not keys of this question
		if m.ask == nil {
			t.Fatal("another key answered")
		}
		return rest
	}

	// s: nothing found shows, and why.
	rest := ask(t, m.showTab(tabPatterns), "Looking for patterns")
	press(m, "s")
	run(m, tea.Batch(rest...))
	s := screen(m)
	if m.ask != nil || len(m.found) != 0 || m.unlimited || *lifted != 0 || strings.Contains(s, "waiting") ||
		!strings.Contains(s, "Patterns · stopped at the memory limit") ||
		!strings.Contains(flat(s), "Looking for patterns was stopped at the memory limit, so nothing of it shows") ||
		strings.Contains(s, "findings") {
		t.Fatalf("after s:\n%s", s)
	}
	if os.Getenv("TLOG_SHOW") != "" {
		t.Log("\n" + s)
	}
	// Back to the tab asks again; c finds them all, without a limit for this log.
	m.showTab(tabRequests)
	rest = ask(t, m.showTab(tabPatterns), "Looking for patterns")
	press(m, "c")
	run(m, tea.Batch(rest...))
	if s := screen(m); m.ask != nil || len(m.found) == 0 || !m.unlimited || *lifted != 1 || strings.Contains(s, "stopped") {
		t.Fatalf("after c: %d found\n%s", len(m.found), s)
	}
	// So Group by doesn't ask.
	run(m, m.showTab(tabGroups))
	if m.ask != nil || len(m.groups) == 0 || *lifted != 1 {
		t.Fatalf("grouping asked again: %+v", m.ask)
	}

	// Read again, the log is asked about again: by Group by too, on its own.
	used = 10 << 20
	m.showTab(tabRequests)
	run(m, m.load())
	used = 200 << 20
	rest = ask(t, m.showTab(tabGroups), "Grouping by client")
	if m.unlimited || *lifted != 1 {
		t.Fatalf("read again: unlimited %v, lifted %d", m.unlimited, *lifted)
	}
	press(m, "s")
	run(m, tea.Batch(rest...))
	s = screen(m)
	if m.ask != nil || len(m.groups) != 0 || !strings.Contains(s, "Grouped by client · stopped at the memory limit") ||
		!strings.Contains(flat(s), "Grouping by client was stopped at the memory limit, so nothing of it shows") {
		t.Fatalf("after s:\n%s", s)
	}
}
