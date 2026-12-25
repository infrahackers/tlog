package ui

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/charmbracelet/colorprofile"
	"github.com/charmbracelet/x/ansi"

	"github.com/infrahackers/tlog/internal/format"
)

// A row of errors shows what's above the usual: a flat number of them is a low line, and the peak stands out.
func TestErrorRow(t *testing.T) {
	t.Parallel()
	// Some 4xx every hour, and one hour with ten times as many.
	values := []int{8, 7, 9, 8, 0, 8, 83, 30, 8, 7}
	bars, peak, usual := ErrorRow(values, len(values))
	if bars != "▁▁▁▁ ▁█▃▁▁" || peak != 83 || usual != 8 {
		t.Errorf("%q, peak %d, usually %d", bars, peak, usual)
	}
	// A handful doesn't fill a cell, and nothing is nothing.
	if bars, peak, usual := ErrorRow([]int{0, 1, 0, 3, 0, 0}, 6); bars != " ▂ ▄  " || peak != 3 || usual != 0 {
		t.Errorf("a handful: %q, peak %d, usually %d", bars, peak, usual)
	}
	// Little difference stays low: the top is at least twice the usual above it.
	if bars, _, _ := ErrorRow([]int{10, 12, 23, 13, 11}, 5); bars != "▁▁▄▁▁" {
		t.Errorf("little difference: %q", bars)
	}
	// Fewer columns than values: a column has the highest of its values, so the peak is never left out.
	wide := make([]int, 96)
	wide[41] = 50
	if bars, _, _ := ErrorRow(wide, 30); strings.Count(bars, "█") != 1 || utf8.RuneCountInString(bars) != 30 {
		t.Errorf("fewer columns: %q", bars)
	}
	if got := Sparkline(wide, 30, 1)[0]; strings.Count(got, "█") != 1 {
		t.Errorf("the requests in fewer columns: %q", got)
	}
	if bars, peak, _ := ErrorRow(nil, 10); bars != "" || peak != 0 {
		t.Errorf("no values: %q", bars)
	}
}

func TestMixAndShare(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		counts [4]int
		width  int
		want   string
	}{
		{[4]int{96, 11, 7, 1}, 12, "░░░░░░░░░▒▓█"}, // one 5xx in 115 still has its cell
		{[4]int{0, 0, 243, 0}, 12, "▓▓▓▓▓▓▓▓▓▓▓▓"},
		{[4]int{1, 1, 1, 1}, 4, "░▒▓█"},
		{[4]int{1, 1, 1, 1}, 3, "   "}, // no room for every class: no bar that leaves one out
		{[4]int{}, 6, "      "},
		{[4]int{5, 0, 5, 0}, 6, "░░░▓▓▓"},
	} {
		if got := mixBar(c.counts, c.width, nil); got != c.want {
			t.Errorf("%v in %d: %q, want %q", c.counts, c.width, got, c.want)
		}
	}
	styles := lookFor(true, colorprofile.ANSI).classes()
	if got := mixBar([4]int{5, 0, 5, 1}, 6, &styles); ansi.Strip(got) != "░░░▓▓█" || !strings.Contains(got, styles[3].Render("█")) {
		t.Errorf("in colour: %q", got)
	}
	for _, c := range []struct {
		n, total int
		want     string
	}{{0, 100, "          "}, {1, 1000, "▏         "}, {766, 1000, "███████▋  "}, {1000, 1000, "██████████"}, {5, 0, "          "}} {
		if got := shareBar(c.n, c.total, 10); got != c.want {
			t.Errorf("%d of %d: %q, want %q", c.n, c.total, got, c.want)
		}
	}
}

func TestTimeAxis(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 12, 20, 14, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		bucket  time.Duration
		buckets int
		want    string
	}{
		{time.Hour, 73, "▏12-20    ▏12-21                  ▏12-22                  ▏12-23"},
		{15 * time.Minute, 96, "▏14:00          ▏18:00                  ▏12-21                  ▏06:00                  ▏12:00"},
		{time.Minute, 60, "▏14:00         ▏14:15         ▏14:30         ▏14:45"},
		{24 * time.Hour, 90, "▏2026-12    ▏2027-01                       ▏2027-02                    ▏2027-03"},
	} {
		if got := timeAxis(start, c.bucket, c.buckets, c.buckets); got != c.want {
			t.Errorf("%v × %d:\n%q, want\n%q", c.bucket, c.buckets, got, c.want)
		}
	}
	// Labels never run into each other, however few columns there are: one that has no room is left out.
	if got := timeAxis(start, time.Hour, 73, 20); got != "▏12-20    ▏12-22" {
		t.Errorf("narrow: %q", got)
	}
}

// The summary has the errors under the requests over time, and from 100 columns which host they belong to.
func TestSummaryShowsTheErrors(t *testing.T) {
	t.Parallel()
	m, _ := browser(t, "")
	resize(m, 120, 40)
	press(m, "s")
	content := m.View().Content
	lines := strings.Split(ansi.Strip(content), "\n")
	// The requests in three lines with their peak before them, then the 4xx, the 5xx and the times.
	if !strings.HasPrefix(lines[7], " 4xx ") || !strings.HasPrefix(lines[8], " 5xx ") || !strings.Contains(lines[9], "▏") ||
		!strings.ContainsAny(lines[7], "▁▂▃▄▅▆▇█") || !strings.Contains(lines[7], "usually ") {
		t.Errorf("the timeline:\n%s", strings.Join(lines[3:10], "\n"))
	}
	peak := 0
	for _, n := range m.summary.Timeline {
		peak = max(peak, n)
	}
	if !strings.HasPrefix(strings.TrimSpace(lines[4]), format.Comma(peak)+" ") {
		t.Errorf("no peak of %d before the requests: %q", peak, lines[4])
	}
	// In their colours, and the requests in none: blue is 3xx.
	if !strings.Contains(content, m.look.yellow.Render("4xx")) || !strings.Contains(content, m.look.red.Render("5xx")) ||
		strings.Contains(strings.Join(strings.Split(content, "\n")[4:7], ""), "\x1b[34m") {
		t.Error("the error rows aren't in their colours, or the requests are blue")
	}
	// As many errors as the summary counted.
	for i, class := range []string{"4xx", "5xx"} {
		total := 0
		for _, n := range m.summary.Errors[i] {
			total += n
		}
		if total != m.summary.Statuses[class] || len(m.summary.Errors[i]) != len(m.summary.Timeline) {
			t.Errorf("%s: %d in the timeline, %d counted", class, total, m.summary.Statuses[class])
		}
	}
	// The hosts with their shares of errors; the classes of a host are no more than its requests.
	header := lines[11]
	if !strings.Contains(header, "Host") || strings.Count(header, "4xx") != 2 || strings.Count(header, "5xx") != 1 || strings.Contains(header, "Mix") {
		t.Errorf("the lists' titles: %q", header)
	}
	for i, h := range m.summary.Hosts {
		c := m.summary.HostClasses[i]
		if sum := c[0] + c[1] + c[2] + c[3]; sum == 0 || sum > h.N {
			t.Errorf("%s: %v of %d", h.Value, c, h.N)
		}
	}
	// The class names of the status list are in their colours too (2xx has the cursor).
	if !strings.Contains(content, m.look.blue.Render(fit("3xx", 9, false))) || !strings.Contains(content, m.look.red.Render(fit("5xx", 9, false))) {
		t.Error("3xx isn't blue or 5xx isn't red in the status list")
	}
	// A wide window has the bars as well, a narrow one neither.
	resize(m, 160, 40)
	if wide := screen(m); !strings.Contains(wide, "5xx Mix") || !strings.ContainsAny(wide, "░▒▓") || !strings.Contains(strings.Split(wide, "\n")[12], "█") {
		t.Errorf("no bars in a wide window:\n%s", wide)
	}
	resize(m, 80, 40)
	if narrow := strings.Split(screen(m), "\n"); strings.Count(narrow[11], "4xx") != 1 || !strings.HasPrefix(narrow[7], " 4xx ") {
		t.Errorf("a narrow window:\n%s", strings.Join(narrow[3:12], "\n"))
	}
}

// Group by never cuts its last column off: what there's no room for is left out whole.
func TestGroupsFitTheWindow(t *testing.T) {
	t.Parallel()
	m, _ := browser(t, "")
	press(m, "g")
	for _, c := range []struct {
		width         int
		with, without []string
	}{
		{200, []string{"Mix", "Hosts", "First", "Last"}, nil},
		{120, []string{"Hosts", "First", "Last"}, []string{"Mix"}},
		{80, []string{"Hosts", "Last"}, []string{"Mix", "First"}},
		{70, []string{"Last"}, []string{"Mix", "First", "Hosts"}},
	} {
		resize(m, c.width, 30)
		lines := strings.Split(screen(m), "\n")
		titles := lines[4]
		for _, title := range c.with {
			if !strings.Contains(titles, " "+title) {
				t.Errorf("%d wide: no %s in %q", c.width, title, titles)
			}
		}
		for _, title := range c.without {
			if strings.Contains(titles, " "+title) {
				t.Errorf("%d wide: %s in %q", c.width, title, titles)
			}
		}
		for _, row := range lines[5:10] {
			row = strings.TrimRight(row, " ")
			if _, err := time.Parse("01-02 15:04", row[max(len(row)-11, 0):]); err != nil || ansi.StringWidth(row) > c.width {
				t.Errorf("%d wide: the last column of %q", c.width, row)
			}
		}
		if c.width == 200 && !strings.ContainsAny(lines[6], "░▒▓█") {
			t.Errorf("no mix in %q", lines[6])
		}
	}
}

// On the row with the cursor a bar is as on the other rows: reversed with the row, a block would be a hole in it
// and the light shade of 2xx the dark one of 4xx.
func TestBarsOnTheCursorsRow(t *testing.T) {
	t.Parallel()
	m, _ := browserOn(t, "", writeDemo)
	resize(m, 200, 50)
	styles := m.look.classes()
	reversed := func(line string) string {
		var b strings.Builder
		for _, piece := range strings.Split(line, "\x1b[")[1:] {
			if params, text, _ := strings.Cut(piece, "m"); strings.Contains(";"+params+";", ";7;") {
				b.WriteString(text)
			}
		}
		return b.String()
	}
	// The summary: the cursor starts on 2xx, whose share is nearly all of the bar.
	press(m, "s")
	row := lineWith(t, m, "2xx ")
	bar := m.look.green.Render(shareBar(m.summary.Statuses["2xx"], m.summary.Total, shareWidth))
	if !strings.Contains(row, bar) || strings.ContainsAny(reversed(row), "█▉▊▋▌▍▎▏░▒▓") || !strings.Contains(reversed(row), "2xx") {
		t.Errorf("the status with the cursor: %q", row)
	}
	// The hosts: the mix of the one with the cursor.
	press(m, "tab")
	host := m.summary.Hosts[0]
	row = lineWith(t, m, host.Value)
	if mix := mixBar(m.summary.HostClasses[0], mixWidth, &styles); !strings.Contains(row, mix) ||
		strings.ContainsAny(reversed(row), "█░▒▓") || !strings.Contains(reversed(row), host.Value) {
		t.Errorf("the host with the cursor: %q", row)
	}
	// Group by: the bar is in the middle of the row, with the cursor on both sides of it.
	press(m, "esc", "g")
	group := m.groups[0]
	row = lineWith(t, m, " "+group.Value+" ")
	if mix := mixBar(group.Statuses, mixWidth, &styles); !strings.Contains(row, mix) || strings.ContainsAny(reversed(row), "█░▒▓") ||
		!strings.Contains(reversed(row), group.Value) || !strings.Contains(reversed(row), time.Unix(0, group.Last).Format("01-02 15:04")) {
		t.Errorf("the group with the cursor: %q", row)
	}
	if got := ansi.StringWidth(row); got != 200 {
		t.Errorf("the row is %d wide", got)
	}
}

// lineWith is the first line of the screen with the text in it, with its styles.
func lineWith(t *testing.T, m *Model, text string) string {
	t.Helper()
	for _, line := range strings.Split(m.View().Content, "\n")[4:] {
		if strings.Contains(ansi.Strip(line), text) {
			return line
		}
	}
	t.Fatalf("no line with %q in\n%s", text, screen(m))
	return ""
}
