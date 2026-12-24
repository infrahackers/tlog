package ui

import (
	"image/color"
	"regexp"
	"strconv"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/colorprofile"
	"github.com/charmbracelet/x/ansi"
)

// as is what a terminal with this profile gets of a screen: Bubble Tea brings the colours down the same way.
func as(profile colorprofile.Profile, content string) string {
	var b strings.Builder
	w := colorprofile.Writer{Forward: &b, Profile: profile}
	w.WriteString(content)
	return b.String()
}

var white, black = color.RGBA{255, 255, 255, 255}, color.RGBA{0, 0, 0, 255}

// The colours are the terminal's own, except on a light background with 256 colours or more, where the
// terminal's yellow and green are too pale. In 16 colours 4xx stays yellow: never red, which is 5xx.
func TestLookPerProfile(t *testing.T) {
	t.Parallel()
	colours := regexp.MustCompile(`\x1b\[[0-9;]*(3[0-7]|9[0-7]|38;)[0-9;]*m`)
	for _, dark := range []bool{true, false} {
		for _, profile := range []colorprofile.Profile{colorprofile.TrueColor, colorprofile.ANSI256, colorprofile.ANSI,
			colorprofile.ASCII, colorprofile.NoTTY} {
			l := lookFor(dark, profile)
			own := dark || profile < colorprofile.ANSI256
			for i, style := range l.classes() {
				got := as(profile, style.Render("x"))
				want := [][2]string{{"32", "38;5;28"}, {"34", "38;5;26"}, {"33", "38;5;130"}, {"1;31", "1;38;5;160"}}[i]
				code := want[1]
				if own {
					code = want[0]
				}
				switch {
				case profile == colorprofile.NoTTY:
					if got != "x" {
						t.Errorf("dark %v, %v, class %d: %q", dark, profile, i, got)
					}
				case profile == colorprofile.ASCII:
					// No colour: only the bold of 5xx is left.
					if colours.MatchString(got) || (i == 3) != strings.Contains(got, "\x1b[1m") {
						t.Errorf("dark %v, no colour, class %d: %q", dark, i, got)
					}
				case !strings.HasPrefix(got, "\x1b["+code+"m"):
					t.Errorf("dark %v, %v, class %d: %q, want %s", dark, profile, i, got, code)
				}
			}
		}
	}
	// What the darker colours would become when left to be brought down: the reason they aren't.
	if got := as(colorprofile.ANSI, lookFor(false, colorprofile.ANSI256).yellow.Render("x")); !strings.Contains(got, "[31m") {
		t.Logf("the dark orange is no longer brought down to red (%q): 16 colours could have it too", got)
	}
	// NO_COLOR is a terminal without colours, whatever else it says it can do.
	for _, env := range [][]string{{"TERM=xterm-256color", "NO_COLOR=1"}, {"TERM=xterm-256color", "COLORTERM=truecolor", "NO_COLOR=1"}} {
		if got := colorprofile.Env(env); got != colorprofile.ASCII {
			t.Errorf("%v: %v", env, got)
		}
	}
}

// The browser asks the terminal for its background and is told its colours: the look follows both, in any order.
func TestLookFollowsTheTerminal(t *testing.T) {
	t.Parallel()
	m, _ := browser(t, "")
	own, darker := lookFor(true, colorprofile.ANSI), lookFor(false, colorprofile.TrueColor)
	if own.yellow.Render("x") == darker.yellow.Render("x") {
		t.Fatal("one look for both")
	}
	same := func(a, b look) bool {
		return a.yellow.Render("x") == b.yellow.Render("x") && a.green.Render("x") == b.green.Render("x")
	}
	if !same(m.look, own) {
		t.Error("not the terminal's own colours at the start")
	}
	// A terminal that doesn't say what its background is keeps them, with however many colours.
	run(m, func() tea.Msg { return tea.ColorProfileMsg{Profile: colorprofile.TrueColor} })
	if !same(m.look, own) {
		t.Error("darker colours without knowing the background")
	}
	run(m, func() tea.Msg { return tea.BackgroundColorMsg{Color: white} })
	if !same(m.look, darker) {
		t.Error("the terminal's own colours on a light background with many colours")
	}
	if !strings.Contains(m.View().Content, darker.green.Render("200")) {
		t.Error("the rows don't have the look's colours")
	}
	// The counts under the lists have the same colours, and aren't faint: that would make them paler again.
	if content := m.View().Content; !strings.Contains(content, darker.green.Render("2xx")) || !strings.Contains(content, darker.yellow.Render("4xx")) {
		t.Errorf("the counts:\n%q", content[strings.LastIndex(content[:strings.LastIndex(content, "\n")], "\n"):])
	}
	run(m, func() tea.Msg { return tea.ColorProfileMsg{Profile: colorprofile.ANSI} })
	if !same(m.look, own) {
		t.Error("darker colours in 16 colours")
	}
	run(m, func() tea.Msg { return tea.ColorProfileMsg{Profile: colorprofile.ANSI256} })
	run(m, func() tea.Msg { return tea.BackgroundColorMsg{Color: black} })
	if !same(m.look, own) {
		t.Error("darker colours on a dark background")
	}
	// Without colour everything is still there, and the row with the cursor is still reversed.
	plain := as(colorprofile.ASCII, m.View().Content)
	if regexp.MustCompile(`\x1b\[[0-9;]*(3[0-7]|9[0-7]|38;)[0-9;]*m`).MatchString(plain) || !strings.Contains(plain, "\x1b[7m") ||
		!strings.Contains(plain, "\x1b[1m") || !strings.Contains(plain, "\x1b[2m") {
		t.Error("without colour: a colour is left, or reverse, bold or faint is gone")
	}
}

// stripReversed is what of a line isn't drawn reversed.
func stripReversed(line string) string {
	var out strings.Builder
	reversed := false
	for i := 0; i < len(line); i++ {
		if line[i] != 0x1b {
			if !reversed {
				out.WriteByte(line[i])
			}
			continue
		}
		end := strings.IndexByte(line[i:], 'm')
		for _, code := range strings.Split(line[i+2:i+end], ";") {
			switch code {
			case "7":
				reversed = true
			case "", "0", "27":
				reversed = false
			}
		}
		i += end
	}
	return out.String()
}

// line is the row of the request list at a place, as it's drawn.
func line(m *Model, row int) string {
	return strings.Split(m.View().Content, "\n")[4+row-m.requests.top]
}

// The row with the cursor keeps the colour of its status, of a path that failed at the server and of a slow
// duration: reversed like the rest of the row, so as easy to read as on any other row.
func TestSelectedRowKeepsItsColours(t *testing.T) {
	t.Parallel()
	for _, dark := range []bool{true, false} {
		m, _ := browser(t, "-client:home -route:none")
		run(m, func() tea.Msg { return tea.ColorProfileMsg{Profile: colorprofile.TrueColor} })
		if !dark {
			run(m, func() tea.Msg { return tea.BackgroundColorMsg{Color: white} })
		}
		seen := map[int]bool{}
		for row := 0; row < len(m.view) && len(seen) < 4; row++ {
			r := m.log.Record(m.row(row))
			class := r.Status / 100
			if seen[class] || class < 2 || class > 5 {
				continue
			}
			seen[class] = true
			for m.requests.cursor < row {
				press(m, "down")
			}
			got := line(m, row)
			if cell := m.look.status(r.Status).Reverse(true).Render(strconv.Itoa(r.Status)); !strings.Contains(got, cell) {
				t.Errorf("dark %v: the cursor's row has no %q:\n%q", dark, cell, got)
			}
			if path := m.look.red.Reverse(true).Render(Clean(r.Host + r.Path)); class == 5 && !strings.Contains(got, path[:len(path)-len("\x1b[m")]) {
				t.Errorf("dark %v: the path of a 5xx isn't red on the cursor's row:\n%q", dark, got)
			}
			// All of the row is reversed, to the window's edge, and nothing on it is faint.
			if strings.Contains(got, "\x1b[2m") || strings.Contains(got, "\x1b[2;") {
				t.Errorf("dark %v: faint on the cursor's row:\n%q", dark, got)
			}
			if plain := stripReversed(got); strings.TrimSpace(plain) != "" {
				t.Errorf("dark %v: not reversed on the cursor's row: %q", dark, plain)
			}
			// The row above it has the colours as they are.
			if row > 0 {
				press(m, "up")
				if cell := m.look.status(r.Status).Render(strconv.Itoa(r.Status)); !strings.Contains(line(m, row), cell) {
					t.Errorf("dark %v: no %q on a row without the cursor:\n%q", dark, cell, line(m, row))
				}
			}
		}
		if len(seen) < 4 {
			t.Fatalf("only %v in the log", seen)
		}
	}
}

// Rows are quiet where they're all the same: GET, the date and the start of nearly every agent are faint.
func TestQuietRows(t *testing.T) {
	t.Parallel()
	m, _ := browser(t, "-client:home -route:none method:GET ua:Mozilla")
	got, second := line(m, 1), m.log.Record(m.row(1))
	for _, want := range []string{muted.Render("GET"), muted.Render("Mozilla/5.0 "), muted.Render(second.When().Format("01-02 "))} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%q", want, got)
		}
	}
	m, _ = browser(t, "-client:home -route:none method:POST")
	if got := line(m, 1); strings.Contains(got, muted.Render("POST")) || !strings.Contains(got, "POST") {
		t.Errorf("POST is faint, or gone:\n%q", got)
	}
}

// Without a filter the line says so, and doesn't show an example as if it were one; a filter is bold.
func TestFilterLine(t *testing.T) {
	t.Parallel()
	m, _ := browser(t, "")
	second := func() string { return strings.Split(m.View().Content, "\n")[1] }
	if got := second(); got != "filter: "+muted.Render("none · f or / to filter, for example status:4xx host:shop.*") {
		t.Errorf("%q", got)
	}
	run(m, m.setFilter("status:4xx"))
	if got := second(); got != "filter: "+bold.Render("status:4xx")+muted.Render("  · x clears, f changes") {
		t.Errorf("%q", got)
	}
	resize(m, 24, 20)
	if got := second(); got != "filter: "+bold.Render("status:4xx") {
		t.Errorf("narrow: %q", got)
	}
	press(m, "x")
	if got := ansi.Strip(second()); got != "filter: none · f or / t…" {
		t.Errorf("cleared, narrow: %q", got)
	}
}

// The details of a request have its status in the status' colour.
func TestDetailsColours(t *testing.T) {
	t.Parallel()
	m, _ := browser(t, "status:404 -client:home -route:none")
	press(m, "enter")
	run(m, nil)
	if content := m.View().Content; !strings.Contains(content, bold.Render(fit("status", 12, false))+" \x1b[33m404") {
		t.Errorf("no yellow 404 in\n%q", content)
	}
}
