package ui

import (
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/infrahackers/tlog/internal/format"
	"github.com/infrahackers/tlog/internal/logs"
	"github.com/infrahackers/tlog/internal/sample"
)

// The log is read with the filter of that moment: what it leaves out isn't kept. A filter that only asks more
// is answered from what was read; one that lost a word reads again.
func TestReadWithTheFilter(t *testing.T) {
	t.Parallel()
	all, _ := browser(t, "")
	want := func(text string) []logs.Record {
		t.Helper()
		run(all, all.setFilter(text))
		if all.log.Len() != 900 || all.log.Kept != "" {
			t.Fatalf("%d requests read with %q", all.log.Len(), all.log.Kept)
		}
		return inView(all)
	}
	m, _ := browser(t, "status:4xx")
	fours := want("status:4xx")
	if m.log.Len() != len(fours) || m.log.Len() >= 900 || m.log.Kept != "status:4xx" || !slices.Equal(inView(m), fours) {
		t.Fatalf("%d requests of %d, read with %q", m.log.Len(), len(fours), m.log.Kept)
	}
	if s := screen(m); !strings.Contains(strings.Split(s, "\n")[0], format.Comma(len(fours))+" requests in today and 2 days, read with status:4xx") {
		t.Errorf("the top bar:\n%s", s)
	}
	// More words, a time and a kind of finding: from what was read.
	read := m.log
	for _, text := range []string{"status:4xx method:GET", "-client:home status:4xx", "status:4xx kind:scanner since:1d", "e status:4xx -ua:bot"} {
		run(m, m.setFilter(text))
		if m.log != read || m.notice != "" || !slices.Equal(inView(m), want(text)) {
			t.Fatalf("%q: read again, or not the same requests (%s)", text, m.notice)
		}
	}
	// A word less, or another one: read again, with what the filter is now.
	cmd := m.setFilter("method:GET -ua:bot")
	if !m.loading || m.log != nil || m.notice != "reading again: only what matched status:4xx was read" {
		t.Fatalf("not reading again: %q", m.notice)
	}
	run(m, cmd)
	if m.log == read || m.log.Kept != "method:GET -ua:bot" || !slices.Equal(inView(m), want("method:GET -ua:bot")) || m.log.Len() != len(m.view) {
		t.Fatalf("%d requests read with %q", m.log.Len(), m.log.Kept)
	}
	// The other way around is the same filter; x clears it, which reads everything.
	read = m.log
	run(m, m.setFilter("-ua:bot method:GET"))
	if m.log != read {
		t.Error("read again for the same words")
	}
	press(m, "x")
	if m.log == read || m.log.Kept != "" || m.log.Len() != 900 || len(m.view) != 900 || strings.Contains(screen(m), "read with") {
		t.Fatalf("%d requests read with %q", m.log.Len(), m.log.Kept)
	}
	// Words about the findings and the times aren't read with: Read has the times itself.
	m, _ = browser(t, "kind:scanner since:2d")
	if m.log.Kept != "" || m.log.Since == 0 || strings.Contains(screen(m), "read with") {
		t.Errorf("read with %q", m.log.Kept)
	}
	// With a time as well, and in a window that's too narrow for it.
	m, _ = browser(t, "since:2d -status:2xx")
	if s := strings.Split(screen(m), "\n")[0]; m.log.Kept != "-status:2xx" || !strings.Contains(s, ", read from ") ||
		!strings.Contains(s, " with -status:2xx · ") {
		t.Errorf("read with %q: %s", m.log.Kept, s)
	}
	resize(m, 60, 30)
	if s := strings.Split(screen(m), "\n")[0]; strings.Contains(s, "with -status") || !strings.Contains(s, " requests in today and ") {
		t.Errorf("a narrow window: %s", s)
	}
	// A key that takes a word out reads again as well.
	m, _ = browser(t, "status:4xx")
	press(m, "4")
	if m.filterText != "" || m.log.Kept != "" || m.log.Len() != 900 {
		t.Errorf("%q: %d requests read with %q", m.filterText, m.log.Len(), m.log.Kept)
	}
}

// With a country database, the countries are asked about while reading too.
func TestReadWithCountries(t *testing.T) {
	t.Parallel()
	all, _ := browserOn(t, "", writeSample, withCountries(t, nil))
	for _, text := range []string{"country:NL", "-country:NL", "country:none,DE status:2xx"} {
		run(all, all.setFilter(text))
		m, _ := browserOn(t, text, writeSample, withCountries(t, nil))
		if m.log.Kept != text || m.log.Len() != len(all.view) || len(all.view) == 0 || len(all.view) == 900 || !slices.Equal(inView(m), inView(all)) {
			t.Errorf("%q: %d requests read, %d in the whole log", text, m.log.Len(), len(all.view))
		}
	}
}

// Standard input can't be read again: it's read whole, whatever the filter.
func TestStandardInputIsReadWholeWithAFilter(t *testing.T) {
	t.Parallel()
	var lines []string
	for i := range 40 {
		lines = append(lines, sample.Line(time.Now().Add(-time.Hour), "192.0.2.9", "shop.example.org", "shop-1", "GET", "/", 200+i%2*204, "x", "", nil))
	}
	m := New(Config{
		Inputs: func() ([]logs.Input, error) { return logs.Inputs([]string{"-"}) }, Stdin: strings.NewReader(strings.Join(lines, "\n")),
		Name: "web1", Filter: "status:404",
	})
	m.every = 0
	run(m, func() tea.Msg { return tea.WindowSizeMsg{Width: 130, Height: 40} })
	run(m, m.Init())
	if m.log.Len() != 40 || len(m.view) != 20 || m.log.Kept != "" || m.loadKept != "" {
		t.Fatalf("%d requests, %d shown, read with %q", m.log.Len(), len(m.view), m.log.Kept)
	}
	read := m.log
	press(m, "x")
	if m.log != read || len(m.view) != 40 {
		t.Errorf("read again: %d shown", len(m.view))
	}
}
