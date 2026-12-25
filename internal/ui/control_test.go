package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/infrahackers/tlog/internal/filter"
	"github.com/infrahackers/tlog/internal/sample"
)

// writeControl writes a few requests whose texts hold characters that the filter line can't keep: an escape, a
// line end, a right-to-left override. One path is the escaped one without its escape, which a filter that lost the
// escape would match.
func writeControl(dir string, _, _ int, today time.Time, _ uint64) error {
	at := today.Add(-time.Hour)
	var lines []string
	for i, path := range []string{"/a\x1b[31mb\u202ec", "/a[31mb\u202ec", "/x\ny", "/xy", "/plain"} {
		agent := "agent\x07" + path
		lines = append(lines, sample.Line(at.Add(time.Duration(i)*time.Second), "192.0.2.7", "shop.example.org", "shop-1",
			"GET", path, 200, agent, "", nil))
	}
	return os.WriteFile(filepath.Join(dir, "access.log"), []byte(strings.Join(lines, "\n")+"\n"), 0o644)
}

// A filter built from a value with characters that can't be typed stays the same when it's edited: f and Enter
// without a change give the same filter, and the same requests.
func TestFilterFromControlCharactersSurvivesEditing(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"/a\x1b[31mb\u202ec", "/x\ny"} {
		m, _ := browserOn(t, "", writeControl)
		row := -1
		for i := range m.view {
			if shown(m, i).Path == path {
				row = i
			}
		}
		if row < 0 {
			t.Fatalf("%q is not in the list", path)
		}
		m.requests.cursor = row
		press(m, "enter", "p")
		applied, n := m.filterText, len(m.view)
		if n != 1 || shown(m, 0).Path != path {
			t.Fatalf("%q: filter %q shows %d requests", path, applied, n)
		}
		if m.input.Value() != applied {
			t.Errorf("%q: the filter line holds %q, the filter is %q", path, m.input.Value(), applied)
		}
		press(m, "f", "enter")
		if m.filterText != applied || len(m.view) != n {
			t.Errorf("%q: after editing, filter %q shows %d requests, was %q with %d", path, m.filterText, len(m.view),
				applied, n)
		}
	}
}

// The agent and referrer of the field menu get a word that survives editing as well, and matches the same.
func TestMenuWordForControlCharacters(t *testing.T) {
	t.Parallel()
	m, _ := browserOn(t, "", writeControl)
	for _, agent := range []string{"agent\x07/a\x1b[31mb\u202ec", "agent\x07/x\ny"} {
		word := wordFor("ua", agent)
		if strings.ContainsFunc(word, func(c rune) bool { return !filter.Typeable(c) }) {
			t.Errorf("%q: word %q can't be typed", agent, word)
		}
		f, err := filter.Parse(filter.Quote(word), time.Now(), nil)
		if err != nil {
			t.Fatalf("%q: %v", word, err)
		}
		matcher := f.On(m.log)
		n := 0
		for i := range m.log.Len() {
			if matcher.Match(m.log.At(i)) {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%q matches %d requests, not 1", word, n)
		}
	}
	if got := wordFor("ua", "curl/8"); got != "ua:curl/8" {
		t.Errorf("a plain agent: %q", got)
	}
}
