package ui

import (
	"fmt"
	"strings"

	"github.com/infrahackers/tlog/internal/memory"
	"github.com/infrahackers/tlog/internal/patterns"
)

// The help: every key, what the colours and the marks mean, and the kinds of findings. One page that scrolls,
// opened with ? from anywhere outside the filter line; from Patterns it opens at the kinds.

// helpKeys are the keys, in groups.
var helpKeys = []struct {
	title string
	keys  [][2]string
}{
	{"Move", [][2]string{{"↑ ↓  j k", "a row"}, {"PgUp PgDn  space", "a page"}, {"Home End", "the first, the last"},
		{"enter", "a request's details; elsewhere filter on the row"}, {"esc", "back"}, {"mouse", "click a row or a tab, twice for enter; the wheel scrolls"}}},
	{"Look at", [][2]string{{"s", "Summary: totals, over time, the busiest of each"}, {"tab  ← →", "the summary's next list"},
		{"g", "Group by; again for the next field"},
		{"+  -", "Group by network: wider networks (/24, /20, /16, /12, /8; IPv6 /48, /40, /32), and narrower"}, {"p", "Patterns: what stands out"}, {"?", "this help"}}},
	{"Filter", [][2]string{{"f  /", "the filter: choose from a menu, or type its words"}, {"x", "clear the filter and the time range"},
		{"4  5", "only 4xx, only 5xx; again to undo"}, {"n", "only requests that matched no route"}, {"t", "the next time range"}}},
	{"In the details", [][2]string{{"c  h  p", "filter on this client, host or path"}, {"r", "the raw JSON of the line"}}},
	{"The log", [][2]string{{"F", "follow: new requests as they're written"}, {"r", "read the files again"}, {"q", "quit"}}},
}

// helpKeyWidth is the room for a key's name in the help.
const helpKeyWidth = 18

// helpLines are the lines of the help, and the line where the kinds of findings start.
func (m *Model) helpLines() (lines []string, kinds int) {
	width := max(m.width-4, 30)
	add := func(text string) { lines = append(lines, "  "+text) }
	title := func(text string) {
		if len(lines) > 0 {
			lines = append(lines, "")
		}
		add(bold.Render(text))
	}
	row := func(key, text string) {
		for i, line := range wrap(text, max(width-helpKeyWidth-1, 20)) {
			name := ""
			if i == 0 {
				name = key
			}
			add(keyName.Render(fit(name, helpKeyWidth, false)) + " " + line)
		}
	}
	for _, group := range helpKeys {
		title(group.title)
		for _, k := range group.keys {
			row(k[0], k[1])
		}
	}
	title("The cache")
	row("--no-cache", m.cacheHelp())
	title("Countries and providers")
	row("--geoip", m.databaseHelp(m.cfg.Countries != nil, "country", "the CC column, country:NL, Group by country"))
	row("--asn", m.databaseHelp(m.cfg.Providers != nil, "ASN", "the provider in the details and a finding's why, asn:64496, "+
		"asn:\"*example*\", Group by provider"))

	// What a colour or a mark means: each with its example, drawn as it is in the lists.
	title("Colours and marks")
	l := m.look
	classes := l.classes()
	legend := [][2]string{
		{l.green.Render("2xx") + " " + l.blue.Render("3xx") + " " + l.yellow.Render("4xx") + " " + l.red.Render("5xx"),
			"a status by its class: fine, elsewhere, the client's fault, the server's fault. 5xx is bold too, and the " +
				"path of a 5xx is red."},
		{l.yellow.Render("310") + " " + l.red.Render("1,250"), "a duration in ms: from 250 ms yellow, from a second red."},
		{muted.Render("GET  Mozilla/5.0"), "faint: what's the same on most rows (GET and HEAD, the date, the start of an agent), " +
			"and requests from your own addresses."},
		{noRoute.Render("· no route ·"), "faint and slanted: a request that matched no route."},
		{mixBar([4]int{9, 1, 1, 1}, 12, &classes), "the mix of a host or a group: " + string(mixRunes[0]) + " 2xx, " + string(mixRunes[1]) +
			" 3xx, " + string(mixRunes[2]) + " 4xx, " + string(mixRunes[3]) + " 5xx. A class that's there has a cell at least."},
		{l.yellow.Render("4xx") + " " + l.yellow.Bold(false).Render("▁▁▅█▁"), "the errors over time: how far a time is above what's usual " +
			"for that line, not how many there were. Before the line is the most it has in one bar."},
		{l.red.Render("scanner") + " " + l.yellow.Render("burst") + " " + l.blue.Render("crawler"), "a finding's kind: red attacks or breaks, " +
			"yellow is odd, blue is a crawler that names itself."},
		{l.red.Render("⚑ scanner?"), "a client with nearly only 4xx, or requests without a route."},
	}
	const example = 22
	for _, row := range legend {
		for i, line := range wrap(row[1], max(width-example-1, 20)) {
			sample := ""
			if i == 0 {
				sample = row[0]
			}
			add(fit(sample, example, false) + " " + line)
		}
	}

	title("Kinds of findings")
	kinds = len(lines) - 1
	for kind := patterns.Kind(1); int(kind) < len(patterns.Kinds); kind++ {
		about := patterns.Kinds[kind]
		for i, line := range wrap(about.Means, max(width-helpKeyWidth-1, 20)) {
			name := ""
			if i == 0 {
				name = about.Name
			}
			add(m.look.kind(kind).Render(fit(name, helpKeyWidth, false)) + " " + line)
		}
	}
	for i, line := range wrap("not a kind: the small scanners, which are one scanner line when there are many. kind:small-scans "+
		"shows them a line each, so that enter works on each; enter on the one line does that. -kind:small-scans leaves them out.",
		max(width-helpKeyWidth-1, 20)) {
		name := ""
		if i == 0 {
			name = patterns.SmallScansName
		}
		add(m.look.kind(patterns.Scanner).Render(fit(name, helpKeyWidth, false)) + " " + line)
	}
	for i, line := range wrap(fmt.Sprintf("not a kind: the other bots with fewer than %d requests each, which are one other bot "+
		"line when there are many. kind:small-bots shows them a line each, -kind:small-bots leaves them out.", patterns.SmallBot),
		max(width-helpKeyWidth-1, 20)) {
		name := ""
		if i == 0 {
			name = patterns.SmallBotsName
		}
		add(m.look.kind(patterns.OtherBot).Render(fit(name, helpKeyWidth, false)) + " " + line)
	}
	lines = append(lines, "")
	for _, line := range wrap("Rules of thumb, not proof: a finding is worth a look, and can be wrong. The score is the kind's "+
		"weight (10 for a scanner, down to 1) times one more than the number of digits of how much there is of it; a "+
		"network of addresses acting together scores a fifth more: a /24, or a wider range that's theirs, up to a /16. "+
		"Home addresses are left out. The list has the 500 highest scores; its title says when there are more.", width) {
		add(muted.Render(line))
	}
	return lines, kinds
}

// databaseHelp says what a database gives, and whether it's there: the option names it.
func (m *Model) databaseHelp(there bool, name, gives string) string {
	if there {
		return "the " + name + " database: " + gives + "."
	}
	return "no " + name + " database, which gives " + gives + "."
}

// cacheHelp says where the cache is, and how to do without it.
func (m *Model) cacheHelp() string {
	c := m.cfg.Cache
	if c == nil {
		return "the cache is off: tlog was started with --no-cache or TLOG_CACHE=off. Without them it keeps what it read of " +
			"each file, so that reading the same files again only reads what's new."
	}
	limit := "no limit (TLOG_CACHE_SIZE)"
	if c.Limit() > 0 {
		limit = "at most " + memory.Size(c.Limit()) + " (TLOG_CACHE_SIZE), what was used longest ago goes first"
	}
	return "start tlog with it, or with TLOG_CACHE=off, to leave the cache alone. It keeps what was read of each file in " +
		c.Dir() + ", so that reading the same files again (r, or tlog started again) only reads what's new. It holds log " +
		"data: addresses, paths, agents. It takes " + limit + "; remove the folder to clear it."
}

// helpRoom is how many lines of the help show.
func (m *Model) helpRoom() int { return max(m.contentHeight()-2, 1) }

// openHelp shows the help: from Patterns at the kinds of findings, from elsewhere at its start.
func (m *Model) openHelp() {
	lines, kinds := m.helpLines()
	m.help, m.helpTop = true, 0
	if m.tab == tabPatterns && m.details == nil {
		m.helpTop = min(kinds, max(len(lines)-m.helpRoom(), 0))
	}
}

// helpKey is a key while the help shows: it scrolls, or closes it.
func (m *Model) helpKey(k string) {
	lines, _ := m.helpLines()
	room := m.helpRoom()
	last := max(len(lines)-room, 0)
	switch k {
	case "?", "esc", "enter", "q":
		m.help = false
	case "up", "k":
		m.helpTop--
	case "down", "j":
		m.helpTop++
	case "pgup":
		m.helpTop -= room
	case "pgdown", "space":
		m.helpTop += room
	case "home":
		m.helpTop = 0
	case "end":
		m.helpTop = last
	}
	m.helpTop = min(max(m.helpTop, 0), last)
}

// helpView is the help, in the place of the lists: as much of it as fits, from helpTop on.
func (m *Model) helpView() []string {
	lines, _ := m.helpLines()
	room := m.helpRoom()
	title := bold.Render(" Help · keys, colours and the kinds of findings") + muted.Render(" · ? or esc goes back")
	if len(lines) > room {
		title += muted.Render(" · ↑ ↓ for the rest")
	}
	top := min(m.helpTop, max(len(lines)-room, 0))
	shown := lines[top:min(top+room, len(lines))]
	return append([]string{title, ""}, shown...)
}

// wrap breaks text into lines of at most width characters, at spaces.
func wrap(text string, width int) []string {
	var lines []string
	line := ""
	for _, word := range strings.Fields(text) {
		if line != "" && len(line)+1+len(word) > width {
			lines = append(lines, line)
			line = ""
		}
		if line != "" {
			line += " "
		}
		line += word
	}
	return append(lines, line)
}
