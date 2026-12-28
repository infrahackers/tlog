package ui

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/infrahackers/tlog/internal/format"
	"github.com/infrahackers/tlog/internal/geo"
	"github.com/infrahackers/tlog/internal/logs"
	"github.com/infrahackers/tlog/internal/summary"
)

// The styles that are the same whatever the terminal's colours; those with a colour are a look's.
var (
	muted   = lipgloss.NewStyle().Faint(true)
	noRoute = lipgloss.NewStyle().Faint(true).Italic(true)
	bold    = lipgloss.NewStyle().Bold(true)
	cursor  = lipgloss.NewStyle().Reverse(true)
	barLine = lipgloss.NewStyle().Reverse(true)
	keyName = lipgloss.NewStyle().Bold(true)
)

// Clean makes text from the log safe to show. Everything that isn't a letter, a digit, a mark, punctuation, a
// symbol or a plain space is shown as \x1b, \u202e and the like: control characters, which could steer the
// terminal, and also what can't be seen or changes how the text around it is read, such as the characters that
// turn the writing direction around, those without a width, and line separators. Bytes that aren't UTF-8 become
// the replacement character.
func Clean(s string) string {
	safe := utf8.ValidString(s)
	for _, c := range s {
		if !unicode.IsPrint(c) {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	var b strings.Builder
	for _, c := range s {
		switch {
		case unicode.IsPrint(c):
			b.WriteRune(c)
		case c < 0x100:
			fmt.Fprintf(&b, `\x%02x`, c)
		case c < 0x10000:
			fmt.Fprintf(&b, `\u%04x`, c)
		default:
			fmt.Fprintf(&b, `\U%08x`, c)
		}
	}
	return b.String()
}

// fit makes text exactly width cells wide, cut off with … when it's longer.
func fit(text string, width int, right bool) string {
	if width <= 0 {
		return ""
	}
	w := ansi.StringWidth(text)
	if w > width {
		return ansi.Truncate(text, width, "…")
	}
	pad := strings.Repeat(" ", width-w)
	if right {
		return pad + text
	}
	return text + pad
}

type column struct {
	title string
	width int
	right bool
}

// Columns are the columns of the request list for a width: the Route column only for a log with routes (Traefik's).
// Host and path, and the agent, share what's left.
//
// The Client and Method columns are as wide as the longest client and method shown (fits): a client from an IPv4
// address (15) to a full IPv6 address (39), a method from 6 (DELETE) to 10. When Host / path would get narrow, they
// give back what they have beyond their least.
//
// With a country database there's a column for the client's country, unless that would leave Host / path narrow.
func Columns(width int, longTimes, routes, countries bool, fits Fits) []column {
	columns, left := columnsFor(width, longTimes, routes, countries, fits)
	if countries && left < minHostPath+12 {
		columns, _ = columnsFor(width, longTimes, routes, false, fits)
	}
	return columns
}

// columnsFor gives the columns, and how wide Host / path and Agent are together.
func columnsFor(width int, longTimes, routes, countries bool, fits Fits) ([]column, int) {
	timeWidth := 8
	if longTimes {
		timeWidth = 14
	}
	client := min(max(fits.Client, minClient), maxClient)
	method := min(max(fits.Method, minMethod), maxMethod)
	fixed := []column{{"Time", timeWidth, false}, {"Client", client, false}, {"St", 3, true}, {"Method", method, false}}
	if countries {
		fixed = slices.Insert(fixed, 2, column{countryColumn, 2, false})
	}
	status := len(fixed) - 2 // Client is before it, at 1; Method after it
	var after []column
	if routes {
		after = append(after, column{"Route", 14, false})
	}
	after = append(after, column{"ms", 6, true})
	left := width - len(fixed) - len(after) - 1 // a space between the columns
	for _, c := range append(fixed, after...) {
		left -= c.width
	}
	for _, c := range []struct{ index, least int }{{1, minClient}, {status + 1, minMethod}} {
		if short := minHostPath - left; short > 0 {
			give := min(short, fixed[c.index].width-c.least)
			fixed[c.index].width -= give
			left += give
		}
	}
	target := max(left*3/5, 12)
	agent := max(left-target, 0)
	if agent < 12 {
		return append(append(fixed, column{"Host / path", max(left, 12), false}), after...), left
	}
	return append(append(append(fixed, column{"Host / path", target, false}), after...), column{"Agent", agent, false}), left
}

// countryColumn is the title of the column with the code of the client's country.
const countryColumn = "CC"

const (
	minClient   = 15 // 255.255.255.255
	maxClient   = 39 // ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff
	minMethod   = 6  // DELETE
	maxMethod   = 10 // past PROPPATCH, only junk from scanners
	minHostPath = 30
)

// Fits is how wide the longest client and method in view are.
type Fits struct{ Client, Method int }

func (f *Fits) add(log *logs.Log, r *logs.Request) {
	f.Client = max(f.Client, len(log.Text(r.Client)))
	f.Method = max(f.Method, len(log.Text(log.Method(r))))
}

// fitter finds the Fits of many requests: it looks at each different client and method once.
type fitter struct {
	Fits
	log  *logs.Log
	seen [2][]uint64 // for a client's number, and a method's: whether it was looked at
}

func (f *fitter) add(r *logs.Request) {
	for i, id := range [2]uint32{r.Client, f.log.Method(r)} {
		if f.seen[i] == nil {
			f.seen[i] = make([]uint64, f.log.Strings.Len()/64+1)
		}
		if at, bit := id>>6, uint64(1)<<(id&63); f.seen[i][at]&bit == 0 {
			f.seen[i][at] |= bit
			if size := len(f.log.Text(id)); i == 0 {
				f.Client = max(f.Client, size)
			} else {
				f.Method = max(f.Method, size)
			}
		}
	}
}

// fitMiddle is fit, but cuts text in the middle, as for an address both its start (the network) and its end matter.
func fitMiddle(text string, width int) string {
	runes := []rune(text)
	if width <= 0 || len(runes) <= width || ansi.StringWidth(text) != len(runes) {
		return fit(text, width, false)
	}
	head := width / 2
	return string(runes[:head]) + "…" + string(runes[len(runes)-(width-1-head):])
}

// cell fits a value into its column; clients are cut in the middle.
func cell(c column, text string) string {
	if strings.HasPrefix(c.title, "Client") {
		return fitMiddle(text, c.width)
	}
	return fit(text, c.width, c.right)
}

// unread is what to show instead of the log while there's none.
func (m *Model) unread() string {
	if m.loading {
		return m.status
	}
	return "The log couldn't be read; r reads it again."
}

func (m *Model) routes() bool { return m.log != nil && m.log.Routes }

func (m *Model) longTimes() bool {
	if len(m.view) == 0 {
		return false
	}
	now := m.now()
	oldest := m.row(len(m.view) - 1).When()
	return oldest.Year() != now.Year() || oldest.YearDay() != now.YearDay()
}

func (m *Model) requestLine(r logs.Record, columns []column, longTimes, selected bool) string {
	layout := "15:04:05"
	if longTimes {
		layout = "01-02 15:04:05"
	}
	router := r.Router
	switch {
	case r.NoRoute():
		router = "· no route ·"
	case router == "":
		router = "-"
	}
	values := map[string]string{
		"Time": r.When().Format(layout), "Client": Clean(r.Client), "St": strconv.Itoa(r.Status),
		"Method": Clean(r.Method), "Host / path": Clean(format.OrDash(r.Host) + r.Path), "Route": Clean(router),
		"ms": strconv.FormatInt(r.Duration.Milliseconds(), 10), "Agent": Clean(format.OrDash(r.Agent)),
		countryColumn: Clean(r.Country),
	}
	cells := make([]string, len(columns))
	for i, c := range columns {
		cells[i] = cell(c, values[c.title])
	}
	line := strings.Join(cells, " ")
	home := m.isHome(r.Client)
	switch {
	case selected && (home || r.NoRoute()):
		return cursor.Render(fit(line, m.width, false))
	case home:
		return muted.Render(line)
	case r.NoRoute():
		return noRoute.Render(line)
	}
	// What says something is in a colour: the status, a path that failed at the server, a duration that's long.
	// What's the same on most rows is faint, so that the rest is found sooner: the date, GET and HEAD, and the
	// "Mozilla/5.0" that nearly every agent starts with. The row with the cursor keeps the colours, turned
	// around as the rest of it is, and leaves the faint out: on a reversed row it only makes the text harder to read.
	plain, quiet := lipgloss.NewStyle(), muted
	if selected {
		plain, quiet = cursor, cursor
	}
	on := func(style lipgloss.Style) lipgloss.Style { return style.Reverse(selected) }
	for i, c := range columns {
		style := plain
		switch {
		case c.title == "St":
			style = on(m.look.status(r.Status))
		case c.title == "ms" && r.Duration >= Slow:
			style = on(m.look.red)
		case c.title == "ms" && r.Duration >= Slowish:
			style = on(m.look.yellow)
		case c.title == "Host / path" && r.Status >= 500 && r.Status <= 599:
			style = on(m.look.red)
		case c.title == "Method" && (r.Method == "GET" || r.Method == "HEAD"):
			style = quiet
		case c.title == "Time" && longTimes:
			date := len("01-02 ")
			cells[i] = quiet.Render(cells[i][:date]) + plain.Render(cells[i][date:])
			continue
		case c.title == "Agent" && strings.HasPrefix(cells[i], usualAgent):
			cells[i] = quiet.Render(usualAgent) + plain.Render(cells[i][len(usualAgent):])
			continue
		}
		// The colour is for the text, not for the room around it: on the cursor's row that would be a block of it.
		text := strings.TrimSpace(cells[i])
		before, after, _ := strings.Cut(cells[i], text)
		if text == "" {
			cells[i] = style.Render(cells[i])
			continue
		}
		cells[i] = plain.Render(before) + style.Render(text) + plain.Render(after)
	}
	line = strings.Join(cells, plain.Render(" "))
	if rest := m.width - ansi.StringWidth(line); selected && rest > 0 {
		line += cursor.Render(strings.Repeat(" ", rest))
	}
	return line
}

// usualAgent is how nearly every browser's agent starts, and many a crawler's: it says nothing.
const usualAgent = "Mozilla/5.0 "

// filterView is the filter line while it isn't edited. Without a filter it says so, in place of an example that
// reads as a filter; with one it's bold, since everything below is only what it lets through.
func (m *Model) filterView() string {
	prompt := m.input.Prompt
	if m.filterText == "" {
		return prompt + muted.Render(ansi.Truncate("none · f or / to filter, for example status:4xx host:shop.*", max(m.width-len(prompt), 0), "…"))
	}
	text, room := Clean(m.filterText), m.width-len(prompt)
	line := prompt + bold.Render(ansi.Truncate(text, max(room, 0), "…"))
	if hint := "  · x clears, f changes"; ansi.StringWidth(text)+ansi.StringWidth(hint) <= room {
		line += muted.Render(hint)
	}
	return line
}

// View draws the browser.
func (m *Model) View() tea.View {
	lines := []string{m.barView(), m.filterView(), m.tabsView()}
	if m.editing {
		lines[1] = m.filterLine()
		if _, reason := m.badWords(); reason != "" {
			lines[2] = m.look.red.Render(" " + Clean(reason)) // why the word in red can't be used, right under it
		}
	}
	var content []string
	switch {
	case m.help && m.ask == nil && !m.editing:
		content = m.helpView()
	case m.ask != nil:
		content = m.askView()
	case m.editing && m.menu.open:
		content = m.menuView()
	case m.details != nil:
		content = m.detailsView()
	case m.tab == tabRequests:
		content = m.requestsView()
	case m.tab == tabSummary:
		content = m.summaryView()
	case m.tab == tabPatterns:
		content = m.patternsView()
	default:
		content = m.groupsView()
	}
	height := m.contentHeight()
	for len(content) < height {
		content = append(content, "")
	}
	lines = append(lines, content[:height]...)
	lines = append(lines, m.countsView(), m.keysView())
	for i, line := range lines {
		lines[i] = ansi.Truncate(line, m.width, "")
	}
	v := tea.NewView(strings.Join(lines, "\n"))
	v.AltScreen = true
	v.MouseMode = tea.MouseModeCellMotion
	v.WindowTitle = "tlog — " + Clean(m.cfg.Name)
	v.ProgressBar = m.progressBar()
	return v
}

func (m *Model) barView() string {
	parts := []string{"tlog — " + Clean(m.cfg.Name)}
	with := "" // the words the log was read with: the first thing to go after the memory
	if m.log != nil {
		n := format.Comma(m.log.Len()) + " requests"
		inputs := len(m.log.Inputs)
		read := inputs - m.log.Older // the others are from before the times that were asked for
		switch {
		case m.cfg.Folder && read <= 1:
			n += " today"
		case m.cfg.Folder:
			n += fmt.Sprintf(" in today and %d days", read-1)
		case inputs == 1 && m.log.Inputs[0].Stdin():
			n += " from standard input"
		case inputs == 1:
			n += " in " + Clean(m.log.Inputs[0].Path)
		case read < inputs:
			n += fmt.Sprintf(" in %d of %d files", read, inputs)
		default:
			n += fmt.Sprintf(" in %d files", inputs)
		}
		if m.log.Since != 0 {
			// Only these were read; a filter or a time range that starts before it reads the log again.
			n += ", read from " + time.Unix(0, m.log.Since).Format("01-02 15:04")
		}
		if m.log.Kept != "" {
			// Only what matched these words was read, and is counted; a filter without one of them reads again.
			with = ", read with " + Clean(m.log.Kept)
			if m.log.Since != 0 {
				with = " with " + Clean(m.log.Kept)
			}
			n += with
		}
		parts = append(parts, n)
	}
	parts = append(parts, Ranges[m.rangeIndex].Name)
	memory := m.memoryText()
	if memory != "" {
		parts = append(parts, memory)
	}
	if m.following {
		parts = append(parts, "following")
	}
	if m.log != nil && m.log.Stopped {
		parts = append(parts, incomplete)
	}
	if m.status != "" {
		parts = append(parts, m.status)
	} else if m.looking != "" {
		parts = append(parts, m.looking)
	}
	line := " " + strings.Join(parts, " · ")
	if memory == "" {
		return m.narrowBar(parts, with)
	}
	if ansi.StringWidth(line) > m.width {
		// Too much for the window: the memory is the first to go, then what the log was read with.
		parts = slices.DeleteFunc(parts, func(part string) bool { return part == memory })
		return m.narrowBar(parts, with)
	}
	// Near the limit it's m.look.yellow, as a warning before tlog asks.
	before, after, _ := strings.Cut(fit(line, m.width, false), memory)
	style := barLine
	if m.memoryNear() {
		style = barLine.Foreground(m.look.yellow.GetForeground())
	}
	return barLine.Render(before) + style.Render(memory) + barLine.Render(after)
}

// narrowBar is the top bar without the memory: when it doesn't fit, also without what the log was read with.
func (m *Model) narrowBar(parts []string, with string) string {
	line := " " + strings.Join(parts, " · ")
	if with != "" && ansi.StringWidth(line) > m.width {
		line = strings.Replace(line, with, "", 1)
	}
	return barLine.Render(fit(line, m.width, false))
}

func (m *Model) tabsView() string {
	var b strings.Builder
	b.WriteString(" ")
	// Each tab with the key that shows it, so the keys line doesn't have to name them.
	for i, name := range tabNames {
		style, key := lipgloss.NewStyle(), keyName
		if tab(i) == m.tab && m.details == nil && !m.help {
			style, key = cursor, cursor.Bold(true)
		}
		label := style.Render(" ")
		if tabKeys[i] != "" {
			label += key.Render(tabKeys[i]) + style.Render(" ")
		}
		b.WriteString(label + style.Render(name+" "))
	}
	return b.String()
}

func (m *Model) countsView() string {
	// Whose data the countries and the providers are, wherever they're shown: as its licence asks.
	credit := ""
	if c := geo.Credits(m.cfg.Countries, m.cfg.Providers); c != "" {
		credit = "  · " + Clean(c)
	}
	// The credit stays in view: what's before it is cut when the two don't fit.
	fit := func(line string) string {
		if room := m.width - ansi.StringWidth(credit); credit != "" && room > 0 && ansi.StringWidth(line) > room {
			line = ansi.Truncate(line, room, "…")
		}
		return line + muted.Render(credit)
	}
	if m.notice != "" {
		return fit(m.look.red.Render(" " + Clean(m.notice)))
	}
	// The classes in their colours as the rows have them, and the rest faint: a faint colour is a paler one, which
	// is hard to read on a light background.
	var b strings.Builder
	b.WriteString(" ")
	for i, name := range [...]string{"2xx", "3xx", "4xx", "5xx"} {
		b.WriteString(m.look.classes()[i].Render(name) + muted.Render(" "+format.Comma(m.summary.Statuses[name])+"  "))
	}
	var rest strings.Builder
	if m.routes() {
		rest.WriteString(fmt.Sprintf("· no route %s  ", format.Comma(m.summary.NoRoute)))
	}
	rest.WriteString(fmt.Sprintf("· %s shown", format.Comma(len(m.view))))
	if m.tab != tabPatterns && m.chosen != nil && m.chosen.HasKinds() {
		rest.WriteString("  · kind: is for Patterns, not the requests")
	}
	if m.log != nil && m.log.Skipped > 0 {
		rest.WriteString(fmt.Sprintf("  · skipped %s lines that aren't JSON", format.Comma(m.log.Skipped)))
	}
	return fit(b.String() + muted.Render(rest.String()))
}

func (m *Model) keysView() string {
	var keys [][2]string
	switch {
	case m.ask != nil:
		keys = m.askKeys()
	case m.editing:
		keys = m.editKeys()
	case m.help:
		keys = [][2]string{{"esc", "Back"}, {"↑↓", "Scroll"}, {"q", "Close"}}
	case m.details != nil:
		keys = [][2]string{{"esc", "Back"}, {"c", "This client"}, {"h", "This host"}, {"p", "This path"}, {"r", "Raw JSON"}, {"?", "Help"}}
	default:
		switch m.tab {
		case tabRequests:
			keys = [][2]string{{"enter", "Details"}}
		case tabSummary:
			keys = [][2]string{{"enter", "Filter on it"}, {"tab", "Next list"}, {"esc", "Back"}}
		case tabGroups:
			keys = [][2]string{{"enter", "Filter on it"}, {"g", "Next field"}}
			if summary.Fields[m.groupField] == "network" {
				if m.groupWide < len(summary.Widths)-1 {
					keys = append(keys, [2]string{"+", "Wider"})
				}
				if m.groupWide > 0 {
					keys = append(keys, [2]string{"-", "Narrower"})
				}
			}
			keys = append(keys, [2]string{"esc", "Back"})
		case tabPatterns:
			keys = [][2]string{{"enter", "Requests"}, {"esc", "Back"}}
		}
		keys = append(keys, [][2]string{{"f", "Filter"}, {"x", "Clear"}, {"4", "4xx"}, {"5", "5xx"}, {"n", "No route"}, {"t", "Time"},
			{"F", "Follow"}, {"r", "Reload"}, {"q", "Quit"}, {"?", "Help"}}...)
		// The tabs have their own keys beside their names, in the line above the lists.
		keys = slices.DeleteFunc(keys, func(k [2]string) bool {
			return k[1] == "No route" && m.log != nil && !m.routes() || k[1] == "Clear" && m.filterText == "" && m.rangeIndex == 0
		})
	}
	// As many as fit: in a narrow window the ones that are needed least go first, and the rest keeps its order.
	line := func() string {
		parts := make([]string, len(keys))
		for i, k := range keys {
			parts[i] = keyName.Render(k[0]) + " " + k[1]
		}
		return " " + strings.Join(parts, "  ")
	}
	all := len(keys)
	help := len(keys) - 1
	if keys[help][1] != "Help" {
		help = -1
	}
	for _, rare := range rareKeys {
		if ansi.StringWidth(line()) <= m.width {
			break
		}
		before := len(keys)
		keys = slices.DeleteFunc(keys, func(k [2]string) bool { return k[1] == rare })
		if help >= 0 && len(keys) < before {
			// The help says how many keys aren't named here: they still work, and it lists them.
			help = len(keys) - 1
			keys[help][1] = fmt.Sprintf("Help, %d more keys", all-len(keys))
			if all-len(keys) == 1 {
				keys[help][1] = "Help, 1 more key"
			}
		}
	}
	if help >= 0 && ansi.StringWidth(line()) > m.width {
		keys[help][1] = "Help" // no room to say how many
	}
	return line()
}

// rareKeys are the keys that the keys line leaves out when it doesn't fit, the first one first. They still work.
var rareKeys = []string{"Reload", "Follow", "No route", "5xx", "4xx", "Time", "Next list", "Clear", "Narrower", "Wider", "Next field",
	"Raw JSON", "This path", "This host", "Scroll", "Back", "Quit", "Filter",
	"to narrow", "Delete word", "Word", "Complete", "Fields", "Field", "Value", "Close", "Add as not"}

func (m *Model) requestsView() []string {
	if m.log == nil {
		return []string{"", "  " + m.unread()}
	}
	if len(m.view) == 0 {
		return []string{"", "  No requests in this filter."}
	}
	longTimes := m.longTimes()
	columns := Columns(m.width, longTimes, m.routes(), m.cfg.Countries != nil, m.fits)
	titles := make([]string, len(columns))
	for i, c := range columns {
		titles[i] = fit(c.title, c.width, c.right)
	}
	lines := []string{bold.Render(strings.Join(titles, " "))}
	end := min(m.requests.top+m.listHeight(), len(m.view))
	for i := m.requests.top; i < end; i++ {
		lines = append(lines, m.requestLine(m.log.Record(m.row(i)), columns, longTimes, i == m.requests.cursor))
	}
	return lines
}

func (m *Model) groupsView() []string {
	if m.log == nil {
		return []string{"", "  " + m.unread()}
	}
	by := m.groupBy()
	network := summary.Fields[m.groupField] == "network"
	title := fmt.Sprintf(" Grouped by %s · %s groups", summary.FieldName(by), format.Comma(m.groupCount))
	if m.groupCount > len(m.groups) {
		title += fmt.Sprintf(", the %s with the most requests", format.Comma(len(m.groups)))
	}
	hint := " · g next field · enter filters on a row"
	if network {
		hint = " · g next field · + - wider, narrower · enter filters on it"
	}
	if m.groupsStop && m.groupsBy == by {
		return append([]string{bold.Render(" Grouped by "+summary.FieldName(by)+" · stopped at the memory limit") + muted.Render(hint)},
			m.stoppedView(grouping(by))...)
	}
	lines := []string{bold.Render(title) + muted.Render(hint)}
	if m.groupsBy != by || m.groupsGen != m.gen {
		return append(lines, "", "  grouping…")
	}
	fixed := []column{{"Requests", 9, true}, {"Mix", mixWidth, false}, {"2xx", 7, true}, {"3xx", 7, true}, {"4xx", 7, true},
		{"5xx", 7, true}, {"Hosts", 6, true}, {"First", 11, false}, {"Last", 11, false}}
	// What a window has no room for goes, the least needed first: the mix, which the numbers beside it say too,
	// then when a group was first seen, then how many hosts it has. So the last column is never cut off.
	valueWidth := 0
	for _, least := range []string{"", "Mix", "First", "Hosts"} {
		fixed = slices.DeleteFunc(fixed, func(c column) bool { return c.title == least })
		valueWidth = m.width - 2 - len(fixed)
		for _, c := range fixed {
			valueWidth -= c.width
		}
		// The mix is only there when the group's own name keeps room: a path or an agent needs it more.
		if valueWidth >= 40 || valueWidth >= 12 && least != "" {
			break
		}
	}
	name := strings.SplitN(summary.FieldName(by), " (", 2)[0]
	if network {
		// The widths are in the column's title too: a row is that wide, whatever its address looks like.
		name = fmt.Sprintf("network /%d, IPv6 /%d", summary.Widths[m.groupWide][0], summary.Widths[m.groupWide][1])
	}
	columns := append([]column{{strings.ToUpper(name[:1]) + name[1:], max(valueWidth, 12), false}}, fixed...)
	titles := make([]string, len(columns))
	for i, c := range columns {
		titles[i] = fit(c.title, c.width, c.right)
	}
	lines = append(lines, bold.Render(" "+strings.Join(titles, " ")))
	end := min(m.groupList.top+m.contentHeight()-2, len(m.groups))
	for i := m.groupList.top; i < end; i++ {
		g := m.groups[i]
		value := Clean(g.Value)
		if value == "" {
			value = "-"
			if by == "route" {
				value = "· no route ·"
			}
		}
		if by == "route" && g.Value == summary.NoRouter {
			value = "- (nginx)"
		}
		if by == "country" {
			value = m.country(g.Value)
		}
		if by == "asn" && g.Value == "" {
			value = geo.None
		}
		values := map[string]string{columns[0].title: value, "Requests": format.Comma(g.Requests), "Mix": mixBar(g.Statuses, mixWidth, nil),
			"Hosts": format.Comma(g.Hosts), "First": time.Unix(0, g.First).Format("01-02 15:04"), "Last": time.Unix(0, g.Last).Format("01-02 15:04")}
		for j, n := range g.Statuses {
			if n > 0 {
				values[classNames[j]] = format.Comma(n)
			}
		}
		selected := i == m.groupList.cursor
		cells := make([]string, len(columns))
		for j, c := range columns {
			cells[j] = cell(c, values[c.title])
			if class := slices.Index(classNames[:], c.title); class >= 0 && !selected && j > 0 {
				cells[j] = m.look.classes()[class].Render(cells[j])
			}
			if selected {
				cells[j] = cursor.Render(cells[j])
			}
			// The bar is as it is on the cursor's row too: reversed, its light shade would be the dark one.
			if c.title == "Mix" && j > 0 {
				styles := m.look.classes()
				cells[j] = mixBar(g.Statuses, mixWidth, &styles)
			}
		}
		line := " " + strings.Join(cells, " ")
		if selected {
			line = cursor.Render(" ") + strings.Join(cells, cursor.Render(" "))
			if rest := m.width - ansi.StringWidth(line); rest > 0 {
				line += cursor.Render(strings.Repeat(" ", rest))
			}
		}
		lines = append(lines, line)
	}
	return lines
}

// A section is one of the summary's lists.
type section struct {
	title   string
	columns []column
	rows    []sectionRow
}

type sectionRow struct {
	values []string
	term   string                 // the filter words for Enter
	mark   lipgloss.Style         // for the last column
	styles map[int]lipgloss.Style // for other columns, by their place
	drawn  map[int]string         // columns that are drawn already, as a bar of several colours is
	bar    int                    // the column that's a bar, which the cursor leaves as it is; 0 without one
}

// classNames are the classes that have a colour, in the order of a look's classes.
var classNames = [4]string{"2xx", "3xx", "4xx", "5xx"}

// The widths of the bars in the summary and in Group by.
const shareWidth, mixWidth = 10, 12

// share is n of total as a whole percentage: nothing for none, and "<1 %" for what would round to none.
func share(n, total int) string {
	switch p := 100 * float64(n) / float64(max(total, 1)); {
	case n <= 0:
		return ""
	case p < 0.5:
		return "<1 %"
	default:
		return fmt.Sprintf("%.0f %%", p)
	}
}

func percent(n, total int) string {
	if total == 0 {
		return ""
	}
	return fmt.Sprintf("%.1f", 100*float64(n)/float64(total))
}

func (m *Model) sections() []section {
	s := m.summary
	// How much of the window's width there is decides what's shown beside the numbers: from 100 columns the
	// hosts' shares of errors, and from 150 the bars.
	shares, bars := m.width >= 100, m.width >= 150
	statuses := section{title: "Status", columns: []column{{"Status", 9, false}, {"Requests", 9, true}, {"%", 6, true}}}
	if bars {
		statuses.columns = append(statuses.columns, column{"", shareWidth, false})
	}
	for i, class := range summary.Classes {
		n := s.Statuses[class]
		if class == "other" && n == 0 {
			continue
		}
		term := "status:" + class
		if class == "other" {
			term = ""
		}
		row := sectionRow{values: []string{class, format.Comma(n), percent(n, s.Total)}, term: term}
		if i < 4 {
			// The class in its colour, as everywhere; the bar in it too.
			row.styles = map[int]lipgloss.Style{0: m.look.classes()[i], 3: m.look.classes()[i].Bold(false)}
		}
		if bars {
			row.values = append(row.values, shareBar(n, s.Total, shareWidth))
			row.bar = len(row.values) - 1
		}
		statuses.rows = append(statuses.rows, row)
	}
	if m.routes() {
		row := sectionRow{values: []string{"no route", format.Comma(s.NoRoute), percent(s.NoRoute, s.Total)}, term: "route:none"}
		if bars {
			row.values = append(row.values, shareBar(s.NoRoute, s.Total, shareWidth))
			row.bar = len(row.values) - 1
		}
		statuses.rows = append(statuses.rows, row)
	}

	// A host with the share of its requests that failed, and how they're divided over the classes: which host
	// the errors belong to.
	hosts := section{title: "Host", columns: []column{{"Host", 20, false}, {"Requests", 9, true}}}
	if shares {
		hosts.columns = append(hosts.columns, column{"4xx", 5, true}, column{"5xx", 5, true})
	}
	if bars {
		hosts.columns = append(hosts.columns, column{"Mix", mixWidth, false})
	}
	for i, h := range s.Hosts {
		row := sectionRow{values: []string{format.OrDash(h.Value), format.Comma(h.N)}, term: summary.Term("host", h.Value)}
		var classes [4]int
		if i < len(s.HostClasses) {
			classes = s.HostClasses[i]
		}
		if shares {
			row.values = append(row.values, share(classes[2], h.N), share(classes[3], h.N))
			row.styles = map[int]lipgloss.Style{2: m.look.yellow, 3: m.look.red}
		}
		if bars {
			styles := m.look.classes()
			row.values = append(row.values, mixBar(classes, mixWidth, nil))
			row.drawn = map[int]string{len(row.values) - 1: mixBar(classes, mixWidth, &styles)}
			row.bar = len(row.values) - 1
		}
		hosts.rows = append(hosts.rows, row)
	}
	clients := section{title: "Client", columns: []column{{"Client", 20, false}, {"Requests", 9, true}, {"4xx", 6, true}, {"", 11, false}}}
	for _, c := range s.Clients {
		mark, style := "", lipgloss.NewStyle()
		switch {
		case c.Home:
			mark, style = "home", muted
		case c.Scanner():
			mark, style = "⚑ scanner?", m.look.red
		}
		errors := fmt.Sprintf("%.0f %%", 100*float64(c.Errors)/float64(max(c.Requests, 1)))
		clients.rows = append(clients.rows, sectionRow{
			values: []string{c.Client, format.Comma(c.Requests), errors, mark}, term: summary.Term("client", c.Client), mark: style,
		})
	}
	paths := section{title: "Path with most 4xx", columns: []column{{"Path with most 4xx", 20, false}, {"4xx", 7, true}, {"Clients", 8, true}}}
	for _, p := range s.ErrorPaths {
		paths.rows = append(paths.rows, sectionRow{
			values: []string{p.Path, format.Comma(p.N), format.Comma(p.Clients)}, term: summary.Term("path", p.Path) + " status:4xx",
		})
	}
	agents := section{title: "Agent", columns: []column{{"Agent", 20, false}, {"Requests", 9, true}}}
	for _, a := range s.Agents {
		agents.rows = append(agents.rows, sectionRow{values: []string{format.OrDash(a.Value), format.Comma(a.N)}, term: summary.Term("agent", a.Value)})
	}
	all := []section{statuses, hosts, clients, paths, agents}
	if s.Countries != nil {
		countries := section{title: "Country", columns: []column{{"Country", 12, false}, {"Requests", 9, true}}}
		for _, c := range s.Countries {
			countries.rows = append(countries.rows, sectionRow{values: []string{m.country(c.Value), format.Comma(c.N)}, term: summary.Term("country", c.Value)})
		}
		all = append(all, countries)
	}
	return all
}

// country is a country as it's shown: its code, and its name when the database has it.
func (m *Model) country(code string) string {
	if code == "" {
		return geo.None
	}
	if m.cfg.Countries == nil {
		return code
	}
	return strings.TrimSpace(Clean(code) + "  " + Clean(m.cfg.Countries.Name(code))) // a name is the file's own text
}

// render draws a section at a width: the first column takes what the others leave.
func (m *Model) renderSection(index int, s section, width int) []string {
	columns := append([]column(nil), s.columns...)
	rest := len(columns) - 1
	for _, c := range columns[1:] {
		rest += c.width
	}
	columns[0].width = max(width-rest, 8)
	cells := func(values []string) []string {
		out := make([]string, len(columns))
		for i, c := range columns {
			out[i] = cell(c, Clean(values[i]))
		}
		return out
	}
	titles := make([]string, len(columns))
	for i, c := range columns {
		titles[i] = c.title
	}
	lines := []string{bold.Render(strings.Join(cells(titles), " "))}
	for i, row := range s.rows {
		c := cells(row.values)
		line := strings.Join(c, " ")
		switch {
		case index == m.section && i == m.sumRows[index] && row.bar > 0 && row.bar < len(c):
			// The cursor is on what's before the bar. The bar is as on the other rows: reversed, a block would
			// be a hole and a light shade the dark one.
			bar := c[row.bar]
			if style, ok := row.styles[row.bar]; ok {
				bar = style.Render(bar)
			}
			if drawn, ok := row.drawn[row.bar]; ok {
				bar = drawn
			}
			line = cursor.Render(strings.Join(c[:row.bar], " ")) + " " + bar
			if row.bar+1 < len(c) {
				line += " " + strings.Join(c[row.bar+1:], " ")
			}
		case index == m.section && i == m.sumRows[index]:
			line = cursor.Render(line)
		default:
			if row.mark.GetForeground() != nil || row.mark.GetFaint() {
				last := len(c) - 1
				c[last] = row.mark.Render(c[last])
			}
			for at, style := range row.styles {
				if at < len(c) {
					c[at] = style.Render(c[at])
				}
			}
			for at, drawn := range row.drawn {
				c[at] = drawn
			}
			line = strings.Join(c, " ")
		}
		lines = append(lines, line)
	}
	if len(s.rows) == 0 {
		lines = append(lines, muted.Render(fit("none", width, false)))
	}
	for i := range lines {
		lines[i] = fit(lines[i], width, false)
	}
	return lines
}

func joinColumns(parts ...[]string) []string {
	height := 0
	for _, p := range parts {
		height = max(height, len(p))
	}
	out := make([]string, height)
	for i := range out {
		var b strings.Builder
		b.WriteString(" ")
		for j, p := range parts {
			if j > 0 {
				b.WriteString("   ")
			}
			if i < len(p) {
				b.WriteString(p[i])
			} else if len(p) > 0 {
				b.WriteString(strings.Repeat(" ", ansi.StringWidth(p[0])))
			}
		}
		out[i] = b.String()
	}
	return out
}

// Sparkline draws values as bars, height lines high and width wide. Where that's fewer columns than values, a
// column has the highest of its values.
func Sparkline(values []int, width, height int) []string {
	if len(values) == 0 || width <= 0 {
		return nil
	}
	peak := 0
	for _, v := range values {
		peak = max(peak, v)
	}
	bars := []rune(" ▁▂▃▄▅▆▇█")
	cols := columnsOf(values, width) // in eighths of a line
	for x, v := range cols {
		cols[x] = 0
		if peak > 0 {
			cols[x] = (v*8*height + peak - 1) / peak
		}
	}
	lines := make([]string, height)
	for row := range height {
		base := (height - 1 - row) * 8
		var b strings.Builder
		for _, c := range cols {
			b.WriteRune(bars[max(min(c-base, 8), 0)])
		}
		lines[row] = b.String()
	}
	return lines
}

// timelineView is the requests over time: every request in three lines of bars, without a colour of its own; under
// them a line for the 4xx and one for the 5xx, in their colours and with their names; and the times. Before each
// is the most it has in one bar, as on the axis of a chart: the lines have their own scales (see ErrorRow), so
// only these numbers compare them.
func (m *Model) timelineView(width int) []string {
	s := m.summary
	rows := [][]int{s.Timeline}
	if len(s.Errors[0]) == len(s.Timeline) && len(s.Errors[1]) == len(s.Timeline) {
		rows = append(rows, s.Errors[0], s.Errors[1]) // not for a summary that's only counted, without its lists
	}
	peaks, digits := make([]string, len(rows)), 0
	for i, row := range rows {
		peaks[i] = format.Comma(slices.Max(row))
		digits = max(digits, len(peaks[i]))
	}
	const name = 4 // "4xx " before a line
	gutter := name + digits + 1
	// Each bucket as wide as the others: a whole number of columns, or one column for several buckets.
	sparkWidth := max(width-gutter, 1)
	if per := sparkWidth / len(s.Timeline); per >= 1 {
		sparkWidth = per * len(s.Timeline)
	}
	before := func(name, peak string) string {
		return " " + fit(name, 4, false) + muted.Render(fit(peak, digits, true)) + " "
	}
	var lines []string
	for i, line := range Sparkline(s.Timeline, sparkWidth, 3) {
		peak := ""
		if i == 0 {
			peak = peaks[0]
		}
		lines = append(lines, before("", peak)+line)
	}
	for i, values := range rows[1:] {
		style := m.look.classes()[2+i]
		bars, peak, usual := ErrorRow(values, sparkWidth)
		line := before(style.Render(classNames[2+i]), peaks[1+i]) + style.Bold(false).Render(bars)
		if about := "usually " + format.Comma(usual); peak > 0 && m.width-1-gutter-sparkWidth-2 >= len(about) {
			line += "  " + muted.Render(about)
		}
		lines = append(lines, line)
	}
	start := time.Unix(0, s.First.UnixNano()-s.First.UnixNano()%int64(s.Bucket))
	return append(lines, strings.Repeat(" ", gutter+1)+muted.Render(timeAxis(start, s.Bucket, len(s.Timeline), sparkWidth)))
}

func (m *Model) summaryView() []string {
	if m.log == nil {
		return []string{"", "  " + m.unread()}
	}
	s := m.summary
	if s.Total == 0 {
		return []string{"", "  No requests in this filter."}
	}
	width := m.width - 2
	var lines []string
	if len(s.Timeline) == 0 {
		// Requests followed into a summary that had none, before it's counted again: no times to draw yet.
		lines = append(lines, bold.Render(" Requests: "+format.Comma(s.Total)))
	} else {
		title := fmt.Sprintf(" Requests per %s · %s – %s · busiest %s", summary.BucketName(s.Bucket),
			s.First.Format("01-02 15:04"), s.Last.Format("01-02 15:04"), format.Comma(slices.Max(s.Timeline)))
		lines = append(lines, bold.Render(title))
		lines = append(lines, m.timelineView(width)...)
	}
	lines = append(lines, "")
	sections := m.sections()
	inner := width - 6
	statusWidth := 26
	hostWidth := max((inner-statusWidth)*2/5, 20)
	switch {
	case m.width >= 150:
		// With the bars: the status has its own, and the hosts and the clients share the rest.
		statusWidth += 1 + shareWidth
		hostWidth = (inner - statusWidth) / 2
	case m.width >= 100:
		// With the hosts' shares of errors: the clients keep what an address and their columns take.
		hostWidth = max(inner-statusWidth-46, hostWidth)
	}
	clientWidth := max(inner-statusWidth-hostWidth, 30)
	top := joinColumns(m.renderSection(0, sections[0], statusWidth), m.renderSection(1, sections[1], hostWidth),
		m.renderSection(2, sections[2], clientWidth))
	pathWidth := max((width-3)*2/5, 24)
	bottom := joinColumns(m.renderSection(3, sections[3], pathWidth), m.renderSection(4, sections[4], width-3-pathWidth))
	if len(sections) > 5 {
		countryWidth := 30
		pathWidth = max((width-6-countryWidth)*2/5, 24)
		bottom = joinColumns(m.renderSection(3, sections[3], pathWidth),
			m.renderSection(4, sections[4], max(width-6-countryWidth-pathWidth, 20)), m.renderSection(5, sections[5], countryWidth))
	}
	// Scroll so that the row with the cursor is in view: below its list's titles.
	focus := len(lines) + 1 + m.sumRows[m.section]
	if m.section >= 3 {
		focus += len(top) + 1
	}
	lines = append(lines, top...)
	lines = append(lines, "")
	lines = append(lines, bottom...)
	height := m.contentHeight()
	if focus >= m.sumScroll+height {
		m.sumScroll = focus - height + 1
	}
	if focus < m.sumScroll {
		m.sumScroll = focus
	}
	m.sumScroll = max(min(m.sumScroll, len(lines)-height), 0)
	return lines[m.sumScroll:]
}
