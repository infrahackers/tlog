package ui

import (
	"fmt"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/infrahackers/tlog/internal/filter"
	"github.com/infrahackers/tlog/internal/format"
	"github.com/infrahackers/tlog/internal/patterns"
	"github.com/infrahackers/tlog/internal/summary"
)

// The filter's menu: while the filter is edited, a list of what can be filtered on shows under it. A field of it
// opens the values that the requests in view have for it, the most common first, to add as a word; what's typed
// there narrows them, and is a value of its own too. The filter line stays what it is: whoever knows the words
// types them, and the menu only ever adds words to it.

// MenuValues is how many values of a field are counted for the menu: the most common ones.
const MenuValues = 200

// menuField is one line of the menu.
type menuField struct {
	name string // as it's shown
	key  string // the filter word it makes: host for host:
	by   string // what the summary counts its values by; "" when the menu has them itself
}

// menu is where the filter's menu is.
type menu struct {
	open    bool
	inField bool   // a field's values are shown, not the fields
	field   string // the key of that field
	list    list   // the cursor in what's shown; -1 in the fields is the filter line itself
	typed   string // what was typed to narrow a field's values
	counted map[string]counted
}

// counted is a field's values in the requests in view.
type counted struct {
	gen   int
	done  bool // false while it's being counted
	rows  []summary.Group
	count int // how many different values there are
}

type valuesMsg struct {
	gen   int
	by    string
	rows  []summary.Group
	count int
}

// menuRow is a value that can be added.
type menuRow struct {
	label string // the value as it's shown
	count string
	word  string // the filter word it adds, not quoted
	bad   string // why it can't be used
	typed bool   // it's what was typed, as it is
}

// menuFields are the fields that this log can be filtered on.
func (m *Model) menuFields() []menuField {
	fields := []menuField{{"Status", "status", "status"}, {"Host", "host", "host"}, {"Path", "path", "path"},
		{"Client", "client", "client"}}
	if m.cfg.Countries != nil {
		fields = append(fields, menuField{"Country", "country", "country"})
	}
	if m.cfg.Providers != nil {
		fields = append(fields, menuField{"Provider", "asn", "asn"})
	}
	fields = append(fields, menuField{"Method", "method", "method"}, menuField{"Agent", "ua", "agent"},
		menuField{"Referrer", "ref", "referrer"})
	if m.routes() {
		fields = append(fields, menuField{"Route", "route", "route"})
	}
	return append(fields, menuField{"Time", "since", ""}, menuField{"Slow", "slow", ""}, menuField{"Kind", "kind", ""})
}

func (m *Model) menuField(key string) menuField {
	for _, f := range m.menuFields() {
		if f.key == key {
			return f
		}
	}
	return menuField{}
}

// openMenu shows the fields, and has their values counted.
func (m *Model) openMenu() tea.Cmd {
	m.menu.open, m.menu.inField, m.menu.typed, m.menu.list = true, false, "", list{cursor: -1}
	return m.countValues()
}

func (m *Model) closeMenu() {
	m.menu = menu{counted: m.menu.counted}
}

// countValues counts the values of each field in the requests in view, in the background: one round for each
// field, so that a quick one doesn't wait for a slow one. What was counted for this filter isn't counted again.
func (m *Model) countValues() tea.Cmd {
	if m.log == nil || m.status != "" { // nothing read yet, or the filter is still at work: filtered() asks again
		return nil
	}
	if m.menu.counted == nil {
		m.menu.counted = map[string]counted{}
	}
	var cmds []tea.Cmd
	for _, f := range m.menuFields() {
		if c, asked := m.menu.counted[f.by]; f.by == "" || asked && c.gen == m.gen {
			continue // nothing to count, or it's counted or being counted for this filter
		}
		m.menu.counted[f.by] = counted{gen: m.gen}
		gen, log, view, by := m.gen, m.log, m.view, f.by
		cmds = append(cmds, func() tea.Msg {
			defer log.Reading()()
			rows, count := summary.CountBy(log, view, by, MenuValues)
			return valuesMsg{gen, by, rows, count}
		})
	}
	return tea.Batch(cmds...)
}

func (m *Model) counted(msg valuesMsg) {
	if msg.gen == m.gen && m.menu.counted != nil {
		m.menu.counted[msg.by] = counted{gen: msg.gen, done: true, rows: msg.rows, count: msg.count}
		m.menu.list.show(m.menuLen(), m.menuHeight())
	}
}

// valuesOf gives what was counted for a field, and whether that's there yet.
func (m *Model) valuesOf(by string) ([]summary.Group, bool) {
	c := m.menu.counted[by]
	return c.rows, c.done && c.gen == m.gen
}

// wordFor is the filter word for a value of a field, not quoted; "" when there's none.
func wordFor(key, value string) string {
	switch key {
	case "host", "path", "method":
		if value == "" {
			return ""
		}
		return key + ":" + summary.Literal(value)
	case "route":
		switch value {
		case summary.NoRouter:
			return ""
		case "":
			return "route:none"
		}
		return "route:" + summary.Literal(value)
	case "client":
		if _, err := filter.ParseNetwork(value); err != nil {
			return ""
		}
		return "client:" + value
	case "country":
		if value == "" {
			return "country:none"
		}
		return "country:" + value
	case "asn":
		return summary.Term("asn", value)
	case "ua", "ref":
		if value == "" || strings.HasPrefix(value, "~") {
			return ""
		}
		if strings.ContainsFunc(value, func(c rune) bool { return !filter.Typeable(c) }) {
			return key + ":~" + filter.RegexLiteral(value) // the same, in a form that survives editing
		}
		return key + ":" + value
	case "status":
		return "status:" + value
	}
	return ""
}

// kindWord is a kind's name as kind: takes it without quotes: with a - for a space.
func kindWord(name string) string { return strings.ReplaceAll(strings.ToLower(name), " ", "-") }

// menuRows gives the values of a field that fit what was typed, and what was typed as a value of its own.
func (m *Model) menuRows(key, typed string) []menuRow {
	var rows []menuRow
	field := m.menuField(key)
	switch key {
	case "since":
		for _, word := range []string{"since:1h", "since:24h", "since:today", "since:7d", "until:1h", "until:24h", "until:today"} {
			rows = append(rows, menuRow{label: word, word: word})
		}
	case "slow":
		rows = []menuRow{{label: "slow:1s", word: "slow:1s"}, {label: "slow:5s", word: "slow:5s"}}
	case "kind":
		counts := map[patterns.Kind]int{}
		for _, f := range m.found {
			counts[f.Kind]++
		}
		for kind, about := range patterns.Kinds {
			if kind == 0 {
				continue
			}
			row := menuRow{label: kindWord(about.Name), word: "kind:" + kindWord(about.Name)}
			if n := counts[patterns.Kind(kind)]; n > 0 && m.foundGen == m.gen {
				row.count = format.Comma(n)
			}
			rows = append(rows, row)
		}
		// Not a kind, but a name for some of the scanners: those that are one line together when they're many.
		row := menuRow{label: kindWord(patterns.SmallScansName) + " (a line each)", word: patterns.SmallScansWord}
		small := 0
		for _, f := range m.found {
			if f.Small {
				small += max(f.Addresses, 1)
			}
		}
		if small > 0 && m.foundGen == m.gen {
			row.count = format.Comma(small)
		}
		rows = append(rows, row)
		// And for some of the other bots.
		row = menuRow{label: kindWord(patterns.SmallBotsName) + " (a line each)", word: patterns.SmallBotsWord}
		small = 0
		for _, f := range m.found {
			if f.SmallBot {
				small += max(f.Many, 1)
			}
		}
		if small > 0 && m.foundGen == m.gen {
			row.count = format.Comma(small)
		}
		rows = append(rows, row)
	case "status":
		for _, class := range summary.Classes {
			if n := m.summary.Statuses[class]; n > 0 && class != "other" {
				rows = append(rows, menuRow{label: class, count: format.Comma(n), word: "status:" + class})
			}
		}
	}
	values, _ := m.valuesOf(field.by)
	for _, g := range values {
		word := wordFor(key, g.Value)
		if word == "" {
			continue
		}
		label := g.Value
		switch {
		case key == "country" && g.Value == "":
			label = "none"
		case key == "country":
			label = strings.TrimSpace(g.Value + "  " + m.cfg.Countries.Name(g.Value))
		case key == "route" && g.Value == "":
			label = "none (no route matched)"
		case key == "asn" && g.Value == "":
			label = "none"
		}
		rows = append(rows, menuRow{label: label, count: format.Comma(g.Requests), word: word})
	}
	if key == "client" && len(m.cfg.Home) > 0 {
		rows = append(rows, menuRow{label: "home (your own addresses)", word: "client:home"})
	}
	if typed == "" {
		return rows
	}
	// What fits: the typed text is in it, or is a pattern for it.
	lower := strings.ToLower(typed)
	pattern, _ := filter.Wildcard(typed, true)
	rows = slices.DeleteFunc(rows, func(r menuRow) bool {
		_, value, _ := strings.Cut(r.word, ":")
		return !strings.Contains(strings.ToLower(r.label), lower) && !strings.Contains(strings.ToLower(value), lower) &&
			(pattern == nil || !pattern.MatchString(r.label))
	})
	// And what was typed, as it is: first when it's a pattern or a list, which no value is; else last.
	var own []menuRow
	keys := []string{key}
	if key == "since" {
		keys = []string{"since", "until"}
	}
	for _, k := range keys {
		word := k + ":" + typed
		if strings.HasPrefix(lower, k+":") {
			word = typed
		}
		row := menuRow{label: word, word: word, typed: true}
		if _, err := m.filterOf(filter.Quote(word)); err != nil {
			row.bad = err.Error()
		}
		if !slices.ContainsFunc(rows, func(r menuRow) bool { return r.word == word }) {
			own = append(own, row)
		}
	}
	if strings.ContainsAny(typed, "*?[,~") || key == "client" && strings.Contains(typed, "/") || key == "since" || key == "slow" {
		return append(own, rows...)
	}
	return append(rows, own...)
}

// menuLen is how many lines the menu's list has.
func (m *Model) menuLen() int {
	if m.menu.inField {
		return len(m.menuRows(m.menu.field, m.menu.typed))
	}
	return len(m.menuFields())
}

// menuHeight is how many lines of the list fit: the menu has the place of the tab's content, less its own title.
func (m *Model) menuHeight() int { return max(m.contentHeight()-1, 1) }

// menuKey handles a key for the menu; ok is false for a key that's for the filter line.
func (m *Model) menuKey(k string, msg tea.KeyPressMsg) (cmd tea.Cmd, ok bool) {
	rows, height := m.menuLen(), m.menuHeight()
	move := func(by int) {
		l := &m.menu.list
		switch {
		case !m.menu.inField && l.cursor+by < 0:
			l.cursor, l.top = -1, 0 // back on the filter line
		case l.cursor < 0:
			l.cursor = -1
			l.move(by, rows, height)
		default:
			l.move(by, rows, height)
		}
	}
	switch k {
	case "up":
		move(-1)
		return nil, true
	case "down":
		move(1)
		return nil, true
	case "pgup":
		move(-height)
		return nil, true
	case "pgdown":
		move(height)
		return nil, true
	}
	if !m.menu.inField {
		switch k {
		case "esc":
			m.closeMenu()
			return nil, true
		case "enter":
			if m.menu.list.cursor < 0 {
				return nil, false // the filter line's own Enter
			}
			m.menu.inField, m.menu.field, m.menu.typed = true, m.menuFields()[m.menu.list.cursor].key, ""
			m.menu.list = list{}
			return m.countValues(), true
		}
		return nil, false
	}
	back := func() {
		at := slices.IndexFunc(m.menuFields(), func(f menuField) bool { return f.key == m.menu.field })
		m.menu.inField, m.menu.typed, m.menu.list = false, "", list{cursor: at}
		m.menu.list.show(m.menuLen(), m.menuHeight())
	}
	switch k {
	case "esc":
		back()
	case "enter", "ctrl+n":
		list := m.menuRows(m.menu.field, m.menu.typed)
		if m.menu.list.cursor >= len(list) {
			m.notice = "nothing to add: type a value"
			return nil, true
		}
		return m.menuAdd(list[m.menu.list.cursor], k == "ctrl+n"), true
	case "home":
		move(-rows)
	case "end":
		move(rows)
	case "backspace":
		if m.menu.typed == "" {
			back()
			break
		}
		typed := []rune(m.menu.typed)
		m.menu.typed, m.menu.list = string(typed[:len(typed)-1]), list{}
	case "ctrl+u":
		m.menu.typed, m.menu.list = "", list{}
	default:
		if msg.Text != "" {
			m.menu.typed, m.menu.list = m.menu.typed+msg.Text, list{}
		}
	}
	return nil, true
}

// menuAdd adds a value's word to the filter, turned around or not, and goes back to the fields for a next one.
func (m *Model) menuAdd(row menuRow, negate bool) tea.Cmd {
	if row.bad != "" {
		m.notice = row.bad
		return nil
	}
	key, _, _ := strings.Cut(row.word, ":")
	words, err := filter.Split(m.input.Value())
	if err != nil {
		m.notice = err.Error()
		return nil
	}
	word := row.word
	switch {
	case negate && (key == "since" || key == "until"):
		m.notice = "-" + key + ": can't be turned around; use the other one"
		return nil
	case negate:
		word = "-" + word
	case key == "since" || key == "until":
		// One start and one end: the new one takes the place of the one there is.
		words = slices.DeleteFunc(words, func(w string) bool { return strings.HasPrefix(strings.ToLower(w), key+":") })
	}
	if !slices.Contains(words, word) {
		words = append(words, word)
	}
	text := filter.Join(words)
	m.menu.inField, m.menu.typed, m.menu.list = false, "", list{cursor: -1}
	cmd := m.setFilter(text)
	if m.notice != "" {
		m.input.SetValue(text) // another word of the line can't be used yet: it's kept, to put right
	}
	m.input.CursorEnd()
	return cmd
}

// examples is what a field's line shows after its name: some of its values in the requests in view.
func (m *Model) examples(f menuField) string {
	switch f.key {
	case "since":
		return "since:1h · since:today · until:2026-12-22T14:00 · t goes through the ranges"
	case "slow":
		return "slow:1s · slow:5s · took at least this long"
	case "kind":
		return "for Patterns, not the requests: scanner · scraper · login-attempts · *crawler"
	}
	if _, ok := m.valuesOf(f.by); !ok && m.log != nil {
		return "counting…"
	}
	var parts []string
	for _, row := range m.menuRows(f.key, "") {
		if len(parts) == 4 {
			break
		}
		part := row.label
		if f.key == "status" || f.key == "method" || f.key == "country" || f.key == "asn" {
			part = strings.TrimSpace(part + " " + row.count)
		}
		parts = append(parts, ansi.Truncate(Clean(part), 34, "…"))
	}
	return strings.Join(parts, " · ")
}

// menuView draws the menu, in the place of the tab's content.
func (m *Model) menuView() []string {
	height := m.menuHeight()
	var lines []string
	if !m.menu.inField {
		lines = append(lines, bold.Render(" Filter on")+muted.Render(" · ↑ ↓ choose, enter opens · or type the words in the filter line"))
		fields := m.menuFields()
		for i := m.menu.list.top; i < min(m.menu.list.top+height, len(fields)); i++ {
			f := fields[i]
			name := fmt.Sprintf(" %-9s", f.name)
			if i == m.menu.list.cursor {
				name = cursor.Render(name)
			}
			lines = append(lines, " "+name+" "+muted.Render(m.examples(f)))
		}
		return lines
	}
	field := m.menuField(m.menu.field)
	rows := m.menuRows(m.menu.field, m.menu.typed)
	about := fmt.Sprintf(" · %s", format.Plural(len(rows), "value"))
	if c := m.menu.counted[field.by]; field.by != "" && (!c.done || c.gen != m.gen) {
		about = " · counting…"
	} else if c.count > len(c.rows) && m.menu.typed == "" {
		about = fmt.Sprintf(" · the %s most common of %s", format.Comma(len(c.rows)), format.Comma(c.count))
	}
	if m.menu.field == "kind" {
		about += " · for Patterns, not the requests"
	}
	lines = append(lines, bold.Render(" "+field.name+": ")+Clean(m.menu.typed)+cursor.Render(" ")+
		muted.Render(about+" · type to narrow, or a value of your own"))
	width := len("value")
	for _, row := range rows {
		width = max(width, ansi.StringWidth(Clean(row.label)))
	}
	width = min(width, max(m.width-16, 10))
	for i := m.menu.list.top; i < min(m.menu.list.top+height, len(rows)); i++ {
		row := rows[i]
		line := " " + fit(Clean(row.label), width, false) + " " + fit(row.count, 10, true) + " "
		if i == m.menu.list.cursor {
			line = cursor.Render(line)
		}
		switch {
		case row.bad != "":
			line += m.look.red.Render(" " + Clean(row.bad))
		case row.typed:
			line += muted.Render(" as typed")
		}
		lines = append(lines, " "+line)
	}
	return lines
}

// The filter line while it's edited.

// span is a word of the filter line: from its first character to after its last, in characters.
type span struct{ from, to int }

// wordSpans finds the words of a filter text as filter.Split takes them: quotes keep spaces in a word.
func wordSpans(text []rune) []span {
	var spans []span
	start := -1
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c == ' ' || c == '\t' || c == '\n' {
			if start >= 0 {
				spans, start = append(spans, span{start, i}), -1
			}
			continue
		}
		if start < 0 {
			start = i
		}
		switch c {
		case '\'':
			for i++; i < len(text) && text[i] != '\''; i++ {
			}
		case '"':
			for i++; i < len(text) && text[i] != '"'; i++ {
				if text[i] == '\\' {
					i++
				}
			}
		case '\\':
			i++
		}
	}
	if start >= 0 {
		spans = append(spans, span{start, len(text)})
	}
	return spans
}

// wordAt gives the word that the cursor is in or right after; ok is false between words.
func wordAt(text []rune, at int) (span, bool) {
	for _, s := range wordSpans(text) {
		if at >= s.from && at <= s.to {
			return s, true
		}
	}
	return span{at, at}, false
}

// badWords gives the words of the filter line that can't be used, and why the first of them can't. Each word is
// read by the filter's own parser, as the whole line will be.
func (m *Model) badWords() (bad []span, reason string) {
	text := []rune(m.input.Value())
	if _, err := filter.Split(string(text)); err != nil {
		spans := wordSpans(text)
		if len(spans) == 0 {
			return nil, err.Error()
		}
		return spans[len(spans)-1:], err.Error()
	}
	for _, s := range wordSpans(text) {
		if _, err := m.filterOf(string(text[s.from:s.to])); err != nil {
			if bad = append(bad, s); reason == "" {
				reason = err.Error()
			}
		}
	}
	return bad, reason
}

// editKey handles a key while the filter is edited.
func (m *Model) editKey(msg tea.KeyPressMsg) tea.Cmd {
	k := msg.String()
	if k != "tab" && k != "shift+tab" {
		m.completing = nil
	}
	if m.menu.open {
		if cmd, ok := m.menuKey(k, msg); ok {
			return cmd
		}
	}
	text, at := []rune(m.input.Value()), m.input.Position()
	switch k {
	case "enter":
		m.editing = false
		m.input.Blur()
		cmd := m.setFilter(m.input.Value())
		if m.notice != "" { // keep editing what can't be used
			m.editing = true
			return m.input.Focus()
		}
		m.closeMenu()
		return cmd
	case "esc":
		m.editing = false
		m.input.Blur()
		m.input.SetValue(m.filterText)
		return nil
	case "down":
		return m.openMenu()
	case "up", "pgup", "pgdown":
		return nil
	case "tab":
		return m.complete(1)
	case "shift+tab":
		return m.complete(-1)
	case "alt+left", "ctrl+left", "alt+b":
		// To the start of this word, or of the one before.
		to := 0
		for _, s := range wordSpans(text) {
			if s.from < at {
				to = s.from
			}
		}
		m.input.SetCursor(to)
		return nil
	case "alt+right", "ctrl+right", "alt+f":
		// To the end of this word, or of the next.
		to := len(text)
		for _, s := range slices.Backward(wordSpans(text)) {
			if s.to > at {
				to = s.to
			}
		}
		m.input.SetCursor(to)
		return nil
	case "ctrl+w", "alt+backspace", "ctrl+backspace":
		// The whole word the cursor is in or after, with the space that goes with it.
		s, ok := wordAt(text, at)
		if !ok {
			for _, w := range wordSpans(text) {
				if w.to <= at {
					s, ok = w, true
				}
			}
		}
		if !ok {
			return nil
		}
		from, to := s.from, s.to
		for to < len(text) && text[to] == ' ' {
			to++
		}
		if to == len(text) {
			for from > 0 && text[from-1] == ' ' {
				from--
			}
		}
		m.input.SetValue(string(text[:from]) + string(text[to:]))
		m.input.SetCursor(from)
		return nil
	}
	var cmd tea.Cmd
	m.input, cmd = m.input.Update(msg)
	return cmd
}

// completing is a completion that Tab goes through.
type completing struct {
	word    span     // the word that's completed
	options []string // what it can be, quoted
	at      int
}

// complete completes the word at the cursor: a field's name first (ho to host:), then its value, from the
// values that the requests in view have. Tab again goes to the next one that fits, Shift+Tab back.
func (m *Model) complete(by int) tea.Cmd {
	text, at := []rune(m.input.Value()), m.input.Position()
	if c := m.completing; c != nil && len(c.options) > 0 {
		c.at = (c.at + by + len(c.options)) % len(c.options)
		return m.completed(text)
	}
	s, ok := wordAt(text, at)
	if !ok {
		s = span{at, at}
	}
	words, _ := filter.Split(string(text[s.from:s.to]))
	word := ""
	if len(words) == 1 {
		word = words[0]
	}
	sign := ""
	if strings.HasPrefix(word, "-") {
		sign, word = "-", word[1:]
	}
	key, value, colon := strings.Cut(word, ":")
	key = strings.ToLower(key)
	var options []string
	var cmd tea.Cmd
	if !colon {
		for _, name := range []string{"status", "host", "path", "client", "country", "asn", "method", "ua", "ref", "route", "since",
			"until", "slow", "kind"} {
			if strings.HasPrefix(name, key) && (name != "country" || m.cfg.Countries != nil) && (name != "asn" || m.cfg.Providers != nil) &&
				(name != "route" || m.routes()) {
				options = append(options, sign+name+":")
			}
		}
	} else {
		menuKey := key
		if key == "until" {
			menuKey = "since"
		}
		if m.menuField(menuKey).key == "" {
			return nil
		}
		cmd = m.countValues()
		if field := m.menuField(menuKey); field.by != "" {
			if _, ok := m.valuesOf(field.by); !ok {
				m.notice = "counting the values: Tab again in a moment"
				return cmd
			}
		}
		lower := strings.ToLower(value)
		var starts, has []string
		for _, row := range m.menuRows(menuKey, "") {
			rowKey, rowValue, _ := strings.Cut(row.word, ":")
			if rowKey != key {
				continue
			}
			switch option := sign + filter.Quote(row.word); {
			case strings.HasPrefix(strings.ToLower(rowValue), lower):
				starts = append(starts, option)
			case strings.Contains(strings.ToLower(rowValue), lower):
				has = append(has, option)
			}
		}
		options = append(starts, has...)
	}
	if len(options) == 0 {
		m.notice = "nothing in view fits " + Clean(word)
		return cmd
	}
	m.completing = &completing{word: s, options: options}
	if by < 0 {
		m.completing.at = len(options) - 1
	}
	return tea.Batch(cmd, m.completed(text))
}

// completed puts the completion that's chosen in the place of the word.
func (m *Model) completed(text []rune) tea.Cmd {
	c := m.completing
	option := []rune(c.options[c.at])
	m.input.SetValue(string(text[:c.word.from]) + string(option) + string(text[c.word.to:]))
	c.word.to = c.word.from + len(option)
	m.input.SetCursor(c.word.to)
	if len(c.options) > 1 {
		m.notice = fmt.Sprintf("%d of %d that fit: Tab for the next, Shift+Tab back", c.at+1, len(c.options))
	}
	return nil
}

// filterLine draws the filter line while it's edited: the words that can't be used in m.look.red, and the cursor. When
// the text is longer than the window, the part around the cursor shows.
func (m *Model) filterLine() string {
	text, at := []rune(m.input.Value()), m.input.Position()
	bad, _ := m.badWords()
	room := max(m.width-len(m.input.Prompt)-1, 5)
	from := 0
	if len(text)+1 > room {
		from = min(max(at-room+1, 0), len(text)+1-room)
		if at < from {
			from = at
		}
	}
	var b strings.Builder
	b.WriteString(m.input.Prompt)
	for i := from; i <= len(text) && i < from+room; i++ {
		c := " "
		if i < len(text) {
			c = Clean(string(text[i])) // a format character such as U+202E is drawn as its code, not obeyed
		}
		style := bold
		if slices.ContainsFunc(bad, func(s span) bool { return i >= s.from && i < s.to }) {
			style = m.look.red
		}
		if i == at && !m.menu.inField {
			style = style.Reverse(true)
		}
		if i == len(text) && i != at {
			continue
		}
		b.WriteString(style.Render(c))
	}
	return b.String()
}

// editKeys are the keys while the filter is edited, the most useful first.
func (m *Model) editKeys() [][2]string {
	switch {
	case m.menu.inField:
		return [][2]string{{"enter", "Add"}, {"ctrl+n", "Add as not"}, {"↑↓", "Value"}, {"esc", "Fields"}, {"type", "to narrow"}}
	case m.menu.open && m.menu.list.cursor >= 0:
		return [][2]string{{"enter", "Open"}, {"↑↓", "Field"}, {"esc", "Close"}, {"tab", "Complete"}}
	case m.menu.open:
		return [][2]string{{"enter", "Apply"}, {"↓", "Fields"}, {"esc", "Close"}, {"tab", "Complete"}, {"alt+←→", "Word"},
			{"ctrl+w", "Delete word"}}
	}
	return [][2]string{{"enter", "Apply"}, {"esc", "Cancel"}, {"↓", "Fields"}, {"tab", "Complete"}, {"alt+←→", "Word"},
		{"ctrl+w", "Delete word"}}
}
