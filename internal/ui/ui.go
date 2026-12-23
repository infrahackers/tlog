// Package ui is tlog's browser: the requests, newest first, a filter, a summary of what's in the filter, the
// requests grouped by a field, the details of one request, and following the log as it grows.
package ui

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"

	"github.com/infrahackers/tlog/internal/filter"
	"github.com/infrahackers/tlog/internal/logs"
	"github.com/infrahackers/tlog/internal/summary"
)

// Ranges are the time ranges t goes through, on top of since: and until: in the filter.
var Ranges = []struct{ Name, Since string }{
	{"all days", ""},
	{"last 24 h", "24h"},
	{"last hour", "1h"},
	{"today", "today"},
	{"last 7 days", "7d"},
}

const (
	// Slow is the duration from which a request is shown in red.
	Slow = time.Second
	// FollowRefresh is how often, at most, the summary and the groups are made again while following.
	FollowRefresh = 5 * time.Second
	// FollowEvery is how often the files are read while following.
	FollowEvery = time.Second
	// SummaryTop is how many rows each list in the summary has.
	SummaryTop = 10
)

// Config is what the browser shows.
type Config struct {
	Inputs func() ([]logs.Input, error) // called again for r, so a folder's new files are found
	Stdin  io.Reader
	Folder bool // the inputs are a log folder: today and the rotated days
	Home   []netip.Prefix
	Name   string
	Filter string
}

type tab int

const (
	tabRequests tab = iota
	tabSummary
	tabGroups
)

var tabNames = []string{"Requests", "Summary", "Group by"}

// list is a cursor in a list, and the first row shown.
type list struct{ cursor, top int }

func (l *list) move(by, rows, height int) {
	l.cursor = max(min(l.cursor+by, rows-1), 0)
	l.show(rows, height)
}

func (l *list) show(rows, height int) {
	height = max(height, 1)
	if l.cursor < l.top {
		l.top = l.cursor
	}
	if l.cursor >= l.top+height {
		l.top = l.cursor - height + 1
	}
	l.top = max(min(l.top, rows-height), 0)
}

// Messages.
type (
	progressMsg struct {
		load int
		text string
	}
	loadedMsg struct {
		load int
		log  *logs.Log
		err  error
	}
	filteredMsg struct {
		gen, version int
		view         []*logs.Request // newest first
		summary      summary.Summary
		fits         Fits // the longest client and method in view
	}
	groupedMsg struct {
		gen   int
		by    string
		rows  []summary.Group
		count int
	}
	chanMsg struct {
		msg tea.Msg
		ch  chan tea.Msg
	}
	rawMsg struct {
		request *logs.Request
		data    map[string]any
	}
	tickMsg struct{}
)

// Model is the browser.
type Model struct {
	cfg    Config
	isHome func(string) bool
	now    func() time.Time
	every  time.Duration // how often to follow; 0 in the tests, which send the ticks themselves

	log        *logs.Log
	logVersion int // goes up when the log changes
	loadID     int
	loading    bool
	err        error // a first read that failed: tlog stops with it
	status     string
	notice     string // an error to show until the next key

	filterText string
	input      textinput.Model
	editing    bool
	rangeIndex int
	chosen     *filter.Filter
	gen        int
	view       []*logs.Request // newest first
	summary    summary.Summary
	fits       Fits // the longest client and method in view, for their columns

	width, height int
	tab           tab
	requests      list

	section    int    // the summary's list with the cursor
	sumRows    [5]int // the cursor in each of the summary's lists
	sumScroll  int
	groupField int
	groups     []summary.Group
	groupCount int
	groupsGen  int // the filter the groups are for; -1 when there are none
	groupsBy   string
	groupList  list

	details *details

	following   bool
	stale       bool // while following, the summary's lists and the groups weren't made again
	lastRefresh time.Time
	lastClick   time.Time
	lastRow     int
}

// New makes the browser.
func New(cfg Config) *Model {
	input := textinput.New()
	input.Prompt = "filter: "
	input.Placeholder = "status:4xx host:shop.* -client:home ua:bot since:2h  (f or / to change)"
	styles := textinput.DefaultDarkStyles()
	styles.Cursor.Blink = false
	input.SetStyles(styles)
	input.SetValue(cfg.Filter)
	home := cfg.Home
	return &Model{
		cfg:        cfg,
		isHome:     func(client string) bool { return filter.InNetworks(client, home) },
		now:        time.Now,
		every:      FollowEvery,
		input:      input,
		filterText: cfg.Filter,
		groupsGen:  -1,
		width:      100,
		height:     30,
	}
}

// Err is why tlog stopped, when the logs couldn't be read.
func (m *Model) Err() error { return m.err }

// Init starts reading.
func (m *Model) Init() tea.Cmd { return m.load() }

func wait(ch chan tea.Msg) tea.Cmd {
	return func() tea.Msg {
		msg, ok := <-ch
		if !ok {
			return nil
		}
		return chanMsg{msg, ch}
	}
}

// load reads the inputs in the background, telling how far it is.
func (m *Model) load() tea.Cmd {
	m.loading = true
	m.loadID++
	id := m.loadID
	m.status = "reading…"
	ch := make(chan tea.Msg, 64)
	resolve, stdin := m.cfg.Inputs, m.cfg.Stdin
	go func() {
		defer close(ch)
		inputs, err := resolve()
		if err != nil {
			ch <- loadedMsg{load: id, err: err}
			return
		}
		log, err := logs.Read(inputs, stdin, func(done, total, requests int) {
			select {
			case ch <- progressMsg{id, fmt.Sprintf("reading: %d of %d files, %s requests", done, total, comma(requests))}:
			default:
			}
		})
		ch <- loadedMsg{load: id, log: log, err: err}
	}()
	return wait(ch)
}

// apply filters the requests again, in the background.
func (m *Model) apply() tea.Cmd {
	now := m.now()
	chosen, err := filter.Parse(m.filterText, now, m.cfg.Home)
	if err == nil && Ranges[m.rangeIndex].Since != "" {
		since, _ := filter.Moment(Ranges[m.rangeIndex].Since, now)
		chosen.Since = max(chosen.Since, since.UnixNano())
	}
	if err != nil {
		m.notice = err.Error()
		return nil
	}
	m.chosen = chosen
	m.lastRefresh = now
	if m.log == nil {
		return nil
	}
	m.gen++
	m.status = "filtering…"
	gen, version, requests, isHome := m.gen, m.logVersion, m.log.Requests, m.isHome
	return func() tea.Msg {
		view := make([]*logs.Request, 0, len(requests)/4)
		var fits Fits
		for _, r := range requests {
			if chosen.Match(r) {
				view = append(view, r)
				fits.add(r)
			}
		}
		made := summary.Make(view, isHome, SummaryTop)
		slices.Reverse(view)
		return filteredMsg{gen, version, view, made, fits}
	}
}

// makeGroups groups what's in the filter, in the background.
func (m *Model) makeGroups() tea.Cmd {
	m.groupsGen = m.gen
	by := summary.Fields[m.groupField]
	gen, view := m.gen, m.view
	return func() tea.Msg {
		rows, count := summary.GroupBy(view, by, summary.GroupLimit)
		return groupedMsg{gen, by, rows, count}
	}
}

func (m *Model) tick() tea.Cmd {
	if m.every == 0 {
		return nil
	}
	return tea.Tick(m.every, func(time.Time) tea.Msg { return tickMsg{} })
}

// setFilter takes a new filter text when it can be used.
func (m *Model) setFilter(text string) tea.Cmd {
	if _, err := filter.Parse(text, m.now(), m.cfg.Home); err != nil {
		m.notice = err.Error()
		return nil
	}
	m.filterText = filter.Join(split(text))
	m.input.SetValue(m.filterText)
	return m.apply()
}

// split gives the words of a filter text; of one that can't be split, none.
func split(text string) []string {
	words, _ := filter.Split(text)
	return words
}

// addWords adds filter words (from the summary, a group or the details) and shows the requests.
func (m *Model) addWords(words string) tea.Cmd {
	if words == "" {
		return nil
	}
	m.details = nil
	m.tab = tabRequests
	return m.setFilter(filter.Add(m.filterText, split(words)...))
}

// Update handles a message.
func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case chanMsg:
		_, cmd := m.Update(msg.msg)
		return m, tea.Batch(cmd, wait(msg.ch))
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.input.SetWidth(max(m.width-len(m.input.Prompt)-2, 10))
		m.requests.show(len(m.view), m.listHeight())
		return m, nil
	case progressMsg:
		if msg.load == m.loadID {
			m.status = msg.text
		}
		return m, nil
	case loadedMsg:
		return m, m.loaded(msg)
	case filteredMsg:
		return m, m.filtered(msg)
	case groupedMsg:
		if msg.gen == m.gen && msg.by == summary.Fields[m.groupField] {
			m.groups, m.groupCount, m.groupsBy = msg.rows, msg.count, msg.by
			m.groupList.show(len(m.groups), m.contentHeight()-2)
		}
		return m, nil
	case rawMsg:
		if m.details != nil && m.details.request == msg.request {
			m.details.data, m.details.reading = msg.data, false
		}
		return m, nil
	case tickMsg:
		return m, m.follow()
	case tea.KeyPressMsg:
		return m, m.key(msg)
	case tea.MouseClickMsg:
		return m, m.click(msg.Mouse())
	case tea.MouseWheelMsg:
		m.wheel(msg.Mouse())
		return m, nil
	}
	if m.editing {
		var cmd tea.Cmd
		m.input, cmd = m.input.Update(msg)
		return m, cmd
	}
	return m, nil
}

func (m *Model) loaded(msg loadedMsg) tea.Cmd {
	if msg.load != m.loadID {
		return nil
	}
	m.loading = false
	m.status = ""
	if msg.err != nil {
		if m.log == nil {
			m.err = msg.err
			return tea.Quit
		}
		m.notice = msg.err.Error()
		return nil
	}
	m.log = msg.log
	m.logVersion++
	m.notice = strings.Join(msg.log.Notes, "; ")
	return m.apply()
}

func (m *Model) filtered(msg filteredMsg) tea.Cmd {
	if msg.gen != m.gen {
		return nil
	}
	m.view, m.summary, m.fits = msg.view, msg.summary, msg.fits
	m.status, m.stale = "", false
	m.requests.cursor = min(m.requests.cursor, max(len(m.view)-1, 0))
	m.requests.show(len(m.view), m.listHeight())
	for i := range m.sumRows {
		m.sumRows[i] = 0
	}
	var cmds []tea.Cmd
	if msg.version != m.logVersion { // followed meanwhile: what was added is missing
		cmds = append(cmds, m.apply())
	}
	if m.tab == tabGroups {
		cmds = append(cmds, m.makeGroups())
	}
	return tea.Batch(cmds...)
}

// follow reads what was added to the log, and adds what's in the filter on top.
func (m *Model) follow() tea.Cmd {
	if !m.following {
		return nil
	}
	if m.loading || m.log == nil {
		return m.tick()
	}
	added, err := m.log.Follow()
	if errors.Is(err, logs.ErrRotated) {
		if slices.ContainsFunc(m.log.Inputs, logs.Input.Stdin) {
			// Reading again would lose what came from standard input.
			m.following = false
			m.notice = "the log was rotated; following stopped, as standard input can't be read again"
			return nil
		}
		m.status = "the log was rotated, reading again…"
		return tea.Batch(m.load(), m.tick())
	}
	if err != nil { // what was read before it failed is in added
		m.notice = err.Error()
	}
	if len(added) == 0 {
		return m.tick()
	}
	m.logVersion++
	var matching []*logs.Request
	for _, r := range added {
		if m.chosen != nil && m.chosen.Match(r) {
			matching = append(matching, r)
		}
	}
	if len(matching) == 0 {
		return m.tick()
	}
	slices.Reverse(matching)
	// Keep the same request under the cursor, unless it's at the top.
	if m.requests.cursor > 0 && m.requests.cursor < len(m.view) {
		current := m.view[m.requests.cursor].Time
		above := 0
		for _, r := range matching {
			if r.Time >= current {
				above++
			}
		}
		m.requests.cursor += above
		m.requests.top += above
	}
	m.view = mergeNewest(m.view, matching)
	for _, r := range matching {
		m.fits.add(r)
	}
	m.requests.show(len(m.view), m.listHeight())
	for _, r := range matching {
		m.summary.Add(r)
	}
	if m.tab != tabRequests && m.now().Sub(m.lastRefresh) >= FollowRefresh {
		return tea.Batch(m.apply(), m.tick())
	}
	m.stale = true
	return m.tick()
}

// mergeNewest merges two lists that are newest first into a new one; on equal times, b comes first.
func mergeNewest(a, b []*logs.Request) []*logs.Request {
	out := make([]*logs.Request, 0, len(a)+len(b))
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		if b[j].Time >= a[i].Time {
			out = append(out, b[j])
			j++
		} else {
			out = append(out, a[i])
			i++
		}
	}
	out = append(out, a[i:]...)
	return append(out, b[j:]...)
}

func (m *Model) toggleFollow() tea.Cmd {
	if m.log != nil && !m.log.Followable() {
		m.notice = "nothing to follow: gzipped files and standard input don't grow"
		return nil
	}
	m.following = !m.following
	if !m.following {
		return nil
	}
	m.requests.cursor, m.requests.top = 0, 0
	return m.tick()
}

func (m *Model) key(msg tea.KeyPressMsg) tea.Cmd {
	k := msg.String()
	m.notice = ""
	if k == "ctrl+c" {
		return tea.Quit
	}
	if m.editing {
		switch k {
		case "enter":
			m.editing = false
			m.input.Blur()
			cmd := m.setFilter(m.input.Value())
			if m.notice != "" { // keep editing what can't be used
				m.editing = true
				return m.input.Focus()
			}
			return cmd
		case "esc":
			m.editing = false
			m.input.Blur()
			m.input.SetValue(m.filterText)
			return nil
		}
		var cmd tea.Cmd
		m.input, cmd = m.input.Update(msg)
		return cmd
	}
	if m.details != nil {
		return m.detailsKey(k)
	}
	switch k {
	case "q":
		return tea.Quit
	case "f", "/":
		m.editing = true
		m.input.CursorEnd()
		return m.input.Focus()
	case "4":
		return m.setFilter(filter.Toggle(m.filterText, "status:4xx"))
	case "5":
		return m.setFilter(filter.Toggle(m.filterText, "status:5xx"))
	case "n":
		if !m.routes() {
			m.notice = "this log has no routes: nginx doesn't log them"
			return nil
		}
		return m.setFilter(filter.Toggle(m.filterText, "route:none"))
	case "t":
		m.rangeIndex = (m.rangeIndex + 1) % len(Ranges)
		return m.apply()
	case "s":
		if m.tab == tabSummary {
			m.tab = tabRequests
			return nil
		}
		return m.showTab(tabSummary)
	case "g":
		if m.tab == tabGroups {
			m.groupField = (m.groupField + 1) % len(summary.Fields)
			if summary.Fields[m.groupField] == "route" && !m.routes() {
				m.groupField = (m.groupField + 1) % len(summary.Fields)
			}
			m.groupList = list{}
			return m.makeGroups()
		}
		return m.showTab(tabGroups)
	case "F":
		return m.toggleFollow()
	case "r":
		if m.cfg.Stdin != nil && m.log != nil && slices.ContainsFunc(m.log.Inputs, logs.Input.Stdin) {
			m.notice = "standard input can't be read again"
			return nil
		}
		if m.loading { // one at a time: each holds a whole log
			m.notice = "still reading"
			return nil
		}
		return m.load()
	}
	switch m.tab {
	case tabRequests:
		return m.requestsKey(k)
	case tabSummary:
		return m.summaryKey(k)
	default:
		return m.groupsKey(k)
	}
}

func (m *Model) showTab(t tab) tea.Cmd {
	m.tab = t
	if t != tabRequests && m.stale && m.log != nil {
		return m.apply() // what was followed meanwhile is only in the totals; the groups are made after it
	}
	if t == tabGroups && (m.groupsGen != m.gen || m.groupsBy != summary.Fields[m.groupField]) && m.log != nil {
		return m.makeGroups()
	}
	return nil
}

func (m *Model) requestsKey(k string) tea.Cmd {
	rows, height := len(m.view), m.listHeight()
	switch k {
	case "up", "k":
		m.requests.move(-1, rows, height)
	case "down", "j":
		m.requests.move(1, rows, height)
	case "pgup":
		m.requests.move(-height, rows, height)
	case "pgdown", "space":
		m.requests.move(height, rows, height)
	case "home":
		m.requests.move(-rows, rows, height)
	case "end":
		m.requests.move(rows, rows, height)
	case "enter":
		return m.openDetails()
	}
	return nil
}

func (m *Model) groupsKey(k string) tea.Cmd {
	rows, height := len(m.groups), m.contentHeight()-2
	switch k {
	case "up", "k":
		m.groupList.move(-1, rows, height)
	case "down", "j":
		m.groupList.move(1, rows, height)
	case "pgup":
		m.groupList.move(-height, rows, height)
	case "pgdown", "space":
		m.groupList.move(height, rows, height)
	case "home":
		m.groupList.move(-rows, rows, height)
	case "end":
		m.groupList.move(rows, rows, height)
	case "enter":
		if m.groupList.cursor < len(m.groups) {
			return m.addWords(summary.Term(m.groupsBy, m.groups[m.groupList.cursor].Value))
		}
	}
	return nil
}

func (m *Model) summaryKey(k string) tea.Cmd {
	sections := m.sections()
	switch k {
	case "tab", "right", "l":
		m.section = (m.section + 1) % len(sections)
	case "shift+tab", "left", "h":
		m.section = (m.section + len(sections) - 1) % len(sections)
	case "up", "k":
		m.sumRows[m.section] = max(m.sumRows[m.section]-1, 0)
	case "down", "j":
		m.sumRows[m.section] = min(m.sumRows[m.section]+1, max(len(sections[m.section].rows)-1, 0))
	case "enter":
		s := sections[m.section]
		if row := m.sumRows[m.section]; row < len(s.rows) {
			return m.addWords(s.rows[row].term)
		}
	}
	return nil
}

// openDetails shows the request under the cursor, and reads its line in the background: in a gzipped file
// that's everything before it.
func (m *Model) openDetails() tea.Cmd {
	if m.requests.cursor >= len(m.view) || m.log == nil {
		return nil
	}
	r, log := m.view[m.requests.cursor], m.log
	m.details = &details{request: r, reading: true}
	return func() tea.Msg { return rawMsg{r, log.Raw(r)} }
}

// Layout: the bar, the filter and the tabs on top, the counts and the keys below.
func (m *Model) contentHeight() int { return max(m.height-5, 3) }
func (m *Model) listHeight() int    { return m.contentHeight() - 1 }

func (m *Model) click(mouse tea.Mouse) tea.Cmd {
	if mouse.Button != tea.MouseLeft || m.details != nil {
		return nil
	}
	m.notice = ""
	switch {
	case mouse.Y == 1:
		m.editing = true
		return m.input.Focus()
	case mouse.Y == 2:
		x := 1
		for i, name := range tabNames {
			if mouse.X >= x && mouse.X < x+len(name)+2 {
				return m.showTab(tab(i))
			}
			x += len(name) + 2
		}
	case mouse.Y >= 4 && mouse.Y < 4+m.listHeight() && m.tab == tabRequests:
		row := m.requests.top + mouse.Y - 4
		if row < len(m.view) {
			double := row == m.lastRow && time.Since(m.lastClick) < 400*time.Millisecond
			m.requests.cursor, m.lastRow, m.lastClick = row, row, time.Now()
			if double {
				return m.openDetails()
			}
		}
	case mouse.Y >= 5 && mouse.Y < 5+m.contentHeight()-2 && m.tab == tabGroups:
		row := m.groupList.top + mouse.Y - 5
		if row < len(m.groups) {
			double := row == m.lastRow && time.Since(m.lastClick) < 400*time.Millisecond
			m.groupList.cursor, m.lastRow, m.lastClick = row, row, time.Now()
			if double {
				return m.groupsKey("enter")
			}
		}
	}
	return nil
}

func (m *Model) wheel(mouse tea.Mouse) {
	by := 3
	if mouse.Button == tea.MouseWheelUp {
		by = -3
	} else if mouse.Button != tea.MouseWheelDown {
		return
	}
	switch m.tab {
	case tabRequests:
		m.requests.move(by, len(m.view), m.listHeight())
	case tabGroups:
		m.groupList.move(by, len(m.groups), m.contentHeight()-2)
	case tabSummary:
		key := "down"
		if by < 0 {
			key = "up"
		}
		m.summaryKey(key)
	}
}
