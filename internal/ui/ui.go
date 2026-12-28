// Package ui is tlog's browser: the requests, newest first, a filter, a summary of what's in the filter, the
// requests grouped by a field, the details of one request, and following the log as it grows.
package ui

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/colorprofile"

	"github.com/infrahackers/tlog/internal/filter"
	"github.com/infrahackers/tlog/internal/geo"
	"github.com/infrahackers/tlog/internal/logs"
	"github.com/infrahackers/tlog/internal/memory"
	"github.com/infrahackers/tlog/internal/patterns"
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
	// Slow is the duration from which a request is shown in m.look.red.
	Slow = time.Second
	// Slowish is from where a request's duration is yellow in the list: not slow, but worth a look.
	Slowish = Slow / 4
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
	// Countries is the country database, nil for none; Providers the ASN database, nil for none. Notice is
	// something to say about them at the start.
	Countries *geo.Countries
	Providers *geo.Providers
	Notice    string
	// Memory is how much memory may be used before the browser asks; no Bytes for no limit.
	Memory memory.Limit
	// Cache keeps what was read of the files for the next time; nil for none.
	Cache *logs.Cache
	// NoQueryString leaves the query strings out of the paths while reading: see logs.Options.
	NoQueryString bool
}

type tab int

const (
	tabRequests tab = iota
	tabSummary
	tabGroups
	tabPatterns
)

var tabNames = []string{"Requests", "Summary", "Group by", "Patterns"}

// tabKeys are the keys that show the tabs; the requests are where esc goes back to.
var tabKeys = []string{"", "s", "g", "p"}

// tabLabel is a tab as the tabs line has it: with its key before its name.
func tabLabel(t tab) string { return strings.TrimSpace(tabKeys[t] + " " + tabNames[t]) }

// list is a cursor in a list, and the first row shown.
type list struct{ cursor, top int }

func (l *list) move(by, rows, height int) {
	l.cursor = max(min(l.cursor+by, rows-1), 0)
	l.show(rows, height)
}

// key moves the cursor for a key of the lists: a row up or down, a page, to the start or the end. It's false for
// another key.
func (l *list) key(k string, rows, height int) bool {
	var by int
	switch k {
	case "up", "k":
		by = -1
	case "down", "j":
		by = 1
	case "pgup":
		by = -height
	case "pgdown", "space":
		by = height
	case "home":
		by = -rows
	case "end":
		by = rows
	default:
		return false
	}
	l.move(by, rows, height)
	return true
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
	pipedMsg    struct{ load int } // standard input is among what's read
	progressMsg struct {
		load  int
		text  string
		share int // how much is read, in percents, or unknown
	}
	loadedMsg struct {
		load int
		log  *logs.Log
		err  error
		free bool // it was agreed to go past the memory limit
	}
	filteredMsg struct {
		gen     int
		log     *logs.Log
		version int      // of the log, when it was filtered
		view    []uint32 // the places in the log of what matches, oldest first
		summary summary.Summary
		fits    Fits // the longest client and method in view
		matcher *filter.Matcher
	}
	groupedMsg struct {
		gen     int
		by      string
		rows    []summary.Group
		count   int
		stopped bool // at the memory limit: no rows
	}
	lookingMsg struct { // how far looking for patterns is
		gen, find int
		text      string
		share     int // how much is done, in percents, or unknown
	}
	patternsMsg struct {
		gen     int
		find    int
		found   []patterns.Finding
		all     patterns.Counts
		stopped bool // at the memory limit: nothing found
	}
	chanMsg struct {
		msg tea.Msg
		ch  chan tea.Msg
	}
	rawMsg struct {
		request logs.Request
		data    map[string]any
	}
	tickMsg     struct{}
	followedMsg struct{ followed *logs.Followed }
)

// Model is the browser.
type Model struct {
	cfg    Config
	isHome func(string) bool
	now    func() time.Time
	every  time.Duration // how often to follow; 0 in the tests, which send the ticks themselves

	log       *logs.Log
	loadID    int
	loading   bool
	loadSince int64              // from when the log that's being read has its requests; 0 for all
	loadKept  string             // the filter's words that it's read with; "" for none
	cancel    context.CancelFunc // stops the reading that's going on
	read      bool               // a log was read, so a next one that fails doesn't stop tlog
	err       error              // a first read that failed: tlog stops with it
	status    string
	notice    string // an error to show until the next key

	filterText string
	input      textinput.Model
	editing    bool
	menu       menu        // what can be filtered on, under the filter line while it's edited
	completing *completing // what Tab is going through
	rangeIndex int
	ask        *askMsg // the memory is asked about: its keys are the only ones
	unlimited  bool    // it was agreed that this log may take more than the memory limit
	watch      *guard  // the memory of the newest round of reading, and of what's done with its log
	used       int64   // how much memory tlog takes, as the top bar says it
	chosen     *filter.Filter
	gen        int
	view       []uint32        // the places in the log of what's in the filter, oldest first
	matcher    *filter.Matcher // the filter that view was made with, for what's followed
	summary    summary.Summary
	fits       Fits // the longest client and method in view, for their columns

	width, height int
	look          look                 // the colours, for the terminal's background and number of colours
	dark          bool                 // the terminal's background is dark, or didn't say
	profile       colorprofile.Profile // how many colours the terminal has
	tab           tab
	requests      list

	section     int    // the summary's list with the cursor
	sumRows     [6]int // the cursor in each of the summary's lists
	sumScroll   int
	groupField  int
	groupWide   int // how wide a network is, when grouping by it: its place in summary.Widths
	groups      []summary.Group
	groupCount  int
	groupsGen   int // the filter the groups are for; -1 when there are none
	groupsBy    string
	groupList   list
	groupsStop  bool // Group by was stopped at the memory limit
	found       []patterns.Finding
	foundGen    int    // the filter the findings are for; -1 when there are none
	foundOf     int    // the filter that the findings that show were found for, counted from 1
	findID      int    // the round of looking for patterns that's the newest
	looking     string // how far that round is, once it takes long enough to tell
	lookShare   int    // and in percents, or unknown
	readShare   int    // how much of the log is read, in percents, or unknown
	foundList   list
	foundStop   bool // looking for patterns was stopped at the memory limit
	foundAll    int  // how many findings there are of every kind, where kind: words show some
	foundChosen int  // how many there are of the kinds that are shown: more than are in the list when it's cut
	help        bool // the help shows, in place of the lists
	helpTop     int  // the first line of it that's shown

	details *details

	following bool
	stale     bool // while following, the summary's lists and the groups weren't made again
	// While following, the files are read in the background (followReading), and what was read is put in the log
	// here, when nothing else reads it; else it waits for a next tick (unadded).
	followReading bool
	unadded       *logs.Followed
	lastRefresh   time.Time
	lastClick     time.Time
	lastRow       int
}

// New makes the browser.
func New(cfg Config) *Model {
	input := textinput.New()
	input.Prompt = "filter: "
	// The input keeps the text and the place in it; the browser draws the filter line itself (filterView and
	// filterLine), so its styles only say that the cursor doesn't blink, which would be a timer that never ends.
	styles := textinput.DefaultStyles(true)
	styles.Cursor.Blink = false
	input.SetStyles(styles)
	input.SetValue(cfg.Filter)
	home := cfg.Home
	return &Model{
		cfg:        cfg,
		look:       lookFor(true, colorprofile.ANSI),
		dark:       true,
		profile:    colorprofile.ANSI,
		isHome:     func(client string) bool { return filter.InNetworks(client, home) },
		now:        time.Now,
		every:      FollowEvery,
		input:      input,
		filterText: cfg.Filter,
		groupsGen:  -1,
		foundGen:   -1,
		width:      100,
		height:     30,
	}
}

// Err is why tlog stopped, when the logs couldn't be read.
func (m *Model) Err() error { return m.err }

// Init starts reading.
func (m *Model) Init() tea.Cmd {
	return tea.Batch(m.load(), m.memoryTick(), tea.RequestBackgroundColor)
}

func wait(ch chan tea.Msg) tea.Cmd {
	return func() tea.Msg {
		msg, ok := <-ch
		if !ok {
			return nil
		}
		return chanMsg{msg, ch}
	}
}

// row is the request on a row of the list: the newest is on the first.
func (m *Model) row(i int) *logs.Request { return m.log.At(int(m.view[len(m.view)-1-i])) }

// parse reads the filter text, with the time range of t in it.
func (m *Model) parse() (*filter.Filter, error) {
	now := m.now()
	chosen, err := m.filterOf(m.filterText)
	if err == nil && Ranges[m.rangeIndex].Since != "" {
		since, _ := filter.Moment(Ranges[m.rangeIndex].Since, now)
		chosen.Since = max(chosen.Since, since.UnixNano())
	}
	return chosen, err
}

// filterOf reads a filter text; one that asks for countries can't be used without a country database, nor one
// that asks for providers without an ASN database.
func (m *Model) filterOf(text string) (*filter.Filter, error) {
	chosen, err := filter.Parse(text, m.now(), m.cfg.Home)
	if err == nil && chosen.Countries && m.cfg.Countries == nil {
		return nil, &filter.Error{Message: "country: " + filter.NoCountries}
	}
	if err == nil && chosen.Providers && m.cfg.Providers == nil {
		return nil, &filter.Error{Message: "asn: " + filter.NoProviders}
	}
	return chosen, err
}

// load reads the inputs in the background, telling how far it is. Only the requests from where the filter's
// times start are read. A log that was read before is let go of first, so that the two don't have to fit in
// memory together.
func (m *Model) load() tea.Cmd {
	if m.cancel != nil {
		m.cancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.cancel = cancel
	m.loading = true
	m.loadID++
	id := m.loadID
	m.status, m.readShare = "reading…", unknown
	m.log, m.view, m.matcher, m.summary, m.fits = nil, nil, nil, summary.Summary{}, Fits{}
	m.groups, m.groupCount, m.groupsGen = nil, 0, -1
	m.unadded = nil
	m.loadSince, m.loadKept = 0, ""
	var country, asn func(string) string
	if m.cfg.Countries != nil {
		country = m.cfg.Countries.Of
	}
	if m.cfg.Providers != nil {
		asn = m.cfg.Providers.Of
	}
	var keep func() func(*logs.Line) bool
	if chosen, err := m.parse(); err == nil {
		// What the filter leaves out isn't kept while reading: a filter that asks less reads again.
		m.loadSince, m.loadKept, keep = chosen.Since, chosen.ReadingWords(), chosen.Reading(country, asn)
	}
	since, kept := m.loadSince, m.loadKept
	m.ask, m.unlimited = nil, false
	applyLimit(m.cfg.Memory) // again, after a round that was let past it
	ch := make(chan tea.Msg, 64)
	watch := &guard{limit: m.cfg.Memory, load: id, ch: ch, ctx: ctx, noQuery: m.cfg.NoQueryString}
	m.watch = watch
	resolve, stdin, cache, noQuery := m.cfg.Inputs, m.cfg.Stdin, m.cfg.Cache, m.cfg.NoQueryString
	go func() {
		defer close(ch)
		inputs, err := resolve()
		if err != nil {
			ch <- loadedMsg{load: id, err: err}
			return
		}
		if slices.ContainsFunc(inputs, logs.Input.Stdin) {
			// It can't be read again for what's older, or for what a filter left out: it's read whole.
			since, keep, kept = 0, nil, ""
			ch <- pipedMsg{id}
		}
		if !watch.before(inputs, since, cache) {
			return // another round reads less, or tlog ends
		}
		options := logs.Options{Since: since, Keep: keep, Kept: kept, Context: ctx, Country: country, ASN: asn, Cache: cache,
			NoQueryString: noQuery, KeepInput: true, Progress: func(p logs.Progress) {
				select {
				case ch <- progressMsg{id, Reading(p), ReadShare(p)}:
				default:
				}
			}}
		if watch.limit.Bytes > 0 {
			options.Over, options.Ask = watch.over, watch.stop
		}
		log, err := logs.Read(inputs, stdin, options)
		ch <- loadedMsg{load: id, log: log, err: err, free: watch.free.Load()}
	}()
	return wait(ch)
}

// apply filters the requests again, in the background. When the filter's times start before those of the
// requests that were read, the log is read again first.
func (m *Model) apply() tea.Cmd {
	chosen, err := m.parse()
	if err != nil {
		m.notice = err.Error()
		return nil
	}
	m.chosen = chosen
	m.lastRefresh = m.now()
	if m.log == nil {
		if m.loading && (m.loadSince != 0 && chosen.Since < m.loadSince || !chosen.Within(m.loadKept)) {
			return m.load()
		}
		return nil
	}
	if m.log.Since != 0 && chosen.Since < m.log.Since {
		return m.load()
	}
	if !chosen.Within(m.log.Kept) {
		// The log was read with a filter that this one doesn't have all of: what it left out is read now.
		was := m.log.Kept
		cmd := m.load()
		m.notice = "reading again: only what matched " + Clean(was) + " was read"
		return cmd
	}
	m.gen++
	m.looking = ""
	m.status = "filtering…"
	gen, log, isHome := m.gen, m.log, m.isHome
	return func() tea.Msg {
		defer log.Reading()()
		matcher := chosen.On(log)
		from, to := matcher.Span()
		view := make([]uint32, 0, (to-from)/4)
		fits := fitter{log: log}
		for i := from; i < to; i++ {
			if r := log.At(i); matcher.Match(r) {
				view = append(view, uint32(i))
				fits.add(r)
			}
		}
		made := summary.Make(log, view, isHome, SummaryTop)
		return filteredMsg{gen, log, log.Version(), view, made, fits.Fits, matcher}
	}
}

// findPatterns looks for patterns in what's in the filter, in the background.
func (m *Model) findPatterns() tea.Cmd {
	m.foundGen = m.gen
	m.findID++
	m.looking, m.foundStop = "", false
	gen, id, log, view, isHome, chosen := m.gen, m.findID, m.log, m.view, m.isHome, m.chosen
	ch := make(chan tea.Msg, 16)
	carryOn := m.watch.after(ch, "looking for patterns") // past the memory limit, it asks as reading does
	go func() {
		defer close(ch)
		done := log.Reading()
		found, all, ok := findKinds(log, view, isHome, chosen, func(p patterns.Progress) {
			select { // how far it is can be missed, what's found can't
			case ch <- lookingMsg{gen, id, Looking(p), LookShare(p)}:
			default:
			}
		}, carryOn)
		done() // before the findings are there: what was followed meanwhile can be added then
		ch <- patternsMsg{gen, id, found, all, !ok}
	}()
	return wait(ch)
}

// findKinds looks for the patterns, and gives the highest scores: the list is for looking through, and the title
// says how many there are. ok is false when carryOn said to stop. The tests have a slow one.
var findKinds = func(log *logs.Log, view []uint32, isHome func(string) bool, chosen *filter.Filter,
	report func(patterns.Progress), carryOn func() bool) ([]patterns.Finding, patterns.Counts, bool) {
	return patterns.FindWatched(log, view, isHome, chosen, patterns.Limit, report, carryOn)
}

// groupBy is the field that Group by groups by: one of summary.Fields, a network with its width.
func (m *Model) groupBy() string {
	by := summary.Fields[m.groupField]
	if by == "network" {
		return summary.NetworkField(summary.Widths[m.groupWide][0], summary.Widths[m.groupWide][1])
	}
	return by
}

// grouping is what Group by does, as the memory limit's question says it: "grouping by path".
func grouping(by string) string {
	return "grouping by " + strings.SplitN(summary.FieldName(by), " (", 2)[0]
}

// makeGroups groups what's in the filter, in the background.
func (m *Model) makeGroups() tea.Cmd {
	m.groupsGen, m.groupsStop = m.gen, false
	by := m.groupBy()
	gen, log, view := m.gen, m.log, m.view
	ch := make(chan tea.Msg, 1)
	// Past the memory limit, it asks as reading does.
	carryOn := m.watch.after(ch, grouping(by))
	// It starts when the command runs, as filtering does; it asks through ch, so the command waits on that.
	return func() tea.Msg {
		go func() {
			defer close(ch)
			done := log.Reading()
			rows, count, ok := summary.GroupWatched(log, view, by, summary.GroupLimit, carryOn)
			done() // before the rows are there: what was followed meanwhile can be added then
			ch <- groupedMsg{gen, by, rows, count, !ok}
		}()
		return wait(ch)()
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
	if _, err := m.filterOf(text); err != nil {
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
	switch msg.(type) {
	case progressMsg, askMsg, loadedMsg, filteredMsg, groupedMsg, patternsMsg, valuesMsg, tickMsg:
		m.measure() // where the memory changes; between those, every MemoryEvery
	case memoryMsg:
		m.measure()
		return m, m.memoryTick()
	}
	switch msg := msg.(type) {
	case chanMsg:
		_, cmd := m.Update(msg.msg)
		return m, tea.Batch(cmd, wait(msg.ch))
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.input.SetWidth(max(m.width-len(m.input.Prompt)-2, 10))
		m.requests.show(len(m.view), m.listHeight())
		return m, nil
	case tea.BackgroundColorMsg:
		// The terminal's answer to Init's question. One that doesn't answer is taken to be dark, where its own
		// colours are used: as tlog always did.
		m.dark = msg.IsDark()
		m.look = lookFor(m.dark, m.profile)
		return m, nil
	case tea.ColorProfileMsg:
		m.profile = msg.Profile
		m.look = lookFor(m.dark, m.profile)
		return m, nil
	case pipedMsg:
		if msg.load == m.loadID {
			m.loadSince, m.loadKept = 0, "" // standard input is read whole
		}
		return m, nil
	case progressMsg:
		if msg.load == m.loadID && m.ask == nil {
			m.status, m.readShare = msg.text, msg.share
		}
		return m, nil
	case askMsg:
		if msg.load == m.loadID {
			m.ask = &msg
			m.status = "waiting for your answer"
			m.editing = false
			m.input.Blur()
		}
		return m, nil
	case loadedMsg:
		return m, m.loaded(msg)
	case filteredMsg:
		cmd := m.filtered(msg)
		if m.editing && m.menu.open {
			cmd = tea.Batch(cmd, m.countValues()) // the menu's values are those of what's in view now
		}
		return m, cmd
	case valuesMsg:
		m.counted(msg)
		return m, nil
	case groupedMsg:
		if msg.gen == m.gen && msg.by == m.groupBy() {
			m.groups, m.groupCount, m.groupsBy = msg.rows, msg.count, msg.by
			m.groupList.show(len(m.groups), m.contentHeight()-2)
			if msg.stopped {
				m.groupsGen, m.groupsStop = -1, true // tried again when the tab is shown again
			}
		}
		return m, nil
	case lookingMsg:
		if msg.gen == m.gen && msg.find == m.findID {
			m.looking, m.lookShare = msg.text, msg.share
		}
		return m, nil
	case patternsMsg:
		if msg.find == m.findID {
			m.looking = "" // found, or for a filter that's gone: a newer round has a newer number
		}
		if msg.gen == m.gen {
			m.foundOf = msg.gen + 1
			m.found, m.foundAll, m.foundChosen = msg.found, msg.all.All, msg.all.Chosen
			m.foundList.cursor = min(m.foundList.cursor, max(len(m.found)-1, 0))
			m.foundList.show(len(m.found), m.foundHeight())
			if msg.stopped {
				m.foundGen, m.foundStop = -1, true // tried again when the tab is shown again
			}
		}
		return m, nil
	case rawMsg:
		if m.details != nil && m.details.request == msg.request {
			m.details.data, m.details.reading = msg.data, false
		}
		return m, nil
	case tickMsg:
		return m, m.follow()
	case followedMsg:
		m.followReading = false
		switch {
		case !m.following:
			return m, nil // what was read isn't added: it's read again when following starts again
		case msg.followed.Log() != m.log:
			return m, m.tick() // read again since
		}
		return m, m.addFollowed(msg.followed)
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
		if !m.read {
			m.err = msg.err
			return tea.Quit
		}
		m.notice = msg.err.Error()
		return nil
	}
	m.log, m.read, m.unlimited = msg.log, true, msg.free
	notes := msg.log.Notes
	if warning := m.cfg.Cache.Warning(); warning != "" {
		notes = append(slices.Clone(notes), warning)
	}
	if m.cfg.Notice != "" {
		notes = append(slices.Clone(notes), m.cfg.Notice)
		m.cfg.Notice = "" // said once
	}
	m.notice = strings.Join(notes, "; ")
	return m.apply()
}

func (m *Model) filtered(msg filteredMsg) tea.Cmd {
	if msg.gen != m.gen || msg.log != m.log {
		return nil
	}
	if msg.version != m.log.Version() {
		return m.apply() // followed meanwhile: the places are no longer right
	}
	m.view, m.summary, m.fits, m.matcher = msg.view, msg.summary, msg.fits, msg.matcher
	m.status, m.stale = "", false
	m.requests.cursor = min(m.requests.cursor, max(len(m.view)-1, 0))
	m.requests.show(len(m.view), m.listHeight())
	for i := range m.sumRows {
		m.sumRows[i] = 0
	}
	if m.tab == tabGroups {
		return m.makeGroups()
	}
	if m.tab == tabPatterns {
		return m.findPatterns()
	}
	return nil
}

// follow reads what was added to the log in the background, unless what was read last is still to be added.
func (m *Model) follow() tea.Cmd {
	if !m.following || m.followReading {
		return nil // a read that's on its way asks for the next tick
	}
	if m.loading || m.log == nil {
		return m.tick()
	}
	if m.unadded != nil {
		return m.addFollowed(m.unadded)
	}
	m.followReading = true
	log := m.log
	return func() tea.Msg { return followedMsg{log.ReadFollowed()} }
}

// addFollowed puts what was read while following in the log, and what's in the filter of it in view; when
// the log is being read in the background, at a next tick.
func (m *Model) addFollowed(f *logs.Followed) tea.Cmd {
	var under logs.Request // the request under the cursor
	if m.requests.cursor < len(m.view) {
		under = *m.row(m.requests.cursor)
	}
	added := 0
	if !f.Add(func(from, before int) { added = m.followed(from, under) }) {
		m.unadded = f
		return m.tick()
	}
	m.unadded = nil
	err := f.Err
	if errors.Is(err, logs.ErrRotated) {
		if slices.ContainsFunc(m.log.Inputs, logs.Input.Stdin) {
			// Reading again would lose what came from standard input.
			m.following = false
			m.notice = "the log was rotated; following stopped, as standard input can't be read again"
			return nil
		}
		return tea.Batch(m.load(), m.tick())
	}
	if err != nil { // what was read before it failed is in the log
		m.notice = err.Error()
	}
	if added == 0 {
		return m.tick()
	}
	if m.followedTooFar() {
		m.stale = true
		return nil
	}
	if m.tab != tabRequests && m.now().Sub(m.lastRefresh) >= FollowRefresh {
		return tea.Batch(m.apply(), m.tick())
	}
	m.stale = true
	return m.tick()
}

// followed puts what Follow added to the log in view, and says how many of those are in the filter. The log's
// requests from the place from on are looked at again: besides the new ones, that's the ones that moved up for
// a new one that started before them.
func (m *Model) followed(from int, under logs.Request) int {
	if m.matcher == nil { // nothing is filtered yet; what's on its way is made again
		return 0
	}
	keep := len(m.view)
	for keep > 0 && int(m.view[keep-1]) >= from {
		keep--
	}
	cursor := len(m.view) - 1 - m.requests.cursor // where in view the cursor is
	m.view = m.view[:keep]
	added, found := 0, -1
	for i := from; i < m.log.Len(); i++ {
		r := m.log.At(i)
		if !m.matcher.Match(r) {
			continue
		}
		if *r == under {
			found = len(m.view)
		}
		m.view = append(m.view, uint32(i))
		if m.log.Added(r) {
			added++
			m.summary.Add(r)
			m.fits.add(m.log, r)
		}
	}
	// Keep the same request under the cursor, unless it's at the top.
	if m.requests.cursor > 0 && cursor >= 0 {
		if cursor >= keep && found >= 0 {
			cursor = found
		}
		moved := len(m.view) - 1 - cursor - m.requests.cursor
		m.requests.cursor += moved
		m.requests.top += moved
	}
	m.requests.show(len(m.view), m.listHeight())
	return added
}

func (m *Model) toggleFollow() tea.Cmd {
	if m.log != nil && m.log.Stopped {
		m.notice = "nothing to follow: reading was stopped at the memory limit; r reads again"
		return nil
	}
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
	if m.ask != nil {
		return m.askKey(k)
	}
	if m.editing {
		return m.editKey(msg)
	}
	if m.help {
		m.helpKey(k)
		return nil
	}
	if k == "?" {
		m.openHelp()
		return nil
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
		return tea.Batch(m.input.Focus(), m.openMenu())
	case "esc":
		// Back to the requests, where nothing else is closed with it.
		if m.tab != tabRequests {
			m.tab = tabRequests
			return nil
		}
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
	case "x":
		if m.filterText == "" && m.rangeIndex == 0 {
			return nil
		}
		// The whole filter and the time range: back to all the requests.
		m.rangeIndex = 0
		return m.setFilter("")
	case "s":
		if m.tab == tabSummary {
			m.tab = tabRequests
			return nil
		}
		return m.showTab(tabSummary)
	case "g":
		if m.tab == tabGroups {
			m.groupField = (m.groupField + 1) % len(summary.Fields)
			for summary.Fields[m.groupField] == "route" && !m.routes() ||
				summary.Fields[m.groupField] == "country" && m.cfg.Countries == nil ||
				summary.Fields[m.groupField] == "asn" && m.cfg.Providers == nil {
				m.groupField = (m.groupField + 1) % len(summary.Fields)
			}
			m.groupList = list{}
			return m.makeGroups()
		}
		return m.showTab(tabGroups)
	case "+", "=", "-":
		// Wider and narrower networks, when grouping by them. = is + without Shift.
		if m.tab != tabGroups || summary.Fields[m.groupField] != "network" {
			return nil
		}
		step := 1
		if k == "-" {
			step = -1
		}
		wide := min(max(m.groupWide+step, 0), len(summary.Widths)-1)
		if wide == m.groupWide {
			return nil
		}
		m.groupWide, m.groupList = wide, list{}
		return m.makeGroups()
	case "p":
		if m.tab == tabPatterns {
			m.tab = tabRequests
			return nil
		}
		return m.showTab(tabPatterns)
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
	case tabPatterns:
		return m.patternsKey(k)
	default:
		return m.groupsKey(k)
	}
}

func (m *Model) showTab(t tab) tea.Cmd {
	m.tab = t
	if t != tabRequests && m.stale && m.log != nil {
		return m.apply() // what was followed meanwhile is only in the totals; the groups are made after it
	}
	if t == tabGroups && (m.groupsGen != m.gen || m.groupsBy != m.groupBy()) && m.log != nil {
		return m.makeGroups()
	}
	if t == tabPatterns && m.foundGen != m.gen && m.log != nil {
		return m.findPatterns()
	}
	return nil
}

func (m *Model) requestsKey(k string) tea.Cmd {
	if !m.requests.key(k, len(m.view), m.listHeight()) && k == "enter" {
		return m.openDetails()
	}
	return nil
}

func (m *Model) groupsKey(k string) tea.Cmd {
	if !m.groupList.key(k, len(m.groups), m.contentHeight()-2) && k == "enter" && m.groupList.cursor < len(m.groups) {
		return m.addWords(summary.Term(m.groupsBy, m.groups[m.groupList.cursor].Value))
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
	r, log := *m.row(m.requests.cursor), m.log
	m.details = &details{request: r, record: log.Record(&r), reading: true}
	return func() tea.Msg { return rawMsg{r, log.Raw(&r)} }
}

// Layout: the bar, the filter and the tabs on top, the counts and the keys below.
func (m *Model) contentHeight() int { return max(m.height-5, 3) }
func (m *Model) listHeight() int    { return m.contentHeight() - 1 }

func (m *Model) click(mouse tea.Mouse) tea.Cmd {
	if mouse.Button != tea.MouseLeft || m.details != nil || m.ask != nil || m.help {
		return nil
	}
	m.notice = ""
	switch {
	case mouse.Y == 1:
		if m.editing {
			return nil
		}
		m.editing = true
		return tea.Batch(m.input.Focus(), m.openMenu())
	case m.editing && m.menu.open:
		// A row of the menu: a click goes to it, a double click is Enter.
		if m.pick(&m.menu.list, mouse.Y, 4, m.menuLen()) {
			return m.editKey(tea.KeyPressMsg{Code: tea.KeyEnter})
		}
		return nil
	case m.editing:
		return nil // the lists under the filter line wait until it's applied or left
	case mouse.Y == 2:
		x := 1
		for i := range tabNames {
			width := len(tabLabel(tab(i))) + 2
			if mouse.X >= x && mouse.X < x+width {
				return m.showTab(tab(i))
			}
			x += width
		}
	case mouse.Y < 4+m.listHeight() && m.tab == tabRequests:
		if m.pick(&m.requests, mouse.Y, 4, len(m.view)) {
			return m.openDetails()
		}
	case mouse.Y < 5+m.foundHeight() && m.tab == tabPatterns:
		if m.pick(&m.foundList, mouse.Y, 5, len(m.found)) {
			return m.patternsKey("enter")
		}
	case mouse.Y < 5+m.contentHeight()-2 && m.tab == tabGroups:
		if m.pick(&m.groupList, mouse.Y, 5, len(m.groups)) {
			return m.groupsKey("enter")
		}
	}
	return nil
}

// pick puts the cursor of a list on the row of a click at line y, when there's one there: first is the line of
// the list's first row shown. It reports whether it was a double click: on the same row again, soon after.
func (m *Model) pick(l *list, y, first, rows int) (double bool) {
	row := l.top + y - first
	if y < first || row >= rows {
		return false
	}
	double = row == m.lastRow && time.Since(m.lastClick) < 400*time.Millisecond
	l.cursor, m.lastRow, m.lastClick = row, row, time.Now()
	return double
}

func (m *Model) wheel(mouse tea.Mouse) {
	by := 3
	if mouse.Button == tea.MouseWheelUp {
		by = -3
	} else if mouse.Button != tea.MouseWheelDown {
		return
	}
	if m.help {
		for range 3 {
			m.helpKey(map[bool]string{true: "up", false: "down"}[by < 0])
		}
		return
	}
	if m.editing {
		for range 3 {
			if key := map[bool]string{true: "up", false: "down"}[by < 0]; m.menu.open {
				m.menuKey(key, tea.KeyPressMsg{})
			}
		}
		return
	}
	switch m.tab {
	case tabRequests:
		m.requests.move(by, len(m.view), m.listHeight())
	case tabGroups:
		m.groupList.move(by, len(m.groups), m.contentHeight()-2)
	case tabPatterns:
		m.foundList.move(by, len(m.found), m.foundHeight())
	case tabSummary:
		key := "down"
		if by < 0 {
			key = "up"
		}
		m.summaryKey(key)
	}
}
