package ui

import (
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/infrahackers/tlog/internal/patterns"
)

func (m *Model) patternsKey(k string) tea.Cmd {
	if k == "?" {
		m.foundHelp, m.helpTop = !m.foundHelp, 0
		return nil
	}
	if m.foundHelp {
		last := max(len(m.helpLines())-(m.contentHeight()-2), 0)
		switch k {
		case "esc", "enter":
			m.foundHelp = false
		case "up", "k":
			m.helpTop = max(m.helpTop-1, 0)
		case "down", "j":
			m.helpTop = min(m.helpTop+1, last)
		case "pgup", "home":
			m.helpTop = 0
		case "pgdown", "space", "end":
			m.helpTop = last
		}
		return nil
	}
	rows, height := len(m.found), m.contentHeight()-2
	switch k {
	case "up", "k":
		m.foundList.move(-1, rows, height)
	case "down", "j":
		m.foundList.move(1, rows, height)
	case "pgup":
		m.foundList.move(-height, rows, height)
	case "pgdown", "space":
		m.foundList.move(height, rows, height)
	case "home":
		m.foundList.move(-rows, rows, height)
	case "end":
		m.foundList.move(rows, rows, height)
	case "enter":
		if m.foundList.cursor < len(m.found) && m.foundGen == m.gen {
			return m.addWords(m.found[m.foundList.cursor].Filter)
		}
	}
	return nil
}

// kindStyle colours a kind by what it is: what attacks or breaks in red, what's odd in yellow, crawlers in blue.
func kindStyle(kind patterns.Kind) lipgloss.Style {
	switch kind {
	case patterns.Scanner, patterns.Logins, patterns.ScanTool, patterns.Overload, patterns.Scraper, patterns.Quiet:
		return red
	case patterns.AICrawler, patterns.SEOCrawler, patterns.SearchCrawler, patterns.OtherBot:
		return blue
	}
	return yellow
}

func (m *Model) patternsView() []string {
	if m.log == nil {
		return []string{"", "  " + m.unread()}
	}
	if m.foundHelp {
		return m.patternsHelp()
	}
	title := fmt.Sprintf(" Patterns · %s findings in the requests of this filter", comma(len(m.found)))
	if len(m.found) == 1 {
		title = " Patterns · 1 finding in the requests of this filter"
	}
	kinds := m.chosen != nil && m.chosen.HasKinds() && m.foundGen == m.gen
	if kinds {
		title = fmt.Sprintf(" Patterns · %s of %s findings, %s", comma(len(m.found)), comma(m.foundAll),
			Clean(m.chosen.KindWords()))
		if m.foundAll == 1 {
			title = fmt.Sprintf(" Patterns · %d of 1 finding, %s", len(m.found), Clean(m.chosen.KindWords()))
		}
	}
	lines := []string{bold.Render(title) + muted.Render(" · rules of thumb, the most unusual first · ? the kinds")}
	if m.foundGen != m.gen || m.foundOf != m.gen+1 {
		// Nothing for this filter yet. While following, what was found stays until the newer is there.
		looking := m.looking
		if looking == "" {
			looking = Looking(patterns.Progress{})
		}
		return append(lines, "", "  "+looking)
	}
	if len(m.found) == 0 && kinds && m.foundAll > 0 {
		text := "  No findings of this kind; without the kind: words there are " + comma(m.foundAll) + "."
		if m.chosen.KindsTogether() {
			text = "  No findings: a finding has one kind, so two kind: words match none; kind:a,b shows either."
		}
		return append(lines, "", text)
	}
	if len(m.found) == 0 {
		return append(lines, "", "  Nothing stands out in these requests.")
	}
	whoWidth := len("Who")
	for _, f := range m.found {
		whoWidth = max(whoWidth, len(Clean(f.Who)))
	}
	columns := []column{{"Score", 5, true}, {"Kind", 14, false}, {"Who", min(whoWidth, 39), false}}
	if m.cfg.Countries != nil {
		columns = append(columns, column{countryColumn, 2, false})
	}
	columns = append(columns, column{"Last", 11, false})
	rest := m.width - 2 - len(columns)
	for _, c := range columns {
		rest -= c.width
	}
	columns = append(columns, column{"Why", max(rest, 20), false})
	titles := make([]string, len(columns))
	for i, c := range columns {
		titles[i] = fit(c.title, c.width, c.right)
	}
	lines = append(lines, bold.Render(" "+strings.Join(titles, " ")))
	end := min(m.foundList.top+m.contentHeight()-2, len(m.found))
	for i := m.foundList.top; i < end; i++ {
		f := m.found[i]
		values := map[string]string{
			"Score": fmt.Sprintf("%.1f", f.Score), "Kind": f.Kind.String(), "Who": Clean(f.Who), countryColumn: Clean(f.Country),
			"Last": time.Unix(0, f.Last).Format("01-02 15:04"), "Why": Clean(f.Reason),
		}
		cells := make([]string, len(columns))
		for j, c := range columns {
			cells[j] = fit(values[c.title], c.width, c.right)
			if c.title == "Who" {
				cells[j] = fitMiddle(values[c.title], c.width)
			}
		}
		if i == m.foundList.cursor {
			lines = append(lines, cursor.Render(fit(" "+strings.Join(cells, " "), m.width, false)))
			continue
		}
		cells[1] = kindStyle(f.Kind).Render(cells[1])
		cells[0] = muted.Render(cells[0])
		lines = append(lines, " "+strings.Join(cells, " "))
	}
	return lines
}

// patternsHelp explains the kinds of findings, and how they're ranked: as much of it as fits, from helpTop on.
func (m *Model) patternsHelp() []string {
	title := bold.Render(" Patterns · the kinds of findings") + muted.Render(" · ? or esc goes back")
	lines, room := m.helpLines(), m.contentHeight()-2
	if len(lines) > room {
		title += muted.Render(" · ↑ ↓ for the rest")
	}
	top := min(m.helpTop, max(len(lines)-room, 0))
	return append([]string{title, ""}, lines[top:]...)
}

func (m *Model) helpLines() []string {
	var lines []string
	width := max(m.width-22, 30)
	for kind := patterns.Kind(1); int(kind) < len(patterns.Kinds); kind++ {
		about := patterns.Kinds[kind]
		for i, line := range wrap(about.Means, width) {
			name := ""
			if i == 0 {
				name = about.Name
			}
			lines = append(lines, "  "+kindStyle(kind).Render(fit(name, 16, false))+" "+line)
		}
	}
	lines = append(lines, "")
	for _, line := range wrap("Rules of thumb, not proof: a finding is worth a look, and can be wrong. The score is the kind's "+
		"weight (10 for a scanner, down to 2) times one more than the number of digits of how much there is of it; a "+
		"network of addresses acting together scores a fifth more. Home addresses are left out.", max(m.width-4, 30)) {
		lines = append(lines, "  "+muted.Render(line))
	}
	return lines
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
