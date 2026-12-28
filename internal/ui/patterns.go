package ui

import (
	"charm.land/lipgloss/v2"
	"fmt"
	"github.com/charmbracelet/x/ansi"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/infrahackers/tlog/internal/filter"
	"github.com/infrahackers/tlog/internal/format"
	"github.com/infrahackers/tlog/internal/patterns"
)

func (m *Model) patternsKey(k string) tea.Cmd {
	if !m.foundList.key(k, len(m.found), m.foundHeight()) && k == "enter" && m.foundList.cursor < len(m.found) &&
		m.foundGen == m.gen {
		words := m.found[m.foundList.cursor].Filter
		if filter.OnlyKinds(words) {
			// Other findings, not requests: such as the small scans, a line each. They're shown here.
			m.foundList = list{}
			return m.setFilter(filter.Add(m.filterText, split(words)...))
		}
		return m.addWords(words)
	}
	return nil
}

func (m *Model) patternsView() []string {
	if m.log == nil {
		return []string{"", "  " + m.unread()}
	}
	title := fmt.Sprintf(" Patterns · %s findings in the requests of this filter", format.Comma(len(m.found)))
	if len(m.found) == 1 {
		title = " Patterns · 1 finding in the requests of this filter"
	}
	kinds := m.chosen != nil && m.chosen.HasKinds() && m.foundGen == m.gen
	if kinds {
		title = fmt.Sprintf(" Patterns · %s of %s findings, %s", format.Comma(len(m.found)), format.Comma(m.foundAll),
			Clean(m.chosen.KindWords()))
		if m.foundAll == 1 {
			title = fmt.Sprintf(" Patterns · %d of 1 finding, %s", len(m.found), Clean(m.chosen.KindWords()))
		}
	}
	// More than the list holds: never silently. With kind: words the count is of what those leave.
	if m.foundChosen > len(m.found) && m.foundGen == m.gen {
		title = fmt.Sprintf(" Patterns · %s of %s findings, the highest scores", format.Comma(len(m.found)), format.Comma(m.foundChosen))
		if kinds {
			title = fmt.Sprintf(" Patterns · %s of %s findings of %s, the highest scores", format.Comma(len(m.found)), format.Comma(m.foundChosen),
				Clean(m.chosen.KindWords()))
		}
	}
	if m.foundStop {
		return append([]string{bold.Render(" Patterns · stopped at the memory limit")}, m.stoppedView("looking for patterns")...)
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
		text := "  No findings of this kind; without the kind: words there are " + format.Comma(m.foundAll) + "."
		if m.chosen.KindsTogether() {
			text = "  No findings: a finding has one kind, so two kind: words match none; kind:a,b shows either."
		}
		return append(lines, "", text)
	}
	if len(m.found) == 0 {
		return append(lines, "", "  Nothing stands out in these requests.")
	}
	columns := m.foundColumns()
	titles := make([]string, len(columns))
	for i, c := range columns {
		titles[i] = fit(c.title, c.width, c.right)
	}
	lines = append(lines, bold.Render(" "+strings.Join(titles, " ")))
	top := m.found[0].Score // the findings are in the order of their scores
	end := min(m.foundList.top+m.foundHeight(), len(m.found))
	for i := m.foundList.top; i < end; i++ {
		f := m.found[i]
		values := map[string]string{
			"Score": fmt.Sprintf("%.1f", f.Score), scoreBar: shareBar(int(f.Score*10), int(top*10), scoreWidth), "Kind": f.Kind.String(),
			"Who": Clean(f.Who), countryColumn: Clean(f.Country), "Last": time.Unix(0, f.Last).Format("01-02 15:04"), "Why": Clean(f.Reason),
		}
		// The kind in its colour, and the bar of the score in it too; on the row with the cursor reversed, as the
		// rest of that row is.
		selected := i == m.foundList.cursor
		plain, quiet := lipgloss.NewStyle(), muted
		if selected {
			plain, quiet = cursor, cursor
		}
		cells := make([]string, len(columns))
		for j, c := range columns {
			text := fit(values[c.title], c.width, c.right)
			switch c.title {
			case "Who":
				cells[j] = plain.Render(fitMiddle(values[c.title], c.width))
			case "Kind":
				name := strings.TrimRight(text, " ")
				cells[j] = m.look.kind(f.Kind).Reverse(selected).Render(name) + plain.Render(text[len(name):])
			case scoreBar:
				cells[j] = m.look.kind(f.Kind).Bold(false).Reverse(selected).Render(text)
				if selected {
					// Reversed, a block would be a hole in the row. Reversed spaces in the kind's colour are a
					// bar again, in whole cells.
					filled := 0
					for _, r := range text {
						if r == '█' || r >= '▌' && r <= '▉' {
							filled++
						}
					}
					filled = max(filled, 1)
					cells[j] = m.look.kind(f.Kind).Bold(false).Reverse(true).Render(strings.Repeat(" ", filled)) +
						plain.Render(strings.Repeat(" ", c.width-filled))
				}
			case "Score":
				cells[j] = quiet.Render(text)
			default:
				cells[j] = plain.Render(text)
			}
		}
		line := plain.Render(" ") + strings.Join(cells, plain.Render(" "))
		if rest := m.width - ansi.StringWidth(line); selected && rest > 0 {
			line += cursor.Render(strings.Repeat(" ", rest))
		}
		lines = append(lines, line)
	}
	if whole := m.foundWhole(); whole > 0 {
		for len(lines) < m.contentHeight()-whole {
			lines = append(lines, "")
		}
		// The finding with the cursor in full, under a line: its Why as far as it takes.
		f := m.found[min(m.foundList.cursor, len(m.found)-1)]
		lines = append(lines, muted.Render(" "+strings.Repeat("─", max(m.width-2, 0))))
		text := wrap(Clean(f.Kind.String()+" · "+f.Who+" · "+f.Reason), max(m.width-2, 20))
		for i := range whole - 1 {
			line := ""
			if i < len(text) {
				line = text[i]
			}
			if i == whole-2 && len(text) > whole-1 {
				line = ansi.Truncate(line+" …", max(m.width-2, 0), "…")
			}
			lines = append(lines, " "+line)
		}
	}
	return lines
}

// scoreBar is the column with the score as a bar; scoreWidth is how wide it is.
const scoreBar, scoreWidth = "", 5

// WhoWidth is the widest the column with who a finding is about gets, here and in tlog patterns.
const WhoWidth = 39

// foundColumns are the columns of the findings: the bar of the score from 100 columns, and Why with what's left.
// It never goes past the window's edge, so that the … of a Why that's cut short is there to see.
func (m *Model) foundColumns() []column {
	whoWidth := len("Who")
	for _, f := range m.found {
		whoWidth = max(whoWidth, len(Clean(f.Who)))
	}
	columns := []column{{"Score", 5, true}}
	if m.width >= 100 {
		columns = append(columns, column{scoreBar, scoreWidth, false})
	}
	columns = append(columns, column{"Kind", 14, false}, column{"Who", min(whoWidth, WhoWidth), false})
	if m.cfg.Countries != nil {
		columns = append(columns, column{countryColumn, 2, false})
	}
	columns = append(columns, column{"Last", 11, false})
	room := func() int {
		rest := m.width - 2 - len(columns)
		for _, c := range columns {
			rest -= c.width
		}
		return rest
	}
	if room() < 20 {
		columns = columns[:len(columns)-1] // a narrow window: the Why says more than when it was last seen
	}
	return append(columns, column{"Why", max(room(), 8), false})
}

// foundWhole is how many lines under the findings show the one with the cursor in full: none when every Why fits
// its column, or in a window that's too low to spare them.
func (m *Model) foundWhole() int {
	if len(m.found) == 0 || m.contentHeight() < 12 {
		return 0
	}
	columns := m.foundColumns()
	why := columns[len(columns)-1].width
	for _, f := range m.found {
		if len([]rune(Clean(f.Reason))) > why {
			return 3 // the line, and two of text
		}
	}
	return 0
}

// foundHeight is how many findings show.
func (m *Model) foundHeight() int { return max(m.contentHeight()-2-m.foundWhole(), 1) }
