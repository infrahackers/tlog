package ui

import (
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/colorprofile"

	"github.com/infrahackers/tlog/internal/patterns"
)

// A look is the colours of the browser. Each has one meaning, on every tab: green for 2xx, blue for 3xx, yellow
// for 4xx and for what's odd, red (and bold, so it also shows without colour) for 5xx and for what attacks or
// breaks. A colour is never the only sign: the status, the kind or a number says the same.
type look struct {
	green, blue, yellow, red lipgloss.Style
}

// lookFor chooses the colours for the terminal's background and for how many colours it has.
//
// Usually they're the terminal's own first eight, which a theme has chosen to fit its background. On a light
// background the yellow and the green of most themes are too pale to read, so a terminal that has 256 colours
// or more gets darker ones there. With 16 colours it keeps its own: the darker ones can't be left to Bubble Tea
// to bring down, which makes the dark orange red, the colour of 5xx. Without colour, Bubble Tea leaves the
// colours out and keeps bold, faint and reverse.
func lookFor(dark bool, profile colorprofile.Profile) look {
	own := dark || profile < colorprofile.ANSI256
	pick := func(light, usual string) lipgloss.Style {
		if own {
			return lipgloss.NewStyle().Foreground(lipgloss.Color(usual))
		}
		return lipgloss.NewStyle().Foreground(lipgloss.Color(light))
	}
	return look{green: pick("28", "2"), blue: pick("26", "4"), yellow: pick("130", "3"), red: pick("160", "1").Bold(true)}
}

// status is the colour of a status.
func (l look) status(status int) lipgloss.Style {
	switch status / 100 {
	case 2:
		return l.green
	case 3:
		return l.blue
	case 4:
		return l.yellow
	case 5:
		return l.red
	}
	return lipgloss.NewStyle()
}

// classes are the colours of 2xx, 3xx, 4xx and 5xx, in that order.
func (l look) classes() [4]lipgloss.Style { return [4]lipgloss.Style{l.green, l.blue, l.yellow, l.red} }

// kind colours a kind by what it is: what attacks or breaks in red, what's odd in yellow, crawlers in blue.
func (l look) kind(kind patterns.Kind) lipgloss.Style {
	switch kind {
	case patterns.Scanner, patterns.Logins, patterns.ScanTool, patterns.Overload, patterns.Scraper, patterns.Quiet:
		return l.red
	case patterns.AICrawler, patterns.SEOCrawler, patterns.SearchCrawler, patterns.OtherBot, patterns.LinkPreview, patterns.Monitor:
		return l.blue
	}
	return l.yellow
}
