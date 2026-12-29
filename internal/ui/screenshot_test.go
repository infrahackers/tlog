package ui

import (
	"encoding/xml"
	"fmt"
	"html"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/infrahackers/tlog/internal/filter"
	"github.com/infrahackers/tlog/internal/logs"
	"github.com/infrahackers/tlog/internal/memory"
	"github.com/infrahackers/tlog/internal/patterns"
	"github.com/infrahackers/tlog/internal/sample"
)

// The screenshots in docs/ are made here, from made-up logs, so that they can be made again when the browser
// changes:
//
//	TLOG_SCREENSHOTS=docs go test ./internal/ui -run Screenshots
//
// Without TLOG_SCREENSHOTS the test makes them in a temporary folder and only checks them. The clock, the time
// zone and the logs are fixed, so the same code gives the same files.

// shotNow is the moment the screenshots are taken at.
var shotNow = time.Date(2026, 12, 23, 14, 30, 0, 0, time.UTC)

const shotWidth, shotHeight = 120, 32

// shot is the browser on a made-up log, at the fixed moment and size.
func shot(t *testing.T, filterText string, write writer) *Model {
	t.Helper()
	dir := t.TempDir()
	if err := write(dir, 2000, 4, shotNow, 1); err != nil {
		t.Fatal(err)
	}
	home, _ := filter.ParseNetworks(sample.Home)
	m := New(Config{
		Inputs: func() ([]logs.Input, error) { return logs.Inputs([]string{dir}) },
		Folder: true, Home: home, Name: "web1", Filter: filterText, Memory: memory.Limit{Bytes: 512 << 20},
	})
	m.now, m.every = func() time.Time { return shotNow }, 0
	run(m, func() tea.Msg { return tea.WindowSizeMsg{Width: shotWidth, Height: shotHeight} })
	run(m, m.Init())
	return m
}

func TestScreenshots(t *testing.T) {
	local := time.Local
	time.Local = time.UTC
	defer func() { time.Local = local }()
	used := int64(38 << 20) // a fixed figure for the top bar, so the pictures are the same each time
	limited(t, &used)
	dir := os.Getenv("TLOG_SCREENSHOTS")
	if dir == "" {
		dir = t.TempDir()
	} else if !filepath.IsAbs(dir) {
		dir = filepath.Join("..", "..", dir) // from the top of the repository, where go test is run
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}

	requests := shot(t, "-client:home", writeSample)
	press(requests, "down", "down", "down")
	// The demo log has an hour that stands out, which the summary is there to show. The crawlers that it has are
	// left out, here and in the patterns: their names are only for the list that knows them.
	summary := shot(t, "-ua:bot", writeDemo)
	press(summary, "s")
	found := shot(t, "-kind:*crawler", writeDemo)
	press(found, "p")
	// The help, scrolled to what the colours mean: the keys above it are in the tables of docs/browser.md.
	help := shot(t, "", writeSample)
	press(help, "?")
	for lines, _ := help.helpLines(); help.helpTop < len(lines) && !strings.Contains(lines[help.helpTop+1], "Colours and marks"); {
		press(help, "down")
	}

	// The filter while it's edited: the fields, with the second one chosen.
	fields := shot(t, "status:4xx", writeSample)
	press(fields, "f", "down", "down")

	for name, m := range map[string]*Model{"screenshot": requests, "screenshot-summary": summary, "screenshot-patterns": found,
		"screenshot-filter": fields, "screenshot-help": help} {
		svg := svgOf(t, m.View().Content, "tlog")
		lower := strings.ToLower(svg)
		for _, crawler := range patterns.Crawlers {
			if strings.Contains(lower, strings.ToLower(crawler.Token)) {
				t.Errorf("%s shows %s", name, crawler.Token)
			}
		}
		decoder := xml.NewDecoder(strings.NewReader(svg))
		for {
			if _, err := decoder.Token(); err == io.EOF {
				break
			} else if err != nil {
				t.Fatalf("%s is no XML: %v", name, err)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, name+".svg"), []byte(svg), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []string{"Time", "Client", "Host / path", "enter Details"} {
		if !strings.Contains(screen(requests), want) {
			t.Errorf("no %q in the requests", want)
		}
	}
	if s := screen(found); !strings.Contains(s, "scraper") || !strings.Contains(s, "of 24 findings") {
		t.Errorf("the patterns:\n%s", s)
	}
	if s := screen(fields); !strings.Contains(s, "Filter on") || !strings.Contains(s, "Host      shop.example.org") ||
		!strings.Contains(s, "enter Open") {
		t.Errorf("the filter's fields:\n%s", s)
	}
	if s := screen(summary); !strings.Contains(s, " 5xx ") || !strings.Contains(s, "Requests per") || !strings.Contains(s, "usually") {
		t.Errorf("the summary:\n%s", s)
	}
}

// The colours of the screenshots: a dark terminal, and the eight colours that the browser's styles name.
const (
	shotBack, shotFront, shotFrame = "#1d2129", "#d5d9e0", "#2a2f3a"
	cellWidth, cellHeight          = 8.4, 19.0
	shotPad, shotTitle             = 14.0, 30.0
)

var shotColours = map[int]string{
	0: "#3b4252", 1: "#f47067", 2: "#57c38a", 3: "#e0b050", 4: "#6cb6ff", 5: "#c792ea", 6: "#56c8d8", 7: shotFront,
}

// cellStyle is how a cell is drawn, as the SGR codes before it say.
type cellStyle struct {
	colour                       int // 0 for the usual one, else one more than the colour's number
	bold, faint, italic, reverse bool
}

func (s cellStyle) front() string {
	if s.colour > 0 {
		return shotColours[s.colour-1]
	}
	return shotFront
}

// sgr reads the numbers of an SGR sequence into a style. The browser uses few: bold, faint, italic, reverse, the
// eight colours, and a reset.
func (s cellStyle) sgr(params string) cellStyle {
	if params == "" {
		return cellStyle{}
	}
	for _, param := range strings.Split(params, ";") {
		switch n, _ := strconv.Atoi(param); {
		case n == 0:
			s = cellStyle{}
		case n == 1:
			s.bold = true
		case n == 2:
			s.faint = true
		case n == 3:
			s.italic = true
		case n == 7:
			s.reverse = true
		case n == 22:
			s.bold, s.faint = false, false
		case n == 23:
			s.italic = false
		case n == 27:
			s.reverse = false
		case n >= 30 && n <= 37:
			s.colour = n - 30 + 1
		case n == 39:
			s.colour = 0
		case n >= 90 && n <= 97:
			s.colour = n - 90 + 1
		}
	}
	return s
}

// svgOf draws a screen of the browser, with its ANSI styles, as an SVG of a terminal window. Each word is a text
// of exactly its cells' width at its own place, a character that isn't ASCII gets its own place too, and the block
// characters of the timeline and of the bars are drawn as rectangles: so the columns line up whatever font shows it.
func svgOf(t *testing.T, content, title string) string {
	t.Helper()
	lines := strings.Split(strings.TrimRight(content, "\n"), "\n")
	width := shotPad*2 + shotWidth*cellWidth
	height := shotTitle + shotPad + float64(len(lines))*cellHeight + shotPad
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %.0f %.0f" width="%.0f" height="%.0f" role="img">`+"\n",
		width, height, width, height)
	fmt.Fprintf(&b, "<title>%s</title>\n", html.EscapeString("tlog in a terminal: "+ansi.Strip(lines[0])))
	fmt.Fprintf(&b, `<rect width="%.0f" height="%.0f" rx="9" fill="%s"/>`+"\n", width, height, shotBack)
	fmt.Fprintf(&b, `<path d="M0 %.0fV9a9 9 0 0 1 9-9H%.0fa9 9 0 0 1 9 9V%.0fz" fill="%s"/>`+"\n", shotTitle, width-9, shotTitle, shotFrame)
	for i, colour := range []string{"#f47067", "#e0b050", "#57c38a"} {
		fmt.Fprintf(&b, `<circle cx="%d" cy="15" r="5.5" fill="%s"/>`+"\n", 18+i*19, colour)
	}
	fmt.Fprintf(&b, `<text x="%.0f" y="19.5" text-anchor="middle" fill="#8b93a1" font-family="ui-sans-serif, system-ui, sans-serif" font-size="12.5">%s</text>`+"\n",
		width/2, html.EscapeString(title))
	fmt.Fprintf(&b, `<g font-family="Menlo, Consolas, 'DejaVu Sans Mono', 'Liberation Mono', ui-monospace, monospace" font-size="13.5">`+"\n")

	for row, line := range lines {
		if got := ansi.StringWidth(line); got > shotWidth {
			t.Fatalf("line %d is %d wide", row, got)
		}
		top := shotTitle + shotPad + float64(row)*cellHeight
		base := top + 14
		// The cells of the line, each with its style.
		var cells []rune
		var styles []cellStyle
		style := cellStyle{}
		for i := 0; i < len(line); {
			if line[i] == 0x1b && i+1 < len(line) && line[i+1] == '[' {
				end := i + 2
				for end < len(line) && (line[end] < 0x40 || line[end] > 0x7e) {
					end++
				}
				if end < len(line) && line[end] == 'm' {
					style = style.sgr(line[i+2 : end])
				}
				i = end + 1
				continue
			}
			r := []rune(line[i:])[0]
			if w := ansi.StringWidth(string(r)); w != 1 {
				t.Fatalf("line %d: %q is %d cells wide", row, r, w)
			}
			cells, styles = append(cells, r), append(styles, style)
			i += len(string(r))
		}
		// A background behind what's reversed, to the end of its run.
		for from := 0; from < len(cells); {
			to := from
			for to < len(cells) && styles[to] == styles[from] {
				to++
			}
			if styles[from].reverse {
				fmt.Fprintf(&b, `<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" fill="%s"/>`+"\n",
					shotPad+float64(from)*cellWidth, top, float64(to-from)*cellWidth, cellHeight, styles[from].front())
			}
			from = to
		}
		// The text: runs of one style of plain characters, and the others by themselves.
		plain := func(r rune) bool { return r < 0x7f }
		for from := 0; from < len(cells); {
			s := styles[from]
			fill := s.front()
			if s.reverse {
				fill = shotBack
			}
			attributes := fmt.Sprintf(`fill="%s"`, fill)
			if s.bold {
				attributes += ` font-weight="bold"`
			}
			if s.italic {
				attributes += ` font-style="italic"`
			}
			if s.faint {
				attributes += ` opacity="0.6"`
			}
			x := shotPad + float64(from)*cellWidth
			r := cells[from]
			switch {
			case r >= 0x2581 && r <= 0x2588: // a block of 1 to 8 eighths, from the bottom
				part := float64(r-0x2580) / 8 * cellHeight
				fmt.Fprintf(&b, `<rect x="%.1f" y="%.2f" width="%.1f" height="%.2f" shape-rendering="crispEdges" %s/>`+"\n", x,
					top+cellHeight-part, cellWidth, part, attributes)
				from++
			case r >= 0x2589 && r <= 0x258f: // a block of 7 to 1 eighths, from the left
				part := float64(0x2590-r) / 8 * cellWidth
				fmt.Fprintf(&b, `<rect x="%.1f" y="%.2f" width="%.2f" height="%.2f" shape-rendering="crispEdges" %s/>`+"\n", x, top, part,
					cellHeight, attributes)
				from++
			case r >= 0x2591 && r <= 0x2593: // a shade: light, medium, dark
				fmt.Fprintf(&b, `<rect x="%.1f" y="%.2f" width="%.1f" height="%.2f" shape-rendering="crispEdges" fill-opacity="%.2f" %s/>`+"\n",
					x, top, cellWidth, cellHeight, 0.25*float64(r-0x2590), attributes)
				from++
			case !plain(r):
				fmt.Fprintf(&b, `<text x="%.1f" y="%.1f" text-anchor="middle" %s>%s</text>`+"\n", x+cellWidth/2, base,
					attributes, html.EscapeString(string(r)))
				from++
			case r == ' ':
				from++
			default:
				// A word: SVG takes several spaces as one, so each word gets its own place.
				to := from
				for to < len(cells) && styles[to] == s && plain(cells[to]) && cells[to] != ' ' {
					to++
				}
				text := string(cells[from:to])
				fmt.Fprintf(&b, `<text x="%.1f" y="%.1f" textLength="%.1f" lengthAdjust="spacingAndGlyphs" %s>%s</text>`+"\n",
					x, base, float64(len(text))*cellWidth, attributes, html.EscapeString(text))
				from = to
			}
		}
	}
	b.WriteString("</g>\n</svg>\n")
	return b.String()
}
