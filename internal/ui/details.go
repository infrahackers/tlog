package ui

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/infrahackers/tlog/internal/format"
	"github.com/infrahackers/tlog/internal/geo"
	"github.com/infrahackers/tlog/internal/logs"
	"github.com/infrahackers/tlog/internal/summary"
)

// details is one request with all its fields.
type details struct {
	request logs.Request // which one it is
	record  logs.Record
	data    map[string]any // nil when its line is no longer in the files
	reading bool           // its line is being read
	raw     bool
	scroll  int
}

// whole gives a text that was cut while reading (logs.MaxText and the others) as its line has it.
func whole(kept, inLine string) string {
	if start, cut := strings.CutSuffix(kept, logs.Cut); cut && len(inLine) > len(start) && strings.HasPrefix(inLine, start) {
		return inLine
	}
	return kept
}

func number(v any) (float64, bool) {
	n, ok := v.(float64)
	return n, ok
}

func text(v any) string {
	switch v := v.(type) {
	case nil:
		return ""
	case string:
		return v
	case float64:
		return fmt.Sprintf("%.0f", v)
	}
	return fmt.Sprint(v)
}

// DetailRows are what the details show, from the request and, when its line could be read again, all its fields.
func DetailRows(r *logs.Record, data map[string]any) [][2]string {
	return detailRows(r, data, data == nil)
}

// detailRows are the details; gone says that the request's line couldn't be read again.
func detailRows(r *logs.Record, data map[string]any, gone bool) [][2]string {
	d := data
	if d == nil {
		d = map[string]any{}
	}
	if r.Kind == logs.Nginx {
		return nginxRows(r, d, gone)
	}
	when := r.When()
	rows := [][2]string{{"time", when.Local().Format("2006-01-02 15:04:05.000") + "  (" + when.UTC().Format("15:04:05") + " UTC)"}}
	client := r.Client
	if port := text(d["ClientPort"]); port != "" && port != "-" {
		client += " port " + port
	}
	rows = append(rows, [2]string{"client", client})
	scheme := ""
	if s := text(d["RequestScheme"]); s != "" {
		scheme = s + "://"
	}
	path := whole(r.Path, text(d["RequestPath"]))
	rows = append(rows, [2]string{"request", strings.TrimSpace(fmt.Sprintf("%s %s%s%s  %s", whole(r.Method, text(d["RequestMethod"])), scheme,
		whole(r.Host, text(d["RequestHost"])), path, text(d["RequestProtocol"])))})
	status := fmt.Sprint(r.Status)
	if origin, ok := d["OriginStatus"]; ok {
		n, _ := number(origin)
		switch {
		case n == 0:
			status += "  (not from the app: Traefik or a middleware answered, or the app didn't)"
		case int(n) != r.Status:
			status += fmt.Sprintf("  (the app answered %.0f)", n)
		}
	}
	rows = append(rows, [2]string{"status", status})
	route := r.Router
	if route == "" {
		route = "no route matched"
	}
	if service := text(d["ServiceURL"]); service != "" {
		route += "  →  " + service
	}
	rows = append(rows, [2]string{"route", route})
	duration := fmt.Sprintf("%.1f ms", float64(r.Duration)/float64(time.Millisecond))
	origin, okOrigin := number(d["OriginDuration"])
	overhead, okOverhead := number(d["Overhead"])
	if okOrigin && okOverhead {
		duration += fmt.Sprintf("  (the app %.1f ms, Traefik %.1f ms)", origin/1e6, overhead/1e6)
	}
	rows = append(rows, [2]string{"duration", duration})
	// The sizes aren't kept with the request: they're the line's.
	if response, ok := number(d["DownstreamContentSize"]); ok || data != nil {
		size := fmt.Sprintf("response %s B", format.Comma(int(response)))
		if n, ok := number(d["RequestContentSize"]); ok && n > 0 {
			size = fmt.Sprintf("request %s B · ", format.Comma(int(n))) + size
		}
		rows = append(rows, [2]string{"size", size})
	}
	if tls := text(d["TLSVersion"]); tls != "" {
		rows = append(rows, [2]string{"tls", strings.TrimSpace(tls + " " + text(d["TLSCipher"]))})
	}
	if entry := text(d["entryPointName"]); entry != "" {
		rows = append(rows, [2]string{"entry point", entry})
	}
	if n, ok := number(d["RetryAttempts"]); ok && n > 0 {
		rows = append(rows, [2]string{"retries", fmt.Sprintf("%.0f", n)})
	}
	rows = append(rows, [2]string{"agent", format.OrDash(whole(r.Agent, text(d["request_User-Agent"])))},
		[2]string{"referrer", format.OrDash(whole(r.Referrer, text(d["request_Referer"])))})
	if gone {
		rows = append(rows, [2]string{"", "Its line is no longer in the log files, so only these fields are known."})
	}
	return rows
}

// nginxRows are the details of a request from nginx's log.
func nginxRows(r *logs.Record, d map[string]any, gone bool) [][2]string {
	when := r.When()
	rows := [][2]string{{"time", when.Local().Format("2006-01-02 15:04:05") + "  (" + when.UTC().Format("15:04:05") +
		" UTC, when it ended)"}}
	rows = append(rows, [2]string{"client", r.Client})
	if xff := text(d["xff"]); xff != "" && xff != r.Client {
		rows = append(rows, [2]string{"forwarded", xff})
	}
	if proxy := text(d["proxy_srcip"]); proxy != "" {
		rows = append(rows, [2]string{"proxy", proxy})
	}
	path := text(d["uri"])
	if args := text(d["args"]); args != "" {
		path += "?" + args
	}
	rows = append(rows, [2]string{"request", fmt.Sprintf("%s %s%s", whole(r.Method, text(d["method"])), whole(r.Host, text(d["host"])),
		whole(r.Path, path))},
		[2]string{"status", fmt.Sprint(r.Status)})
	if limit := text(d["limit_req_status"]); limit != "" {
		rows = append(rows, [2]string{"rate limit", limit})
	}
	rows = append(rows, [2]string{"duration", fmt.Sprintf("%.0f ms", float64(r.Duration)/float64(time.Millisecond))})
	if len(d) > 0 {
		// nginx writes the size as a number or as a text, as its log_format has it.
		size, _ := strconv.ParseInt(text(d["bytes"]), 10, 64)
		rows = append(rows, [2]string{"size", fmt.Sprintf("response %s B", format.Comma(int(size)))})
	}
	rows = append(rows,
		[2]string{"agent", format.OrDash(whole(r.Agent, text(d["user_agent"])))},
		[2]string{"referrer", format.OrDash(whole(r.Referrer, text(d["referer"])))})
	if gone {
		rows = append(rows, [2]string{"", "Its line is no longer in the log files, so only these fields are known."})
	}
	return rows
}

func (m *Model) detailsKey(k string) tea.Cmd {
	d := m.details
	r := &d.record
	switch k {
	case "esc", "enter", "q":
		m.details = nil
	case "r":
		d.raw = !d.raw && d.data != nil
		d.scroll = 0
	case "up", "k":
		d.scroll = max(d.scroll-1, 0)
	case "down", "j":
		d.scroll++
	case "c":
		return m.addWords(summary.Term("client", r.Client))
	case "h":
		if r.Host == "" {
			return m.addWords("route:none")
		}
		return m.addWords(summary.Term("host", r.Host))
	case "p":
		return m.addWords(summary.Term("path", r.Path))
	}
	return nil
}

var box = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).Padding(0, 1)

func (m *Model) detailsView() []string {
	d := m.details
	width := min(m.width-4, 110)
	inner := width - 4
	var lines []string
	if d.raw {
		// encoding/json writes the control characters below a space as \u001b; Clean does the others.
		pretty, _ := json.MarshalIndent(d.data, "", "  ")
		lines = strings.Split(string(pretty), "\n")
		for i, line := range lines {
			lines[i] = Clean(line)
		}
	} else {
		rows := detailRows(&d.record, d.data, d.data == nil && !d.reading)
		// After the client: its country and its provider.
		if m.cfg.Providers != nil {
			provider := d.record.ASN
			if provider == "" {
				provider = geo.None
			}
			rows = slices.Insert(rows, 2, [2]string{"provider", provider})
		}
		if m.cfg.Countries != nil {
			rows = slices.Insert(rows, 2, [2]string{"country", m.country(d.record.Country)})
		}
		for _, row := range rows {
			label := fit(row[0], 12, false)
			value := []rune(Clean(row[1]))
			step := max(inner-13, 1) // what's left after the label; at least a character, in a window too narrow for it
			first := true
			for first || len(value) > 0 {
				part := value[:min(len(value), step)]
				value = value[len(part):]
				if first {
					text := string(part)
					switch {
					case row[0] == "status":
						text = m.look.status(d.record.Status).Render(text)
					case row[0] == "duration" && d.record.Duration >= Slow:
						text = m.look.red.Render(text) + muted.Render("  slow")
					case row[0] == "duration" && d.record.Duration >= Slowish:
						text = m.look.yellow.Render(text)
					}
					lines = append(lines, bold.Render(label)+" "+text)
				} else {
					lines = append(lines, strings.Repeat(" ", 13)+string(part))
				}
				first = false
			}
		}
	}
	height := m.contentHeight() - 2
	d.scroll = max(min(d.scroll, len(lines)-height), 0)
	lines = lines[d.scroll:min(d.scroll+height, len(lines))]
	for i, line := range lines {
		lines[i] = fit(line, inner, false)
	}
	rendered := box.Width(width).Render(strings.Join(lines, "\n"))
	out := strings.Split(rendered, "\n")
	for i := range out {
		out[i] = " " + out[i]
	}
	return out
}
