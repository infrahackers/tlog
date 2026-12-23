package ui

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/infrahackers/tlog/internal/logs"
	"github.com/infrahackers/tlog/internal/summary"
)

// details is one request with all its fields.
type details struct {
	request *logs.Request
	data    map[string]any // nil when its line is no longer in the files
	raw     bool
	scroll  int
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
func DetailRows(r *logs.Request, data map[string]any) [][2]string {
	d := data
	if d == nil {
		d = map[string]any{}
	}
	if r.Kind == logs.Nginx {
		return nginxRows(r, d, data == nil)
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
	rows = append(rows, [2]string{"request", strings.TrimSpace(fmt.Sprintf("%s %s%s%s  %s", r.Method, scheme, r.Host, r.Path, text(d["RequestProtocol"])))})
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
	size := fmt.Sprintf("response %s B", comma(int(r.Size)))
	if n, ok := number(d["RequestContentSize"]); ok && n > 0 {
		size = fmt.Sprintf("request %s B · ", comma(int(n))) + size
	}
	rows = append(rows, [2]string{"size", size})
	if tls := text(d["TLSVersion"]); tls != "" {
		rows = append(rows, [2]string{"tls", strings.TrimSpace(tls + " " + text(d["TLSCipher"]))})
	}
	if entry := text(d["entryPointName"]); entry != "" {
		rows = append(rows, [2]string{"entry point", entry})
	}
	if n, ok := number(d["RetryAttempts"]); ok && n > 0 {
		rows = append(rows, [2]string{"retries", fmt.Sprintf("%.0f", n)})
	}
	rows = append(rows, [2]string{"agent", orDash(r.Agent)}, [2]string{"referrer", orDash(r.Referrer)})
	if data == nil {
		rows = append(rows, [2]string{"", "Its line is no longer in the log files, so only these fields are known."})
	}
	return rows
}

// nginxRows are the details of a request from nginx's log.
func nginxRows(r *logs.Request, d map[string]any, gone bool) [][2]string {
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
	rows = append(rows, [2]string{"request", fmt.Sprintf("%s %s%s", r.Method, r.Host, r.Path)},
		[2]string{"status", fmt.Sprint(r.Status)})
	if limit := text(d["limit_req_status"]); limit != "" {
		rows = append(rows, [2]string{"rate limit", limit})
	}
	rows = append(rows,
		[2]string{"duration", fmt.Sprintf("%.0f ms", float64(r.Duration)/float64(time.Millisecond))},
		[2]string{"size", fmt.Sprintf("response %s B", comma(int(r.Size)))},
		[2]string{"agent", orDash(r.Agent)}, [2]string{"referrer", orDash(r.Referrer)})
	if gone {
		rows = append(rows, [2]string{"", "Its line is no longer in the log files, so only these fields are known."})
	}
	return rows
}

func (m *Model) detailsKey(k string) tea.Cmd {
	d := m.details
	r := d.request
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
		pretty, _ := json.MarshalIndent(d.data, "", "  ") // control characters come out as \u001b
		lines = strings.Split(string(pretty), "\n")
	} else {
		for _, row := range DetailRows(d.request, d.data) {
			label := fit(row[0], 12, false)
			value := []rune(Clean(row[1]))
			first := true
			for first || len(value) > 0 {
				part := value[:min(len(value), inner-13)]
				value = value[len(part):]
				if first {
					lines = append(lines, bold.Render(label)+" "+string(part))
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
