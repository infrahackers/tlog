package main

import (
	"bufio"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/infrahackers/tlog/internal/geo"
	"github.com/infrahackers/tlog/internal/logs"
	"github.com/infrahackers/tlog/internal/patterns"
	"github.com/infrahackers/tlog/internal/summary"
	"github.com/infrahackers/tlog/internal/ui"
)

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return ui.Clean(s)
}

func printList(out io.Writer, log *logs.Log, view []uint32) error {
	w := bufio.NewWriter(out)
	for _, at := range view {
		r := log.Record(log.At(int(at)))
		fmt.Fprintf(w, "%s  %-15s %3d %-6s %s  %s  %dms  %s\n", r.When().Format("2006-01-02 15:04:05"), ui.Clean(r.Client),
			r.Status, ui.Clean(r.Method), orDash(r.Host)+ui.Clean(r.Path), orDash(r.Router), r.Duration.Milliseconds(),
			orDash(r.Agent))
	}
	return w.Flush()
}

func printSummary(out io.Writer, s summary.Summary, routes bool, countries *geo.Countries, credit string) error {
	w := bufio.NewWriter(out)
	if s.Total == 0 {
		fmt.Fprintln(w, "No requests.")
		return w.Flush()
	}
	fmt.Fprintf(w, "%d requests, %s to %s\n", s.Total, s.First.Format("2006-01-02 15:04"), s.Last.Format("2006-01-02 15:04"))
	peak := 0
	for _, n := range s.Timeline {
		peak = max(peak, n)
	}
	// At most MaxBuckets and one wide, whatever the times in the log.
	width := min(len(s.Timeline), summary.MaxBuckets+1)
	fmt.Fprintf(w, "per %s: %s  (busiest %d)\n\n", summary.BucketName(s.Bucket), ui.Sparkline(s.Timeline, width, 1)[0], peak)
	fmt.Fprint(w, "Status   ")
	for _, class := range summary.Classes {
		if n := s.Statuses[class]; n > 0 {
			fmt.Fprintf(w, " %s %d ", class, n)
		}
	}
	if routes {
		fmt.Fprintf(w, " no route %d", s.NoRoute)
	}
	fmt.Fprint(w, "\n\n")
	fmt.Fprintln(w, "Hosts")
	for _, h := range s.Hosts {
		fmt.Fprintf(w, "  %8d  %s\n", h.N, orDash(h.Value))
	}
	fmt.Fprintln(w, "\nClients")
	for _, c := range s.Clients {
		mark := ""
		if c.Home {
			mark = "home"
		} else if c.Scanner() {
			mark = "scanner?"
		}
		fmt.Fprintf(w, "  %8d  %-39s  4xx %3.0f %%  %s\n", c.Requests, ui.Clean(c.Client),
			100*float64(c.Errors)/float64(c.Requests), mark)
	}
	fmt.Fprintln(w, "\nPaths with most 4xx")
	// The clients as wide as the largest number, at least 4, so the paths start in one column.
	clients := 4
	for _, p := range s.ErrorPaths {
		clients = max(clients, len(fmt.Sprint(p.Clients)))
	}
	for _, p := range s.ErrorPaths {
		fmt.Fprintf(w, "  %8d  %*d clients  %s\n", p.N, clients, p.Clients, ui.Clean(p.Path))
	}
	fmt.Fprintln(w, "\nAgents")
	for _, a := range s.Agents {
		fmt.Fprintf(w, "  %8d  %s\n", a.N, orDash(a.Value))
	}
	if countries != nil {
		fmt.Fprintln(w, "\nCountries")
		for _, c := range s.Countries {
			fmt.Fprintf(w, "  %8d  %s\n", c.N, countryName(countries, c.Value))
		}
		fmt.Fprintf(w, "\n%s\n", credit)
	}
	return w.Flush()
}

func printGroups(out io.Writer, rows []summary.Group, count int, by string, countries *geo.Countries, credit string) error {
	w := bufio.NewWriter(out)
	fmt.Fprintf(w, "%8s  %6s %6s %6s %6s  %5s  %-11s  %s\n", "requests", "2xx", "3xx", "4xx", "5xx", "hosts", "last", by)
	for _, g := range rows {
		value := orDash(g.Value)
		if g.Value == "" && by == "route" {
			value = "(no route)"
		} else if by == "route" && g.Value == summary.NoRouter {
			value = "- (nginx)"
		} else if by == "country" {
			value = countryName(countries, g.Value)
		} else if by == "asn" && g.Value == "" {
			value = geo.None
		}
		statuses := make([]string, 4)
		for i, n := range g.Statuses {
			statuses[i] = fmt.Sprintf("%6d", n)
		}
		fmt.Fprintf(w, "%8d  %s  %5d  %s  %s\n", g.Requests, strings.Join(statuses, " "), g.Hosts,
			time.Unix(0, g.Last).Format("01-02 15:04"), value)
	}
	if count > len(rows) {
		fmt.Fprintf(w, "(the %d of %d with the most requests)\n", len(rows), count)
	}
	if by == "country" || by == "asn" {
		fmt.Fprintln(w, credit)
	}
	return w.Flush()
}

// countryName is a country as it's printed: its code, and its name when the database has it.
func countryName(countries *geo.Countries, code string) string {
	if code == "" {
		return geo.None
	}
	return strings.TrimSpace(code + "  " + ui.Clean(countries.Name(code)))
}

// printPatterns prints the findings with at least a score, a line each: the score, the kind, who, the country
// (when there's a country database), when it was last seen, and why, with the provider when there's an ASN
// database. credit is whose data those are, "" without either. At most limit
// of them, the highest scores, and all with a limit of 0: left is how many that leaves out. The columns line up.
func printPatterns(out io.Writer, found []patterns.Finding, least float64, limit int, countries bool, credit string) (left int, err error) {
	w := bufio.NewWriter(out)
	found = slices.DeleteFunc(slices.Clone(found), func(f patterns.Finding) bool { return f.Score < least })
	if limit > 0 && len(found) > limit {
		left, found = len(found)-limit, found[:limit]
	}
	// Each column is as wide as the widest of what's printed: not of the findings that the score or the limit
	// leave out, and not a width that's right for most. Who is at most ui.WhoWidth wide, as in the browser: a
	// longer one is printed whole and pushes the rest of its own line along, not of every line.
	var score, kind, who int
	for _, f := range found {
		score = max(score, len(fmt.Sprintf("%.1f", f.Score)))
		kind = max(kind, utf8.RuneCountInString(f.Kind.String()))
		who = max(who, min(utf8.RuneCountInString(ui.Clean(f.Who)), ui.WhoWidth))
	}
	for _, f := range found {
		country := ""
		if countries {
			country = fmt.Sprintf("  %-2s", ui.Clean(f.Country))
		}
		fmt.Fprintf(w, "%*.1f  %-*s  %-*s%s  %s  %s\n", score, f.Score, kind, f.Kind, who, ui.Clean(f.Who), country,
			time.Unix(0, f.Last).Format("2006-01-02 15:04"), ui.Clean(f.Why()))
	}
	if credit != "" && len(found) > 0 {
		fmt.Fprintln(w, credit)
	}
	return left, w.Flush()
}
