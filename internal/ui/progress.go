package ui

import (
	"fmt"
	"strings"

	"github.com/infrahackers/tlog/internal/logs"
	"github.com/infrahackers/tlog/internal/patterns"
)

// barWidth is how many cells the progress bar takes.
const barWidth = 24

// Reading tells how far reading is, with a bar when the size of what's read is known:
// "reading ████████░░░░░░░░░░░░░░░░  35 % · 2 of 7 files · 1,234,567 requests".
func Reading(p logs.Progress) string {
	var b strings.Builder
	b.WriteString("reading")
	if p.Size > 0 {
		share := min(float64(p.Read)/float64(p.Size), 1)
		full := int(share * barWidth)
		fmt.Fprintf(&b, " %s%s %3d %%", strings.Repeat("█", full), strings.Repeat("░", barWidth-full), int(share*100))
	}
	files := "files"
	if p.Inputs == 1 {
		files = "file"
	}
	fmt.Fprintf(&b, " · %d of %d %s · %s requests", p.Done, p.Inputs, files, comma(p.Requests))
	return b.String()
}

// Looking tells how far looking for patterns is, with a bar once that's known:
// "looking for patterns ██████████░░░░░░░░░░░░░░  42 % · rates of hosts and clients".
func Looking(p patterns.Progress) string {
	if p.Total <= 0 {
		return "looking for patterns…"
	}
	share := min(max(float64(p.Done)/float64(p.Total), 0), 1)
	full := int(share * barWidth)
	return fmt.Sprintf("looking for patterns %s%s %3d %% · %s", strings.Repeat("█", full), strings.Repeat("░", barWidth-full),
		int(share*100), p.Pass)
}
