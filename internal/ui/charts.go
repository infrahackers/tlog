package ui

import (
	"slices"
	"strings"
	"time"

	"charm.land/lipgloss/v2"
)

// mixRunes are the classes in a bar of the mix: the heavier, the worse. So the bar also reads without colour.
var mixRunes = [4]rune{'░', '▒', '▓', '█'}

// mixCells divides width cells over the classes 2xx, 3xx, 4xx and 5xx, by how many requests each has. A class
// that's there gets at least one cell, so that a few errors among many requests are still seen.
func mixCells(counts [4]int, width int) [4]int {
	var cells [4]int
	total, classes := 0, 0
	for _, n := range counts {
		total += n
		if n > 0 {
			classes++
		}
	}
	if total == 0 || width < classes {
		return cells
	}
	used := 0
	for i, n := range counts {
		if n > 0 {
			cells[i] = max(n*width/total, 1)
			used += cells[i]
		}
	}
	for used != width { // the largest class takes what's left, or gives what's too much
		largest := 0
		for i := range cells {
			if cells[i] > cells[largest] {
				largest = i
			}
		}
		step := 1
		if used > width {
			step = -1
		}
		cells[largest] += step
		used += step
	}
	return cells
}

// mixBar draws how requests are divided over 2xx, 3xx, 4xx and 5xx: width cells, each class in its colour and
// with its own character. Without styles it's drawn plain, as on the row with the cursor.
func mixBar(counts [4]int, width int, styles *[4]lipgloss.Style) string {
	var b strings.Builder
	used := 0
	for i, n := range mixCells(counts, width) {
		if n == 0 {
			continue
		}
		part := strings.Repeat(string(mixRunes[i]), n)
		if styles != nil {
			part = styles[i].Render(part)
		}
		b.WriteString(part)
		used += n
	}
	return b.String() + strings.Repeat(" ", max(width-used, 0))
}

// shareBar draws n of total as a bar of at most width cells, to an eighth of a cell; what's there at all has an
// eighth at least.
func shareBar(n, total, width int) string {
	if total <= 0 || width <= 0 || n <= 0 {
		return strings.Repeat(" ", max(width, 0))
	}
	eighths := min((n*width*8+total/2)/total, width*8)
	eighths = max(eighths, 1)
	bar := strings.Repeat("█", eighths/8)
	if part := eighths % 8; part > 0 {
		bar += string([]rune("▏▎▍▌▋▊▉")[part-1])
	}
	return bar + strings.Repeat(" ", width-(eighths+7)/8)
}

// columnsOf brings the buckets of a timeline to width columns: a column that stands for several buckets has the
// highest of them, so that a peak is never left out.
func columnsOf(values []int, width int) []int {
	columns := make([]int, width)
	for x := range columns {
		from, to := x*len(values)/width, (x+1)*len(values)/width
		columns[x] = slices.Max(values[from:max(to, from+1)])
	}
	return columns
}

// usualOf is what a row of the timeline usually has: its median.
func usualOf(values []int) int {
	sorted := slices.Sorted(slices.Values(values))
	return sorted[len(sorted)/2]
}

// errorsFloor is how many errors above the usual a full cell stands for at least, in a row of the errors.
const errorsFloor = 8

// ErrorRow draws the errors of a timeline as one line of bars, and tells its peak and what's usual.
//
// The bars show how far a time is above what's usual for the row, not how many errors it had. Nearly every hour
// of a site has some 4xx, so bars for the numbers themselves would fill the row and hide the hour that matters.
// Here a time without errors is empty, one with the usual number or fewer has the lowest bar, and the rest rises
// with what it has above the usual: to the top at the row's peak. The top is never less than twice the usual
// above it, nor less than errorsFloor errors, so that a row with only a handful, or with little difference, stays
// low. Two rows can't be compared by their height; their peaks, in numbers beside them, can.
func ErrorRow(values []int, width int) (bars string, peak, usual int) {
	if len(values) == 0 || width <= 0 {
		return "", 0, 0
	}
	peak, usual = slices.Max(values), usualOf(values)
	top := max(peak-usual, 2*usual, errorsFloor)
	var b strings.Builder
	for _, v := range columnsOf(values, width) {
		switch {
		case v <= 0:
			b.WriteRune(' ')
		default:
			above := max(v-usual, 0)
			b.WriteRune([]rune("▁▂▃▄▅▆▇█")[min((above*7+top/2)/top, 7)])
		}
	}
	return b.String(), peak, usual
}

// timeAxis is the line under a timeline: where a day, or within a short time a round hour or quarter, begins. A
// longer time has its months. start is when the first of the buckets begins.
func timeAxis(start time.Time, bucket time.Duration, buckets, width int) string {
	span := time.Duration(buckets) * bucket
	// What a column belongs to, and how that's written where a new one begins.
	mark := func(t time.Time) (int, string) {
		switch {
		case span <= 2*time.Hour:
			return t.Hour()*4 + t.Minute()/15, t.Format("15:04")
		case span <= 8*time.Hour:
			return t.Hour(), t.Format("15:04")
		case span <= 36*time.Hour:
			if t.Hour() < 6 {
				return t.YearDay() * 4, t.Format("01-02")
			}
			return t.YearDay()*4 + t.Hour()/6, t.Format("15:04")
		case span <= 62*24*time.Hour:
			return t.Year()*366 + t.YearDay(), t.Format("01-02")
		case span <= 3*366*24*time.Hour:
			return t.Year()*12 + int(t.Month()), t.Format("2006-01")
		}
		return t.Year(), t.Format("2006")
	}
	axis := []rune(strings.Repeat(" ", width))
	free, last := 0, 0
	for x := range width {
		at := start.Add(time.Duration(x*buckets/width) * bucket)
		unit, label := mark(at)
		if x > 0 && unit == last {
			continue
		}
		last = unit
		if text := []rune("▏" + label); x >= free && x+len(text) <= width {
			copy(axis[x:], text)
			free = x + len(text) + 1
		}
	}
	return strings.TrimRight(string(axis), " ")
}
