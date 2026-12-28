// Package memory is about how much memory tlog may use: the limit, from what the machine has free or from what
// was asked, and how much is in use.
package memory

import (
	"fmt"
	"math"
	"runtime/debug"
	"runtime/metrics"
	"strconv"
	"strings"
)

// Most is the limit at most, when none is given: a log that takes more than this is asked about first. 1 GB, as
// tlog patterns passed 512 MB on logs of 2 to 3.5 million requests on servers with gigabytes to spare; half of
// what's available still keeps it low where there's little.
const Most = 1 << 30

// Limit is how much memory tlog, the whole process, may take before it asks.
type Limit struct {
	Bytes int64 // 0 for no limit
	// Available is how much memory was free for use at the start, and Total how much the machine has; 0 when
	// that isn't known. Without a given limit, the limit is half of Available, or of Total where what's
	// available can't be told (macOS), and Most at most.
	Available, Total int64
	Given            bool // set with --max-memory or TLOG_MAX_MEMORY: nothing was measured
}

// Of gives the limit: the given one ("" for none given), or else the lower of Most and half of what's available.
func Of(given string) (Limit, error) {
	if given != "" {
		bytes, err := ParseSize(given)
		if err != nil {
			return Limit{}, err
		}
		return Limit{Bytes: bytes, Given: true}, nil
	}
	available, total := Machine()
	return from(available, total), nil
}

func from(available, total int64) Limit {
	l := Limit{Bytes: Most, Available: available, Total: total}
	switch {
	case available > 0:
		l.Bytes = min(Most, available/2)
	case total > 0:
		l.Bytes = min(Most, total/2)
	}
	return l
}

// Apply tells the runtime about the limit, so that it collects harder near it.
func (l Limit) Apply() {
	if l.Bytes > 0 {
		debug.SetMemoryLimit(l.Bytes)
	}
}

// Lift takes the limit away from the runtime again: for when it was agreed to go past it.
func Lift() { debug.SetMemoryLimit(math.MaxInt64) }

// Over reports whether so many bytes are more than the limit.
func (l Limit) Over(bytes int64) bool { return l.Bytes > 0 && bytes > l.Bytes }

// String names the limit with what it was taken from: "the limit of 450 MB (900 MB available)".
func (l Limit) String() string {
	switch {
	case l.Given:
		return fmt.Sprintf("the limit of %s (--max-memory)", Size(l.Bytes))
	case l.Available > 0:
		return fmt.Sprintf("the limit of %s (%s available)", Size(l.Bytes), Size(l.Available))
	case l.Total > 0:
		return fmt.Sprintf("the limit of %s (%s in total)", Size(l.Bytes), Size(l.Total))
	}
	return fmt.Sprintf("the limit of %s", Size(l.Bytes))
}

// ParseSize reads a size: bytes, or a number with K, M, G or T (of 1024), with or without a B or iB after it:
// 512M, 2G, 1.5G, 300MB, 1073741824. 0 is no limit.
func ParseSize(text string) (int64, error) {
	wrong := fmt.Errorf("%q is not a size: use one such as 512M, 2G or 1.5G, or 0 for no limit", text)
	s := strings.ToUpper(strings.TrimSpace(text))
	s = strings.TrimSuffix(strings.TrimSuffix(s, "B"), "I")
	unit := float64(1)
	if s != "" {
		if shift := strings.IndexByte("KMGT", s[len(s)-1]); shift >= 0 {
			unit = float64(int64(1) << (10 * (shift + 1)))
			s = strings.TrimSpace(s[:len(s)-1])
		}
	}
	if s == "" || strings.ContainsAny(s, "+-EXP_N") {
		return 0, wrong
	}
	n, err := strconv.ParseFloat(s, 64)
	if err != nil || n < 0 || n*unit >= math.MaxInt64 {
		return 0, wrong
	}
	return int64(n * unit), nil
}

// Size writes bytes for reading: 450 MB, 1.7 GB.
func Size(bytes int64) string {
	switch n := float64(bytes); {
	case bytes >= 10<<30:
		return fmt.Sprintf("%.0f GB", n/(1<<30))
	case bytes >= 1000<<20:
		return fmt.Sprintf("%.1f GB", n/(1<<30))
	case bytes >= 1<<20:
		return fmt.Sprintf("%.0f MB", n/(1<<20))
	case bytes >= 1<<10:
		return fmt.Sprintf("%.0f KB", n/(1<<10))
	}
	return fmt.Sprintf("%d bytes", bytes)
}

// Used is how much memory the process takes now: all that Go's runtime has of the system and didn't give back,
// which is the figure that its own memory limit is about. Measured while reading logs of 1 and 3 million
// requests, it was within 6 MB of the most that the system said the process had (its resident set size); what
// is on the heap alone was 8 to 17 % less. It costs next to nothing to ask.
func Used() int64 {
	sample := []metrics.Sample{{Name: "/memory/classes/total:bytes"}, {Name: "/memory/classes/heap/released:bytes"}}
	metrics.Read(sample)
	if sample[0].Value.Kind() != metrics.KindUint64 || sample[1].Value.Kind() != metrics.KindUint64 {
		return 0
	}
	return int64(sample[0].Value.Uint64() - sample[1].Value.Uint64())
}
