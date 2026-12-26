package memory

import (
	"fmt"

	"github.com/infrahackers/tlog/internal/format"
	"github.com/infrahackers/tlog/internal/logs"
)

// What tlog says when it runs into the limit, in the browser and in the commands alike.

// Remedy is how to not run into the limit.
const Remedy = "Read less with -f since:24h, or raise the limit with --max-memory 2G (0 for none) or TLOG_MAX_MEMORY."

// Needs measures what reading inputs would take, with what the cache knows of them, and says so when that's more
// than the limit (see TooMuch); "" when it isn't, or when there's no limit. counted is set when the requests are
// counted while they're read, and not kept.
func (l Limit) Needs(inputs []logs.Input, since int64, cache *logs.Cache, noQuery, counted bool) string {
	if l.Bytes <= 0 {
		return ""
	}
	sizes := logs.MeasureWith(inputs, since, cache, noQuery)
	sizes.Counted = counted
	if sizes.Files == 0 || !l.Over(sizes.Memory()) {
		return ""
	}
	return TooMuch(sizes, l)
}

// TooMuch says that reading these inputs would take more than the limit: "These 9 files are 3.4 GB; to read them
// tlog takes about 1.7 GB of memory, more than the limit of 450 MB (900 MB available)."
func TooMuch(sizes logs.Sizes, limit Limit) string {
	these, them := fmt.Sprintf("These %d files are", sizes.Files), "them"
	if sizes.Files == 1 {
		these, them = "This file is", "it"
	}
	text := fmt.Sprintf("%s %s; to read %s tlog takes about %s of memory, more than %s.", these, Size(sizes.Bytes),
		them, Size(sizes.Memory()), limit)
	if sizes.Unknown {
		text += " Standard input comes on top of that."
	}
	return text
}

// PastWhileReading says that tlog takes more than the limit by now: "Reading has tlog at 460 MB of memory by now,
// more than the limit of 450 MB (900 MB available); 3 of 9 files and 2,000,000 requests are read."
func PastWhileReading(used int64, limit Limit, p logs.Progress) string {
	files := "files"
	if p.Inputs == 1 {
		files = "file"
	}
	return fmt.Sprintf("Reading has tlog at %s of memory by now, more than %s; %d of %d %s and %s requests are read.", Size(used),
		limit, p.Done, p.Inputs, files, format.Comma(p.Requests))
}

// PastAfter says that what comes after reading has tlog past the limit: "Looking for patterns has tlog at 460 MB
// of memory by now, more than the limit of 450 MB (900 MB available)."
func PastAfter(used int64, limit Limit, what string) string {
	return fmt.Sprintf("%s has tlog at %s of memory by now, more than %s.", what, Size(used), limit)
}
