package logs

import (
	"cmp"
	"slices"
)

// parse reads a line; nil when it isn't a request.
func parse(line string) *Record {
	record, ok := Parse([]byte(line))
	if !ok {
		return nil
	}
	return &record
}

// The tests run side by side (t.Parallel), except those that change what the package shares (beforeDone, the
// environment), those that wait for the memory to be asked about, and the one that follows while others read.

// follow follows a log, and tells how many requests that added.
func follow(log *Log) (added int, err error) {
	err = log.Follow(func(from, before int) { added = log.Len() - before })
	return added, err
}

// records writes all requests of a log out.
func records(log *Log) []Record {
	var out []Record
	for i := range log.Len() {
		out = append(out, log.Record(log.At(i)))
	}
	return out
}

func sorted(log *Log) bool {
	return slices.IsSortedFunc(records(log), func(a, b Record) int { return cmp.Compare(a.Time, b.Time) })
}
