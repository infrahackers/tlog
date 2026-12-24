package logs

import (
	"bufio"
	"compress/gzip"
	"encoding/binary"
	"io"
	"os"
)

// Sizes is how much there is to read in inputs.
type Sizes struct {
	Files int   // that would be read
	Bytes int64 // of them, unpacked
	// Line is about how many bytes a line of them has: counted in the start of the newest file that isn't
	// gzipped, or of the newest gzipped one; 0 when that couldn't be done.
	Line int64
	// Unknown means standard input is among them, whose size nobody knows.
	Unknown bool
	// Requests is how many requests the cache has of them, and Cached how many of the Bytes those are: what's
	// cached is counted by its requests, the rest by its size.
	Requests, Cached int64
	// Counted is set when the requests are counted while they're read, and not kept (tlog summary, tlog top):
	// then a request takes CountedBytes, not RequestBytes.
	Counted bool
}

const (
	// RequestBytes is about how much memory the process takes for a request while the log is read: the
	// request, its share of the texts, and what reading needs besides. Measured on logs of 1 and 3 million
	// requests, where the most the process took was 61 to 126 bytes for each request.
	RequestBytes = 100
	// CountedBytes is the same for a request that's counted while reading and not kept: its share of the
	// texts, and of what reading and counting need besides. On the same logs, and others, that was 12 to 145
	// bytes: it's mostly the different texts, which can't be known before reading.
	CountedBytes = 50
	// BaseBytes is what the process takes whatever it reads.
	BaseBytes = 16 << 20
	// usualLine is a line's length when it couldn't be counted, and gzFactor is how much smaller gzip makes
	// an access log in JSON: 11 to 18 times in the logs it was measured on.
	usualLine = 400
	gzFactor  = 13
)

// Memory is about how much memory the process takes at most to read them.
func (s Sizes) Memory() int64 {
	line := s.Line
	if line <= 0 {
		line = usualLine
	}
	each := int64(RequestBytes)
	if s.Counted {
		each = CountedBytes
	}
	return BaseBytes + (s.Requests+max(s.Bytes-s.Cached, 0)/line)*each
}

// Measure looks at how much there is to read in inputs, without reading them: the sizes of the files, and of
// the gzipped ones the size that their last four bytes say they unpack to. A file that reading from since
// (Unix nanoseconds, 0 for all) leaves out isn't counted, and neither is one that can't be looked at.
//
// A gzipped file says its unpacked size modulo 4 GB. Which multiple of 4 GB to add is taken from what a log
// usually unpacks to (gzFactor times its size), so a file that unpacks to more than 4 GB is counted as about
// that, and a small one as exactly what it says.
func Measure(inputs []Input, since int64) Sizes { return MeasureWith(inputs, since, nil, false) }

// MeasureWith is Measure, with what the cache knows: of a file that it has, how many requests it has of it.
// noQuery is for reading without query strings (Options.NoQueryString), which has cache files of its own.
func MeasureWith(inputs []Input, since int64, cache *Cache, noQuery bool) Sizes {
	var sizes Sizes
	sample := -1
	for i, in := range inputs {
		if in.Stdin() {
			sizes.Unknown = true
			continue
		}
		stat := os.Stat
		if in.listed {
			stat = os.Lstat
		}
		info, err := stat(in.Path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if since != 0 && info.ModTime().Add(margin).UnixNano() < since {
			continue
		}
		size := info.Size()
		if in.gzipped() {
			size = unpacked(in, size)
		}
		sizes.Files++
		sizes.Bytes += size
		if records, end, ok := cache.known(in, info, noQuery); ok {
			if in.gzipped() {
				end = size // all of it
			}
			sizes.Requests += records
			sizes.Cached += end
		}
		// The newest file that isn't gzipped is the best one to count lines in; the inputs are oldest first.
		if size > 0 && (sample < 0 || !in.gzipped() || inputs[sample].gzipped()) {
			sample = i
		}
	}
	if sample >= 0 {
		sizes.Line = lineLength(inputs[sample])
	}
	return sizes
}

// unpacked is how much a gzipped file of this size unpacks to, as its end says.
func unpacked(in Input, size int64) int64 {
	expected := size * gzFactor
	f, err := in.open()
	if err != nil || size < 18 {
		return expected
	}
	defer f.Close()
	var end [4]byte
	if _, err := f.ReadAt(end[:], size-4); err != nil {
		return expected
	}
	return nearest(int64(binary.LittleEndian.Uint32(end[:])), expected)
}

// nearest gives the size that a gzipped file unpacks to: what it says, which is modulo 4 GB, with the multiple
// of 4 GB that brings it nearest to what's expected.
func nearest(said, expected int64) int64 {
	const wrap = 1 << 32
	if expected > said {
		said += (expected - said + wrap/2) / wrap * wrap
	}
	return said
}

// lineLength counts how long the lines are in the first block of an input; 0 when it can't.
func lineLength(in Input) int64 {
	f, err := in.open()
	if err != nil {
		return 0
	}
	defer f.Close()
	var reader io.Reader = f
	if in.gzipped() {
		z, err := gzip.NewReader(bufio.NewReaderSize(f, fileRead))
		if err != nil {
			return 0
		}
		defer z.Close()
		reader = z
	}
	data := make([]byte, blockSize)
	n, _ := io.ReadFull(reader, data)
	lines := int64(0)
	end := 0
	for i, c := range data[:n] {
		if c == '\n' {
			lines++
			end = i + 1
		}
	}
	if lines == 0 {
		return 0
	}
	return max(int64(end)/lines, 1)
}
