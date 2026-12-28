package logs

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"io"
	"math"
	"runtime"
)

// Sizes is how much there is to read in inputs.
type Sizes struct {
	Files int   // that would be read
	Bytes int64 // of them, unpacked
	// Line is about how many bytes a line of them has: counted in the start of the newest file that isn't
	// gzipped, or of the newest gzipped one; 0 when that couldn't be done.
	Line int64
	// Texts is what the same start says of the different texts: for when the requests are counted.
	Texts Texts
	// Unknown means standard input is among them, whose size nobody knows.
	Unknown bool
	// Requests is how many requests the cache has of them, and Cached how many of the Bytes those are: what's
	// cached is counted by its requests, the rest by its size.
	Requests, Cached int64
	// Counted is set when the requests are counted while they're read, and not kept (tlog summary, tlog top):
	// then what they take is that of their different texts (see Texts), not RequestBytes for each.
	Counted bool
}

// Texts is what the start of a file says about how many different texts a log has: of each of the texts that can
// be different for every request (client, host, path, agent, referrer), how many different ones there were in
// the first Half of Lines requests, and in all of them.
type Texts struct {
	Lines, Half int
	First, All  [len(textFields)]int // in the first Half, and in all Lines
}

// textFields are the texts that Texts counts: the router and the method have few different ones.
var textFields = [...]Field{Client, Host, Path, Agent, Referrer}

// Different estimates how many different texts a log of so many requests has, from its start. Of each field the
// number of different ones is taken to grow as a power of the number of requests (Heaps' law): requests^b, with b
// from how much it grew from the first half of the start to all of it, between 0 (no new ones) and 1 (as many
// new ones as requests). -1 when there's no start to go by.
//
// On made-up logs of 0.2 to 3 million requests, of a few different texts to as many as requests, with new ones
// at a steady rate, in a long tail (Zipf) or a mix, and a start of about 4,000 requests, that was 0.84 to 1.73
// times as many as there were: over for a long tail, under for a mix of a few and very many. In the memory that
// the process took, with TextBytes, see Memory.
func (t Texts) Different(requests int64) int64 {
	if t.Lines == 0 || t.Half == 0 {
		return -1
	}
	more := float64(requests) / float64(t.Lines)
	step := math.Log(float64(t.Lines) / float64(t.Half))
	total := 0.0
	for i, all := range t.All {
		grew := 0.0
		if t.First[i] > 0 && step > 0 {
			grew = min(max(math.Log(float64(all)/float64(t.First[i]))/step, 0), 1)
		}
		total += float64(all) * math.Pow(more, grew)
	}
	return int64(math.Ceil(total))
}

const (
	// RequestBytes is about how much memory the process takes for a request while the log is read: the
	// request, its share of the texts, and what reading needs besides. Measured on logs of 1 and 3 million
	// requests, where the most the process took was 61 to 126 bytes for each request.
	RequestBytes = 100
	// CountedBytes is the same for a request that's counted while reading and not kept, when the start of the
	// log couldn't be looked at (see TextBytes): measured, that was 12 to 145 bytes. It's mostly the different
	// texts, which the number of requests says little about.
	CountedBytes = 50
	// TextBytes is about how much memory the process takes for each different text while the requests are counted
	// and not kept: the text in the table, its counters, and the room that the garbage collector leaves. Measured
	// on made-up logs of 0.2 to 3 million requests with 197 to 4 million different texts, the most that the process
	// took was 152 to 187 bytes for each different one for tlog summary, 100 to 170 for tlog top by a field with
	// few of them, and up to 290 for tlog top by the field that has nearly all of them (each of its groups is
	// counted in full).
	TextBytes = 200
	// BaseBytes is what the process takes whatever it reads.
	BaseBytes = 16 << 20
	// ReaderBytes is what each reader takes besides, counting: its blocks of lines and what it makes of them. There
	// are as many as Go may use processors. Measured, a log with few different texts took 13 MB on one
	// processor and 1.5 MB more for each one more, to 39 MB on 18.
	ReaderBytes = 3 << 19
	// usualLine is a line's length when it couldn't be counted, and gzFactor is how much smaller gzip makes
	// an access log in JSON: 11 to 18 times in the logs it was measured on.
	usualLine = 400
	gzFactor  = 13
)

// Memory is about how much memory the process takes at most to read them.
//
// For requests that are counted, it's what their different texts take, with how many there are estimated from
// the start of the newest file. Measured on the made-up logs of Different, in one file or spread over three, what
// the process really took was 0.5 to 1.1 times that for tlog summary, and 0.45 to 1.6 times for tlog top; with
// CountedBytes for each request, as before, it was 0.26 to 12.9 and 0.2 to 11.1 times.
func (s Sizes) Memory() int64 {
	line := s.Line
	if line <= 0 {
		line = usualLine
	}
	requests := s.Requests + max(s.Bytes-s.Cached, 0)/line
	if !s.Counted {
		return BaseBytes + requests*RequestBytes
	}
	// Counted, the requests take nothing of their own: what grows is the number of different texts.
	if texts := s.Texts.Different(requests); texts >= 0 {
		return BaseBytes + int64(max(runtime.GOMAXPROCS(0), 1))*ReaderBytes + texts*TextBytes
	}
	return BaseBytes + requests*CountedBytes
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
		info, ok := in.regular()
		if !ok {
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
		sizes.Line, sizes.Texts = look(inputs[sample], noQuery)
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

// sampleSize is how much of the start of a file look looks at.
const sampleSize = 2 << 20

// look counts how long the lines are in the start of an input, and how many different texts its requests have
// (see Texts); 0 for the length when it can't.
func look(in Input, noQuery bool) (line int64, texts Texts) {
	f, err := in.open()
	if err != nil {
		return 0, texts
	}
	defer f.Close()
	var reader io.Reader = f
	if in.gzipped() {
		z, err := gzip.NewReader(bufio.NewReaderSize(f, fileRead))
		if err != nil {
			return 0, texts
		}
		defer z.Close()
		reader = z
	}
	data := make([]byte, sampleSize)
	n, _ := io.ReadFull(reader, data)
	end := bytes.LastIndexByte(data[:n], '\n') + 1
	lines := bytes.Count(data[:end], []byte{'\n'})
	if lines == 0 {
		return 0, texts
	}
	return max(int64(end)/int64(lines), 1), countTexts(data[:end-1], lines, noQuery)
}

// countTexts counts the different texts of the requests in lines, of which there are so many.
func countTexts(data []byte, lines int, noQuery bool) Texts {
	var texts Texts
	var seen [len(textFields)]map[string]struct{}
	for i := range seen {
		seen[i] = map[string]struct{}{}
	}
	var f found
	p := new(parser)
	n := 0
	for line := range bytes.SplitSeq(data, []byte{'\n'}) {
		if n++; n == lines/2+1 {
			texts.Half = texts.Lines
			for i := range seen {
				texts.First[i] = len(seen[i])
			}
		}
		if !p.read(line, &f) {
			continue
		}
		texts.Lines++
		for i, field := range textFields {
			text := f.texts[field]
			if field == Path && noQuery {
				text = withoutQuery(text)
			}
			seen[i][string(text)] = struct{}{}
		}
	}
	for i := range seen {
		texts.All[i] = len(seen[i])
	}
	return texts
}
