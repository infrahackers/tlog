package logs

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/infrahackers/tlog/internal/sample"
)

func TestRequestIsSmall(t *testing.T) {
	t.Parallel()
	if size := unsafe.Sizeof(Request{}); size != 56 {
		t.Errorf("a request takes %d bytes", size)
	}
	r := Request{place: place(maxInputs-1, 1<<offsetBits-1)}
	if r.Source() != maxInputs-1 || r.Offset() != 1<<offsetBits-1 {
		t.Errorf("input %d, offset %d", r.Source(), r.Offset())
	}
}

func TestTable(t *testing.T) {
	t.Parallel()
	table := newTable()
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := &cache{table: table}
			for i := range 3 * tablePiece {
				text := fmt.Sprint("text ", i)
				if id := c.id([]byte(text)); id == 0 || table.Text(id) != text {
					t.Errorf("%q has number %d, which is %q", text, id, table.Text(id))
					return
				}
			}
		}()
	}
	wg.Wait()
	if table.Len() != 3*tablePiece+1 || table.ID("") != 0 || table.Text(0) != "" || table.ID("text 7") != table.ID("text 7") ||
		table.ID("new") != uint32(table.Len()-1) {
		t.Errorf("%d texts", table.Len())
	}
}

// day makes a day of made-up lines.
func day(date time.Time, requests int, seed uint64) []string {
	return sample.DayOf(date, requests, rand.New(rand.NewPCG(seed, seed)), sample.Line)
}

// The log is the same whatever way it's read: as files in any order, in blocks by several readers, or line by
// line; with the requests in the order of their times, and those of the same time in the order of their lines.
func TestReadIsAsLineByLine(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	start := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	var inputs []Input
	var want []Record
	for i := range 4 {
		lines := day(start.AddDate(0, 0, i), 9000+1000*i, uint64(i+1)) // more than a piece in all, and than a block each
		lines = append(lines, lines[len(lines)-1], "not a request", lines[0])
		text := strings.Join(lines, "\n") + "\n"
		name := filepath.Join(dir, fmt.Sprintf("access.log-202612%d", 20+i))
		data := []byte(text)
		if i%2 == 1 {
			name, data = name+".gz", gzipped(t, text)
		}
		if err := os.WriteFile(name, data, 0o644); err != nil {
			t.Fatal(err)
		}
		inputs = append(inputs, Input{Path: name})
		for _, line := range lines {
			if r := parse(line); r != nil {
				want = append(want, *r)
			}
		}
	}
	slices.SortStableFunc(want, func(a, b Record) int { return cmp.Compare(a.Time, b.Time) })
	for _, order := range [][]int{{0, 1, 2, 3}, {3, 0, 2, 1}} {
		var shuffled []Input
		for _, i := range order {
			shuffled = append(shuffled, inputs[i])
		}
		log, err := Read(shuffled, nil, Options{})
		if err != nil || log.Skipped != 4 || log.Len() != len(want) {
			t.Fatalf("%v, %d requests of %d, %d skipped", err, log.Len(), len(want), log.Skipped)
		}
		if order[0] == 0 && !slices.Equal(records(log), want) {
			// Only in the order of the days: requests of the same time are in the order of their files.
			t.Error("not the requests of the lines, or not in their order")
		}
		if !sorted(log) {
			t.Error("not in the order of time")
		}
		for _, i := range []int{0, 1, pieceLen - 1, pieceLen, log.Len() - 1} {
			r := log.At(i)
			data := log.Raw(r)
			if data == nil || data["RequestPath"] != log.Text(r.Path) || data["ClientHost"] != log.Text(r.Client) {
				t.Errorf("request %d isn't at %d of input %d", i, r.Offset(), r.Source())
			}
		}
		if got := log.From(want[100].Time); log.At(got).Time != want[100].Time || got > 100 || log.From(want[len(want)-1].Time+1) != log.Len() {
			t.Errorf("the place of a time: %d", got)
		}
	}
}

// Requests in any order are put in the order of their times, also when that's far from the order they came in.
func TestOrder(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(1, 1))
	for _, far := range []bool{false, true} {
		var want []Record
		for i := range 3 * pieceLen {
			at := int64(i) * 1000
			if far {
				at = rng.Int64N(1 << 40)
			} else if i%50 == 0 {
				at -= rng.Int64N(20000) // a long one: it started before those written before it
			}
			want = append(want, Record{Time: at, Path: fmt.Sprint("/", i%7)})
		}
		log := Of(want...)
		slices.SortStableFunc(want, func(a, b Record) int { return cmp.Compare(a.Time, b.Time) })
		if !slices.Equal(records(log), want) {
			t.Errorf("far %v: not in order", far)
		}
	}
}

// A list takes over the pieces of another, and leaves no gaps.
func TestTake(t *testing.T) {
	t.Parallel()
	var all list
	next := int64(0)
	for _, n := range []int{5, 0, pieceLen, 3, 2*pieceLen + 7, pieceLen - 15, 1} {
		var one list
		for range n {
			one.add(Request{Time: next})
			next++
		}
		all.take(&one)
	}
	if all.n != int(next) || len(all.pieces) != (all.n+pieceLen-1)/pieceLen {
		t.Fatalf("%d requests in %d pieces", all.n, len(all.pieces))
	}
	for i := range all.n {
		if got := all.pieces[i>>pieceBits][i&(pieceLen-1)].Time; got != int64(i) {
			t.Fatalf("request %d is %d", i, got)
		}
	}
}

// What's read in blocks is what's there, whatever the blocks are: lines of any length, also at the ends of a block.
func TestCut(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(2, 2))
	for round := range 60 {
		var text bytes.Buffer
		var want []string
		skipped := 0
		for text.Len() < 3*blockSize {
			size := rng.IntN(200)
			switch rng.IntN(40) {
			case 0:
				size = blockSize - 100 + rng.IntN(200)
			case 1:
				size = rng.IntN(MaxLine + 2*blockSize)
			case 2:
				size = MaxLine + blockSize - 3 + rng.IntN(6)
			case 3:
				size = MaxLine - 3 + rng.IntN(6)
			case 4, 5, 6, 7, 8, 9:
				size = 90 + rng.IntN(20)
			}
			line := strings.Repeat(string(rune('a'+rng.IntN(26))), size)
			if size+1 <= MaxLine {
				want = append(want, line)
			} else {
				skipped++
			}
			text.WriteString(line + "\n")
		}
		if round%2 == 0 {
			text.WriteString("no end")
			want = append(want, "no end")
		}
		var got []string
		count, offset := 0, int64(0)
		// The reader of this test fails at the end: what was read until then is handed out first. Every third
		// round has one that gives as much as it's asked for.
		var reader io.Reader = &iotest{data: text.Bytes(), rng: rng}
		if round%3 == 0 {
			reader = io.MultiReader(bytes.NewReader(text.Bytes()), &iotest{data: []byte{}, rng: rng})
		}
		_, long, err := cut(reader, 0, func(base int64, data []byte) error {
			if base < offset || !bytes.Equal(data, text.Bytes()[base:base+int64(len(data))]) {
				t.Fatalf("a block at %d that isn't what's there", base)
			}
			offset = base + int64(len(data))
			for _, line := range bytes.SplitAfter(data, []byte("\n")) {
				if len(line) > MaxLine {
					count++
				} else if len(line) > 0 {
					got = append(got, strings.TrimSuffix(string(line), "\n"))
				}
			}
			recycle(data)
			return nil
		})
		if !errors.Is(err, os.ErrClosed) || !slices.Equal(got, want) || long+count != skipped {
			t.Fatalf("round %d: %v, %d lines of %d, %d+%d skipped of %d", round, err, len(got), len(want), long, count, skipped)
		}
	}
}

// iotest reads a few bytes at a time, or many.
type iotest struct {
	data []byte
	rng  *rand.Rand
}

func (r *iotest) Read(b []byte) (int, error) {
	n := min(len(b), len(r.data), 1+r.rng.IntN(1<<uint(r.rng.IntN(23))))
	copy(b, r.data[:n])
	r.data = r.data[n:]
	if len(r.data) == 0 {
		return n, fmt.Errorf("the end: %w", os.ErrClosed)
	}
	return n, nil
}

// With Since and Until, what's outside them isn't kept, and a file that was last written before Since isn't read;
// what's kept is the same as when all is read and filtered.
func TestSinceAndUntil(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	start := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	for i := range 3 {
		date := start.AddDate(0, 0, i)
		name := filepath.Join(dir, "access.log-"+date.Format("20060102"))
		if i == 2 {
			name = filepath.Join(dir, "access.log")
		}
		lines := append(day(date, 500, uint64(i+1)), sample.Line(date.Add(time.Hour), "192.0.2.9", "www.example.org", "site-1",
			"GET", fmt.Sprint("/only-on-day-", i), 200, "agent", "", nil))
		os.WriteFile(name, []byte(strings.Join(lines, "\n")+"\nnot a request\n"), 0o644)
		os.Chtimes(name, date.Add(24*time.Hour), date.Add(24*time.Hour))
	}
	inputs, _ := Inputs([]string{dir})
	all, err := Read(inputs, nil, Options{})
	if err != nil || all.Len() != 1503 || all.Since != 0 || all.Older != 0 {
		t.Fatalf("%v, %d requests", err, all.Len())
	}
	for _, c := range []struct {
		since, until time.Duration
		older        int
	}{{36 * time.Hour, 0, 1}, {0, 30 * time.Hour, 0}, {30 * time.Hour, 50 * time.Hour, 1}, {49 * time.Hour, 0, 2}, {80 * time.Hour, 0, 3}} {
		options := Options{}
		if c.since != 0 {
			options.Since = start.Add(c.since).UnixNano()
		}
		if c.until != 0 {
			options.Until = start.Add(c.until).UnixNano()
		}
		log, err := Read(inputs, nil, options)
		if err != nil {
			t.Fatal(err)
		}
		var want []Record
		for _, r := range records(all) {
			if (options.Since == 0 || r.Time >= options.Since) && (options.Until == 0 || r.Time < options.Until) {
				want = append(want, r)
			}
		}
		if !slices.Equal(records(log), want) || log.Older != c.older || log.Skipped != 3-c.older || log.Since != options.Since {
			t.Errorf("since %v until %v: %d requests of %d, %d files not read, %d skipped", c.since, c.until, log.Len(), len(want),
				log.Older, log.Skipped)
		}
		// The lines that weren't kept didn't leave their texts: not those of a file that wasn't read, and not those
		// of the lines before Since in one that was.
		for id := range log.Strings.Len() {
			for i := range 3 {
				kept := options.Since <= start.Add(time.Duration(24*i+1)*time.Hour).UnixNano()
				if text := log.Text(uint32(id)); text == fmt.Sprint("/only-on-day-", i) && !kept {
					t.Errorf("since %v: %s was kept", c.since, text)
				}
			}
		}
		// A file that wasn't read is followed from its end.
		if c.older == 3 {
			line := sample.Line(start.Add(100*time.Hour), "192.0.2.9", "www.example.org", "site-1", "GET", "/new", 200, "agent", "", nil)
			appendTo(t, filepath.Join(dir, "access.log"), line+"\n")
			if added, err := follow(log); err != nil || added != 1 || log.Len() != 1 || log.Text(log.At(0).Path) != "/new" ||
				log.Raw(log.At(0))["RequestPath"] != "/new" {
				t.Errorf("following a file that wasn't read: %d added, %v", added, err)
			}
		}
	}
}

func TestReadStops(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	os.WriteFile(path, []byte(strings.Repeat(line+"\n", 20000)), 0o644)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if log, err := Read([]Input{{Path: path}}, nil, Options{Context: ctx}); err != context.Canceled || log != nil {
		t.Errorf("stopped: %v", err)
	}
}

func TestProgress(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	sample.Write(dir, 50, 3, time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC), 1)
	inputs, _ := Inputs([]string{dir})
	var size int64
	for _, in := range inputs {
		info, _ := os.Stat(in.Path)
		size += info.Size()
	}
	var seen []int
	var last Progress
	log, _ := Read(inputs, nil, Options{Progress: func(p Progress) {
		if len(seen) == 0 || seen[len(seen)-1] != p.Done {
			seen = append(seen, p.Done)
		}
		if p.Inputs != 3 || p.Size != size || p.Read < last.Read || p.Read > size || p.Requests < last.Requests {
			t.Errorf("progress %+v after %+v", p, last)
		}
		last = p
	}})
	if !slices.Equal(seen, []int{1, 2, 3}) && !slices.Equal(seen, []int{0, 1, 2, 3}) || last.Read != size || log.Len() != 150 {
		t.Errorf("progress %v, last %+v", seen, last)
	}
}

// Bytes of a gzipped file are counted before unpacking, and a file left out for since: counts as read.
func TestProgressBytes(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	start := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	sample.Write(dir, 200, 3, start, 1)
	names, _ := filepath.Glob(filepath.Join(dir, "*"))
	slices.Sort(names)
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	data, _ := os.ReadFile(names[0])
	z.Write(data)
	z.Close()
	os.WriteFile(names[0]+".gz", buf.Bytes(), 0o644)
	os.Remove(names[0])
	old := start.Add(-48 * time.Hour)
	os.Chtimes(names[1], old, old)
	inputs, _ := Inputs([]string{dir})
	var size int64
	for _, in := range inputs {
		info, _ := os.Stat(in.Path)
		size += info.Size()
	}
	var last Progress
	Read(inputs, nil, Options{Since: start.Add(-time.Hour).UnixNano(), Progress: func(p Progress) { last = p }})
	if last.Done != 3 || last.Size != size || last.Read != size {
		t.Errorf("%+v, size %d", last, size)
	}
	Read([]Input{{Path: "-"}}, strings.NewReader(""), Options{Progress: func(p Progress) { last = p }})
	if last.Size != 0 || last.Done != 1 {
		t.Errorf("standard input: %+v", last)
	}
}

func BenchmarkRead(b *testing.B) {
	dir := b.TempDir()
	path := filepath.Join(dir, "access.log")
	text := strings.Join(day(time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC), 200000, 1), "\n") + "\n"
	os.WriteFile(path, []byte(text), 0o644)
	b.SetBytes(int64(len(text)))
	b.ReportAllocs()
	for b.Loop() {
		if log, err := Read([]Input{{Path: path}}, nil, Options{}); err != nil || log.Len() != 200000 {
			b.Fatal(err, log.Len())
		}
	}
}

// A log that's followed, a few lines at a time and while others read it, ends up as the log that's read at once:
// with what started before requests that were there already in between those.
func TestFollowedIsAsRead(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	lines := day(time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC), pieceLen+3000, 4) // in any order of time
	slices.SortFunc(lines[:pieceLen-2000], func(a, b string) int { return cmp.Compare(parse(a).Time, parse(b).Time) })
	os.WriteFile(path, []byte(strings.Join(lines[:pieceLen-2000], "\n")+"\n"), 0o644)
	log, err := Read([]Input{{Path: path}}, nil, Options{})
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var readers sync.WaitGroup
	for range 3 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				done := log.Reading()
				for i := 1; i < log.Len(); i++ {
					if log.At(i).before(log.At(i - 1)) {
						t.Errorf("request %d of %d is before the one before it", i, log.Len())
						break
					}
				}
				_ = log.Strings.Len() + log.Version()
				done()
				time.Sleep(time.Millisecond) // Follow doesn't wait for readers: it needs a moment without one
			}
		}()
	}
	rng := rand.New(rand.NewPCG(8, 8))
	changes := 0
	for at, tries := pieceLen-2000, 0; at < len(lines) || log.Len() < len(lines); tries++ {
		if tries > 100000 {
			t.Fatalf("%d of %d requests after following %d times", log.Len(), len(lines), tries)
		}
		n := min(1+rng.IntN(400), len(lines)-at)
		if n > 0 {
			appendTo(t, path, strings.Join(lines[at:at+n], "\n")+"\n")
			at += n
		}
		// Follow skips a round while a reader holds the log; try again until this batch is in, so that the batches
		// are merged one by one also on a slow machine.
		was := log.Len()
		var err error
		for try := 0; try < 1000 && err == nil && log.Len() == was && n > 0; try++ {
			if try > 0 {
				time.Sleep(time.Millisecond)
			}
			err = log.Follow(func(from, before int) {
				changes++
				if before != was || from > before || from > 0 && log.At(from).before(log.At(from-1)) {
					t.Errorf("changed from %d, %d before, of %d", from, before, was)
				}
				for i := from; i < log.Len(); i++ {
					if r := log.At(i); log.Added(r) != (r.place >= log.fresh[0]) {
						t.Errorf("request %d added: %v", i, log.Added(r))
					}
				}
			})
		}
		if n == 0 {
			err = log.Follow(func(int, int) { changes++ })
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	readers.Wait()
	again, err := Read([]Input{{Path: path}}, nil, Options{})
	if err != nil || log.Len() != len(lines) || !slices.Equal(records(log), records(again)) || changes < 5 {
		t.Errorf("%v: %d requests followed in %d times, %d read", err, log.Len(), changes, again.Len())
	}
	for _, i := range []int{0, pieceLen - 2001, pieceLen, log.Len() - 1} {
		if r := log.At(i); r.place != again.At(i).place || log.Raw(r)["RequestPath"] != log.Text(r.Path) {
			t.Errorf("request %d isn't the one of its line", i)
		}
	}
}
