package logs

import (
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestMeasure(t *testing.T) {
	dir := t.TempDir()
	text := strings.Repeat(line+"\n", 1000)
	write := func(name, text string, age time.Duration) {
		t.Helper()
		path := filepath.Join(dir, name)
		if strings.HasSuffix(name, ".gz") {
			f, err := os.Create(path)
			if err != nil {
				t.Fatal(err)
			}
			z := gzip.NewWriter(f)
			z.Write([]byte(text))
			z.Close()
			f.Close()
		} else if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		at := time.Now().Add(-age)
		if err := os.Chtimes(path, at, at); err != nil {
			t.Fatal(err)
		}
	}
	write("access.log", text, 0)
	write("access.log-20261222.gz", text+text, 30*time.Hour)
	write("access.log-20261221.gz", text, 54*time.Hour)
	inputs, err := Inputs([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	size := int64(len(text))
	// Plain files by their size, gzipped ones by what they unpack to; the lines are counted in the plain one.
	all := Measure(inputs, 0)
	if all.Files != 3 || all.Bytes != 4*size || all.Line != int64(len(line)+1) || all.Unknown {
		t.Errorf("%+v, want %d bytes", all, 4*size)
	}
	if want := int64(BaseBytes + 4000*RequestBytes); all.Memory() != want {
		t.Errorf("%d bytes of memory, want %d", all.Memory(), want)
	}
	// What since: leaves out isn't counted.
	if day := Measure(inputs, time.Now().Add(-24*time.Hour).UnixNano()); day.Files != 1 || day.Bytes != size {
		t.Errorf("the last day: %+v", day)
	}
	if two := Measure(inputs, time.Now().Add(-48*time.Hour).UnixNano()); two.Files != 2 || two.Bytes != 3*size {
		t.Errorf("the last two days: %+v", two)
	}
	// Only gzipped files: the lines are counted in the newest of them. Standard input is unknown, a file that
	// isn't there counts for nothing.
	gz := Measure(inputs[:2], 0)
	if gz.Files != 2 || gz.Bytes != 3*size || gz.Line != int64(len(line)+1) {
		t.Errorf("gzipped only: %+v", gz)
	}
	odd := Measure([]Input{{Path: "-"}, {Path: filepath.Join(dir, "none.log")}, inputs[2]}, 0)
	if !odd.Unknown || odd.Files != 1 || odd.Bytes != size {
		t.Errorf("%+v", odd)
	}
	if none := (Sizes{Bytes: 400 << 20}); none.Memory() != BaseBytes+(1<<20)*RequestBytes {
		t.Errorf("without lines: %d", none.Memory())
	}
	// A gzipped file that isn't one, or is cut short, is taken as a usual one.
	if err := os.WriteFile(filepath.Join(dir, "short.gz"), []byte("0123456789"), 0o644); err != nil {
		t.Fatal(err)
	}
	if short := Measure([]Input{{Path: filepath.Join(dir, "short.gz")}}, 0); short.Bytes != 10*gzFactor || short.Line != 0 {
		t.Errorf("%+v", short)
	}
}

// A gzipped file says what it unpacks to modulo 4 GB.
func TestNearest(t *testing.T) {
	const gb = 1 << 30
	for _, c := range [][3]int64{
		{1000, 100 * gzFactor, 1000},               // small: as it says, also when it packs better or worse
		{3 * gb, 100 << 20 * gzFactor, 3 * gb},     // 3 GB out of 100 MB: it packs well
		{1 * gb, 600 << 20 * gzFactor, 9 * gb},     // 600 MB that say 1 GB: 9 GB
		{0, 330 << 20 * gzFactor, 4 * gb},          // exactly 4 GB
		{2 * gb, 2 * gb * gzFactor, 26 * gb},       // 2 GB that say 2 GB
		{3*gb + 5, 400 << 20 * gzFactor, 7*gb + 5}, // 5.1 GB expected: 7 GB is nearer than 3
		{3*gb + 5, 380 << 20 * gzFactor, 3*gb + 5}, // 4.8 GB expected: 3 GB is nearer than 7
		{10, 0, 10},
	} {
		if got := nearest(c[0], c[1]); got != c[2] {
			t.Errorf("says %d, expected %d: %d, want %d", c[0], c[1], got, c[2])
		}
	}
}

// slow gives its text in two parts, the second when it's let go.
type slow struct {
	parts [2]string
	at    int
	gone  chan struct{}
}

func (s *slow) Read(p []byte) (int, error) {
	if s.at == 1 && s.parts[1] != "" {
		<-s.gone
	}
	if s.at == 2 {
		return 0, io.EOF
	}
	n := copy(p, s.parts[s.at])
	if s.parts[s.at] = s.parts[s.at][n:]; s.parts[s.at] == "" {
		s.at++
	}
	return n, nil
}

// Past the memory limit reading waits for a decision: to go on, or to keep what's read so far.
func TestReadPauses(t *testing.T) {
	half := strings.Repeat(line+"\n", 4000) // more than a block
	for _, decision := range []Decision{GoOn, Stop} {
		in := &slow{parts: [2]string{half, half}, gone: make(chan struct{})}
		var asked, over atomic.Int32
		var at Progress
		log, err := Read([]Input{{Path: "-"}}, in, Options{
			Over: func() bool { over.Add(1); return true },
			Ask: func(p Progress) Decision {
				asked.Add(1)
				at = p
				close(in.gone) // what comes now is read after the answer
				time.Sleep(20 * time.Millisecond)
				return decision
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if asked.Load() != 1 || over.Load() != 1 || at.Inputs != 1 || at.Requests == 0 || at.Requests >= 4000 {
			t.Errorf("asked %d times, over %d times, at %+v", asked.Load(), over.Load(), at)
		}
		switch decision {
		case GoOn:
			if log.Len() != 8000 || log.Stopped || len(log.Notes) != 0 {
				t.Errorf("going on: %d requests, stopped %v, %v", log.Len(), log.Stopped, log.Notes)
			}
		case Stop:
			if log.Len() != at.Requests || !log.Stopped || log.Followable() || len(log.Notes) != 1 ||
				!strings.Contains(log.Notes[0], "stopped at the memory limit") {
				t.Errorf("stopped: %d requests of %d, stopped %v, %v", log.Len(), at.Requests, log.Stopped, log.Notes)
			}
		}
	}
	// Under the limit nobody is asked, and stopping from outside while it's asked gives no log.
	log, err := Read([]Input{{Path: "-"}}, strings.NewReader(half), Options{
		Over: func() bool { return false }, Ask: func(Progress) Decision { t.Error("asked"); return Stop },
	})
	if err != nil || log.Len() != 4000 || log.Stopped {
		t.Errorf("%v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	in := &slow{parts: [2]string{half, half}, gone: make(chan struct{})}
	log, err = Read([]Input{{Path: "-"}}, in, Options{Context: ctx, Over: func() bool { return true },
		Ask: func(Progress) Decision { cancel(); close(in.gone); return GoOn }})
	if err != context.Canceled || log != nil {
		t.Errorf("%v, %v", log, err)
	}
}

// A file is stopped the same way, and isn't followed after it.
func TestStoppedFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	if err := os.WriteFile(path, []byte(strings.Repeat(line+"\n", 100)), 0o644); err != nil {
		t.Fatal(err)
	}
	gone := make(chan struct{})
	in := &slow{parts: [2]string{strings.Repeat(line+"\n", 4000), line + "\n"}, gone: gone}
	log, err := Read([]Input{{Path: path}, {Path: "-"}}, in, Options{Over: func() bool { return true },
		Ask: func(p Progress) Decision { close(gone); return Stop }})
	if err != nil || !log.Stopped || log.Followable() || log.Len() < 100 || log.Len() >= 4100 {
		t.Errorf("%d requests, %v", log.Len(), err)
	}
}

// counting says how many bytes were read of it.
type counting struct {
	r    io.Reader
	read atomic.Int64
}

func (c *counting) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.read.Add(int64(n))
	return n, err
}

// The memory is looked at every few megabytes too: a quick read doesn't get far past a small limit.
func TestReadChecksOften(t *testing.T) {
	text := strings.Repeat(line+"\n", 250000) // some 70 MB, read in less than a tick
	const limit = 8 << 20
	in := &counting{r: strings.NewReader(text)}
	var at int64
	log, err := Read([]Input{{Path: "-"}}, in, Options{
		Over: func() bool { return in.read.Load() > limit },
		Ask:  func(Progress) Decision { at = in.read.Load(); return Stop },
	})
	if err != nil {
		t.Fatal(err)
	}
	// Past the limit by at most the step between two looks, and the blocks that were on their way.
	if at <= limit || at > limit+checkEvery+4<<20 {
		t.Errorf("asked at %d MB of %d MB, with a limit of %d MB", at>>20, len(text)>>20, limit>>20)
	}
	if !log.Stopped || log.Len() == 0 || log.Len() > 250000/3 {
		t.Errorf("%d requests, stopped %v", log.Len(), log.Stopped)
	}
	t.Logf("limit %d MB: asked after %.1f MB of %d MB, %d of 250000 requests kept", limit>>20, float64(at)/(1<<20), len(text)>>20, log.Len())
}

// When all is read by the time the memory is looked at, nobody is asked and the log is whole.
func TestReadToTheEndIsWhole(t *testing.T) {
	old := beforeDone
	defer func() { beforeDone = old }()
	looked := make(chan struct{}, 4)
	beforeDone = func() { // wait for a look at the memory that comes after the last line
		select {
		case <-looked:
		case <-time.After(5 * time.Second):
		}
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	if err := os.WriteFile(path, []byte(strings.Repeat(line+"\n", 100)), 0o644); err != nil {
		t.Fatal(err)
	}
	asked := false
	log, err := Read([]Input{{Path: path}}, nil, Options{
		Over: func() bool { looked <- struct{}{}; return true },
		Ask:  func(Progress) Decision { asked = true; return Stop },
	})
	if err != nil || asked || log.Stopped || log.Len() != 100 || len(log.Notes) != 0 || !log.Followable() {
		t.Errorf("asked %v, stopped %v, %d requests, %v, %v", asked, log.Stopped, log.Len(), log.Notes, err)
	}
}

// A file with more in it than a request can say where its line is, isn't read past that: it's an error.
func TestTooLarge(t *testing.T) {
	old := maxSize
	defer func() { maxSize = old }()
	path := filepath.Join(t.TempDir(), "access.log")
	if err := os.WriteFile(path, []byte(strings.Repeat(line+"\n", 10)), 0o644); err != nil {
		t.Fatal(err)
	}
	log, err := Read([]Input{{Path: path}}, nil, Options{})
	if err != nil || log.Len() != 10 {
		t.Fatal(err)
	}
	maxSize = int64(5 * (len(line) + 1))
	if _, err := Read([]Input{{Path: path}}, nil, Options{}); err == nil ||
		!strings.HasSuffix(err.Error(), "access.log: it's larger than 256 GB, which is the most of one file that tlog can read") {
		t.Errorf("read past the most: %v", err)
	}
	// Following stops there too.
	maxSize = int64(12 * (len(line) + 1))
	appendTo(t, path, strings.Repeat(line+"\n", 5))
	if _, err := follow(log); err == nil || !strings.Contains(err.Error(), "larger than 256 GB") {
		t.Errorf("followed past the most: %v", err)
	}
}

// Requests that are counted while reading, and not kept, take what their different texts take; without a start
// of the log to tell how many there are, CountedBytes each.
func TestMemoryCounted(t *testing.T) {
	kept := Sizes{Files: 1, Bytes: 400 << 20, Line: 400}
	counted := kept
	counted.Counted = true
	if kept.Memory() != BaseBytes+(400<<20)/400*RequestBytes || counted.Memory() != BaseBytes+(400<<20)/400*CountedBytes {
		t.Errorf("kept %d, counted %d", kept.Memory(), counted.Memory())
	}
	// A log of a million requests of which the start had 10 clients, and a new path for each request.
	counted.Texts = Texts{Lines: 1000, Half: 500, First: [5]int{10, 1, 500, 1, 1}, All: [5]int{10, 1, 1000, 1, 1}}
	readers := int64(runtime.GOMAXPROCS(0)) * ReaderBytes
	if want := BaseBytes + readers + (10+1+1<<20+1+1)*TextBytes; counted.Memory() != want {
		t.Errorf("counted with texts: %d, want %d", counted.Memory(), want)
	}
	if kept.Texts = counted.Texts; kept.Memory() != BaseBytes+(400<<20)/400*RequestBytes {
		t.Errorf("kept with texts: %d", kept.Memory())
	}
}

// How many different texts there are grows from the start of a log as it grew in that start: not at all, as
// many as there are requests, or as a power between.
func TestTextsDifferent(t *testing.T) {
	for _, c := range []struct {
		texts    Texts
		requests int64
		want     int64
	}{
		{Texts{}, 1000, -1},
		{Texts{Lines: 1, All: [5]int{1, 1, 1, 1, 1}}, 1000, -1},
		{Texts{Lines: 100, Half: 50, First: [5]int{4, 4, 4, 4, 4}, All: [5]int{4, 4, 4, 4, 4}}, 1e6, 20},
		{Texts{Lines: 100, Half: 50, First: [5]int{50, 1, 50, 50, 50}, All: [5]int{100, 1, 100, 100, 100}}, 1e6, 4e6 + 1},
		// Half again as many in the second half: the power is log 1.5 / log 2, 0.58.
		{Texts{Lines: 100, Half: 50, First: [5]int{20}, All: [5]int{30}}, 1e6, 6562},
		// Fewer than in the first half can't be; no fewer than in the start either.
		{Texts{Lines: 100, Half: 50, First: [5]int{20}, All: [5]int{10}}, 1e6, 10},
	} {
		if got := c.texts.Different(c.requests); got != c.want && (got < c.want*99/100 || got > c.want*101/100+1) {
			t.Errorf("%+v, %d requests: %d, want %d", c.texts, c.requests, got, c.want)
		}
	}
}

// The start of the newest file tells how many different texts each field has, in its first half and in all.
func TestMeasureTexts(t *testing.T) {
	dir := t.TempDir()
	var lines []string
	for i := range 1000 {
		l := strings.Replace(line, `"/.env"`, fmt.Sprintf(`"/page/%d?q=%d"`, i%600, i), 1)
		l = strings.Replace(l, "203.0.113.7", fmt.Sprintf("192.0.2.%d", i%10), 1)
		lines = append(lines, l)
	}
	lines = append(lines[:500], append([]string{"not a request"}, lines[500:]...)...)
	path := filepath.Join(dir, "access.log")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	inputs, _ := Inputs([]string{path})
	got := MeasureWith(inputs, 0, nil, false).Texts
	want := Texts{Lines: 1000, Half: 500, First: [5]int{10, 1, 500, 1, 1}, All: [5]int{10, 1, 1000, 1, 1}}
	if got != want {
		t.Errorf("%+v, want %+v", got, want)
	}
	// Without the query strings there are 600 paths.
	want.All[2] = 600
	if got := MeasureWith(inputs, 0, nil, true).Texts; got != want {
		t.Errorf("without queries: %+v, want %+v", got, want)
	}
}
