package logs

import (
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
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
