package main

import (
	"bufio"
	"bytes"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/infrahackers/tlog/internal/logs"
	"github.com/infrahackers/tlog/internal/memory"
	"github.com/infrahackers/tlog/internal/sample"
)

// nobody is no terminal to ask at.
func nobody(io.Reader, io.Writer) (io.Reader, io.Writer, func()) { return nil, nil, func() {} }

// The limit is the option's, or else the environment's, or else measured; 0 is none.
func TestMaxMemoryOption(t *testing.T) {
	t.Setenv("TLOG_MAX_MEMORY", "")
	for _, c := range []struct {
		env  string
		args []string
		want string
	}{
		{"", nil, ""}, {"300M", nil, "300M"}, {"300M", []string{"--max-memory", "2G"}, "2G"}, {"", []string{"--max-memory=1.5G"}, "1.5G"},
		{"300M", []string{"--max-memory", "0"}, "0"}, {"", []string{"list", "--max-memory", "512M", "-f", "status:4xx"}, "512M"},
	} {
		t.Setenv("TLOG_MAX_MEMORY", c.env)
		if o, err := parseArgs(c.args); err != nil || o.maxMemory != c.want {
			t.Errorf("%q %v: %q, %v", c.env, c.args, o.maxMemory, err)
		}
	}
	t.Setenv("TLOG_MAX_MEMORY", "")
	for _, args := range [][]string{{"--max-memory"}, {"--max-memory="}} {
		if _, err := parseArgs(args); err == nil {
			t.Errorf("%v is fine", args)
		}
	}
	folder(t)
	if code, out, errOut := runMain("", "list", "--max-memory", "lots"); code != 2 || out != "" ||
		!strings.Contains(errOut, `tlog: --max-memory: "lots" is not a size: use one such as 512M, 2G or 1.5G, or 0 for no limit`) {
		t.Errorf("%d %q", code, errOut)
	}
	t.Setenv("TLOG_MAX_MEMORY", "x")
	if code, _, errOut := runMain("", "summary"); code != 2 || !strings.Contains(errOut, "is not a size") {
		t.Errorf("%d %q", code, errOut)
	}
	// The measured one is what's asked for when none is given.
	t.Setenv("TLOG_MAX_MEMORY", "")
	old := limitOf
	defer func() { limitOf = old }()
	var given []string
	limitOf = func(text string) (memory.Limit, error) { given = append(given, text); return old(text) }
	runMain("", "list")
	runMain("", "list", "--max-memory", "1G")
	if len(given) != 2 || given[0] != "" || given[1] != "1G" {
		t.Errorf("%q", given)
	}
}

// Without a terminal, a log that would take more than the limit isn't read: the command says why and ends with 1.
func TestMemoryLimitWithoutATerminal(t *testing.T) {
	folder(t)
	_, want, _ := runMain("", "list")
	code, out, errOut := runMain("", "list", "--max-memory", "1M")
	if code != 1 || out != "" || !strings.HasPrefix(errOut, "tlog: These 2 files are ") ||
		!strings.Contains(errOut, "; to read them tlog takes about 16 MB of memory, more than the limit of 1 MB (--max-memory). Read less with "+
			"-f since:24h, or raise the limit with --max-memory 2G (0 for none) or TLOG_MAX_MEMORY.\n") {
		t.Errorf("%d %q %q", code, out, errOut)
	}
	// The environment's limit does the same, for each command, and the option goes before it.
	t.Setenv("TLOG_MAX_MEMORY", "1M")
	for _, command := range [][]string{{"summary"}, {"top", "path"}, {"patterns"}, {"list", "-f", "status:4xx"}} {
		if code, out, errOut := runMain("", command...); code != 1 || out != "" || !strings.Contains(errOut, "more than the limit of 1 MB") {
			t.Errorf("%v: %d %q %q", command, code, out, errOut)
		}
	}
	for _, size := range []string{"0", "1G"} {
		if code, out, errOut := runMain("", "list", "--max-memory", size); code != 0 || out != want || strings.Contains(errOut, "limit") {
			t.Errorf("--max-memory %s: %d %q", size, code, errOut)
		}
	}
	// A measured limit names what was available; help and the version need no memory.
	t.Setenv("TLOG_MAX_MEMORY", "")
	old := limitOf
	defer func() { limitOf = old }()
	limitOf = func(string) (memory.Limit, error) { return memory.Limit{Bytes: 8 << 20, Available: 16 << 20}, nil }
	if code, _, errOut := runMain("", "summary"); code != 1 || !strings.Contains(errOut, "more than the limit of 8 MB (16 MB available).") {
		t.Errorf("%d %q", code, errOut)
	}
	if code, _, _ := runMain("", "help"); code != 0 {
		t.Errorf("help: %d", code)
	}
	// What since: leaves out isn't counted: nothing is left to read, so nothing is asked.
	if code, _, errOut := runMain("", "list", "-f", "since:2030-01-01"); code != 0 || strings.Contains(errOut, "limit") {
		t.Errorf("%d %q", code, errOut)
	}
}

// On a terminal the command asks, and reads on a y.
func TestMemoryLimitOnATerminal(t *testing.T) {
	folder(t)
	defer func() { console = nobody }()
	console = func(stdin io.Reader, stderr io.Writer) (io.Reader, io.Writer, func()) {
		return stdin, stderr, func() {}
	}
	_, want, _ := runMain("", "list")
	const asks = "takes about 16 MB of memory, more than the limit of 1 MB (--max-memory).\nRead less with -f since:24h, or raise the limit " +
		"with --max-memory 2G (0 for none) or TLOG_MAX_MEMORY.\nRead anyway? [y/N] "
	for answer, reads := range map[string]bool{"y\n": true, "Y\n": true, "yes\n": true, "n\n": false, "\n": false, "": false, "q\n": false} {
		code, out, errOut := runMain(answer, "list", "--max-memory", "1M")
		if !strings.Contains(errOut, asks) {
			t.Errorf("%q: not asked: %q", answer, errOut)
		}
		if reads && (code != 0 || out != want) || !reads && (code != 1 || out != "") {
			t.Errorf("%q: %d, %d bytes", answer, code, len(out))
		}
	}
}

// While reading: the answers on a terminal, and the end without one.
func TestMemoryWatcherAsks(t *testing.T) {
	oldUsed := heapUsed
	defer func() { heapUsed = oldUsed }()
	heapUsed = func() int64 { return 460 << 20 }
	limit := memory.Limit{Bytes: 450 << 20, Available: 900 << 20}
	p := logs.Progress{Done: 3, Inputs: 9, Requests: 2000000}
	const text = "Reading has tlog at 460 MB of memory by now, more than the limit of 450 MB (900 MB available); 3 of 9 files and 2,000,000 requests are read."
	for answer, want := range map[string]struct {
		decision   logs.Decision
		free, quit bool
	}{"c\n": {logs.GoOn, true, false}, "s\n": {logs.Stop, false, false}, "q\n": {logs.Stop, false, true}, "\n": {logs.Stop, false, true},
		"": {logs.Stop, false, true}, "Continue\n": {logs.GoOn, true, false}} {
		var errOut bytes.Buffer
		w := &watcher{limit: limit, looked: true, in: bufio.NewReader(strings.NewReader(answer)), out: &errOut}
		if !w.over() {
			t.Fatal("not over the limit")
		}
		got := w.ask(p)
		if got != want.decision || w.free != want.free || w.quit != want.quit || w.failed != "" || w.over() == w.free {
			t.Errorf("%q: %v, free %v, quit %v", answer, got, w.free, w.quit)
		}
		if errOut.String() != "tlog: "+text+"\nRead less with -f since:24h, or raise the limit with --max-memory 2G (0 for none) or "+
			"TLOG_MAX_MEMORY.\nc continue without a limit, s stop and print what is read so far, q quit [c/s/Q] " {
			t.Errorf("%q", errOut.String())
		}
	}
	var errOut bytes.Buffer
	w := &watcher{limit: limit, stderr: &errOut, looked: true}
	if got := w.ask(p); got != logs.Stop || w.quit || errOut.Len() != 0 ||
		w.failed != text+" Read less with -f since:24h, or raise the limit with --max-memory 2G (0 for none) or TLOG_MAX_MEMORY." {
		t.Errorf("without a terminal: %v, %q", got, w.failed)
	}
	// No limit, and under it: never over.
	if (&watcher{}).over() || (&watcher{limit: memory.Limit{Bytes: 461 << 20}}).over() {
		t.Error("over without a limit, or under it")
	}
}

// later gives a text in two parts, the second after a while.
type later struct {
	parts []string
	wait  time.Duration
}

func (l *later) Read(p []byte) (int, error) {
	if len(l.parts) == 0 {
		return 0, io.EOF
	}
	if len(l.parts) == 1 && l.wait > 0 {
		time.Sleep(l.wait)
		l.wait = 0
	}
	n := copy(p, l.parts[0])
	if l.parts[0] = l.parts[0][n:]; l.parts[0] == "" {
		l.parts = l.parts[1:]
	}
	return n, nil
}

// A command that takes more than the limit while it reads stops, without a terminal, with exit status 1.
func TestMemoryLimitWhileReading(t *testing.T) {
	oldUsed := heapUsed
	defer func() { heapUsed = oldUsed }()
	var lines []string
	at := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	for i := range 3000 {
		lines = append(lines, sample.Line(at.Add(time.Duration(i)*time.Second), "192.0.2.9", "shop.example.org", "shop-1", "GET", "/page", 200, "x", "", nil))
	}
	half := strings.Join(lines, "\n") + "\n"
	read := func(used int64) (int, string, string) {
		heapUsed = func() int64 { return used }
		var out, errOut bytes.Buffer
		code := run([]string{"list", "--max-memory", "100M", "-"}, &later{parts: []string{half, half}, wait: 300 * time.Millisecond}, &out, &errOut)
		return code, out.String(), errOut.String()
	}
	code, out, errOut := read(200 << 20)
	if code != 1 || out != "" || !strings.HasPrefix(errOut, "tlog: Reading has tlog at 200 MB of memory by now, more than the limit of 100 MB (--max-memory); 0 of 1 file and ") ||
		!strings.HasSuffix(errOut, " requests are read. Read less with -f since:24h, or raise the limit with --max-memory 2G (0 for none) or TLOG_MAX_MEMORY.\n") {
		t.Errorf("%d, %d bytes, %q", code, len(out), errOut)
	}
	if code, out, errOut := read(50 << 20); code != 0 || strings.Count(out, "\n") != 6000 || errOut != "" {
		t.Errorf("under the limit: %d, %d lines, %q", code, strings.Count(out, "\n"), errOut)
	}
}

// With a pipe on standard input at someone's own terminal, the question goes to that terminal.
func TestMemoryAskedThroughTheTerminal(t *testing.T) {
	oldUsed := heapUsed
	defer func() { heapUsed, console = oldUsed, nobody }()
	heapUsed = func() int64 { return 200 << 20 }
	var lines []string
	at := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	for i := range 3000 {
		lines = append(lines, sample.Line(at.Add(time.Duration(i)*time.Second), "192.0.2.9", "shop.example.org", "shop-1", "GET", "/page", 200, "x", "", nil))
	}
	half := strings.Join(lines, "\n") + "\n"
	for answer, want := range map[string]struct{ code, least, most int }{"c\n": {0, 6000, 6000}, "s\n": {0, 1, 2999}, "q\n": {1, 0, 0}, "": {1, 0, 0}} {
		var tty, out, errOut bytes.Buffer
		closed := 0
		console = func(stdin io.Reader, stderr io.Writer) (io.Reader, io.Writer, func()) {
			if _, piped := stdin.(*later); !piped || stderr != &errOut {
				t.Error("not asked with the command's own input and errors")
			}
			return strings.NewReader(answer), &tty, func() { closed++ }
		}
		code := run([]string{"list", "--max-memory", "100M", "-"}, &later{parts: []string{half, half}, wait: 300 * time.Millisecond}, &out, &errOut)
		n := strings.Count(out.String(), "\n")
		if code != want.code || n < want.least || n > want.most || closed != 1 {
			t.Errorf("%q: exit %d, %d lines, closed %d times", answer, code, n, closed)
		}
		// The question is on the terminal, not in what the command writes; a stopped read says so with its output.
		if !strings.Contains(tty.String(), "Reading has tlog at 200 MB of memory by now") || !strings.Contains(tty.String(), "[c/s/Q] ") ||
			strings.Contains(errOut.String(), "[c/s/Q]") {
			t.Errorf("%q: on the terminal %q, on standard error %q", answer, tty.String(), errOut.String())
		}
		if stopped := strings.Contains(errOut.String(), "reading was stopped at the memory limit: this is not the whole log"); stopped != (answer == "s\n") {
			t.Errorf("%q: %q", answer, errOut.String())
		}
	}
	// Before reading files, the same.
	folder(t)
	var tty bytes.Buffer
	console = func(io.Reader, io.Writer) (io.Reader, io.Writer, func()) {
		return strings.NewReader("y\n"), &tty, func() {}
	}
	code, out, errOut := runMain("", "summary", "--max-memory", "1M")
	if code != 0 || !strings.Contains(out, "800 requests") || !strings.Contains(tty.String(), "Read anyway? [y/N] ") || strings.Contains(errOut, "Read anyway") {
		t.Errorf("%d, %q, %q", code, tty.String(), errOut)
	}
}

// While patterns looks, after reading: the answers on a terminal, and the end without one.
func TestMemoryWatcherCarriesOn(t *testing.T) {
	oldUsed, oldLift := heapUsed, liftLimit
	defer func() { heapUsed, liftLimit = oldUsed, oldLift }()
	used := int64(460 << 20)
	heapUsed = func() int64 { return used }
	lifted := 0
	liftLimit = func() { lifted++ }
	limit := memory.Limit{Bytes: 450 << 20, Available: 900 << 20}
	const text = "Looking for patterns has tlog at 460 MB of memory by now, more than the limit of 450 MB (900 MB available)."
	for answer, want := range map[string]bool{"c\n": true, "q\n": false, "\n": false, "": false, "s\n": false} {
		var tty bytes.Buffer
		lifted = 0
		w := &watcher{limit: limit, looked: true, in: bufio.NewReader(strings.NewReader(answer)), out: &tty}
		if got := w.carryOn(); got != want || w.free != want || w.quit == want || (lifted == 1) != want {
			t.Errorf("%q: %v, free %v, quit %v", answer, got, w.free, w.quit)
		}
		if tty.String() != "tlog: "+text+"\nRead less with -f since:24h, or raise the limit with --max-memory 2G (0 for none) or "+
			"TLOG_MAX_MEMORY.\nc continue without a limit, q quit [c/Q] " {
			t.Errorf("%q: %q", answer, tty.String())
		}
		// It's asked once: after yes it goes on, after no it stops.
		if got := w.carryOn(); got != want || strings.Count(tty.String(), "[c/Q]") != 1 {
			t.Errorf("%q, again: %v", answer, got)
		}
	}
	// Without a terminal it stops, with what to do; under the limit, and once it was agreed, it goes on.
	w := &watcher{limit: limit, looked: true}
	if w.carryOn() || w.failed != text+" Read less with -f since:24h, or raise the limit with --max-memory 2G (0 for none) or TLOG_MAX_MEMORY." {
		t.Errorf("without a terminal: %q", w.failed)
	}
	used = 400 << 20
	if !(&watcher{limit: limit, looked: true}).carryOn() || !(&watcher{limit: limit, free: true}).carryOn() {
		t.Error("stopped under the limit, or after a yes")
	}
}
