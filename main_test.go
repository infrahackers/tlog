package main

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/infrahackers/tlog/internal/logs"
	"github.com/infrahackers/tlog/internal/sample"
)

func folder(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := sample.Write(dir, 400, 2, time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC), 1); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TLOG_LOGS", dir)
	t.Setenv("TLOG_HOME", sample.Home)
	return dir
}

func runMain(stdin string, args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(args, strings.NewReader(stdin), &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestList(t *testing.T) {
	folder(t)
	code, out, errOut := runMain("", "list", "-f", "route:none")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if code != 0 || len(lines) < 10 || !strings.Contains(lines[0], sample.NoRouteHost+"/") {
		t.Fatalf("%d %q", code, out)
	}
	if !strings.Contains(errOut, "skipped 3 lines") {
		t.Errorf("%q", errOut)
	}
}

func TestSummary(t *testing.T) {
	folder(t)
	_, out, _ := runMain("", "summary")
	for _, want := range []string{"800 requests", "scanner?", "home", "Paths with most 4xx"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	_, out, _ = runMain("", "summary", "--filter=status:599")
	if !strings.Contains(out, "No requests.") {
		t.Error(out)
	}
}

func TestTop(t *testing.T) {
	folder(t)
	code, out, _ := runMain("", "top", "network", "-f", "status:4xx")
	first := strings.Split(out, "\n")[1]
	if code != 0 || !(strings.HasSuffix(first, "/24") || strings.HasSuffix(first, "/48")) {
		t.Errorf("%d %q", code, first)
	}
	if _, out, _ = runMain("", "top", "route"); !strings.Contains(out, "(no route)") {
		t.Error(out)
	}
	if code, _, errOut := runMain("", "top", "country"); code != 2 || !strings.Contains(errOut, "top needs a field") {
		t.Error(errOut)
	}
}

func TestFilesAndStdin(t *testing.T) {
	dir := folder(t)
	today := filepath.Join(dir, "access.log")
	_, all, _ := runMain("", "list", today)
	if n := strings.Count(all, "\n"); n != 400 {
		t.Errorf("one file: %d", n)
	}
	gz, _ := filepath.Glob(filepath.Join(dir, "*.gz"))
	yesterday, _ := filepath.Glob(filepath.Join(dir, "access.log-2*[0-9]"))
	_, both, _ := runMain("", "list", today, yesterday[0])
	if n := strings.Count(both, "\n"); n != 800 || len(gz) != 0 {
		t.Errorf("two files: %d", n)
	}
	data, _ := os.ReadFile(today)
	_, piped, _ := runMain(string(data), "list", "-")
	if piped != all {
		t.Error("standard input differs from the file")
	}
	var zipped bytes.Buffer
	z := gzip.NewWriter(&zipped)
	z.Write(data)
	z.Close()
	os.WriteFile(filepath.Join(dir, "x.gz"), zipped.Bytes(), 0o644)
	if _, out, _ := runMain("", "list", filepath.Join(dir, "x.gz")); out != all {
		t.Error("a gzipped file differs")
	}
	if code, _, errOut := runMain("", "list", "-", "-"); code != 2 || !strings.Contains(errOut, "once") {
		t.Error(errOut)
	}
}

func TestErrors(t *testing.T) {
	folder(t)
	cases := map[string][]string{
		"is not a status":     {"list", "-f", "status:abc"},
		"no such file":        {"list", "/nonexistent/access.log"},
		"unknown option":      {"--bogus"},
		"needs a value":       {"list", "-f"},
		"home addresses":      {"list", "--home", "nonsense"},
		"no home addresses":   {"list", "--home", "", "-f", "client:home"},
		"no access.log files": {"list", os.TempDir()},
	}
	for want, args := range cases {
		code, _, errOut := runMain("", args...)
		if code != 2 || !strings.Contains(errOut, want) {
			t.Errorf("%v: %d %q", args, code, errOut)
		}
	}
	t.Setenv("TLOG_LOGS", "/nonexistent")
	if code, _, errOut := runMain("", "list"); code != 2 || !strings.Contains(errOut, "TLOG_LOGS") {
		t.Errorf("%d %q", code, errOut)
	}
}

func TestHelpAndVersion(t *testing.T) {
	if _, out, _ := runMain("", "help"); !strings.Contains(out, "tlog top FIELD") {
		t.Error(out)
	}
	if _, out, _ := runMain("", "help", "filter"); !strings.Contains(out, "status:4xx") {
		t.Error(out)
	}
	if _, out, _ := runMain("", "--version"); out != "tlog dev\n" {
		t.Error(out)
	}
}

func TestNginx(t *testing.T) {
	dir := t.TempDir()
	if err := sample.WriteNginx(dir, 400, 2, time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC), 1); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runMain("", "summary", "--home", sample.Home, dir)
	if code != 0 || !strings.Contains(out, "800 requests") || strings.Contains(out, "no route") ||
		!strings.Contains(out, "scanner?") || errOut != "" {
		t.Errorf("%d %q %q", code, out, errOut)
	}
	if _, out, _ := runMain("", "top", "route", dir); !strings.Contains(out, "- (nginx)") {
		t.Error(out)
	}
	if _, out, _ := runMain("", "list", "-f", "route:none", dir); out != "" {
		t.Errorf("nginx requests have no route to miss: %q", out)
	}
}

func TestDefaultNginx(t *testing.T) {
	dir := t.TempDir()
	if err := sample.WriteNginx(dir, 100, 3, time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC), 1); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"access.log", "access.log.1", "access.log.2.gz"} {
		os.Rename(filepath.Join(dir, name), filepath.Join(dir, strings.Replace(name, "access.log", "combined.json", 1)))
	}
	saved := logs.Defaults
	t.Cleanup(func() { logs.Defaults = saved })
	logs.Defaults = []string{filepath.Join(dir, "no-traefik"), filepath.Join(dir, "combined.json")}
	t.Setenv("TLOG_LOGS", "")
	if code, out, errOut := runMain("", "summary"); code != 0 || !strings.Contains(out, "300 requests") {
		t.Errorf("%d %q %q", code, out, errOut)
	}
	logs.Defaults = []string{filepath.Join(dir, "nothing")}
	if code, _, errOut := runMain("", "list"); code != 2 || !strings.Contains(errOut, "no log in") {
		t.Errorf("%d %q", code, errOut)
	}
}

// An option's value can be given with =, for the short form too.
func TestOptionWithEquals(t *testing.T) {
	dir := folder(t)
	_, want, _ := runMain("", "list", "-f", "status:502", dir)
	for _, args := range [][]string{{"list", "-f=status:502", dir}, {"list", "--filter=status:502", dir}} {
		if code, out, errOut := runMain("", args...); code != 0 || out != want || out == "" {
			t.Errorf("%v: %d %q", args, code, errOut)
		}
	}
}

// Lines that can't be a request's (a time centuries off, a line without an end) are skipped, and the summary
// keeps its shape.
func TestOddLines(t *testing.T) {
	dir := t.TempDir()
	day := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	text := sample.Line(day, "192.0.2.1", "www.example.org", "site-1", "GET", "/", 200, "x", "", nil) + "\n" +
		`{"StartUTC":"1700-01-01T00:00:00Z","ClientHost":"192.0.2.1","DownstreamStatus":200}` + "\n" +
		`{"StartUTC":"9999-12-31T23:59:59Z","ClientHost":"192.0.2.1","DownstreamStatus":200}` + "\n" +
		sample.Line(day.AddDate(-20, 0, 0), "192.0.2.1", "www.example.org", "site-1", "GET", "/", 200, "x", "", nil) + "\n" +
		`{"StartUTC":"2026-12-22T10:00:01Z","RequestPath":"/` + strings.Repeat("a", 2*logs.MaxLine)
	os.WriteFile(filepath.Join(dir, "access.log"), []byte(text), 0o644)
	code, out, errOut := runMain("", "summary", dir)
	if code != 0 || !strings.HasPrefix(out, "2 requests, ") || !strings.Contains(errOut, "skipped 3 lines") {
		t.Fatalf("%d %q\n%s", code, errOut, out)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "per ") && (!strings.HasPrefix(line, "per 77 days: ") || len([]rune(line)) > 140) {
			t.Errorf("the timeline: %d wide, %.40s", len([]rune(line)), line)
		}
	}
}

// A file of a folder that can't be read is told about; the others are read.
func TestNotes(t *testing.T) {
	dir := folder(t)
	os.WriteFile(filepath.Join(dir, "access.log-20200101.gz"), []byte("not gzip"), 0o644)
	code, out, errOut := runMain("", "summary", dir)
	if code != 0 || !strings.Contains(errOut, "access.log-20200101.gz") || !strings.Contains(out, " requests, ") {
		t.Errorf("%d %q", code, errOut)
	}
}

// With since: and until:, list, summary and top read only those times, and print what they'd print of everything.
func TestTimesWhileReading(t *testing.T) {
	dir := folder(t)
	_, everything, _ := runMain("", "list", dir)
	lines := strings.Split(strings.TrimSpace(everything), "\n")
	from, to := lines[len(lines)/3][:19], lines[2*len(lines)/3][:19]
	var want []string
	for _, line := range lines {
		if line[:19] >= from && line[:19] < to {
			want = append(want, line)
		}
	}
	since, until := "since:"+strings.Replace(from, " ", "T", 1), "until:"+strings.Replace(to, " ", "T", 1)
	code, out, stderr := runMain("", "list", "-f", since+" "+until, dir)
	if code != 0 || out != strings.Join(want, "\n")+"\n" || len(want) == 0 {
		t.Errorf("%d: %d lines of %d\n%s", code, strings.Count(out, "\n"), len(want), stderr)
	}
	if _, out, _ := runMain("", "summary", "-f", since+" status:4xx", dir); !strings.HasPrefix(out, countOf(lines, from)) {
		t.Errorf("summary: %s", strings.SplitN(out, "\n", 2)[0])
	}
}

// countOf counts the lines with a 4xx from a time on.
func countOf(lines []string, from string) string {
	n := 0
	for _, line := range lines {
		if fields := strings.Fields(line); line[:19] >= from && len(fields) > 3 && strings.HasPrefix(fields[3], "4") {
			n++
		}
	}
	return fmt.Sprint(n, " requests")
}
