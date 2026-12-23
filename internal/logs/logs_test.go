package logs

import (
	"compress/gzip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/infrahackers/tlog/internal/sample"
)

const line = `{"ClientHost":"203.0.113.7","DownstreamContentSize":19,"DownstreamStatus":404,"Duration":1203456,` +
	`"RequestHost":"www.example.org","RequestMethod":"GET","RequestPath":"/.env","RouterName":"site-1@file",` +
	`"StartUTC":"2026-12-23T11:23:35.123456789Z","request_User-Agent":"curl/8.0","level":"info"}`

func TestParse(t *testing.T) {
	r := Parse([]byte(line), 2, 40)
	if r == nil {
		t.Fatal("not parsed")
	}
	want := time.Date(2026, 12, 23, 11, 23, 35, 123456789, time.UTC).UnixNano()
	if r.Time != want || r.Client != "203.0.113.7" || r.Status != 404 || r.Router != "site-1" ||
		r.Duration != 1203456 || r.Agent != "curl/8.0" || r.Size != 19 || r.Source != 2 || r.Offset != 40 {
		t.Errorf("got %+v", r)
	}
	noRoute := Parse([]byte(strings.Replace(line, `"RouterName":"site-1@file",`, "", 1)), 0, 0)
	if noRoute.Router != "" || noRoute.Referrer != "" {
		t.Errorf("no route: %+v", noRoute)
	}
	for _, bad := range []string{"", "   ", sample.OldLine, "[1,2]", "{not json", `{"ClientHost":"x"}`,
		`{"StartUTC":"yesterday"}`, `{"StartUTC":"2026-12-23T11:23:35Z","DownstreamStatus":"x"}`} {
		if Parse([]byte(bad), 0, 0) != nil {
			t.Errorf("parsed %q", bad)
		}
	}
}

func TestFolder(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"access.log", "access.log-20261222.gz", "access.log-20261223", "access.log-20261221.gz",
		"traefik.log", "access.log.bak", "access.log-2026"} {
		os.WriteFile(filepath.Join(dir, name), nil, 0o644)
	}
	files, err := Folder(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range files {
		names = append(names, filepath.Base(f))
	}
	want := []string{"access.log-20261221.gz", "access.log-20261222.gz", "access.log-20261223", "access.log"}
	if !slices.Equal(names, want) {
		t.Errorf("got %v", names)
	}
	if _, err := Inputs([]string{t.TempDir()}); err == nil {
		t.Error("an empty folder should be an error")
	}
}

func readFolder(t *testing.T, dir string) *Log {
	t.Helper()
	inputs, err := Inputs([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	log, err := Read(inputs, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return log
}

func sorted(log *Log) bool {
	return slices.IsSortedFunc(log.Requests, func(a, b *Request) int { return compare(a.Time, b.Time) })
}

func TestReadAndRaw(t *testing.T) {
	dir := t.TempDir()
	if err := sample.Write(dir, 50, 3, time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC), 1); err != nil {
		t.Fatal(err)
	}
	log := readFolder(t, dir)
	if len(log.Requests) != 150 || log.Skipped != 3 || !sorted(log) {
		t.Fatalf("%d requests, %d skipped, sorted %v", len(log.Requests), log.Skipped, sorted(log))
	}
	for _, r := range []*Request{log.Requests[0], log.Requests[75], log.Requests[149]} {
		data := log.Raw(r)
		if data == nil || data["ClientHost"] != r.Client || data["RequestPath"] != r.Path || data["RequestProtocol"] != "HTTP/2.0" {
			t.Errorf("raw of %+v: %v", r, data)
		}
	}
	if !log.Followable() {
		t.Error("access.log and yesterday's file can grow")
	}
	os.Remove(filepath.Join(dir, "access.log"))
	if log.Raw(log.Requests[149]) != nil {
		t.Error("a line that's gone should give nil")
	}
}

func TestStdin(t *testing.T) {
	text := sample.OldLine + "\n" + line + "\n" + strings.Replace(line, "11:23:35", "11:23:30", 1)
	log, err := Read([]Input{{Path: "-"}}, strings.NewReader(text), nil)
	if err != nil || len(log.Requests) != 2 || log.Skipped != 1 || log.Followable() {
		t.Fatalf("%v %+v", err, log)
	}
	if data := log.Raw(log.Requests[1]); data == nil || data["RequestPath"] != "/.env" {
		t.Errorf("raw: %v", data)
	}
	if data := log.Raw(log.Requests[0]); data == nil || !strings.HasPrefix(data["StartUTC"].(string), "2026-12-23T11:23:30") {
		t.Errorf("raw of a last line without newline: %v", data)
	}
}

func TestUnreadableBytes(t *testing.T) {
	dir := t.TempDir()
	f, _ := os.Create(filepath.Join(dir, "access.log-20261222.gz"))
	z := gzip.NewWriter(f)
	z.Write([]byte(strings.Replace(line, "curl", "c\xffurl", 1) + "\n"))
	z.Close()
	f.Close()
	log := readFolder(t, dir)
	if len(log.Requests) != 1 || !strings.Contains(log.Requests[0].Agent, "\ufffd") {
		t.Errorf("%+v", log.Requests)
	}
}

func TestFollow(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	os.WriteFile(path, []byte(line+"\n"+line[:40]), 0o644) // a line still being written
	log := readFolder(t, dir)
	if len(log.Requests) != 1 {
		t.Fatalf("%d requests", len(log.Requests))
	}
	if added, err := log.Follow(); err != nil || len(added) != 0 {
		t.Fatalf("%v %v", added, err)
	}
	before := log.Requests
	later := strings.Replace(line, "11:23:35", "11:23:40", 1)
	earlier := strings.Replace(line, "11:23:35", "11:23:30", 1)
	appendTo(t, path, line[40:]+"\nnot json\n"+later+"\n"+earlier)
	added, err := log.Follow()
	if err != nil || len(added) != 2 || log.Skipped != 1 { // "earlier" isn't whole yet
		t.Fatalf("%d added, %v, %d skipped", len(added), err, log.Skipped)
	}
	appendTo(t, path, "\n")
	if added, _ := log.Follow(); len(added) != 1 || !sorted(log) || len(log.Requests) != 4 {
		t.Fatalf("%d added, %d requests, sorted %v", len(added), len(log.Requests), sorted(log))
	}
	if len(before) != 1 {
		t.Error("the list from before changed")
	}
	if data := log.Raw(log.Requests[0]); !strings.HasPrefix(data["StartUTC"].(string), "2026-12-23T11:23:30") {
		t.Errorf("raw: %v", data)
	}
	os.Rename(path, filepath.Join(dir, "access.log-20261223")) // rotated
	os.WriteFile(path, []byte(line+"\n"), 0o644)
	if _, err := log.Follow(); err != ErrRotated {
		t.Errorf("rotation: %v", err)
	}
}

func appendTo(t *testing.T, path, text string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(text)
	f.Close()
}

func TestMerge(t *testing.T) {
	at := func(times ...int64) []*Request {
		var out []*Request
		for _, n := range times {
			out = append(out, &Request{Time: n})
		}
		return out
	}
	got := Merge(at(1, 3, 5, 7), at(2, 5, 8))
	var times []int64
	for _, r := range got {
		times = append(times, r.Time)
	}
	if !slices.Equal(times, []int64{1, 2, 3, 5, 5, 7, 8}) {
		t.Errorf("got %v", times)
	}
}
