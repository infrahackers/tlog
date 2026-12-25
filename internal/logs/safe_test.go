package logs

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func gzipped(t *testing.T, text string) []byte {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	z.Write([]byte(text))
	z.Close()
	return b.Bytes()
}

// A line longer than MaxLine is skipped without being kept, and the lines around it are read, with the right
// offsets.
func TestLongLine(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	long := `{"StartUTC":"2026-12-23T11:23:36Z","RequestPath":"/` + strings.Repeat("a", 3*MaxLine) + `"}`
	later := strings.Replace(line, "11:23:35", "11:23:40", 1)
	text := line + "\n" + long + "\n" + later + "\n"
	os.WriteFile(filepath.Join(dir, "access.log-20261223.gz"), gzipped(t, text), 0o644)
	os.WriteFile(filepath.Join(dir, "access.log"), []byte(text), 0o644)
	log := readFolder(t, dir)
	if log.Len() != 4 || log.Skipped != 2 {
		t.Fatalf("%d requests, %d skipped", log.Len(), log.Skipped)
	}
	for i := range log.Len() {
		r := log.At(i)
		if data := log.Raw(r); data == nil || data["RequestPath"] != "/.env" {
			t.Errorf("raw of the request at %d of input %d: %v", r.Offset(), r.Source(), data)
		}
	}
	// One that's too long for a line, but not so long that it's never looked at as one.
	long = long[:MaxLine+blockSize/2] + `"}`
	if log, _ := Read([]Input{{Path: "-"}}, strings.NewReader(line+"\n"+long+"\n"+later), Options{KeepInput: true}); log.Len() != 2 ||
		log.Skipped != 1 || log.Raw(log.At(1))["StartUTC"] != "2026-12-23T11:23:40.123456789Z" {
		t.Errorf("%d requests, %d skipped", log.Len(), log.Skipped)
	}
	// As long as MaxLine exactly, newline and all, is still read.
	fits := `{"StartUTC":"2026-12-23T11:23:36Z","RequestHost":"` + strings.Repeat("a", MaxLine) + `"}`
	fits = fits[:MaxLine-3] + `"}` + "\n"
	if log, _ := Read([]Input{{Path: "-"}}, strings.NewReader(fits+line), Options{}); log.Len() != 2 || log.Skipped != 0 {
		t.Errorf("%d requests, %d skipped", log.Len(), log.Skipped)
	}
}

func TestLongTexts(t *testing.T) {
	t.Parallel()
	path := "/" + strings.Repeat("é", MaxText)
	text := strings.Replace(strings.Replace(line, "/.env", path, 1), "curl/8.0", strings.Repeat("a", MaxText), 1)
	r := parse(text)
	if len(r.Path) != MaxText-1+len(Cut) || !strings.HasPrefix(path, strings.TrimSuffix(r.Path, Cut)) || !strings.HasSuffix(r.Path, "é"+Cut) {
		t.Errorf("path of %d bytes, ends in %q", len(r.Path), r.Path[len(r.Path)-8:])
	}
	if r.Agent != strings.Repeat("a", MaxText) {
		t.Errorf("an agent of MaxText was cut to %d", len(r.Agent))
	}
	log, _ := Read([]Input{{Path: "-"}}, strings.NewReader(text), Options{KeepInput: true})
	if data := log.Raw(log.At(0)); data == nil || data["RequestPath"] != path {
		t.Error("the line doesn't give the whole path")
	}
}

// A host and a method are cut too, shorter: no real one comes near, and they name findings.
func TestLongHostAndMethod(t *testing.T) {
	t.Parallel()
	host, method := strings.Repeat("a", 200_000)+".example.org", strings.Repeat("M", 100_000)
	for _, text := range []string{
		strings.Replace(strings.Replace(line, "www.example.org", host, 1), `"GET"`, `"`+method+`"`, 1),
		strings.Replace(strings.Replace(nginxLine, "www.example.org", host, 1), `"POST"`, `"`+method+`"`, 1),
	} {
		r := parse(text)
		if r == nil {
			t.Fatal("not parsed")
		}
		if r.Host != host[:MaxHost]+Cut || r.Method != method[:MaxMethod]+Cut {
			t.Errorf("host of %d bytes, method of %d", len(r.Host), len(r.Method))
		}
	}
	// What's as long as is kept, stays as it is.
	host, method = strings.Repeat("a", MaxHost), strings.Repeat("M", MaxMethod)
	if r := parse(strings.Replace(strings.Replace(line, "www.example.org", host, 1), `"GET"`, `"`+method+`"`, 1)); r.Host != host || r.Method != method {
		t.Errorf("host of %d bytes, method of %d", len(r.Host), len(r.Method))
	}
}

func TestTimesOutOfRange(t *testing.T) {
	t.Parallel()
	for _, when := range []string{"0001-01-01T00:00:00Z", "1700-01-01T00:00:00Z", "1969-12-31T23:59:59Z", "2262-01-01T00:00:00Z",
		"9999-12-31T23:59:59Z"} {
		if parse(`{"StartUTC":"`+when+`","ClientHost":"192.0.2.1"}`) != nil {
			t.Errorf("%s is taken as a request's time", when)
		}
		if parse(`{"time":"`+when+`","srcip":"192.0.2.1","uri":"/","status":"200"}`) != nil {
			t.Errorf("%s is taken as an nginx request's time", when)
		}
	}
}

// A file found in a folder that turns out to be a link isn't followed; one named by the user is.
func TestLinks(t *testing.T) {
	t.Parallel()
	dir, elsewhere := t.TempDir(), filepath.Join(t.TempDir(), "other")
	os.WriteFile(elsewhere, []byte(line+"\n"), 0o644)
	os.Symlink(elsewhere, filepath.Join(dir, "access.log"))
	if files, _ := Folder(dir); len(files) != 0 {
		t.Errorf("a link is listed: %v", files)
	}
	// Swapped for a link after the folder was listed.
	log, err := Read([]Input{{Path: filepath.Join(dir, "access.log"), listed: true}}, nil, Options{})
	if err != nil || log.Len() != 0 || len(log.Notes) != 1 || !strings.Contains(log.Notes[0], "not a regular file") {
		t.Errorf("%v %+v", err, log)
	}
	inputs, _ := Inputs([]string{filepath.Join(dir, "access.log")})
	if log, err := Read(inputs, nil, Options{}); err != nil || log.Len() != 1 || log.Raw(log.At(0)) == nil {
		t.Errorf("a link named by the user: %v", err)
	}
	// A pipe would make a reader wait for ever.
	if in := (Input{Path: dir, listed: true}); true {
		if f, err := in.open(); err == nil {
			f.Close()
			t.Error("a folder was opened as a log file")
		}
	}
}

// A default log that's a link is read, with its rotated copies.
func TestDefaultInputsLink(t *testing.T) {
	t.Parallel()
	dir, real := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(real, "combined.json"), []byte(line+"\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "combined.json.1"), []byte(line+"\n"), 0o644)
	os.Symlink(filepath.Join(real, "combined.json"), filepath.Join(dir, "combined.json"))
	inputs, err := DefaultInputs(filepath.Join(dir, "combined.json"))
	if err != nil || len(inputs) != 2 || !inputs[0].listed || inputs[1].listed || filepath.Base(inputs[1].Path) != "combined.json" {
		t.Fatalf("%v %+v", err, inputs)
	}
	if log, err := Read(inputs, nil, Options{}); err != nil || log.Len() != 2 || len(log.Notes) != 0 {
		t.Errorf("%v %+v", err, log)
	}
}

// A file that's gone when it's read, and a gzipped one that's cut short, leave a note and don't stop the reading.
func TestNotes(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "access.log"), []byte(line+"\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "access.log.1"), []byte(line+"\n"), 0o644)
	whole := gzipped(t, strings.Repeat(line+"\n", 200))
	os.WriteFile(filepath.Join(dir, "access.log.2.gz"), whole[:len(whole)/2], 0o644)
	os.WriteFile(filepath.Join(dir, "access.log.3.gz"), []byte("not gzip"), 0o644)
	inputs, _ := Inputs([]string{dir})
	os.Remove(filepath.Join(dir, "access.log.1"))
	log, err := Read(inputs, nil, Options{})
	if err != nil || len(log.Notes) != 3 || log.Len() < 2 || log.Len() > 200 {
		t.Fatalf("%v, %d requests, notes %q", err, log.Len(), log.Notes)
	}
	// A file the user named has to be there.
	if _, err := Read([]Input{{Path: filepath.Join(dir, "access.log.1")}}, nil, Options{}); err == nil {
		t.Error("a named file that isn't there is no error")
	}
}

// After a rotation the offset points into another file: that line isn't the request's.
func TestRawAfterRotation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	other := strings.Replace(strings.Replace(line, "11:23:35", "11:23:50", 1), "/.env", "/else", 1)
	os.WriteFile(path, []byte(line+"\n"), 0o644)
	log := readFolder(t, dir)
	os.Rename(path, filepath.Join(dir, "access.log-20261223"))
	os.WriteFile(path, []byte(other+"\n"), 0o644)
	if data := log.Raw(log.At(0)); data != nil {
		t.Errorf("another request's line: %v", data["RequestPath"])
	}
}

// A last line without a newline is a request when it's whole.
func TestLastLine(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	later := strings.Replace(line, "11:23:35", "11:23:40", 1)
	os.WriteFile(filepath.Join(dir, "access.log"), []byte(line+"\n"+later), 0o644)
	log := readFolder(t, dir)
	if log.Len() != 2 || log.Skipped != 0 {
		t.Fatalf("%d requests, %d skipped", log.Len(), log.Skipped)
	}
	appendTo(t, filepath.Join(dir, "access.log"), "\n"+strings.Replace(line, "11:23:35", "11:23:45", 1)+"\n")
	var from, before int
	if err := log.Follow(func(f, b int) { from, before = f, b }); err != nil || log.Len() != 3 || log.Skipped != 0 {
		t.Errorf("%d requests, %v, %d skipped", log.Len(), err, log.Skipped)
	}
	if from != 2 || before != 2 || !log.Added(log.At(2)) { // it came after the others, so nothing else changed
		t.Errorf("changed from %d, %d before", from, before)
	}
}

// Standard input is kept in pieces; a line that lies over two of them is found again.
func TestSpool(t *testing.T) {
	t.Parallel()
	s := &spool{}
	filler := strings.Repeat("x", 1000) + "\n"
	offset := int64(0)
	for offset+int64(len(filler)) < spoolPiece-100 {
		s.Write([]byte(filler))
		offset += int64(len(filler))
	}
	s.Write([]byte(filler[:500]))
	s.Write([]byte(filler[500:] + "last"))
	if got := s.line(offset); string(got) != filler[:1000] || len(s.pieces) != 2 {
		t.Errorf("%d bytes in %d pieces", len(got), len(s.pieces))
	}
	if string(s.line(offset+1001)) != "last" || s.line(offset+1005) != nil || s.line(-1) != nil {
		t.Error("the last line, or what's past it")
	}
}
