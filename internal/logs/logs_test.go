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
	t.Parallel()
	r := parse(line)
	if r == nil {
		t.Fatal("not parsed")
	}
	want := time.Date(2026, 12, 23, 11, 23, 35, 123456789, time.UTC).UnixNano()
	if r.Time != want || r.Client != "203.0.113.7" || r.Status != 404 || r.Router != "site-1" ||
		r.Duration != 1203001 || r.Duration.Microseconds() != 1203 || r.Agent != "curl/8.0" { // 1203456 ns: see Took
		t.Errorf("got %+v", r)
	}
	noRoute := parse(strings.Replace(line, `"RouterName":"site-1@file",`, "", 1))
	if noRoute.Router != "" || noRoute.Referrer != "" {
		t.Errorf("no route: %+v", noRoute)
	}
	for _, bad := range []string{"", "   ", sample.OldLine, "[1,2]", "{not json", `{"ClientHost":"x"}`,
		`{"StartUTC":"yesterday"}`, `{"StartUTC":"2026-12-23T11:23:35Z","DownstreamStatus":"x"}`} {
		if parse(bad) != nil {
			t.Errorf("parsed %q", bad)
		}
	}
}

func TestFolder(t *testing.T) {
	t.Parallel()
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
	log, err := Read(inputs, nil, Options{})
	if err != nil {
		t.Fatal(err)
	}
	return log
}

func TestReadAndRaw(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := sample.Write(dir, 50, 3, time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC), 1); err != nil {
		t.Fatal(err)
	}
	log := readFolder(t, dir)
	if log.Len() != 150 || log.Skipped != 3 || !sorted(log) {
		t.Fatalf("%d requests, %d skipped, sorted %v", log.Len(), log.Skipped, sorted(log))
	}
	for _, r := range []*Request{log.At(0), log.At(75), log.At(149)} {
		data := log.Raw(r)
		if data == nil || data["ClientHost"] != log.Text(r.Client) || data["RequestPath"] != log.Text(r.Path) ||
			data["RequestProtocol"] != "HTTP/2.0" {
			t.Errorf("raw of %+v: %v", r, data)
		}
	}
	if !log.Followable() {
		t.Error("access.log and yesterday's file can grow")
	}
	os.Remove(filepath.Join(dir, "access.log"))
	if log.Raw(log.At(149)) != nil {
		t.Error("a line that's gone should give nil")
	}
}

func TestStdin(t *testing.T) {
	t.Parallel()
	text := sample.OldLine + "\n" + line + "\n" + strings.Replace(line, "11:23:35", "11:23:30", 1)
	log, err := Read([]Input{{Path: "-"}}, strings.NewReader(text), Options{KeepInput: true})
	if err != nil || log.Len() != 2 || log.Skipped != 1 || log.Followable() {
		t.Fatalf("%v %+v", err, log)
	}
	if data := log.Raw(log.At(1)); data == nil || data["RequestPath"] != "/.env" {
		t.Errorf("raw: %v", data)
	}
	if data := log.Raw(log.At(0)); data == nil || !strings.HasPrefix(data["StartUTC"].(string), "2026-12-23T11:23:30") {
		t.Errorf("raw of a last line without newline: %v", data)
	}
	// Without KeepInput, standard input isn't kept: the requests are there, their lines aren't.
	log, err = Read([]Input{{Path: "-"}}, strings.NewReader(text), Options{})
	if err != nil || log.Len() != 2 || log.Inputs[0].stdin != nil || log.Raw(log.At(1)) != nil {
		t.Errorf("%v: %d requests, kept %v", err, log.Len(), log.Inputs[0].stdin != nil)
	}
}

func TestUnreadableBytes(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	f, _ := os.Create(filepath.Join(dir, "access.log-20261222.gz"))
	z := gzip.NewWriter(f)
	z.Write([]byte(strings.Replace(line, "curl", "c\xffurl", 1) + "\n"))
	z.Close()
	f.Close()
	log := readFolder(t, dir)
	if log.Len() != 1 || !strings.Contains(log.Text(log.At(0).Agent), "\ufffd") {
		t.Errorf("%+v", records(log))
	}
}

func TestFollow(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	os.WriteFile(path, []byte(line+"\n"+line[:40]), 0o644) // a line still being written
	log := readFolder(t, dir)
	if log.Len() != 1 {
		t.Fatalf("%d requests", log.Len())
	}
	if added, err := follow(log); err != nil || added != 0 {
		t.Fatalf("%v %v", added, err)
	}
	later := strings.Replace(line, "11:23:35", "11:23:40", 1)
	earlier := strings.Replace(line, "11:23:35", "11:23:30", 1)
	appendTo(t, path, line[40:]+"\nnot json\n"+later+"\n"+earlier)
	var from, before int
	err := log.Follow(func(f, b int) { from, before = f, b })
	if err != nil || log.Len() != 4 || log.Skipped != 1 { // "earlier" is whole, but for its newline
		t.Fatalf("%d requests, %v, %d skipped", log.Len(), err, log.Skipped)
	}
	// "earlier" started before the request that was there, which moved up for it.
	if from != 0 || before != 1 || !log.Added(log.At(0)) || log.Added(log.At(1)) || !log.Added(log.At(2)) || log.Version() != 1 {
		t.Errorf("changed from %d, %d before; added: %v %v %v", from, before, log.Added(log.At(0)), log.Added(log.At(1)),
			log.Added(log.At(2)))
	}
	appendTo(t, path, "\n"+later[:50])
	if added, _ := follow(log); added != 0 || !sorted(log) || log.Len() != 4 || log.Skipped != 1 {
		t.Fatalf("%d added, %d requests, sorted %v, %d skipped", added, log.Len(), sorted(log), log.Skipped)
	}
	appendTo(t, path, later[50:]+"\n")
	if added, _ := follow(log); added != 1 || !sorted(log) || log.Len() != 5 {
		t.Fatalf("%d added, %d requests, sorted %v", added, log.Len(), sorted(log))
	}
	if data := log.Raw(log.At(0)); !strings.HasPrefix(data["StartUTC"].(string), "2026-12-23T11:23:30") {
		t.Errorf("raw: %v", data)
	}
	os.Rename(path, filepath.Join(dir, "access.log-20261223")) // rotated
	os.WriteFile(path, []byte(line+"\n"), 0o644)
	if _, err := follow(log); err != ErrRotated {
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

// An nginx line in JSON, with made-up addresses and hosts.
const nginxLine = `{"time":"2026-12-23T00:29:55+01:00","srcip":"2001:db8::c01","proxy_srcip":"::ffff:10.0.0.8",` +
	`"xff":"2001:db8::c01, 192.0.2.250","host":"www.example.org","method":"POST","uri":"/index.php","args":"a=1",` +
	`"status":"200","limit_req_status":"PASSED","bytes":"1003","request_time":"0.219",` +
	`"referer":"https://www.example.org/my/signin","user_agent":"Mozilla/5.0 (X11; Linux x86_64)"}`

func TestParseNginx(t *testing.T) {
	t.Parallel()
	r := parse(nginxLine)
	if r == nil {
		t.Fatal("not parsed")
	}
	want := time.Date(2026, 12, 22, 23, 29, 55, 0, time.UTC).UnixNano()
	if r.Time != want || r.Client != "2001:db8::c01" || r.Status != 200 || r.Method != "POST" ||
		r.Host != "www.example.org" || r.Path != "/index.php?a=1" ||
		r.Duration != 219*time.Millisecond || r.Referrer != "https://www.example.org/my/signin" ||
		r.Agent != "Mozilla/5.0 (X11; Linux x86_64)" || r.Kind != Nginx || r.Router != "" || r.NoRoute() {
		t.Errorf("got %+v", r)
	}
	numbers := strings.NewReplacer(`"status":"200"`, `"status":404`, `"bytes":"1003"`, `"bytes":0`,
		`"request_time":"0.219"`, `"request_time":1.5`).Replace(nginxLine)
	if r := parse(numbers); r == nil || r.Status != 404 || r.Duration != 1500*time.Millisecond {
		t.Errorf("numbers: %+v", r)
	}
	for _, bad := range []string{
		strings.Replace(nginxLine, `"status":"200"`, `"status":"-"`, 1),
		strings.Replace(nginxLine, `"time":"2026-12-23T00:29:55+01:00"`, `"time":"23/Dec/2026:00:29:55 +0100"`, 1),
		`{"time":"2026-12-23T00:29:55+01:00","msg":"not a request"}`,
	} {
		if parse(bad) != nil {
			t.Errorf("parsed %q", bad)
		}
	}
	traefik := parse(strings.Replace(line, `"RouterName":"site-1@file",`, "", 1))
	if !traefik.NoRoute() {
		t.Error("a Traefik request without a router has no route")
	}
}

func TestNginxFolder(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := sample.WriteNginx(dir, 40, 4, time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC), 1); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "error.log"), []byte("not this\n"), 0o644)
	files, _ := Folder(dir)
	var names []string
	for _, f := range files {
		names = append(names, filepath.Base(f))
	}
	if want := []string{"access.log.3.gz", "access.log.2.gz", "access.log.1", "access.log"}; !slices.Equal(names, want) {
		t.Errorf("order: %v", names)
	}
	log := readFolder(t, dir)
	if log.Len() != 160 || log.Skipped != 0 || log.Routes || !sorted(log) {
		t.Fatalf("%d requests, %d skipped, routes %v", log.Len(), log.Skipped, log.Routes)
	}
	if data := log.Raw(log.At(0)); data == nil || data["limit_req_status"] == nil {
		t.Errorf("raw: %v", data)
	}
}

func TestRotated(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, name := range []string{"combined.json", "combined.json.1", "combined.json.2.gz", "combined.json.10.gz",
		"combined.json-20261220.gz", "access.log", "combined.json.bak", "other.json.1"} {
		os.WriteFile(filepath.Join(dir, name), nil, 0o644)
	}
	files, err := Rotated(filepath.Join(dir, "combined.json"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range files {
		names = append(names, filepath.Base(f))
	}
	want := []string{"combined.json.10.gz", "combined.json.2.gz", "combined.json.1", "combined.json-20261220.gz", "combined.json"}
	if !slices.Equal(names, want) {
		t.Errorf("got %v", names)
	}
}

func TestDefault(t *testing.T) {
	dir := t.TempDir()
	traefik, nginx := filepath.Join(dir, "traefik"), filepath.Join(dir, "nginx", "combined.json")
	saved := Defaults
	t.Cleanup(func() { Defaults = saved })
	Defaults = []string{traefik, nginx}
	t.Setenv("TLOG_LOGS", "")

	if _, err := Default(); err == nil || !strings.Contains(err.Error(), "TLOG_LOGS") {
		t.Errorf("nothing there: %v", err)
	}
	os.MkdirAll(filepath.Dir(nginx), 0o755)
	os.WriteFile(nginx, []byte(nginxLine+"\n"), 0o644)
	os.WriteFile(nginx+".1", []byte(nginxLine+"\n"), 0o644)
	os.WriteFile(filepath.Join(filepath.Dir(nginx), "access.log"), []byte("not this\n"), 0o644)
	if path, _ := Default(); path != nginx {
		t.Errorf("nginx: %s", path)
	}
	inputs, err := DefaultInputs(nginx)
	if err != nil || len(inputs) != 2 || inputs[1].Path != nginx {
		t.Errorf("nginx inputs: %v %v", inputs, err)
	}
	os.MkdirAll(traefik, 0o755)
	if path, _ := Default(); path != traefik {
		t.Errorf("Traefik comes first: %s", path)
	}
	t.Setenv("TLOG_LOGS", nginx)
	if path, _ := Default(); path != nginx {
		t.Errorf("TLOG_LOGS: %s", path)
	}
}

// With a country database, each different client is asked about once, also while following.
func TestCountries(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	other := strings.Replace(line, `"ClientHost":"`, `"ClientHost":"198.51.100.77","was":"`, 1)
	os.WriteFile(path, []byte(line+"\n"+other+"\n"+line+"\n"), 0o644)
	inputs, _ := Inputs([]string{dir})
	asked := map[string]int{}
	country := func(client string) string {
		asked[client]++
		if strings.HasPrefix(client, "198.51.100.") {
			return "NL"
		}
		return ""
	}
	log, err := Read(inputs, nil, Options{Country: country})
	if err != nil || log.Len() != 3 || !log.Countries() {
		t.Fatalf("%v, %d requests", err, log.Len())
	}
	codes := func() (out []string) {
		for i := range log.Len() {
			r := log.At(i)
			if log.Text(log.ID(r, Country)) != log.Record(r).Country || log.ID(r, Client) != r.Client {
				t.Errorf("request %d: %q and %q", i, log.Text(log.ID(r, Country)), log.Record(r).Country)
			}
			out = append(out, log.Record(r).Client+"="+log.Record(r).Country)
		}
		return out
	}
	first := log.Record(log.At(0)).Client
	if got := codes(); !slices.Equal(got, []string{first + "=", "198.51.100.77=NL", first + "="}) {
		t.Errorf("%v", got)
	}
	appendTo(t, path, strings.Replace(other, "198.51.100.77", "198.51.100.78", 1)+"\n"+other+"\n"+line+"\n")
	if added, err := follow(log); err != nil || added != 3 {
		t.Fatalf("%d added, %v", added, err)
	}
	if got := codes(); len(got) != 6 || got[3] != "198.51.100.78=NL" || got[4] != "198.51.100.77=NL" || got[5] != first+"=" {
		t.Errorf("after following: %v", got)
	}
	if len(asked) != 3 || asked[first] != 1 || asked["198.51.100.77"] != 1 || asked["198.51.100.78"] != 1 {
		t.Errorf("asked: %v", asked)
	}
	if plain := readFolder(t, dir); plain.Countries() || plain.Record(plain.At(1)).Country != "" || plain.Country(plain.At(1)) != 0 {
		t.Error("countries without a database")
	}
}

func TestUnmapped(t *testing.T) {
	for client, want := range map[string]string{
		"::ffff:203.0.113.7": "203.0.113.7", "::FFFF:203.0.113.7": "203.0.113.7", "::ffff:cb00:7107": "203.0.113.7",
		"203.0.113.7": "203.0.113.7", "2001:db8::7": "2001:db8::7", "::ffff:": "::ffff:", "::ffff:nonsense": "::ffff:nonsense",
		"::ffff:0:203.0.113.7": "::ffff:0:203.0.113.7", "": "", "::1": "::1",
	} {
		if got := string(unmapped([]byte(client))); got != want {
			t.Errorf("%q: %q, not %q", client, got, want)
		}
	}
}
