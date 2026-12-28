package main

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/infrahackers/tlog/internal/geo"
	"github.com/infrahackers/tlog/internal/logs"
	"github.com/infrahackers/tlog/internal/memory"
	"github.com/infrahackers/tlog/internal/mmdb/mmdbtest"
	"github.com/infrahackers/tlog/internal/patterns"
	"github.com/infrahackers/tlog/internal/sample"
)

// The tests don't depend on a country or ASN database that the machine they run on may have, or on a cache.
func TestMain(m *testing.M) {
	geo.DefaultPath, geo.ASNPath = "", ""
	os.Unsetenv("TLOG_GEOIP")
	os.Unsetenv("TLOG_ASN")
	os.Unsetenv("TLOG_MAX_MEMORY")
	// Never the user's own cache: the tests that are about it have one of their own.
	os.Setenv("TLOG_CACHE", "off")
	os.Unsetenv("TLOG_CACHE_SIZE")
	applyLimit = func(memory.Limit) {} // the limit of a test isn't one for the tests themselves
	liftLimit = func() {}
	setGC = func(percent int) int { gcSet = append(gcSet, percent); return 100 }
	console = nobody // not the terminal that the tests are run from
	os.Exit(m.Run())
}

// gcSet is what the commands set the garbage collector's percentage to.
var gcSet []int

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

// demoText is the demo log, made once: making it takes a while.
var demoText = sync.OnceValue(func() []byte {
	return []byte(strings.Join(patterns.Demo(time.Date(2026, 12, 23, 12, 17, 0, 0, time.UTC), 1), "\n") + "\n")
})

// demoFolder is a folder with the demo log.
func demoFolder(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "access.log"), demoText(), 0o644); err != nil {
		t.Fatal(err)
	}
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
	if !strings.Contains(errOut, "tlog: skipped 3 lines") {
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
	// The home address written as IPv6 is the same address.
	_, mapped, _ := runMain("", "summary", "--home", "::ffff:"+sample.Home)
	if mapped != out {
		t.Errorf("with --home ::ffff:%s:\n%s", sample.Home, mapped)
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
	if code, _, errOut := runMain("", "top", "county"); code != 2 || !strings.Contains(errOut, "top needs a field") {
		t.Error(errOut)
	}
	// Wider networks: the width is in the field, and in the title of its column. The plain field is as it was.
	_, narrow, _ := runMain("", "top", "network")
	if _, same, _ := runMain("", "top", "network/24"); strings.Replace(same, "network/24", "network", 1) != narrow {
		t.Errorf("network/24 isn't network:\n%s", same)
	}
	code, out, _ = runMain("", "top", "network/16")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if code != 0 || !strings.HasSuffix(lines[0], "  network/16") || len(lines) < 4 {
		t.Errorf("%d\n%s", code, out)
	}
	for _, line := range lines[1:] {
		if !strings.HasSuffix(line, ".0.0/16") && !strings.HasSuffix(line, "/32") {
			t.Errorf("not a /16 or a /32: %q", line)
		}
	}
	if code, out, _ = runMain("", "top", "network/8,48"); code != 0 || !strings.Contains(out, ".0.0.0/8\n") || !strings.Contains(out, "/48\n") ||
		strings.Contains(out, "/32\n") {
		t.Errorf("%d\n%s", code, out)
	}
	for _, field := range []string{"network/17", "network/16,41", "network/", "host/16"} {
		if code, _, errOut := runMain("", "top", field); code != 2 || !strings.Contains(errOut, "network/16,40") {
			t.Errorf("%s: %d %s", field, code, errOut)
		}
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
		"no home addresses":   {"list", "--home", "-private", "-f", "client:home"},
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

// Only the route of an nginx log is "- (nginx)": an agent that happens to be the same text is printed as it is.
func TestNginxMarkOnlyForRoutes(t *testing.T) {
	line := sample.Line(time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC), "192.0.2.7", "shop.example.org", "shop-1", "GET",
		"/", 200, "\x00nginx", "", nil)
	code, out, _ := runMain(line+"\n", "top", "agent", "-")
	if code != 0 || strings.Contains(out, "- (nginx)") || !strings.Contains(out, `\x00nginx`) {
		t.Errorf("%d\n%s", code, out)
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
	if code != 0 || !strings.HasPrefix(out, "2 requests, ") || !strings.Contains(errOut, "tlog: skipped 3 lines") {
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

// database writes a country database for the made-up clients: most in NL, the scanners in DE.
func database(t *testing.T, meta map[string]any) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "country.mmdb")
	err := os.WriteFile(path, mmdbtest.File{Metadata: meta, Records: map[string]any{
		"192.0.2.0/24": mmdbtest.Country("NL", "Netherlands"), "203.0.113.0/24": mmdbtest.Country("DE", ""),
		"2001:db8::/32": mmdbtest.Country("FR", "France"),
	}}.Bytes(), 0o644)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCountries(t *testing.T) {
	folder(t)
	dbip := database(t, map[string]any{"database_type": "DBIP-Country-Lite"})
	_, plain, _ := runMain("", "list")
	code, all, errOut := runMain("", "list", "--geoip", dbip)
	if code != 0 || all != plain || errOut != strings.ReplaceAll(errOut, "country", "") {
		t.Errorf("list with a database: %d %q", code, errOut)
	}
	code, out, _ := runMain("", "list", "--geoip="+dbip, "-f", "country:de")
	if code != 0 || out == "" {
		t.Fatalf("%d %q", code, out)
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if !strings.Contains(line, " 203.0.113.") {
			t.Fatalf("not in DE: %s", line)
		}
	}
	_, none, _ := runMain("", "list", "--geoip", dbip, "-f", "country:none")
	_, rest, _ := runMain("", "list", "--geoip", dbip, "-f", "-country:none")
	for _, line := range strings.Split(strings.TrimSpace(none), "\n") {
		if client := strings.Fields(line)[2]; strings.HasPrefix(client, "192.0.2.") || strings.HasPrefix(client, "203.0.113.") {
			t.Fatalf("%s has a country", client)
		}
	}
	if !strings.Contains(none, " "+sample.Home+" ") ||
		strings.Count(none, "\n")+strings.Count(rest, "\n") != strings.Count(all, "\n") || strings.Count(none, "\n") == 0 {
		t.Errorf("none: %d, the rest: %d, all: %d", strings.Count(none, "\n"), strings.Count(rest, "\n"), strings.Count(all, "\n"))
	}

	// The environment, which an option goes before; an empty TLOG_GEOIP is as none.
	t.Setenv("TLOG_GEOIP", dbip)
	code, out, _ = runMain("", "top", "country")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if code != 0 || len(lines) != 6 || !strings.HasSuffix(lines[1], "NL  Netherlands") || !strings.Contains(out, "\nIP Geolocation by DB-IP\n") ||
		!strings.Contains(out, "  none\n") || !strings.Contains(out, "  DE\n") {
		t.Errorf("top country: %d\n%s", code, out)
	}
	_, out, _ = runMain("", "summary")
	if !strings.Contains(out, "\nCountries\n") || !strings.Contains(out, "  NL  Netherlands\n") || !strings.Contains(out, "  none\n") ||
		!strings.HasSuffix(out, "\nIP Geolocation by DB-IP\n") {
		t.Errorf("summary:\n%s", out)
	}
	if _, out, _ = runMain("", "top", "client"); strings.Contains(out, "DB-IP") {
		t.Errorf("a credit without countries:\n%s", out)
	}
	other := database(t, map[string]any{"build_epoch": uint64(time.Now().Add(-70 * 24 * time.Hour).Unix())})
	code, out, errOut = runMain("", "top", "country", "--geoip", other)
	if code != 0 || !strings.Contains(out, "\ncountries: A database for the tests\n") || strings.Contains(out, "DB-IP") ||
		!strings.Contains(errOut, "70 days old") {
		t.Errorf("another database: %d %q\n%s", code, errOut, out)
	}
	t.Setenv("TLOG_GEOIP", "")
	_, without, _ := runMain("", "summary")
	if code, _, errOut := runMain("", "top", "country"); code != 2 || !strings.Contains(errOut, "needs a country database") ||
		strings.Contains(without, "Countries") {
		t.Errorf("an empty TLOG_GEOIP: %d %q", code, errOut)
	}
	if code, _, errOut := runMain("", "list", "-f", "-country:NL"); code != 2 || !strings.Contains(errOut, "--geoip FILE or TLOG_GEOIP") {
		t.Errorf("country: without a database: %d %q", code, errOut)
	}
	// The default place, when there's a database there; one that can't be read there doesn't stop tlog.
	geo.DefaultPath = dbip
	defer func() { geo.DefaultPath = "" }()
	if code, out, _ := runMain("", "top", "country"); code != 0 || !strings.Contains(out, "NL  Netherlands") {
		t.Errorf("the default place: %d\n%s", code, out)
	}
	os.WriteFile(dbip, []byte("no database"), 0o644)
	if code, out, errOut := runMain("", "summary"); code != 0 || !strings.Contains(errOut, "no countries") || out != without {
		t.Errorf("a bad database at the default place: %d %q", code, errOut)
	}

	// What's named has to be a database, in a regular file.
	link := filepath.Join(t.TempDir(), "link.mmdb")
	os.Symlink(other, link)
	for want, args := range map[string][]string{
		"not an MMDB file": {"summary", "--geoip", dbip},
		"a link":           {"summary", "--geoip", link},
		"no such file":     {"list", "--geoip", "/nonexistent/country.mmdb"},
		"needs a file":     {"list", "--geoip="},
		"is not a country": {"list", "--geoip", other, "-f", "country:Netherlands"},
	} {
		if code, _, errOut := runMain("", args...); code != 2 || !strings.Contains(errOut, want) {
			t.Errorf("%v: %d %q", args, code, errOut)
		}
	}
}

// asnDatabase writes an ASN database for the made-up clients, with the documentation's numbers: most in
// AS64496, the scanners in AS64497.
func asnDatabase(t *testing.T, meta map[string]any) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "asn.mmdb")
	err := os.WriteFile(path, mmdbtest.File{Metadata: meta, Records: map[string]any{
		"192.0.2.0/24": mmdbtest.ASN(64496, "Example Networks"), "203.0.113.0/24": mmdbtest.ASN(64497, ""),
		"2001:db8::/32": mmdbtest.ASN(64498, "Example IPv6 Networks"),
	}}.Bytes(), 0o644)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func TestProviders(t *testing.T) {
	folder(t)
	dbip := asnDatabase(t, map[string]any{"database_type": "DBIP-ASN-Lite (compat=GeoLite2-ASN)"})
	_, plain, _ := runMain("", "list")
	code, all, errOut := runMain("", "list", "--asn", dbip)
	if code != 0 || all != plain || strings.Contains(errOut, "ASN") {
		t.Errorf("list with a database: %d %q", code, errOut)
	}
	code, out, _ := runMain("", "list", "--asn="+dbip, "-f", "asn:as64497")
	if code != 0 || out == "" {
		t.Fatalf("%d %q", code, out)
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if !strings.Contains(line, " 203.0.113.") {
			t.Fatalf("not in AS64497: %s", line)
		}
	}
	_, named, _ := runMain("", "list", "--asn", dbip, "-f", `asn:"example networks"`)
	_, rest, _ := runMain("", "list", "--asn", dbip, "-f", `-asn:"Example Networks"`)
	if strings.Count(named, "\n") == 0 || strings.Count(named, "\n")+strings.Count(rest, "\n") != strings.Count(all, "\n") {
		t.Errorf("by name: %d, the rest: %d, all: %d", strings.Count(named, "\n"), strings.Count(rest, "\n"), strings.Count(all, "\n"))
	}

	// The environment; the credit under top asn, and once with both of DB-IP's databases.
	t.Setenv("TLOG_ASN", dbip)
	code, out, _ = runMain("", "top", "asn")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if code != 0 || len(lines) != 6 || !strings.HasSuffix(lines[0], "  asn") || !strings.HasSuffix(lines[1], "  AS64496 Example Networks") ||
		!strings.Contains(out, "  AS64497\n") || !strings.Contains(out, "  none\n") || !strings.HasSuffix(out, "\nIP Geolocation by DB-IP\n") {
		t.Errorf("top asn: %d\n%s", code, out)
	}
	if _, out, _ = runMain("", "summary"); strings.Contains(out, "DB-IP") {
		t.Errorf("a credit in the summary, which has no providers:\n%s", out)
	}
	countries := database(t, map[string]any{"database_type": "DBIP-Country-Lite"})
	code, out, _ = runMain("", "patterns", "--geoip", countries, "-f", "kind:scanner")
	if code != 0 || strings.Count(out, "DB-IP") != 1 || !strings.Contains(out, "  DE  ") || !strings.Contains(out, " · AS64497\n") {
		t.Errorf("patterns: %d\n%s", code, out)
	}
	t.Setenv("TLOG_ASN", "")
	if code, _, errOut := runMain("", "top", "asn"); code != 2 || !strings.Contains(errOut, "needs an ASN database") {
		t.Errorf("an empty TLOG_ASN: %d %q", code, errOut)
	}
	if code, _, errOut := runMain("", "list", "-f", "-asn:64496"); code != 2 || !strings.Contains(errOut, "--asn FILE or TLOG_ASN") {
		t.Errorf("asn: without a database: %d %q", code, errOut)
	}
	// The default place, as for the countries; one that can't be read there doesn't stop tlog.
	geo.ASNPath = dbip
	defer func() { geo.ASNPath = "" }()
	if code, out, _ := runMain("", "top", "asn"); code != 0 || !strings.Contains(out, "AS64496 Example Networks") {
		t.Errorf("the default place: %d\n%s", code, out)
	}
	_, without, _ := runMain("", "summary")
	os.WriteFile(dbip, []byte("no database"), 0o644)
	if code, out, errOut := runMain("", "summary"); code != 0 || !strings.Contains(errOut, "no providers") || out != without {
		t.Errorf("a bad database at the default place: %d %q", code, errOut)
	}
	for want, args := range map[string][]string{
		"not an MMDB file": {"summary", "--asn", dbip},
		"needs a file":     {"list", "--asn="},
		"no such file":     {"list", "--asn", "/nonexistent/asn.mmdb"},
	} {
		if code, _, errOut := runMain("", args...); code != 2 || !strings.Contains(errOut, want) {
			t.Errorf("%v: %d %q", args, code, errOut)
		}
	}
}

func TestPatterns(t *testing.T) {
	dir := demoFolder(t)
	code, out, errOut := runMain("", "patterns", dir)
	found := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if code != 0 || len(found) != 24 || errOut != "" {
		t.Fatalf("%d, %d findings, %q\n%s", code, len(found), errOut, out)
	}
	for _, want := range []string{
		"\n27.9  scanner         203.0.113.7       ", "  38 paths, 38 × 4xx, 8 attack paths, in 3 min\n",
		"\n24.3  scraper         2001:db8:30::1    ", "  300 pages, 0 assets, no referrer, 1 per 2 s, for 9 min\n",
		"  overload        api.example.net   ", " (420 requests, usually 30), 5xx 14 % (usually 0 %)\n",
		"  quiet           blog.example.net  ", "  240 requests in 1 min, 240× its usual (1 per min)\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	if !strings.HasPrefix(found[0], "34.8  scanner         198.51.100.0/24   20") || !strings.Contains(found[23], "old browser") {
		t.Errorf("the first and the last:\n%s\n%s", found[0], found[23])
	}
	// The scanner whose addresses are all over a /16 is one finding, with the range as who.
	if !strings.HasPrefix(found[1], "32.2  scanner         198.18.0.0/16     20") ||
		!strings.HasSuffix(found[1], "  6 networks, 6 addresses: 2 paths, 12 × 4xx, 2 attack paths, in 9 min") {
		t.Errorf("the second:\n%s", found[1])
	}
	// From a score on, with a filter, and with nothing to find: 0 each time.
	code, out, _ = runMain("", "patterns", "--min-score", "25", dir)
	if n := strings.Count(out, "\n"); code != 0 || n != 6 || strings.Contains(out, "scraper") {
		t.Errorf("from 25: %d, %d findings\n%s", code, n, out)
	}
	code, out, _ = runMain("", "patterns", "-f", "client:203.0.113.7", "--min-score=20.6", dir)
	if code != 0 || strings.Count(out, "\n") != 2 || !strings.Contains(out, "scan tool") {
		t.Errorf("one client: %d\n%s", code, out)
	}
	for _, args := range [][]string{{"patterns", "-f", "status:599", dir}, {"patterns", "--min-score", "1000", dir}} {
		if code, out, errOut := runMain("", args...); code != 0 || out != "" || errOut != "" {
			t.Errorf("%v: %d %q %q", args, code, out, errOut)
		}
	}
	// With a country database: a column for the country, and whose data it is.
	code, out, _ = runMain("", "patterns", "--geoip", database(t, map[string]any{"database_type": "DBIP-Country-Lite"}), dir)
	if code != 0 || !strings.Contains(out, "  scanner         203.0.113.7       DE  20") ||
		!strings.Contains(out, "  quiet           blog.example.net      20") || !strings.HasSuffix(out, "\nIP Geolocation by DB-IP\n") {
		t.Errorf("with countries: %d\n%s", code, out)
	}
	for want, args := range map[string][]string{
		"--min-score needs a number": {"patterns", "--min-score", "high", dir},
		"is for tlog patterns":       {"list", "--min-score", "3", dir},
		"needs a value":              {"patterns", "--min-score"},
	} {
		if code, _, errOut := runMain("", args...); code != 2 || !strings.Contains(errOut, want) {
			t.Errorf("%v: %d %q", args, code, errOut)
		}
	}
	if _, out, _ := runMain("", "help"); !strings.Contains(out, "tlog patterns [OPTIONS]") || !strings.Contains(out, "--min-score N") {
		t.Error(out)
	}
}

// A path that many clients asked for keeps the paths of "Paths with most 4xx" in one column.

// Whoever sends requests chooses their host, method and agent: a few very long ones, and many made up, don't make
// the findings huge. The host and the method are cut while reading, and a long who doesn't widen every line.
func TestPatternsOfLongValues(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	lines := []string{strings.TrimRight(string(demoText()), "\n")}
	host := strings.Repeat("h", 200_000) + ".example.org"
	for i := range 50 { // more than any other name without a route: the finding names it
		lines = append(lines, sample.Line(at.Add(time.Duration(i)*time.Second), "192.0.2.10", host, "", "GET", "/", 404, "x", "", nil))
	}
	lines = append(lines, sample.Line(at, "192.0.2.11", "www.example.org", "site-1", strings.Repeat("M", 100_000), "/", 405, "x", "", nil))
	for i := range 300 {
		agent := fmt.Sprintf("zz%dbot/1.0", i)
		lines = append(lines, sample.Line(at, "192.0.2.12", "www.example.org", "site-1", fmt.Sprintf("M%d", i), "/", 405, agent, "", nil))
	}
	if err := os.WriteFile(filepath.Join(dir, "access.log"), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runMain("", "patterns", "--limit", "0", dir)
	if code != 0 || errOut != "" {
		t.Fatalf("%d %q", code, errOut)
	}
	found := strings.Split(strings.TrimRight(out, "\n"), "\n")
	// The 300 made-up bots are one line of small bots, with the demo's one; the 300 methods a line each.
	if len(found) < 300 || len(out) > 200<<10 || !strings.Contains(out, "  other bot       301 bots  ") {
		t.Errorf("%d findings in %d bytes", len(found), len(out))
	}
	cut := strings.Repeat("h", logs.MaxHost) + "…"
	if !strings.Contains(out, "  unknown host    "+cut+"  ") || !strings.Contains(out, "  odd method      "+strings.Repeat("M", logs.MaxMethod)+"…  ") {
		t.Errorf("no cut host or method in\n%.3000s", out)
	}
	// Who's column is as wide as the widest that fits in it, not as the long host.
	if want := "\n27.9  scanner         203.0.113.7" + strings.Repeat(" ", 39-len("203.0.113.7")) + "  "; !strings.Contains(out, want) {
		t.Errorf("no %q in\n%s", want, out)
	}
}
func TestSummaryWideClients(t *testing.T) {
	var lines strings.Builder
	when := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	for i := range 12000 {
		client := fmt.Sprintf("2001:db8::%x", i+1)
		lines.WriteString(sample.Line(when, client, "www.example.org", "site-1", "GET", "/missing", 404, "x", "", nil) + "\n")
	}
	for i := range 3 {
		lines.WriteString(sample.Line(when, "192.0.2.1", "www.example.org", "site-1", "GET", fmt.Sprintf("/gone-%d", i), 404, "x", "", nil) + "\n")
	}
	code, out, errOut := runMain(lines.String(), "summary", "-")
	if code != 0 {
		t.Fatalf("%d %s", code, errOut)
	}
	_, part, _ := strings.Cut(out, "Paths with most 4xx\n")
	part, _, _ = strings.Cut(part, "\n\n")
	starts := map[int]bool{}
	for _, line := range strings.Split(part, "\n") {
		starts[strings.Index(line, "/")] = true
	}
	if len(starts) != 1 || !strings.Contains(part, "12000 clients  /missing") {
		t.Errorf("the paths don't start in one column:\n%s", part)
	}
}

// The bar writes over its own line and clears it; before barDelay it shows nothing, and off a terminal there's none.
func TestReadingBar(t *testing.T) {
	if newReadingBar(&bytes.Buffer{}) != nil {
		t.Error("a bar on a buffer")
	}
	var out bytes.Buffer
	b := &readingBar{w: &out, width: 40, start: time.Now()}
	b.show(logs.Progress{Done: 1, Inputs: 2, Read: 50, Size: 100})
	b.clear()
	if out.Len() != 0 {
		t.Errorf("shown too soon: %q", out.String())
	}
	b.start = time.Now().Add(-time.Second)
	b.show(logs.Progress{Done: 1, Inputs: 2, Requests: 1234, Read: 50, Size: 100})
	line := out.String()
	if !strings.HasPrefix(line, "\r") || !strings.HasSuffix(line, "\x1b[K") || len([]rune(strings.Trim(line, "\r\x1b[K"))) > 39 {
		t.Errorf("%q", line)
	}
	b.clear()
	if !strings.HasSuffix(out.String(), "\r\x1b[K") {
		t.Errorf("not cleared: %q", out.String())
	}
	// Looking for patterns comes in its place, and is cleared before the findings are printed; once is enough.
	out.Reset()
	b.looking(patterns.Progress{Done: 42, Total: 100, Pass: "rates of hosts and clients"})
	if got := out.String(); got != "\rlooking for patterns ██████████░░░░░░░░\x1b[K" {
		t.Errorf("%q", got)
	}
	b.clear()
	b.clear()
	if got := out.String(); strings.Count(got, "\r\x1b[K") != 1 || !strings.HasSuffix(got, "\r\x1b[K") {
		t.Errorf("not cleared once: %q", got)
	}
	// Before barDelay it stays away, and so does a bar that there isn't.
	out.Reset()
	quick := &readingBar{w: &out, width: 40, start: time.Now()}
	quick.looking(patterns.Progress{Done: 1, Total: 2})
	quick.clear()
	var none *readingBar
	none.looking(patterns.Progress{Done: 1, Total: 2})
	none.clear()
	if out.Len() != 0 {
		t.Errorf("%q", out.String())
	}
}

func TestPatternsOfAKind(t *testing.T) {
	dir := demoFolder(t)
	kindsOf := func(out string) (kinds []string) {
		for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
			// The columns have two spaces between them, and a kind has at most one in it.
			if fields := strings.Split(strings.TrimSpace(line), "  "); len(fields) > 1 {
				kinds = append(kinds, strings.TrimSpace(fields[1]))
			}
		}
		return kinds
	}
	for filter, want := range map[string]string{
		"since:2026-12-20T12:17 kind:scanner,login-attempts": "scanner,scanner,login attempts,scanner,login attempts",
		`kind:"Login Attempts"`:                              "login attempts,login attempts",
		"kind:*crawler":                                      "AI crawler,AI crawler,SEO crawler,search crawler",
		"kind:*crawler -kind:ai-crawler":                     "SEO crawler,search crawler",
		"kind:scraper,quiet":                                 "scraper,quiet",
		"kind:x*":                                            "",
	} {
		code, out, errOut := runMain("", "patterns", "-f", filter, dir)
		if got := strings.Join(kindsOf(out), ","); code != 0 || got != want || errOut != "" {
			t.Errorf("%q: %d %q, not %q (%s)", filter, code, got, want, errOut)
		}
	}
	// With --min-score.
	code, out, _ := runMain("", "patterns", "-f", "since:2026-12-20T12:17 kind:scanner,login-attempts", "--min-score", "28", dir)
	if got := strings.Join(kindsOf(out), ","); code != 0 || got != "scanner,scanner,login attempts" {
		t.Errorf("from 28: %d %q", code, got)
	}
	// Two kind: words both have to match, as other words do: nothing, and why.
	code, out, errOut := runMain("", "patterns", "-f", "kind:scanner kind:login-attempts", dir)
	if code != 0 || out != "" || !strings.Contains(errOut, "kind:a,b shows those of either") {
		t.Errorf("two kinds: %d %q %q", code, out, errOut)
	}
	// A kind that there isn't.
	code, _, errOut = runMain("", "patterns", "-f", "kind:scaner", dir)
	if code != 2 || !strings.Contains(errOut, `no kind "scaner"; the kinds are scanner, login-attempts, `) {
		t.Errorf("%d %q", code, errOut)
	}
	// The other commands print what they print without it.
	for _, command := range [][]string{{"list"}, {"summary"}, {"top", "client"}} {
		_, with, _ := runMain("", append(command, "-f", "status:4xx kind:scanner", dir)...)
		_, without, _ := runMain("", append(command, "-f", "status:4xx", dir)...)
		if with != without || with == "" {
			t.Errorf("%v changes with kind:", command)
		}
	}
	if _, out, _ := runMain("", "help", "filter"); !strings.Contains(out, "kind:login-attempts") {
		t.Error(out)
	}
	if _, out, _ := runMain("", "help"); !strings.Contains(out, "kind:scanner,login-attempts") {
		t.Error(out)
	}
}

// More findings than patterns prints: it says so, beside the findings, and --limit chooses how many.
func TestPatternsLimit(t *testing.T) {
	dir := t.TempDir()
	lines := patterns.Scanners(time.Date(2026, 12, 23, 12, 17, 0, 0, time.UTC), 600)
	if err := os.WriteFile(filepath.Join(dir, "access.log"), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args  []string
		lines int
		note  string
	}{
		{nil, 500, "tlog: the 500 findings with the highest scores, of 601: --limit 0 prints them all\n"},
		{[]string{"--limit", "0"}, 601, ""},
		{[]string{"--limit=10"}, 10, "tlog: the 10 findings with the highest scores, of 601: --limit 0 prints them all\n"},
		{[]string{"--limit", "601"}, 601, ""},
		{[]string{"--limit", "5000"}, 601, ""},
		// With --min-score: of the findings that score that much.
		{[]string{"--limit", "10", "--min-score", "30.8"}, 10, "tlog: the 10 findings with the highest scores, of 101: --limit 0 prints them all\n"},
		{[]string{"--min-score", "30.8"}, 101, ""},
		{[]string{"--limit", "0", "--min-score", "30.8"}, 101, ""},
		// With kind: words: of the findings of those kinds.
		{[]string{"-f", "kind:scanner"}, 500, "tlog: the 500 findings with the highest scores, of 600: --limit 0 prints them all\n"},
		{[]string{"-f", "kind:login-attempts", "--limit", "1"}, 1, ""},
		{[]string{"-f", "kind:scanner,login-attempts", "--limit", "600"}, 600, "tlog: the 600 findings with the highest scores, of 601: --limit 0 prints them all\n"},
	} {
		code, out, errOut := runMain("", append(append([]string{"patterns"}, c.args...), dir)...)
		if n := strings.Count(out, "\n"); code != 0 || n != c.lines || errOut != c.note {
			t.Errorf("%v: %d, %d findings, %q", c.args, code, n, errOut)
		}
		// Every line is a finding, the highest score first: the note isn't among them.
		for i, line := range strings.Split(strings.TrimSpace(out), "\n") {
			if fields := strings.Fields(line); len(fields) < 5 || fields[1] != "scanner" && fields[1] != "login" {
				t.Fatalf("%v: line %d: %q", c.args, i, line)
			}
		}
		if !strings.HasPrefix(out, "30.9  scanner") && c.args[len(c.args)-1] != "1" {
			t.Errorf("%v: the first is %q", c.args, strings.SplitN(out, "\n", 2)[0])
		}
	}
	for _, args := range [][]string{{"patterns", "--limit", "-1"}, {"patterns", "--limit", "many"}, {"patterns", "--limit"},
		{"summary", "--limit", "5"}, {"--limit", "5"}} {
		if code, _, errOut := runMain("", append(args, dir)...); code != 2 || !strings.Contains(errOut, "--limit") {
			t.Errorf("%v: %d %q", args, code, errOut)
		}
	}
}

// The columns of tlog patterns are as wide as what's printed takes: a finding that the limit or the score leaves
// out doesn't make them wider, and nothing is cut or pushed out of its column.
func TestPatternsColumns(t *testing.T) {
	dir := t.TempDir()
	until := time.Date(2026, 12, 23, 12, 17, 0, 0, time.UTC)
	var lines []string
	add := func(seconds int, client, method, host, path string, status int) {
		lines = append(lines, sample.Line(until.Add(time.Duration(seconds-4000)*time.Second), client, host, "shop-1", method, path, status,
			sample.Agents[0], "", nil))
	}
	// The highest scores have short names: two scanners with one address each, in two networks (two of one network
	// with attack paths are one finding).
	for i := range 300 {
		add(i, "192.0.2.7", "GET", "shop.example.org", "/.env", 404)
	}
	for i := range 40 {
		add(400+i, "203.0.113.8", "GET", "shop.example.org", "/.git/config", 404)
	}
	// Then a long who, and the kind with the longest name with a score under 10.
	for i := range 4 {
		add(500+i, "2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff", "GET", "shop.example.org", "/.env", 404)
	}
	for i := range 12 {
		add(600+i, "192.0.2.9", "GET", "192.0.2.10", "/", 200)
	}
	if err := os.WriteFile(filepath.Join(dir, "access.log"), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, all, _ := runMain("", "patterns", "--limit", "0", dir)
	if !strings.Contains(all, "2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff") || !strings.Contains(all, "address as host") {
		t.Fatalf("not the findings this needs:\n%s", all)
	}
	for _, c := range []struct {
		args []string
		want []string
	}{
		// Two short ones: no room for the long address or the long kind that aren't there.
		{[]string{"--limit", "2"}, []string{"40.8  scanner  192.0.2.7    2026-12-23 ", "32.0  scanner  203.0.113.8  2026-12-23 "}},
		{[]string{"--min-score", "30"}, []string{"40.8  scanner  192.0.2.7    2026-12-23 ", "32.0  scanner  203.0.113.8  2026-12-23 "}},
		// The third is the long address: the others get its width.
		{[]string{"--limit", "3"}, []string{
			"40.8  scanner  192.0.2.7                               2026-12-23 ",
			"32.0  scanner  203.0.113.8                             2026-12-23 ",
			"22.0  scanner  2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff  2026-12-23 "}},
		// One with a score under 10 by itself has no room for a longer score.
		{[]string{"-f", "kind:address-as-host"}, []string{"6.2  address as host  192.0.2.10  2026-12-23 "}},
	} {
		_, out, _ := runMain("", append(append([]string{"patterns"}, c.args...), dir)...)
		got := strings.Split(strings.TrimRight(out, "\n"), "\n")
		if len(got) != len(c.want) {
			t.Fatalf("%v:\n%s", c.args, out)
		}
		for i, want := range c.want {
			if !strings.HasPrefix(got[i], want) {
				t.Errorf("%v: line %d is %q, not %q…", c.args, i, got[i], want)
			}
		}
	}
	// All of them: every column starts at the same place on every line, and the widest of each fits exactly.
	rows := strings.Split(strings.TrimRight(all, "\n"), "\n")
	date := strings.Index(rows[0], "2026-12-23")
	for _, row := range rows {
		if strings.Index(row, "2026-12-23") != date || row[4:6] != "  " || row[date-2:date] != "  " {
			t.Errorf("out of line: %q", row)
		}
	}
	if !strings.Contains(all, "\n 6.2  address as host  192.0.2.10 ") || !strings.Contains(all, "  2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff  2026") {
		t.Errorf("the widest don't fit exactly:\n%s", all)
	}
}

// --no-query-string and TLOG_NO_QUERY_STRING cut the paths at their ?, and say so; without them nothing is cut.
func TestNoQueryString(t *testing.T) {
	dir := t.TempDir()
	when := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	var lines []string
	for i := range 30 {
		lines = append(lines, sample.Line(when.Add(time.Duration(i)*time.Second), "192.0.2.1", "www.example.org", "web1", "GET",
			fmt.Sprintf("/search?q=%d", i), 200, "Mozilla/5.0", "", nil))
	}
	if err := os.WriteFile(filepath.Join(dir, "access.log"), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TLOG_NO_QUERY_STRING", "")
	if _, out, errOut := runMain("", "top", "path", dir); !strings.Contains(out, "/search?q=7") || strings.Contains(errOut, "query") {
		t.Errorf("without the option: %q %q", out, errOut)
	}
	for _, env := range []string{"", "1"} {
		t.Setenv("TLOG_NO_QUERY_STRING", env)
		args := []string{"top", "path", dir}
		if env == "" {
			args = append(args, "--no-query-string")
		}
		code, out, errOut := runMain("", args...)
		if code != 0 || !strings.Contains(out, "      30      30      0      0      0      1") || !strings.HasSuffix(out, "/search\n") ||
			errOut != "tlog: "+noQueryNote+"\n" {
			t.Errorf("%v %q: %d %q %q", args, env, code, out, errOut)
		}
	}
	t.Setenv("TLOG_NO_QUERY_STRING", "0")
	if o, _ := parseArgs(nil); o.noQuery {
		t.Error("TLOG_NO_QUERY_STRING=0 is on")
	}
}

// tlog patterns collects garbage more often, unless GOGC says otherwise; the other commands leave it.
func TestPatternsGC(t *testing.T) {
	folder(t)
	t.Setenv("GOGC", "")
	gcSet = nil
	runMain("", "summary")
	runMain("", "patterns")
	if len(gcSet) != 1 || gcSet[0] != patternsGC {
		t.Errorf("%v", gcSet)
	}
	t.Setenv("GOGC", "100")
	gcSet = nil
	runMain("", "patterns")
	if len(gcSet) != 0 {
		t.Errorf("with GOGC: %v", gcSet)
	}
}

// --measure prints counts only, --near findings just under a threshold; both for tlog patterns, one at a time.
func TestPatternsMeasureAndNear(t *testing.T) {
	dir := demoFolder(t)
	code, out, errOut := runMain("", "patterns", "--measure", "-f", "since:2026-12-20T12:17", dir)
	if code != 0 || errOut != "" || !strings.HasPrefix(out, "tlog patterns --measure: counts and ranges only") ||
		!strings.Contains(out, "\nTogether = 3, at least\n") || !strings.Contains(out, "\nP5, a bonus of 10 % ") {
		t.Errorf("--measure: %d %q\n%s", code, errOut, out)
	}
	for _, secret := range []string{"203.0.113.", "198.51.100.", "2001:db8:", "example.", "/.env", "Mozilla"} {
		if strings.Contains(out, secret) {
			t.Errorf("--measure prints %q", secret)
		}
	}
	code, out, errOut = runMain("", "patterns", "--near", dir)
	if code != 0 || errOut != "" {
		t.Errorf("--near: %d %q\n%s", code, errOut, out)
	}
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if line != "" && !strings.Contains(line, "  near ") {
			t.Errorf("--near: %q", line)
		}
	}
	for want, args := range map[string][]string{
		"--measure is for tlog patterns":         {"list", "--measure", dir},
		"--near is for tlog patterns":            {"summary", "--near", dir},
		"--measure and --near are one at a time": {"patterns", "--measure", "--near", dir},
	} {
		if code, _, errOut := runMain("", args...); code != 2 || !strings.Contains(errOut, want) {
			t.Errorf("%v: %d %q", args, code, errOut)
		}
	}
	if _, out, _ := runMain("", "help"); !strings.Contains(out, "--measure") || !strings.Contains(out, "--near") {
		t.Error(out)
	}
}

// Private addresses are home addresses: client:home has them, and Patterns makes nothing of them; -private in
// --home leaves them out.
func TestPrivateIsHome(t *testing.T) {
	dir := t.TempDir()
	until := time.Date(2026, 12, 23, 12, 17, 0, 0, time.UTC)
	var lines []string
	for i := range 40 {
		lines = append(lines, sample.Line(until.Add(time.Duration(i-100)*time.Second), "10.0.0.17", "shop.example.org", "shop-1", "GET",
			"/.env", 404, sample.Agents[0], "", nil))
	}
	if err := os.WriteFile(filepath.Join(dir, "access.log"), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := runMain("", "patterns", dir); code != 0 || out != "" {
		t.Errorf("a private address: %d %q %q", code, out, errOut)
	}
	if code, out, _ := runMain("", "list", "-f", "client:home", dir); code != 0 || strings.Count(out, "\n") != 40 {
		t.Errorf("client:home: %d %q", code, out)
	}
	if code, out, _ := runMain("", "patterns", "--home", "-private", dir); code != 0 || !strings.Contains(out, "10.0.0.17") {
		t.Errorf("with -private: %d %q", code, out)
	}
}
