package patterns

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/infrahackers/tlog/internal/filter"
	"github.com/infrahackers/tlog/internal/logs"
	"github.com/infrahackers/tlog/internal/sample"
)

// A scanner on a server that listens on IPv6 for IPv4 too is logged as ::ffff:198.51.100.7, here half of the
// time: it's one client, 198.51.100.7, in the network 198.51.100.0/24, and the filter of its finding matches all
// of its requests. Its lines keep what was logged.
func TestScannerLoggedAsIPv6(t *testing.T) {
	var lines []string
	when := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	for i := range 40 {
		client := "198.51.100.7"
		if i%2 == 0 {
			client = "::ffff:198.51.100.7"
		}
		lines = append(lines, sample.Line(when.Add(time.Duration(i)*time.Second), client, "www.example.org", "web1", "GET",
			fmt.Sprintf("/.env.%d", i), 404, "Mozilla/5.0", "", nil))
	}
	path := filepath.Join(t.TempDir(), "access.log")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	log, err := logs.Read([]logs.Input{{Path: path}}, nil, logs.Options{})
	if err != nil {
		t.Fatal(err)
	}
	var scanners []Finding
	for _, f := range Find(log, all(log), func(string) bool { return false }) {
		if f.Kind == Scanner {
			scanners = append(scanners, f)
		}
	}
	if len(scanners) != 1 || scanners[0].Who != "198.51.100.7" || scanners[0].Requests != 40 ||
		scanners[0].Filter != "client:198.51.100.7" {
		t.Fatalf("%+v", scanners)
	}
	for _, text := range []string{scanners[0].Filter, "client:::ffff:198.51.100.7", "client:198.51.100.0/24"} {
		f, err := filter.Parse(text, when, nil)
		if err != nil {
			t.Fatal(err)
		}
		if n := len(f.On(log).All()); n != 40 {
			t.Errorf("%s: %d requests", text, n)
		}
	}
	if raw := log.Raw(log.At(0)); raw == nil || raw["ClientHost"] != "::ffff:198.51.100.7" {
		t.Errorf("the line as it was logged: %v", raw)
	}
}
