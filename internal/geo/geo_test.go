package geo

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/infrahackers/tlog/internal/mmdb/mmdbtest"
)

func write(t *testing.T, file mmdbtest.File) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "country.mmdb")
	if err := os.WriteFile(path, file.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

var records = map[string]any{
	"192.0.2.0/24":     mmdbtest.Country("NL", "Netherlands"),
	"198.51.100.0/24":  mmdbtest.Country("DE", ""),
	"2001:db8::/32":    mmdbtest.Country("FR", "France"),
	"203.0.113.0/25":   mmdbtest.Country("nl", "lower case"),
	"203.0.113.128/26": map[string]any{"country": map[string]any{"iso_code": "USA"}},
	"203.0.113.192/26": map[string]any{"country": "US"},
	"203.0.113.64/26":  "US",
}

func TestOf(t *testing.T) {
	countries, err := Open(write(t, mmdbtest.File{Records: records}))
	if err != nil {
		t.Fatal(err)
	}
	for client, want := range map[string]string{
		"192.0.2.7": "NL", "192.0.2.8": "NL", "198.51.100.1": "DE", "2001:db8::1": "FR", "::ffff:192.0.2.7": "NL",
		"10.0.0.1": "", "127.0.0.1": "", "::1": "", "": "", "-": "", "web1": "", "192.0.2.7:443": "",
		"203.0.113.1": "", "203.0.113.130": "", "203.0.113.200": "", "203.0.113.70": "",
	} {
		if got := countries.Of(client); got != want {
			t.Errorf("%q is in %q, not %q", client, got, want)
		}
	}
	if countries.Name("NL") != "Netherlands" || countries.Name("DE") != "" || countries.Name("FR") != "France" ||
		countries.Name("") != "" {
		t.Errorf("names: %q %q", countries.Name("NL"), countries.Name("DE"))
	}
}

func TestCredit(t *testing.T) {
	for want, meta := range map[string]map[string]any{
		"IP Geolocation by DB-IP":               {"database_type": "DBIP-Country-Lite"},
		"countries: A database for the tests":   {},
		"countries: Test-Country":               {"description": map[string]any{"fr": "x"}},
		"countries: " + strings.Repeat("x", 60): {"description": map[string]any{"en": strings.Repeat("x", 90)}},
	} {
		countries, err := Open(write(t, mmdbtest.File{Records: records, Metadata: meta}))
		if err != nil || countries.Credit() != want {
			t.Errorf("%v: %q, not %q", err, countries.Credit(), want)
		}
	}
	countries, _ := Open(write(t, mmdbtest.File{Records: records, Metadata: map[string]any{"database_type": "", "description": ""}}))
	if !strings.HasPrefix(countries.Credit(), "countries from ") {
		t.Error(countries.Credit())
	}
}

func TestFind(t *testing.T) {
	was := DefaultPath
	defer func() { DefaultPath = was }()
	DefaultPath = filepath.Join(t.TempDir(), "none.mmdb")
	if countries, note, err := Find(""); countries != nil || note != "" || err != nil {
		t.Errorf("without a database: %v %q %v", countries, note, err)
	}
	if _, _, err := Find(DefaultPath); err == nil || !strings.Contains(err.Error(), "country database") {
		t.Errorf("a named one that isn't there: %v", err)
	}
	fresh := write(t, mmdbtest.File{Records: records})
	if countries, note, err := Find(fresh); err != nil || note != "" || countries.Of("192.0.2.1") != "NL" {
		t.Errorf("%q %v", note, err)
	}
	built := time.Now().Add(-90 * 24 * time.Hour)
	old := write(t, mmdbtest.File{Records: records, Metadata: map[string]any{"build_epoch": uint64(built.Unix())}})
	countries, note, err := Find(old)
	if err != nil || countries == nil || !strings.Contains(note, "90 days old") || !strings.Contains(note, built.Format("2006-01-02")) {
		t.Errorf("%q %v", note, err)
	}
	// The default one: used when it's there, and only told about when it can't be read.
	DefaultPath = old
	if countries, note, err := Find(""); err != nil || countries == nil || note == "" {
		t.Errorf("the default: %q %v", note, err)
	}
	os.WriteFile(old, []byte("not a database"), 0o644)
	if countries, note, err := Find(""); err != nil || countries != nil || !strings.Contains(note, "no countries") {
		t.Errorf("a bad default: %q %v", note, err)
	}
	link := filepath.Join(t.TempDir(), "link.mmdb")
	os.Symlink(fresh, link)
	if _, _, err := Find(link); err == nil || !strings.Contains(err.Error(), "link") {
		t.Errorf("a link: %v", err)
	}
	// A database without a build time isn't called old.
	if _, note, _ := Find(write(t, mmdbtest.File{Records: records, Metadata: map[string]any{"build_epoch": uint64(0)}})); note != "" {
		t.Error(note)
	}
}
