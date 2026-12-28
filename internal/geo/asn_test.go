package geo

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/infrahackers/tlog/internal/mmdb/mmdbtest"
)

// The documentation's own numbers (64496 to 64511) and addresses.
var asnRecords = map[string]any{
	"192.0.2.0/24":     mmdbtest.ASN(64496, "Example Networks"),
	"198.51.100.0/24":  mmdbtest.ASN(64497, ""),
	"2001:db8::/32":    mmdbtest.ASN(64498, "Example IPv6 Networks"),
	"203.0.113.0/26":   mmdbtest.ASN(0, "No number"),
	"203.0.113.64/26":  map[string]any{"autonomous_system_number": "64499"},
	"203.0.113.128/26": mmdbtest.ASN(64500, "Example\x1b[31m  Hosting\n"+strings.Repeat("x", 200)),
	"203.0.113.192/26": "AS64501",
}

func TestProviders(t *testing.T) {
	providers, err := OpenASN(write(t, mmdbtest.File{Records: asnRecords, Metadata: map[string]any{"database_type": "DBIP-ASN-Lite (compat=GeoLite2-ASN)"}}))
	if err != nil {
		t.Fatal(err)
	}
	long := "AS64500 Example [31m Hosting " + strings.Repeat("x", MaxOrganisation-len("Example [31m Hosting "))
	for client, want := range map[string]string{
		"192.0.2.7": "AS64496 Example Networks", "::ffff:192.0.2.8": "AS64496 Example Networks", "198.51.100.1": "AS64497",
		"2001:db8::1": "AS64498 Example IPv6 Networks", "10.0.0.1": "", "::1": "", "": "", "-": "", "192.0.2.7:443": "",
		"203.0.113.1": "", "203.0.113.70": "", "203.0.113.130": long, "203.0.113.200": "",
	} {
		if got := providers.Of(client); got != want {
			t.Errorf("%q is in %q, not %q", client, got, want)
		}
	}
	if providers.Credit() != DBIP {
		t.Error(providers.Credit())
	}
	for provider, want := range map[string]uint64{"AS64496 Example Networks": 64496, "AS64497": 64497, "": 0, "Example": 0, "AS": 0, "64496": 0} {
		if got := ProviderNumber(provider); got != want {
			t.Errorf("the number of %q: %d", provider, got)
		}
	}
	if ProviderName("AS64496 Example Networks") != "Example Networks" || ProviderName("AS64497") != "" {
		t.Error("ProviderName")
	}
	if Provider(1<<32, "x") != "" || Provider(64496, " ") != "AS64496" {
		t.Error("Provider")
	}
}

func TestFindASN(t *testing.T) {
	was := ASNPath
	defer func() { ASNPath = was }()
	ASNPath = filepath.Join(t.TempDir(), "none.mmdb")
	if providers, note, err := FindASN(""); providers != nil || note != "" || err != nil {
		t.Errorf("without a database: %v %q %v", providers, note, err)
	}
	if _, _, err := FindASN(ASNPath); err == nil || !strings.Contains(err.Error(), "ASN database") {
		t.Errorf("a named one that isn't there: %v", err)
	}
	built := time.Now().Add(-90 * 24 * time.Hour)
	old := write(t, mmdbtest.File{Records: asnRecords, Metadata: map[string]any{"build_epoch": uint64(built.Unix())}})
	providers, note, err := FindASN(old)
	if err != nil || providers.Of("192.0.2.1") != "AS64496 Example Networks" || !strings.Contains(note, "the ASN database is 90 days old") {
		t.Errorf("%q %v", note, err)
	}
	ASNPath = old
	if providers, _, err := FindASN(""); err != nil || providers == nil {
		t.Errorf("the default: %v", err)
	}
	os.WriteFile(old, []byte("not a database"), 0o644)
	if providers, note, err := FindASN(""); err != nil || providers != nil || !strings.Contains(note, "no providers") {
		t.Errorf("a bad default: %q %v", note, err)
	}
	// The credit: DB-IP's once, when both are theirs.
	dbip := map[string]any{"database_type": "DBIP-ASN-Lite"}
	asn, _ := OpenASN(write(t, mmdbtest.File{Records: asnRecords, Metadata: dbip}))
	countries, _ := Open(write(t, mmdbtest.File{Records: records, Metadata: map[string]any{"database_type": "DBIP-Country-Lite"}}))
	other, _ := OpenASN(write(t, mmdbtest.File{Records: asnRecords}))
	for got, want := range map[string]string{
		Credits(countries, asn): DBIP, Credits(nil, asn): DBIP, Credits(countries, nil): DBIP, Credits(nil, nil): "",
		Credits(countries, other): DBIP + " · providers: A database for the tests",
	} {
		if got != want {
			t.Errorf("%q, not %q", got, want)
		}
	}
}
