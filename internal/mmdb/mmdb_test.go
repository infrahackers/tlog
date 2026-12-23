package mmdb_test

import (
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/infrahackers/tlog/internal/mmdb"
	"github.com/infrahackers/tlog/internal/mmdb/mmdbtest"
)

// records are made-up networks, in the ranges that are for documentation.
var records = map[string]any{
	"192.0.2.0/24":      mmdbtest.Country("NL", "Netherlands"),
	"198.51.100.0/25":   mmdbtest.Country("DE", "Germany"),
	"198.51.100.128/25": mmdbtest.Country("FR", ""),
	"203.0.113.7/32":    mmdbtest.Country("US", "United States"),
	"2001:db8:1::/48":   mmdbtest.Country("NL", "Netherlands"),
	"2001:db8:2::/64":   map[string]any{"country": map[string]any{"iso_code": mmdbtest.Pointer{Value: "DE"}}},
	"2001:db8:ffff::/127": map[string]any{
		"text": "x", "small": uint16(7), "number": 70000, "large": uint64(1) << 40, "negative": int32(-5), "yes": true,
		"no": false, "half": 0.5, "bytes": []byte{1, 2}, "list": []any{"a", uint16(1), map[string]any{"b": "c"}},
		"long": strings.Repeat("é", 200), "odd": mmdbtest.Raw{0x10, 3, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}, // a uint128
	},
}

func code(t testing.TB, db *mmdb.DB, address string) string {
	value, err := db.Lookup(netip.MustParseAddr(address))
	if err != nil {
		t.Errorf("%s: %v", address, err)
	}
	record, _ := value.(map[string]any)
	country, _ := record["country"].(map[string]any)
	code, _ := country["iso_code"].(string)
	return code
}

func TestLookup(t *testing.T) {
	for _, size := range []int{24, 28, 32} {
		for _, version := range []int{6, 4} {
			file := mmdbtest.File{RecordSize: size, IPVersion: version, Records: records}
			if version == 4 {
				file.Records = map[string]any{}
				for network, record := range records {
					if !strings.Contains(network, ":") {
						file.Records[network] = record
					}
				}
			}
			db, err := mmdb.New(file.Bytes())
			if err != nil {
				t.Fatalf("%d bits, IPv%d: %v", size, version, err)
			}
			if db.RecordSize != size || db.IPVersion != version || db.Type != "Test-Country" ||
				db.Description["en"] != "A database for the tests" || time.Since(db.Built) > time.Minute || db.NodeCount == 0 {
				t.Errorf("metadata: %+v", db.Metadata)
			}
			want := map[string]string{
				"192.0.2.0": "NL", "192.0.2.255": "NL", "192.0.3.0": "", "192.0.1.255": "", "198.51.100.127": "DE",
				"198.51.100.128": "FR", "203.0.113.7": "US", "203.0.113.6": "", "203.0.113.8": "", "0.0.0.0": "",
				"255.255.255.255": "", "10.0.0.1": "", "::ffff:192.0.2.9": "NL",
			}
			if version == 6 {
				for address, code := range map[string]string{"2001:db8:1::1": "NL", "2001:db8:1:ffff:ffff:ffff:ffff:ffff": "NL",
					"2001:db8:2::5": "DE", "2001:db8:2:1::5": "", "2001:db8::": "", "::1": "", "::": "", "fe80::1%eth0": ""} {
					want[address] = code
				}
			} else {
				want["2001:db8:1::1"] = ""
			}
			for address, wanted := range want {
				if got := code(t, db, address); got != wanted {
					t.Errorf("%d bits, IPv%d: %s is in %q, not %q", size, version, address, got, wanted)
				}
			}
			a, _ := db.Find(netip.MustParseAddr("192.0.2.1"))
			b, ok := db.Find(netip.MustParseAddr("192.0.2.200"))
			if c, _ := db.Find(netip.MustParseAddr("203.0.113.7")); !ok || a != b || a == c {
				t.Errorf("places %d %d %d", a, b, c)
			}
			if _, ok := db.Find(netip.Addr{}); ok {
				t.Error("found no address at all")
			}
		}
	}
}

func TestTypes(t *testing.T) {
	db, err := mmdb.New(mmdbtest.File{Records: records}.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	got, err := db.Lookup(netip.MustParseAddr("2001:db8:ffff::1"))
	want := map[string]any{
		"text": "x", "small": uint64(7), "number": uint64(70000), "large": uint64(1) << 40, "negative": int64(-5), "yes": true,
		"no": false, "half": 0.5, "bytes": []byte{1, 2}, "list": []any{"a", uint64(1), map[string]any{"b": "c"}},
		"long": strings.Repeat("é", 200), "odd": nil,
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%v: %#v", err, got)
	}
	if _, err := db.Record(0); err == nil {
		t.Error("a record in the search tree")
	}
}

func TestOpen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "country.mmdb")
	os.WriteFile(path, mmdbtest.File{Records: records}.Bytes(), 0o644)
	if db, err := mmdb.Open(path); err != nil || code(t, db, "192.0.2.1") != "NL" {
		t.Errorf("%v", err)
	}
	link, pipe := filepath.Join(dir, "link.mmdb"), filepath.Join(dir, "pipe.mmdb")
	os.Symlink(path, link)
	syscall.Mkfifo(pipe, 0o644) // opening it would wait for a writer
	if _, err := mmdb.Open(link); err == nil || !strings.Contains(err.Error(), "link") {
		t.Errorf("a link: %v", err)
	}
	os.WriteFile(path, []byte("not a database"), 0o644)
	for _, bad := range []string{path, dir, pipe, filepath.Join(dir, "none")} {
		if _, err := mmdb.Open(bad); err == nil {
			t.Errorf("%s was opened", bad)
		}
	}
	file := mmdbtest.File{Records: records}.Bytes()
	for name, data := range map[string][]byte{
		"cut off":        file[len(file)/2:],
		"record size":    mmdbtest.File{Records: records, Metadata: map[string]any{"record_size": uint16(20)}}.Bytes(),
		"IP version":     mmdbtest.File{Records: records, Metadata: map[string]any{"ip_version": uint16(5)}}.Bytes(),
		"too many nodes": mmdbtest.File{Records: records, Metadata: map[string]any{"node_count": uint32(1 << 30)}}.Bytes(),
		"no metadata":    append([]byte("\xab\xcd\xefMaxMind.com"), 0xff),
		"empty":          nil,
	} {
		if _, err := mmdb.New(data); err == nil {
			t.Errorf("%s: read as a database", name)
		}
	}
}

// try reads a database that may be anything, and looks addresses up in it: whatever it holds, that ends.
func try(data []byte) {
	db, err := mmdb.New(data)
	if err != nil {
		return
	}
	for _, address := range []string{"192.0.2.1", "198.51.100.200", "203.0.113.7", "255.255.255.255", "0.0.0.0", "2001:db8:1::1",
		"2001:db8:2::5", "2001:db8:ffff::1", "::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"} {
		db.Lookup(netip.MustParseAddr(address))
	}
	for place := range 64 {
		db.Record(place * 7)
	}
}

// A database with anything changed in it gives an error or nothing found, and not a crash or an endless read.
func TestDamaged(t *testing.T) {
	// The files are damaged one after the other, so that they're the same each time, and tried side by side.
	damaged := make(chan []byte, 64)
	var trying sync.WaitGroup
	for range runtime.GOMAXPROCS(0) {
		trying.Go(func() {
			for data := range damaged {
				try(data)
			}
		})
	}
	rng := rand.New(rand.NewPCG(1, 1))
	for _, size := range []int{24, 28, 32} {
		file := mmdbtest.File{RecordSize: size, Records: records}.Bytes()
		for range 20000 {
			data := append([]byte{}, file...)
			for range 1 + rng.IntN(4) {
				switch at := rng.IntN(len(data)); rng.IntN(4) {
				case 0:
					data = data[:at]
				case 1:
					data = append(data[:at:at], data[min(at+1+rng.IntN(8), len(data)):]...)
				default:
					data[at] = byte(rng.IntN(256))
				}
				if len(data) == 0 {
					break
				}
			}
			damaged <- data
		}
	}
	close(damaged)
	trying.Wait()
	// Values that point at themselves, and arrays in arrays.
	loop := mmdbtest.File{Records: map[string]any{"192.0.2.0/24": mmdbtest.Raw{0x20, 0x00}}}
	db, _ := mmdb.New(loop.Bytes())
	if _, err := db.Lookup(netip.MustParseAddr("192.0.2.1")); err == nil {
		t.Error("a value that points at itself was read")
	}
	// A small file whose record is the same long text a thousand times over.
	long := strings.Repeat("x", 60000)
	many := []any{long}
	for range 999 {
		many = append(many, mmdbtest.Pointer{Value: long})
	}
	db, _ = mmdb.New(mmdbtest.File{Records: map[string]any{"192.0.2.0/24": many}}.Bytes())
	if _, err := db.Lookup(netip.MustParseAddr("192.0.2.1")); err == nil {
		t.Error("60 MB of text was read from a record")
	}
	deep := mmdbtest.Raw{}
	for range 5000 {
		deep = append(deep, 0x01, 0x04) // an array of one
	}
	db, _ = mmdb.New(mmdbtest.File{Records: map[string]any{"192.0.2.0/24": deep}}.Bytes())
	if _, err := db.Lookup(netip.MustParseAddr("192.0.2.1")); err == nil {
		t.Error("arrays 5000 deep were read")
	}
}

func FuzzDatabase(f *testing.F) {
	for _, size := range []int{24, 28, 32} {
		f.Add(mmdbtest.File{RecordSize: size, Records: records}.Bytes())
	}
	f.Add(mmdbtest.File{IPVersion: 4, Records: map[string]any{"192.0.2.0/24": mmdbtest.Country("NL", "")}}.Bytes())
	f.Fuzz(func(t *testing.T, data []byte) { try(data) })
}

func BenchmarkFind(b *testing.B) {
	db, _ := mmdb.New(mmdbtest.File{Records: records}.Bytes())
	address := netip.MustParseAddr("2001:db8:1::1")
	for b.Loop() {
		db.Find(address)
	}
}
