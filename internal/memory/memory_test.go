package memory

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/infrahackers/tlog/internal/logs"
)

func TestParseSize(t *testing.T) {
	for text, want := range map[string]int64{
		"0": 0, "1073741824": 1 << 30, "512M": 512 << 20, "512m": 512 << 20, "512MB": 512 << 20, "512MiB": 512 << 20,
		"2G": 2 << 30, "1.5G": 3 << 29, "100K": 100 << 10, "1T": 1 << 40, " 2 G ": 2 << 30, "0.5g": 1 << 29, "0M": 0,
	} {
		if got, err := ParseSize(text); err != nil || got != want {
			t.Errorf("%q: %d, %v; want %d", text, got, err, want)
		}
	}
	for _, text := range []string{"", "M", "-1", "-2G", "2X", "1e3", "G2", "1.5.2G", "inf", "NaN", "0x10", "9999999T", "2 GG", "1_000"} {
		if got, err := ParseSize(text); err == nil {
			t.Errorf("%q is %d", text, got)
		}
	}
}

func TestSize(t *testing.T) {
	for bytes, want := range map[int64]string{
		0: "0 bytes", 900: "900 bytes", 2048: "2 KB", 450 << 20: "450 MB", 999 << 20: "999 MB", 1000 << 20: "1.0 GB",
		1825361101: "1.7 GB", 16 << 30: "16 GB",
	} {
		if got := Size(bytes); got != want {
			t.Errorf("%d: %q, want %q", bytes, got, want)
		}
	}
}

// The limit: the lower of 1 GB and half of what's available, or of the total where that's all there is.
func TestLimit(t *testing.T) {
	for _, c := range []struct {
		available, total, want int64
		text                   string
	}{
		{900 << 20, 2 << 30, 450 << 20, "the limit of 450 MB (900 MB available)"},
		{8 << 30, 16 << 30, 1 << 30, "the limit of 1.0 GB (8.0 GB available)"},
		{1536 << 20, 4 << 30, 768 << 20, "the limit of 768 MB (1.5 GB available)"},
		{0, 16 << 30, 1 << 30, "the limit of 1.0 GB (16 GB in total)"},
		{0, 512 << 20, 256 << 20, "the limit of 256 MB (512 MB in total)"},
		{0, 0, 1 << 30, "the limit of 1.0 GB"},
	} {
		l := from(c.available, c.total)
		if l.Bytes != c.want || l.String() != c.text || l.Given {
			t.Errorf("%d available of %d: %d, %q", c.available, c.total, l.Bytes, l.String())
		}
	}
	// A given one is taken as it is, and nothing is measured; 0 is none.
	l, err := Of("2G")
	if err != nil || l.Bytes != 2<<30 || !l.Given || l.Available != 0 || l.Total != 0 || l.String() != "the limit of 2.0 GB (--max-memory)" {
		t.Errorf("%+v, %v", l, err)
	}
	if !l.Over(2<<30+1) || l.Over(2<<30) {
		t.Error("over")
	}
	none, err := Of("0")
	if err != nil || none.Bytes != 0 || none.Over(1<<50) {
		t.Errorf("%+v, %v", none, err)
	}
	if _, err := Of("much"); err == nil {
		t.Error("much is a size")
	}
	// What this machine says: something, or the default.
	here, err := Of("")
	if err != nil || here.Bytes <= 0 || here.Bytes > Most || here.Given {
		t.Errorf("%+v, %v", here, err)
	}
	if Used() <= 0 {
		t.Error("nothing in use")
	}
}

// Linux: MemAvailable, not MemFree, and less when a control group leaves less.
func TestLinux(t *testing.T) {
	root := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if available, total := linux(root); available != 0 || total != 0 {
		t.Errorf("without meminfo: %d, %d", available, total)
	}
	write("proc/meminfo", "MemTotal:        2097152 kB\nMemFree:          102400 kB\nMemAvailable:     921600 kB\nBuffers: 1 kB\nHugePages_Total:       0\n")
	available, total := linux(root)
	if available != 900<<20 || total != 2<<30 {
		t.Errorf("%d, %d", available, total)
	}
	if l := from(available, total); l.Bytes != 450<<20 {
		t.Errorf("%+v", l)
	}
	// No limit in the groups: as it was.
	write("proc/self/cgroup", "0::/system.slice/example.service\n")
	write("sys/fs/cgroup/memory.max", "max\n")
	write("sys/fs/cgroup/system.slice/example.service/memory.max", "max\n")
	if available, _ := linux(root); available != 900<<20 {
		t.Errorf("%d", available)
	}
	// Its own group has 300 MB of which 100 MB is in use; the one above it has more.
	write("sys/fs/cgroup/system.slice/example.service/memory.max", "314572800\n")
	write("sys/fs/cgroup/system.slice/example.service/memory.current", "104857600\n")
	write("sys/fs/cgroup/system.slice/memory.max", "1073741824\n")
	write("sys/fs/cgroup/system.slice/memory.current", "209715200\n")
	if available, total := linux(root); available != 200<<20 || total != 300<<20 {
		t.Errorf("%d, %d", available, total)
	}
	// A group above it with less left counts, and a full one leaves next to nothing but isn't unknown.
	write("sys/fs/cgroup/system.slice/memory.current", "1022361600\n")
	if available, _ := linux(root); available != 1073741824-1022361600 {
		t.Errorf("%d", available)
	}
	write("sys/fs/cgroup/memory.max", "1000\n")
	write("sys/fs/cgroup/memory.current", "5000\n")
	if available, _ := linux(root); available != 1 {
		t.Errorf("%d", available)
	}
	// Odd files are as none.
	write("proc/meminfo", "MemAvailable: lots kB\nMemTotal: -5 kB\nMemAvailable 12\n")
	if available, total := linux(root); available != 0 || total != 0 {
		t.Errorf("%d, %d", available, total)
	}
}

// Needs says what reading takes only when that's past the limit, the same for the browser and the commands.
func TestNeeds(t *testing.T) {
	dir := t.TempDir()
	line := `{"StartUTC":"2026-12-22T10:00:00Z","ClientHost":"192.0.2.1","DownstreamStatus":200,"RequestPath":"/"}` + "\n"
	os.WriteFile(filepath.Join(dir, "access.log"), []byte(strings.Repeat(line, 1000)), 0o644)
	inputs, err := logs.Inputs([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if text := (Limit{}).Needs(inputs, 0, nil, false, false); text != "" {
		t.Errorf("without a limit: %q", text)
	}
	if text := (Limit{Bytes: 1 << 30}).Needs(inputs, 0, nil, false, false); text != "" {
		t.Errorf("under the limit: %q", text)
	}
	text := (Limit{Bytes: 1000, Given: true}).Needs(inputs, 0, nil, false, false)
	if !strings.HasPrefix(text, "This file is ") || !strings.Contains(text, "more than the limit of") {
		t.Errorf("past the limit: %q", text)
	}
}
