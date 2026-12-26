package logs

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/infrahackers/tlog/internal/sample"
)

// cacheDay is a day of made-up lines, as text.
func cacheDay(date time.Time, requests int, seed uint64) string {
	return strings.Join(day(date, requests, seed), "\n") + "\n"
}

// cacheFolder makes a log folder: two rotated days, one of them gzipped, and today's file; with a line that
// isn't a request in each.
func cacheFolder(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	start := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	files := []string{"access.log-20261221.gz", "access.log-20261222", "access.log"}
	for i, name := range files {
		text := "not a request\n" + cacheDay(start.AddDate(0, 0, i), 3000+500*i, uint64(i+1))
		data := []byte(text)
		if strings.HasSuffix(name, ".gz") {
			data = gzipped(t, text)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// seen is all that a log shows of what was read: its requests, with their places, and what it says about them.
type seen struct {
	Records []Record
	Places  []uint64
	Skipped int
	Routes  bool
	Notes   []string
	Older   int
	Tails   []int64
	Raw     []map[string]any
}

func seeOf(log *Log) seen {
	s := seen{Records: records(log), Skipped: log.Skipped, Routes: log.Routes, Notes: log.Notes, Older: log.Older}
	for i := range log.Len() {
		s.Places = append(s.Places, log.At(i).place())
	}
	for _, tail := range log.tails {
		s.Tails = append(s.Tails, tail.offset)
	}
	for _, i := range []int{0, log.Len() / 2, log.Len() - 1} {
		if i >= 0 && i < log.Len() {
			s.Raw = append(s.Raw, log.Raw(log.At(i)))
		}
	}
	return s
}

func readWith(t *testing.T, dir string, cache *Cache, options Options) *Log {
	t.Helper()
	inputs, err := Inputs([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	options.Cache = cache
	log, err := Read(inputs, nil, options)
	if err != nil {
		t.Fatal(err)
	}
	return log
}

// counts is how the files were read: from their cache file, from it and the file, from the file.
func counts(c *Cache) [3]int64 {
	return [3]int64{c.loaded.Swap(0), c.grown.Swap(0), c.read.Swap(0)}
}

// sameAsWithout reads a folder with the cache and without it, and checks that they're the same; it gives how the
// files were read.
func sameAsWithout(t *testing.T, dir string, cache *Cache, options Options) [3]int64 {
	t.Helper()
	got := seeOf(readWith(t, dir, cache, options))
	want := seeOf(readWith(t, dir, nil, options))
	if !reflect.DeepEqual(got, want) {
		t.Errorf("with the cache: %d requests, %d skipped, tails %v; without: %d, %d, %v", len(got.Records), got.Skipped,
			got.Tails, len(want.Records), want.Skipped, want.Tails)
		for i := range min(len(got.Records), len(want.Records)) {
			if got.Records[i] != want.Records[i] || got.Places[i] != want.Places[i] {
				t.Errorf("the first that differs, %d: %+v at %x, not %+v at %x", i, got.Records[i], got.Places[i], want.Records[i], want.Places[i])
				break
			}
		}
	}
	return counts(cache)
}

func cacheFiles(t *testing.T, cache *Cache) []string {
	t.Helper()
	names, err := filepath.Glob(filepath.Join(cache.dir, "*"+cacheExt))
	if err != nil {
		t.Fatal(err)
	}
	return names
}

// newCache gives a cache in a folder of its own, which tlog makes, as it makes the usual one. Not t.TempDir itself:
// that's made with what the umask leaves of 0777, and with a umask such as 0002 the group can write in it, so tlog
// doesn't use it.
func newCache(t *testing.T) *Cache {
	t.Helper()
	cache := NewCache(filepath.Join(t.TempDir(), "tlog"), 0)
	if !cache.ready() {
		t.Fatal(cache.Warning())
	}
	return cache
}

func TestCacheUnchanged(t *testing.T) {
	t.Parallel()
	dir := cacheFolder(t)
	cache := NewCache(filepath.Join(t.TempDir(), "cache", "tlog"), 0)
	if got := sameAsWithout(t, dir, cache, Options{}); got != [3]int64{0, 0, 3} {
		t.Errorf("read first: %v", got)
	}
	if n := len(cacheFiles(t, cache)); n != 3 {
		t.Fatalf("%d cache files", n)
	}
	if got := sameAsWithout(t, dir, cache, Options{}); got != [3]int64{3, 0, 0} {
		t.Errorf("read again: %v", got)
	}
	if cache.Warning() != "" {
		t.Error(cache.Warning())
	}
	// The cache files are tlog's own, and so is their folder.
	info, err := os.Stat(cache.dir)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("the folder: %v %v", info.Mode(), err)
	}
	for _, name := range cacheFiles(t, cache) {
		if info, err := os.Stat(name); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", name, info.Mode(), err)
		}
		if strings.Contains(name, "access") {
			t.Errorf("a path in the name: %s", name)
		}
	}
}

// One cache serves every filter: what's left out is left out while loading.
func TestCacheFilters(t *testing.T) {
	t.Parallel()
	dir := cacheFolder(t)
	cache := newCache(t)
	notFound := func() func(*Line) bool {
		return func(l *Line) bool { return l.Status() == 404 || strings.HasPrefix(string(l.Text(Path)), "/wp") }
	}
	since := time.Date(2026, 12, 22, 6, 0, 0, 0, time.UTC).UnixNano()
	until := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC).UnixNano()
	filters := []Options{{Keep: notFound, Kept: "status:404"}, {Since: since}, {Until: until}, {Since: since, Until: until, Keep: notFound}}
	// Made while reading with a filter, the cache has every request all the same.
	if got := sameAsWithout(t, dir, cache, filters[3]); got != [3]int64{0, 0, 3} {
		t.Errorf("read first: %v", got)
	}
	if got := sameAsWithout(t, dir, cache, Options{}); got != [3]int64{3, 0, 0} {
		t.Errorf("read without a filter: %v", got)
	}
	for _, options := range filters {
		if got := sameAsWithout(t, dir, cache, options); got != [3]int64{3, 0, 0} {
			t.Errorf("%+v: %v", options, got)
		}
	}
}

func TestCacheGrown(t *testing.T) {
	t.Parallel()
	for _, filtered := range []bool{false, true} {
		t.Run(fmt.Sprint(filtered), func(t *testing.T) {
			t.Parallel()
			dir := cacheFolder(t)
			cache := newCache(t)
			var options Options
			if filtered {
				options.Keep = func() func(*Line) bool { return func(l *Line) bool { return l.Status() != 200 } }
			}
			sameAsWithout(t, dir, cache, options)
			today := filepath.Join(dir, "access.log")
			more := day(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC), 600, 9)
			appendTo(t, today, strings.Join(more[:300], "\n")+"\nnot a request\n")
			if got := sameAsWithout(t, dir, cache, options); got != [3]int64{2, 1, 0} {
				t.Errorf("grown: %v", got)
			}
			// Half a line: the rest of it comes later.
			half := more[300][:len(more[300])/2]
			appendTo(t, today, half)
			if got := sameAsWithout(t, dir, cache, options); got != [3]int64{2, 1, 0} {
				t.Errorf("grown by half a line: %v", got)
			}
			appendTo(t, today, more[300][len(half):]+"\n"+strings.Join(more[301:], "\n")+"\n")
			if got := sameAsWithout(t, dir, cache, options); got != [3]int64{2, 1, 0} {
				t.Errorf("the rest of the line: %v", got)
			}
			if got := sameAsWithout(t, dir, cache, Options{}); got != [3]int64{3, 0, 0} {
				t.Errorf("read again: %v", got)
			}
			// All of it is in the cache file: the same as when it was read in one go.
			fresh := newCache(t)
			readWith(t, dir, fresh, Options{})
			if a, b := cacheBody(t, cache, today), cacheBody(t, fresh, today); a.records != b.records || a.end != b.end || a.skipped != b.skipped {
				t.Errorf("grown: %+v; read in one go: %+v", a, b)
			}
		})
	}
}

// cacheBody is the header of a log file's cache file.
func cacheBody(t *testing.T, cache *Cache, path string) header {
	t.Helper()
	abs, _ := filepath.Abs(path)
	cf := cache.open(abs, strings.HasSuffix(path, ".gz"), false)
	if cf == nil {
		t.Fatalf("no cache file of %s", path)
	}
	defer cf.close()
	return cf.h
}

func TestCacheChanged(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	other := cacheDay(start, 2500, 77)
	for _, change := range []struct {
		name string
		do   func(t *testing.T, path string)
	}{
		{"truncated", func(t *testing.T, path string) {
			info, _ := os.Stat(path)
			if err := os.Truncate(path, info.Size()/2); err != nil {
				t.Fatal(err)
			}
		}},
		{"replaced", func(t *testing.T, path string) {
			if err := os.WriteFile(path+".new", []byte(other), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(path+".new", path); err != nil {
				t.Fatal(err)
			}
		}},
		{"rotated in place", func(t *testing.T, path string) {
			// copytruncate, and more written than there was before it was looked at again.
			if err := os.WriteFile(path, []byte(other+other), 0); err != nil {
				t.Fatal(err)
			}
		}},
		{"the same size, written over", func(t *testing.T, path string) {
			info, _ := os.Stat(path)
			data, _ := os.ReadFile(path)
			data = []byte(strings.Replace(string(data), "not a request", "not a reQuest", 1))
			if err := os.WriteFile(path, data, 0); err != nil {
				t.Fatal(err)
			}
			os.Chtimes(path, info.ModTime(), info.ModTime()) // as if it were the same
		}},
		{"gzipped, replaced", func(t *testing.T, path string) {
			gz := filepath.Join(filepath.Dir(path), "access.log-20261221.gz")
			if err := os.WriteFile(gz, gzipped(t, other), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{"gzipped, grown", func(t *testing.T, path string) {
			gz := filepath.Join(filepath.Dir(path), "access.log-20261221.gz")
			appendTo(t, gz, string(gzipped(t, other)))
		}},
	} {
		t.Run(change.name, func(t *testing.T) {
			t.Parallel()
			dir := cacheFolder(t)
			cache := newCache(t)
			sameAsWithout(t, dir, cache, Options{})
			change.do(t, filepath.Join(dir, "access.log"))
			if got := sameAsWithout(t, dir, cache, Options{}); got != [3]int64{2, 0, 1} {
				t.Errorf("%s: %v", change.name, got)
			}
			if got := sameAsWithout(t, dir, cache, Options{}); got != [3]int64{3, 0, 0} {
				t.Errorf("%s, read again: %v", change.name, got)
			}
		})
	}
}

// rewrite changes a cache file and gives its header a right checksum again.
func rewrite(t *testing.T, name string, change func([]byte) []byte, fixHeader bool) {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	data = change(data)
	if fixHeader && len(data) >= headerSize {
		binary.LittleEndian.PutUint32(data[124:], crc32.Checksum(data[:124], castagnoli))
	}
	if err := os.WriteFile(name, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A cache file that's damaged, cut short, of another version or of another file is read from the log, and
// written anew.
func TestCacheDamaged(t *testing.T) {
	t.Parallel()
	for _, damage := range []struct {
		name      string
		change    func([]byte) []byte
		fixHeader bool
	}{
		{"empty", func([]byte) []byte { return nil }, false},
		{"cut short", func(b []byte) []byte { return b[:len(b)-1] }, false},
		{"cut in the header", func(b []byte) []byte { return b[:100] }, false},
		{"not one", func(b []byte) []byte { return []byte(strings.Repeat("not a cache file\n", 50)) }, false},
		{"a request", func(b []byte) []byte { b[headerSize+5] ^= 1; return b }, false},
		{"a text", func(b []byte) []byte { b[len(b)-100] ^= 1; return b }, false},
		{"the header", func(b []byte) []byte { b[20] ^= 1; return b }, false},
		{"another version", func(b []byte) []byte { binary.LittleEndian.PutUint32(b[8:], cacheVersion+1); return b }, true},
		{"too many requests", func(b []byte) []byte { binary.LittleEndian.PutUint64(b[64:], 1<<60); return b }, true},
		{"too many texts", func(b []byte) []byte { binary.LittleEndian.PutUint64(b[72:], 1<<40); return b }, true},
		{"texts too long", func(b []byte) []byte { binary.LittleEndian.PutUint64(b[80:], 1<<62); return b }, true},
		{"another file", func(b []byte) []byte { b[len(b)-1] ^= 1; return b }, false},
		{"a wrong text number", func(b []byte) []byte {
			binary.LittleEndian.PutUint32(b[headerSize+20:], 1<<30)
			var h header
			h.unmarshal(b, int64(len(b)))
			binary.LittleEndian.PutUint32(b[112:], crc32.Checksum(b[headerSize:h.textsAt()], castagnoli))
			return b
		}, true},
	} {
		t.Run(damage.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			path := filepath.Join(dir, "access.log")
			if err := os.WriteFile(path, []byte(cacheDay(time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC), 3000, 5)), 0o644); err != nil {
				t.Fatal(err)
			}
			cache := newCache(t)
			sameAsWithout(t, dir, cache, Options{})
			names := cacheFiles(t, cache)
			if len(names) != 1 {
				t.Fatalf("%d cache files", len(names))
			}
			rewrite(t, names[0], damage.change, damage.fixHeader)
			log := readWith(t, dir, cache, Options{})
			got := counts(cache)
			if damage.name == "a wrong text number" {
				// Its checksums are right, so it's loaded, without that request; it's made anew the next time.
				if got != [3]int64{1, 0, 0} || log.Len() != 2999 {
					t.Errorf("%v, %d requests", got, log.Len())
				}
				if _, err := os.Stat(names[0]); err == nil {
					t.Error("it's still there")
				}
			} else if got != [3]int64{0, 0, 1} {
				t.Errorf("read: %v", got)
			}
			if got := sameAsWithout(t, dir, cache, Options{}); got[0] != 1 && damage.name != "a wrong text number" {
				t.Errorf("read again: %v", got)
			}
			if got := sameAsWithout(t, dir, cache, Options{}); got != [3]int64{1, 0, 0} {
				t.Errorf("and again: %v", got)
			}
		})
	}
}

func TestCacheFolderOfOthers(t *testing.T) {
	t.Parallel()
	dir := cacheFolder(t)
	open := t.TempDir()
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	locked := filepath.Join(t.TempDir(), "locked")
	if err := os.Mkdir(locked, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o700) })
	file := filepath.Join(t.TempDir(), "file")
	os.WriteFile(file, nil, 0o600)
	places := []string{open, file}
	if os.Geteuid() != 0 { // root writes anywhere
		places = append(places, filepath.Join(locked, "tlog"), locked)
	}
	for _, place := range places {
		cache := NewCache(place, 0)
		if got := sameAsWithout(t, dir, cache, Options{}); got[0] != 0 || got[1] != 0 {
			t.Errorf("%s: %v", place, got)
		}
		warning := cache.Warning()
		if !strings.Contains(warning, "can't be used") || cache.Warning() != "" {
			t.Errorf("%s: %q", place, warning)
		}
		if names, _ := filepath.Glob(filepath.Join(place, "*")); len(names) != 0 {
			t.Errorf("%s: %v", place, names)
		}
	}
}

func TestCacheSize(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	start := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	var paths []string
	for i := range 4 {
		path := filepath.Join(dir, fmt.Sprintf("access.log-202612%d", 20+i))
		os.WriteFile(path, []byte(cacheDay(start.AddDate(0, 0, i), 1000, uint64(i+1))), 0o644)
		paths = append(paths, path)
	}
	read := func(cache *Cache, paths ...string) {
		t.Helper()
		var inputs []Input
		for _, path := range paths {
			inputs = append(inputs, Input{Path: path})
		}
		if _, err := Read(inputs, nil, Options{Cache: cache}); err != nil {
			t.Fatal(err)
		}
	}
	cache := newCache(t)
	nameOf := func(path string) string { return filepath.Join(cache.dir, cacheKey(path, false)) }
	there := func(paths ...string) {
		t.Helper()
		var want []string
		for _, path := range paths {
			want = append(want, nameOf(path))
		}
		slices.Sort(want)
		if got := cacheFiles(t, cache); !slices.Equal(got, want) {
			var of []int
			for _, name := range got {
				of = append(of, slices.IndexFunc(paths, func(p string) bool { return nameOf(p) == name }))
			}
			t.Errorf("cache files of %v, not of %v", of, len(paths))
		}
	}
	read(cache, paths[:3]...)
	info, _ := os.Stat(nameOf(paths[0]))
	size := info.Size()
	old := time.Now().Add(-time.Hour)
	for i, path := range paths[:3] {
		at := old.Add(time.Duration(i) * time.Minute)
		os.Chtimes(nameOf(path), at, at)
	}
	read(cache, paths[0]) // used now: it stays

	// Room for three: the one that was used longest ago goes.
	cache.limit = 3*size + size/2
	read(cache, paths[3])
	there(paths[0], paths[2], paths[3])
	counts(cache)
	read(cache, paths...)
	if got := counts(cache); got != [3]int64{3, 0, 1} {
		t.Errorf("%v", got)
	}
	if n := len(cacheFiles(t, cache)); n != 3 { // all four were used just now: which goes depends on when
		t.Errorf("%d cache files", n)
	}

	// The cache file of a log file that's gone goes, and so does a temporary file that was left behind.
	cache.limit = 0
	stale := filepath.Join(cache.dir, tempPrefix+"left")
	os.WriteFile(stale, []byte("x"), 0o600)
	os.Chtimes(stale, old.Add(-time.Hour), old.Add(-time.Hour))
	busy := filepath.Join(cache.dir, tempPrefix+"busy")
	os.WriteFile(busy, []byte("x"), 0o600)
	os.Remove(paths[3])
	os.Remove(paths[2])
	appendTo(t, paths[1], "not a request\n") // it's written again, and then the cache is looked through
	read(cache, paths[:2]...)
	there(paths[0], paths[1])
	if _, err := os.Stat(stale); err == nil {
		t.Error("the temporary file that was left behind is there")
	}
	if _, err := os.Stat(busy); err != nil {
		t.Error("a temporary file that's being written is gone")
	}
}

// Standard input isn't cached.
func TestCacheStdin(t *testing.T) {
	t.Parallel()
	cache := newCache(t)
	text := cacheDay(time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC), 500, 3)
	log, err := Read([]Input{{Path: "-"}}, strings.NewReader(text), Options{Cache: cache})
	if err != nil || log.Len() != 500 {
		t.Fatal(err)
	}
	if names, _ := filepath.Glob(filepath.Join(cache.dir, "*")); len(names) != 0 || counts(cache) != [3]int64{} {
		t.Errorf("%v", names)
	}
}

// Two runs at once each see a whole cache file, or none.
func TestCacheAtOnce(t *testing.T) {
	t.Parallel()
	dir := cacheFolder(t)
	cache := filepath.Join(t.TempDir(), "tlog")
	want := seeOf(readWith(t, dir, nil, Options{}))
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			c := NewCache(cache, 0)
			if i%2 == 0 {
				// One that writes all of it anew, each time.
				os.Remove(filepath.Join(cache, cacheKey(filepath.Join(dir, "access.log"), false)))
			}
			for range 3 {
				if got := seeOf(readWith(t, dir, c, Options{})); !reflect.DeepEqual(got, want) {
					t.Error("not the same")
				}
			}
		})
	}
	wg.Wait()
	if names, _ := filepath.Glob(filepath.Join(cache, "*"+cacheExt)); len(names) != 3 {
		t.Errorf("%d cache files", len(names))
	}
}

func TestCacheFollow(t *testing.T) {
	t.Parallel()
	dir := cacheFolder(t)
	cache := newCache(t)
	readWith(t, dir, cache, Options{})
	log := readWith(t, dir, cache, Options{})
	if got := counts(cache); got != [3]int64{3, 0, 3} {
		t.Errorf("%v", got)
	}
	before := log.Len()
	appendTo(t, filepath.Join(dir, "access.log"), cacheDay(time.Date(2026, 12, 23, 22, 0, 0, 0, time.UTC), 50, 4))
	if added, err := follow(log); err != nil || added != 50 || log.Len() != before+50 {
		t.Errorf("%d added, %v", added, err)
	}
}

func TestMeasureWithCache(t *testing.T) {
	t.Parallel()
	dir := cacheFolder(t)
	cache := newCache(t)
	inputs, _ := Inputs([]string{dir})
	plain := MeasureWith(inputs, 0, cache, false)
	if plain.Requests != 0 || plain.Cached != 0 || plain != Measure(inputs, 0) {
		t.Errorf("before: %+v", plain)
	}
	readWith(t, dir, cache, Options{})
	got := MeasureWith(inputs, 0, cache, false)
	if got.Requests != 3000+3500+4000 || got.Cached != got.Bytes || got.Memory() != BaseBytes+got.Requests*RequestBytes {
		t.Errorf("after: %+v", got)
	}
	appendTo(t, filepath.Join(dir, "access.log"), cacheDay(time.Date(2026, 12, 23, 22, 0, 0, 0, time.UTC), 50, 4))
	if grown := MeasureWith(inputs, 0, cache, false); grown.Requests != got.Requests || grown.Bytes <= grown.Cached {
		t.Errorf("grown: %+v", grown)
	}
	if slices.ContainsFunc(inputs, Input.Stdin) {
		t.Fatal()
	}
}

// A cache file that's continued while reading with a filter, with more requests than are copied at a time.
func TestCacheGrownLarge(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	today := filepath.Join(dir, "access.log")
	start := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	if err := os.WriteFile(today, []byte(cacheDay(start, 3*pieceLen, 11)), 0o644); err != nil {
		t.Fatal(err)
	}
	cache := newCache(t)
	keep := Options{Keep: func() func(*Line) bool { return func(l *Line) bool { return l.Status() >= 400 } }}
	sameAsWithout(t, dir, cache, Options{})
	appendTo(t, today, cacheDay(start.Add(20*time.Hour), 2000, 12))
	if got := sameAsWithout(t, dir, cache, keep); got != [3]int64{0, 1, 0} {
		t.Errorf("grown: %v", got)
	}
	if got := sameAsWithout(t, dir, cache, Options{}); got != [3]int64{1, 0, 0} {
		t.Errorf("read again: %v", got)
	}
	if h := cacheBody(t, cache, today); h.records != 3*pieceLen+2000 {
		t.Errorf("%d requests", h.records)
	}
}

// Loading from the cache tells how far it is, as reading does: by the bytes of the files.
func TestCacheProgress(t *testing.T) {
	t.Parallel()
	dir := cacheFolder(t)
	cache := newCache(t)
	readWith(t, dir, cache, Options{})
	var mu sync.Mutex
	var last Progress
	told := 0
	log := readWith(t, dir, cache, Options{Progress: func(p Progress) {
		mu.Lock()
		defer mu.Unlock()
		if p.Read < last.Read || p.Requests < last.Requests {
			t.Errorf("back from %+v to %+v", last, p)
		}
		last = p
		told++
	}})
	if counts(cache)[0] != 3 {
		t.Fatal("not from the cache")
	}
	if told < 3 || last.Done != 3 || last.Read != last.Size || last.Size == 0 || last.Requests != log.Len() {
		t.Errorf("%d times, last %+v, %d requests", told, last, log.Len())
	}
}

// Stopped at the memory limit while loading, the log is a part, and nothing is written to the cache.
func TestCacheStopped(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	os.WriteFile(path, []byte(cacheDay(time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC), 20*loadChunk, 21)), 0o644)
	cache := newCache(t)
	readWith(t, dir, cache, Options{})
	before, _ := os.Stat(cacheFiles(t, cache)[0])
	appendTo(t, path, cacheDay(time.Date(2026, 12, 23, 23, 0, 0, 0, time.UTC), 100, 22))
	log := readWith(t, dir, cache, Options{Over: func() bool { return true }, Ask: func(Progress) Decision { return Stop }})
	if !log.Stopped || log.Len() >= 20*loadChunk || log.Followable() {
		t.Errorf("stopped: %v, %d requests", log.Stopped, log.Len())
	}
	if after, _ := os.Stat(cacheFiles(t, cache)[0]); !after.ModTime().Equal(before.ModTime()) || after.Size() != before.Size() {
		t.Error("the cache file was written")
	}
}

// The cache works whatever the umask, also one that lets the group write, as many systems give their users
// (0002): tlog makes its folder for its own user alone. A folder that others can write in isn't used, and the
// warning says why. Not parallel: the umask is the whole process's.
func TestCacheUmask(t *testing.T) {
	defer syscall.Umask(syscall.Umask(0o002))
	dir := cacheFolder(t)
	cache := newCache(t)
	if got := sameAsWithout(t, dir, cache, Options{}); got != [3]int64{0, 0, 3} {
		t.Errorf("read: %v", got)
	}
	if got := sameAsWithout(t, dir, cache, Options{}); got != [3]int64{3, 0, 0} {
		t.Errorf("loaded: %v", got)
	}
	made := NewCache(filepath.Join(t.TempDir(), "cache", "tlog"), 0)
	sameAsWithout(t, dir, made, Options{})
	names := cacheFiles(t, made)
	for _, name := range append([]string{made.dir, filepath.Dir(made.dir)}, names...) {
		want := os.FileMode(0o600)
		if name == made.dir || name == filepath.Dir(made.dir) {
			want = 0o700
		}
		if info, err := os.Stat(name); err != nil || info.Mode().Perm() != want {
			t.Errorf("%s: %v, %v", name, info.Mode().Perm(), err)
		}
	}
	if len(names) != 3 {
		t.Errorf("%d cache files", len(names))
	}
	shared := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(shared, 0o775); err != nil {
		t.Fatal(err)
	}
	refused := NewCache(shared, 0)
	if got := sameAsWithout(t, dir, refused, Options{}); got != [3]int64{} {
		t.Errorf("a folder the group can write in: %v", got)
	}
	if warning := refused.Warning(); !strings.Contains(warning, "others can write in it (mode 0775)") {
		t.Errorf("%q", warning)
	}
}

// Counting while reading counts what the log would have, from the files and from the cache, and the cache that
// counting made is whole: reading without counting loads all of it.
func TestCacheCounting(t *testing.T) {
	t.Parallel()
	dir := cacheFolder(t)
	cache := newCache(t)
	want := seeOf(readWith(t, dir, nil, Options{}))
	for round, wantCounts := range [][3]int64{{0, 0, 3}, {3, 0, 0}} {
		var mu sync.Mutex
		var got []Record
		log := readWith(t, dir, cache, Options{Count: func(log *Log, requests []Request) {
			mu.Lock()
			defer mu.Unlock()
			for i := range requests {
				got = append(got, log.Record(&requests[i]))
			}
		}})
		if c := counts(cache); c != wantCounts {
			t.Errorf("round %d: read %v", round, c)
		}
		slices.SortFunc(got, func(a, b Record) int { return cmp.Compare(a.Time, b.Time) })
		if log.Len() != 0 || len(got) != len(want.Records) || log.Skipped != want.Skipped || log.Routes != want.Routes {
			t.Fatalf("round %d: %d kept, %d counted of %d, %d skipped", round, log.Len(), len(got), len(want.Records), log.Skipped)
		}
		wanted := slices.Clone(want.Records)
		slices.SortStableFunc(wanted, func(a, b Record) int { return cmp.Compare(a.Time, b.Time) })
		for i := range got {
			if got[i].Time != wanted[i].Time {
				t.Fatalf("round %d: the %dth counted is %+v, not %+v", round, i, got[i], wanted[i])
			}
		}
	}
	if got := sameAsWithout(t, dir, cache, Options{}); got != [3]int64{3, 0, 0} {
		t.Errorf("after counting: %v", got)
	}
}

// Without query strings, the paths are cut at their ?, while reading lines; the cache has cache files of their
// own for that, with the paths cut, beside those with the whole paths. The filter asks about the cut paths.
func TestNoQueryString(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	start := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	var lines []string
	for i := range 3000 {
		lines = append(lines, sample.Line(start.Add(time.Duration(i)*time.Second), "192.0.2.1", "www.example.org", "web1", "GET",
			[]string{fmt.Sprintf("/search?q=%d", i), "/about", "?only=query", fmt.Sprintf("/a?b=%d?c", i%7)}[i%4], 200, "Mozilla/5.0", "", nil))
	}
	if err := os.WriteFile(filepath.Join(dir, "access.log"), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cut := func(records []Record) []Record {
		out := slices.Clone(records)
		for i := range out {
			out[i].Path, _, _ = strings.Cut(out[i].Path, "?")
		}
		return out
	}
	whole := records(readWith(t, dir, nil, Options{}))
	cache := newCache(t)
	searches := func() func(*Line) bool {
		return func(l *Line) bool { return string(l.Text(Path)) == "/search" }
	}
	for round, c := range []struct {
		options Options
		counts  [3]int64
		want    []Record
	}{
		{Options{NoQueryString: true}, [3]int64{0, 0, 1}, cut(whole)},
		{Options{NoQueryString: true}, [3]int64{1, 0, 0}, cut(whole)},
		{Options{}, [3]int64{0, 0, 1}, whole}, // a cache file of its own, with the whole paths
		{Options{}, [3]int64{1, 0, 0}, whole},
		{Options{NoQueryString: true, Keep: searches}, [3]int64{1, 0, 0}, slices.DeleteFunc(cut(whole), func(r Record) bool { return r.Path != "/search" })},
	} {
		log := readWith(t, dir, cache, c.options)
		if got := records(log); !slices.Equal(got, c.want) || log.NoQueryString != c.options.NoQueryString {
			t.Errorf("round %d: %d requests, not %d", round, len(got), len(c.want))
		}
		if got := counts(cache); got != c.counts {
			t.Errorf("round %d: read %v", round, got)
		}
		if got := records(readWith(t, dir, nil, c.options)); !slices.Equal(got, c.want) {
			t.Errorf("round %d, without the cache: %d requests, not %d", round, len(got), len(c.want))
		}
	}
	if files := cacheFiles(t, cache); len(files) != 2 {
		t.Errorf("cache files: %v", files)
	}
	// What's followed later is cut as well.
	log := readWith(t, dir, nil, Options{NoQueryString: true})
	f, err := os.OpenFile(filepath.Join(dir, "access.log"), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(sample.Line(start.Add(time.Hour*2), "192.0.2.1", "www.example.org", "web1", "GET", "/later?x=1", 200, "Mozilla/5.0", "", nil) + "\n")
	f.Close()
	if err := log.Follow(func(from, before int) {}); err != nil {
		t.Fatal(err)
	}
	if got := log.Record(log.At(log.Len() - 1)).Path; got != "/later" {
		t.Errorf("followed: %q", got)
	}
}

// A file that was renamed is loaded from the cache file of its old name, and gets one of its own; a new file at
// the old name is read. As logrotate does with dateext and delaycompress: access.log becomes access.log-DATE, a
// new access.log is made, and a day later access.log-DATE is gzipped (a new file: read once) and the next one
// renamed.
func TestCacheRenamed(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	write := func(t *testing.T, name string, day, requests int) {
		t.Helper()
		if err := os.WriteFile(name, []byte(cacheDay(start.AddDate(0, 0, day), requests, uint64(day+1))), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rename := func(t *testing.T, from, to string) {
		t.Helper()
		if err := os.Rename(from, to); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("renamed", func(t *testing.T) {
		dir, cache := t.TempDir(), newCache(t)
		log := filepath.Join(dir, "access.log")
		write(t, log, 0, 2000)
		if got := sameAsWithout(t, dir, cache, Options{}); got != [3]int64{0, 0, 1} {
			t.Errorf("first: %v", got)
		}
		rename(t, log, filepath.Join(dir, "access.log-20261222"))
		if got := sameAsWithout(t, dir, cache, Options{}); got != [3]int64{1, 0, 0} {
			t.Errorf("renamed: %v", got)
		}
		// It has one of its own now, which is used from then on; the old one goes when the cache is trimmed.
		if _, err := os.Stat(filepath.Join(cache.dir, cacheKey(filepath.Join(dir, "access.log-20261222"), false))); err != nil {
			t.Error(err)
		}
		if got := sameAsWithout(t, dir, cache, Options{}); got != [3]int64{1, 0, 0} {
			t.Errorf("again: %v", got)
		}
		cache.trim()
		if files := cacheFiles(t, cache); len(files) != 1 {
			t.Errorf("after trimming: %v", files)
		}
	})
	t.Run("renamed, and a new file", func(t *testing.T) {
		dir, cache := t.TempDir(), newCache(t)
		log := filepath.Join(dir, "access.log")
		write(t, log, 0, 2000)
		sameAsWithout(t, dir, cache, Options{})
		rename(t, log, filepath.Join(dir, "access.log-20261222"))
		write(t, log, 1, 1500)
		if got := sameAsWithout(t, dir, cache, Options{}); got != [3]int64{1, 0, 1} {
			t.Errorf("renamed, and a new one: %v", got)
		}
		if got := sameAsWithout(t, dir, cache, Options{}); got != [3]int64{2, 0, 0} {
			t.Errorf("again: %v", got)
		}
		// With a filter, and counting, the same.
		notFound := func() func(*Line) bool { return func(l *Line) bool { return l.Status() == 404 } }
		if got := sameAsWithout(t, dir, cache, Options{Keep: notFound}); got != [3]int64{2, 0, 0} {
			t.Errorf("with a filter: %v", got)
		}
	})
	t.Run("logrotate", func(t *testing.T) {
		dir, cache := t.TempDir(), newCache(t)
		log := filepath.Join(dir, "access.log")
		write(t, log, 0, 2000)
		sameAsWithout(t, dir, cache, Options{Since: start.Add(time.Hour).UnixNano()}) // made while reading
		// The first night: renamed, not yet gzipped (delaycompress), and a new one.
		first := filepath.Join(dir, "access.log-20261222")
		rename(t, log, first)
		write(t, log, 1, 1500)
		if got := sameAsWithout(t, dir, cache, Options{}); got != [3]int64{1, 0, 1} {
			t.Errorf("the first night: %v", got)
		}
		// During the day the new one grows; it's renamed in the next night, and the one before is gzipped.
		f, err := os.OpenFile(log, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString(cacheDay(start.AddDate(0, 0, 1).Add(20*time.Hour), 300, 9))
		f.Close()
		data, err := os.ReadFile(first)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(first+".gz", gzipped(t, string(data)), 0o644); err != nil {
			t.Fatal(err)
		}
		os.Remove(first)
		rename(t, log, filepath.Join(dir, "access.log-20261223"))
		write(t, log, 2, 1000)
		// The gzipped one and today's are read, yesterday's has grown.
		if got := sameAsWithout(t, dir, cache, Options{}); got != [3]int64{0, 1, 2} {
			t.Errorf("the second night: %v", got)
		}
		if got := sameAsWithout(t, dir, cache, Options{}); got != [3]int64{3, 0, 0} {
			t.Errorf("again: %v", got)
		}
		// What reading will take is known of all three.
		inputs, _ := Inputs([]string{dir})
		if sizes := MeasureWith(inputs, 0, cache, false); sizes.Cached == 0 || sizes.Requests != 2000+1800+1000 {
			t.Errorf("measured: %+v", sizes)
		}
	})
	t.Run("renamed and written over", func(t *testing.T) {
		// The same inode with another start isn't the file that was cached.
		dir, cache := t.TempDir(), newCache(t)
		log := filepath.Join(dir, "access.log")
		write(t, log, 0, 2000)
		sameAsWithout(t, dir, cache, Options{})
		renamed := filepath.Join(dir, "access.log-20261222")
		rename(t, log, renamed)
		write(t, renamed, 5, 2000)
		if got := sameAsWithout(t, dir, cache, Options{}); got != [3]int64{0, 0, 1} {
			t.Errorf("written over: %v", got)
		}
	})
	t.Run("measured after a rename", func(t *testing.T) {
		dir, cache := t.TempDir(), newCache(t)
		log := filepath.Join(dir, "access.log")
		write(t, log, 0, 2000)
		sameAsWithout(t, dir, cache, Options{})
		rename(t, log, filepath.Join(dir, "access.log-20261222"))
		inputs, _ := Inputs([]string{dir})
		if sizes := MeasureWith(inputs, 0, cache, false); sizes.Requests != 2000 {
			t.Errorf("measured: %+v", sizes)
		}
	})
}

// A cache file that's made while reading, as when counting or with a filter, is written as soon as its file is
// read, not after all of them: by the time everything is read, they're there. Not parallel: it changes beforeDone.
func TestCacheWrittenWhenRead(t *testing.T) {
	old := beforeDone
	defer func() { beforeDone = old }()
	dir := cacheFolder(t)
	cache := newCache(t)
	var files []string
	beforeDone = func() { files = cacheFiles(t, cache) }
	readWith(t, dir, cache, Options{Count: func(*Log, []Request) {}})
	if len(files) != 3 {
		t.Errorf("%d cache files when everything was read, not 3", len(files))
	}
	counts(cache)
	if got := sameAsWithout(t, dir, cache, Options{}); got != [3]int64{3, 0, 0} {
		t.Errorf("after counting: %v", got)
	}
}

// The numbering of a cache file's texts gives each different text its own number, in the order they come, past
// growing its table and past a piece of hashes.
func TestNumbering(t *testing.T) {
	t.Parallel()
	file, err := os.CreateTemp(t.TempDir(), "texts")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	n := newNumbering(file)
	const texts = 2*hashPiece + 100
	for round := range 2 {
		for i := range texts {
			text := []byte(fmt.Sprintf("/path/%d", i))
			if id := n.id(text, n.hash(text)); id != uint32(i+1) {
				t.Fatalf("round %d: %q is %d, not %d", round, text, id, i+1)
			}
		}
	}
	if len(n.lengths) != texts || 4*texts >= 3*len(n.slots) {
		t.Errorf("%d texts, %d slots", len(n.lengths), len(n.slots))
	}
}
