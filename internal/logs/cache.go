package logs

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// The cache keeps, for each log file that was read, its requests in tlog's own compact form, so that a next run
// reads them from there instead of the JSON again: a file that's the same is only loaded, one that grew is loaded
// and read from where it was read up to, anything else is read again in full and written anew. It holds every
// request of a file, whatever was asked: the filter, and since: and until:, are applied while loading, so that
// one cache serves every filter and command. Standard input is never cached.
//
// A cache file is, in this order:
//
//	header    headerSize bytes: see header
//	requests  recordSize bytes each, in the order of their lines in the file
//	lengths   a uint32 for each text, the length of text 1, 2 and so on; 0 is ""
//	texts     the texts one after another
//	path      the log file's absolute path
//
// All numbers are little-endian. A cache file is named after a hash of the log file's path, so that the paths
// themselves aren't in the names, and is written in full to a temporary file that's then renamed into place: two
// runs at once each see a whole file, or none.

// Cache is the folder that keeps what was read of the log files. It's safe for use by several readers at once.
type Cache struct {
	dir   string
	limit int64 // the most that all cache files may take together; 0 for no limit

	once   sync.Once
	usable bool // the folder is there and is tlog's own

	// How the files were read, for the tests: all from their cache file, from it and the rest from the file,
	// or from the file alone.
	loaded, grown, read atomic.Int64

	mu      sync.Mutex
	failed  bool   // writing failed once: it isn't tried again
	warning string // what to tell about it, once
	told    bool
}

// DefaultCacheSize is the most that the cache files may take together, unless TLOG_CACHE_SIZE says otherwise.
const DefaultCacheSize = 1 << 30

// CacheDir is where the cache is: TLOG_CACHE when it's set, "" when that's "off"; for root /var/cache/tlog, for
// others the user's cache folder ($XDG_CACHE_HOME or ~/.cache, on macOS ~/Library/Caches) with tlog in it.
func CacheDir() (string, error) {
	switch dir := os.Getenv("TLOG_CACHE"); {
	case dir == "off":
		return "", nil
	case dir != "":
		return filepath.Abs(dir)
	}
	if os.Geteuid() == 0 {
		return "/var/cache/tlog", nil
	}
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "tlog"), nil
}

// NewCache gives the cache in a folder, which is made when it's first used; limit is the most that its files
// may take together, 0 for no limit.
func NewCache(dir string, limit int64) *Cache { return &Cache{dir: dir, limit: limit} }

// Dir is the cache's folder.
func (c *Cache) Dir() string { return c.dir }

// Limit is the most that the cache files may take together; 0 for no limit.
func (c *Cache) Limit() int64 { return c.limit }

// Warning is what went wrong with the cache, once: "" when nothing did, or when it was told already. tlog goes on
// without the cache then.
func (c *Cache) Warning() string {
	if c == nil {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.told || c.warning == "" {
		return ""
	}
	c.told = true
	return c.warning
}

// fail turns writing off, and keeps what to tell about it.
func (c *Cache) fail(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.failed {
		c.failed = true
		c.warning = fmt.Sprintf("the cache in %s can't be used, tlog goes on without it: %v", c.dir, err)
	}
}

// ready makes the folder when it isn't there, and reports whether it can be used: it has to be a folder of the
// user that tlog runs as, that nobody else can write in, as its files decide what tlog shows.
func (c *Cache) ready() bool {
	if c == nil {
		return false
	}
	c.once.Do(func() {
		if err := os.MkdirAll(c.dir, 0o700); err != nil {
			c.fail(err)
			return
		}
		info, err := os.Lstat(c.dir)
		if err != nil {
			c.fail(err)
			return
		}
		if !info.IsDir() {
			c.fail(errors.New("it isn't a folder"))
			return
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
			c.fail(errors.New("it belongs to another user"))
			return
		}
		if perm := info.Mode().Perm(); perm&0o022 != 0 {
			c.fail(fmt.Errorf("others can write in it (mode %04o)", perm))
			return
		}
		c.usable = true
	})
	return c.usable
}

// writable reports whether cache files may be written.
func (c *Cache) writable() bool {
	if !c.ready() {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.failed
}

const (
	cacheMagic   = "tlogreq\x00"
	cacheVersion = 3 // 2: clients such as ::ffff:203.0.113.7 are kept as 203.0.113.7; 3: hosts and methods are cut
	headerSize   = 128
	recordSize   = 48
	// printBytes is how much of the start of a log file its fingerprint is taken of.
	printBytes = 4 << 10
	cacheExt   = ".tlc"
	tempPrefix = ".tmp-"
	// staleTemp is how old a temporary file has to be to be taken for one that was left behind.
	staleTemp = time.Hour
)

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// identity is what tells whether a log file is still the one that was cached, and how far.
type identity struct {
	dev, ino    uint64
	size, mtime int64
	printLen    uint32 // how many bytes of its start the fingerprint is of: printBytes, or all of a smaller file
	print       [16]byte
}

// header is the start of a cache file.
type header struct {
	version uint32
	gzipped bool
	noQuery bool // its paths are without their query strings: see Options.NoQueryString
	identity
	end        int64 // where the last whole line that was read ends: from there on it wasn't read
	skipped    int64 // lines that aren't a JSON request
	records    uint64
	texts      uint64 // how many texts, "" not counted
	textBytes  uint64
	pathLen    uint32
	crcRecords uint32
	crcTexts   uint32 // of the lengths, the texts and the path
}

func (h *header) marshal() []byte {
	b := make([]byte, headerSize)
	copy(b, cacheMagic)
	le := binary.LittleEndian
	le.PutUint32(b[8:], h.version)
	flags := uint32(0)
	if h.gzipped {
		flags |= 1
	}
	if h.noQuery {
		flags |= 2
	}
	le.PutUint32(b[12:], flags)
	le.PutUint64(b[16:], h.dev)
	le.PutUint64(b[24:], h.ino)
	le.PutUint64(b[32:], uint64(h.size))
	le.PutUint64(b[40:], uint64(h.mtime))
	le.PutUint64(b[48:], uint64(h.end))
	le.PutUint64(b[56:], uint64(h.skipped))
	le.PutUint64(b[64:], h.records)
	le.PutUint64(b[72:], h.texts)
	le.PutUint64(b[80:], h.textBytes)
	le.PutUint32(b[88:], h.pathLen)
	le.PutUint32(b[92:], h.printLen)
	copy(b[96:112], h.print[:])
	le.PutUint32(b[112:], h.crcRecords)
	le.PutUint32(b[116:], h.crcTexts)
	le.PutUint32(b[124:], crc32.Checksum(b[:124], castagnoli))
	return b
}

var errBadCache = errors.New("not a cache file of this version, or a damaged one")

// unmarshal reads a header, and checks it against the size of the whole cache file.
func (h *header) unmarshal(b []byte, fileSize int64) error {
	le := binary.LittleEndian
	if len(b) < headerSize || string(b[:8]) != cacheMagic || le.Uint32(b[124:]) != crc32.Checksum(b[:124], castagnoli) {
		return errBadCache
	}
	*h = header{
		version: le.Uint32(b[8:]), gzipped: le.Uint32(b[12:])&1 != 0, noQuery: le.Uint32(b[12:])&2 != 0,
		identity: identity{
			dev: le.Uint64(b[16:]), ino: le.Uint64(b[24:]), size: int64(le.Uint64(b[32:])), mtime: int64(le.Uint64(b[40:])),
			printLen: le.Uint32(b[92:]),
		},
		end: int64(le.Uint64(b[48:])), skipped: int64(le.Uint64(b[56:])), records: le.Uint64(b[64:]),
		texts: le.Uint64(b[72:]), textBytes: le.Uint64(b[80:]), pathLen: le.Uint32(b[88:]),
		crcRecords: le.Uint32(b[112:]), crcTexts: le.Uint32(b[116:]),
	}
	copy(h.print[:], b[96:112])
	if h.version != cacheVersion || le.Uint32(b[12:]) > 3 {
		return errBadCache
	}
	// The sizes have to add up to the file's, before anything is made for them: each is less than the file.
	limit := uint64(fileSize)
	if h.records > limit/recordSize || h.texts > limit/4 || h.texts >= 1<<32-1 || h.textBytes > limit ||
		h.textBytes >= 1<<32 || uint64(h.pathLen) > limit || h.end < 0 || h.end > MaxSize || h.skipped < 0 ||
		h.printLen > printBytes || h.size < 0 {
		return errBadCache
	}
	if headerSize+h.records*recordSize+h.texts*4+h.textBytes+uint64(h.pathLen) != limit {
		return errBadCache
	}
	return nil
}

// textsAt is where the lengths of the texts start.
func (h *header) textsAt() int64 { return headerSize + int64(h.records)*recordSize }

// textsLen is how long the lengths, the texts and the path are together.
func (h *header) textsLen() int64 { return int64(h.texts)*4 + int64(h.textBytes) + int64(h.pathLen) }

// key is the name of the cache file of a log file, by a hash of its absolute path. Read without query strings,
// it's another one: it has other paths.
func cacheKey(path string, noQuery bool) string {
	if noQuery {
		path += "\x00no query string"
	}
	sum := sha256.Sum256([]byte(path))
	return fmt.Sprintf("%x", sum[:16]) + cacheExt
}

// identify tells a log file by what the system says about it and by the start of it.
func identify(f *os.File, info os.FileInfo) (identity, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return identity{}, false
	}
	id := identity{dev: uint64(st.Dev), ino: uint64(st.Ino), size: info.Size(), mtime: info.ModTime().UnixNano()}
	id.printLen = uint32(min(info.Size(), printBytes))
	print, ok := fingerprint(f, id.printLen)
	id.print = print
	return id, ok
}

// fingerprint is a hash of the first n bytes of a file.
func fingerprint(f *os.File, n uint32) ([16]byte, bool) {
	var print [16]byte
	data := make([]byte, n)
	if _, err := f.ReadAt(data, 0); err != nil && !(errors.Is(err, io.EOF) && n == 0) {
		return print, false
	}
	sum := sha256.Sum256(data)
	copy(print[:], sum[:])
	return print, true
}

// cached is a cache file that's open for loading.
type cached struct {
	file  *os.File
	name  string
	path  string // the log file it was made of, when it was found by its identity (moved)
	size  int64
	h     header
	texts []byte   // all of the texts, one after another
	ends  []uint32 // where each text ends in texts; text i (from 1) starts where i-1 ends
}

// open opens the cache file of a log file and checks its header; nil when there's none that can be used.
func (c *Cache) open(path string, gzipped, noQuery bool) *cached {
	if !c.ready() {
		return nil
	}
	return c.openName(filepath.Join(c.dir, cacheKey(path, noQuery)), gzipped, noQuery)
}

// openName opens a cache file by its name, and checks its header.
func (c *Cache) openName(name string, gzipped, noQuery bool) *cached {
	f, err := os.Open(name)
	if err != nil {
		return nil
	}
	cf := &cached{file: f, name: name}
	info, err := f.Stat()
	b := make([]byte, headerSize)
	if err != nil || !info.Mode().IsRegular() || info.Size() < headerSize {
		f.Close()
		return nil
	}
	if _, err := io.ReadFull(f, b); err != nil || cf.h.unmarshal(b, info.Size()) != nil || cf.h.gzipped != gzipped ||
		cf.h.noQuery != noQuery {
		f.Close()
		return nil
	}
	cf.size = info.Size()
	return cf
}

// moved finds the cache file of a log file that was renamed: one that was made of another path, of the same
// device and inode, with the same start, and that fits the file as it is now (see fits); nil when there's none.
// It's only looked for when the file's own cache file doesn't fit, by the headers of the cache files.
func (c *Cache) moved(path string, id identity, f *os.File, gzipped, noQuery bool) *cached {
	return c.search(path, gzipped, noQuery, func(cf *cached) bool {
		fits, _ := cf.fits(id, f)
		return fits
	})
}

// search goes through the cache files, but for path's own, for one of the same kind (gzipped, without query
// strings) whose log file had the same device and inode, and that match says yes to; nil when there's none. The
// one it gives knows the path it was made for.
func (c *Cache) search(path string, gzipped, noQuery bool, match func(cf *cached) bool) *cached {
	if !c.ready() {
		return nil
	}
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		return nil
	}
	own := cacheKey(path, noQuery)
	for _, e := range entries {
		if !e.Type().IsRegular() || !strings.HasSuffix(e.Name(), cacheExt) || e.Name() == own {
			continue
		}
		cf := c.openName(filepath.Join(c.dir, e.Name()), gzipped, noQuery)
		if cf == nil {
			continue
		}
		if match(cf) {
			if made, ok := cachedPath(cf.name, cf.size); ok && made != path {
				cf.path = made
				return cf
			}
		}
		cf.close()
	}
	return nil
}

// copyAs writes a cache file anew for another path of its log file: the same requests and texts, with that path.
// When that can't be done, the log file has none, and is loaded from where it was found again.
func (c *Cache) copyAs(cf *cached, path string) {
	if !c.writable() {
		return
	}
	f, err := os.CreateTemp(c.dir, tempPrefix+"*")
	if err != nil {
		c.fail(err)
		return
	}
	done := false
	defer func() {
		if !done {
			f.Close()
			os.Remove(f.Name())
		}
	}()
	h := cf.h
	h.pathLen = uint32(len(path))
	w := bufio.NewWriterSize(f, 256<<10)
	w.Write(make([]byte, headerSize))
	if _, err := io.Copy(w, io.NewSectionReader(cf.file, headerSize, int64(h.records)*recordSize)); err != nil {
		return
	}
	crc := crc32.New(castagnoli)
	texts := io.NewSectionReader(cf.file, h.textsAt(), int64(h.texts)*4+int64(h.textBytes))
	if _, err := io.Copy(io.MultiWriter(w, crc), texts); err != nil {
		return
	}
	io.WriteString(io.MultiWriter(w, crc), path)
	h.crcTexts = crc.Sum32()
	if err := w.Flush(); err != nil {
		c.fail(err)
		return
	}
	if _, err := f.WriteAt(h.marshal(), 0); err != nil {
		c.fail(err)
		return
	}
	if err := f.Close(); err != nil {
		c.fail(err)
		return
	}
	done = true
	if err := os.Rename(f.Name(), filepath.Join(c.dir, cacheKey(path, h.noQuery))); err != nil {
		os.Remove(f.Name())
		c.fail(err)
	}
}

// readTexts reads the texts of a cache file and checks them, and that the file is of path.
func (cf *cached) readTexts(path string) bool {
	h := &cf.h
	data := make([]byte, h.textsLen())
	if _, err := cf.file.ReadAt(data, h.textsAt()); err != nil || crc32.Checksum(data, castagnoli) != h.crcTexts {
		return false
	}
	if string(data[len(data)-int(h.pathLen):]) != path {
		return false
	}
	// The lengths become where each text ends, in the same memory.
	n := int(h.texts)
	ends := make([]uint32, n+1)
	at := uint64(0)
	for i := range n {
		at += uint64(binary.LittleEndian.Uint32(data[4*i:]))
		if at > h.textBytes {
			return false
		}
		ends[i+1] = uint32(at)
	}
	if at != h.textBytes {
		return false
	}
	cf.ends = ends
	cf.texts = data[4*n : 4*n+int(h.textBytes)]
	return true
}

// text is a text of the cache file by its number there.
func (cf *cached) text(id uint32) []byte { return cf.texts[cf.ends[id-1]:cf.ends[id]] }

// checkRecords reads all requests of a cache file to check them against their checksum; copy, when not nil, is
// given them as they're read.
func (cf *cached) checkRecords(copy func([]byte) error) bool {
	r := io.NewSectionReader(cf.file, headerSize, int64(cf.h.records)*recordSize)
	buf := make([]byte, recordSize<<14) // whole requests: copy is given those
	crc := uint32(0)
	for {
		n, err := io.ReadFull(r, buf)
		crc = crc32.Update(crc, castagnoli, buf[:n])
		if copy != nil && n > 0 {
			if copy(buf[:n]) != nil {
				return false
			}
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
		if err != nil {
			return false
		}
	}
	return crc == cf.h.crcRecords
}

// touch marks a cache file as used now: the least recently used ones are removed first.
func (cf *cached) touch() {
	now := time.Now()
	os.Chtimes(cf.name, now, now)
}

func (cf *cached) close() {
	if cf != nil {
		cf.file.Close()
	}
}

// known gives, for the memory that reading a log file will take, how many requests its cache file has and how
// much of the file they are, without reading them; false when there's no cache file that's still of this file.
func (c *Cache) known(in Input, info os.FileInfo, noQuery bool) (records, bytes int64, ok bool) {
	st, isUnix := info.Sys().(*syscall.Stat_t)
	path, err := filepath.Abs(in.Path)
	if c == nil || !isUnix || err != nil {
		return 0, 0, false
	}
	fits := func(cf *cached) bool {
		h := &cf.h
		return h.dev == uint64(st.Dev) && h.ino == uint64(st.Ino) && info.Size() >= h.size &&
			!(in.gzipped() && (info.Size() != h.size || info.ModTime().UnixNano() != h.mtime))
	}
	cf := c.open(path, in.gzipped(), noQuery)
	if cf != nil && !fits(cf) {
		cf.close()
		cf = nil
	}
	if cf == nil {
		cf = c.search(path, in.gzipped(), noQuery, fits) // renamed
	}
	if cf == nil {
		return 0, 0, false
	}
	defer cf.close()
	return int64(cf.h.records), cf.h.end, true
}

// trim removes the cache files of log files that are gone, temporary files that were left behind, and then the
// least recently used cache files, until they take no more than the limit together.
func (c *Cache) trim() {
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		return
	}
	type entry struct {
		name  string
		size  int64
		mtime time.Time
	}
	var kept []entry
	total := int64(0)
	for _, e := range entries {
		name := filepath.Join(c.dir, e.Name())
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if strings.HasPrefix(e.Name(), tempPrefix) {
			if time.Since(info.ModTime()) > staleTemp {
				os.Remove(name)
			}
			continue
		}
		if !strings.HasSuffix(e.Name(), cacheExt) {
			continue
		}
		if path, ok := cachedPath(name, info.Size()); !ok {
			os.Remove(name)
			continue
		} else if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			os.Remove(name)
			continue
		}
		kept = append(kept, entry{name, info.Size(), info.ModTime()})
		total += info.Size()
	}
	if c.limit <= 0 || total <= c.limit {
		return
	}
	slices.SortFunc(kept, func(a, b entry) int { return a.mtime.Compare(b.mtime) })
	for _, e := range kept {
		if total <= c.limit {
			break
		}
		if os.Remove(e.name) == nil {
			total -= e.size
		}
	}
}

// cachedPath reads which log file a cache file is of; false when it isn't a cache file of this version.
func cachedPath(name string, size int64) (string, bool) {
	f, err := os.Open(name)
	if err != nil {
		return "", false
	}
	defer f.Close()
	b := make([]byte, headerSize)
	var h header
	if _, err := io.ReadFull(f, b); err != nil || h.unmarshal(b, size) != nil {
		return "", false
	}
	path := make([]byte, h.pathLen)
	if _, err := f.ReadAt(path, size-int64(h.pathLen)); err != nil {
		return "", false
	}
	return string(path), true
}
