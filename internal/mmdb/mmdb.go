// Package mmdb reads MMDB files (.mmdb), the format of DB-IP's and others' databases of addresses: a search tree on
// the bits of an address, whose leaves point into a section of typed values.
//
// Such a file comes from outside and is read by whoever runs tlog, so nothing in it is trusted: every place and
// size it names is checked against the file, and how much one value can make the reader do is limited. A damaged
// or made-up file gives an error or nothing found, never a crash.
package mmdb

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"syscall"
	"time"
)

const (
	// MaxSize is the largest file that's read; a country database is under 10 MiB.
	MaxSize = 256 << 20
	// The most entries a map or an array may have, and the most values that are read for one record, pointers
	// included: a country's record has a few dozen.
	maxItems   = 1000
	maxDecoded = 10000
	maxDepth   = 32
	// The most bytes of text and the like that one record may hold, counted again each time a pointer leads to
	// the same ones: without it, a small file could ask for a great deal of memory.
	maxBytes = 1 << 20
	// The metadata is at the end of the file, within this many bytes.
	metadataMax = 128 << 10
	separator   = 16 // zero bytes between the tree and the data
)

// marker is what the format has before the metadata; the name in it is the format's, not whose database it is.
var marker = []byte("\xab\xcd\xefMaxMind.com")

// Metadata is what a database says about itself.
type Metadata struct {
	Type        string            // database_type, such as DBIP-Country-Lite
	Description map[string]string // by language
	Built       time.Time         // zero when the file doesn't say
	IPVersion   int               // 4 or 6
	NodeCount   int
	RecordSize  int // 24, 28 or 32 bits
}

// DB is a database, held in memory.
type DB struct {
	Metadata
	data      []byte // the whole file
	nodeBytes int
	dataStart int  // where the values start, which pointers count from
	dataEnd   int  // where the metadata starts
	ipv4Start uint // the node where IPv4 addresses start in an IPv6 tree
}

// Open reads a database file. The file may be in a folder that others can write, while it's read by root: so a
// link isn't followed, something that isn't a regular file (a pipe, a device) isn't waited for or read, and its
// size is checked before it's read.
func Open(path string) (*DB, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EMLINK) {
			return nil, fmt.Errorf("%s: a link, which isn't followed for a database", path)
		}
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", path)
	}
	if info.Size() > MaxSize {
		return nil, fmt.Errorf("%s: %d MiB is more than a database of addresses is expected to be (%d MiB)", path,
			info.Size()>>20, MaxSize>>20)
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxSize+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(data) > MaxSize {
		return nil, fmt.Errorf("%s: larger than %d MiB", path, MaxSize>>20)
	}
	db, err := New(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return db, nil
}

// New reads a database from the bytes of its file, which it keeps.
func New(data []byte) (*DB, error) {
	tail := data[max(len(data)-metadataMax, 0):]
	at := bytes.LastIndex(tail, marker)
	if at < 0 {
		return nil, errors.New("not an MMDB file")
	}
	db := &DB{data: data, dataEnd: len(data) - len(tail) + at}
	start := db.dataEnd + len(marker)
	value, _, err := (&decoder{data: data, base: start, left: maxDecoded}).value(start, 0)
	if err != nil {
		return nil, fmt.Errorf("its metadata: %w", err)
	}
	meta, _ := value.(map[string]any)
	number := func(key string) int {
		n, _ := meta[key].(uint64)
		return int(min(n, math.MaxInt32))
	}
	db.NodeCount, db.RecordSize, db.IPVersion = number("node_count"), number("record_size"), number("ip_version")
	db.Type, _ = meta["database_type"].(string)
	if epoch, ok := meta["build_epoch"].(uint64); ok && epoch > 0 && epoch < 1<<40 {
		db.Built = time.Unix(int64(epoch), 0)
	}
	if descriptions, ok := meta["description"].(map[string]any); ok {
		db.Description = map[string]string{}
		for language, text := range descriptions {
			if text, ok := text.(string); ok {
				db.Description[language] = text
			}
		}
	}
	if db.RecordSize != 24 && db.RecordSize != 28 && db.RecordSize != 32 {
		return nil, fmt.Errorf("records of %d bits", db.RecordSize)
	}
	if db.IPVersion != 4 && db.IPVersion != 6 {
		return nil, fmt.Errorf("IP version %d", db.IPVersion)
	}
	db.nodeBytes = db.RecordSize / 4
	tree := int64(db.NodeCount) * int64(db.nodeBytes)
	if tree+separator > int64(db.dataEnd) {
		return nil, errors.New("cut off: its search tree doesn't fit in the file")
	}
	db.dataStart = int(tree) + separator
	// IPv4 addresses are in an IPv6 tree as ::a.b.c.d: at the node after 96 zero bits.
	if db.IPVersion == 6 {
		for i := 0; i < 96 && db.ipv4Start < uint(db.NodeCount); i++ {
			db.ipv4Start = db.record(db.ipv4Start, 0)
		}
	}
	return db, nil
}

// record is the left (bit 0) or right record of a node, which has to be one of the tree's.
func (db *DB) record(node uint, bit byte) uint {
	at := int(node) * db.nodeBytes
	b := db.data[at : at+db.nodeBytes]
	switch db.RecordSize {
	case 24:
		if bit == 0 {
			return uint(b[0])<<16 | uint(b[1])<<8 | uint(b[2])
		}
		return uint(b[3])<<16 | uint(b[4])<<8 | uint(b[5])
	case 28:
		if bit == 0 {
			return uint(b[3]&0xf0)<<20 | uint(b[0])<<16 | uint(b[1])<<8 | uint(b[2])
		}
		return uint(b[3]&0x0f)<<24 | uint(b[4])<<16 | uint(b[5])<<8 | uint(b[6])
	}
	if bit == 0 {
		return uint(binary.BigEndian.Uint32(b))
	}
	return uint(binary.BigEndian.Uint32(b[4:]))
}

// Find gives the place of the record of an address: a number that's the same for all addresses with that record,
// to give to Record. ok is false when the database has nothing for the address.
func (db *DB) Find(address netip.Addr) (place int, ok bool) {
	address = address.Unmap()
	if !address.IsValid() || address.Is6() && db.IPVersion == 4 {
		return 0, false
	}
	node, count := uint(0), uint(db.NodeCount)
	if address.Is4() {
		node = db.ipv4Start
	}
	for _, b := range address.AsSlice() {
		for bit := 7; bit >= 0 && node < count; bit-- {
			node = db.record(node, b>>bit&1)
		}
	}
	// The node count itself means that there's nothing; less than that, that the tree is deeper than an address.
	// More than fits in the file is checked before it's added up, for where an int is 32 bits.
	if node <= count || node-count < separator || node-count >= uint(db.dataEnd) {
		return 0, false
	}
	place = int(node-count) - separator + db.dataStart
	if place >= db.dataEnd {
		return 0, false
	}
	return place, true
}

// Record reads the record at a place that Find gave: a map[string]any as a rule, with as values string, uint64,
// int64, bool, float64, []byte, []any and map[string]any; nil for a type that isn't known here.
func (db *DB) Record(place int) (any, error) {
	if place < db.dataStart || place >= db.dataEnd {
		return nil, fmt.Errorf("no record at %d", place)
	}
	value, _, err := (&decoder{data: db.data[:db.dataEnd], base: db.dataStart, left: maxDecoded}).value(place, 0)
	return value, err
}

// Lookup is the record of an address; nil when there's none.
func (db *DB) Lookup(address netip.Addr) (any, error) {
	place, ok := db.Find(address)
	if !ok {
		return nil, nil
	}
	return db.Record(place)
}

// decoder reads values.
type decoder struct {
	data []byte
	base int // what pointers count from
	left int // how many values may still be read
	used int // how many bytes of text were read
}

func bad(at int, what string) error { return fmt.Errorf("damaged at %d: %s", at, what) }

// value reads the value at a place, and gives where the next one starts.
func (d *decoder) value(at, depth int) (value any, next int, err error) {
	if d.left--; d.left < 0 {
		return nil, 0, bad(at, "more values than a record has")
	}
	if depth > maxDepth {
		return nil, 0, bad(at, "values too deep in each other")
	}
	if at < 0 || at >= len(d.data) {
		return nil, 0, bad(at, "past the end")
	}
	control := d.data[at]
	kind, size := int(control>>5), int(control&0x1f)
	start := at
	at++
	if kind == 1 { // a pointer to a value elsewhere
		n := size>>3 + 1
		if at+n > len(d.data) {
			return nil, 0, bad(start, "past the end")
		}
		target := 0
		for _, b := range d.data[at : at+n] {
			target = target<<8 | int(b)
		}
		switch n {
		case 1:
			target |= (size & 7) << 8
		case 2:
			target = target | (size&7)<<16 + 2048
		case 3:
			target = target | (size&7)<<24 + 526336
		}
		if target > len(d.data) {
			return nil, 0, bad(start, "points past the end")
		}
		value, _, err = d.value(d.base+target, depth+1)
		return value, at + n, err
	}
	if kind == 0 { // the type is in the next byte
		if at >= len(d.data) {
			return nil, 0, bad(start, "past the end")
		}
		kind = 7 + int(d.data[at])
		at++
	}
	if size >= 29 {
		n := size - 28
		if at+n > len(d.data) {
			return nil, 0, bad(start, "past the end")
		}
		size = [...]int{0, 29, 285, 65821}[n]
		more := 0
		for _, b := range d.data[at : at+n] {
			more = more<<8 | int(b)
		}
		size += more
		at += n
	}
	switch kind {
	case 7, 11: // a map, an array: the size is how many entries
		if size > maxItems {
			return nil, 0, bad(start, "too many entries")
		}
		if kind == 11 {
			items := make([]any, 0, min(size, 16))
			for range size {
				var item any
				if item, at, err = d.value(at, depth+1); err != nil {
					return nil, 0, err
				}
				items = append(items, item)
			}
			return items, at, nil
		}
		entries := make(map[string]any, min(size, 16))
		for range size {
			var key, item any
			if key, at, err = d.value(at, depth+1); err != nil {
				return nil, 0, err
			}
			name, ok := key.(string)
			if !ok {
				return nil, 0, bad(at, "a name that isn't text")
			}
			if item, at, err = d.value(at, depth+1); err != nil {
				return nil, 0, err
			}
			entries[name] = item
		}
		return entries, at, nil
	case 14: // a boolean: the size is the value
		return size != 0, at, nil
	}
	end := at + size
	if end > len(d.data) {
		return nil, 0, bad(start, "past the end")
	}
	payload := d.data[at:end]
	if d.used += size; d.used > maxBytes {
		return nil, 0, bad(start, "more text than a record has")
	}
	switch kind {
	case 2:
		return string(payload), end, nil
	case 4:
		return bytes.Clone(payload), end, nil
	case 5, 6, 9: // uint16, uint32, uint64
		if size > 8 {
			return nil, 0, bad(start, "a number of more than 8 bytes")
		}
		n := uint64(0)
		for _, b := range payload {
			n = n<<8 | uint64(b)
		}
		return n, end, nil
	case 8: // int32
		if size > 4 {
			return nil, 0, bad(start, "a number of more than 4 bytes")
		}
		n := uint32(0)
		for _, b := range payload {
			n = n<<8 | uint32(b)
		}
		if size == 4 {
			return int64(int32(n)), end, nil
		}
		return int64(n), end, nil
	case 3:
		if size != 8 {
			return nil, 0, bad(start, "a double that isn't 8 bytes")
		}
		return math.Float64frombits(binary.BigEndian.Uint64(payload)), end, nil
	case 15:
		if size != 4 {
			return nil, 0, bad(start, "a float that isn't 4 bytes")
		}
		return float64(math.Float32frombits(binary.BigEndian.Uint32(payload))), end, nil
	}
	// Anything else (a 128-bit number, or a type from after this was written) is passed over.
	return nil, end, nil
}
