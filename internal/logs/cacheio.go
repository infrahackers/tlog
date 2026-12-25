package logs

import (
	"bufio"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"hash/maphash"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
)

// A request in a cache file, recordSize bytes:
//
//	 0  time      int64, Unix nanoseconds
//	 8  took      uint32, as Request keeps it
//	12  status    uint16
//	14  kind      uint8
//	15  offset    uint8, the high bits of where its line starts
//	16  offset    uint32, the low bits
//	20  texts     uint32 each, numbers of the cache file's texts: client, method, host, path, router, agent and
//	              referrer
//
// The texts are those of the line, as they're kept: the router without "@file", long ones cut as
// they are while reading (MaxText and the others).

// cacheFields are the texts of a record, in their order there.
var cacheFields = [...]Field{Client, Method, Host, Path, Router, Agent, Referrer}

func putRecord(b []byte, when int64, took uint32, status uint16, kind Kind, offset int64, ids *[fields]uint32) {
	le := binary.LittleEndian
	le.PutUint64(b[0:], uint64(when))
	le.PutUint32(b[8:], took)
	le.PutUint16(b[12:], status)
	b[14] = byte(kind)
	b[15] = byte(offset >> 32)
	le.PutUint32(b[16:], uint32(offset))
	for i, field := range cacheFields {
		le.PutUint32(b[20+4*i:], ids[field])
	}
}

// recorder writes down, for a cache file that's being made, each request that one reader finds in a block,
// whatever the filter says of it.
type recorder struct {
	texts *numbering
	slots [1 << recorderBits]struct {
		hash [2]uint64
		id   uint32
	}
	out []byte
}

// recorderBits is how many texts a recorder remembers, to find most of them without asking for their number: fewer
// than a reader does, as a reader has one for each cache file that's being made.
const recorderBits = 8

func (rec *recorder) id(b []byte) uint32 {
	if len(b) == 0 {
		return 0
	}
	hash := rec.texts.hash(b)
	slot := &rec.slots[hash[0]&(1<<recorderBits-1)]
	if slot.id != 0 && slot.hash == hash {
		return slot.id
	}
	id := rec.texts.id(b, hash)
	slot.hash, slot.id = hash, id
	return id
}

var recordBuffers = sync.Pool{New: func() any { b := make([]byte, 0, blockSize/256*recordSize); return &b }}

func (rec *recorder) add(f *found, offset int64) {
	var ids [fields]uint32
	for _, field := range cacheFields {
		ids[field] = rec.id(f.texts[field])
	}
	n := len(rec.out)
	rec.out = append(rec.out, make([]byte, recordSize)...)
	putRecord(rec.out[n:], f.time, pack(f.duration), f.status, f.kind, offset, &ids)
}

// numbering numbers the texts of a cache file that's being made, from 1 in the order they come, for several
// readers at once. It keeps only a hash of each, of 128 bits, which no two texts of a log share: the texts
// themselves go to a file of their own as they come, so that reading with a filter doesn't keep the texts of the
// requests it leaves out.
//
// The numbers are found by hash in a table of their own (open addressing), which takes less than a map: a file
// can have millions of different texts, and the numbering of each file that's read is kept until it's read.
type numbering struct {
	seeds   [2]maphash.Seed
	mu      sync.Mutex
	slots   []uint32      // numbers, at the place their hash points to or the next free one after it; 0 is free
	hashes  [][][2]uint64 // of each text, by its number from 1, in pieces of hashPiece
	lengths []uint32      // of each text, by its number from 1
	file    *os.File
	w       *bufio.Writer
	err     error
}

const hashPiece = 1 << 14

func newNumbering(file *os.File) *numbering {
	return &numbering{seeds: [2]maphash.Seed{maphash.MakeSeed(), maphash.MakeSeed()}, slots: make([]uint32, 1<<10),
		file: file, w: bufio.NewWriterSize(file, 64<<10)}
}

// hash is what a text is known by.
func (n *numbering) hash(b []byte) [2]uint64 {
	return [2]uint64{maphash.Bytes(n.seeds[0], b), maphash.Bytes(n.seeds[1], b)}
}

// hashOf is the hash of the text with a number.
func (n *numbering) hashOf(id uint32) [2]uint64 {
	return n.hashes[(id-1)/hashPiece][(id-1)%hashPiece]
}

// id is the number of a text, by its hash.
func (n *numbering) id(b []byte, key [2]uint64) uint32 {
	n.mu.Lock()
	defer n.mu.Unlock()
	mask := uint64(len(n.slots) - 1)
	at := key[0] & mask
	for ; n.slots[at] != 0; at = (at + 1) & mask {
		if id := n.slots[at]; n.hashOf(id) == key {
			return id
		}
	}
	n.lengths = append(n.lengths, uint32(len(b)))
	id := uint32(len(n.lengths))
	if (id-1)%hashPiece == 0 {
		n.hashes = append(n.hashes, make([][2]uint64, 0, hashPiece))
	}
	last := &n.hashes[len(n.hashes)-1]
	*last = append(*last, key)
	n.slots[at] = id
	if 4*len(n.lengths) >= 3*len(n.slots) {
		n.grow()
	}
	if n.err == nil {
		_, n.err = n.w.Write(b)
	}
	return id
}

// grow doubles the table, when it's three quarters full.
func (n *numbering) grow() {
	slots := make([]uint32, 2*len(n.slots))
	mask := uint64(len(slots) - 1)
	for _, id := range n.slots {
		if id == 0 {
			continue
		}
		at := n.hashOf(id)[0] & mask
		for slots[at] != 0 {
			at = (at + 1) & mask
		}
		slots[at] = id
	}
	n.slots = slots
}

// builder makes the cache file of one log file from what's read of it: the requests come in the order of their
// lines, block after block. Its texts are numbered as they come, when it's made while reading (texts); else
// they're written at the end.
type builder struct {
	cache *Cache
	path  string
	head  header
	texts *numbering
	file  *os.File
	w     *bufio.Writer
	crc   uint32
	n     uint64
	err   error
}

// newBuilder starts a cache file; nil when it can't be written. A builder that numbers the texts as they come
// has texts.
func (c *Cache) newBuilder(path string, id identity, gzipped, numbered, noQuery bool) *builder {
	if !c.writable() {
		return nil
	}
	f, err := os.CreateTemp(c.dir, tempPrefix+"*")
	if err != nil {
		c.fail(err)
		return nil
	}
	b := &builder{cache: c, path: path, file: f, w: bufio.NewWriterSize(f, 256<<10)}
	b.head = header{version: cacheVersion, gzipped: gzipped, noQuery: noQuery, identity: id}
	if numbered {
		texts, err := os.CreateTemp(c.dir, tempPrefix+"*")
		if err != nil {
			c.fail(err)
			b.discard()
			return nil
		}
		b.texts = newNumbering(texts)
	}
	if _, err := b.w.Write(make([]byte, headerSize)); err != nil {
		b.fail(err)
		return nil
	}
	return b
}

// seed takes the texts of the cache file that this one continues, so that its requests keep their numbers.
func (b *builder) seed(cf *cached) {
	for i := range uint32(cf.h.texts) {
		text := cf.text(i + 1)
		if b.texts.id(text, b.texts.hash(text)) != i+1 {
			b.fail(errBadCache) // two texts the same: it wasn't written by tlog
			return
		}
	}
}

// write adds requests, as a cache file has them.
func (b *builder) write(records []byte) {
	if b.err != nil {
		return
	}
	if _, err := b.w.Write(records); err != nil {
		b.fail(err)
		return
	}
	b.crc = crc32.Update(b.crc, castagnoli, records)
	b.n += uint64(len(records) / recordSize)
	if len(records)%recordSize != 0 {
		b.fail(errors.New("part of a request")) // can't be: written whole
	}
}

func (b *builder) fail(err error) {
	if b.err == nil {
		b.err = err
		if err != errBadCache {
			b.cache.fail(err)
		}
		b.discard()
	}
}

// discard throws away what was written.
func (b *builder) discard() {
	if b.file != nil {
		b.file.Close()
		os.Remove(b.file.Name())
		b.file = nil
	}
	if b.texts != nil && b.texts.file != nil {
		b.texts.file.Close()
		os.Remove(b.texts.file.Name())
		b.texts.file = nil
	}
}

// finish writes the texts and the header, and puts the file in place. end is where the last whole line that was
// read ends, skipped how many lines weren't a JSON request.
func (b *builder) finish(end int64, skipped int) {
	t := b.texts
	defer func() {
		// The numbers of its texts aren't asked for any more, though a reader may still have a recorder of it:
		// they can go now.
		t.mu.Lock()
		t.slots, t.hashes, t.lengths, t.w = nil, nil, nil, nil
		t.mu.Unlock()
		b.w = nil
	}()
	if b.err != nil {
		return
	}
	if t.err == nil {
		t.err = t.w.Flush()
	}
	if t.err == nil {
		_, t.err = t.file.Seek(0, io.SeekStart)
	}
	if t.err != nil {
		b.fail(t.err)
		return
	}
	b.commit(end, skipped, t.lengths, func(write func([]byte)) {
		buf := make([]byte, 64<<10)
		for {
			n, err := t.file.Read(buf)
			write(buf[:n])
			if err == io.EOF {
				return
			}
			if err != nil {
				b.fail(err)
				return
			}
		}
	})
}

// commit writes the texts (the length of each, from number 1; texts writes them one after another) and the
// header after the requests that were written, and renames the file into place.
func (b *builder) commit(end int64, skipped int, lengths []uint32, texts func(write func([]byte))) {
	h := &b.head
	h.end, h.skipped, h.records, h.texts, h.pathLen, h.crcRecords = end, int64(skipped), b.n, uint64(len(lengths)), uint32(len(b.path)), b.crc
	for _, n := range lengths {
		h.textBytes += uint64(n)
	}
	if h.textBytes >= 1<<32 {
		b.discard() // more than a cache file can number; it's read from the log each time
		return
	}
	crc := uint32(0)
	write := func(p []byte) {
		if b.err == nil {
			crc = crc32.Update(crc, castagnoli, p)
			if _, err := b.w.Write(p); err != nil {
				b.fail(err)
			}
		}
	}
	four := make([]byte, 4)
	for _, n := range lengths {
		binary.LittleEndian.PutUint32(four, n)
		write(four)
	}
	texts(write)
	write([]byte(b.path))
	h.crcTexts = crc
	if b.err != nil {
		return
	}
	if err := b.w.Flush(); err != nil {
		b.fail(err)
		return
	}
	if _, err := b.file.WriteAt(h.marshal(), 0); err != nil {
		b.fail(err)
		return
	}
	name := b.file.Name()
	if err := b.file.Close(); err != nil {
		b.file = nil
		os.Remove(name)
		b.cache.fail(err)
		return
	}
	b.file = nil
	b.discard() // the texts' own file
	if err := os.Rename(name, filepath.Join(b.cache.dir, cacheKey(b.path, b.head.noQuery))); err != nil {
		os.Remove(name)
		b.cache.fail(err)
	}
}

// saveList writes the cache file of a log file from all of its requests, as they were read into a list, in the
// order of their lines: when nothing was left out of them while reading. local and seen are for numbering the
// texts anew, with room for every text of the log's table; seen is one of its own for each file.
func (b *builder) saveList(l *Log, requests *list, stamp uint32, local, seen []uint32, end int64, skipped int) {
	var texts []uint32 // the numbers in the log's table, by their number in the file, from 1
	number := func(id uint32) uint32 {
		if id == 0 {
			return 0
		}
		if seen[id] != stamp {
			seen[id] = stamp
			texts = append(texts, id)
			local[id] = uint32(len(texts))
		}
		return local[id]
	}
	buf := make([]byte, 0, 1<<16)
	for i := range requests.n {
		r := &requests.pieces[i>>pieceBits][i&(pieceLen-1)]
		var ids [fields]uint32
		ids[Client], ids[Method], ids[Host], ids[Path] = number(r.Client), number(l.Method(r)), number(r.Host), number(r.Path)
		ids[Router], ids[Agent], ids[Referrer] = number(l.Router(r)), number(r.Agent), number(r.Referrer)
		n := len(buf)
		buf = buf[:n+recordSize]
		putRecord(buf[n:], r.Time(), r.took, r.Status, r.Kind(), r.Offset(), &ids)
		if len(buf)+recordSize > cap(buf) {
			b.write(buf)
			buf = buf[:0]
		}
	}
	b.write(buf)
	lengths := make([]uint32, len(texts))
	for i, id := range texts {
		lengths[i] = uint32(len(l.Text(id)))
	}
	b.commit(end, skipped, lengths, func(write func([]byte)) {
		buf = buf[:0]
		for _, id := range texts {
			if text := l.Text(id); len(buf)+len(text) <= cap(buf) {
				buf = append(buf, text...)
			} else {
				write(buf)
				buf = append(buf[:0], text...)
			}
		}
		write(buf)
	})
}

// loading is a cache file whose requests the readers are turning into the log's, block after block.
type loading struct {
	*cached
	global []uint32 // the number in the log's table of each of its texts; 0 when it has none yet
	bad    *atomic.Bool
}

// records turns a block of a cache file's requests into the log's: those in the times that are read and that the
// filter keeps, as parse does for lines.
func (p *parser) records(data []byte, source int, from *loading, out []Request) (result read) {
	result = read{requests: out}
	le := binary.LittleEndian
	texts := uint32(from.h.texts)
	f := &p.found
	var ids [fields]uint32
	for ; len(data) >= recordSize; data = data[recordSize:] {
		when := int64(le.Uint64(data))
		if p.since != 0 && when < p.since || p.until != 0 && when >= p.until {
			continue
		}
		kind := Kind(data[14])
		offset := int64(data[15])<<32 | int64(le.Uint32(data[16:]))
		valid := kind <= Nginx && offset < from.h.end && data[15] < 1<<(offsetBits-32)
		for i, field := range cacheFields {
			ids[field] = le.Uint32(data[20+4*i:])
			valid = valid && ids[field] <= texts
		}
		if !valid {
			from.bad.Store(true) // its checksum was right, so it was written wrong: it's made anew next time
			continue
		}
		result.traefik = result.traefik || kind == Traefik
		took := le.Uint32(data[8:])
		if p.keep != nil {
			*f = found{time: when, duration: (&Request{took: took}).Duration(), status: le.Uint16(data[12:]), kind: kind}
			for _, field := range cacheFields {
				if id := ids[field]; id != 0 {
					f.texts[field] = from.text(id)
				}
			}
			if !p.keep(f) {
				continue
			}
		}
		r := request(when, place(source, offset), kind)
		r.took, r.Status = took, le.Uint16(data[12:])
		r.Client, r.Host, r.Path = p.global(from, ids[Client]), p.global(from, ids[Host]), p.global(from, ids[Path])
		r.Agent, r.Referrer = p.global(from, ids[Agent]), p.global(from, ids[Referrer])
		p.short.set(&r, p.global(from, ids[Method]), p.global(from, ids[Router]))
		result.requests = append(result.requests, r)
	}
	return result
}

// global is the number in the log's table of a cache file's text. Several readers may ask at once: they all get
// the same number from the table.
func (p *parser) global(from *loading, id uint32) uint32 {
	if id == 0 {
		return 0
	}
	if g := atomic.LoadUint32(&from.global[id]); g != 0 {
		return g
	}
	g := p.cache.id(from.text(id))
	atomic.StoreUint32(&from.global[id], g)
	return g
}
