package logs

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

// loadChunk is how many requests of a cache file are handed to a reader at a time.
const loadChunk = blockSize / 256 // as many as a block of lines has, about: a batch has room for them

var loadBuffers = sync.Pool{New: func() any { b := make([]byte, loadChunk*recordSize); return &b }}

func recycleLoad(data []byte) {
	if cap(data) == loadChunk*recordSize {
		data = data[:cap(data)]
		loadBuffers.Put(&data)
	}
}

// lineBytes is about how many bytes of lines a request in a cache file stands for, to look at the memory as often
// as while reading lines.
const lineBytes = 400

// fromCache loads a file from its cache file, when it has one that's still of it: all of it when the file is the
// same (done), or what the cache file has of it when the file grew since, and the rest is read from start on.
// Otherwise start is 0, and the file is read in full. Either way, a cache file is made of it when it isn't the
// same as its cache file.
func (s *source) fromCache(ctx context.Context, f *os.File, in Input, whole bool, work chan<- block, seq *int) (start int64, done bool) {
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return 0, false
	}
	path, err := filepath.Abs(in.Path)
	if err != nil {
		return 0, false
	}
	id, ok := identify(f, info)
	if !ok {
		return 0, false
	}
	s.path, s.ident, s.save = path, id, true
	cf := s.cache.open(path, in.gzipped(), s.noQuery)
	defer func() { cf.close() }()
	grown, fits := false, false
	if cf != nil {
		if fits, grown = cf.fits(id, f); !fits {
			cf.close()
			cf = nil
		}
	}
	// A file that was renamed, as logrotate does to access.log, has the cache file of its old name: the same
	// device, inode and start. It's loaded from there, and gets one of its own.
	madeFor := path
	if cf == nil {
		if cf = s.cache.moved(path, id, f, in.gzipped(), s.noQuery); cf != nil {
			_, grown = cf.fits(id, f)
			madeFor = cf.path
		}
	}
	building := func() {
		if s.build != nil {
			s.build.discard()
			s.build = nil
		}
		if !whole {
			s.build = s.cache.newBuilder(path, id, in.gzipped(), true, s.noQuery)
		}
	}
	if cf == nil || grown {
		building()
	}
	if cf == nil {
		s.cache.read.Add(1)
		return 0, false
	}
	// The texts and the requests are checked before any is used: a damaged cache file is read from the log.
	s.loads <- struct{}{}
	defer func() { <-s.loads }()
	ok = cf.readTexts(madeFor)
	var copy func([]byte) error
	if ok && grown && s.build != nil {
		s.build.seed(cf)
		copy = func(b []byte) error {
			s.build.write(b) // when writing fails, loading goes on without it
			return nil
		}
	}
	if !ok || !cf.checkRecords(copy) {
		cf.close()
		cf = nil
		building()
		s.cache.read.Add(1)
		return 0, false
	}
	s.loaded = cf.name
	if !s.load(ctx, &loading{cached: cf, global: make([]uint32, cf.h.texts+1), bad: &s.bad}, info, work, seq) {
		return 0, true
	}
	s.mu.Lock()
	s.end = cf.h.end
	s.skipped += int(cf.h.skipped)
	s.mu.Unlock()
	if !grown {
		s.cache.loaded.Add(1)
		s.save = false
		cf.touch()
		if madeFor != path {
			s.cache.copyAs(cf, path)
		}
		if s.growing {
			s.file = info
		}
		return 0, true
	}
	s.cache.grown.Add(1)
	return cf.h.end, false
}

// fits reports whether a cache file is of a log file, as it is now: the same, or grown since (not gzipped, the
// same file, larger, and starting the same).
func (cf *cached) fits(id identity, f *os.File) (fits, grown bool) {
	h := &cf.h
	switch {
	case h.identity == id:
		return true, false
	case !h.gzipped && h.dev == id.dev && h.ino == id.ino && id.size > h.size && h.end <= id.size && samePrint(f, h):
		return true, true
	}
	return false, false
}

// samePrint reports whether a file starts as it did when its cache file was made.
func samePrint(f *os.File, h *header) bool {
	print, ok := fingerprint(f, h.printLen)
	return ok && print == h.print
}

// load hands the requests of the cache file to the readers; false when it was stopped, or failed.
func (s *source) load(ctx context.Context, lo *loading, info os.FileInfo, work chan<- block, seq *int) bool {
	records := int64(lo.h.records)
	// How far it is: as much of the file as the requests that are handed out are of all.
	covered := lo.h.end
	if !s.growing {
		covered = info.Size() // gzipped: of the packed file
	}
	r := io.NewSectionReader(lo.file, headerSize, records*recordSize)
	for handed := int64(0); handed < records; {
		data := (*loadBuffers.Get().(*[]byte))[:min(records-handed, loadChunk)*recordSize]
		if _, err := io.ReadFull(r, data); err != nil {
			// It was read whole a moment ago: what was handed out is kept.
			lo.bad.Store(true)
			s.note = fmt.Sprintf("%s: its cache file can't be read (%v): not all of it is read", s.path, err)
			return false
		}
		n := int64(len(data) / recordSize)
		s.handed(int(n * lineBytes))
		s.gate.RLock() // waits while it's asked whether to go on
		s.gate.RUnlock()
		select {
		case work <- block{source: s, seq: *seq, data: data, loading: lo}:
			*seq++
		case <-ctx.Done():
			s.cut = true
			return false
		}
		if ctx.Err() != nil {
			s.cut = true
			return false
		}
		handed += n
		if s.counted != nil {
			now := covered * handed / records
			s.counted.Add(now - s.bytes)
			s.bytes = now
		}
	}
	return true
}

// saveCaches writes the cache files of the inputs that were read from the logs, now that everything is read.
func saveCaches(log *Log, sources []*source, whole bool, cache *Cache) {
	saved := false
	var local, seen []uint32
	for i, s := range sources {
		if s.loaded != "" && s.bad.Load() {
			// What was left out of it isn't in the list either: the next time the file is read in full.
			os.Remove(s.loaded)
			continue
		}
		if !s.save || s.note != "" || s.cut || s.err != nil {
			continue
		}
		if s.build != nil {
			s.build.finish(s.end, s.skipped)
			s.build = nil
			saved = true
			continue
		}
		if !whole {
			continue
		}
		b := cache.newBuilder(s.path, s.ident, !s.growing, false, s.noQuery)
		if b == nil {
			continue
		}
		if local == nil {
			local, seen = make([]uint32, log.Strings.Len()), make([]uint32, log.Strings.Len())
		}
		b.saveList(log, &s.list, uint32(i+1), local, seen, s.end, s.skipped)
		saved = true
	}
	if saved {
		cache.trim()
	}
}
