package logs

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// spool keeps standard input as it's read, in pieces, to find a request's line again.
type spool struct {
	pieces [][]byte
	size   int64
}

const spoolPiece = 4 << 20

func (s *spool) Write(b []byte) (int, error) {
	for rest := b; len(rest) > 0; {
		if len(s.pieces) == 0 || len(s.pieces[len(s.pieces)-1]) == spoolPiece {
			s.pieces = append(s.pieces, make([]byte, 0, spoolPiece))
		}
		last := &s.pieces[len(s.pieces)-1]
		n := copy((*last)[len(*last):spoolPiece], rest)
		*last = (*last)[:len(*last)+n]
		rest = rest[n:]
	}
	s.size += int64(len(b))
	return len(b), nil
}

// line is the line that starts at offset, without its newline; nil when there's none, or it's longer than MaxLine.
func (s *spool) line(offset int64) []byte {
	if s == nil || offset < 0 || offset >= s.size {
		return nil
	}
	var line []byte
	for i, at := int(offset/spoolPiece), int(offset%spoolPiece); i < len(s.pieces); i, at = i+1, 0 {
		piece := s.pieces[i][at:]
		if end := bytes.IndexByte(piece, '\n'); end >= 0 {
			piece = piece[:end]
			i = len(s.pieces)
		}
		if line = append(line, piece...); len(line) > MaxLine {
			return nil
		}
	}
	return line
}

// list is requests in pieces of pieceLen, which only the last one may not fill.
type list struct {
	pieces [][]Request
	n      int
}

func (l *list) add(requests ...Request) {
	for len(requests) > 0 {
		at := l.n & (pieceLen - 1)
		if at == 0 && l.n>>pieceBits == len(l.pieces) {
			l.pieces = append(l.pieces, make([]Request, pieceLen))
		}
		n := copy(l.pieces[l.n>>pieceBits][at:], requests)
		l.n += n
		requests = requests[n:]
	}
}

// take adds another list's requests, without copying more than it takes to leave no gaps: its pieces become
// this list's.
func (l *list) take(other *list) {
	for i, piece := range other.pieces {
		piece = piece[:min(other.n-i<<pieceBits, pieceLen)]
		if at := l.n & (pieceLen - 1); at != 0 {
			n := copy(l.pieces[len(l.pieces)-1][at:], piece)
			l.n += n
			piece = piece[:copy(piece, piece[n:])]
		}
		if len(piece) > 0 {
			l.pieces = append(l.pieces, piece[:pieceLen])
			l.n += len(piece)
		}
	}
	*other = list{}
}

// blockSize is about how much of an input is handed to a reader at a time: whole lines.
const blockSize = 256 << 10

var (
	blocks  = sync.Pool{New: func() any { b := make([]byte, 0, blockSize); return &b }}
	batches = sync.Pool{New: func() any { b := make([]Request, 0, blockSize/256); return &b }}
)

// fileRead is how much is read at a time where that's up to tlog.
const fileRead = 64 << 10

// cut reads from a reader, which is at offset base of its input, and hands out what it reads in blocks of whole
// lines; only the very last line may be without its end. A line that doesn't fit in MaxLine and a block is not
// handed out but skipped: skipped counts those, and past is where the last of them ended. When reading fails,
// what was read until then is handed out first.
func cut(reader io.Reader, base int64, emit func(base int64, data []byte) error) (past int64, skipped int, err error) {
	data := (*blocks.Get().(*[]byte))[:0]
	for {
		// Fill the block; when it has no end of a line by then, go on in small steps until there's one.
		var failed error
		found := false
		for failed == nil && !found {
			to, known := blockSize, 0
			if len(data) >= blockSize {
				if len(data) >= MaxLine+blockSize {
					break
				}
				to, known = min(len(data)+fileRead, MaxLine+blockSize), len(data) // no end of a line in what's there
				data = slices.Grow(data, to-len(data))
			}
			var n int
			n, failed = reader.Read(data[len(data):to])
			data = data[:len(data)+n]
			found = len(data) >= blockSize && bytes.IndexByte(data[known:], '\n') >= 0
		}
		if failed != nil {
			if len(data) > 0 {
				if err := emit(base, data); err != nil {
					return past, skipped, err
				}
			}
			if failed == io.EOF {
				failed = nil
			}
			return past, skipped, failed
		}
		if !found {
			// A line that's too long: leave it out, up to its end. What's read after its end is less than a
			// block, as what the next block starts with has to be.
			skipped++
			for {
				base += int64(len(data))
				n, err := reader.Read(data[:fileRead])
				data = data[:n]
				if i := bytes.IndexByte(data, '\n'); i >= 0 {
					base += int64(i + 1)
					past = base
					data = data[:copy(data, data[i+1:])]
					break
				}
				if err != nil {
					base += int64(n)
					if err == io.EOF {
						err = nil
					}
					return base, skipped, err
				}
			}
			continue
		}
		end := bytes.LastIndexByte(data, '\n') + 1
		next := (*blocks.Get().(*[]byte))[:0]
		next = append(next, data[end:]...)
		if err := emit(base, data[:end]); err != nil {
			return past, skipped, err
		}
		base += int64(end)
		data = next
	}
}

// recycle gives a block back when it's of the usual size.
func recycle(data []byte) {
	if cap(data) == blockSize {
		data = data[:0]
		blocks.Put(&data)
	}
}

// read is what a block of lines held.
type read struct {
	requests []Request
	end      int64 // where its last whole line ends
	skipped  int
	traefik  bool
	records  []byte // all of its requests, for the cache file that's made of the input; nil when none is
}

// lines reads the lines of a block that starts at base of its input. A line longer than MaxLine is skipped, and
// counted. A last line without a newline is read when it's a whole request already, or when the input can't grow;
// otherwise it's left for later.
func (p *parser) lines(data []byte, source int, base int64, growing bool, out []Request) (result read) {
	result = read{requests: out}
	p.traefik = false
	defer func() { result.traefik = p.traefik }()
	offset := base
	for len(data) > 0 {
		line, whole := data, false
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			line, whole = data[:i+1], true
		}
		data = data[len(line):]
		if len(line) > MaxLine {
			result.skipped++
			offset += int64(len(line))
			continue
		}
		var r Request
		switch ok, kept := p.parse(line, place(source, offset), &r); {
		case kept:
			result.requests = append(result.requests, r)
		case ok:
		case !whole && growing:
			result.end = offset // not whole yet
			return result
		case len(bytes.TrimSpace(line)) > 0:
			result.skipped++
		}
		offset += int64(len(line))
	}
	result.end = offset
	return result
}

// source is one input while it's read: its blocks are read by whoever is free, and put back in their order here.
type source struct {
	index   int
	growing bool // a file that isn't gzipped: its last line may not be whole yet
	gate    *sync.RWMutex
	handed  func(bytes int) // told how much is handed to the readers
	cut     bool            // reading it was stopped before its end
	// counted, when there's progress to tell, adds the bytes read of the file; bytes is how many of this one.
	counted *atomic.Int64
	bytes   int64

	mu        sync.Mutex
	next      int // the block that's next in order
	blocks    int // how many there are in all, once handedAll
	handedAll bool
	waiting   map[int]read
	list
	end     int64
	skipped int
	traefik bool

	// What its reader found.
	stdin *spool
	file  os.FileInfo
	note  string
	err   error
	older bool

	// The cache: save is set when a cache file is to be written of it, path is its absolute path and ident what
	// it was when reading started. build, when not nil, makes that file as it's read, and writes it as soon as all
	// of it is read (saved); without one, it's made from its list after reading. loaded is the cache file it was loaded from, "" for none, and bad is set
	// when a request in it turned out to be wrong. loads is held while a cache file's texts are read and its
	// requests handed out: they're in memory until the readers are done with them, so one file at a time, which
	// keeps all readers busy all the same.
	cache   *Cache
	noQuery bool // its paths are without their query string
	save    bool
	path    string
	ident   identity
	build   *builder
	saved   atomic.Bool
	loaded  string
	bad     atomic.Bool
	loads   chan struct{}
}

// done takes what a block held; the blocks before it may still be busy.
func (s *source) done(seq int, result read) {
	s.mu.Lock()
	s.take(seq, result)
	b := s.finished()
	s.mu.Unlock()
	b.save(s)
}

// readAll is told, by the reader of the input, how many blocks it handed out in all, when it's done with them.
func (s *source) readAll(blocks int) {
	s.mu.Lock()
	s.blocks, s.handedAll = blocks, true
	b := s.finished()
	s.mu.Unlock()
	b.save(s)
}

// finished gives the builder of the input's cache file once all of the input is read and every block of it is
// done, and when the cache file is to be written; nil otherwise. It's given once: the cache file is written right
// away, so that what it takes to make it (the numbers of its texts) isn't kept while the other inputs are read.
// With s.mu held.
func (s *source) finished() *builder {
	b := s.build
	if b == nil || !s.handedAll || s.next < s.blocks || !s.save || s.note != "" || s.cut || s.err != nil ||
		s.loaded != "" && s.bad.Load() {
		return nil
	}
	s.build = nil
	return b
}

// save writes the cache file that a builder made of an input that's read in full.
func (b *builder) save(s *source) {
	if b == nil {
		return
	}
	b.finish(s.end, s.skipped)
	s.saved.Store(true)
}

// take puts what a block held in its place, and adds what's in order by now to the list. With s.mu held.
func (s *source) take(seq int, result read) {
	if s.waiting == nil {
		s.waiting = map[int]read{}
	}
	s.waiting[seq] = result
	for {
		result, ok := s.waiting[s.next]
		if !ok {
			return
		}
		delete(s.waiting, s.next)
		s.next++
		s.add(result.requests...)
		if result.records != nil {
			if s.build != nil {
				s.build.write(result.records)
			}
			records := result.records[:0]
			recordBuffers.Put(&records)
		}
		s.end = max(s.end, result.end)
		s.skipped += result.skipped
		s.traefik = s.traefik || result.traefik
		requests := result.requests[:0]
		batches.Put(&requests)
	}
}

// Progress is how far reading is: Read tells it a few times a second, and when an input is done.
type Progress struct {
	Done, Inputs int // inputs read, of all
	Requests     int // found so far
	// Read is how many bytes of the files were read (of a gzipped file: before unpacking), of Size, all their
	// sizes together. Size is 0 when that isn't known: from standard input. A file that grows while it's read
	// can take Read past Size.
	Read, Size int64
}

// progressEvery is how often Read tells how far it is.
const progressEvery = 100 * time.Millisecond

// Options are what Read can be asked.
type Options struct {
	// Since and Until leave out the requests that started before Since, or at or after Until (Unix nanoseconds,
	// 0 for no limit), while reading, so that they take no memory. A file that was last written before Since
	// isn't read at all: a line is written when its request ends, so none of its requests started later.
	Since, Until int64
	// Keep, when not nil, leaves out more of the requests in those times while reading: it gives each reader a
	// question of its own to ask about every request, and those it says no to take no memory. The same is asked
	// of what Follow reads later. Kept is what was asked, for telling: the log has it.
	Keep     func() func(*Line) bool
	Kept     string
	Progress func(Progress)
	// Country gives the code of the country of a client, "" for none; nil when there's no country database. It's
	// called once for each different client.
	Country func(client string) string
	// ASN gives the provider of a client, as "AS64496 Example Networks", "" for none; nil when there's no ASN
	// database. It's called once for each different client, as Country.
	ASN     func(client string) string
	Context context.Context // to stop reading; nil for none
	// Over, when not nil, is asked as often as Progress is told, and each time another checkEvery bytes were
	// read, whether reading takes more memory than it may. When it does, nothing more is read while Ask decides
	// whether to go on, and Over isn't asked again. They're called one at a time, but not by the caller's
	// goroutine.
	Over func() bool
	Ask  func(Progress) Decision
	// Cache, when not nil, keeps what's read of each file, to be loaded from there the next time: see Cache.
	Cache *Cache
	// Count, when not nil, is handed the requests instead of the log: each reader gives it what it read of a
	// block, as it's read, and the log keeps none of them (its Len is 0), so that its memory is that of the
	// different texts only. For what only needs totals, such as a summary. It's called by several readers at
	// once, in no particular order; the requests are only good during the call, and are those that the log
	// would have had.
	Count func(log *Log, requests []Request)
	// NoQueryString leaves the query string (from the first ?) out of the paths while reading, so that the
	// different paths take less memory where there are many queries. The filter asks about the paths without
	// it, and so does what's followed later. The cache has cache files of their own for it, with the paths cut:
	// loading those takes less too.
	NoQueryString bool
	// KeepInput keeps a copy of standard input as it's read, so that Raw finds the lines of its requests again;
	// without it, Raw gives nil for those. For what shows a request's line, such as the browser's details: the
	// copy takes as much memory as the input.
	KeepInput bool
}

// Decision is what to do when reading takes more memory than it may.
type Decision int

const (
	GoOn Decision = iota // read the rest
	Stop                 // keep what's read so far: the log is Stopped
)

// checkEvery is how many bytes of lines are read between two looks at the memory, besides those at the ticks:
// reading can go at a gigabyte a second, and a tenth of a second is then a lot.
const checkEvery = 4 << 20

// beforeDone is for the tests: called when everything is read, before the watching ends.
var beforeDone = func() {}

// margin is how much older than Since a file's last write has to be for the file to be left out: file systems
// keep that time less exactly than the log does.
const margin = time.Minute

type block struct {
	source *source
	seq    int
	base   int64
	data   []byte
	// loading, when not nil, is the cache file whose requests data is; else data is lines.
	loading *loading
}

// Read reads the inputs into one log. The inputs are read several at a time, in blocks of lines that as many
// readers as there are processors turn into requests. A file from a folder that's gone by the time it's read
// (rotated away) and a gzipped file that's cut short don't stop it: they're in the log's Notes.
func Read(inputs []Input, stdin io.Reader, options Options) (*Log, error) {
	if len(inputs) > maxInputs {
		return nil, fmt.Errorf("%d files are more than can be read at once (%d)", len(inputs), maxInputs)
	}
	outer := options.Context
	if outer == nil {
		outer = context.Background()
	}
	// Stopping at the memory limit ends the reading as stopping from outside does, but keeps what was read.
	ctx, stopReading := context.WithCancel(outer)
	defer stopReading()
	var gate sync.RWMutex // held for writing while Ask decides: no reader hands out more
	log := &Log{
		Strings: newTable(), Inputs: slices.Clone(inputs), Since: options.Since, Until: options.Until, short: newShorts(),
	}
	if options.Keep != nil {
		log.keep, log.Kept = options.Keep, options.Kept
	}
	log.NoQueryString = options.NoQueryString
	procs := max(runtime.GOMAXPROCS(0), 1)
	work := make(chan block, procs)
	var total atomic.Int64
	var workers sync.WaitGroup
	for range procs {
		workers.Add(1)
		go func() {
			defer workers.Done()
			p := &parser{cache: &cache{table: log.Strings}, short: newShortCache(log.short), since: options.Since, until: options.Until,
				noQuery: options.NoQueryString}
			if options.Keep != nil {
				p.keep = options.Keep()
			}
			recorders := map[*builder]*recorder{} // of the cache files being made, each with what this reader saw
			for b := range work {
				out := *batches.Get().(*[]Request)
				var result read
				if b.loading != nil {
					result = p.records(b.data, b.source.index, b.loading, out[:0])
					recycleLoad(b.data)
				} else {
					p.rec = nil
					if bl := b.source.build; bl != nil {
						if p.rec = recorders[bl]; p.rec == nil {
							if len(recorders) >= 2*procs {
								clear(recorders) // of files that are done by now, mostly
							}
							p.rec = &recorder{texts: bl.texts}
							recorders[bl] = p.rec
						}
						p.rec.out = (*recordBuffers.Get().(*[]byte))[:0]
					}
					result = p.lines(b.data, b.source.index, b.base, b.source.growing, out[:0])
					if p.rec != nil {
						result.records, p.rec.out = p.rec.out, nil
					}
					recycle(b.data)
				}
				total.Add(int64(len(result.requests)))
				if options.Count != nil && len(result.requests) > 0 {
					options.Count(log, result.requests)
					result.requests = result.requests[:0]
				}
				b.source.done(b.seq, result)
			}
		}()
	}

	sources := make([]*source, len(inputs))
	var readers sync.WaitGroup
	var mu sync.Mutex
	done := 0
	var bytesRead atomic.Int64
	sizes, size := make([]int64, len(inputs)), int64(0)
	watched := options.Over != nil && options.Ask != nil
	if options.Progress != nil || watched {
		size = inputSizes(inputs, sizes)
	}
	progress := func() Progress { // with mu held
		return Progress{Done: done, Inputs: len(inputs), Requests: int(total.Load()), Read: bytesRead.Load(), Size: size}
	}
	report := func() { // with mu held
		if options.Progress != nil {
			options.Progress(progress())
		}
	}
	// The memory is looked at by the readers, every checkEvery bytes, and at the ticks: one at a time.
	var stoppedEarly atomic.Bool
	var checking sync.Mutex
	asked := !watched
	check := func() {
		checking.Lock()
		defer checking.Unlock()
		if asked || !options.Over() {
			return
		}
		mu.Lock()
		now := progress()
		mu.Unlock()
		if now.Done == now.Inputs {
			return // everything is read already: there's nothing to stop
		}
		asked = true
		gate.Lock()
		if options.Ask(now) == Stop {
			stoppedEarly.Store(true)
			stopReading()
		}
		gate.Unlock()
	}
	var unchecked atomic.Int64
	handed := func(bytes int) {
		if watched && unchecked.Add(int64(bytes)) >= checkEvery {
			unchecked.Store(0)
			check()
		}
	}
	limit := make(chan struct{}, procs)
	// Without anything left out while reading, a file's cache file is made from its list afterwards; else as it's
	// read, with every request. Requests that are counted are in no list.
	whole := options.Since == 0 && options.Until == 0 && options.Keep == nil && options.Count == nil
	cache := options.Cache
	if !cache.ready() {
		cache = nil
	}
	loads := make(chan struct{}, 1)
	defer func() {
		for _, s := range sources {
			if s != nil && s.build != nil {
				s.build.discard()
			}
		}
	}()
	for i, in := range inputs {
		sources[i] = &source{index: i, growing: !in.Stdin() && !in.gzipped(), gate: &gate, handed: handed,
			noQuery: options.NoQueryString}
		if !in.Stdin() {
			sources[i].cache, sources[i].loads = cache, loads
		}
		if options.Progress != nil || watched {
			sources[i].counted = &bytesRead
		}
		readers.Add(1)
		go func() {
			defer readers.Done()
			limit <- struct{}{}
			defer func() { <-limit }()
			sources[i].read(ctx, in, stdin, options.Since, options.KeepInput, whole, work)
			if options.Progress != nil || watched {
				// What wasn't read of it (left out for since:, gone, cut short) counts as done.
				bytesRead.Add(max(sizes[i]-sources[i].bytes, 0))
				mu.Lock()
				done++
				report()
				mu.Unlock()
			}
		}()
	}
	ticking := func() {} // ends the telling and the watching, and waits for an answer that's still asked for
	if options.Progress != nil || watched {
		stop, stopped := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(stopped)
			tick := time.NewTicker(progressEvery)
			defer tick.Stop()
			for {
				select {
				case <-stop:
					return
				case <-tick.C:
					check()
					mu.Lock()
					report()
					mu.Unlock()
				}
			}
		}()
		var once sync.Once
		ticking = func() { once.Do(func() { close(stop); <-stopped }) }
		defer ticking()
	}
	readers.Wait()
	close(work)
	workers.Wait()
	beforeDone()
	ticking()
	if options.Progress != nil && outer.Err() == nil {
		// Once more, with all requests: the readers can still be busy when the last input is told to be done,
		// which loading from the cache nearly always is.
		mu.Lock()
		report()
		mu.Unlock()
	}
	if err := outer.Err(); err != nil {
		return nil, err
	}
	// Stopped is a log that misses something: when the answer came after the last line was read, it's whole.
	log.Stopped = stoppedEarly.Load() && slices.ContainsFunc(sources, func(s *source) bool { return s.cut })

	for _, s := range sources {
		if s.err != nil {
			return nil, s.err
		}
	}
	if cache != nil && !log.Stopped {
		saveCaches(log, sources, whole, cache)
	}
	for i, s := range sources {
		log.Skipped += s.skipped
		log.Routes = log.Routes || s.traefik
		if s.older {
			log.Older++
		}
		if s.file != nil && !log.Stopped {
			log.tails = append(log.tails, tail{source: i, offset: s.end, file: s.file})
		}
		if s.note != "" {
			log.Notes = append(log.Notes, s.note)
		}
		log.Inputs[i].stdin = s.stdin
	}
	// The inputs one after another, the one that starts first in front: whatever order they were given in, that's
	// nearly the order of time.
	inOrder := slices.DeleteFunc(slices.Clone(sources), func(s *source) bool { return s.n == 0 })
	slices.SortStableFunc(inOrder, func(a, b *source) int {
		return cmp.Compare(a.pieces[0][0].Time(), b.pieces[0][0].Time())
	})
	for _, s := range inOrder {
		log.take(&s.list)
	}
	log.order(0)
	log.country.of, log.asn.of = options.Country, options.ASN
	log.locate(0)
	if log.Stopped {
		log.Notes = append(log.Notes, "reading was stopped at the memory limit: this is not the whole log")
	}
	return log, nil
}

// read reads one input, handing its blocks to the readers: from its cache file, as far as that has it, and the
// rest from the input. keep keeps a copy of standard input (Options.KeepInput).
func (s *source) read(ctx context.Context, in Input, stdin io.Reader, since int64, keep, whole bool, work chan<- block) {
	seq := 0
	defer func() { s.readAll(seq) }()
	if ctx.Err() != nil {
		s.cut = true
		return
	}
	name := in.Path
	var reader io.Reader
	var file *os.File
	start := int64(0) // where reading starts: after what the cache file had
	if in.Stdin() {
		name = "standard input"
		reader = stdin
		if keep {
			s.stdin = &spool{}
			reader = io.TeeReader(stdin, s.stdin)
		}
	} else {
		if since != 0 {
			if info, ok := in.regular(); ok && info.ModTime().Add(margin).UnixNano() < since {
				s.older = true
				if s.growing {
					s.file, s.end = info, info.Size() // followed from here on
				}
				return
			}
		}
		f, err := in.open()
		if err != nil && in.listed && !errors.Is(err, os.ErrPermission) {
			// Rotated away or replaced between listing the folder and reading it.
			s.note = err.Error()
			return
		}
		if err != nil {
			s.err = err
			return
		}
		defer f.Close()
		file, reader = f, f
		if s.cache != nil {
			var done bool
			if start, done = s.fromCache(ctx, f, in, whole, work, &seq); done {
				return
			}
			if start > 0 {
				if _, err := f.Seek(start, io.SeekStart); err != nil {
					s.err = fmt.Errorf("%s: %w", name, err)
					return
				}
			}
		}
		if s.counted != nil {
			reader = &counter{r: f, source: s}
		}
		if in.gzipped() {
			z, err := gzip.NewReader(bufio.NewReaderSize(reader, fileRead))
			if err != nil {
				s.note = fmt.Sprintf("%s: %v", name, err)
				return
			}
			defer z.Close()
			reader = z
		}
	}
	past, skipped, err := cut(reader, start, func(base int64, data []byte) error {
		if base+int64(len(data)) > maxSize {
			return errTooLarge
		}
		s.handed(len(data))
		s.gate.RLock() // waits while it's asked whether to go on
		s.gate.RUnlock()
		if err := ctx.Err(); err != nil {
			return err
		}
		select {
		case work <- block{source: s, seq: seq, base: base, data: data}:
			seq++
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	s.mu.Lock()
	s.end = max(s.end, past)
	s.skipped += skipped
	s.mu.Unlock()
	switch {
	case err != nil && ctx.Err() != nil:
		s.cut = true
		return
	case err != nil && in.gzipped():
		// Cut short or damaged, as while logrotate is still writing it: what could be read is kept.
		s.note = fmt.Sprintf("%s: %v (read up to there)", name, err)
	case err != nil:
		s.err = fmt.Errorf("%s: %w", name, err)
	}
	if file != nil && s.growing {
		if info, err := file.Stat(); err == nil {
			s.file = info
		}
	}
}

// maxSize is MaxSize; the tests have a smaller one.
var maxSize int64 = MaxSize

// errTooLarge is an input that has more than a request can say where its line is.
var errTooLarge = fmt.Errorf("it's larger than %d GB, which is the most of one file that tlog can read", MaxSize>>30)

// counter counts the bytes read of a source's file, for Progress.
type counter struct {
	r      io.Reader
	source *source
}

func (c *counter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.source.bytes += int64(n)
	c.source.counted.Add(int64(n))
	return n, err
}

// inputSizes puts the size of each input's file in sizes and gives them together; 0 when one is standard input,
// whose size isn't known. A file that can't be looked at counts as 0: reading it says why.
func inputSizes(inputs []Input, sizes []int64) int64 {
	var total int64
	for i, in := range inputs {
		if in.Stdin() {
			return 0
		}
		if info, ok := in.regular(); ok {
			sizes[i] = info.Size()
			total += sizes[i]
		}
	}
	return total
}
