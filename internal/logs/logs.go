// Package logs reads access logs in JSON, Traefik's (accessLog.format json) and nginx's (a log_format with escape=json
// and fields such as srcip, uri and request_time): files given on the command line, a folder with today's access.log
// and the rotated ones (access.log-YYYYMMDD or access.log.1, gzipped or not), or standard input, into one list of
// requests, oldest first. It also follows the files that aren't gzipped as they grow.
//
// Lines that aren't a JSON request, such as those from before the log was switched to JSON, are skipped and
// counted, and so is a line longer than MaxLine. A request keeps only what tlog shows in its lists, with long
// texts cut at MaxText; its line, found by file and offset, gives the rest.
package logs

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

// logName matches logrotate's names: access.log, with dateext access.log-20261222 and access.log-20261221.gz, and
// without it access.log.1 and access.log.2.gz.
var logName = regexp.MustCompile(`^access\.log(?:-(\d{8})|\.(\d+))?(?:\.gz)?$`)

const (
	// MaxLine is the longest line that's read; a longer one is skipped without being kept, so that a file with one
	// endless line can't fill the memory.
	MaxLine = 1 << 20
	// MaxText is how many bytes of a path, an agent or a referrer are kept; the line has the rest.
	MaxText = 2048
	// Cut ends a text that was longer than MaxText.
	Cut = "…"
)

// Kind is the log a request came from.
type Kind uint8

const (
	Traefik Kind = iota
	Nginx
)

// Request is one line of the log, with what the lists, the filter and the summary need.
type Request struct {
	Time     int64 // Unix nanoseconds, when the request started
	Client   string
	Method   string
	Host     string
	Path     string
	Router   string // Traefik's router, without "@file"; "" when no route matched, and for nginx
	Agent    string
	Referrer string
	Status   int
	Duration time.Duration
	Size     int64
	Source   int32 // the index of its input in Log.Inputs
	Offset   int64 // where its line starts in that input
	Kind     Kind
}

// NoRoute reports whether Traefik found no route for the request; nginx has no routes.
func (r *Request) NoRoute() bool { return r.Kind == Traefik && r.Router == "" }

// When is the request's start time.
func (r *Request) When() time.Time { return time.Unix(0, r.Time) }

// Input is something to read: a file, or standard input (Path "-").
type Input struct {
	Path   string
	listed bool   // found in a folder, not named by the user
	stdin  *spool // standard input, kept to find a request's line again
}

// Stdin reports whether the input is standard input.
func (in Input) Stdin() bool { return in.Path == "-" }

func (in Input) gzipped() bool { return strings.HasSuffix(in.Path, ".gz") }

// open opens the input's file. A file that was found in a folder has to be a regular file, and is opened without
// following a link: whoever can write in the log folder shouldn't be able to make tlog, which is often run as
// root, read something else or wait for a pipe. A file the user named may be a link.
func (in Input) open() (*os.File, error) {
	if !in.listed {
		return os.Open(in.Path)
	}
	f, err := os.OpenFile(in.Path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ELOOP) {
		return nil, fmt.Errorf("%s: %w", in.Path, errNotRegular)
	}
	if err != nil {
		return nil, err
	}
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("%s: %w", in.Path, errNotRegular)
	}
	return f, nil
}

var errNotRegular = errors.New("not a regular file")

// Inputs turns command line arguments into inputs: a folder becomes its log files, oldest first; "-" is standard
// input; anything else is a file.
func Inputs(args []string) ([]Input, error) {
	var inputs []Input
	for _, arg := range args {
		if arg == "-" {
			inputs = append(inputs, Input{Path: "-"})
			continue
		}
		info, err := os.Stat(arg)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			inputs = append(inputs, Input{Path: arg})
			continue
		}
		files, err := Folder(arg)
		if err != nil {
			return nil, err
		}
		if len(files) == 0 {
			return nil, fmt.Errorf("%s: no access.log files", arg)
		}
		for _, path := range files {
			inputs = append(inputs, Input{Path: path, listed: true})
		}
	}
	return inputs, nil
}

// Folder lists the access log files in a folder, oldest first: the rotated days by their date, today's file last.
func Folder(dir string) ([]string, error) { return matching(dir, logName) }

// Rotated lists a log file and its rotated copies (name.1, name.2.gz, name-20261222 and so on), oldest first.
func Rotated(path string) ([]string, error) {
	name := regexp.MustCompile(`^` + regexp.QuoteMeta(filepath.Base(path)) + `(?:-(\d{8})|\.(\d+))?(?:\.gz)?$`)
	return matching(filepath.Dir(path), name)
}

// matching lists the files in a folder whose name matches, oldest first; the pattern's first group is a date, the
// second a number.
func matching(dir string, logName *regexp.Regexp) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	type found struct {
		key  int64 // oldest first: the numbered ones (a higher number is older), then by date, then access.log
		name string
	}
	var files []found
	for _, entry := range entries {
		match := logName.FindStringSubmatch(entry.Name())
		if match == nil || !entry.Type().IsRegular() {
			continue
		}
		key := int64(math.MaxInt64)
		if match[1] != "" {
			key, _ = strconv.ParseInt(match[1], 10, 64)
		} else if match[2] != "" {
			n, _ := strconv.ParseInt(match[2], 10, 64)
			key = -n
		}
		files = append(files, found{key, entry.Name()})
	}
	slices.SortFunc(files, func(a, b found) int {
		return cmp.Or(cmp.Compare(a.key, b.key), cmp.Compare(a.name, b.name))
	})
	paths := make([]string, len(files))
	for i, file := range files {
		paths[i] = filepath.Join(dir, file.name)
	}
	return paths, nil
}

// Log is everything read, oldest request first.
type Log struct {
	Requests []*Request
	Inputs   []Input
	Skipped  int      // lines that aren't a JSON request
	Routes   bool     // there are Traefik requests, which have routes
	Notes    []string // files that couldn't be read, or not to their end
	tails    []tail
	table    *table
	follower *parser
}

// tail is how far a file that can grow has been read.
type tail struct {
	source int
	offset int64 // the end of its last whole line
	file   os.FileInfo
}

// entry is the part of a line that's kept: Traefik's fields, and nginx's.
type entry struct {
	StartUTC              string
	ClientHost            string
	DownstreamStatus      int
	RequestMethod         string
	RequestHost           string
	RequestPath           string
	RouterName            string
	Duration              int64
	DownstreamContentSize int64
	Agent                 string `json:"request_User-Agent"`
	Referrer              string `json:"request_Referer"`

	Time        string `json:"time"`
	SourceIP    string `json:"srcip"`
	Host        string `json:"host"`
	Method      string `json:"method"`
	URI         string `json:"uri"`
	Args        string `json:"args"`
	Status      loose  `json:"status"`
	Bytes       loose  `json:"bytes"`
	RequestTime loose  `json:"request_time"`
	Referer     string `json:"referer"`
	UserAgent   string `json:"user_agent"`
}

// loose is a value that may be written as a string or as a number, as nginx's log_format leaves to its writer.
type loose string

func (l *loose) UnmarshalJSON(data []byte) error {
	if len(data) > 0 && data[0] == '"' {
		var s string
		err := json.Unmarshal(data, &s)
		*l = loose(s)
		return err
	}
	*l = loose(data)
	return nil
}

// parser turns lines into requests; each reader has its own.
type parser struct {
	share  *sharer
	values [slots]value
	buf    []byte
	path   []byte
}

// Parse turns a line into a request, or nil when it isn't a JSON request of Traefik or nginx.
func Parse(line []byte, source int32, offset int64) *Request {
	return new(parser).parse(line, source, offset)
}

func (p *parser) parse(line []byte, source int32, offset int64) *Request {
	line = bytes.TrimSpace(line)
	if len(line) == 0 || line[0] != '{' {
		return nil
	}
	r, sure := p.quick(line)
	if !sure {
		r = p.slow(line)
	}
	if r != nil {
		r.Source, r.Offset = source, offset
	}
	return r
}

// text shares a short text: a client, a method, a host or a router.
func (p *parser) text(b []byte) string { return p.share.share(b) }

// long shares a text that can be as long as its sender likes (a path, an agent, a referrer), cut at MaxText.
func (p *parser) long(b []byte) string {
	if len(b) > MaxText {
		n := MaxText
		for n > 0 && !utf8.RuneStart(b[n]) {
			n--
		}
		b = append(b[:n:n], Cut...)
	}
	return p.share.share(b)
}

// The slots that hold a text.
var texts = [...]int{sStartUTC, sClientHost, sMethod, sHost, sPath, sRouter, sAgent, sReferrer, nTime, nSrcIP, nHost,
	nMethod, nURI, nArgs, nReferer, nUserAgent}

// quick reads a line with scan. sure is false for a line that's unusual in any way; slow reads that one.
func (p *parser) quick(line []byte) (r *Request, sure bool) {
	v := &p.values
	if cap(p.buf) < len(line) {
		p.buf = make([]byte, 0, 2*len(line)) // room for every decoded text, so that decode never moves it
	}
	if !scan(line, v) || !decode(v, p.buf) {
		return nil, false
	}
	for _, s := range texts {
		if v[s].kind == 'n' {
			return nil, false
		}
	}
	status, ok1 := v[sStatus].integer()
	duration, ok2 := v[sDuration].integer()
	size, ok3 := v[sSize].integer()
	if !ok1 || !ok2 || !ok3 {
		return nil, false
	}
	if len(v[sStartUTC].raw) > 0 {
		start, ok := when(v[sStartUTC].raw)
		if !ok {
			return nil, true
		}
		return &Request{
			Time:     start,
			Client:   p.text(v[sClientHost].raw),
			Method:   p.text(v[sMethod].raw),
			Host:     p.text(v[sHost].raw),
			Path:     p.long(v[sPath].raw),
			Router:   p.text(bytes.TrimSuffix(v[sRouter].raw, []byte("@file"))),
			Agent:    p.long(v[sAgent].raw),
			Referrer: p.long(v[sReferrer].raw),
			Status:   int(status),
			Duration: time.Duration(duration),
			Size:     size,
		}, true
	}
	if len(v[nTime].raw) == 0 || len(v[nSrcIP].raw) == 0 || len(v[nURI].raw) == 0 {
		return nil, true
	}
	end, ok := when(v[nTime].raw)
	if !ok {
		return nil, true
	}
	code, err := strconv.Atoi(string(v[nStatus].raw))
	if err != nil {
		return nil, true
	}
	sent, _ := strconv.ParseInt(string(v[nBytes].raw), 10, 64)
	seconds, _ := strconv.ParseFloat(string(v[nRequestTime].raw), 64)
	path := v[nURI].raw
	if len(v[nArgs].raw) > 0 {
		p.path = append(append(append(p.path[:0], path...), '?'), v[nArgs].raw...)
		path = p.path
	}
	return &Request{
		Time:     end,
		Client:   p.text(v[nSrcIP].raw),
		Method:   p.text(v[nMethod].raw),
		Host:     p.text(v[nHost].raw),
		Path:     p.long(path),
		Agent:    p.long(v[nUserAgent].raw),
		Referrer: p.long(v[nReferer].raw),
		Status:   code,
		Duration: took(seconds),
		Size:     sent,
		Kind:     Nginx,
	}, true
}

// slow reads a line with encoding/json.
func (p *parser) slow(line []byte) *Request {
	var e entry
	if json.Unmarshal(line, &e) != nil {
		return nil
	}
	switch {
	case e.StartUTC != "":
		return p.traefik(&e)
	case e.Time != "" && e.SourceIP != "" && e.URI != "":
		return p.nginx(&e)
	}
	return nil
}

func (p *parser) traefik(e *entry) *Request {
	start, ok := when([]byte(e.StartUTC))
	if !ok {
		return nil
	}
	return &Request{
		Time:     start,
		Client:   p.text([]byte(e.ClientHost)),
		Method:   p.text([]byte(e.RequestMethod)),
		Host:     p.text([]byte(e.RequestHost)),
		Path:     p.long([]byte(e.RequestPath)),
		Router:   p.text([]byte(strings.TrimSuffix(e.RouterName, "@file"))),
		Agent:    p.long([]byte(e.Agent)),
		Referrer: p.long([]byte(e.Referrer)),
		Status:   e.DownstreamStatus,
		Duration: time.Duration(e.Duration),
		Size:     e.DownstreamContentSize,
	}
}

// nginx: time is when the request ended ($time_iso8601), in whole seconds; it's taken as its start, which it is
// for all but slow requests.
func (p *parser) nginx(e *entry) *Request {
	end, ok := when([]byte(e.Time))
	if !ok {
		return nil
	}
	status, err := strconv.Atoi(string(e.Status))
	if err != nil {
		return nil
	}
	size, _ := strconv.ParseInt(string(e.Bytes), 10, 64)
	seconds, _ := strconv.ParseFloat(string(e.RequestTime), 64)
	path := e.URI
	if e.Args != "" {
		path += "?" + e.Args
	}
	return &Request{
		Time:     end,
		Client:   p.text([]byte(e.SourceIP)),
		Method:   p.text([]byte(e.Method)),
		Host:     p.text([]byte(e.Host)),
		Path:     p.long([]byte(path)),
		Agent:    p.long([]byte(e.UserAgent)),
		Referrer: p.long([]byte(e.Referer)),
		Status:   status,
		Duration: took(seconds),
		Size:     size,
		Kind:     Nginx,
	}
}

// took turns nginx's request_time, in seconds, into a duration; a number that can't be one counts as none.
func took(seconds float64) time.Duration {
	if !(seconds >= 0 && seconds < 1e9) {
		return 0
	}
	return time.Duration(seconds * float64(time.Second))
}

// spool keeps standard input as it's read, in pieces, to find a request's line again.
type spool struct {
	pieces [][]byte
	size   int64
}

const pieceSize = 4 << 20

func (s *spool) Write(b []byte) (int, error) {
	for rest := b; len(rest) > 0; {
		if len(s.pieces) == 0 || len(s.pieces[len(s.pieces)-1]) == pieceSize {
			s.pieces = append(s.pieces, make([]byte, 0, pieceSize))
		}
		last := &s.pieces[len(s.pieces)-1]
		n := copy((*last)[len(*last):pieceSize], rest)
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
	for i, at := int(offset/pieceSize), int(offset%pieceSize); i < len(s.pieces); i, at = i+1, 0 {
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

// part is what one input gave.
type part struct {
	parser   *parser
	requests []*Request
	skipped  int
	tail     *tail
	stdin    *spool
	note     string
	err      error
}

// Progress is told how many inputs are read and how many requests they held.
type Progress func(done, inputs, requests int)

// Read reads the inputs, several at a time, into one log. A file from a folder that's gone by the time it's read
// (rotated away) and a gzipped file that's cut short don't stop it: they're in the log's Notes.
func Read(inputs []Input, stdin io.Reader, progress Progress) (*Log, error) {
	shared := newTable()
	parts := make([]part, len(inputs))
	var wg sync.WaitGroup
	var mu sync.Mutex
	done, total := 0, 0
	limit := make(chan struct{}, max(runtime.GOMAXPROCS(0), 1))
	for i, in := range inputs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			limit <- struct{}{}
			defer func() { <-limit }()
			parts[i] = readInput(in, int32(i), stdin, shared)
			if progress != nil {
				mu.Lock()
				done++
				total += len(parts[i].requests)
				progress(done, len(inputs), total)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	log := &Log{Inputs: slices.Clone(inputs), table: shared}
	count := 0
	for i := range parts {
		if parts[i].err != nil {
			return nil, parts[i].err
		}
		count += len(parts[i].requests)
	}
	log.Requests = make([]*Request, 0, count)
	for i, p := range parts {
		log.Routes = log.Routes || slices.ContainsFunc(p.requests, func(r *Request) bool { return r.Kind == Traefik })
		log.Requests = append(log.Requests, p.requests...)
		log.Skipped += p.skipped
		if p.tail != nil {
			log.tails = append(log.tails, *p.tail)
		}
		if p.note != "" {
			log.Notes = append(log.Notes, p.note)
		}
		log.Inputs[i].stdin = p.stdin
	}
	// Each file is nearly in order already (a line is written when its request ends).
	slices.SortStableFunc(log.Requests, func(a, b *Request) int { return cmp.Compare(a.Time, b.Time) })
	return log, nil
}

func readInput(in Input, source int32, stdin io.Reader, shared *table) part {
	p := part{parser: &parser{share: &sharer{table: shared}}}
	name := in.Path
	var reader io.Reader
	var file *os.File
	if in.Stdin() {
		name = "standard input"
		p.stdin = &spool{}
		reader = io.TeeReader(stdin, p.stdin)
	} else {
		f, err := in.open()
		if err != nil && in.listed && !errors.Is(err, os.ErrPermission) {
			// Rotated away or replaced between listing the folder and reading it.
			return part{note: err.Error()}
		}
		if err != nil {
			return part{err: err}
		}
		defer f.Close()
		file, reader = f, f
		if in.gzipped() {
			z, err := gzip.NewReader(f)
			if err != nil {
				return part{note: fmt.Sprintf("%s: %v", name, err)}
			}
			defer z.Close()
			reader = z
		}
	}
	end, err := p.lines(reader, source, 0, file != nil && !in.gzipped())
	switch {
	case err != nil && in.gzipped():
		// Cut short or damaged, as while logrotate is still writing it: what could be read is kept.
		p.note = fmt.Sprintf("%s: %v (read up to there)", name, err)
	case err != nil:
		return part{err: fmt.Errorf("%s: %w", name, err)}
	}
	if file != nil && !in.gzipped() {
		if info, err := file.Stat(); err == nil {
			p.tail = &tail{source: int(source), offset: end, file: info}
		}
	}
	return p
}

// lines reads whole lines from offset on, and returns where the lines it read end. A line longer than MaxLine is
// skipped, and counted, without being kept. A last line without a newline is read when it's a whole request
// already, or when the input can't grow; otherwise it's left for later.
func (p *part) lines(reader io.Reader, source int32, offset int64, growing bool) (int64, error) {
	buffered := bufio.NewReaderSize(reader, MaxLine)
	for {
		line, err := buffered.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			// When a file that grows ends in the middle of such a line, the rest of it is one more skipped line later.
			for errors.Is(err, bufio.ErrBufferFull) {
				offset += int64(len(line))
				line, err = buffered.ReadSlice('\n')
			}
			offset += int64(len(line))
			p.skipped++
			line = nil
		}
		if len(line) > 0 {
			request := p.parser.parse(line, source, offset)
			switch {
			case request != nil:
				p.requests = append(p.requests, request)
			case err != nil && growing:
				line = nil // not whole yet
			case len(bytes.TrimSpace(line)) > 0:
				p.skipped++
			}
			offset += int64(len(line))
		}
		if err == io.EOF {
			return offset, nil
		}
		if err != nil {
			return offset, err
		}
	}
}

// Raw gives all fields of a request, read again from its line; nil when that line is gone (rotated away).
func (l *Log) Raw(r *Request) map[string]any {
	if int(r.Source) >= len(l.Inputs) {
		return nil
	}
	in := l.Inputs[r.Source]
	var line []byte
	if in.Stdin() {
		line = in.stdin.line(r.Offset)
	} else {
		f, err := in.open()
		if err != nil {
			return nil
		}
		defer f.Close()
		var reader io.Reader = f
		if in.gzipped() {
			z, err := gzip.NewReader(f)
			if err != nil {
				return nil
			}
			defer z.Close()
			if _, err := io.CopyN(io.Discard, z, r.Offset); err != nil {
				return nil
			}
			reader = z
		} else if _, err := f.Seek(r.Offset, io.SeekStart); err != nil {
			return nil
		}
		line, err = bufio.NewReaderSize(reader, MaxLine).ReadSlice('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return nil
		}
	}
	// The file may be another one by now (rotated): the line there has to be this request's.
	if again := Parse(line, r.Source, r.Offset); again == nil || again.Time != r.Time || again.Client != r.Client {
		return nil
	}
	var data map[string]any
	if json.Unmarshal(line, &data) != nil {
		return nil
	}
	return data
}

// ErrRotated means a followed file was rotated or replaced, and the log has to be read again.
var ErrRotated = errors.New("the log was rotated")

// Follow reads what was added to the files that aren't gzipped since they were read, and adds those requests to the
// log. The log's request list is replaced, not changed in place, so a copy of it taken before stays as it was.
// When a file can't be read, the requests read until then are added and returned with the error.
func (l *Log) Follow() ([]*Request, error) {
	if l.follower == nil {
		l.follower = &parser{}
		if l.table != nil {
			l.follower.share = &sharer{table: l.table}
		}
	}
	var added []*Request
	var failed error
	for i := range l.tails {
		t := &l.tails[i]
		in := l.Inputs[t.source]
		info, err := os.Stat(in.Path)
		if err != nil || !os.SameFile(info, t.file) || info.Size() < t.offset {
			return nil, ErrRotated
		}
		if info.Size() == t.offset {
			continue
		}
		f, err := in.open()
		if err != nil {
			return nil, ErrRotated
		}
		p := part{parser: l.follower}
		_, err = f.Seek(t.offset, io.SeekStart)
		if err == nil {
			t.offset, err = p.lines(io.LimitReader(f, info.Size()-t.offset), int32(t.source), t.offset, true)
			t.file = info
		}
		f.Close()
		l.Skipped += p.skipped
		added = append(added, p.requests...)
		if err != nil {
			failed = fmt.Errorf("%s: %w", in.Path, err)
			break
		}
	}
	if len(added) > 0 {
		l.Routes = l.Routes || slices.ContainsFunc(added, func(r *Request) bool { return r.Kind == Traefik })
		slices.SortStableFunc(added, func(a, b *Request) int { return cmp.Compare(a.Time, b.Time) })
		l.Requests = Merge(l.Requests, added)
	}
	return added, failed
}

// Merge gives a new list with the requests of both, oldest first; both have to be oldest first.
func Merge(a, b []*Request) []*Request {
	out := make([]*Request, 0, len(a)+len(b))
	if len(b) == 0 {
		return append(out, a...)
	}
	// What comes before the first of b stays as it was.
	cut, _ := slices.BinarySearchFunc(a, b[0].Time+1, func(r *Request, t int64) int { return cmp.Compare(r.Time, t) })
	out = append(out, a[:cut]...)
	i, j := cut, 0
	for i < len(a) && j < len(b) {
		if a[i].Time <= b[j].Time {
			out = append(out, a[i])
			i++
		} else {
			out = append(out, b[j])
			j++
		}
	}
	out = append(out, a[i:]...)
	return append(out, b[j:]...)
}

// Followable reports whether there is a file to follow.
func (l *Log) Followable() bool { return len(l.tails) > 0 }

// Defaults are where the logs are looked for when none are given, in this order: Traefik's folder, and an nginx log
// in JSON.
var Defaults = []string{"/var/log/traefik", "/var/log/nginx/combined.json"}

// Default is where to read when no logs are given: TLOG_LOGS, or the first of Defaults that exists.
func Default() (string, error) {
	if path := os.Getenv("TLOG_LOGS"); path != "" {
		return path, nil
	}
	for _, path := range Defaults {
		if _, err := os.Stat(path); err == nil {
			return path, nil
		}
	}
	return "", fmt.Errorf("no log in %s (give log files, or set TLOG_LOGS)", strings.Join(Defaults, " or "))
}

// DefaultInputs reads a default place: a folder's log files, or a file and its rotated copies. The file itself
// was named, so it may be a link; its rotated copies were found, so they may not.
func DefaultInputs(path string) ([]Input, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return Inputs([]string{path})
	}
	files, err := Rotated(path)
	if err != nil {
		return nil, err
	}
	path = filepath.Clean(path)
	if !slices.Contains(files, path) {
		files = append(files, path) // a link, which the listing leaves out; it's the newest
	}
	inputs := make([]Input, len(files))
	for i, file := range files {
		inputs[i] = Input{Path: file, listed: file != path}
	}
	return inputs, nil
}
