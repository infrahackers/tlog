// Package logs reads Traefik's JSON access log (accessLog.format json): files given on the command line, a folder
// with today's access.log and the rotated days (access.log-YYYYMMDD, gzipped or not), or standard input, into one
// list of requests, oldest first. It also follows the files that aren't gzipped as they grow.
//
// Lines that aren't a JSON request, such as those from before the log was switched to JSON, are skipped and
// counted. A request keeps only what tlog shows in its lists; its line, found by file and offset, gives the rest.
package logs

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unique"
)

// logName matches logrotate's names with dateext: access.log, access.log-20261222 and access.log-20261221.gz.
var logName = regexp.MustCompile(`^access\.log(?:-(\d{8}))?(?:\.gz)?$`)

// Request is one line of the log, with what the lists, the filter and the summary need.
type Request struct {
	Time     int64 // Unix nanoseconds, when the request started
	Client   string
	Method   string
	Host     string
	Path     string
	Router   string // without "@file"; "" when no route matched
	Agent    string
	Referrer string
	Status   int
	Duration time.Duration
	Size     int64
	Source   int32 // the index of its input in Log.Inputs
	Offset   int64 // where its line starts in that input
}

// When is the request's start time.
func (r *Request) When() time.Time { return time.Unix(0, r.Time) }

// Input is something to read: a file, or standard input (Path "-").
type Input struct {
	Path string
	data []byte // standard input, kept to find a request's line again
}

// Stdin reports whether the input is standard input.
func (in Input) Stdin() bool { return in.Path == "-" }

func (in Input) gzipped() bool { return strings.HasSuffix(in.Path, ".gz") }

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
			inputs = append(inputs, Input{Path: path})
		}
	}
	return inputs, nil
}

// Folder lists the access log files in a folder, oldest first: the rotated days by their date, today's file last.
func Folder(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	type found struct{ key, name string }
	var files []found
	for _, entry := range entries {
		match := logName.FindStringSubmatch(entry.Name())
		if match == nil || !entry.Type().IsRegular() {
			continue
		}
		key := match[1]
		if key == "" {
			key = "99999999"
		}
		files = append(files, found{key, entry.Name()})
	}
	sort.Slice(files, func(i, j int) bool {
		if files[i].key != files[j].key {
			return files[i].key < files[j].key
		}
		return files[i].name < files[j].name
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
	Skipped  int // lines that aren't a JSON request
	tails    []tail
}

// tail is how far a file that can grow has been read.
type tail struct {
	source int
	offset int64 // the end of its last whole line
	file   os.FileInfo
}

// entry is the part of a line that's kept.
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
}

func share(s string) string { return unique.Make(s).Value() }

// Parse turns a line into a request, or nil when it isn't a JSON request.
func Parse(line []byte, source int32, offset int64) *Request {
	line = bytes.TrimSpace(line)
	if len(line) == 0 || line[0] != '{' {
		return nil
	}
	var e entry
	if json.Unmarshal(line, &e) != nil || e.StartUTC == "" {
		return nil
	}
	start, err := time.Parse(time.RFC3339Nano, e.StartUTC)
	if err != nil {
		return nil
	}
	// Repeated strings (clients, hosts, agents and so on) are shared, which keeps a month of requests small.
	return &Request{
		Time:     start.UnixNano(),
		Client:   share(e.ClientHost),
		Method:   share(e.RequestMethod),
		Host:     share(e.RequestHost),
		Path:     share(e.RequestPath),
		Router:   share(strings.TrimSuffix(e.RouterName, "@file")),
		Agent:    share(e.Agent),
		Referrer: share(e.Referrer),
		Status:   e.DownstreamStatus,
		Duration: time.Duration(e.Duration),
		Size:     e.DownstreamContentSize,
		Source:   source,
		Offset:   offset,
	}
}

// part is what one input gave.
type part struct {
	requests []*Request
	skipped  int
	tail     *tail
	data     []byte
	err      error
}

// Progress is told how many inputs are read and how many requests they held.
type Progress func(done, inputs, requests int)

// Read reads the inputs, several at a time, into one log.
func Read(inputs []Input, stdin io.Reader, progress Progress) (*Log, error) {
	parts := make([]part, len(inputs))
	var wg sync.WaitGroup
	var mu sync.Mutex
	done, total := 0, 0
	limit := make(chan struct{}, max(runtime.NumCPU(), 1))
	for i, in := range inputs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			limit <- struct{}{}
			defer func() { <-limit }()
			parts[i] = readInput(in, int32(i), stdin)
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

	log := &Log{Inputs: slices.Clone(inputs)}
	count := 0
	for i := range parts {
		if parts[i].err != nil {
			return nil, parts[i].err
		}
		count += len(parts[i].requests)
	}
	log.Requests = make([]*Request, 0, count)
	for i, p := range parts {
		log.Requests = append(log.Requests, p.requests...)
		log.Skipped += p.skipped
		if p.tail != nil {
			log.tails = append(log.tails, *p.tail)
		}
		if p.data != nil {
			log.Inputs[i].data = p.data
		}
	}
	// Each file is nearly in order already (a line is written when its request ends).
	slices.SortStableFunc(log.Requests, func(a, b *Request) int { return compare(a.Time, b.Time) })
	return log, nil
}

func compare(a, b int64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func readInput(in Input, source int32, stdin io.Reader) part {
	var p part
	var reader io.Reader
	var file *os.File
	switch {
	case in.Stdin():
		data, err := io.ReadAll(stdin)
		if err != nil {
			return part{err: fmt.Errorf("standard input: %w", err)}
		}
		p.data = data
		reader = bytes.NewReader(data)
	default:
		f, err := os.Open(in.Path)
		if err != nil {
			return part{err: err}
		}
		defer f.Close()
		file = f
		reader = f
		if in.gzipped() {
			z, err := gzip.NewReader(f)
			if err != nil {
				return part{err: fmt.Errorf("%s: %w", in.Path, err)}
			}
			defer z.Close()
			reader = z
		}
	}
	end, err := p.scan(reader, source, 0, !in.gzipped() && !in.Stdin())
	if err != nil {
		return part{err: fmt.Errorf("%s: %w", in.Path, err)}
	}
	if file != nil && !in.gzipped() {
		if info, err := file.Stat(); err == nil {
			p.tail = &tail{source: int(source), offset: end, file: info}
		}
	}
	return p
}

// scan reads whole lines from offset on. A last line without a newline is left for later when the file can still
// grow. It returns where the lines it read end.
func (p *part) scan(reader io.Reader, source int32, offset int64, growing bool) (int64, error) {
	buffered := bufio.NewReaderSize(reader, 1<<20)
	for {
		line, err := buffered.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) { // a very long line: gather it whole
			long := slices.Clone(line)
			for errors.Is(err, bufio.ErrBufferFull) {
				line, err = buffered.ReadSlice('\n')
				long = append(long, line...)
			}
			line = long
		}
		if len(line) > 0 && (err == nil || !growing) {
			if request := Parse(line, source, offset); request != nil {
				p.requests = append(p.requests, request)
			} else if len(bytes.TrimSpace(line)) > 0 {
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
		if r.Offset >= int64(len(in.data)) {
			return nil
		}
		line, _, _ = bytes.Cut(in.data[r.Offset:], []byte("\n"))
	} else {
		f, err := os.Open(in.Path)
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
		line, err = bufio.NewReaderSize(reader, 64<<10).ReadBytes('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return nil
		}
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
func (l *Log) Follow() ([]*Request, error) {
	var added []*Request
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
		f, err := os.Open(in.Path)
		if err != nil {
			return nil, ErrRotated
		}
		var p part
		if _, err := f.Seek(t.offset, io.SeekStart); err == nil {
			t.offset, err = p.scan(io.LimitReader(f, info.Size()-t.offset), int32(t.source), t.offset, true)
		}
		f.Close()
		if err != nil {
			return nil, err
		}
		t.file = info
		l.Skipped += p.skipped
		added = append(added, p.requests...)
	}
	if len(added) > 0 {
		slices.SortStableFunc(added, func(a, b *Request) int { return compare(a.Time, b.Time) })
		l.Requests = Merge(l.Requests, added)
	}
	return added, nil
}

// Merge gives a new list with the requests of both, oldest first; both have to be oldest first.
func Merge(a, b []*Request) []*Request {
	out := make([]*Request, 0, len(a)+len(b))
	// What comes before the first of b stays as it was.
	cut := sort.Search(len(a), func(i int) bool { return a[i].Time > b[0].Time })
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

// DefaultFolder is TLOG_LOGS, or /var/log/traefik.
func DefaultFolder() string {
	if dir := os.Getenv("TLOG_LOGS"); dir != "" {
		return dir
	}
	return "/var/log/traefik"
}
