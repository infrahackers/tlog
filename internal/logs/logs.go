// Package logs reads access logs in JSON, Traefik's (accessLog.format json) and nginx's (a log_format with escape=json
// and fields such as srcip, uri and request_time): files given on the command line, a folder with today's access.log
// and the rotated ones (access.log-YYYYMMDD or access.log.1, gzipped or not), or standard input, into one list of
// requests, oldest first. It also follows the files that aren't gzipped as they grow.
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
	"math"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unique"
)

// logName matches logrotate's names: access.log, with dateext access.log-20261222 and access.log-20261221.gz, and
// without it access.log.1 and access.log.2.gz.
var logName = regexp.MustCompile(`^access\.log(?:-(\d{8})|\.(\d+))?(?:\.gz)?$`)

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
	Skipped  int  // lines that aren't a JSON request
	Routes   bool // there are Traefik requests, which have routes
	tails    []tail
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

func share(s string) string { return unique.Make(s).Value() }

// Parse turns a line into a request, or nil when it isn't a JSON request of Traefik or nginx.
func Parse(line []byte, source int32, offset int64) *Request {
	line = bytes.TrimSpace(line)
	if len(line) == 0 || line[0] != '{' {
		return nil
	}
	var e entry
	if json.Unmarshal(line, &e) != nil {
		return nil
	}
	switch {
	case e.StartUTC != "":
		return e.traefik(source, offset)
	case e.Time != "" && e.SourceIP != "" && e.URI != "":
		return e.nginx(source, offset)
	}
	return nil
}

func (e *entry) traefik(source int32, offset int64) *Request {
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

// nginx: time is when the request ended ($time_iso8601), in whole seconds; it's taken as its start, which it is
// for all but slow requests.
func (e *entry) nginx(source int32, offset int64) *Request {
	when, err := time.Parse(time.RFC3339, e.Time)
	if err != nil {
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
		Time:     when.UnixNano(),
		Client:   share(e.SourceIP),
		Method:   share(e.Method),
		Host:     share(e.Host),
		Path:     share(path),
		Agent:    share(e.UserAgent),
		Referrer: share(e.Referer),
		Status:   status,
		Duration: time.Duration(seconds * float64(time.Second)),
		Size:     size,
		Source:   source,
		Offset:   offset,
		Kind:     Nginx,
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
		log.Routes = log.Routes || slices.ContainsFunc(p.requests, func(r *Request) bool { return r.Kind == Traefik })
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
		l.Routes = l.Routes || slices.ContainsFunc(added, func(r *Request) bool { return r.Kind == Traefik })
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

// DefaultInputs reads a default place: a folder's log files, or a file and its rotated copies.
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
	inputs := make([]Input, len(files))
	for i, file := range files {
		inputs[i] = Input{Path: file}
	}
	return inputs, nil
}
