// Package logs reads access logs in JSON, Traefik's (accessLog.format json) and nginx's (a log_format with escape=json
// and fields such as srcip, uri and request_time): files given on the command line, a folder with today's access.log
// and the rotated ones (access.log-YYYYMMDD or access.log.1, gzipped or not), or standard input, into one list of
// requests, oldest first. It also follows the files that aren't gzipped as they grow.
//
// Lines that aren't a JSON request, such as those from before the log was switched to JSON, are skipped and
// counted, and so is a line longer than MaxLine. A request keeps only what tlog shows in its lists, with long
// texts cut (MaxText and the others); its line, found by file and offset, gives the rest.
//
// A Cache keeps the requests of each file that was read, so that a next run loads them from there instead of
// reading the JSON again.
package logs

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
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
	// MaxHost is how many bytes of a host are kept: a name in DNS has 253 at most, with a dot at the end 254.
	MaxHost = 256
	// MaxMethod is how many bytes of a method are kept: the longest in use have under 20.
	MaxMethod = 32
	// Cut ends a text that was longer than what's kept of it.
	Cut = "…"
)

// Kind is the log a request came from.
type Kind uint8

const (
	Traefik Kind = iota
	Nginx
)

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

// regular gives what the input's file is, when it's a regular file: as open, a file that was found in a folder is
// looked at without following a link.
func (in Input) regular() (os.FileInfo, bool) {
	stat := os.Stat
	if in.listed {
		stat = os.Lstat
	}
	info, err := stat(in.Path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, false
	}
	return info, true
}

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
