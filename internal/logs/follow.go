package logs

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
)

// Parse reads a line; false when it isn't a JSON request of Traefik or nginx.
func Parse(line []byte) (Record, bool) {
	var f found
	if !new(parser).read(line, &f) {
		return Record{}, false
	}
	return Record{
		Time: f.time, Client: string(f.texts[Client]), Method: string(f.texts[Method]), Host: string(f.texts[Host]),
		Path: string(f.texts[Path]), Router: string(f.texts[Router]), Agent: string(f.texts[Agent]),
		Referrer: string(f.texts[Referrer]), Status: int(f.status), Duration: Took(f.duration), Kind: f.kind,
	}, true
}

// Raw gives all fields of a request, read again from its line; nil when that line is gone (rotated away).
func (l *Log) Raw(r *Request) map[string]any {
	if r.Source() >= len(l.Inputs) {
		return nil
	}
	in := l.Inputs[r.Source()]
	var line []byte
	if in.Stdin() {
		line = in.stdin.line(r.Offset())
	} else {
		f, err := in.open()
		if err != nil {
			return nil
		}
		defer f.Close()
		var reader io.Reader = f
		if in.gzipped() {
			z, err := gzip.NewReader(bufio.NewReaderSize(f, fileRead))
			if err != nil {
				return nil
			}
			defer z.Close()
			if _, err := io.CopyN(io.Discard, z, r.Offset()); err != nil {
				return nil
			}
			reader = z
		} else if _, err := f.Seek(r.Offset(), io.SeekStart); err != nil {
			return nil
		}
		line, err = bufio.NewReaderSize(reader, MaxLine).ReadSlice('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return nil
		}
	}
	// The file may be another one by now (rotated): the line there has to be this request's.
	var again found
	if !new(parser).read(line, &again) || again.time != r.Time() || string(again.texts[Client]) != l.Text(r.Client) {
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

// Follow reads what was added to the files that aren't gzipped since they were read, and puts those requests in
// the log, which isn't copied for it. When there are any, changed is called before anyone else can read the log:
// before is how many requests there were, and from is the first place in the log that isn't as it was: mostly
// that's before, but a request that started before one that was there already is put in front of it, and those
// after it move up.
//
// When the log is being read (see Reading), nothing is done: the files are read at a next call. When a file can't
// be read, the requests read until then are added before the error is returned.
func (l *Log) Follow(changed func(from, before int)) error {
	if !l.mu.TryLock() {
		return nil
	}
	defer l.mu.Unlock()
	if l.follower == nil {
		l.follower = &parser{cache: &cache{table: l.Strings}, short: newShortCache(l.short), since: l.Since, until: l.Until,
			noQuery: l.NoQueryString}
		if l.keep != nil {
			l.follower.keep = l.keep()
		}
	}
	before := l.n
	l.fresh = l.fresh[:0]
	var failed error
	for i := range l.tails {
		t := &l.tails[i]
		in := l.Inputs[t.source]
		info, err := os.Stat(in.Path)
		if err != nil || !os.SameFile(info, t.file) || info.Size() < t.offset {
			failed = ErrRotated
			break
		}
		if info.Size() == t.offset {
			continue
		}
		f, err := in.open()
		if err != nil {
			failed = ErrRotated
			break
		}
		l.fresh = append(l.fresh, place(t.source, t.offset))
		_, err = f.Seek(t.offset, io.SeekStart)
		if err == nil {
			end := t.offset
			var past int64
			var skipped int
			past, skipped, err = cut(io.LimitReader(f, info.Size()-t.offset), t.offset, func(base int64, data []byte) error {
				if base+int64(len(data)) > maxSize {
					return errTooLarge
				}
				result := l.follower.lines(data, t.source, base, true, nil)
				recycle(data)
				l.add(result.requests...)
				l.Skipped += result.skipped
				l.Routes = l.Routes || result.traefik
				end = result.end
				return nil
			})
			l.Skipped += skipped
			t.offset, t.file = max(end, past), info
		}
		f.Close()
		if err != nil {
			failed = fmt.Errorf("%s: %w", in.Path, err)
			break
		}
	}
	if l.n > before {
		l.locate(before)
		l.version++
		changed(min(l.order(before), before), before)
	}
	return failed
}

// Added reports whether a request was added by the last Follow.
func (l *Log) Added(r *Request) bool {
	for _, from := range l.fresh {
		if place := r.place(); place >= from && place>>offsetBits == from>>offsetBits {
			return true
		}
	}
	return false
}

// Version goes up each time Follow added requests.
func (l *Log) Version() int { return l.version }

// Followable reports whether there is a file to follow.
func (l *Log) Followable() bool { return len(l.tails) > 0 }
