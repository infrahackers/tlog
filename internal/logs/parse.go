package logs

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// entry is the part of a line that's kept: Traefik's fields, and nginx's.
type entry struct {
	StartUTC         string
	ClientHost       string
	DownstreamStatus int64
	RequestMethod    string
	RequestHost      string
	RequestPath      string
	RouterName       string
	Duration         int64
	Size             int64  `json:"DownstreamContentSize"` // only read to be as strict about it as before
	Agent            string `json:"request_User-Agent"`
	Referrer         string `json:"request_Referer"`

	Time        string `json:"time"`
	SourceIP    string `json:"srcip"`
	Host        string `json:"host"`
	Method      string `json:"method"`
	URI         string `json:"uri"`
	Args        string `json:"args"`
	Status      loose  `json:"status"`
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

// Line is what a line says about its request, with the texts as they are in the line: what can be asked about a
// request before it's kept, and its texts have a number. It's only good while it's asked about.
type Line = found

// Time is when the request started, in Unix nanoseconds.
func (f *found) Time() int64 { return f.time }

// Duration is how long the request took, as a request keeps it: see Took.
func (f *found) Duration() time.Duration { return Took(f.duration) }

// Status is the status that was sent.
func (f *found) Status() uint16 { return f.status }

// NoRoute reports whether Traefik found no route for the request; nginx has no routes.
func (f *found) NoRoute() bool { return f.kind == Traefik && len(f.texts[Router]) == 0 }

// Text is one of the request's texts, as a request keeps it; not to be changed or held on to.
func (f *found) Text(field Field) []byte { return f.texts[field] }

// found is what a line says about its request, with the texts as they are in the line.
type found struct {
	time     int64
	duration time.Duration
	status   uint16
	kind     Kind
	texts    [fields][]byte
}

// parser turns lines into requests; each reader has its own.
type parser struct {
	cache  *cache // nil to read a line without keeping its texts
	short  *shortCache
	values [slots]value
	buf    []byte
	path   []byte
	// Requests that started before since, or at or after until, aren't kept; 0 for no limit.
	since, until int64
	// keep, when not nil, says of a request in those times whether it's kept.
	keep func(*Line) bool
	// traefik is set when a line in those times is Traefik's, kept or not.
	traefik bool
	found   found
	// rec, when not nil, is told of every request, in the times or not, kept or not: for a cache file.
	rec *recorder
	// noQuery leaves the query string out of the paths: see Options.NoQueryString. The cache file is of those
	// paths too.
	noQuery bool
}

// caps are the texts that a request's sender chooses, and how many bytes of each are kept.
var caps = [...]struct {
	field Field
	max   int
}{{Method, MaxMethod}, {Host, MaxHost}, {Path, MaxText}, {Agent, MaxText}, {Referrer, MaxText}}

// read finds the request in a line; false when it isn't a JSON request of Traefik or nginx.
func (p *parser) read(line []byte, f *found) bool {
	line = bytes.TrimSpace(line)
	if len(line) == 0 || line[0] != '{' {
		return false
	}
	ok, sure := p.quick(line, f)
	if !sure {
		ok = p.slow(line, f)
	}
	if !ok {
		return false
	}
	f.texts[Client] = unmapped(f.texts[Client])
	for _, c := range caps {
		// These can be as long as their sender likes.
		if b := f.texts[c.field]; len(b) > c.max {
			n := c.max
			for n > 0 && !utf8.RuneStart(b[n]) {
				n--
			}
			f.texts[c.field] = append(b[:n:n], Cut...)
		}
	}
	return true
}

// parse reads a line into a request. ok is false when the line isn't a request, kept when it is one but outside
// the times that are read: its texts don't get a number then.
func (p *parser) parse(line []byte, where uint64, r *Request) (ok, kept bool) {
	f := &p.found // not one for each line: keep is asked about it, so it would be made anew each time
	if !p.read(line, f) {
		return false, false
	}
	if p.noQuery {
		f.texts[Path] = withoutQuery(f.texts[Path])
	}
	if p.rec != nil {
		p.rec.add(f, int64(where&(1<<offsetBits-1)))
	}
	if p.since != 0 && f.time < p.since || p.until != 0 && f.time >= p.until {
		return true, false
	}
	p.traefik = p.traefik || f.kind == Traefik
	if p.keep != nil && !p.keep(f) {
		return true, false
	}
	*r = request(f.time, where, f.kind)
	r.took, r.Status = pack(f.duration), f.status
	r.Client, r.Host, r.Path = p.cache.id(f.texts[Client]), p.cache.id(f.texts[Host]), p.cache.id(f.texts[Path])
	r.Agent, r.Referrer = p.cache.id(f.texts[Agent]), p.cache.id(f.texts[Referrer])
	p.short.set(r, p.cache.id(f.texts[Method]), p.cache.id(f.texts[Router]))
	return true, true
}

// The slots that hold a text.
var texts = [...]int{sStartUTC, sClientHost, sMethod, sHost, sPath, sRouter, sAgent, sReferrer, nTime, nSrcIP, nHost,
	nMethod, nURI, nArgs, nReferer, nUserAgent}

// quick reads a line with scan. sure is false for a line that's unusual in any way; slow reads that one.
func (p *parser) quick(line []byte, f *found) (ok, sure bool) {
	v := &p.values
	if cap(p.buf) < len(line) {
		p.buf = make([]byte, 0, 2*len(line)) // room for every decoded text, so that decode never moves it
	}
	if !scan(line, v) || !decode(v, p.buf) {
		return false, false
	}
	for _, s := range texts {
		if v[s].kind == 'n' {
			return false, false
		}
	}
	code, ok1 := v[sStatus].integer()
	duration, ok2 := v[sDuration].integer()
	_, ok3 := v[sSize].integer()
	if !ok1 || !ok2 || !ok3 {
		return false, false
	}
	if len(v[sStartUTC].raw) > 0 {
		start, ok := when(v[sStartUTC].raw)
		if !ok {
			return false, true
		}
		*f = found{time: start, duration: time.Duration(duration), status: status(code), texts: [fields][]byte{
			Client: v[sClientHost].raw, Method: v[sMethod].raw, Host: v[sHost].raw, Path: v[sPath].raw,
			Router: bytes.TrimSuffix(v[sRouter].raw, []byte("@file")), Agent: v[sAgent].raw, Referrer: v[sReferrer].raw,
		}}
		return true, true
	}
	if len(v[nTime].raw) == 0 || len(v[nSrcIP].raw) == 0 || len(v[nURI].raw) == 0 {
		return false, true
	}
	end, ok := when(v[nTime].raw)
	if !ok {
		return false, true
	}
	number, err := strconv.Atoi(string(v[nStatus].raw))
	if err != nil {
		return false, true
	}
	seconds, _ := strconv.ParseFloat(string(v[nRequestTime].raw), 64)
	path := v[nURI].raw
	if len(v[nArgs].raw) > 0 {
		p.path = append(append(append(p.path[:0], path...), '?'), v[nArgs].raw...)
		path = p.path
	}
	*f = found{time: end, duration: took(seconds), status: status(int64(number)), kind: Nginx, texts: [fields][]byte{
		Client: v[nSrcIP].raw, Method: v[nMethod].raw, Host: v[nHost].raw, Path: path, Agent: v[nUserAgent].raw,
		Referrer: v[nReferer].raw,
	}}
	return true, true
}

// slow reads a line with encoding/json.
func (p *parser) slow(line []byte, f *found) bool {
	var e entry
	if json.Unmarshal(line, &e) != nil {
		return false
	}
	switch {
	case e.StartUTC != "":
		start, ok := when([]byte(e.StartUTC))
		if !ok {
			return false
		}
		*f = found{time: start, duration: time.Duration(e.Duration), status: status(e.DownstreamStatus), texts: [fields][]byte{
			Client: []byte(e.ClientHost), Method: []byte(e.RequestMethod), Host: []byte(e.RequestHost),
			Path: []byte(e.RequestPath), Router: []byte(strings.TrimSuffix(e.RouterName, "@file")), Agent: []byte(e.Agent),
			Referrer: []byte(e.Referrer),
		}}
		return true
	case e.Time != "" && e.SourceIP != "" && e.URI != "":
		// nginx: time is when the request ended ($time_iso8601), in whole seconds; it's taken as its start, which
		// it is for all but slow requests.
		end, ok := when([]byte(e.Time))
		if !ok {
			return false
		}
		number, err := strconv.Atoi(string(e.Status))
		if err != nil {
			return false
		}
		seconds, _ := strconv.ParseFloat(string(e.RequestTime), 64)
		path := e.URI
		if e.Args != "" {
			path += "?" + e.Args
		}
		*f = found{time: end, duration: took(seconds), status: status(int64(number)), kind: Nginx, texts: [fields][]byte{
			Client: []byte(e.SourceIP), Method: []byte(e.Method), Host: []byte(e.Host), Path: []byte(path),
			Agent: []byte(e.UserAgent), Referrer: []byte(e.Referer),
		}}
		return true
	}
	return false
}

// took turns nginx's request_time, in seconds, into a duration; a number that can't be one counts as none.
func took(seconds float64) time.Duration {
	if !(seconds >= 0 && seconds < 1e9) {
		return 0
	}
	return time.Duration(seconds * float64(time.Second))
}

// unmapped is a client's address with an IPv4 address that's written as IPv6 (::ffff:203.0.113.7, as a server
// that listens on IPv6 for both logs it) written as IPv4: it's the same client as 203.0.113.7, and is counted,
// grouped, filtered and shown as one. Anything else stays as it is; the line itself keeps what was logged.
func unmapped(client []byte) []byte {
	const prefix = "::ffff:"
	if len(client) <= len(prefix) || client[0] != ':' || !bytes.EqualFold(client[:len(prefix)], []byte(prefix)) {
		return client
	}
	address, err := netip.ParseAddr(string(client))
	if err != nil || !address.Is4In6() || address.Zone() != "" {
		return client
	}
	if rest := client[len(prefix):]; bytes.IndexByte(rest, ':') < 0 {
		return rest // written with dots already: no need to write it again
	}
	return []byte(address.Unmap().String())
}

// withoutQuery is a path without its query string: up to the first ?.
func withoutQuery(path []byte) []byte {
	if i := bytes.IndexByte(path, '?'); i >= 0 {
		return path[:i]
	}
	return path
}
