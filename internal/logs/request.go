package logs

import (
	"math"
	"os"
	"sort"
	"sync"
	"time"
)

// Request is one line of the log, with what the lists, the filter and the summary need. It's 56 bytes and has no
// pointers: the texts are numbers in the log's Table, so a log of millions of requests is one flat list that the
// garbage collector doesn't have to walk through.
//
// One byte is left, after Kind, for a number that fits in one (a country).
type Request struct {
	Time     int64         // Unix nanoseconds, when the request started
	place    uint64        // its input (the top 16 bits) and where its line starts in it
	Duration time.Duration //
	Client   uint32        // these are numbers in the Table
	Method   uint32        //
	Host     uint32        //
	Path     uint32        //
	Router   uint32        // Traefik's router, without "@file"; 0 when no route matched, and for nginx
	Agent    uint32        //
	Referrer uint32        //
	Status   uint16        //
	Kind     Kind          //
}

// Field is one of a request's texts.
type Field uint8

const (
	Client Field = iota
	Method
	Host
	Path
	Router
	Agent
	Referrer
	fields
	// Country isn't one of the line's texts: it's the code of the client's country, when the log was read with a
	// country database. A request doesn't hold it; the log has it for each different client (see Log.ID).
	Country Field = fields
)

// ID is the number of one of the request's texts.
func (r *Request) ID(f Field) uint32 {
	switch f {
	case Client:
		return r.Client
	case Method:
		return r.Method
	case Host:
		return r.Host
	case Path:
		return r.Path
	case Router:
		return r.Router
	case Agent:
		return r.Agent
	}
	return r.Referrer
}

const (
	offsetBits = 48
	maxInputs  = 1 << (64 - offsetBits)
)

func place(source int, offset int64) uint64 { return uint64(source)<<offsetBits | uint64(offset) }

// Source is the index of the request's input in Log.Inputs.
func (r *Request) Source() int { return int(r.place >> offsetBits) }

// Offset is where the request's line starts in its input.
func (r *Request) Offset() int64 { return int64(r.place & (1<<offsetBits - 1)) }

// NoRoute reports whether Traefik found no route for the request; nginx has no routes.
func (r *Request) NoRoute() bool { return r.Kind == Traefik && r.Router == 0 }

// When is the request's start time.
func (r *Request) When() time.Time { return time.Unix(0, r.Time) }

// before is the order of the log: by time, and requests of the same time by their input and their place in it.
func (r *Request) before(o *Request) bool {
	return r.Time < o.Time || r.Time == o.Time && r.place < o.place
}

// Record is a request with its texts written out, for showing one and for making a log by hand.
type Record struct {
	Time     int64
	Client   string
	Method   string
	Host     string
	Path     string
	Router   string
	Agent    string
	Referrer string
	Status   int
	Duration time.Duration
	Kind     Kind
	Country  string // the code of the client's country; "" for none, and without a country database
}

// NoRoute reports whether Traefik found no route for the request.
func (r *Record) NoRoute() bool { return r.Kind == Traefik && r.Router == "" }

// When is the request's start time.
func (r *Record) When() time.Time { return time.Unix(0, r.Time) }

// The requests are kept in pieces of this many, so that the list can grow without being copied.
const (
	pieceBits = 14
	pieceLen  = 1 << pieceBits
)

// Log is everything read, oldest request first.
type Log struct {
	Strings *Table
	Inputs  []Input
	Skipped int      // lines that aren't a JSON request
	Routes  bool     // there are Traefik requests, which have routes
	Notes   []string // files that couldn't be read, or not to their end
	// Since and Until are the times that were asked for (Unix nanoseconds, 0 for none): requests outside them
	// weren't kept. Older is how many of the inputs weren't read at all, as they were last written before Since.
	Since, Until int64
	Older        int
	// Stopped means reading was stopped before its end, at the memory limit: not all requests are there, of
	// each file that was being read only its start. Such a log can't be followed.
	Stopped bool

	list
	// countryOf gives the country of a client, when there's a country database. It's asked once for each
	// different client: country has, by a client's number, the number of its country's code and one more, and 0
	// for a client that wasn't asked about yet.
	countryOf func(client string) string
	country   []uint32
	tails     []tail
	follower  *parser
	version   int
	fresh     []uint64 // where what the last Follow added starts, for each input it read
	mu        sync.RWMutex
}

// tail is how far a file that can grow has been read.
type tail struct {
	source int
	offset int64 // the end of its last whole line
	file   os.FileInfo
}

// Len is how many requests there are.
func (l *Log) Len() int { return l.n }

// At is a request by its place in the log, 0 for the oldest. A place stays the same until Follow adds requests.
func (l *Log) At(i int) *Request { return &l.pieces[i>>pieceBits][i&(pieceLen-1)] }

// Text is the text with a number.
func (l *Log) Text(id uint32) string { return l.Strings.Text(id) }

// Record writes a request out.
func (l *Log) Record(r *Request) Record {
	return Record{
		Time: r.Time, Client: l.Text(r.Client), Method: l.Text(r.Method), Host: l.Text(r.Host), Path: l.Text(r.Path),
		Router: l.Text(r.Router), Agent: l.Text(r.Agent), Referrer: l.Text(r.Referrer), Status: int(r.Status),
		Duration: r.Duration, Kind: r.Kind, Country: l.Text(l.Country(r)),
	}
}

// Countries reports whether the log was read with a country database.
func (l *Log) Countries() bool { return l.countryOf != nil }

// Country is the number of the code of the country of a request's client; 0 for none.
func (l *Log) Country(r *Request) uint32 { return l.CountryOf(r.Client) }

// CountryOf is the number of the code of the country of a client, by the client's number; 0 for none.
func (l *Log) CountryOf(client uint32) uint32 {
	if int(client) >= len(l.country) || l.country[client] == 0 {
		return 0
	}
	return l.country[client] - 1
}

// ID is the number of one of a request's texts, the country of its client included.
func (l *Log) ID(r *Request, f Field) uint32 {
	if f == Country {
		return l.Country(r)
	}
	return r.ID(f)
}

// locate finds the countries of the clients of the requests from a place on, for those that are new.
func (l *Log) locate(from int) {
	if l.countryOf == nil {
		return
	}
	for i := from; i < l.n; i++ {
		client := l.At(i).Client
		if int(client) >= len(l.country) {
			l.country = append(l.country, make([]uint32, l.Strings.Len()-len(l.country))...)
		}
		if l.country[client] == 0 {
			l.country[client] = l.Strings.ID(l.countryOf(l.Text(client))) + 1
		}
	}
}

// From is the place of the first request at or after a time; Len when there's none.
func (l *Log) From(t int64) int {
	return sort.Search(l.n, func(i int) bool { return l.At(i).Time >= t })
}

// Reading keeps Follow from changing the log until done is called; for what reads the log outside the browser's
// own loop. Follow doesn't wait for it: it reads the files a next time.
func (l *Log) Reading() (done func()) {
	l.mu.RLock()
	return l.mu.RUnlock
}

// Of makes a log of requests written out, as the first input's lines one after another; they're put in the order
// of their times.
func Of(records ...Record) *Log {
	l := &Log{Strings: newTable(), Inputs: []Input{{Path: "-"}}}
	countries := map[string]string{}
	for i, record := range records {
		if record.Country != "" {
			countries[record.Client] = record.Country
			l.countryOf = func(client string) string { return countries[client] }
		}
		l.add(Request{
			Time: record.Time, place: place(0, int64(i)), Duration: record.Duration, Client: l.Strings.ID(record.Client),
			Method: l.Strings.ID(record.Method), Host: l.Strings.ID(record.Host), Path: l.Strings.ID(record.Path),
			Router: l.Strings.ID(record.Router), Agent: l.Strings.ID(record.Agent), Referrer: l.Strings.ID(record.Referrer),
			Status: status(int64(record.Status)), Kind: record.Kind,
		})
		l.Routes = l.Routes || record.Kind == Traefik
	}
	l.order(0)
	l.locate(0)
	return l
}

// status keeps a status in what a request has room for; no real status is outside it.
func status(n int64) uint16 { return uint16(min(max(n, 0), math.MaxUint16)) }

// order puts the requests in order, when those before from are already, and gives the first place that changed
// (Len when none did). A log is nearly in order as it's read (a line is written when its request ends, so only
// requests that were busy at the same time are the other way around), which makes moving each request back to
// its place the fastest way. When that turns out to be a lot of moving, as for files that were given in another
// order than that of their days, everything is sorted instead.
func (l *Log) order(from int) int {
	first := l.n
	moves, most := 0, 8*l.n+1024
	for i := max(from, 1); i < l.n; i++ {
		r := l.At(i)
		if !r.before(l.At(i - 1)) {
			continue
		}
		moved := *r
		j := i
		for ; j > 0 && moved.before(l.At(j-1)); j-- {
			*l.At(j) = *l.At(j - 1)
		}
		*l.At(j) = moved
		first = min(first, j)
		if moves += i - j; moves > most {
			sort.Sort((*byTime)(l))
			return 0
		}
	}
	return first
}

// byTime sorts a whole log.
type byTime Log

func (b *byTime) Len() int           { return b.n }
func (b *byTime) Less(i, j int) bool { return (*Log)(b).At(i).before((*Log)(b).At(j)) }
func (b *byTime) Swap(i, j int) {
	l := (*Log)(b)
	x, y := l.At(i), l.At(j)
	*x, *y = *y, *x
}
