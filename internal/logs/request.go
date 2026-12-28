package logs

import (
	"math"
	"os"
	"sort"
	"sync"
	"time"
)

// Request is one line of the log, with what the lists, the filter and the summary need. It's 44 bytes and has no
// pointers: the texts are numbers in the log's Table, so a log of millions of requests is one flat list that the
// garbage collector doesn't have to walk through.
//
// To be that small, and not 48 bytes, nothing in it is wider than 32 bits, so the time is in two halves. The
// method and the router, of which a log has few, have a short number of their own, which the Log turns into
// their number in the Table (Log.Method, Log.Router, Log.ID).
type Request struct {
	time     [2]uint32 // Unix nanoseconds, when the request started: the low half and the high one
	took     uint32    // how long it took: see Duration
	Client   uint32    // these are numbers in the Table
	Host     uint32    //
	Path     uint32    //
	Agent    uint32    //
	Referrer uint32    //
	offset   uint32    // where its line starts in its input: the low 32 bits
	source   uint16    // its input
	router   uint16    // Traefik's router, without "@file"; 0 when no route matched, and for nginx
	Status   uint16    //
	method   uint8     //
	bits     uint8     // its kind (2 bits) and the high 6 bits of the offset
}

const (
	kindBits = 2
	// A method or a router that the short numbers have no room for has this one, and is in the log's odd ones.
	oddMethod = math.MaxUint8
	oddRouter = math.MaxUint16
)

// Time is when the request started, in Unix nanoseconds.
func (r *Request) Time() int64 { return int64(uint64(r.time[1])<<32 | uint64(r.time[0])) }

// Kind is the log the request came from.
func (r *Request) Kind() Kind { return Kind(r.bits & (1<<kindBits - 1)) }

// The time a request took is kept in 30 bits and two flags: in microseconds up to nearly 18 minutes, and in
// milliseconds above that, up to nearly 12 and a half days, which stands for everything longer. The flag for
// more says that the request took a part of such a unit longer: Duration adds a nanosecond for it, so that the
// time is at the same side of every whole microsecond (or millisecond) as it was, and is shown and compared as
// the exact time would be.
const (
	tookMillis = 1 << 31
	tookMore   = 1 << 30
	tookMost   = 1<<30 - 1
)

// pack packs a duration; one below zero is none.
func pack(d time.Duration) uint32 {
	if d <= 0 {
		return 0
	}
	unit, bits := time.Microsecond, uint32(0)
	if d/unit > tookMost {
		unit, bits = time.Millisecond, tookMillis
		if d/unit > tookMost {
			return bits | tookMost
		}
	}
	if d%unit != 0 {
		bits |= tookMore
	}
	return bits | uint32(d/unit)
}

// Duration is how long the request took, as exact as a request keeps it: see Took.
func (r *Request) Duration() time.Duration {
	d := time.Duration(r.took&tookMost) * time.Microsecond
	if r.took&tookMillis != 0 {
		d *= 1000
	}
	if r.took&tookMore != 0 {
		d++
	}
	return d
}

// Took is a duration as a request keeps it. Up to nearly 18 minutes that's in whole microseconds, above it in
// whole milliseconds, with one nanosecond more when something was left off; nothing is longer than nearly 12 and
// a half days, or shorter than 0. nginx writes milliseconds, which are kept as they are; of Traefik's
// nanoseconds, the part under a microsecond is only known to be there.
func Took(d time.Duration) time.Duration {
	r := Request{took: pack(d)}
	return r.Duration()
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
	// ASN isn't one either: it's the client's provider, as "AS64496 Example Networks", when the log was read with
	// an ASN database. The log has it for each different client, as the country.
	ASN Field = fields + 1
)

const (
	// offsetBits is how much of a place is the offset: files up to MaxSize can be read.
	offsetBits = 38
	maxInputs  = 1 << 16
	// MaxSize is the most of one input that can be read: a request's line has to start before it.
	MaxSize = 1 << offsetBits
)

// place is where a line is: its input, and where it starts in it. Places are in the order of the lines.
func place(source int, offset int64) uint64 { return uint64(source)<<offsetBits | uint64(offset) }

func (r *Request) place() uint64 { return place(int(r.source), r.Offset()) }

// request is a request at a time and a place, of a kind.
func request(when int64, where uint64, kind Kind) Request {
	offset := where & (1<<offsetBits - 1)
	return Request{
		time: [2]uint32{uint32(when), uint32(uint64(when) >> 32)}, source: uint16(where >> offsetBits),
		offset: uint32(offset), bits: uint8(kind) | uint8(offset>>32)<<kindBits,
	}
}

// Source is the index of the request's input in Log.Inputs.
func (r *Request) Source() int { return int(r.source) }

// Offset is where the request's line starts in its input.
func (r *Request) Offset() int64 { return int64(r.bits>>kindBits)<<32 | int64(r.offset) }

// NoRoute reports whether Traefik found no route for the request; nginx has no routes.
func (r *Request) NoRoute() bool { return r.Kind() == Traefik && r.router == 0 }

// When is the request's start time.
func (r *Request) When() time.Time { return time.Unix(0, r.Time()) }

// before is the order of the log: by time, and requests of the same time by their input and their place in it.
func (r *Request) before(o *Request) bool {
	a, b := r.Time(), o.Time()
	return a < b || a == b && r.place() < o.place()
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
	Duration time.Duration // as a request keeps it: see Took
	Kind     Kind
	Country  string // the code of the client's country; "" for none, and without a country database
	ASN      string // the client's provider, as "AS64496 Example Networks"; "" for none, and without an ASN database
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
	// Kept is what else was asked of the requests while reading, in a filter's words; "" when nothing was. The
	// requests it left out aren't there, and aren't counted.
	Kept string
	keep func() func(*Line) bool
	// NoQueryString means the paths are without their query string: see Options.NoQueryString.
	NoQueryString bool
	// Stopped means reading was stopped before its end, at the memory limit: not all requests are there, of
	// each file that was being read only its start. Such a log can't be followed.
	Stopped bool

	list
	short *shorts
	// The country and the provider of each client, when there's a database for them: see lookup.
	country, asn lookup
	tails        []tail
	follower     *parser
	version      int
	fresh        []uint64 // where what the last Follow added starts, for each input it read
	mu           sync.RWMutex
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
		Time: r.Time(), Client: l.Text(r.Client), Method: l.Text(l.Method(r)), Host: l.Text(r.Host), Path: l.Text(r.Path),
		Router: l.Text(l.Router(r)), Agent: l.Text(r.Agent), Referrer: l.Text(r.Referrer), Status: int(r.Status),
		Duration: r.Duration(), Kind: r.Kind(), Country: l.Text(l.Country(r)), ASN: l.Text(l.ASN(r)),
	}
}

// lookup is what a database tells of each client, such as its country. of is asked once for each different
// client, when there's a database (nil without): ids has, by a client's number, the number of the text of its
// answer and one more, and 0 for a client that wasn't asked about yet. That's four bytes for each of the log's
// texts, and the answers are texts of the log's table, each kept once.
type lookup struct {
	of  func(client string) string
	ids []uint32
}

// at is the number of the answer for a client, by the client's number; 0 for none, or not asked yet.
func (k *lookup) at(client uint32) uint32 {
	if int(client) >= len(k.ids) || k.ids[client] == 0 {
		return 0
	}
	return k.ids[client] - 1
}

// find is at, and asks the database when it wasn't asked yet.
func (k *lookup) find(l *Log, client uint32) uint32 {
	if k.of == nil {
		return 0
	}
	if int(client) >= len(k.ids) {
		k.ids = append(k.ids, make([]uint32, l.Strings.Len()-len(k.ids))...)
	}
	if k.ids[client] == 0 {
		k.ids[client] = l.Strings.ID(k.of(l.Text(client))) + 1
	}
	return k.ids[client] - 1
}

// Countries reports whether the log was read with a country database.
func (l *Log) Countries() bool { return l.country.of != nil }

// Country is the number of the code of the country of a request's client; 0 for none.
func (l *Log) Country(r *Request) uint32 { return l.CountryOf(r.Client) }

// CountryOf is the number of the code of the country of a client, by the client's number; 0 for none.
func (l *Log) CountryOf(client uint32) uint32 { return l.country.at(client) }

// Providers reports whether the log was read with an ASN database.
func (l *Log) Providers() bool { return l.asn.of != nil }

// ASN is the number of the text of the provider of a request's client ("AS64496 Example Networks"); 0 for none.
func (l *Log) ASN(r *Request) uint32 { return l.ASNOf(r.Client) }

// ASNOf is the number of the text of the provider of a client, by the client's number; 0 for none.
func (l *Log) ASNOf(client uint32) uint32 { return l.asn.at(client) }

// Method is the number in the Table of the request's method.
func (l *Log) Method(r *Request) uint32 {
	if r.method == oddMethod {
		return l.short.odd(r).method
	}
	return l.short.methods.id(uint16(r.method))
}

// Router is the number in the Table of the request's router: Traefik's, without "@file"; 0 when no route
// matched, and for nginx.
func (l *Log) Router(r *Request) uint32 {
	if r.router == oddRouter {
		return l.short.odd(r).router
	}
	return l.short.routers.id(r.router)
}

// ID is the number of one of a request's texts, the country of its client included.
func (l *Log) ID(r *Request, f Field) uint32 {
	switch f {
	case Client:
		return r.Client
	case Method:
		return l.Method(r)
	case Host:
		return r.Host
	case Path:
		return r.Path
	case Router:
		return l.Router(r)
	case Agent:
		return r.Agent
	case Referrer:
		return r.Referrer
	case ASN:
		return l.ASN(r)
	}
	return l.Country(r)
}

// locate finds the countries and the providers of the clients of the requests from a place on, for those that are
// new.
func (l *Log) locate(from int) {
	if l.country.of == nil && l.asn.of == nil {
		return
	}
	for i := from; i < l.n; i++ {
		client := l.At(i).Client
		l.country.find(l, client)
		l.asn.find(l, client)
	}
}

// Place is the number of the code of a client's country, by the client's number, as CountryOf; it finds it when
// it wasn't found yet. For what counts the requests as they're read, of which the log has none to find them of.
// Not while the log is followed.
func (l *Log) Place(client uint32) uint32 { return l.country.find(l, client) }

// PlaceASN is Place for the provider of a client, as ASNOf.
func (l *Log) PlaceASN(client uint32) uint32 { return l.asn.find(l, client) }

// From is the place of the first request at or after a time; Len when there's none.
func (l *Log) From(t int64) int {
	return sort.Search(l.n, func(i int) bool { return l.At(i).Time() >= t })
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
	l := &Log{Strings: newTable(), Inputs: []Input{{Path: "-"}}, short: newShorts()}
	countries, providers := map[string]string{}, map[string]string{}
	for i, record := range records {
		if record.Country != "" {
			countries[record.Client] = record.Country
			l.country.of = func(client string) string { return countries[client] }
		}
		if record.ASN != "" {
			providers[record.Client] = record.ASN
			l.asn.of = func(client string) string { return providers[client] }
		}
		r := request(record.Time, place(0, int64(i)), record.Kind)
		r.took, r.Status = pack(record.Duration), status(int64(record.Status))
		r.Client, r.Host, r.Path = l.Strings.ID(record.Client), l.Strings.ID(record.Host), l.Strings.ID(record.Path)
		r.Agent, r.Referrer = l.Strings.ID(record.Agent), l.Strings.ID(record.Referrer)
		l.short.set(&r, l.Strings.ID(record.Method), l.Strings.ID(record.Router))
		l.add(r)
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
