package logs

import (
	"fmt"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/infrahackers/tlog/internal/sample"
)

// same reports what differs between the quick way and encoding/json for a line, "" when nothing does.
func same(text string) string {
	p := new(parser)
	line := []byte(strings.TrimSpace(text))
	if len(line) == 0 || line[0] != '{' {
		return ""
	}
	var want, got found
	wanted := p.slow(line, &want)
	want = keep(want) // quick's texts are in the parser
	is, sure := p.quick(line, &got)
	if !sure {
		return ""
	}
	got = keep(got)
	if is != wanted || is && !reflect.DeepEqual(got, want) {
		return strings.TrimSpace(strings.Join([]string{"quick:", describe(is, got), "encoding/json:", describe(wanted, want)}, " "))
	}
	return ""
}

func keep(f found) found {
	for i, text := range f.texts {
		f.texts[i] = append([]byte{}, text...)
	}
	return f
}

func describe(is bool, f found) string {
	if !is {
		return "no request"
	}
	b := new(strings.Builder)
	b.WriteString(time.Unix(0, f.time).UTC().Format(time.RFC3339Nano))
	fmt.Fprint(b, " ", f.status, " ", f.duration, " ", f.kind)
	for _, text := range f.texts {
		b.WriteString(" " + strings.ToValidUTF8(string(text), "?"))
	}
	return b.String()
}

// unusual are lines that are odd in some way: both ways of reading have to agree on each.
var unusual = []string{
	`{"StartUTC":"2026-12-22T10:00:00Z","ClientHost":"a\u001b[2Jb","RequestPath":"/\ud83d\ude00\ud83d","RequestHost":"x\\y\"z","DownstreamStatus":200}`,
	"{\"StartUTC\":\"2026-12-22T10:00:00Z\",\"ClientHost\":\"a\xffb\x9b\",\"request_User-Agent\":\"caf\xc3\xa9\"}",
	`{"StartUTC":"2026-12-22T10:00:00Z","RequestPath":"/search?q=a\u0026b=\u003cc\u003e","request_User-Agent":"caf\u00e9 \/ \"x\""}`,
	`{"StartUTC":"2026-12-22T10:00:00.5+02:00","DownstreamStatus":2e2}`,
	`{"StartUTC":"2026-12-22T10:00:00Z","DownstreamStatus":"200"}`,
	`{"StartUTC":"2026-12-22T10:00:00Z","DownstreamStatus":04}`,
	`{"StartUTC":"2026-12-22T10:00:00Z","DownstreamStatus":-0}`,
	`{"StartUTC":"2026-12-22T10:00:00Z","Duration":1.5}`,
	`{"StartUTC":"2026-12-22T10:00:00Z","Duration":99999999999999999999}`,
	`{"StartUTC":"2026-12-22T10:00:00Z","Duration":-5,"DownstreamContentSize":123456789012345678}`,
	`{"StartUTC":"2026-12-22T10:00:00Z","ClientHost":null,"RequestPath":12}`,
	`{"StartUTC":"2026-12-22T10:00:00Z","ClientHost":{"a":[1,"}",{"b":"]"}]},"RequestPath":"/x"}`,
	`{"StartUTC":"2026-12-22T10:00:00Z","x":{"a":[1,"}",{"b":"]"}]},"RequestPath":"/x","y":true,"z":false,"n":null}`,
	`{"StartUTC":"2026-02-30T10:00:00Z"}`, `{"StartUTC":"2026-12-22T24:00:00Z"}`, `{"StartUTC":"2026-12-22T10:00:60Z"}`,
	`{"StartUTC":"2026-12-22T10:00:00.Z"}`, `{"StartUTC":"2026-12-22T10:00:00.1234567891Z"}`,
	`{"StartUTC":"2024-02-29T23:59:59.999999999-11:30"}`, `{"StartUTC":"2023-02-29T00:00:00Z"}`,
	`{"StartUTC":"1969-12-31T23:59:59Z"}`, `{"StartUTC":"1970-01-01T00:30:00+01:00"}`, `{"StartUTC":"1970-01-01T00:00:00Z"}`,
	`{"StartUTC":"2261-12-31T23:59:59-01:00"}`, `{"StartUTC":"2262-01-01T00:00:00Z"}`, `{"StartUTC":"0001-01-01T00:00:00Z"}`,
	`{"StartUTC":"9999-12-31T23:59:59Z"}`, `{"StartUTC":"2026-12-22 10:00:00Z"}`, `{"StartUTC":"2026-12-22T10:00:00z"}`,
	`{"StartUTC":"2026-12-22T10:00:00Z"} x`, `{"StartUTC":"2026-12-22T10:00:00Z",}`, `{"StartUTC":"2026-12-22T10:00:00Z" "a":1}`,
	`{"StartUTC":"2026-12-22T10:00:00Z","a":tru}`, `{}`, `{"a":1}`, ` { "StartUTC" : "2026-12-22T10:00:00Z" , "RouterName" : "r@file" } `,
	`{"StartUTC":"2026-12-22T10:00:00Z","RequestPath":"/a","RequestPath":"/b"}`,
	`{"StartUTC":"2026-12-22T10:00:00Z","requestpath":"/a","REQUESTHOST":"h"}`,
	`{"StartUTC":"2026-12-22T10:00:00Z","Request\u0050ath":"/a"}`,
	`{"time":"2026-12-22T10:00:00+01:00","srcip":"192.0.2.1","uri":"/a","args":"b=1","status":404,"bytes":"12","request_time":0.25}`,
	`{"time":"2026-12-22T10:00:00+01:00","srcip":"192.0.2.1","uri":"/a","status":"x"}`,
	`{"time":"2026-12-22T10:00:00+01:00","srcip":"192.0.2.1","uri":"/a","status":"200","host":5}`,
	`{"time":"2026-12-22T10:00:00+01:00","srcip":"192.0.2.1","uri":"/a\u00e9","status":"200","args":"\u0007"}`,
	`{"time":"2026-12-22T10:00:00+01:00","srcip":"","uri":"/a","status":"200"}`,
	`{"time":"2026-12-22T10:00:00+01:00","srcip":"192.0.2.1","uri":"/a","status":null}`,
	`{"time":"2026-12-22T10:00:00+01:00","srcip":"192.0.2.1","uri":"/a","status":2e2,"request_time":"1e300","bytes":1.5}`,
	`{"time":"2026-12-22T10:00:00+01:00","srcip":"192.0.2.1","uri":"/a","status":"200","request_time":"NaN"}`,
	`{"time":"2026-12-22T10:00:00+01:00","srcip":"192.0.2.1","uri":"/a","status":"200","Duration":"x"}`,
	`{"StartUTC":"2026-12-22T10:00:00Z","RequestPath":"/` + strings.Repeat("é", MaxText) + `","request_User-Agent":"` + strings.Repeat("a", MaxText+1) + `"}`,
}

// lines are made-up lines of both kinds, and the unusual ones.
func lines() []string {
	rng := rand.New(rand.NewPCG(3, 3))
	day := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	all := append(sample.DayOf(day, 200, rng, sample.Line), sample.DayOf(day, 200, rng, sample.NginxLine)...)
	return append(all, unusual...)
}

var pieces = []string{`\u0026`, `\u00e9`, `\ud83d\ude00`, `\ud83d`, `\"`, `\\`, `\/`, `\n`, "é", "\xff", `\u001b`, `\x`, `"`,
	`{`, `}`, `[`, `]`, `,`, `:`, `0`, ` `, `-`, `.`, `e`, `E`, `null`, `true`}

// The quick way of reading a line and encoding/json give the same for every line: the made-up ones, the unusual
// ones, and those with something changed, taken out, put in or doubled.
func TestQuickIsAsEncodingJSON(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(5, 5))
	all := lines()
	quick, requests := 0, 0
	for i, text := range all {
		tries := 60
		if i >= 400 {
			tries = 300
		}
		for n := 0; n <= tries; n++ {
			changed := []byte(text)
			if n > 0 {
				switch at := rng.IntN(len(changed)); rng.IntN(5) {
				case 0:
					changed[at] = byte(rng.IntN(256))
				case 1:
					changed = changed[:at]
				case 2:
					changed = append(changed[:at:at], append([]byte(pieces[rng.IntN(len(pieces))]), changed[at:]...)...)
				case 3:
					changed = append(changed[:at:at], changed[min(at+1+rng.IntN(3), len(changed)):]...)
				default:
					changed = append(changed[:at:at], append([]byte(text[at/2:at]), changed[at:]...)...)
				}
			}
			if diff := same(string(changed)); diff != "" {
				t.Fatalf("line %q: %s", changed, diff)
			}
			var f found
			if is, sure := new(parser).quick(changed, &f); sure {
				quick++
				if is {
					requests++
				}
			}
		}
	}
	// The quick way has to be the usual one, or it's of no use.
	for _, text := range all[:400] {
		if _, sure := new(parser).quick([]byte(text), new(found)); !sure {
			t.Errorf("not read the quick way: %s", text)
		}
	}
	t.Logf("%d lines read the quick way, %d of them requests", quick, requests)
}

func FuzzQuickIsAsEncodingJSON(f *testing.F) {
	for _, text := range lines() {
		f.Add(text)
	}
	f.Fuzz(func(t *testing.T, text string) {
		if diff := same(text); diff != "" {
			t.Errorf("line %q: %s", text, diff)
		}
	})
}

func TestWhen(t *testing.T) {
	t.Parallel()
	for _, text := range []string{"2026-12-23T11:23:35.123456789Z", "2026-12-23T11:23:35Z", "2026-12-23T12:23:35+01:00",
		"2024-02-29T00:00:00.5-08:00", "1971-01-01T00:00:00Z", "2260-12-31T23:59:59.999999999Z", "2000-03-01T00:00:00+14:00"} {
		want, err := time.Parse(time.RFC3339Nano, text)
		if got, ok := when([]byte(text)); err != nil || !ok || got != want.UnixNano() {
			t.Errorf("%s: %v %v, want %v", text, got, ok, want.UnixNano())
		}
	}
	for _, text := range []string{"", "yesterday", "2026-13-01T00:00:00Z", "2026-12-23T11:23:35", "1969-12-31T23:59:59Z",
		"2262-01-01T00:00:00Z", "0001-01-01T00:00:00Z", "9999-12-31T23:59:59Z"} {
		if got, ok := when([]byte(text)); ok {
			t.Errorf("%s is a time: %v", text, got)
		}
	}
}

func BenchmarkParse(b *testing.B) {
	text := []byte(sample.Line(time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC), "192.0.2.7", "www.example.org", "site-1",
		"GET", "/product/42?page=2&sort=price", 200, "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0", "https://search.example.com/", nil))
	for _, way := range []string{"quick", "encoding/json"} {
		b.Run(way, func(b *testing.B) {
			p := &parser{cache: &cache{table: newTable()}}
			var f found
			b.SetBytes(int64(len(text)))
			b.ReportAllocs()
			for b.Loop() {
				if way == "quick" {
					var r Request
					p.parse(text, 0, &r)
				} else {
					p.slow(text, &f)
				}
			}
		})
	}
}
