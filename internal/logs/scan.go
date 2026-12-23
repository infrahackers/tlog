package logs

import (
	"bytes"
	"time"
	"unicode/utf8"
)

// The quick way to read a line: Traefik and nginx write a flat JSON object of strings and numbers, and of its
// fields only a few are kept. scan finds those without encoding/json, which is left with every line that's unusual
// in any way, so that both read a line the same; the tests compare them.

// Slots of the fields that are kept.
const (
	sStartUTC = iota
	sClientHost
	sStatus
	sMethod
	sHost
	sPath
	sRouter
	sDuration
	sSize
	sAgent
	sReferrer
	nTime
	nSrcIP
	nHost
	nMethod
	nURI
	nArgs
	nStatus
	nBytes
	nRequestTime
	nReferer
	nUserAgent
	slots
)

// value is one field's value as it is in the line.
type value struct {
	raw  []byte // a string without its quotes, or a number as written
	kind byte   // 0 not there, 's' a string of plain ASCII without escapes, 'e' a string to decode, 'n' a number
}

var names = [slots]string{"StartUTC", "ClientHost", "DownstreamStatus", "RequestMethod", "RequestHost", "RequestPath",
	"RouterName", "Duration", "DownstreamContentSize", "request_User-Agent", "request_Referer", "time", "srcip", "host",
	"method", "uri", "args", "status", "bytes", "request_time", "referer", "user_agent"}

// slot is the place of a key that's kept, -1 for another key, and -2 for a key that's written in another case,
// which encoding/json takes too.
func slot(key []byte) int {
	switch string(key) { // no allocation
	case "StartUTC":
		return sStartUTC
	case "ClientHost":
		return sClientHost
	case "DownstreamStatus":
		return sStatus
	case "RequestMethod":
		return sMethod
	case "RequestHost":
		return sHost
	case "RequestPath":
		return sPath
	case "RouterName":
		return sRouter
	case "Duration":
		return sDuration
	case "DownstreamContentSize":
		return sSize
	case "request_User-Agent":
		return sAgent
	case "request_Referer":
		return sReferrer
	case "time":
		return nTime
	case "srcip":
		return nSrcIP
	case "host":
		return nHost
	case "method":
		return nMethod
	case "uri":
		return nURI
	case "args":
		return nArgs
	case "status":
		return nStatus
	case "bytes":
		return nBytes
	case "request_time":
		return nRequestTime
	case "referer":
		return nReferer
	case "user_agent":
		return nUserAgent
	}
	for _, name := range names {
		if len(name) == len(key) && bytes.EqualFold([]byte(name), key) {
			return -2
		}
	}
	return -1
}

func space(c byte) bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n' }

func hex(c byte) bool { return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F' }

// str reads a string that starts at line[i] == '"': where it ends (after the quote), and whether it's plain:
// ASCII without escapes. ok is false for a string that isn't valid JSON.
func str(line []byte, i int) (end int, plain, ok bool) {
	plain = true
	for j := i + 1; j < len(line); j++ {
		switch c := line[j]; {
		case c == '"':
			return j + 1, plain, true
		case c == '\\':
			plain = false
			j++
			if j >= len(line) {
				return 0, false, false
			}
			switch line[j] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
			case 'u':
				if j+4 >= len(line) || !hex(line[j+1]) || !hex(line[j+2]) || !hex(line[j+3]) || !hex(line[j+4]) {
					return 0, false, false
				}
				j += 4
			default:
				return 0, false, false
			}
		case c < 0x20:
			return 0, false, false
		case c >= utf8.RuneSelf:
			plain = false
		}
	}
	return 0, false, false
}

func digits(line []byte, i int) int {
	for i < len(line) && '0' <= line[i] && line[i] <= '9' {
		i++
	}
	return i
}

// number reads a JSON number at line[i]: where it ends, 0 when it isn't one.
func number(line []byte, i int) int {
	if i < len(line) && line[i] == '-' {
		i++
	}
	switch {
	case i < len(line) && line[i] == '0':
		i++
	case i < len(line) && '1' <= line[i] && line[i] <= '9':
		i = digits(line, i)
	default:
		return 0
	}
	if i < len(line) && line[i] == '.' {
		j := digits(line, i+1)
		if j == i+1 {
			return 0
		}
		i = j
	}
	if i < len(line) && (line[i] == 'e' || line[i] == 'E') {
		i++
		if i < len(line) && (line[i] == '+' || line[i] == '-') {
			i++
		}
		j := digits(line, i)
		if j == i {
			return 0
		}
		i = j
	}
	return i
}

// scan finds the kept fields of a line that is a JSON object as Traefik and nginx write it: strings, numbers, true,
// false and null, with the kept fields in plain ASCII. It gives false for anything else, valid or not, which is
// left to encoding/json: that way both read the same.
func scan(line []byte, v *[slots]value) bool {
	*v = [slots]value{}
	i, n := 0, len(line)
	for i < n && space(line[i]) {
		i++
	}
	if i >= n || line[i] != '{' {
		return false
	}
	i++
	for {
		for i < n && space(line[i]) {
			i++
		}
		if i >= n || line[i] != '"' {
			return false
		}
		end, plain, ok := str(line, i)
		if !ok || !plain {
			return false
		}
		s := slot(line[i+1 : end-1])
		if s == -2 || s >= 0 && v[s].kind != 0 { // another case, or twice
			return false
		}
		i = end
		for i < n && space(line[i]) {
			i++
		}
		if i >= n || line[i] != ':' {
			return false
		}
		i++
		for i < n && space(line[i]) {
			i++
		}
		if i >= n {
			return false
		}
		switch c := line[i]; {
		case c == '"':
			end, plain, ok := str(line, i)
			if !ok {
				return false
			}
			if s >= 0 {
				v[s] = value{line[i+1 : end-1], 's'}
				if !plain {
					v[s].kind = 'e'
				}
			}
			i = end
		case c == '-' || '0' <= c && c <= '9':
			end := number(line, i)
			if end == 0 {
				return false
			}
			if s >= 0 {
				v[s] = value{line[i:end], 'n'}
			}
			i = end
		case s < 0 && n-i >= 4 && (string(line[i:i+4]) == "null" || string(line[i:i+4]) == "true"):
			i += 4
		case s < 0 && n-i >= 5 && string(line[i:i+5]) == "false":
			i += 5
		default:
			return false
		}
		for i < n && space(line[i]) {
			i++
		}
		if i < n && line[i] == ',' {
			i++
			continue
		}
		if i < n && line[i] == '}' {
			i++
			break
		}
		return false
	}
	for i < n && space(line[i]) {
		i++
	}
	return i == n
}

func unhex(c byte) rune {
	switch {
	case c <= '9':
		return rune(c - '0')
	case c >= 'a':
		return rune(c - 'a' + 10)
	}
	return rune(c - 'A' + 10)
}

// decode turns the strings with escapes or bytes beyond ASCII into their text, in buf, which has to have room for
// the whole line so that it doesn't move. False for what's left to encoding/json: bytes that aren't UTF-8 and
// \u escapes of half a pair, which it replaces.
func decode(v *[slots]value, buf []byte) bool {
	buf = buf[:0]
	for s := range v {
		if v[s].kind != 'e' {
			continue
		}
		raw := v[s].raw
		v[s].kind = 's'
		if !utf8.Valid(raw) {
			return false
		}
		if bytes.IndexByte(raw, '\\') < 0 {
			continue
		}
		start := len(buf)
		for i := 0; i < len(raw); i++ {
			c := raw[i]
			if c != '\\' {
				buf = append(buf, c)
				continue
			}
			i++
			switch raw[i] {
			case 'b':
				buf = append(buf, '\b')
			case 'f':
				buf = append(buf, '\f')
			case 'n':
				buf = append(buf, '\n')
			case 'r':
				buf = append(buf, '\r')
			case 't':
				buf = append(buf, '\t')
			case 'u':
				r := unhex(raw[i+1])<<12 | unhex(raw[i+2])<<8 | unhex(raw[i+3])<<4 | unhex(raw[i+4])
				if 0xd800 <= r && r <= 0xdfff {
					return false
				}
				buf = utf8.AppendRune(buf, r)
				i += 4
			default: // a quote, a backslash or a slash
				buf = append(buf, raw[i])
			}
		}
		v[s].raw = buf[start:]
	}
	return true
}

// integer gives a number field as encoding/json reads one into an int64: whole numbers only.
func (v value) integer() (int64, bool) {
	switch v.kind {
	case 0:
		return 0, true
	case 'n':
		if len(v.raw) > 18 {
			return 0, false
		}
		var n int64
		for _, c := range v.raw {
			if c < '0' || c > '9' {
				return 0, false
			}
			n = n*10 + int64(c-'0')
		}
		return n, true
	}
	return 0, false
}

var monthDays = [...]int{31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}

func two(b []byte) (int, bool) {
	if b[0] < '0' || b[0] > '9' || b[1] < '0' || b[1] > '9' {
		return 0, false
	}
	return int(b[0]-'0')*10 + int(b[1]-'0'), true
}

// The times a request can have: from 1970 to 2261, which is what fits in the nanoseconds of Request.Time with room
// to spare. A line with another time isn't taken as a request: it's a damaged line, and it would stretch the
// summary's timeline over centuries.
var (
	earliest = time.Unix(0, 0)
	latest   = time.Date(2262, 1, 1, 0, 0, 0, 0, time.UTC)
)

// when reads an RFC 3339 time as time.Parse does, in Unix nanoseconds: the usual shape here, and anything else
// by time.Parse. False for what isn't a time, or is outside earliest and latest.
func when(b []byte) (int64, bool) {
	if len(b) >= 20 && b[4] == '-' && b[7] == '-' && b[10] == 'T' && b[13] == ':' && b[16] == ':' {
		y1, ok1 := two(b[0:])
		y2, ok2 := two(b[2:])
		month, ok3 := two(b[5:])
		day, ok4 := two(b[8:])
		hour, ok5 := two(b[11:])
		minute, ok6 := two(b[14:])
		second, ok7 := two(b[17:])
		year := y1*100 + y2
		if ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7 && year > 1970 && year < 2261 && month >= 1 && month <= 12 &&
			day >= 1 && hour < 24 && minute < 60 && second < 60 {
			leap := year%4 == 0 && (year%100 != 0 || year%400 == 0)
			last := monthDays[month-1]
			if month == 2 && leap {
				last = 29
			}
			i, nanos, digits := 19, 0, 0
			if b[i] == '.' {
				for i++; i < len(b) && '0' <= b[i] && b[i] <= '9'; i++ {
					if digits < 9 {
						nanos = nanos*10 + int(b[i]-'0')
					}
					digits++
				}
				for d := digits; d < 9; d++ {
					nanos *= 10
				}
			}
			offset, zone := 0, false
			if i == len(b)-1 && b[i] == 'Z' {
				zone = true
			} else if i == len(b)-6 && (b[i] == '+' || b[i] == '-') && b[i+3] == ':' {
				h, okh := two(b[i+1:])
				m, okm := two(b[i+4:])
				if okh && okm && h <= 14 && m < 60 {
					offset, zone = h*3600+m*60, true
					if b[i] == '-' {
						offset = -offset
					}
				}
			}
			if day <= last && zone && (b[19] != '.' || digits > 0) && digits <= 9 {
				// Days since 1970-01-01 (Howard Hinnant's days_from_civil).
				y := year
				if month <= 2 {
					y--
				}
				era := y / 400
				yoe := y - era*400
				mp := (month + 9) % 12
				doy := (153*mp+2)/5 + day - 1
				doe := yoe*365 + yoe/4 - yoe/100 + doy
				days := int64(era*146097 + doe - 719468)
				seconds := days*86400 + int64(hour*3600+minute*60+second) - int64(offset)
				return seconds*1e9 + int64(nanos), true
			}
		}
	}
	t, err := time.Parse(time.RFC3339Nano, string(b))
	if err != nil || t.Before(earliest) || !t.Before(latest) {
		return 0, false
	}
	return t.UnixNano(), true
}
