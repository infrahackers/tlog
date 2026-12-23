// Package sample makes up access logs in Traefik's JSON shape, the same every time, for the tests and to try tlog by
// hand (go run ./internal/sample/cmd <folder> [requests per day] [days]).
package sample

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

var (
	Hosts = [][2]string{
		{"shop.example.org", "shop-1"},
		{"www.example.org", "site-1"},
		{"blog.example.net", "blog-1"},
		{"api.example.net", "api-1"},
	}
	Visitors = func() []string {
		var v []string
		for n := 1; n < 60; n++ {
			v = append(v, fmt.Sprintf("192.0.2.%d", n))
		}
		for n := 1; n < 20; n++ {
			v = append(v, fmt.Sprintf("2001:db8::%x", n))
		}
		return v
	}()
	Scanners      = []string{"203.0.113.7", "203.0.113.80", "185.220.101.4"}
	Probes        = []string{"/.env", "/.git/config", "/wp-login.php", "/xmlrpc.php", "/phpmyadmin/", "/.aws/credentials"}
	Pages         = []string{"/", "/about", "/contact", "/product/42", "/product/7", "/cart", "/static/app.css", "/static/logo.png"}
	Agents        = []string{"Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0", "Mozilla/5.0 (Macintosh) Safari/605.1.15", "Mozilla/5.0 (compatible; ExampleBot/2.1)"}
	ScannerAgents = []string{"curl/8.0", "python-requests/2.32", "Mozilla/5.0 zgrab/0.x"}
)

const (
	Home           = "198.51.100.200"
	NoRouteScanner = "198.51.100.9"
	NoRouteHost    = "192.0.2.10"
	// OldLine is a line in Traefik's old format; the oldest day starts with three of them.
	OldLine = `192.0.2.1 - - [01/Jan/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "-" 1 "x@file" "-" 1ms`
)

// Line is one request in Traefik's JSON shape; rng may be nil. An empty router leaves RouterName out, as Traefik does when no route
// matched.
func Line(when time.Time, client, host, router, method, path string, status int, agent, referrer string, rng *rand.Rand) string {
	if rng == nil {
		rng = rand.New(rand.NewPCG(1, 1))
	}
	duration := int64(rng.ExpFloat64() * 15 * 1e6)
	if status == 502 {
		duration = 30_000_000_000
	}
	size := 19
	if status < 300 {
		size = rng.IntN(20001)
	}
	when = when.UTC()
	data := map[string]any{
		"ClientAddr":            fmt.Sprintf("%s:%d", client, 1024+rng.IntN(64512)),
		"ClientHost":            client,
		"DownstreamContentSize": size,
		"DownstreamStatus":      status,
		"Duration":              duration,
		"OriginStatus":          status,
		"RequestCount":          0,
		"RequestHost":           host,
		"RequestMethod":         method,
		"RequestPath":           path,
		"RequestProtocol":       "HTTP/2.0",
		"StartUTC":              when.Format("2006-01-02T15:04:05.000000") + "123Z",
		"entryPointName":        "websecure",
		"level":                 "info",
		"msg":                   "",
		"request_User-Agent":    agent,
		"time":                  when.Local().Format(time.RFC3339),
	}
	if router != "" {
		data["RouterName"] = router + "@file"
	}
	if referrer != "" {
		data["request_Referer"] = referrer
	}
	line, _ := json.Marshal(data)
	return string(line)
}

func pick[T any](rng *rand.Rand, items []T) T { return items[rng.IntN(len(items))] }

// LineFunc writes one request as a log line: Line for Traefik, NginxLine for nginx.
type LineFunc func(when time.Time, client, host, router, method, path string, status int, agent, referrer string, rng *rand.Rand) string

// NginxLine is one request in the JSON shape of an nginx access log; the router is left out, as
// nginx has none, and time is in the local zone.
func NginxLine(when time.Time, client, host, _, method, path string, status int, agent, referrer string, rng *rand.Rand) string {
	if rng == nil {
		rng = rand.New(rand.NewPCG(1, 1))
	}
	seconds := rng.ExpFloat64() * 0.015
	if status == 502 {
		seconds = 30
	}
	size := 19
	if status < 300 {
		size = rng.IntN(20001)
	}
	uri, args, _ := strings.Cut(path, "?")
	limit := "PASSED"
	if strings.HasPrefix(uri, "/static/") {
		limit = ""
	}
	data := map[string]string{
		"time": when.Local().Format(time.RFC3339), "srcip": client, "proxy_srcip": "::ffff:10.0.0.8",
		"xff": client + ", 192.0.2.250", "host": host, "method": method, "uri": uri, "args": args,
		"status": strconv.Itoa(status), "limit_req_status": limit, "bytes": strconv.Itoa(size),
		"request_time": strconv.FormatFloat(seconds, 'f', 3, 64), "referer": referrer, "user_agent": agent,
	}
	line, _ := json.Marshal(data)
	return string(line)
}

// Day makes count requests on a day (UTC) as Traefik lines, in the order they started.
func Day(day time.Time, count int, rng *rand.Rand) []string { return DayOf(day, count, rng, Line) }

// DayOf makes count requests on a day (UTC) as lines of one kind, in the order they started.
func DayOf(day time.Time, count int, rng *rand.Rand, Line LineFunc) []string {
	start := time.Date(day.Year(), day.Month(), day.Day(), 0, 0, 0, 0, time.UTC)
	type timed struct {
		when time.Time
		line string
	}
	var out []timed
	for range count {
		when := start.Add(time.Duration(rng.Float64() * float64(24*time.Hour-time.Millisecond)))
		roll := rng.Float64()
		var line string
		switch {
		case roll < 0.08: // scanners probing a site
			host := pick(rng, Hosts[:2])
			line = Line(when, pick(rng, Scanners), host[0], host[1], "GET", pick(rng, Probes),
				pick(rng, []int{404, 404, 404, 403}), pick(rng, ScannerAgents), "", rng)
		case roll < 0.11: // a host without a route
			line = Line(when, NoRouteScanner, NoRouteHost, "", "GET", "/", 404, "Mozilla/5.0 zgrab/0.x", "", rng)
		case roll < 0.14: // me
			line = Line(when, Home, Hosts[2][0], Hosts[2][1], "GET", "/admin", 200, Agents[0], "", rng)
		default:
			host := pick(rng, Hosts)
			method := "GET"
			if rng.Float64() < 0.05 {
				method = "POST"
			}
			status := 200
			switch n := rng.IntN(100); {
			case n < 6:
				status = 304
			case n < 9:
				status = 301
			case n < 14:
				status = 404
			case n < 15:
				status = 502
			}
			referrer := ""
			if rng.Float64() < 0.2 {
				referrer = "https://search.example.com/"
			}
			line = Line(when, pick(rng, Visitors), host[0], host[1], method, pick(rng, Pages), status,
				pick(rng, Agents), referrer, rng)
		}
		out = append(out, timed{when, line})
	}
	slices.SortFunc(out, func(a, b timed) int { return a.when.Compare(b.when) })
	lines := make([]string, len(out))
	for i, t := range out {
		lines[i] = t.line
	}
	return lines
}

// Write writes today's access.log, yesterday's access.log-YYYYMMDD and older days gzipped, as logrotate leaves them.
// The oldest day starts with three lines in Traefik's old format, as on the day the log was switched to JSON.
func Write(folder string, perDay, days int, today time.Time, seed uint64) error {
	return write(folder, perDay, days, today, seed, false)
}

// WriteNginx writes nginx's logs in JSON, rotated with numbers as Debian does: access.log today, access.log.1
// yesterday and older days gzipped (access.log.2.gz and on).
func WriteNginx(folder string, perDay, days int, today time.Time, seed uint64) error {
	return write(folder, perDay, days, today, seed, true)
}

func write(folder string, perDay, days int, today time.Time, seed uint64, nginx bool) error {
	line := Line
	if nginx {
		line = NginxLine
	}
	rng := rand.New(rand.NewPCG(seed, seed))
	if err := os.MkdirAll(folder, 0o755); err != nil {
		return err
	}
	for back := days - 1; back >= 0; back-- {
		day := today.AddDate(0, 0, -back)
		text := strings.Join(DayOf(day, perDay, rng, line), "\n") + "\n"
		if back == days-1 && !nginx {
			text = strings.Repeat(OldLine+"\n", 3) + text
		}
		name := "access.log-" + day.AddDate(0, 0, 1).Format("20060102")
		if nginx {
			name = fmt.Sprintf("access.log.%d", back)
		}
		var err error
		switch back {
		case 0:
			err = os.WriteFile(filepath.Join(folder, "access.log"), []byte(text), 0o644)
		case 1:
			err = os.WriteFile(filepath.Join(folder, name), []byte(text), 0o644)
		default:
			err = writeGzip(filepath.Join(folder, name+".gz"), text)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func writeGzip(path, text string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	z := gzip.NewWriter(f)
	if _, err := z.Write([]byte(text)); err != nil {
		f.Close()
		return err
	}
	if err := z.Close(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
