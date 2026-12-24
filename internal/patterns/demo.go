package patterns

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"time"

	"github.com/infrahackers/tlog/internal/sample"
)

// Demo makes up requests that have each of the patterns, as Traefik lines in the order they started, in the three
// days before a moment, most of them in its last six hours: to try the Patterns tab on, and for the tests. The clients are from the ranges that are for
// documentation; the crawlers' agents are made from the list here.
func Demo(until time.Time, seed uint64) []string {
	rng := rand.New(rand.NewPCG(seed, seed))
	type timed struct {
		when time.Time
		line string
	}
	var out []timed
	start := until.Add(-6 * time.Hour)
	shop, site := sample.Hosts[0], sample.Hosts[1]
	browser := sample.Agents[0]
	add := func(after time.Duration, client string, host [2]string, method, path string, status int, agent string) {
		when := start.Add(after)
		out = append(out, timed{when, sample.Line(when, client, host[0], host[1], method, path, status, agent, "", rng)})
	}
	crawler := func(kind Kind, n int) string {
		for _, c := range Crawlers {
			if c.Kind == kind {
				if n == 0 {
					return "Mozilla/5.0 (compatible; " + c.Token + "/1.0; +https://crawler.example/about)"
				}
				n--
			}
		}
		panic("no such crawler")
	}
	// Visitors, for three days: someone asks for a page, mostly from another one, and the browser
	// for what the page needs. The shop is the busiest. One hour today the blog gets nothing, and one hour the API
	// gets ten times its share, with errors.
	thisHour := until.Truncate(time.Hour)
	quiet, busy := thisHour.Add(-2*time.Hour), thisHour.Add(-3*time.Hour)
	visit := func(when time.Time, host [2]string, status int) {
		client := sample.Visitors[rng.IntN(len(sample.Visitors))]
		agent := sample.Agents[rng.IntN(2)]
		referrer := ""
		if rng.IntN(4) > 0 {
			referrer = "https://" + host[0] + "/"
		}
		page := sample.Pages[rng.IntN(6)]
		if host == sample.Hosts[3] {
			out = append(out, timed{when, sample.Line(when, client, host[0], host[1], "GET", "/v1/items", status, agent, "", rng)})
			return
		}
		out = append(out, timed{when, sample.Line(when, client, host[0], host[1], "GET", page, status, agent, referrer, rng)})
		for _, asset := range sample.Pages[6:] {
			out = append(out, timed{when.Add(200 * time.Millisecond),
				sample.Line(when.Add(200*time.Millisecond), client, host[0], host[1], "GET", asset, 200, agent, "https://"+host[0]+page, rng)})
		}
	}
	for at := thisHour.Add(-3 * 24 * time.Hour); at.Before(until); at = at.Add(time.Hour) {
		for i, host := range sample.Hosts {
			visits := []int{40, 50, 50, 30}[i]
			if host == sample.Hosts[2] && at.Equal(quiet) {
				continue
			}
			if host == sample.Hosts[3] && at.Equal(busy) {
				visits = 400
			}
			for v := range visits {
				when := at.Add(time.Duration(rng.Float64() * float64(time.Hour)))
				if !when.Before(until) {
					continue
				}
				status := 200
				if rng.IntN(25) == 0 {
					status = 404
				}
				if visits == 400 && v%7 == 0 {
					status = 503
				}
				visit(when, host, status)
			}
		}
	}
	// A scanner that goes through a list of paths in four minutes.
	probes := []string{"/.env", "/.git/config", "/wp-login.php", "/phpmyadmin/", "/.aws/credentials", "/backup.zip", "/old/",
		"/test.php", "/admin.php", "/api/.env", "/cgi-bin/test.cgi", "/server-status"}
	for i := range 38 {
		path := fmt.Sprintf("/page-%d.php", i)
		if i < len(probes) {
			path = probes[i]
		}
		add(time.Hour+time.Duration(i)*6*time.Second, "203.0.113.7", shop, "GET", path, 404, "Mozilla/5.0 zgrab/0.x")
	}
	// Five addresses of one network that each ask for a few attack paths.
	for i := range 20 {
		add(2*time.Hour+time.Duration(i)*40*time.Second, fmt.Sprintf("198.51.100.%d", 20+i%5), site, "GET",
			[]string{"/.env", "/.git/HEAD", "/../../etc/passwd", "/?q=1%20union%20select%201"}[i%4], 403, "curl/8.0")
	}
	// A scanner with addresses all over a provider's range: two attack paths from each, so none of them is a
	// finding by itself, and no /24 has three of them. The range is 198.18.0.0/15, which is set aside for tests
	// as the documentation ranges are: those are a /24 each, and this takes a /16.
	for i := range 12 {
		add(2*time.Hour+30*time.Minute+time.Duration(i)*50*time.Second, fmt.Sprintf("198.18.%d.%d", []int{3, 40, 77, 130, 201, 250}[i%6], 10+i%6),
			shop, "GET", []string{"/.env", "/.git/config"}[i/6], 404, browser)
	}
	// Login attempts: one address against a login that answers 401, and a network against one that answers 200.
	for i := range 60 {
		add(3*time.Hour+time.Duration(i)*2*time.Second, "203.0.113.80", shop, "POST", "/login", 401, browser)
	}
	for i := range 45 {
		add(3*time.Hour+30*time.Minute+time.Duration(i)*5*time.Second, fmt.Sprintf("2001:db8:5:%x::1", i%9), site, "POST",
			"/wp-login.php", 200, browser)
	}
	// Someone who logs in: a 200 that's followed by other pages, and isn't a finding.
	add(3*time.Hour, "192.0.2.50", site, "POST", "/wp-login.php", 200, browser)
	add(3*time.Hour+time.Second, "192.0.2.50", site, "GET", "/wp-admin/", 200, browser)
	// Crawlers, over several addresses.
	for i := range 240 {
		add(time.Duration(i)*80*time.Second, fmt.Sprintf("2001:db8:10::%x", 1+i%12), sample.Hosts[i%4], "GET",
			fmt.Sprintf("/product/%d", i), 200, crawler(AICrawler, 0))
	}
	for i := range 40 {
		add(time.Duration(i)*8*time.Minute, "2001:db8:11::1", sample.Hosts[i%2], "GET", fmt.Sprintf("/product/%d", i), 200,
			crawler(AICrawler, 3))
	}
	for i := range 90 {
		add(time.Duration(i)*4*time.Minute, fmt.Sprintf("2001:db8:12::%x", 1+i%3), shop, "GET", fmt.Sprintf("/product/%d", i),
			200, crawler(SearchCrawler, 0))
	}
	for i := range 70 {
		add(time.Duration(i)*5*time.Minute, "2001:db8:13::1", site, "GET", fmt.Sprintf("/product/%d", i), 200,
			crawler(SEOCrawler, 0))
	}
	for i := range 25 {
		add(time.Duration(i)*13*time.Minute, "2001:db8:14::1", site, "GET", "/feed", 200,
			"Mozilla/5.0 (compatible; ExampleBot/2.1; +https://bot.example/)")
	}
	// Scripts, no agent, an old browser, and an address that changes its agent each time.
	for i := range 50 {
		add(time.Duration(i)*7*time.Minute, "2001:db8:15::1", sample.Hosts[3], "GET", "/v1/items", 200, "python-requests/2.32")
	}
	for i := range 12 {
		add(4*time.Hour+time.Duration(i)*time.Minute, "2001:db8:16::1", shop, "GET", "/", 200, "")
	}
	for i := range 9 {
		add(4*time.Hour+time.Duration(i)*time.Minute, "2001:db8:17::1", shop, "GET", "/cart", 200,
			"Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)")
	}
	for i := range 30 {
		add(4*time.Hour+time.Duration(i)*20*time.Second, "2001:db8:18::1", shop, "GET", fmt.Sprintf("/product/%d", i), 200,
			fmt.Sprintf("Mozilla/5.0 (X11; Linux x86_64) Firefox/%d.0", 100+i))
	}
	// Odd requests.
	for i := range 6 {
		add(5*time.Hour+time.Duration(i)*time.Minute, "2001:db8:19::1", shop, "PROPFIND", "/", 405, browser)
	}
	for i := range 4 {
		add(5*time.Hour+time.Duration(i)*time.Minute, "2001:db8:1a::1", site, "GET", "/search?q="+strings.Repeat("A", 1500),
			400, browser)
	}
	for i := range 30 {
		add(5*time.Hour+time.Duration(i)*30*time.Second, fmt.Sprintf("2001:db8:1b::%x", 1+i%4), [2]string{sample.NoRouteHost, ""},
			"GET", "/", 404, browser)
	}
	// A scraper: a page every two seconds for ten minutes, and nothing that a browser would load with them.
	for i := range 300 {
		add(90*time.Minute+time.Duration(i)*2*time.Second+time.Duration(rng.IntN(300))*time.Millisecond, "2001:db8:30::1", shop,
			"GET", fmt.Sprintf("/product/%d", 1000+i), 200, browser)
	}
	// Bursts: a client that asks now and then, and then 240 times in a minute; and six addresses of a network
	// that each ask 40 times in the same minute.
	for i := range 20 {
		add(time.Duration(i)*9*time.Minute, "2001:db8:31::1", site, "GET", "/static/app.css", 200, browser)
	}
	spike := start.Add(200 * time.Minute).Truncate(time.Minute).Sub(start)
	for i := range 240 {
		add(spike+time.Duration(i)*200*time.Millisecond, "2001:db8:31::1", site, "GET", "/static/app.css", 200, browser)
	}
	for i := range 240 {
		add(spike+30*time.Minute+time.Duration(i)*200*time.Millisecond, fmt.Sprintf("2001:db8:32:%x::1", i%6), site, "GET",
			"/static/logo.png", 200, browser)
	}
	slices.SortStableFunc(out, func(a, b timed) int { return a.when.Compare(b.when) })
	lines := make([]string, len(out))
	for i, t := range out {
		lines[i] = t.line
	}
	return lines
}

// Scanners is made-up requests, oldest first, of n scanners that have nothing to do with each other, and of one
// address that tries a login: n+1 findings, for trying out what happens with more of them than are shown. Each
// scanner has a /32 of its own in 3fff::/20, the IPv6 documentation range that has that many.
func Scanners(until time.Time, n int) []string {
	rng := rand.New(rand.NewPCG(1, 1))
	shop, browser := sample.Hosts[0], sample.Agents[0]
	start := until.Add(-time.Duration(n+20) * time.Second)
	var out []string
	for i := range n {
		// The first asks for the most, so that the order of their scores is known; each asks for enough not to be a
		// small one (SmallScan).
		for j := range 25 + (n-i)/100 {
			when := start.Add(time.Duration(i)*time.Second + time.Duration(j)*time.Millisecond)
			out = append(out, sample.Line(when, fmt.Sprintf("3fff:%x::1", i+1), shop[0], shop[1], "GET", "/.env", 404, browser, "", rng))
		}
	}
	for i := range 12 {
		when := start.Add(time.Duration(n)*time.Second + time.Duration(i)*time.Second)
		out = append(out, sample.Line(when, "203.0.113.80", shop[0], shop[1], "POST", "/login", 401, browser, "", rng))
	}
	return out
}
