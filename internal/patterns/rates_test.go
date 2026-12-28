package patterns

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/infrahackers/tlog/internal/filter"
	"github.com/infrahackers/tlog/internal/logs"
)

// at is a made-up request at a time after noon.
func at(after time.Duration, client, host, path string, status int, agent, referrer string) logs.Record {
	return logs.Record{
		Time: noon.Add(after).UnixNano(), Client: client, Method: "GET", Host: host, Path: path, Status: status,
		Router: "site-1", Agent: agent, Referrer: referrer, Kind: logs.Traefik,
	}
}

// sorted puts made-up requests in the order of their times, as a log has them.
func sorted(records []logs.Record) []logs.Record {
	out := append([]logs.Record(nil), records...)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].Time < out[j-1].Time; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

func TestShapes(t *testing.T) {
	for path, want := range map[string]string{
		"/": "page", "/about": "page", "/product/42?ref=home": "page", "/blog/2026/a-post.html": "page", "/index.php": "page",
		"/docs/manual.pdf": "page", "/search?q=app.css": "page", "/category/images": "page",
		"/static/app.css": "asset", "/app.JS?v=3": "asset", "/logo.png": "asset", "/favicon.ico": "asset", "/fonts/a.woff2": "asset",
		"/assets/chunk-abc": "asset", "/_next/static/chunks/main.js": "asset", "/wp-content/themes/x/style.css": "asset",
		"/api/items": "data", "/api/items.png": "asset", "/v1/items/7": "data", "/graphql": "data", "/feed": "data",
		"/sitemap.xml": "data", "/robots.txt": "data", "/data/export.json": "data", "/wp-json/wp/v2/posts": "data",
		"/health": "data", "/.well-known/security.txt": "data",
		// The names of data are whole segments: these are pages.
		"/feedback": "page", "/healthy-recipes": "page", "/pinguin": "page", "/metrics-dashboard": "page",
		"/graphql-guide": "page", "/blog/feeding-birds": "page", "/shop/ping-pong-table": "page", "/healthcare/": "page",
		// And these are data, at the end of the path or further on, with an extension or a query.
		"/feed/rss": "data", "/blog/feed/": "data", "/feeds": "data", "/feed.php": "data", "/ping": "data",
		"/ping?x=1": "data", "/metrics": "data", "/HEALTH": "data", "/healthz": "data", "/graphql/v1": "data",
	} {
		got := "page"
		switch {
		case Asset(path):
			got = "asset"
		case Data(path):
			got = "data"
		}
		if got != want {
			t.Errorf("%q is %s, not %s", path, got, want)
		}
	}
}

func TestScraper(t *testing.T) {
	// pages asks for n different pages, one each step.
	pages := func(client string, n int, step time.Duration, agent, referrer string) (out []logs.Record) {
		for i := range n {
			out = append(out, at(time.Duration(i)*step, client, "shop.example.org", fmt.Sprintf("/product/%d", i), 200, agent, referrer))
		}
		return out
	}
	got := find(Scraper, pages("203.0.113.9", 400, 3*time.Second, browser, "")...)
	if len(got) != 1 || got[0].Who != "203.0.113.9" || got[0].Reason != "400 pages, 0 assets, no referrer, 1 per 3 s, for 19 min" ||
		got[0].Filter != "client:203.0.113.9" || got[0].Requests != 400 || got[0].Score != score(Scraper, 400, false) {
		t.Errorf("a scraper: %+v", got)
	}
	// It stays one with a script's agent, a few assets and referrers, and an uneven pause.
	uneven := pages("203.0.113.9", 400, 3*time.Second, "python-requests/2.32", "")
	for i := range uneven {
		uneven[i].Time += int64(i%5) * int64(400*time.Millisecond)
		if i%40 == 0 {
			uneven[i].Referrer = "https://shop.example.org/"
			uneven = append(uneven, at(time.Duration(i)*3*time.Second, "203.0.113.9", "shop.example.org", "/static/app.css", 200, browser, ""))
		}
	}
	if got := find(Scraper, sorted(uneven)...); len(got) != 1 || !strings.Contains(got[0].Reason, "10 assets, a referrer on 2.5 %, 1 per 3 s") {
		t.Errorf("a less tidy scraper: %+v", got)
	}

	// Pages whose names only start like those of data are pages: /feedback/7 is no feed, /healthy-recipes/7 no
	// health check.
	for _, folder := range []string{"/feedback/", "/healthy-recipes/", "/pinguin/", "/metrics-dashboard/"} {
		named := pages("203.0.113.9", 400, 3*time.Second, browser, "")
		for i := range named {
			named[i].Path = fmt.Sprintf("%s%d", folder, i)
		}
		if got := find(Scraper, named...); len(got) != 1 || !strings.HasPrefix(got[0].Reason, "400 pages, 0 assets") {
			t.Errorf("pages in %s: %+v", folder, got)
		}
	}
	// A program that reads feeds and health checks reads no pages.
	feeds := pages("203.0.113.9", 400, 3*time.Second, browser, "")
	for i := range feeds {
		feeds[i].Path = []string{"/feed", "/blog/%d/feed/", "/health", "/ping", "/metrics/%d"}[i%5]
		if strings.Contains(feeds[i].Path, "%d") {
			feeds[i].Path = fmt.Sprintf(feeds[i].Path, i)
		}
	}
	if got := find(Scraper, feeds...); got != nil {
		t.Errorf("feeds and health checks: %+v", got)
	}

	// Not one: too few pages, too short, the same pages over and over, or a crawler that names itself.
	for name, records := range map[string][]logs.Record{
		"99 pages":      pages("203.0.113.9", ScrapePages-1, 5*time.Second, browser, ""),
		"four minutes":  pages("203.0.113.9", 240, time.Second, browser, ""),
		"a crawler":     pages("203.0.113.9", 400, 3*time.Second, "Mozilla/5.0 (compatible; ExampleBot/2.1; +https://bot.example/)", ""),
		"with referrer": pages("203.0.113.9", 400, 3*time.Second, browser, "https://shop.example.org/"),
	} {
		if got := find(Scraper, records...); got != nil {
			t.Errorf("%s: %+v", name, got)
		}
	}
	same := pages("203.0.113.9", 400, 3*time.Second, browser, "")
	for i := range same {
		same[i].Path = fmt.Sprintf("/product/%d", i%20) // a monitor that goes round
	}
	if got := find(Scraper, same...); got != nil {
		t.Errorf("twenty pages over and over: %+v", got)
	}
	// Someone who reads a lot, steadily even, in a browser: each page with what it loads, from the page before.
	var reader []logs.Record
	for i := range 300 {
		when := time.Duration(i) * 20 * time.Second
		page := fmt.Sprintf("/docs/chapter-%d", i)
		reader = append(reader, at(when, "192.0.2.7", "www.example.org", page, 200, browser, "https://www.example.org/docs/"),
			at(when+100*time.Millisecond, "192.0.2.7", "www.example.org", "/static/app.css", 200, browser, "https://www.example.org"+page),
			at(when+150*time.Millisecond, "192.0.2.7", "www.example.org", "/static/logo.png", 200, browser, "https://www.example.org"+page))
	}
	if got := find(Scraper, reader...); got != nil {
		t.Errorf("a reader: %+v", got)
	}
	// Someone who reads in fits and starts, even without assets (they can be on another server) or referrers: a few
	// pages quickly, and then one for minutes, a spread of over twice the average. One that pauses at random as a
	// scraper does, with a spread between once and twice its average, is one (below).
	var person []logs.Record
	when := time.Duration(0)
	for i := range 300 {
		when += []time.Duration{2 * time.Second, 3 * time.Second, 2 * time.Second, 5 * time.Second, 9 * time.Minute, 4 * time.Second}[i%6]
		person = append(person, at(when, "192.0.2.8", "www.example.org", fmt.Sprintf("/docs/chapter-%d", i), 200, browser, ""))
	}
	if got := find(Scraper, person...); got != nil {
		t.Errorf("a person: %+v", got)
	}
	// An API client, and so any client of a site that's only an API: it asks for data, not for pages.
	var api []logs.Record
	for i := range 2000 {
		api = append(api, at(time.Duration(i)*time.Second, "192.0.2.9", "api.example.net", fmt.Sprintf("/v1/items/%d", i), 200, "curl/8.0", ""),
			at(time.Duration(i)*time.Second+time.Millisecond, "192.0.2.10", "api.example.net", fmt.Sprintf("/api/orders/%d.json", i), 200, "okhttp/4.12", ""))
	}
	if got := find(Scraper, api...); got != nil {
		t.Errorf("API clients: %+v", got)
	}
	// A scraper that pauses at random, from a second to half a minute: a spread of about 1.5 times its average.
	var random []logs.Record
	when = 0
	for i := range 300 {
		when += []time.Duration{time.Second, 2 * time.Second, time.Second, 30 * time.Second, time.Second, 2 * time.Second}[i%6]
		random = append(random, at(when, "203.0.113.10", "www.example.org", fmt.Sprintf("/item/%d", i), 200, browser, ""))
	}
	if got := find(Scraper, random...); len(got) != 1 {
		t.Errorf("a scraper with random pauses: %+v", got)
	}
	// A scraper that stops for the day and goes on: the breaks aren't part of its pace.
	nightly := pages("203.0.113.9", 200, 3*time.Second, browser, "")
	for i := 100; i < 200; i++ {
		nightly[i].Time += int64(24 * time.Hour)
	}
	if got := find(Scraper, nightly...); len(got) != 1 || !strings.HasSuffix(got[0].Reason, "1 per 3 s, for 9 min") {
		t.Errorf("a nightly scraper: %+v", got)
	}
	// Four addresses of a network with 40 pages each are one scraper; two of them are none.
	var spread []logs.Record
	for i := range 160 {
		spread = append(spread, at(time.Duration(i)*2*time.Second, fmt.Sprintf("2001:db8:7:%d::1", i%4), "shop.example.org",
			fmt.Sprintf("/product/%d", i), 200, browser, ""))
	}
	got = find(Scraper, spread...)
	if len(got) != 1 || got[0].Who != "2001:db8:7::/48" || got[0].Addresses != 4 || got[0].Score != score(Scraper, 160, true) ||
		got[0].Reason != "4 addresses: 160 pages, 0 assets, no referrer, 1 per 2 s, for 5 min" {
		t.Errorf("a network: %+v", got)
	}
	for i := range spread {
		spread[i].Client = fmt.Sprintf("2001:db8:7:%d::1", i%2)
	}
	if got := find(Scraper, spread...); got != nil {
		t.Errorf("two addresses with 80 pages each: %+v", got)
	}
}

func TestBurst(t *testing.T) {
	// A client with a request every minute for an hour, and then 300 in one minute.
	var records []logs.Record
	for i := range 60 {
		records = append(records, at(time.Duration(i)*time.Minute, "203.0.113.9", "www.example.org", "/static/app.css", 200, browser, ""))
	}
	for i := range 300 {
		records = append(records, at(30*time.Minute+time.Duration(i)*190*time.Millisecond, "203.0.113.9", "www.example.org", "/static/app.css", 200, browser, ""))
	}
	got := find(Burst, sorted(records)...)
	local := noon.Add(30 * time.Minute).Local()
	wantFilter := fmt.Sprintf("client:203.0.113.9 since:%s until:%s", local.Format("2006-01-02T15:04"), local.Add(time.Minute).Format("2006-01-02T15:04"))
	if len(got) != 1 || got[0].Who != "203.0.113.9" || got[0].Reason != "301 requests in 1 min, 301× its usual (1 per min)" ||
		got[0].Filter != wantFilter || got[0].Requests != 301 || got[0].Score != score(Burst, 301, false) ||
		got[0].First != noon.Add(30*time.Minute).UnixNano() {
		t.Errorf("a burst: %+v, wanted %s", got, wantFilter)
	}
	// The filter shows that minute's requests.
	log := logs.Of(sorted(records)...)
	if chosen, err := filter.Parse(got[0].Filter, noon, nil); err != nil || len(chosen.On(log).All()) != 301 {
		t.Errorf("%q: %v", got[0].Filter, err)
	}
	// A client that's always this busy has none, and neither has one with 59 in its busiest minute.
	var busy, small []logs.Record
	for i := range 6000 {
		busy = append(busy, at(time.Duration(i)*500*time.Millisecond, "192.0.2.7", "www.example.org", "/static/app.css", 200, browser, ""))
	}
	for i := range 20 {
		small = append(small, at(time.Duration(i)*time.Minute, "192.0.2.8", "www.example.org", "/static/app.css", 200, browser, ""))
	}
	for i := range BurstRequests - 2 {
		small = append(small, at(5*time.Minute+time.Duration(i)*time.Second, "192.0.2.8", "www.example.org", "/static/app.css", 200, browser, ""))
	}
	if got := find(Burst, busy...); got != nil {
		t.Errorf("a busy client: %+v", got)
	}
	if got := find(Burst, sorted(small)...); got != nil {
		t.Errorf("59 in a minute: %+v", got)
	}
	// A client that's only there for its burst is compared with the others, when there are enough of them.
	var once []logs.Record
	for i := range 200 {
		once = append(once, at(time.Duration(i)*200*time.Millisecond, "203.0.113.9", "www.example.org", "/static/app.css", 200, browser, ""))
	}
	if got := find(Burst, once...); got != nil {
		t.Errorf("nobody to compare with: %+v", got)
	}
	for c := range BurstClients {
		for i := range 12 {
			once = append(once, at(time.Duration(i)*20*time.Second, fmt.Sprintf("192.0.2.%d", c+1), "www.example.org", "/static/app.css", 200, browser, ""))
		}
	}
	got = find(Burst, sorted(once)...)
	if len(got) != 1 || got[0].Reason != "200 requests in 1 min, 67× the busiest minute of a usual client here (3)" {
		t.Errorf("against the others: %+v", got)
	}
	// Ten addresses of a network that together do it, none of them alone.
	var together []logs.Record
	for i := range 300 {
		together = append(together, at(time.Duration(i)*190*time.Millisecond, fmt.Sprintf("2001:db8:9:%d::1", i%10), "www.example.org", "/static/app.css", 200, browser, ""))
	}
	for c := range BurstClients {
		for i := range 12 {
			together = append(together, at(time.Duration(i)*20*time.Second, fmt.Sprintf("192.0.2.%d", c+1), "www.example.org", "/static/app.css", 200, browser, ""))
		}
	}
	got = find(Burst, sorted(together)...)
	if len(got) != 1 || got[0].Who != "2001:db8:9::/48" || got[0].Addresses != 10 || got[0].Score != score(Burst, 300, true) ||
		got[0].Reason != "10 addresses: 300 requests in 1 min, each 10× the busiest minute of a usual client here (3)" {
		t.Errorf("a network: %+v", got)
	}
	// When one address of a network does it, that address is the finding, not its network.
	for i := range together[:300] {
		together[i].Client = "2001:db8:9:1::1"
	}
	if got := find(Burst, sorted(together)...); len(got) != 1 || got[0].Who != "2001:db8:9:1::1" {
		t.Errorf("one address: %+v", got)
	}
}

// days makes a host's requests for a number of days from midnight (UTC): perHour gives how many in each hour, and
// their status.
func days(host string, hours int, perHour func(hour int) (n, failed int)) (out []logs.Record) {
	start := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC).Sub(noon)
	for h := range hours {
		n, failed := perHour(h)
		for i := range n {
			status := 200
			if i < failed {
				status = 503
			}
			when := start + time.Duration(h)*time.Hour + time.Duration(i)*time.Hour/time.Duration(n+1)
			out = append(out, at(when, fmt.Sprintf("192.0.2.%d", 1+i%50), host, "/static/app.css", status, browser, ""))
		}
	}
	return out
}

func TestOverload(t *testing.T) {
	clock := func(hour int) string {
		return time.Date(2026, 12, 20, hour, 0, 0, 0, time.UTC).Local().Format("15:04")
	}
	// Busy by day and calm at night, the same each day; on the fourth day 14:00 is seven times as busy.
	daily := func(h int) (int, int) {
		if h%24 >= 8 && h%24 < 20 {
			return 60, 0
		}
		return 10, 0
	}
	got := find(Overload, days("shop.example.org", 96, func(h int) (int, int) {
		if h == 72+14 {
			return 420, 0
		}
		return daily(h)
	})...)
	from := time.Date(2026, 12, 23, 14, 0, 0, 0, time.UTC).Local()
	wantFilter := fmt.Sprintf("host:shop.example.org since:%s until:%s", from.Format("2006-01-02T15:04"), from.Add(time.Hour).Format("2006-01-02T15:04"))
	if len(got) != 1 || got[0].Who != "shop.example.org" || got[0].Filter != wantFilter || got[0].Requests != 420 ||
		got[0].Reason != "7.0× its usual at "+clock(14)+" (420 requests, usually 60)" || got[0].Score != score(Overload, 420, false) {
		t.Errorf("seven times as busy: %+v", got)
	}
	// A busy hour that's as busy every day is usual, however far above the night it is; so is a day that's a
	// little busier than the others.
	if got := find(Overload, days("shop.example.org", 96, func(h int) (int, int) {
		if h%24 == 14 {
			return 900, 0
		}
		n, _ := daily(h)
		return n + h/24*20, 0
	})...); got != nil {
		t.Errorf("a busy hour as every day: %+v", got)
	}
	// Errors: one answer in eight a 5xx, where there are usually none; and nothing when that's how it always is.
	got = find(Overload, days("shop.example.org", 96, func(h int) (int, int) {
		n, _ := daily(h)
		if h == 72+15 {
			return n, n / 2
		}
		return n, 0
	})...)
	if len(got) != 1 || got[0].Reason != "60 requests at "+clock(15)+", 5xx 50 % (usually 0 %)" || got[0].Score != score(Overload, 30, false) {
		t.Errorf("errors: %+v", got)
	}
	if got := find(Overload, days("shop.example.org", 96, func(h int) (int, int) {
		n, _ := daily(h)
		return n, n / 2
	})...); got != nil {
		t.Errorf("errors as always: %+v", got)
	}
	// Slow answers count as errors do.
	slow := days("shop.example.org", 96, daily)
	for i := range slow {
		if slow[i].Time >= noon.Add(2*time.Hour).UnixNano() && slow[i].Time < noon.Add(3*time.Hour).UnixNano() && i%2 == 0 {
			slow[i].Duration = 3 * time.Second
		}
	}
	if got := find(Overload, slow...); len(got) != 1 || !strings.HasSuffix(got[0].Reason, ", slow 50 % (usually 0 %)") {
		t.Errorf("slow answers: %+v", got)
	}
	// With one day and a half there's no same hour on two earlier days: the median hour is what's usual, and the
	// reason says so. With three hours there's nothing to compare with.
	got = find(Overload, days("shop.example.org", 36, func(h int) (int, int) {
		if h == 30 {
			return 600, 0
		}
		return 40, 0
	})...)
	if len(got) != 1 || got[0].Reason != "15× its median hour at "+clock(6)+" (600 requests, usually 40)" {
		t.Errorf("a day and a half: %+v", got)
	}
	if got := find(Overload, days("shop.example.org", 3, func(h int) (int, int) { return 40 + 2000*(h/2), 0 })...); got != nil {
		t.Errorf("three hours: %+v", got)
	}
	// A host that's new today has no earlier days of its own.
	young := append(days("shop.example.org", 96, daily), days("new.example.org", 96, func(h int) (int, int) {
		if h < 90 {
			return 0, 0
		}
		return 500, 0
	})...)
	if got := find(Overload, sorted(young)...); got != nil {
		t.Errorf("a new host: %+v", got)
	}
}

func TestQuiet(t *testing.T) {
	daily := func(h int) (int, int) {
		if h%24 >= 8 && h%24 < 20 {
			return 60, 0
		}
		return 4, 0
	}
	// The fourth day nothing comes in from 13:00 to 15:00; the log goes on (another host is asked for).
	other := days("www.example.org", 96, func(int) (int, int) { return 5, 0 })
	down := days("shop.example.org", 96, func(h int) (int, int) {
		if h >= 72+13 && h < 72+15 {
			return 0, 0
		}
		return daily(h)
	})
	got := find(Quiet, sorted(append(down, other...))...)
	clock := time.Date(2026, 12, 23, 14, 0, 0, 0, time.UTC).Local().Format("15:04")
	if len(got) != 1 || got[0].Who != "shop.example.org" || got[0].Reason != "0 requests at "+clock+", usually 60, quiet for 2 h" ||
		got[0].Requests != 0 || got[0].Score != score(Quiet, 60, false) || !strings.HasPrefix(got[0].Filter, "host:shop.example.org since:") {
		t.Errorf("down for two hours: %+v", got)
	}
	// Nights are quiet every day, and aren't findings; nor is a host that's never busy, or one that's a bit down.
	if got := find(Quiet, sorted(append(days("shop.example.org", 96, daily), other...))...); got != nil {
		t.Errorf("nights: %+v", got)
	}
	less := days("shop.example.org", 96, func(h int) (int, int) {
		n, _ := daily(h)
		if h >= 72 {
			n /= 2
		}
		return n, 0
	})
	if got := find(Quiet, less...); got != nil {
		t.Errorf("half as busy: %+v", got)
	}
	// With a day and a half loaded there's no telling a night from a host that's down: nothing is said.
	if got := find(Quiet, sorted(append(days("shop.example.org", 36, func(h int) (int, int) {
		if h == 30 {
			return 0, 0
		}
		return 60, 0
	}), days("www.example.org", 36, func(int) (int, int) { return 5, 0 })...))...); got != nil {
		t.Errorf("a day and a half: %+v", got)
	}
	// The hour the log ends in isn't whole, and so isn't quiet.
	ending := days("shop.example.org", 96, daily)
	cut := noon.Add(2*time.Hour + 3*time.Minute).UnixNano()
	var until []logs.Record
	for _, r := range ending {
		if r.Time < cut {
			until = append(until, r)
		}
	}
	if got := find(Quiet, until...); got != nil {
		t.Errorf("the last three minutes: %+v", got)
	}
}

// Times that go back, or are far off, are counted where they can be and left out where they can't.
func TestOddTimes(t *testing.T) {
	records := days("shop.example.org", 30, func(int) (int, int) { return 40, 0 })
	records = append(records, at(-900*24*time.Hour, "192.0.2.1", "shop.example.org", "/", 200, browser, ""),
		at(900*24*time.Hour, "192.0.2.1", "shop.example.org", "/", 200, browser, ""),
		at(0, "192.0.2.1", "new.example.org", "/", 200, browser, ""),
		at(-900*24*time.Hour, "192.0.2.1", "new.example.org", "/", 200, browser, ""))
	log := logs.Of(records...)
	for _, f := range Find(log, all(log), nobody) {
		if f.Kind == Overload || f.Kind == Quiet {
			t.Errorf("%+v", f)
		}
	}
}

// Addresses of a network that each have a burst within minutes of each other are one finding, with their numbers
// added up; far apart, or too few, they're findings each.
func TestBurstsOfANetwork(t *testing.T) {
	usual := func() (out []logs.Record) {
		for c := range BurstClients {
			for i := range 12 {
				out = append(out, at(time.Duration(i)*20*time.Second, fmt.Sprintf("2001:db8:%x::1", c+1), "www.example.org", "/", 200, browser, ""))
			}
		}
		return out
	}
	burst := func(client string, from time.Duration, n int) (out []logs.Record) {
		for i := range n {
			out = append(out, at(from+time.Duration(i)*50*time.Millisecond, client, "www.example.org", "/", 200, browser, ""))
		}
		return out
	}
	records := usual()
	for i := range 5 {
		records = append(records, burst(fmt.Sprintf("203.0.113.%d", i+1), time.Hour+time.Duration(i)*2*time.Minute, 300+100*i)...)
	}
	got := find(Burst, sorted(records)...)
	from := noon.Add(time.Hour).Local()
	if len(got) != 1 || got[0].Who != "203.0.113.0/24" || got[0].Addresses != 5 || got[0].Requests != 2500 ||
		got[0].Reason != "5 addresses: 300–700 requests in 1 min each, 2,500 in all, within 9 min" ||
		got[0].Score != score(Burst, 2500, true) || got[0].Filter != fmt.Sprintf("client:203.0.113.0/24 since:%s until:%s",
		from.Format("2006-01-02T15:04"), from.Add(9*time.Minute).Format("2006-01-02T15:04")) {
		t.Errorf("five within minutes: %+v", got)
	}
	// Two aren't a burst of the network, and neither are three with more than BurstGap between them: they're the
	// network's bursts of that day, in one line (see TestBurstDays).
	records = usual()
	for i := range 2 {
		records = append(records, burst(fmt.Sprintf("203.0.113.%d", i+1), time.Hour+time.Duration(i)*time.Minute, 300)...)
	}
	if got := find(Burst, sorted(records)...); len(got) != 1 || !strings.HasPrefix(got[0].Reason, "2 bursts between ") {
		t.Errorf("two: %+v", got)
	}
	records = usual()
	for i := range 3 {
		records = append(records, burst(fmt.Sprintf("203.0.113.%d", i+1), time.Hour+time.Duration(i)*(BurstGap+time.Minute), 300)...)
	}
	if got := find(Burst, sorted(records)...); len(got) != 1 || !strings.HasPrefix(got[0].Reason, "3 bursts between ") {
		t.Errorf("three far apart: %+v", got)
	}
}

// The bursts of a network in one night are one finding: one of three of its addresses within minutes, and four of
// single addresses hours apart. Those of the next night are another, and so are those of a wider range.
func TestBurstDays(t *testing.T) {
	var records []logs.Record
	// The usual clients, all through the two days.
	for c := range BurstClients {
		for i := range 48 {
			records = append(records, at(time.Duration(i)*time.Hour+time.Duration(c)*time.Second, fmt.Sprintf("2001:db8:%x::1", c+1),
				"www.example.org", "/", 200, browser, ""))
		}
	}
	burst := func(client string, from time.Duration, n int) {
		for i := range n {
			records = append(records, at(from+time.Duration(i)*50*time.Millisecond, client, "www.example.org", "/", 200, browser, ""))
		}
	}
	night := 11 * time.Hour // 23:00 UTC
	for i := range 3 {
		burst(fmt.Sprintf("203.0.113.%d", i+1), night+2*time.Minute+time.Duration(i)*2*time.Minute, 400)
	}
	for i, after := range []time.Duration{90 * time.Minute, 3 * time.Hour, 5 * time.Hour, 6*time.Hour + 58*time.Minute} {
		burst(fmt.Sprintf("203.0.113.%d", 10+i), night+after, 200+100*i)
	}
	burst("203.0.113.20", night+24*time.Hour, 300) // the next night: by itself
	burst("203.0.113.21", night+25*time.Hour, 300) // and one more, with it
	got := find(Burst, sorted(records)...)
	slices.SortFunc(got, func(a, b Finding) int { return int(a.First - b.First) })
	first := noon.Add(night + 2*time.Minute).Local()
	last := noon.Add(night + 6*time.Hour + 58*time.Minute).Local()
	if len(got) != 2 || got[0].Who != "203.0.113.0/24" || got[0].Requests != 3*400+200+300+400+500 ||
		got[0].Reason != fmt.Sprintf("5 bursts between %s and %s, 2,600 requests in their minutes, the biggest 1,200",
			first.Format("15:04"), last.Format("15:04")) ||
		got[0].Score != score(Burst, 1200, true) || got[0].Addresses != 7 ||
		got[0].Filter != fmt.Sprintf("client:203.0.113.0/24 since:%s until:%s", first.Format("2006-01-02T15:04"),
			last.Add(time.Minute).Format("2006-01-02T15:04")) {
		t.Errorf("a night: %+v", got)
	}
	if len(got) == 2 && (got[1].Requests != 600 || !strings.HasPrefix(got[1].Reason, "2 bursts between ")) {
		t.Errorf("the next night: %+v", got[1])
	}
	// Enter shows their requests, and those of the network's other addresses in that time.
	log := logs.Of(sorted(records)...)
	if chosen, err := filter.Parse(got[0].Filter, noon, nil); err != nil || len(chosen.On(log).All()) != 2600 {
		t.Errorf("%q: %v", got[0].Filter, err)
	}
}

// Many addresses of a network with a request each in the same minute, as rotating proxies send them, are a burst
// of the network; as many over many minutes aren't.
func TestBurstOfAddresses(t *testing.T) {
	var records []logs.Record
	for c := range BurstClients {
		for i := range 12 {
			records = append(records, at(time.Duration(i)*20*time.Second, fmt.Sprintf("2001:db8:%x::1", c+1), "www.example.org", "/", 200, browser, ""))
		}
	}
	plain := slices.Clone(records)
	for i := range 30 {
		records = append(records, at(time.Hour+time.Duration(i)*time.Second, fmt.Sprintf("198.51.100.%d", i+1), "www.example.org", "/", 200, browser, ""))
	}
	got := find(Burst, sorted(records)...)
	if len(got) != 1 || got[0].Who != "198.51.100.0/24" || got[0].Addresses != 30 || got[0].Requests != 30 ||
		got[0].Reason != "30 addresses in 1 min, with 30 requests, 30× the most of a usual network here (1)" {
		t.Errorf("thirty in a minute: %+v", got)
	}
	for i := range 30 {
		plain = append(plain, at(time.Hour+time.Duration(i)*time.Minute, fmt.Sprintf("198.51.100.%d", i+1), "www.example.org", "/", 200, browser, ""))
	}
	if got := find(Burst, sorted(plain)...); got != nil {
		t.Errorf("thirty in thirty minutes: %+v", got)
	}
}

// A burst's why names the agent that made most of its requests, when it's one that's recognised: link previews of
// a /48 in one minute, a script, a provider's campaign. A browser's agent, or one agent of two, isn't named.
func TestBurstAgent(t *testing.T) {
	const preview = "facebookexternalhit/1.1 (+https://crawler.example/about)"
	usual := func() (out []logs.Record) {
		for c := range BurstClients {
			for i := range 12 {
				out = append(out, at(time.Duration(i)*20*time.Second, fmt.Sprintf("192.0.2.%d", c+1), "www.example.org", "/", 200, browser, ""))
			}
		}
		return out
	}
	// Forty-five addresses of a /48 with twenty requests each in one minute; a tenth of them with another agent.
	records := visitors()
	for c := range 45 {
		for i := range 20 {
			agent := preview
			if i%10 == 9 {
				agent = browser
			}
			records = append(records, at(time.Hour+time.Duration(c)*time.Second+time.Duration(i)*100*time.Millisecond,
				fmt.Sprintf("2001:db8:77:%x::1", c+1), "www.example.org", "/post/1", 200, agent, ""))
		}
	}
	got := find(Burst, sorted(records)...)
	if len(got) != 1 || got[0].Who != "2001:db8:77::/48" || !strings.HasSuffix(got[0].Reason, " · facebookexternalhit") {
		t.Errorf("link previews: %+v", got)
	}
	// Half and half: no name.
	for i := range records {
		if records[i].Agent == preview && i%2 == 0 {
			records[i].Agent = "python-requests/2.32"
		}
	}
	if got := find(Burst, sorted(records)...); len(got) != 1 || strings.Contains(got[0].Reason, " · ") {
		t.Errorf("two agents: %+v", got)
	}
	// One address: a script, and a browser.
	records = usual()
	for i := range 300 {
		records = append(records, at(time.Hour+time.Duration(i)*150*time.Millisecond, "203.0.113.9", "www.example.org", "/api", 200, "python-requests/2.32", ""))
	}
	if got := find(Burst, sorted(records)...); len(got) != 1 || !strings.HasSuffix(got[0].Reason, "(3) · python-requests") {
		t.Errorf("a script: %+v", got)
	}
	for i := range records {
		records[i].Agent = browser
	}
	if got := find(Burst, sorted(records)...); len(got) != 1 || strings.Contains(got[0].Reason, " · ") {
		t.Errorf("a browser: %+v", got)
	}
	// A provider's campaign of bursts.
	records = visitors()
	for a := range 12 {
		for i := range 300 {
			r := at(time.Hour+time.Duration(a)*3*time.Minute+time.Duration(i)*100*time.Millisecond, fmt.Sprintf("2001:db8:%x::1", (a+1)<<8),
				"www.example.org", "/", 200, "Mozilla/5.0 (compatible; UptimeRobot/2.0; https://crawler.example/about)", "")
			r.ASN = "AS64496 Example Cloud"
			records = append(records, r)
		}
	}
	if got := find(Burst, sorted(records)...); len(got) != 1 || !got[0].campaign || !strings.HasSuffix(got[0].Reason, " · UptimeRobot") ||
		got[0].Why() != got[0].Reason {
		t.Errorf("a campaign: %+v", got)
	}
}
