package patterns

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/infrahackers/tlog/internal/filter"
	"github.com/infrahackers/tlog/internal/logs"
)

var noon = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

func nobody(string) bool { return false }

// logOf reads lines into a log; all gives the places of all its requests.
func logOf(t testing.TB, lines []string) *logs.Log {
	t.Helper()
	var records []logs.Record
	for _, line := range lines {
		record, ok := logs.Parse([]byte(line))
		if !ok {
			t.Fatalf("not a request: %s", line)
		}
		records = append(records, record)
	}
	return logs.Of(records...)
}

// demoLog is the demo log as it's read, made once: the tests only look at it.
var demoLog = sync.OnceValue(func() *logs.Log {
	var records []logs.Record
	for _, line := range Demo(noon, 1) {
		record, ok := logs.Parse([]byte(line))
		if !ok {
			panic("not a request: " + line)
		}
		records = append(records, record)
	}
	return logs.Of(records...)
})

func all(log *logs.Log) []uint32 {
	view := make([]uint32, log.Len())
	for i := range view {
		view[i] = uint32(i)
	}
	return view
}

// request is a made-up request, a number of seconds after noon.
func request(seconds int, client, method, path string, status int, agent string) logs.Record {
	return logs.Record{
		Time: noon.Add(time.Duration(seconds) * time.Second).UnixNano(), Client: client, Method: method,
		Host: "www.example.org", Path: path, Status: status, Router: "site-1", Agent: agent, Kind: logs.Traefik,
	}
}

const browser = "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0"

// find gives the findings of one kind in made-up requests.
func find(kind Kind, records ...logs.Record) []Finding {
	log := logs.Of(records...)
	var out []Finding
	for _, f := range Find(log, all(log), func(client string) bool { return client == "198.51.100.200" }) {
		if f.Kind == kind {
			out = append(out, f)
		}
	}
	return out
}

// The agents as the crawlers send them, more or less: real tokens, which is what this list is for.
func TestRecognise(t *testing.T) {
	for agent, want := range map[string]string{
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://crawler.example/about)":        "AI crawler GPTBot ua:GPTBot",
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://crawler.example/about":  "AI crawler ChatGPT-User ua:ChatGPT-User",
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; OAI-SearchBot/1.0; +https://crawler.example/about)": "AI crawler OAI-SearchBot ua:OAI-SearchBot",
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +https://crawler.example/about)":     "AI crawler ClaudeBot ua:ClaudeBot",
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-User/1.0; +https://crawler.example/about)":   "AI crawler Claude-User ua:Claude-User",
		"CCBot/2.0 (https://crawler.example/about)": "AI crawler CCBot ua:CCBot",
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; PerplexityBot/1.0; +https://crawler.example/about)":                                                                                  "AI crawler PerplexityBot ua:PerplexityBot",
		"Mozilla/5.0 (Linux; Android 5.0) AppleWebKit/537.36 (KHTML, like Gecko) Mobile Safari/537.36 (compatible; Bytespider; +https://crawler.example/about)":                                              "AI crawler Bytespider ua:Bytespider",
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Amazonbot/0.1; +https://crawler.example/about) Chrome/119.0.6045.214 Safari/537.36":                                                  "AI crawler Amazonbot ua:Amazonbot",
		"meta-externalagent/1.1 (+https://crawler.example/about)":                                                                                                                                            "AI crawler meta-externalagent ua:meta-externalagent",
		"Mozilla/5.0 (compatible; Googlebot/2.1; +https://crawler.example/about)":                                                                                                                            "search crawler Googlebot ua:Googlebot",
		"Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Mobile Safari/537.36 (compatible; Googlebot/2.1; +https://crawler.example/about)": "search crawler Googlebot ua:Googlebot",
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; bingbot/2.0; +https://crawler.example/about) Chrome/116.0.1938.76 Safari/537.36":                                                     "search crawler bingbot ua:bingbot",
		"Mozilla/5.0 (compatible; Example! Slurp; https://crawler.example/about)":                                                                                                                            "search crawler Slurp ua:Slurp",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/13.1.1 Safari/605.1.15 (Applebot/0.1; +https://crawler.example/about)":                             "search crawler Applebot ua:Applebot",
		"Mozilla/5.0 (compatible; AhrefsBot/7.0; +https://crawler.example/about)":                                                                                                                            "SEO crawler AhrefsBot ua:AhrefsBot",
		"Mozilla/5.0 (compatible; SemrushBot/7~bl; +https://crawler.example/about)":                                                                                                                          "SEO crawler SemrushBot ua:SemrushBot",
		"Mozilla/5.0 (compatible; MJ12bot/v1.4.8; https://crawler.example/about)":                                                                                                                            "SEO crawler MJ12bot ua:MJ12bot",
		"facebookexternalhit/1.1 (+https://crawler.example/about)":                                                                                                                                           "link preview facebookexternalhit ua:facebookexternalhit",
		"WhatsApp/2.23.20.0":                                                                "link preview WhatsApp ua:WhatsApp",
		"TelegramBot (like TwitterBot)":                                                     "link preview TelegramBot ua:TelegramBot",
		"Slackbot-LinkExpanding 1.0 (+https://crawler.example/about)":                       "link preview Slackbot ua:Slackbot",
		"Mozilla/5.0 (compatible; UptimeRobot/2.0; https://crawler.example/about)":          "monitor UptimeRobot ua:UptimeRobot",
		"GoogleStackdriverMonitoring-UptimeChecks(https://crawler.example/about)":           "monitor GoogleStackdriverMonitoring-UptimeChecks ua:GoogleStackdriverMonitoring-UptimeChecks",
		"Mozilla/5.0 (compatible; ExaSearchBot-Images/1.0; +https://crawler.example/about)": "AI crawler ExaSearchBot ua:ExaSearchBot",
		"Mozilla/5.0 (compatible; Bravebot/1.0; +https://crawler.example/about)":            "search crawler Bravebot ua:Bravebot",
		"Mozilla/5.0 (Windows NT 6.1; Win64; x64) YisouSpider/5.0 Safari/537.36":            "search crawler YisouSpider ua:YisouSpider",
		"Uptime-Kuma/1.23.16":   "monitor Uptime-Kuma ua:Uptime-Kuma",
		"Mozilla/5.0 zgrab/0.x": "scan tool zgrab ua:zgrab",
		"Mozilla/5.0 (compatible; Nmap Scripting Engine; https://crawler.example/about)": "scan tool Nmap Scripting Engine ua:Nmap Scripting Engine",
		"python-requests/2.32.3": "script python-requests ua:python-requests",
		"Go-http-client/1.1":     "script Go-http-client ua:Go-http-client",
		"curl/8.5.0":             "script curl ua:curl/",
		"Wget/1.21.4":            "script Wget ua:Wget/",
		"libwww-perl/6.72":       "script libwww-perl ua:libwww-perl",
		"okhttp/4.12.0":          "script okhttp ua:okhttp",
		"":                       "no agent no agent ua:~^-?$",
		"-":                      "no agent no agent ua:~^-?$",
		"Mozilla/5.0 (compatible; ExampleBot/2.1; +https://bot.example/)":                                      "other bot ExampleBot ua:ExampleBot",
		"example-crawler (admin@example.org)":                                                                  "other bot example-crawler ua:example-crawler",
		"Mozilla/5.0 (compatible; Checker/1.0; +https://checker.example/)":                                     "other bot Checker ua:Checker",
		"Lookup/3.1 (https://lookup.example/about)":                                                            "other bot Lookup ua:Lookup",
		"Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1; SV1)":                                              "old browser old browsers ua:~" + OldBrowser,
		"Mozilla/5.0 (Windows NT 6.1) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/41.0.2228.0 Safari/537.36": "old browser old browsers ua:~" + OldBrowser,
		"Mozilla/5.0 (Windows NT 10.0; rv:52.0) Gecko/20100101 Firefox/52.0":                                   "old browser old browsers ua:~" + OldBrowser,
		// Browsers of now are nothing in particular.
		browser: "",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36":                         "",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15":                   "",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1": "",
		"Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/115.0":                                                                  "",
	} {
		kind, name, word, ok := Recognise(agent)
		got := ""
		if ok {
			got = fmt.Sprintf("%s %s ua:%s", kind, name, word)
		}
		if got != want {
			t.Errorf("%q is %q, not %q", agent, got, want)
		}
		// The filter word finds the agent it was made for.
		if ok {
			f, err := filter.Parse(filter.Quote("ua:"+word), noon, nil)
			log := logs.Of(request(0, "192.0.2.1", "GET", "/", 200, agent))
			if err != nil || len(f.On(log).All()) != 1 {
				t.Errorf("%q: the filter ua:%s doesn't find it (%v)", agent, word, err)
			}
		}
	}
}

// Every token of the lists is found in an agent that has it, in any case, and not by an earlier one's.
func TestLists(t *testing.T) {
	seen := map[string]bool{}
	for _, list := range [][]Agent{Tools, Crawlers, Scripts} {
		for _, a := range list {
			if seen[strings.ToLower(a.Token)] || a.Token == "" || a.Kind == 0 {
				t.Errorf("%q is there twice, or empty", a.Token)
			}
			seen[strings.ToLower(a.Token)] = true
			for _, agent := range []string{"Mozilla/5.0 (compatible; " + a.Token + "1.0)", strings.ToUpper(a.Token) + "9"} {
				kind, _, word, ok := Recognise(agent)
				if !ok || kind != a.Kind || word != a.Token {
					t.Errorf("%q is %v %q, not %v %q", agent, kind, word, a.Kind, a.Token)
				}
			}
		}
	}
	for kind := Kind(1); kind < kinds; kind++ {
		if about := Kinds[kind]; about.Name == "" || about.Weight <= 0 || about.Means == "" {
			t.Errorf("kind %d isn't described", kind)
		}
	}
}

func TestPaths(t *testing.T) {
	for path, want := range map[string]string{
		"/":                               "",
		"/product/42?ref=home":            "",
		"/.well-known/acme-challenge/abc": "",
		"/environment":                    "",
		"/blog/git-tips":                  "",
		"/.env":                           "attack",
		"/api/.ENV.local":                 "attack",
		"/.git/config":                    "attack",
		"/.aws/credentials":               "attack",
		"/static/../../etc/passwd":        "attack",
		"/index.php?file=../../../../var/www/html/x.conf": "attack",
		"/../../a/b":                        "attack",
		"/a/..\\..\\b":                      "attack",
		"/a/..":                             "attack",
		"/a?x=1&y=..":                       "attack",
		"/a/%2e%2e/b":                       "attack",
		"/a/..%5cb":                         "attack",
		"/Some-Product-Name-2008-../ABC123": "",
		"/Category/Brand/Model-01.93-../":   "",
		"/Model-T15.../":                    "",
		"/Model-T15...":                     "",
		"/a..b/c":                           "",
		"/a?file=..%2F..%2Fsecret":          "attack",
		"/a?x=${jndi:ldap://192.0.2.9/a}":   "attack",
		"/a?id=1%20UNION%20SELECT%20null":   "attack",
		"/a?id=1+union+select+1":            "attack",
		"/index.php?page=x%00.png":          "attack",
		"/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php": "attack",
		"/wp-login.php":                      "probe login",
		"/blog/wp-login.php?action=register": "probe login",
		"/xmlrpc.php":                        "probe login",
		"/wp-admin/admin-ajax.php":           "probe",
		"/phpmyadmin/index.php":              "probe",
		"/phpMyAdmin/":                       "probe",
		"/cgi-bin/test.cgi":                  "probe",
		"/server-status":                     "probe",
		"/actuator/health":                   "probe",
		"/autodiscover/autodiscover.xml":     "",
		"/autodiscover/x.php":                "probe",
		"/login":                             "login",
		"/Login/":                            "login",
		"/user/login?next=/":                 "login",
		"/api/auth/login":                    "login",
		"/admin":                             "login",
		"/admin/users":                       "",
		"/loginhelp":                         "",
		"/search?q=" + strings.Repeat("a", LongPath): "long",
		"/.env?" + strings.Repeat("a", LongPath):     "attack long",
	} {
		var got []string
		for _, is := range []struct {
			name string
			it   bool
		}{{"attack", Attack(path)}, {"probe", Probe(path)}, {"login", Login(path)}, {"long", classify(path)&pathLong != 0}} {
			if is.it {
				got = append(got, is.name)
			}
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%q is %q, not %q", path[:min(len(path), 60)], strings.Join(got, " "), want)
		}
	}
	for _, list := range [][]string{AttackPaths, ProbePaths, LoginPaths} {
		for _, part := range list {
			if part != strings.ToLower(part) || len(part) < 3 {
				t.Errorf("%q has to be in lower case, and not too short", part)
			}
		}
	}
}

func TestScore(t *testing.T) {
	for _, c := range []struct {
		kind     Kind
		n        int
		together bool
		want     float64
	}{
		{Scanner, 1, false, 10}, {Scanner, 0, false, 10}, {Scanner, 10, false, 20}, {Scanner, 99, false, 30}, {Scanner, 100, true, 36},
		{Logins, 100, false, 27}, {AICrawler, 100000, false, 24}, {SearchCrawler, 1000, false, 8}, {OldBrowserKind, 10, false, 4},
	} {
		if got := score(c.kind, c.n, c.together); got != c.want {
			t.Errorf("%v with %d: %v, not %v", c.kind, c.n, got, c.want)
		}
	}
	// More of the same never scores less, and the kinds are in the order of their weight where they tie.
	for kind := Kind(1); kind < kinds; kind++ {
		if score(kind, 1000, false) <= score(kind, 100, false) || score(kind, 5, true) <= score(kind, 5, false) {
			t.Errorf("%v", kind)
		}
	}
}

// The made-up requests have each pattern once, and nothing else; each finding's filter shows its requests.
func TestDemo(t *testing.T) {
	log := demoLog()
	found := Find(log, all(log), nobody)
	clock := func(hoursBefore int) string {
		return noon.Add(-time.Duration(hoursBefore) * time.Hour).Local().Format("15:04")
	}
	want := []string{
		"scanner 198.51.100.0/24: 5 addresses: 4 paths, 20 × 4xx, 4 attack paths, in 12 min",
		"scanner 198.18.0.0/16: 6 networks, 6 addresses: 2 paths, 12 × 4xx, 2 attack paths, in 9 min",
		"overload api.example.net: 14× its usual at " + clock(3) + " (421 requests, usually 30), 5xx 14 % (usually 0 %)",
		"login attempts 2001:db8:5::/48: 9 addresses: 45 POSTs to a login page, 45 failed, in 3 min",
		"scanner 203.0.113.7: 38 paths, 38 × 4xx, 8 attack paths, in 3 min",
		"login attempts 203.0.113.80: 60 POSTs to a login page, 60 failed, in 118 s",
		"scraper 2001:db8:30::1: 300 pages, 0 assets, no referrer, 1 per 2 s, for 9 min",
		"burst 2001:db8:32::/48: 6 addresses: 240 requests in 1 min, each 6.7× the busiest minute of a usual client here (6)",
		"scan tool zgrab: 38 requests from 1 address, to 1 host",
		"burst 2001:db8:31::1: 240 requests in 1 min, 240× its usual (1 per min)",
		"quiet blog.example.net: 11 requests at " + clock(2) + ", usually 150",
		"AI crawler GPTBot: 240 requests from 12 addresses, to 4 hosts",
		"many agents 2001:db8:18::1: 30 different agents in 30 requests, in 9 min",
		"AI crawler ClaudeBot: 40 requests from 1 address, to 2 hosts",
		"unknown host 192.0.2.10: 30 requests from 4 addresses, for 1 name",
		"odd method PROPFIND: 6 requests from 1 address",
		"SEO crawler AhrefsBot: 70 requests from 1 address, to 1 host",
		"script python-requests: 50 requests from 1 address, to 1 host",
		"long URLs 2001:db8:1a::1: 4 URLs of more than 1,024 characters, in 4 requests",
		"script curl: 20 requests from 5 addresses, to 1 host",
		"no agent no agent: 12 requests from 1 address, to 1 host",
		"search crawler Googlebot: 90 requests from 3 addresses, to 1 host",
		"other bot ExampleBot: 25 requests from 1 address, to 1 host",
		"old browser old browsers: 9 requests from 1 address, to 1 host",
	}
	for i, f := range found {
		got := fmt.Sprintf("%s %s: %s", f.Kind, f.Who, f.Reason)
		if i >= len(want) || got != want[i] {
			t.Errorf("finding %d (%.1f): %s", i, f.Score, got)
		}
		if i > 0 && f.Score > found[i-1].Score {
			t.Errorf("%s scores more than the one before it", got)
		}
		chosen, err := filter.Parse(f.Filter, noon, nil)
		if err != nil || f.Filter == "" {
			t.Fatalf("%s: the filter %q: %v", got, f.Filter, err)
		}
		if n := len(chosen.On(log).All()); n != f.Requests {
			t.Errorf("%s: %q shows %d requests, not %d", got, f.Filter, n, f.Requests)
		}
		if f.First > f.Last || f.First == 0 || f.Addresses == 0 && f.Kind != Overload && f.Kind != Quiet {
			t.Errorf("%s: from %d to %d, %d addresses", got, f.First, f.Last, f.Addresses)
		}
	}
	if len(found) != len(want) {
		t.Errorf("%d findings, not %d", len(found), len(want))
	}
	// A part of the log gives the findings of that part, and no requests none.
	part := all(log)[:3000]
	for _, f := range Find(log, part, nobody) {
		if f.Requests > 3000 || f.Last > log.At(2999).Time() {
			t.Errorf("%s %s has %d requests in a part of 300", f.Kind, f.Who, f.Requests)
		}
	}
	if Find(log, nil, nobody) != nil {
		t.Error("findings in no requests")
	}
}

func TestScanner(t *testing.T) {
	// A site that is WordPress: its login and admin pages are answered, so asking for them is nothing.
	var own []logs.Record
	for i := range 40 {
		own = append(own, request(i, "192.0.2.1", "GET", []string{"/wp-login.php", "/wp-admin/", "/wp-admin/admin-ajax.php"}[i%3], 200, browser))
	}
	if got := find(Scanner, own...); got != nil {
		t.Errorf("an editor of a WordPress site: %+v", got)
	}
	// The same on a site that isn't: three are enough.
	probes := []logs.Record{
		request(0, "203.0.113.7", "GET", "/wp-login.php", 404, browser), request(1, "203.0.113.7", "GET", "/wp-admin/", 403, browser),
		request(2, "203.0.113.7", "GET", "/", 200, browser),
	}
	if got := find(Scanner, probes...); got != nil {
		t.Errorf("two probes: %+v", got)
	}
	probes = append(probes, request(3, "203.0.113.7", "GET", "/xmlrpc.php", 404, browser))
	got := find(Scanner, probes...)
	if len(got) != 1 || got[0].Who != "203.0.113.7" || got[0].Reason != "4 paths, 3 × 4xx, 3 attack paths, in 3 s" ||
		got[0].Filter != "client:203.0.113.7" || got[0].Requests != 4 || got[0].Score != score(Scanner, 3+9, false) {
		t.Errorf("three probes: %+v", got)
	}
	// An attack path counts whatever the answer was.
	if got := find(Scanner, request(0, "203.0.113.7", "GET", "/.env", 200, browser), request(1, "203.0.113.7", "GET", "/.env", 200, browser),
		request(2, "203.0.113.7", "GET", "/.git/config", 301, browser)); len(got) != 1 || !strings.Contains(got[0].Reason, "2 paths, 0 × 4xx, 2 attack paths") {
		t.Errorf("attack paths that were answered: %+v", got)
	}
	// Many different paths that aren't there, without any attack path; and the same path over and over isn't it.
	var many, same, mixed []logs.Record
	for i := range ScanPaths {
		many = append(many, request(i, "203.0.113.8", "GET", fmt.Sprintf("/old/page-%d", i), 404, browser))
		same = append(same, request(i, "203.0.113.9", "GET", "/favicon.ico", 404, browser))
		mixed = append(mixed, request(i, "192.0.2.5", "GET", fmt.Sprintf("/page-%d", i), 200+204*(i%2), browser))
	}
	if got := find(Scanner, many...); len(got) != 1 || !strings.HasPrefix(got[0].Reason, "15 paths, 15 × 4xx, in") {
		t.Errorf("many paths: %+v", got)
	}
	if got := find(Scanner, many[1:]...); got != nil {
		t.Errorf("one path fewer: %+v", got)
	}
	if got := find(Scanner, append(same, mixed...)...); got != nil {
		t.Errorf("one missing path, and a visitor with some 404s: %+v", got)
	}
	// The home addresses are left out of everything.
	for i := range many {
		many[i].Client = "198.51.100.200"
		many[i].Agent = "curl/8.0"
	}
	log := logs.Of(many...)
	if got := Find(log, all(log), func(client string) bool { return client == "198.51.100.200" }); got != nil {
		t.Errorf("the home address: %+v", got)
	}
}

// Two addresses of one network that each ask for attack paths are one scanner; two that only miss many paths are
// two, as two visitors with many 404s can be neighbours.
func TestTogetherAttacks(t *testing.T) {
	var records []logs.Record
	for i := range 20 {
		records = append(records, request(i, "198.51.100.10", "GET", fmt.Sprintf("/.env.%d", i), 404, browser),
			request(30+i, "198.51.100.11", "GET", fmt.Sprintf("/.git/%d", i), 404, browser))
	}
	got := find(Scanner, records...)
	if len(got) != 1 || got[0].Who != "198.51.100.0/24" || got[0].Addresses != TogetherAttacks ||
		!strings.HasPrefix(got[0].Reason, "2 addresses: 40 paths, 40 × 4xx, 40 attack paths") {
		t.Errorf("%+v", got)
	}
	var misses []logs.Record
	for i := range 20 {
		misses = append(misses, request(i, "198.51.100.10", "GET", fmt.Sprintf("/page-%d", i), 404, browser),
			request(30+i, "198.51.100.11", "GET", fmt.Sprintf("/item-%d", i), 404, browser))
	}
	if got := find(Scanner, misses...); len(got) != 2 || got[0].Addresses != 1 || got[1].Addresses != 1 {
		t.Errorf("two that miss: %+v", got)
	}
}

// Addresses of one network that each do a little are one finding; two of them aren't enough to be one.
func TestTogether(t *testing.T) {
	var records []logs.Record
	for i := range Together {
		records = append(records, request(i, fmt.Sprintf("203.0.113.%d", 10+i), "GET", "/.env", 404, browser))
	}
	got := find(Scanner, records...)
	if len(got) != 1 || got[0].Who != "203.0.113.0/24" || got[0].Addresses != 3 || got[0].Filter != "client:203.0.113.0/24" ||
		!strings.HasPrefix(got[0].Reason, "3 addresses: 1 path, 3 × 4xx, 1 attack path") || got[0].Score != score(Scanner, 3+9, true) {
		t.Errorf("%+v", got)
	}
	if got := find(Scanner, records[1:]...); got != nil {
		t.Errorf("two addresses with one probe each: %+v", got)
	}
	// Another network isn't part of it, and visitors in the network aren't counted in.
	records = append(records, request(5, "198.51.100.1", "GET", "/.env", 404, browser), request(6, "203.0.113.99", "GET", "/", 200, browser))
	if got := find(Scanner, records...); len(got) != 1 || got[0].Addresses != 3 || got[0].Requests != 3 {
		t.Errorf("%+v", got)
	}
	// With a country database: the country when the addresses share it.
	for i := range records {
		records[i].Country = "NL"
	}
	if got := find(Scanner, records...); len(got) != 1 || got[0].Country != "NL" {
		t.Errorf("one country: %+v", got)
	}
	records[1].Country = "DE"
	if got := find(Scanner, records...); len(got) != 1 || got[0].Country != "" {
		t.Errorf("two countries: %+v", got)
	}
	// With an ASN database the same for the provider, which the why ends with; the rest stays as it was.
	plain := find(Scanner, records...)
	for i := range records {
		records[i].ASN = "AS64496 Example Networks"
	}
	got = find(Scanner, records...)
	if len(got) != 1 || got[0].Provider != "AS64496 Example Networks" || got[0].Why() != got[0].Reason+" · AS64496 Example Networks" ||
		got[0].Score != plain[0].Score || got[0].Reason != plain[0].Reason || got[0].Who != plain[0].Who {
		t.Errorf("one provider: %+v", got)
	}
	records[2].ASN = "AS64497"
	if got := find(Scanner, records...); len(got) != 1 || got[0].Provider != "" || got[0].Why() != got[0].Reason {
		t.Errorf("two providers: %+v", got)
	}
}

func TestLogins(t *testing.T) {
	tries := func(client string, status, n int) (out []logs.Record) {
		for i := range n {
			out = append(out, request(i, client, "POST", "/login", status, browser))
		}
		return out
	}
	got := find(Logins, tries("203.0.113.80", 401, LoginPosts)...)
	if len(got) != 1 || got[0].Reason != "10 POSTs to a login page, 10 failed, in 9 s" || got[0].Filter != "client:203.0.113.80 method:POST" ||
		got[0].Requests != 10 {
		t.Errorf("%+v", got)
	}
	if got := find(Logins, tries("203.0.113.80", 401, LoginPosts-1)...); got != nil {
		t.Errorf("one fewer: %+v", got)
	}
	// A 200 fails when nothing else follows it, a 302 doesn't.
	if got := find(Logins, tries("203.0.113.80", 200, 12)...); len(got) != 1 || !strings.Contains(got[0].Reason, "12 failed") {
		t.Errorf("200s: %+v", got)
	}
	if got := find(Logins, tries("203.0.113.80", 302, 12)...); got != nil {
		t.Errorf("302s: %+v", got)
	}
	// Someone who logs in a lot, and gets a page after each: not a finding. Neither is a page that isn't there.
	var works []logs.Record
	for i := range 12 {
		works = append(works, request(2*i, "192.0.2.1", "POST", "/login", 200, browser), request(2*i+1, "192.0.2.1", "GET", "/account", 200, browser))
	}
	if got := find(Logins, works...); got != nil {
		t.Errorf("logins that worked: %+v", got)
	}
	if got := find(Logins, tries("203.0.113.80", 404, 12)...); got != nil {
		t.Errorf("a login page that isn't there: %+v", got)
	}
	// GETs of the login page aren't attempts.
	var gets []logs.Record
	for i := range 12 {
		gets = append(gets, request(i, "192.0.2.1", "GET", "/login", 401, browser))
	}
	if got := find(Logins, gets...); got != nil {
		t.Errorf("GETs: %+v", got)
	}
	// Spread over a network: four addresses with three tries each.
	var spread []logs.Record
	for i := range 12 {
		spread = append(spread, request(i, fmt.Sprintf("2001:db8:5:%d::1", i%4), "POST", "/wp-login.php", 403, browser))
	}
	got = find(Logins, spread...)
	if len(got) != 1 || got[0].Who != "2001:db8:5::/48" || got[0].Addresses != 4 ||
		got[0].Reason != "4 addresses: 12 POSTs to a login page, 12 failed, in 11 s" || got[0].Filter != "client:2001:db8:5::/48 method:POST" {
		t.Errorf("spread: %+v", got)
	}
}

func TestAgentsAndOddRequests(t *testing.T) {
	// An office behind one address: many agents, and many requests with each.
	var office, rotating []logs.Record
	for i := range 200 {
		office = append(office, request(i, "192.0.2.1", "GET", "/", 200, fmt.Sprintf("Mozilla/5.0 (X11) Firefox/%d.0", 100+i%20)))
	}
	if got := find(ManyAgents, office...); got != nil {
		t.Errorf("an office: %+v", got)
	}
	for i := range AgentCount {
		rotating = append(rotating, request(i, "203.0.113.5", "GET", "/", 200, fmt.Sprintf("Mozilla/5.0 (X11) Firefox/%d.0", 100+i)))
	}
	if got := find(ManyAgents, rotating...); len(got) != 1 || got[0].Reason != "10 different agents in 10 requests, in 9 s" {
		t.Errorf("an agent for each request: %+v", got)
	}
	if got := find(ManyAgents, rotating[1:]...); got != nil {
		t.Errorf("one fewer: %+v", got)
	}
	// Agents are counted per hour: thirty over a day and a half, as a proxy's or a carrier's address has, are no
	// finding; ninety in twelve minutes, in a day of the same agent, are, in that busiest hour.
	var edge, rotator []logs.Record
	for i := range 90 {
		edge = append(edge, request(i*26*60, "198.51.100.60", "GET", "/", 200, fmt.Sprintf("Mozilla/5.0 (X11) Firefox/%d.0", 100+i/3)))
		rotator = append(rotator, request(3600+i*8, "198.51.100.50", "GET", "/", 200, fmt.Sprintf("Mozilla/5.0 (X11) Firefox/%d.0", 100+i)))
	}
	if got := find(ManyAgents, edge...); got != nil {
		t.Errorf("thirty agents over 39 h: %+v", got)
	}
	for i := range 2000 {
		rotator = append(rotator, request(i*40, "198.51.100.50", "GET", "/", 200, browser))
	}
	slices.SortStableFunc(rotator, func(a, b logs.Record) int { return int(a.Time - b.Time) })
	got := find(ManyAgents, rotator...)
	if len(got) != 1 || !strings.HasPrefix(got[0].Reason, "91 different agents in ") ||
		!strings.Contains(got[0].Reason, " in its busiest hour (") || !strings.HasSuffix(got[0].Reason, ", of 2,090 requests in 22 h") ||
		!strings.HasPrefix(got[0].Filter, "client:198.51.100.50 since:") || got[0].Score != score(ManyAgents, 91, false) {
		t.Errorf("ninety in twelve minutes: %+v", got)
	}
	// Whatever numbers the texts got, which depends on the order they were first seen in (another order of
	// reading, or a cache), the same is found: also when their numbers would give them few bits.
	byNumber := func(id uint32) uint64 { return uint64(id) * 0x9e3779b97f4a7c15 >> 58 }
	var placed []logs.Record
	few := map[uint64]bool{}
	for _, r := range rotating {
		for k := 0; ; k++ {
			try := append(slices.Clone(placed), r)
			if bit := byNumber(logs.Of(try...).Strings.ID(r.Agent)); few[bit] || len(few) < 5 {
				few[bit], placed = true, try
				break
			}
			// Another text first, so that the agent gets the next number.
			placed = append(placed, request(1000+len(placed), "198.51.100.1", "GET", fmt.Sprintf("/page/%d", len(placed)), 200, browser))
		}
	}
	if got := find(ManyAgents, placed...); len(few) >= AgentCount*6/10 || len(got) != 1 || got[0].Who != "203.0.113.5" {
		t.Errorf("agents with %d bits by their numbers: %+v", len(few), got)
	}
	// Methods: the usual ones aren't odd, in any case.
	var methods []logs.Record
	for i, method := range []string{"GET", "get", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "CONNECT", "TRACE"} {
		methods = append(methods, request(i, fmt.Sprintf("192.0.2.%d", i), method, "/", 200, browser))
	}
	got = find(OddMethod, methods...)
	if len(got) != 2 || got[0].Who != "CONNECT" || got[0].Reason != "2 requests from 2 addresses" || got[0].Filter != "method:CONNECT" ||
		got[1].Who != "TRACE" {
		t.Errorf("methods: %+v", got)
	}
	// An address as the host, with a route (as with nginx, which has none): from ten requests.
	var direct []logs.Record
	for i := range AddressHostMin {
		r := request(i, "203.0.113.5", "GET", "/", 200, browser)
		r.Host = []string{"192.0.2.10", "192.0.2.10:8080"}[i%2]
		direct = append(direct, r)
	}
	if got := find(AddressHost, direct...); got != nil {
		t.Errorf("five requests each: %+v", got)
	}
	for i := range direct {
		direct[i].Host = "[2001:db8::10]:443"
	}
	if got := find(AddressHost, direct...); len(got) != 1 || got[0].Who != "[2001:db8::10]:443" || got[0].Requests != 10 {
		t.Errorf("an address as host: %+v", got)
	}
	// Without a route they're one finding, with the name that's asked for most.
	for i := range direct {
		direct[i].Router = ""
		direct[i].Host = []string{"192.0.2.10", "other.example", "192.0.2.10"}[i%3]
	}
	if got := find(UnknownHost, direct...); len(got) != 1 || got[0].Who != "192.0.2.10" || got[0].Filter != "route:none" ||
		got[0].Reason != "10 requests from 1 address, for 2 names, most for 192.0.2.10" || find(AddressHost, direct...) != nil {
		t.Errorf("no route: %+v", got)
	}
}

func TestTook(t *testing.T) {
	for d, want := range map[time.Duration]string{
		0: "under a second", 40 * time.Second: "40 s", 119 * time.Second: "119 s", 4 * time.Minute: "4 min",
		3 * time.Hour: "3 h", 47 * time.Hour: "47 h", 72 * time.Hour: "3 days",
	} {
		if got := Took(int64(d)); got != want {
			t.Errorf("%v: %q, not %q", d, got, want)
		}
	}
}

func TestFindKinds(t *testing.T) {
	log := demoLog()
	everything := Find(log, all(log), nobody)
	for text, want := range map[string]int{
		"": 24, "kind:scanner": 3, "kind:Login-Attempts": 2, `kind:"login attempts",scanner`: 5, "kind:login-attempts kind:scanner": 0, "kind:*crawler": 4,
		"-kind:*crawler -kind:script": 18, "kind:burst,quiet,overload": 4, "kind:scan*": 4, "kind:x*": 0,
		"kind:scanner status:599": 3, // requests aren't chosen here: the view is
	} {
		chosen, err := filter.Parse(text, noon, nil)
		if err != nil {
			t.Fatalf("%q: %v", text, err)
		}
		found, total := FindKinds(log, all(log), nobody, chosen)
		if len(found) != want || total != len(everything) {
			t.Errorf("%q: %d of %d findings, not %d of %d", text, len(found), total, want, len(everything))
		}
		for i, f := range found {
			if !chosen.Kind(f.Kind.String()) || i > 0 && f.Score > found[i-1].Score {
				t.Errorf("%q: %s at %d", text, f.Kind, i)
			}
		}
	}
	if found, total := FindKinds(log, all(log), nobody, nil); len(found) != 24 || total != 24 {
		t.Errorf("without a filter: %d of %d", len(found), total)
	}
	// Every kind can be asked for by its name, with a - too, and no other name can.
	for kind := Kind(1); kind < kinds; kind++ {
		for _, name := range []string{filter.Quote(kind.String()), strings.ReplaceAll(strings.ToUpper(kind.String()), " ", "-")} {
			chosen, err := filter.Parse("kind:"+name, noon, nil)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			for other := Kind(1); other < kinds; other++ {
				if chosen.Kind(other.String()) != (other == kind) {
					t.Errorf("kind:%s and %s", name, other)
				}
			}
		}
	}
	if _, err := filter.Parse("kind:scaner", noon, nil); err == nil || !strings.Contains(err.Error(), "the kinds are scanner, login-attempts, overload,") ||
		!strings.Contains(err.Error(), ", old-browser, refused, small-scans") {
		t.Errorf("%v", err)
	}
}

// The long tail of other bots with few requests is one line when there are SmallScans of them or more;
// kind:small-bots shows them a line each, and a bot with SmallBot requests or more is a line of its own.
func TestSmallBots(t *testing.T) {
	var records []logs.Record
	for i := range SmallScans + 2 {
		for j := range 5 {
			records = append(records, request(i*10+j, fmt.Sprintf("192.0.2.%d", 1+i%4), "GET", "/", 200, fmt.Sprintf("Example%dBot/1.0", i)))
		}
	}
	for i := range SmallBot {
		records = append(records, request(200+i, "192.0.2.50", "GET", "/", 200, "BigExampleBot/2.0"))
	}
	log := logs.Of(sorted(records)...)
	bots := func(text string) (out []Finding) {
		chosen, err := filter.Parse(text, noon, nil)
		if err != nil {
			t.Fatalf("%q: %v", text, err)
		}
		found, _ := FindKinds(log, all(log), nobody, chosen)
		for _, f := range found {
			if f.Kind == OtherBot {
				out = append(out, f)
			}
		}
		return out
	}
	got := bots("")
	if len(got) != 2 || got[0].Who != "BigExampleBot" || got[0].SmallBot || got[1].Who != "12 bots" || !got[1].SmallBot ||
		got[1].Reason != "small bots, under 100 requests each: 12 bots, 60 requests from 4 addresses" || got[1].Addresses != 4 ||
		got[1].Filter != SmallBotsWord || got[1].Many != 12 || got[1].Score != score(OtherBot, 5, false) {
		t.Errorf("the bots: %+v", got)
	}
	for text, want := range map[string]int{
		"kind:small-bots": SmallScans + 2, "kind:other-bot": 2, "-kind:small-bots": 1, "kind:small-bots,other-bot": 2,
		"kind:*bot*": 2, "kind:small-bots -kind:other-bot": 0,
	} {
		if got := bots(text); len(got) != want {
			t.Errorf("%q: %d bots, not %d: %+v", text, len(got), want, got)
		}
	}
	for _, f := range bots("kind:small-bots") {
		if !f.SmallBot || f.Requests != 5 || !strings.HasPrefix(f.Filter, "ua:Example") {
			t.Errorf("kind:small-bots: %+v", f)
		}
	}
	// Fewer than SmallScans are a line each.
	if got := find(OtherBot, sorted(records[:5*(SmallScans-1)])...); len(got) != SmallScans-1 {
		t.Errorf("nine: %d", len(got))
	}
}
