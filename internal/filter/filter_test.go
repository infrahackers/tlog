package filter

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/infrahackers/tlog/internal/logs"
)

var (
	now  = time.Date(2026, 12, 23, 14, 0, 0, 0, time.Local)
	home = must(ParseNetworks("198.51.100.200, 2001:db8:1::/48"))
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func request(change func(r *logs.Request)) *logs.Request {
	r := &logs.Request{
		Time: now.Add(-10 * time.Minute).UnixNano(), Client: "192.0.2.1", Status: 200, Method: "GET",
		Host: "shop.example.org", Path: "/cart", Router: "shop-1", Duration: 12 * time.Millisecond,
		Agent: "Mozilla/5.0 (X11)", Size: 10,
	}
	if change != nil {
		change(r)
	}
	return r
}

func check(t *testing.T, text string, want bool, change func(r *logs.Request)) {
	t.Helper()
	f, err := Parse(text, now, home)
	if err != nil {
		t.Fatalf("%q: %v", text, err)
	}
	if got := f.Match(request(change)); got != want {
		t.Errorf("%q: got %v, want %v", text, got, want)
	}
}

func status(n int) func(*logs.Request)         { return func(r *logs.Request) { r.Status = n } }
func path(p string) func(*logs.Request)        { return func(r *logs.Request) { r.Path = p } }
func client(c string) func(*logs.Request)      { return func(r *logs.Request) { r.Client = c } }
func took(d time.Duration) func(*logs.Request) { return func(r *logs.Request) { r.Duration = d } }
func ago(d time.Duration) func(*logs.Request) {
	return func(r *logs.Request) { r.Time = now.Add(-d).UnixNano() }
}
func noRouter() func(*logs.Request)         { return func(r *logs.Request) { r.Router = "" } }
func referrer(s string) func(*logs.Request) { return func(r *logs.Request) { r.Referrer = s } }

func TestStatus(t *testing.T) {
	check(t, "", true, nil)
	check(t, "status:200", true, nil)
	check(t, "status:404", false, nil)
	check(t, "status:4xx", true, status(404))
	check(t, "status:4xx,5xx", true, status(502))
	check(t, "status:400-403", true, status(403))
	check(t, "status:400-403", false, status(404))
	check(t, "-status:2xx", true, status(301))
}

func TestWildcards(t *testing.T) {
	check(t, "host:shop.*", true, nil)
	check(t, "host:SHOP.EXAMPLE.ORG", true, nil)
	check(t, "host:shop", false, nil)
	check(t, "path:/c*", true, nil)
	check(t, "path:/C*", false, nil) // paths keep their case
	check(t, "method:get", true, nil)
	check(t, "path:/a[?]b", true, path("/a?b"))
	check(t, "path:/a[?]b", false, path("/axb"))
	check(t, "path:/x[!0-9]", true, path("/xa"))
	check(t, "path:/x[!0-9]", false, path("/x5"))
	check(t, "path:/a[[]b", true, path("/a[b"))
	check(t, "path:/a[b", true, path("/a[b")) // a [ without ] is itself
	check(t, "path:/a.b", false, path("/axb"))
}

func TestRoute(t *testing.T) {
	check(t, "route:shop-*", true, nil)
	check(t, "route:none", false, nil)
	check(t, "route:none", true, noRouter())
	check(t, "-route:none", true, nil)
}

func TestClient(t *testing.T) {
	check(t, "client:192.0.2.1", true, nil)
	check(t, "client:192.0.2.0/24", true, nil)
	check(t, "client:192.0.2.9/24", true, nil)
	check(t, "client:192.0.3.0/24", false, nil)
	check(t, "client:home", true, client("198.51.100.200"))
	check(t, "client:home", true, client("2001:db8:1::5"))
	check(t, "-client:home", true, nil)
	check(t, "client:192.0.2.0/24", false, client("not an address"))
	check(t, "client:198.51.100.200", true, client("::ffff:198.51.100.200"))
}

func TestAgentAndReferrer(t *testing.T) {
	check(t, "ua:x11", true, nil)
	check(t, "ua:~^mozilla", true, nil)
	check(t, "ua:~bot$", false, nil)
	check(t, `ua:"Mozilla/5.0 (X11"`, true, nil)
	check(t, "ref:search", true, referrer("https://search.example.com/"))
	check(t, "ua:é", true, func(r *logs.Request) { r.Agent = "CAFÉ" })
}

func TestSlow(t *testing.T) {
	check(t, "slow:10ms", true, nil)
	check(t, "slow:1s", false, nil)
	check(t, "slow:1s", true, took(30*time.Second))
	check(t, "slow:0.5m", true, took(30*time.Second))
}

func TestTime(t *testing.T) {
	check(t, "since:1h", true, nil)
	check(t, "since:5m", false, nil)
	check(t, "since:today", true, nil)
	check(t, "since:today", false, ago(24*time.Hour))
	check(t, "since:yesterday", true, ago(24*time.Hour))
	check(t, "since:2026-12-23 until:2026-12-23T13:55", true, nil)
	check(t, "until:'2026-12-23 13:45'", false, nil)
}

func TestWords(t *testing.T) {
	check(t, "cart", true, nil)
	check(t, "EXAMPLE", true, nil)
	check(t, "192.0.2", true, nil)
	check(t, "wp-login", false, nil)
	check(t, "-wp-login", true, nil)
	check(t, "cart status:2xx -client:home", true, nil)
	check(t, "-", true, func(r *logs.Request) { r.Path = "/a-b" })
}

func TestErrors(t *testing.T) {
	for _, text := range []string{"status:abc", "status:", "slow:fast", "since:soon", "-since:2h", "client:nonsense",
		"ua:~(", `ua:"open`, "slow:99999999999999999999s", "slow:9999999999999m", "since:99999999999999999999d",
		"since:999999999999d", "until:40000d"} {
		var unusable *Error
		if _, err := Parse(text, now, home); !errors.As(err, &unusable) {
			t.Errorf("%q: %v", text, err)
		}
	}
	if _, err := Parse("client:home", now, nil); err == nil {
		t.Error("client:home without home addresses")
	}
	if _, err := ParseNetworks("198.51.100.200, nonsense"); err == nil {
		t.Error("nonsense is no network")
	}
}

func TestWords_SplitAndJoin(t *testing.T) {
	cases := map[string][]string{
		`a b`:                   {"a", "b"},
		`ua:"Mozilla/5.0 (X11"`: {"ua:Mozilla/5.0 (X11"},
		`'a b' c\ d`:            {"a b", "c d"},
		`x"y z"`:                {"xy z"},
		`"a\"b"`:                {`a"b`},
		`''`:                    {""},
	}
	for text, want := range cases {
		got, err := Split(text)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("Split(%q) = %q, %v", text, got, err)
		}
		if back := must(Split(Join(got))); !slices.Equal(back, got) {
			t.Errorf("Join(%q) = %q does not split back", got, Join(got))
		}
	}
	if Quote("host:shop.example.org") != "host:shop.example.org" || Quote("a b") != "'a b'" || Quote("it's") != `'it'"'"'s'` {
		t.Error("Quote")
	}
}

func TestToggleAndAdd(t *testing.T) {
	cases := [][3]string{
		{"", "status:4xx", "status:4xx"},
		{"host:x status:4xx", "status:4xx", "host:x"},
		{"host:x", "ua:a b", "host:x 'ua:a b'"},
		{`ua:"open`, "x", `ua:"open`},
	}
	for _, c := range cases {
		if got := Toggle(c[0], c[1]); got != c[2] {
			t.Errorf("Toggle(%q, %q) = %q", c[0], c[1], got)
		}
	}
	if got := Add("host:x", "host:x", "status:4xx"); got != "host:x status:4xx" {
		t.Errorf("Add: %q", got)
	}
}
