package patterns

import (
	"testing"

	"github.com/infrahackers/tlog/internal/logs"
)

// The first round counts, for each client, what its requests were; by themselves, without the later rounds.
func TestFirstRound(t *testing.T) {
	browser := "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0"
	records := []logs.Record{
		request(0, "192.0.2.1", "POST", "/wp-login.php", 200, browser),
		request(1, "192.0.2.1", "POST", "/wp-login.php", 200, browser), // the one before failed
		request(2, "192.0.2.1", "POST", "/wp-login.php", 401, browser), // so did the one before, and this one
		request(3, "192.0.2.1", "POST", "/wp-login.php", 200, browser), // the last: failed too
		request(3, "192.0.2.2", "GET", "/.env", 404, "curl/8.0"),
		request(4, "192.0.2.2", "PROPFIND", "/", 405, "curl/8.0"),
		request(5, "192.0.2.3", "GET", "/", 200, browser),
		request(6, "198.51.100.1", "GET", "/", 200, browser), // home
	}
	records[5].Host = "203.0.113.7"
	nothing := request(7, "192.0.2.3", "GET", "/", 404, browser)
	nothing.Router = ""
	log := logs.Of(append(records, nothing)...)
	f := newFirstRound(log, func(client string) bool { return client == "198.51.100.1" })
	if !f.run(all(log), nil) {
		t.Fatal("stopped")
	}
	of := func(client string) *client { return &f.clients[f.index[log.Strings.ID(client)]-1] }
	login, scanner, other, home := of("192.0.2.1"), of("192.0.2.2"), of("192.0.2.3"), of("198.51.100.1")
	if login.requests != 4 || login.posts != 4 || login.failed != 3 || !login.pending || login.errors != 1 {
		t.Errorf("logins: %+v", *login)
	}
	if scanner.requests != 2 || scanner.attacks != 1 || scanner.missed != 2 || scanner.notThere != 1 || scanner.group < 2 {
		t.Errorf("scanner: %+v", *scanner)
	}
	if other.noRoute != 1 || other.missed != 1 || f.noRoute.requests != 1 || len(f.asHost) != 1 || len(f.odd) != 1 {
		t.Errorf("other: %+v, %d without a route, %d addresses as host, %d odd methods", *other, f.noRoute.requests,
			len(f.asHost), len(f.odd))
	}
	if home.requests != 0 || !home.home {
		t.Errorf("home: %+v", *home)
	}
	scanning, trying, _ := f.suspects()
	if len(scanning) != 1 || len(trying) != 1 || login.pending || login.failed != 4 {
		t.Errorf("%d scanning, %d trying; %+v", len(scanning), len(trying), *login)
	}
}

// The second round counts the different paths, attack paths and agents of the few it's asked to.
func TestSecondRound(t *testing.T) {
	var records []logs.Record
	for i := range ScanPaths + 5 {
		path := "/wp-content/plugins/x" + string(rune('a'+i%26)) + "/readme.txt"
		records = append(records, request(i, "192.0.2.9", "GET", path, 404, "curl/8.0"))
		records = append(records, request(i, "192.0.2.9", "GET", path, 404, "curl/8.0")) // asked twice
	}
	records = append(records, request(100, "192.0.2.10", "GET", "/", 200, "curl/8.0"))
	log := logs.Of(records...)
	f := newFirstRound(log, nobody)
	f.run(all(log), nil)
	scanning, _, _ := f.suspects()
	s := f.secondRound(f.acting(scanning))
	if len(s.counted) != 1 || len(s.changing) != 0 {
		t.Fatalf("%d counted, %d changing", len(s.counted), len(s.changing))
	}
	if !s.run(f, all(log), nil) {
		t.Fatal("stopped")
	}
	if a := s.counted[0]; a.paths != min(ScanPaths+5, 26) || a.attackPaths != a.paths || a.hits != len(records)-1 || a.days != 1 {
		t.Errorf("%d paths, %d attack paths, %d hits, %d days", a.paths, a.attackPaths, a.hits, a.days)
	}
}

// Asked to stop, a round stops there, and so does every round after it.
func TestRoundsStop(t *testing.T) {
	log := demoLog()
	asked := 0
	p := newProgress(nil, func() bool { asked++; return asked < 3 }, log.Len())
	f := newFirstRound(log, nobody)
	if f.run(all(log), p) || !p.halted() {
		t.Fatal("not stopped")
	}
	if s := (&secondRound{counted: []*actor{{}}}); s.run(f, all(log), p) || asked != 3 {
		t.Errorf("went on, asked %d times", asked)
	}
}
