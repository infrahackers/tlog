package patterns

import (
	"fmt"
	"strings"
	"testing"

	"github.com/infrahackers/tlog/internal/logs"
)

// on is a request to a host.
func on(host string, r logs.Record) logs.Record {
	r.Host = host
	return r
}

// A probe path that missed on a host that has that software isn't a probe: the host answered its other paths.
func TestProbesOnAHostThatHasTheSoftware(t *testing.T) {
	editor := request(0, "192.0.2.1", "GET", "/wp-admin/", 200, browser)
	gone := []string{"/wp-content/plugins/old-slider/a.js", "/wp-content/plugins/old-form/b.css", "/xmlrpc.php"}
	var records []logs.Record
	for i, path := range gone {
		records = append(records, request(10+i, "203.0.113.7", "GET", path, 404, browser))
	}
	if got := find(Scanner, append(records, editor)...); got != nil {
		t.Errorf("missing plugins on a WordPress site: %+v", got)
	}
	// Without the editor, or on another host, they're probes.
	if got := find(Scanner, records...); len(got) != 1 {
		t.Errorf("on a host without it: %+v", got)
	}
	if got := find(Scanner, append(records, on("blog.example.net", editor))...); len(got) != 1 {
		t.Errorf("the software is on another host: %+v", got)
	}
	// Software of another program isn't excused.
	other := []logs.Record{editor}
	for i, path := range []string{"/phpmyadmin/", "/pma/index.php", "/cgi-bin/a.cgi"} {
		other = append(other, request(10+i, "203.0.113.7", "GET", path, 404, browser))
	}
	if got := find(Scanner, other...); len(got) != 1 || !strings.Contains(got[0].Reason, "3 attack paths") {
		t.Errorf("other software: %+v", got)
	}
	// A host that answers everything with a 2xx has nothing by that: here the attack paths got a 200 too.
	spa := append([]logs.Record{}, records...)
	spa = append(spa, editor)
	for i := range AnswersAttacks {
		spa = append(spa, request(20+i, "192.0.2.2", "GET", fmt.Sprintf("/.env.%d", i), 200, browser))
	}
	got := find(Scanner, spa...)
	if len(got) != 2 || got[0].Who != "192.0.2.2" && got[1].Who != "192.0.2.2" {
		t.Errorf("a host that answers everything: %+v", got)
	}
	for _, f := range got {
		if f.Who == "203.0.113.7" && !strings.Contains(f.Reason, "3 attack paths") {
			t.Errorf("a host that answers everything: %+v", f)
		}
	}
}

// Mail clients ask for their settings on every host they know; that's not a probe.
func TestMailDiscovery(t *testing.T) {
	var records []logs.Record
	for i := range 20 {
		records = append(records, request(i, "192.0.2.3", "POST", "/autodiscover/autodiscover.xml", 404, "Microsoft Office/16.0"),
			request(i, "192.0.2.4", "GET", "/Autodiscover/Autodiscover.xml?x=1", 404, browser))
	}
	if got := find(Scanner, records...); got != nil {
		t.Errorf("mail clients: %+v", got)
	}
}

// A client that names itself a crawler follows old links: its probe misses don't count, its attack paths do.
func TestCrawlersFollowOldLinks(t *testing.T) {
	const bot = "Mozilla/5.0 (compatible; ExampleBot/2.1)"
	var records []logs.Record
	for i, path := range []string{"/wp-content/plugins/old-slider/a.png", "/wp-admin/b", "/xmlrpc.php", "/administrator/"} {
		records = append(records, request(i, "192.0.2.5", "GET", path, 404, bot))
	}
	if got := find(Scanner, records...); got != nil {
		t.Errorf("a crawler that follows old links: %+v", got)
	}
	for i, path := range []string{"/.env", "/.git/config", "/a/../../etc/passwd"} {
		records = append(records, request(10+i, "192.0.2.5", "GET", path, 404, bot))
	}
	if got := find(Scanner, records...); len(got) != 1 || !strings.Contains(got[0].Reason, ", 3 attack paths") {
		t.Errorf("a crawler that asks for attack paths: %+v", got)
	}
}

// 401, 407, 408, 429 and 499 don't say that a path isn't there.
func TestAnswersThatSayNothingOfThePath(t *testing.T) {
	for _, status := range []int{401, 407, 408, 429, 499} {
		var records []logs.Record
		for i, path := range []string{"/wp-login.php", "/phpmyadmin/", "/cgi-bin/a", "/server-status"} {
			records = append(records, request(i, "192.0.2.6", "GET", path, status, browser))
		}
		for i := range 2 * ScanPaths {
			records = append(records, request(10+i, "192.0.2.7", "GET", fmt.Sprintf("/page-%d", i), status, browser))
		}
		if got := find(Scanner, records...); got != nil {
			t.Errorf("%d: %+v", status, got)
		}
	}
	// A 403 on a probe path does: it isn't allowed.
	var records []logs.Record
	for i, path := range []string{"/wp-login.php", "/phpmyadmin/", "/cgi-bin/a"} {
		records = append(records, request(i, "192.0.2.6", "GET", path, 403, browser))
	}
	if got := find(Scanner, records...); len(got) != 1 {
		t.Errorf("403: %+v", got)
	}
}

// Each probe path has the bit of its program, and the programs fit in the bits.
func TestSoftware(t *testing.T) {
	seen := map[uint32]bool{}
	for _, probe := range ProbePaths {
		if softwareBits[probe] == 0 {
			t.Errorf("%q has no program", probe)
		}
		seen[softwareBits[probe]] = true
	}
	for _, program := range Software {
		for _, path := range program {
			if softwareBits[path] != softwareBits[program[0]] || !Probe(path+"x") {
				t.Errorf("%q isn't a probe path of its program", path)
			}
		}
	}
	if len(seen) > 32 || software("/blog/wp-login.php?x=/phpmyadmin") != softwareBits["/wp-login.php"] {
		t.Errorf("%d programs; %b", len(seen), software("/blog/wp-login.php?x=/phpmyadmin"))
	}
}
