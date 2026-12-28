package patterns

import (
	"fmt"
	"math/rand/v2"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/infrahackers/tlog/internal/logs"
)

// manyPaths is a made-up log in which nearly every request has a path of its own, as a shop with many products
// and search queries has: the case where classifying the paths and recognising the agents take the most time.
var manyPaths = sync.OnceValue(func() *logs.Log {
	rng := rand.New(rand.NewPCG(7, 7))
	agents := []string{
		browser, "Mozilla/5.0 (Macintosh) Safari/605.1.15", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/141.0",
		"Mozilla/5.0 (compatible; ExampleBot/2.1)", "curl/8.0",
	}
	var records []logs.Record
	for i := range 200_000 {
		client := fmt.Sprintf("192.0.2.%d", rng.IntN(250)+1)
		if i%7 == 0 {
			client = fmt.Sprintf("2001:db8:%x::%x", rng.IntN(4000), rng.IntN(9)+1)
		}
		agent := agents[rng.IntN(len(agents))]
		if i%3 == 0 {
			// Agents of their own, as browsers have with their versions.
			agent = fmt.Sprintf("Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/%d.0.%d.0 Safari/537.36", 100+i%40, i%5000)
		}
		path := fmt.Sprintf("/category-%d/product-name-%d-model-%d?colour=%d&page=%d", i%300, i, rng.IntN(1000), i%9, i%20)
		status := 200
		if rng.IntN(20) == 0 {
			status = 404
		}
		records = append(records, logs.Record{
			Time: noon.Add(time.Duration(i) * 50 * time.Millisecond).UnixNano(), Client: client, Method: "GET",
			Host: "shop.example.org", Path: path, Status: status, Router: "shop-1", Agent: agent, Kind: logs.Traefik,
		})
	}
	return logs.Of(records...)
})

// BenchmarkFind is all of Patterns on a log with many different paths and agents.
func BenchmarkFind(b *testing.B) {
	log := manyPaths()
	view := all(log)
	b.ResetTimer()
	for b.Loop() {
		_, _ = findAll(log, view, nobody, nil, unfolding{})
	}
}

func BenchmarkClassify(b *testing.B) {
	log := manyPaths()
	paths := make([]string, 0, 10_000)
	for i := range 10_000 {
		paths = append(paths, log.Strings.Text(log.At(i).Path))
	}
	b.ResetTimer()
	for b.Loop() {
		for _, path := range paths {
			classify(path)
		}
	}
}

func BenchmarkRecognise(b *testing.B) {
	var agents []string
	for i := range 1000 {
		agents = append(agents, fmt.Sprintf("Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/%d.0.%d.0 Safari/537.36", 100+i%40, i))
	}
	b.ResetTimer()
	for b.Loop() {
		for _, agent := range agents {
			Recognise(agent)
		}
	}
}

// The matcher of old browsers says what the regular expression OldBrowser says, which the filter uses.
func TestOldBrowserIsTheRegex(t *testing.T) {
	re := regexp.MustCompile(strings.ToLower(OldBrowser))
	var agents []string
	for _, word := range []string{"msie ", "windows nt ", "windows 9", "chrome/", "firefox/", "opera/", "safari/"} {
		for n := 0; n < 140; n++ {
			agents = append(agents, fmt.Sprintf("mozilla/5.0 (x; %s%d.0) y", word, n), fmt.Sprintf("%s%d", word, n),
				fmt.Sprintf("%s%d.", word, n), fmt.Sprintf("%sx %s%d.1 z", word, word, n), fmt.Sprintf("a %s0%d.2", word, n),
				fmt.Sprintf("%s%d.%s%d.", word, n+50, word, n))
		}
		agents = append(agents, word, word+".", word+"1", "x"+word+"5", word+"95", word+"98", word+"9")
	}
	for _, agent := range agents {
		if got, want := oldBrowser(agent), re.MatchString(agent); got != want {
			t.Errorf("%q: %v, the regular expression says %v", agent, got, want)
		}
	}
}
