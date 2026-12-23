package ui

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/infrahackers/tlog/internal/patterns"
	"github.com/infrahackers/tlog/internal/sample"
)

// The tests run side by side (t.Parallel), each with a browser of its own. Those that put something else in
// place of what the package shares stay on their own: findKinds (slowFind), the memory (limited) and time.Local.

// Made-up logs take a while to make, the more so with the race detector, and most tests ask for the same ones.
// So each is made once, and every test gets its own copy of the files: to read, to add to or to take away.
var (
	writeSample = madeOnce(sample.Write)
	writeNginx  = madeOnce(sample.WriteNginx)
	// writeDemo writes a log that has each pattern, in place of the made-up visitors.
	writeDemo = madeOnce(func(folder string, _, _ int, today time.Time, seed uint64) error {
		return os.WriteFile(filepath.Join(folder, "access.log"), []byte(strings.Join(patterns.Demo(today, seed), "\n")+"\n"), 0o644)
	})
)

// writer writes made-up logs to a folder: so many requests a day, for so many days until today.
type writer = func(folder string, perDay, days int, today time.Time, seed uint64) error

// madeOnce is a writer that writes what another one wrote the first time it was asked for the same logs. The
// tests that ask for the logs of now all get those of the first that asked, which were of a moment ago by the
// time a test looked at them anyway.
func madeOnce(write writer) writer {
	type asked struct {
		perDay, days int
		at           int64
		seed         uint64
	}
	var lock sync.Mutex
	made := map[asked]map[string][]byte{}
	return func(folder string, perDay, days int, today time.Time, seed uint64) error {
		key := asked{perDay, days, today.UnixNano(), seed}
		if today != today.Round(0) {
			key.at = 0 // now: a time that the clock gave, not one that a test made
		}
		lock.Lock()
		defer lock.Unlock()
		files, ok := made[key]
		if !ok {
			first, err := os.MkdirTemp("", "tlog-made-once")
			if err != nil {
				return err
			}
			defer os.RemoveAll(first)
			if err := write(first, perDay, days, today, seed); err != nil {
				return err
			}
			entries, err := os.ReadDir(first)
			if err != nil {
				return err
			}
			files = map[string][]byte{}
			for _, entry := range entries {
				if files[entry.Name()], err = os.ReadFile(filepath.Join(first, entry.Name())); err != nil {
					return err
				}
			}
			made[key] = files
		}
		for name, data := range files {
			if err := os.WriteFile(filepath.Join(folder, name), data, 0o644); err != nil {
				return err
			}
		}
		return nil
	}
}
