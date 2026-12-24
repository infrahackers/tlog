package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/infrahackers/tlog/internal/sample"
)

// copyFolder copies the files of a folder into another, which it makes.
func copyFolder(t *testing.T, from, to string) {
	t.Helper()
	if err := os.MkdirAll(to, 0o700); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(from)
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(from, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(to, e.Name()), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// cacheNames are the cache files in a folder.
func cacheNames(t *testing.T, dir string) []string {
	t.Helper()
	names, err := filepath.Glob(filepath.Join(dir, "*.tlc"))
	if err != nil {
		t.Fatal(err)
	}
	return names
}

// Every command prints the same with the cache as without it: when the cache is made, when it's loaded, and
// when a file grew since; with a filter or without one.
func TestCacheIsTheSame(t *testing.T) {
	for _, logs := range []struct {
		name string
		make func(t *testing.T) string
	}{
		{"traefik", folder},
		{"nginx", func(t *testing.T) string {
			dir := t.TempDir()
			if err := sample.WriteNginx(dir, 300, 2, time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC), 3); err != nil {
				t.Fatal(err)
			}
			return dir
		}},
		{"demo", demoFolder},
	} {
		t.Run(logs.name, func(t *testing.T) {
			dir := logs.make(t)
			cache := t.TempDir()
			commands := [][]string{{"summary"}, {"top", "path"}, {"top", "client"}, {"list"}, {"patterns", "--limit", "0"}}
			filters := []string{"", "status:4xx", "-status:2xx host:www.example.org", "since:2026-12-22T12:00:00Z",
				"until:2026-12-23T06:00:00Z path:/wp*", "kind:scanner", "slow:100ms method:GET", "route:none -ua:curl", "-client:home"}
			// check runs each command with each filter, the first of them with a cache as start has it (none, or a
			// copy of one), the others with the cache that made.
			var start string
			check := func(when string) {
				t.Helper()
				for i, command := range commands {
					os.RemoveAll(cache)
					if start != "" {
						copyFolder(t, start, cache)
					}
					for k := range filters {
						words := filters[(i+k)%len(filters)] // each command makes it with another filter
						args := append(append([]string{}, command...), "-f", words, dir)
						t.Setenv("TLOG_CACHE", "off")
						code, want, wantErr := runMain("", args...)
						t.Setenv("TLOG_CACHE", cache)
						for range 2 { // made or brought up to date, then loaded
							c, got, gotErr := runMain("", args...)
							if c != code || got != want || gotErr != wantErr {
								t.Errorf("%s, %v: %d %q\n%s\nwithout the cache: %d %q\n%s", when, args, c, gotErr, got, code, wantErr, want)
							}
						}
						if want == "" && words == "" && command[0] != "patterns" {
							t.Errorf("%v: nothing", args)
						}
					}
				}
			}
			check("read")
			// A cache of all files, and then today's file grows, by whole lines and by half of one.
			start = filepath.Join(t.TempDir(), "start") // made by tlog: see newCache in internal/logs
			t.Setenv("TLOG_CACHE", start)
			if code, _, errOut := runMain("", "summary", dir); code != 0 || len(cacheNames(t, start)) == 0 {
				t.Fatalf("no cache to start from: %d %s", code, errOut)
			}
			today := filepath.Join(dir, "access.log")
			data, err := os.ReadFile(today)
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.SplitAfter(string(data), "\n")
			f, err := os.OpenFile(today, os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			f.WriteString(strings.Join(lines[:20], "") + lines[20][:len(lines[20])/2])
			f.Close()
			check("grown")
		})
	}
}

func TestNoCache(t *testing.T) {
	folder(t)
	cache := filepath.Join(t.TempDir(), "cache")
	t.Setenv("TLOG_CACHE", cache)
	if code, _, _ := runMain("", "summary", "--no-cache"); code != 0 {
		t.Fatal(code)
	}
	if _, err := os.Stat(cache); err == nil {
		t.Error("--no-cache made a cache")
	}
	if code, _, _ := runMain("", "summary"); code != 0 || len(cacheNames(t, cache)) != 2 {
		t.Fatalf("%d, %v", code, cacheNames(t, cache))
	}
	// Neither read nor written: what's in it doesn't matter.
	for _, name := range cacheNames(t, cache) {
		os.WriteFile(name, []byte("damaged"), 0o600)
	}
	if code, _, _ := runMain("", "summary", "--no-cache"); code != 0 {
		t.Fatal(code)
	}
	for _, name := range cacheNames(t, cache) {
		if data, _ := os.ReadFile(name); string(data) != "damaged" {
			t.Error("--no-cache wrote the cache")
		}
	}
	t.Setenv("TLOG_CACHE", "off")
	other := filepath.Join(t.TempDir(), "other")
	t.Setenv("XDG_CACHE_HOME", other)
	t.Setenv("HOME", other)
	if code, _, _ := runMain("", "summary"); code != 0 {
		t.Fatal(code)
	}
	if _, err := os.Stat(other); err == nil {
		t.Error("TLOG_CACHE=off made a cache")
	}
}

// A cache that can't be used is said once, and tlog goes on without it.
func TestCacheWarning(t *testing.T) {
	folder(t)
	file := filepath.Join(t.TempDir(), "file")
	os.WriteFile(file, nil, 0o600)
	t.Setenv("TLOG_CACHE", filepath.Join(file, "cache"))
	_, want, _ := runMain("", "summary", "--no-cache")
	code, out, errOut := runMain("", "summary")
	if code != 0 || out != want || strings.Count(errOut, "can't be used, tlog goes on without it") != 1 {
		t.Errorf("%d %q", code, errOut)
	}
	t.Setenv("TLOG_CACHE", t.TempDir())
	t.Setenv("TLOG_CACHE_SIZE", "lots")
	if code, _, errOut := runMain("", "summary"); code != 2 || !strings.Contains(errOut, "TLOG_CACHE_SIZE") {
		t.Errorf("%d %q", code, errOut)
	}
}

func TestCacheHelp(t *testing.T) {
	_, out, _ := runMain("", "help")
	for _, want := range []string{"--no-cache", "TLOG_CACHE", "TLOG_CACHE_SIZE"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %s in the help", want)
		}
	}
}
