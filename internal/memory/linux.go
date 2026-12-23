package memory

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// linux reads what Linux says under root (/): MemAvailable and MemTotal of proc/meminfo, and the limits of the
// control groups that tlog is in (version 2: memory.max less memory.current, of its group and each one above
// it), as in a container or a systemd unit with MemoryMax. The lowest of them is what's available.
func linux(root string) (available, total int64) {
	data, err := os.ReadFile(filepath.Join(root, "proc/meminfo"))
	if err != nil {
		return 0, 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		name, rest, _ := strings.Cut(line, ":")
		fields := strings.Fields(rest)
		if len(fields) != 2 || fields[1] != "kB" {
			continue
		}
		n, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil || n < 0 || n > 1<<50 {
			continue
		}
		switch name {
		case "MemAvailable":
			available = n << 10
		case "MemTotal":
			total = n << 10
		}
	}
	if available == 0 {
		return available, total
	}
	number := func(path string) (int64, bool) {
		data, err := os.ReadFile(path)
		if err != nil {
			return 0, false
		}
		n, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64) // "max" is no limit
		return n, err == nil && n >= 0
	}
	group := "/"
	if data, err := os.ReadFile(filepath.Join(root, "proc/self/cgroup")); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if path, ok := strings.CutPrefix(line, "0::"); ok {
				group = filepath.Clean("/" + path)
			}
		}
	}
	for {
		dir := filepath.Join(root, "sys/fs/cgroup", group)
		if most, ok := number(filepath.Join(dir, "memory.max")); ok {
			used, _ := number(filepath.Join(dir, "memory.current"))
			available = min(available, max(most-used, 1))
			total = min(total, most)
		}
		if group == "/" || group == "." {
			break
		}
		group = filepath.Dir(group)
	}
	return available, total
}
