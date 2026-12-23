// Command sample writes made-up access logs to try tlog on:
//
//	go run ./internal/sample/cmd [-nginx] <folder> [per day] [days]
//	go run ./internal/sample/cmd -patterns <folder>
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/infrahackers/tlog/internal/patterns"
	"github.com/infrahackers/tlog/internal/sample"
)

func main() {
	write := sample.Write
	if len(os.Args) > 1 && os.Args[1] == "-nginx" {
		write = sample.WriteNginx
		os.Args = append(os.Args[:1], os.Args[2:]...)
	}
	if len(os.Args) > 1 && os.Args[1] == "-patterns" {
		// One log, with the last six hours: each of the patterns that tlog looks for.
		write = func(folder string, _, _ int, today time.Time, seed uint64) error {
			if err := os.MkdirAll(folder, 0o755); err != nil {
				return err
			}
			lines := strings.Join(patterns.Demo(today, seed), "\n") + "\n"
			return os.WriteFile(filepath.Join(folder, "access.log"), []byte(lines), 0o644)
		}
		os.Args = append(os.Args[:1], os.Args[2:]...)
	}
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: sample [-nginx | -patterns] <folder> [requests per day] [days]")
		os.Exit(2)
	}
	perDay, days := 400, 3
	if len(os.Args) > 2 {
		perDay, _ = strconv.Atoi(os.Args[2])
	}
	if len(os.Args) > 3 {
		days, _ = strconv.Atoi(os.Args[3])
	}
	if err := write(os.Args[1], perDay, days, time.Now(), 1); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
