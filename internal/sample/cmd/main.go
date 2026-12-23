// Command sample writes made-up access logs to try tlog on:
//
//	go run ./internal/sample/cmd [-nginx] <folder> [per day] [days]
package main

import (
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/infrahackers/tlog/internal/sample"
)

func main() {
	write := sample.Write
	if len(os.Args) > 1 && os.Args[1] == "-nginx" {
		write = sample.WriteNginx
		os.Args = append(os.Args[:1], os.Args[2:]...)
	}
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: sample [-nginx] <folder> [requests per day] [days]")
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
