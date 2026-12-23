// Command sample writes made-up access logs to try tlog on: go run ./internal/sample/cmd <folder> [per day] [days]
package main

import (
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/infrahackers/tlog/internal/sample"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: sample <folder> [requests per day] [days]")
		os.Exit(2)
	}
	perDay, days := 400, 3
	if len(os.Args) > 2 {
		perDay, _ = strconv.Atoi(os.Args[2])
	}
	if len(os.Args) > 3 {
		days, _ = strconv.Atoi(os.Args[3])
	}
	if err := sample.Write(os.Args[1], perDay, days, time.Now(), 1); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
