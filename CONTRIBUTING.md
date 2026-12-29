# Contributing

How to build and test tlog, and how a release is made. See the [README](README.md) for what tlog does.

## Development

```sh
go build -o tlog .                                     # tlog for this machine; needs Go
go test -race ./...                                    # the tests
gofmt -l . && go vet ./...
go test ./internal/logs -fuzz QuickIsAs -fuzztime 1m   # the quick line reader against encoding/json
go test ./internal/mmdb -fuzz Database -fuzztime 1m    # the reader of country and ASN databases
```

Made-up logs to try it on:

```sh
go run ./internal/sample/cmd /tmp/logs 2000 4          # 4 days of 2,000 requests, rotated as logrotate does
go run ./internal/sample/cmd -nginx /tmp/nginx 2000 4  # the same in nginx's format
go run ./internal/sample/cmd -patterns /tmp/demo       # the demo log: three days, with each of the patterns
go run . --home 198.51.100.200 /tmp/logs
```

The screenshots in `docs/` are drawn from those made-up logs by a test, with a fixed clock, so they can be made
again when the browser changes:

```sh
TLOG_SCREENSHOTS=docs go test ./internal/ui -run Screenshots
```

Pull requests are tested by `.github/workflows/test.yml`: the formatting, `go vet`, and the tests with the race
detector.
Once a week, `.github/workflows/weekly.yml` looks for known vulnerabilities in what tlog calls, of Go and of the
modules (`govulncheck`), and runs each fuzz target for a few minutes. Dependabot keeps the modules and the actions up
to date, but not the Go image of the private runners (`container: image:` in `test.yml` and `release.yml`): bump
that by hand when Go has a new release.

## Releases

A tag `vX.Y.Z` on a commit of `main` publishes the release `X.Y.Z` (`.github/workflows/release.yml`):

1. A first job checks the formatting, runs `go mod verify`, `go vet` and the tests.
2. A second job builds the binaries for Linux (amd64, arm64) and macOS (arm64), writes `SHA256SUMS`, attests the
   build provenance of each file (`actions/attest-build-provenance`), and publishes them. It runs no test code.

A tag that isn't on `main`, or a version that exists already, fails: a published version is never replaced.
