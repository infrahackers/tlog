// Command tlog browses access logs in JSON, Traefik's and nginx's, in the terminal.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/infrahackers/tlog/internal/filter"
	"github.com/infrahackers/tlog/internal/geo"
	"github.com/infrahackers/tlog/internal/logs"
	"github.com/infrahackers/tlog/internal/memory"
	"github.com/infrahackers/tlog/internal/patterns"
	"github.com/infrahackers/tlog/internal/summary"
	"github.com/infrahackers/tlog/internal/ui"
)

// version is set when a release is built.
var version = "dev"

const usage = `tlog: browse an access log in JSON, Traefik's (accessLog.format: json) or nginx's (a log_format
with escape=json).

    tlog [OPTIONS] [FILE...]              the browser
    tlog list [OPTIONS] [FILE...]         print the requests, oldest first
    tlog summary [OPTIONS] [FILE...]      print the summary
    tlog top FIELD [OPTIONS] [FILE...]    print the requests grouped by client, network, country, asn, host,
                                          path, route, agent or status; network/16 for wider networks than /24
                                          (/20, /16, /12 or /8; IPv6 goes along, or network/16,40)
    tlog patterns [OPTIONS] [FILE...]     print what stands out: scanners, scrapers, crawlers, login attempts,
                                          bursts and hosts that are overloaded or quiet, a line each
    tlog help [filter]                    this, or the filter words

FILE is an access log, gzipped or not, a folder with access.log and its rotated days (its regular files, never a
link), or - for standard input:

    tlog /var/log/traefik/access.log
    tlog /var/log/traefik/access.log*
    zcat /var/log/traefik/access.log-*.gz | tlog -

Without FILE, tlog reads TLOG_LOGS, or else the first of these that exists: /var/log/traefik (Traefik's access.log
and its rotated days) and /var/log/nginx/combined.json (an nginx log in JSON, and its rotated copies).

Options:
    -f, --filter TEXT   the filter to start with, such as 'status:4xx since:2h' (tlog help filter)
    --home LIST         your own addresses and networks, comma-separated, for client:home (TLOG_HOME); the private
                        ones (10/8, 172.16/12, 192.168/16, 127/8, ::1, fc00::/7) are home too, unless the list
                        has -private
    --name NAME         the name in the top bar (TLOG_NAME, or the host name)
    --geoip FILE        a country database, for the countries of the clients (TLOG_GEOIP, or else
                        /var/lib/tlog/country.mmdb when it's there): DB-IP's free "IP to Country Lite" in MMDB
                        format, or another MMDB file with country.iso_code. tlog reads it and never downloads it;
                        without one, everything but the countries works.
    --asn FILE          an ASN database, for the providers of the clients: their AS number and organisation
                        (TLOG_ASN, or else /var/lib/tlog/asn.mmdb when it's there): DB-IP's free "IP to ASN
                        Lite" in MMDB format, or another with autonomous_system_number. Read only, as --geoip.
    --min-score N       for patterns: only the findings with a score of N or more
    --limit N           for patterns: at most N findings, the highest scores; 0 for all of them (default 500)
    --measure           for patterns: in place of the findings, how the thresholds fit this log: for each, how
                        the value it measures spreads around it, and how many findings it gives as it is and a
                        step looser and stricter; and the days the findings are seen on. Counts only, without
                        addresses, networks, hosts, paths or agents: made to be shared.
    --near              for patterns: what's just under a threshold, a finding a line, with the threshold it's
                        near: to look at here, whether it's an attack or harmless. It has addresses, hosts and
                        paths in it: don't share it.
    --no-cache          don't use the cache: read every file from the log, and keep nothing (TLOG_CACHE=off)
    --no-query-string   leave the query string (from ?) out of the paths while reading, to save memory where
                        nearly every request has a query of its own (TLOG_NO_QUERY_STRING=1). Never on by
                        itself: it hides what scanners send in queries, so Patterns finds less (attacks in the
                        query, such as ?q=../../etc/passwd), and path: and the browser see only the paths.
    --max-memory SIZE   how much memory tlog, the whole process, may take before it asks, such as 512M, 2G or
                        1.5G; 0 for no limit
                        (TLOG_MAX_MEMORY). Without it: half of the memory that's available when tlog starts
                        (on macOS: half of what the machine has), and 1 GB at most.
    -v, --version       the version

tlog summary and tlog top count the requests while reading and keep none, so they take far less memory than the
browser and tlog patterns, which keep them. When reading a log would take tlog past the limit, it asks first: the browser before reading, by the sizes of
the files, and again while reading if it does take more; you can read on, read only the last day or week, or
stop and look at what's read. The commands ask the same at the terminal they were started from, also when a
pipe is on standard input, and tlog patterns asks again when looking for patterns takes it past the limit. Without a terminal (cron) they stop with exit status 1 and say how much is needed:
read less with -f since:24h, or raise the limit.

tlog keeps what it read of each file in a cache, so that reading the same files again is quick: a file that
didn't change is loaded from there, also after logrotate renamed it, one that grew is loaded and only what was
added is read. The cache holds log data (addresses, paths, agents). It's in TLOG_CACHE, or else /var/cache/tlog
for root and ~/.cache/tlog ($XDG_CACHE_HOME/tlog; on macOS ~/Library/Caches/tlog) for others; it takes at most
1 GB, or TLOG_CACHE_SIZE (such as 2G, 0 for no limit), and removes what was used longest ago first. TLOG_CACHE=off or --no-cache leave it alone;
removing the folder clears it. Standard input is never cached.

tlog patterns prints the score, the kind, who, the country (with a country database), when it was last seen and
why (with an ASN database, and the provider after it), the most unusual first; nothing when nothing stands out. It ends with 0 either way, so it fits in cron. What's
usual for a host is taken from the days in the filter, so give it a few. The filter word kind: chooses kinds of
findings (tlog help filter):

    tlog patterns -f since:3d --min-score 20
    tlog patterns -f 'since:3d kind:scanner,login-attempts'
`

type options struct {
	command string
	field   string
	filter  []string
	home    string
	name    string
	geoip   string
	asn     string
	files   []string
	// minScore is the least score of the findings that patterns prints.
	minScore float64
	// limit is how many findings patterns prints at most; 0 for all.
	limit int
	// maxMemory is the memory limit as it was given; "" for the usual one.
	maxMemory string
	// noCache leaves the cache alone: it's neither read nor written.
	noCache bool
	// noQuery leaves the query strings out of the paths while reading.
	noQuery bool
	// measure prints, for patterns, how the thresholds fit the log, in counts only; near what's just under them.
	measure, near bool
}

func parseArgs(args []string) (options, error) {
	o := options{limit: patterns.Limit, home: os.Getenv("TLOG_HOME"), name: os.Getenv("TLOG_NAME"), geoip: os.Getenv("TLOG_GEOIP"), asn: os.Getenv("TLOG_ASN"),
		maxMemory: os.Getenv("TLOG_MAX_MEMORY")}
	switch strings.ToLower(os.Getenv("TLOG_NO_QUERY_STRING")) {
	case "", "0", "no", "off", "false":
	default:
		o.noQuery = true
	}
	if len(args) > 0 {
		switch args[0] {
		case "list", "summary", "top", "patterns", "help":
			o.command, args = args[0], args[1:]
		}
	}
	if o.command == "top" {
		if len(args) == 0 || strings.HasPrefix(args[0], "-") {
			return o, fmt.Errorf("top needs a field: %s", summary.FieldHelp)
		}
		o.field, args = args[0], args[1:]
		if _, _, _, ok := summary.ParseField(o.field); !ok {
			return o, fmt.Errorf("top needs a field: %s", summary.FieldHelp)
		}
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		value := func() (string, error) {
			if _, v, ok := strings.Cut(arg, "="); ok {
				return v, nil
			}
			if i+1 >= len(args) {
				return "", fmt.Errorf("%s needs a value", arg)
			}
			i++
			return args[i], nil
		}
		name, _, _ := strings.Cut(arg, "=")
		var err error
		switch {
		case arg == "--":
			o.files = append(o.files, args[i+1:]...)
			i = len(args)
		case name == "-f" || name == "--filter":
			var v string
			v, err = value()
			o.filter = append(o.filter, v)
		case name == "--home":
			o.home, err = value()
		case name == "--name":
			o.name, err = value()
		case name == "--geoip":
			if o.geoip, err = value(); err == nil && o.geoip == "" {
				err = fmt.Errorf("--geoip needs a file")
			}
		case name == "--asn":
			if o.asn, err = value(); err == nil && o.asn == "" {
				err = fmt.Errorf("--asn needs a file")
			}
		case name == "--min-score":
			var v string
			if v, err = value(); err == nil {
				if o.minScore, err = strconv.ParseFloat(v, 64); err != nil || o.command != "patterns" {
					err = fmt.Errorf("--min-score needs a number, and is for tlog patterns")
				}
			}
		case name == "--limit":
			var v string
			if v, err = value(); err == nil {
				if o.limit, err = strconv.Atoi(v); err != nil || o.limit < 0 || o.command != "patterns" {
					err = fmt.Errorf("--limit needs a number, 0 for all, and is for tlog patterns")
				}
			}
		case name == "--max-memory":
			if o.maxMemory, err = value(); err == nil && o.maxMemory == "" {
				err = fmt.Errorf("--max-memory needs a size, such as 512M or 2G, or 0 for no limit")
			}
		case arg == "--measure" || arg == "--near":
			if o.command != "patterns" {
				err = fmt.Errorf("%s is for tlog patterns", arg)
			}
			o.measure, o.near = o.measure || arg == "--measure", o.near || arg == "--near"
			if o.measure && o.near {
				err = fmt.Errorf("--measure and --near are one at a time")
			}
		case arg == "--no-cache":
			o.noCache = true
		case arg == "--no-query-string":
			o.noQuery = true
		case arg == "-v" || arg == "--version":
			o.command = "version"
		case arg == "-h" || arg == "--help":
			o.command = "help"
		case strings.HasPrefix(arg, "-") && arg != "-":
			err = fmt.Errorf("unknown option %s (tlog help)", arg)
		default:
			o.files = append(o.files, arg)
		}
		if err != nil {
			return o, err
		}
	}
	return o, nil
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	o, err := parseArgs(args)
	if err != nil {
		fmt.Fprintln(stderr, "tlog:", err)
		return 2
	}
	switch o.command {
	case "help":
		if len(o.files) > 0 && o.files[0] == "filter" {
			fmt.Fprint(stdout, filter.Help)
		} else {
			fmt.Fprint(stdout, usage)
		}
		return 0
	case "version":
		fmt.Fprintln(stdout, "tlog", version)
		return 0
	}
	home, err := filter.HomeNetworks(o.home)
	if err != nil {
		fmt.Fprintln(stderr, "tlog: home addresses:", err)
		return 2
	}
	text := strings.Join(o.filter, " ")
	chosen, err := filter.Parse(text, time.Now(), home)
	if err != nil {
		fmt.Fprintln(stderr, "tlog:", err)
		return 2
	}
	// An empty TLOG_GEOIP is as none: then the default place, and else no countries.
	countries, geoNote, err := geo.Find(o.geoip)
	if err != nil {
		fmt.Fprintln(stderr, "tlog:", err)
		return 2
	}
	if countries == nil && chosen.Countries {
		fmt.Fprintln(stderr, "tlog: country:", filter.NoCountries)
		return 2
	}
	if countries == nil && o.field == "country" {
		fmt.Fprintln(stderr, "tlog: top country", filter.NoCountries)
		return 2
	}
	// The same for the providers: an empty TLOG_ASN is as none.
	providers, asnNote, err := geo.FindASN(o.asn)
	if err != nil {
		fmt.Fprintln(stderr, "tlog:", err)
		return 2
	}
	if providers == nil && chosen.Providers {
		fmt.Fprintln(stderr, "tlog: asn:", filter.NoProviders)
		return 2
	}
	if providers == nil && o.field == "asn" {
		fmt.Fprintln(stderr, "tlog: top asn", filter.NoProviders)
		return 2
	}
	notes := slices.DeleteFunc([]string{geoNote, asnNote}, func(s string) bool { return s == "" })
	// The inputs are found again for r, so that new files (after a rotation) are read too.
	files := o.files
	resolve := func() ([]logs.Input, error) { return logs.Inputs(files) }
	folder := false
	if len(files) == 0 {
		path, err := logs.Default()
		if err != nil {
			fmt.Fprintln(stderr, "tlog:", err)
			return 2
		}
		resolve = func() ([]logs.Input, error) { return logs.DefaultInputs(path) }
		info, err := os.Stat(path)
		folder = err == nil && info.IsDir()
	} else if len(files) == 1 {
		info, err := os.Stat(files[0])
		folder = err == nil && info.IsDir()
	}
	inputs, err := resolve()
	if err != nil {
		fmt.Fprintln(stderr, "tlog:", explain(err))
		return 2
	}
	if stdinCount(inputs) > 1 {
		fmt.Fprintln(stderr, "tlog: - can be given once")
		return 2
	}
	limit, err := limitOf(o.maxMemory)
	if err != nil {
		fmt.Fprintln(stderr, "tlog: --max-memory:", err)
		return 2
	}
	cache, err := cacheOf(o.noCache)
	if err != nil {
		fmt.Fprintln(stderr, "tlog:", err)
		return 2
	}
	if cache == nil && !o.noCache && os.Getenv("TLOG_CACHE") != "off" {
		fmt.Fprintln(stderr, "tlog: the cache can't be used, tlog goes on without it: there's no home folder for it "+
			"(set TLOG_CACHE)")
	}

	if o.command == "" {
		name := o.name
		if name == "" {
			name, _ = os.Hostname()
		}
		notice := strings.Join(notes, "; ")
		if o.noQuery {
			notice = strings.Join(append(notes, noQueryNote), "; ")
		}
		model := ui.New(ui.Config{
			Inputs: resolve,
			Stdin:  stdin, Folder: folder, Home: home, Name: name, Filter: text, Countries: countries, Providers: providers,
			Notice: notice,
			Memory: limit, Cache: cache, NoQueryString: o.noQuery,
		})
		if _, err := tea.NewProgram(model).Run(); err != nil {
			fmt.Fprintln(stderr, "tlog:", err)
			return 1
		}
		if model.Err() != nil {
			fmt.Fprintln(stderr, "tlog:", explain(model.Err()))
			return 1
		}
		return 0
	}

	// What's outside the filter isn't kept while reading: its times, and its words about the requests.
	options := logs.Options{Since: chosen.Since, Until: chosen.Until, Cache: cache, NoQueryString: o.noQuery}
	// Whose data the countries and the providers are, under what shows them.
	countryCredit, providerCredit, credit := "", "", ui.Clean(geo.Credits(countries, providers))
	if countries != nil {
		options.Country, countryCredit = countries.Of, ui.Clean(countries.Credit())
	}
	if providers != nil {
		options.ASN, providerCredit = providers.Of, ui.Clean(providers.Credit())
	}
	options.Keep, options.Kept = chosen.Reading(options.Country, options.ASN), chosen.ReadingWords()
	// summary and top only need totals: they count while reading, and the log keeps no requests.
	var counter *summary.Counter
	switch o.command {
	case "summary":
		counter = summary.CountSummary()
	case "top":
		lookup := options.Country
		if o.field == "asn" {
			lookup = options.ASN
		}
		counter = summary.CountGroups(o.field, lookup)
	}
	if counter != nil {
		options.Count = counter.Count
	}
	for _, note := range notes {
		fmt.Fprintln(stderr, "tlog:", note)
	}
	if o.noQuery {
		fmt.Fprintln(stderr, "tlog:", noQueryNote)
	}
	bar := newReadingBar(stderr)
	if bar != nil {
		options.Progress = bar.show
	}
	// The memory limit: what would take more isn't read without asking, and without a terminal not at all.
	applyLimit(limit)
	if o.command == "patterns" && os.Getenv("GOGC") == "" {
		// Patterns keeps the requests and makes a lot while it looks: collecting more often took 16 to 22 % less
		// memory at most, for 0 to 11 % more time. For the others it saved less, or cost more time.
		setGC(patternsGC)
	}
	watch := newWatcher(limit, stdin, stderr, bar)
	watch.noQuery = o.noQuery
	defer watch.close()
	if !watch.before(inputs, chosen.Since, cache, counter != nil) {
		return 1
	}
	if limit.Bytes > 0 {
		options.Over, options.Ask = watch.over, watch.ask
	}
	log, err := logs.Read(inputs, stdin, options)
	bar.clear()
	if warning := cache.Warning(); warning != "" {
		fmt.Fprintln(stderr, "tlog:", warning)
	}
	if err != nil {
		fmt.Fprintln(stderr, "tlog:", explain(err))
		return 1
	}
	if watch.failed != "" {
		fmt.Fprintln(stderr, "tlog:", watch.failed)
		return 1
	}
	if watch.quit {
		return 1
	}
	for _, note := range log.Notes {
		fmt.Fprintln(stderr, "tlog:", note)
	}
	var matching []uint32
	if counter == nil {
		matching = chosen.On(log).All()
	}
	isHome := func(client string) bool { return filter.InNetworks(client, home) }
	switch o.command {
	case "list":
		err = printList(stdout, log, matching)
	case "summary":
		err = printSummary(stdout, counter.Summary(log, isHome, 10), log.Routes, countries, countryCredit)
	case "top":
		rows, count := counter.Groups(100)
		groupCredit := countryCredit
		if o.field == "asn" {
			groupCredit = providerCredit
		}
		err = printGroups(stdout, rows, count, o.field, countries, groupCredit)
	case "patterns":
		var report func(patterns.Progress) // on a terminal: how far it is, in the place of how far reading was
		if bar != nil {
			report = bar.looking
		}
		// All of them: which are printed is decided after --min-score, and how many there were is said.
		var carryOn func() bool // past the memory limit, it asks as reading does
		if limit.Bytes > 0 {
			carryOn = watch.carryOn
		}
		if o.measure {
			m, ok := patterns.MeasureWatched(log, matching, isHome, chosen, report, carryOn)
			bar.clear()
			if !ok {
				if watch.failed != "" {
					fmt.Fprintln(stderr, "tlog:", watch.failed)
				}
				return 1
			}
			err = m.Write(stdout)
			break
		}
		var found []patterns.Finding
		var ok bool
		if o.near {
			found, ok = patterns.NearWatched(log, matching, isHome, chosen, report, carryOn)
		} else {
			found, _, ok = patterns.FindWatched(log, matching, isHome, chosen, 0, report, carryOn)
		}
		bar.clear()
		if !ok {
			if watch.failed != "" {
				fmt.Fprintln(stderr, "tlog:", watch.failed)
			}
			return 1
		}
		if len(found) == 0 && chosen.KindsTogether() {
			fmt.Fprintln(stderr, "tlog: several kind: words all have to match, and a finding has one kind: kind:a,b shows those of either")
		}
		var left int
		left, err = printPatterns(stdout, found, o.minScore, o.limit, countries != nil, credit)
		if left > 0 {
			// Not among the findings: they're a line each, for whatever reads them.
			fmt.Fprintf(stderr, "tlog: the %d findings with the highest scores, of %d: --limit 0 prints them all\n", o.limit, o.limit+left)
		}
	}
	if err != nil && !errors.Is(err, syscall.EPIPE) {
		fmt.Fprintln(stderr, "tlog:", err)
		return 1
	}
	if log.Skipped > 0 {
		fmt.Fprintf(stderr, "tlog: skipped %d lines that aren't JSON\n", log.Skipped)
	}
	return 0
}

// patternsGC is the garbage collector's percentage (GOGC) for tlog patterns, unless GOGC says otherwise.
const patternsGC = 25

// noQueryNote says, once, that the paths are without their query strings.
const noQueryNote = "the paths are without their query strings (--no-query-string): what scanners send in them isn't seen"

// cacheOf gives the cache: in TLOG_CACHE, or else the usual folder (logs.CacheDir), of at most TLOG_CACHE_SIZE
// or else logs.DefaultCacheSize; nil with --no-cache or TLOG_CACHE=off.
func cacheOf(off bool) (*logs.Cache, error) {
	if off {
		return nil, nil
	}
	dir, err := logs.CacheDir()
	if err != nil || dir == "" {
		// Off, or no folder to keep it in: tlog does without, as it does when the folder can't be written.
		return nil, nil
	}
	size := int64(logs.DefaultCacheSize)
	if text := os.Getenv("TLOG_CACHE_SIZE"); text != "" {
		if size, err = memory.ParseSize(text); err != nil {
			return nil, fmt.Errorf("TLOG_CACHE_SIZE: %w", err)
		}
	}
	return logs.NewCache(dir, size), nil
}

func stdinCount(inputs []logs.Input) int {
	n := 0
	for _, in := range inputs {
		if in.Stdin() {
			n++
		}
	}
	return n
}

// explain adds a hint to errors that need one.
func explain(err error) string {
	if errors.Is(err, os.ErrPermission) {
		return err.Error() + " (the log is usually root's: sudo tlog)"
	}
	if errors.Is(err, os.ErrNotExist) {
		return err.Error() + " (give the log files, or set TLOG_LOGS)"
	}
	return err.Error()
}
