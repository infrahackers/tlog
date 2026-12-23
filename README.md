# tlog

A terminal browser for access logs in JSON, Traefik's and nginx's, in the spirit of goaccess: give it log files, a log
folder or a pipe, and it answers what you ask that log. Who is hammering a site, which scanners probe
for which paths, which hosts get requests without a route, what fails or is slow. One static binary, written in Go
with [Bubble Tea](https://github.com/charmbracelet/bubbletea), with nothing to install next to it.

```
 tlog — web1 · 48,213 requests in today and 6 days · last 24 h
 filter: status:4xx -client:home
  Requests  Summary  Group by  Patterns
 Time     Client           St Method Host / path                      Route            ms Agent
 14:02:29 203.0.113.7     404 GET    www.example.org/.env             site-1            1 curl/8.0
 14:02:26 198.51.100.9    404 GET    192.0.2.10/                      · no route ·      0 zgrab/0.x
 2xx 0  3xx 0  4xx 1,302  5xx 0  · no route 610  · 1,302 shown
 enter Details  f Filter  4 4xx  5 5xx  n No route  t Time  s Summary  g Group by  p Patterns  F Follow  …
```

## Formats

- **Traefik**, with `accessLog.format: json`: the request's start (`StartUTC`), `ClientHost`, `RequestHost`,
  `RequestMethod`, `RequestPath`, `DownstreamStatus`, `RouterName` (missing when no route matched), `Duration`,
  `DownstreamContentSize`, and the headers `User-Agent` and `Referer` (`request_User-Agent`, `request_Referer`).
- **nginx**, with a `log_format ... escape=json` with these fields: `time` (`$time_iso8601`), `srcip`,
  `host`, `method`, `uri` and `args`, `status`, `bytes`, `request_time`, `referer` and `user_agent`; the details also
  show `xff`, `proxy_srcip` and `limit_req_status`. Numbers may be strings or numbers. nginx has no routes, so a log
  with only nginx lines has no Route column and nothing about "no route"; its time is when the request ended.

Each line is read on its own, so one run can mix both. In a folder, tlog reads `access.log` and its rotated files,
named with a date (`access.log-20261222`, logrotate's `dateext`) or a number (`access.log.1`, Debian's default),
gzipped or not. Only regular files are read from a folder, never a link; a file you name yourself may be a link.

## Using it

```sh
tlog                                         # the default log: see below
tlog /var/log/traefik/access.log             # one file
tlog /var/log/traefik/access.log*            # files, gzipped or not
tlog /var/log/nginx                          # nginx's access.log and access.log.1, .2.gz and so on
zcat access.log-*.gz | tlog -                # standard input
tlog -f 'status:5xx since:2h'                # with a filter to start with

tlog list -f route:none                      # print the requests, oldest first
tlog summary -f -client:home                 # print the summary
tlog top network -f status:4xx               # print the requests grouped by a field
tlog top country -f status:4xx               # with a country database: see Countries
tlog patterns -f since:3d --min-score 20     # print what stands out: see Patterns
tlog patterns -f 'since:3d kind:scanner'     # only the findings of a kind
tlog help filter                             # the filter words
```

Without files, tlog reads `TLOG_LOGS` (a folder or a file), or else the first of these that exists:
`/var/log/traefik`, with Traefik's `access.log` and its rotated days, and `/var/log/nginx/combined.json`, an nginx log
in JSON, with its rotated copies (`combined.json.1`, `combined.json.2.gz` and so on).

Options: `-f`/`--filter` the filter, `--home` your own addresses and networks, comma-separated (or `TLOG_HOME`), for
`client:home`, `--name` the name in the top bar (or `TLOG_NAME`; the host name), `--geoip` a country database (or
`TLOG_GEOIP`; see [Countries](#countries)), and for `tlog patterns`, `--min-score` the least score to print. The log
is usually root's, so on a server: `sudo tlog`. sudo doesn't pass the environment on, so there the options are what
works.

While a large log is read, a bar shows how far it is: in the browser's top bar, and for the commands on standard error
when that's a terminal and reading takes longer than a moment. It's cleared before the output starts, and it never
goes into a file or a pipe.

**Requests** are newest first, a line each: the status in colour (4xx yellow, 5xx red), requests that matched no route
in grey, a duration of a second or more in red, and your own addresses greyed out. ↑ ↓, Page up/down, Home (newest)
and End (oldest) move, and so do the mouse wheel and a click. Enter (or a double click) opens a request with all its
fields: the protocol, how long the app took and how long Traefik, whether the status came from the app or from Traefik
(a middleware such as geogate, or no answer), the service it went to, TLS and the referrer. There, `c`, `h` and `p`
filter on its client, host or path, `r` shows the raw JSON and Esc goes back.

**The filter** has words that all have to match: `status:4xx`, `host:shop.*`, `path:/wp-*`, `method:POST`,
`route:none`, `client:203.0.113.0/24`, `client:home`, `country:NL`, `ua:bot` (`ua:~regex`), `ref:search`, `slow:1s`,
`since:2h`, `until:2026-12-22T14:00`, and plain words, which are looked for in the host, path, client and agent. A
leading `-` turns a word around; values with spaces go in quotes. `f` or `/` edits it, Enter applies it, Esc leaves it
as it was. `4`, `5` and `n` switch 4xx, 5xx and no route on and off; `t` goes through the time ranges (all days, last
24 h, last hour, today, last 7 days); `x` clears the filter and the time range, back to all the requests.

One word isn't about the requests: `kind:scanner` chooses which findings **Patterns** shows (see
[Patterns](#patterns)). The requests, the summary and the groups stay as they are with it, and say so in the line
with the counts.

Only the requests from `since:` on are read and kept: with `since:24h`, the files that were last written more than a
day ago aren't opened, and older lines in the others are passed over. That goes for `tlog -f since:24h` as for
`list`, `summary` and `top` (which pass over what's after `until:` too), and it's what makes a look at the last hours
of a large log quick and small. When you then take `since:` away, or move it back, the browser reads the log again
from there; the top bar says from when the requests were read (`read from 12-22 14:00`). In the browser, standard
input is always read whole.

**Summary** (`s`) shows the requests in the filter over time, by status, and the top hosts, clients, paths with 4xx
and agents, and with a country database the top countries. A client that sent at least 20 requests, nearly all of them
4xx or to a host without a route, is marked as a possible scanner. Tab goes to the next list; Enter on a row adds it
to the filter and goes back to the requests.

**Group by** (`g`) counts the requests in the filter per client, client network (a /24, or a /48 for IPv6), country
(with a country database), host, path, route, agent or status, with their statuses, how many hosts and the first and
last time; `g` again goes to the next field. Enter on a row filters on it.

**Patterns** (`p`) lists what stands out in the requests in the filter: scanners, login attempts, scrapers, crawlers,
bursts, hosts that are overloaded or quiet, and odd requests, the most unusual first. Enter on a finding shows its
requests; `?` explains the kinds. See [Patterns](#patterns).

**Follow** (`F`) reads the new lines of the files that aren't gzipped every second and puts those in the filter on
top, like `tail -f`. At the top the newest come into view; further down, the cursor stays on the request it was on.
While following, the summary, the groups and the patterns are made again at most every 5 seconds. When the log is
rotated at midnight, tlog reads everything again. Standard input is read to its end and can't be followed.

`r` reads the files again, for the times in the filter. While they're read the list is empty: the log that was shown
is let go of first, so that the two don't have to fit in memory together. Lines that aren't JSON requests, such as
those from before the log was switched to JSON, are skipped and counted; so are a line longer than 1 MiB and a line
with a time before 1970 or after 2261. A rotated file that's gone by the time it's read, or a gzipped one that's cut
short (logrotate at work), is named at the bottom and the rest is shown.

Text from the log is shown with everything escaped that isn't a visible character or a space: control characters,
so a request can't steer your terminal, and also the characters that turn the writing direction around or have no
width, so it can't show a path as something else either. That goes for the lists, the details, the raw JSON and
what `list`, `summary` and `top` print.

Months of a busy server fit: a million requests are read in a few tenths of a second and take 110 to 160 MB while
they're read, of which 60 to 100 MB stays in use, depending on how many different paths and agents they have; three
million take about 260 MB. A request is kept as 56 bytes: its times, its status, and a number for each of its texts
(the client, the host, the path and so on), which are kept once each. A path, agent or referrer is cut at 2 KiB
(shown with `…`); the details of a request, with those in full and with its sizes, are read from its line in the
file when it's opened. Standard input is kept in memory as well, for those details. The filter, the summary and
the groups ask their questions once for each different text, not for each request, so a regex on the agent is as
quick as a status.

## Patterns

The Patterns tab (`p`) looks through the requests in the filter, so `since:24h` or a host limits it, for traffic that
stands out. Each finding is a line: a score, the kind, who (a client, a network, a host, or the name an agent gives
itself; with the country when there's a country database), when it was last seen, and why, in numbers:

```
 Score Kind           Who             CC Last        Why
  34.8 scanner        198.51.100.0/24 NL 12-23 14:47 5 addresses: 4 paths, 20 × 4xx, 4 attack paths, in 12 min
  29.0 overload       api.example.net    12-23 15:59 14× its usual at 15:00 (420 requests, usually 30), 5xx 14 %
  27.9 scanner        203.0.113.7     DE 12-23 13:38 38 paths, 38 × 4xx, 8 attack paths, in 3 min
  25.0 login attempts 203.0.113.80    DE 12-23 15:36 60 POSTs to a login page, 60 failed, in 118 s
  24.3 scraper        2001:db8:30::1  FR 12-23 14:37 300 pages, 0 assets, no referrer, 1 per 2 s, for 9 min
  20.3 burst          2001:db8:31::1  FR 12-23 16:17 240 requests in 1 min, 240× its usual (1 per min)
  18.9 quiet          blog.example.net   12-23 16:59 11 requests at 16:00, usually 150
  13.5 AI crawler     ExampleBot         12-23 17:53 240 requests from 12 addresses, to 4 hosts
   8.9 odd method     PROPFIND           12-23 17:39 6 requests from 1 address
```

Enter adds the filter words that show the requests behind a finding (`client:203.0.113.7`, `ua:ExampleBot`,
`client:203.0.113.80 method:POST`; for a burst or a host, with the minute or the hour as `since:` and `until:`) and
goes to the requests; `p` again brings the findings of what's left. Your home addresses are left out.

`tlog patterns` prints the same findings, a line each, for cron and scripts: the score, the kind, who, the country
(with a country database), when it was last seen and why. `--min-score 20` leaves out what scores less. It prints
nothing when nothing stands out, and ends with 0 either way. Give it a few days (`-f since:3d`), so that it knows
what's usual for a host.

The filter word `kind:` chooses kinds of findings, in the tab and in `tlog patterns`. The name is the one in the Kind
column, ignoring case; a name with a space goes in quotes or gets a `-` for the space (`kind:"login attempts"`,
`kind:login-attempts`, `kind:ai-crawler`), and wildcards work (`kind:*crawler` for the three kinds of crawler).
Kinds with commas between them (`kind:scanner,scraper`) show the findings of any of them; several `kind:` words all
have to match, as other words do, and since a finding has one kind, `kind:scanner kind:scraper` shows nothing;
`-kind:script` leaves a kind out. A kind that there isn't is an error that lists the kinds. The tab then says how
many it shows of how many ("5 of 23 findings, kind:scanner"). `kind:` doesn't choose requests: the findings are
still looked for in all the requests of the rest of the filter, and Enter on a finding keeps the word, so `p` comes
back to the same kinds.

```sh
tlog patterns -f 'since:3d kind:scanner,login-attempts' --min-score 20
tlog patterns -f 'since:3d -kind:*crawler -kind:script'
```

The kinds:

- **scanner**: a client that asks for attack paths, which nobody asks for by accident (`/.env`, `/.git/`, `../`,
  `${jndi:`, `union select` and the like): three such requests are enough. Paths of software that a site may or may
  not run (`wp-login.php`, `/wp-admin`, `/phpmyadmin`, `/cgi-bin/`, `/server-status`) only count when the answer was
  a 4xx or there was no route, so a site that is WordPress isn't full of scanners. Also a scanner: 15 or more
  different paths of which 90 % got a 4xx or no route.
- **login attempts**: 10 or more POSTs to a login page (`/login`, `/wp-login.php`, `/xmlrpc.php`, `/api/auth` and so
  on) of which 70 % failed: a 401, 403 or 429, or a 200 after which the client asked for nothing else. A login that
  works is followed by the next page.
- **overload**: a host with 300 or more requests in an hour and 5 times what's usual for it; or with 20 or more 5xx
  answers that are 5 % of the hour's requests and 5 times the usual share; or the same for slow answers (a second or
  more). The hour with the highest score is the finding. **quiet**: an hour with a tenth or less of the usual, on a
  host that usually has 50 or more in it: it may have been down. See below for what's usual.
- **scraper**: a client that reads 100 or more different pages, with next to none of the assets a browser loads with
  them (at most 5 %) and a referrer on at most 20 % of them, for 5 minutes or more, at a steady pace: the spread of
  the time between two pages is no more than its average, where a person reads in fits and starts. Breaks of over 10
  minutes don't count. Three or more addresses of a network that each read 20 pages or more this way are one scraper.
  A client that names itself as a crawler isn't listed again as a scraper: it has its own line.
- **burst**: a client with 60 or more requests in one minute, and 10 times its average in its other minutes (it needs
  5 of those). A client that's only there for a moment is compared with the others: 20 times the busiest minute of the
  client in the middle, when there are 20 clients with 10 requests or more. The same for the addresses of a network
  together, three or more in that minute, when none of them is a burst alone; against the others, each of them 5
  times.
- **scan tool**, **script**, **no agent**, **old browser**: by the user agent: a program that's made to scan, a
  library or command-line tool (which honest scripts use too), none at all, or a browser from years ago.
- **AI crawler**, **search crawler**, **SEO crawler**, **other bot**: agents that name themselves, counted per name
  over all their addresses. The known ones are in a list; anything else that calls itself a bot, a crawler or a
  spider, or has a URL in its agent, is an other bot.
- **many agents**: one address with 10 or more different agents and at most 5 requests with each.
- **odd method**, **long URLs**, **unknown host**, **address as host**: methods such as CONNECT, PROPFIND and TRACE;
  3 or more URLs of over 1,024 characters from one client; requests that matched no route; and requests to an
  address in place of a site's name.

When three or more addresses of one network (a /24, or a /48 for IPv6) each scan or try logins, the network is the
finding, with their numbers added up.

Pages, assets and data are told apart by the path. An asset has the extension of a style sheet, a script, a picture,
a font or a video, or is in a folder such as `/static/` or `/assets/`. Data is what programs ask for: `/api/`,
`/graphql`, `/v1/`, a feed, or a `.json`, `.xml` or `.txt`. A page is any other path that was asked for with GET and
got a 2xx or 3xx. So an API client reads no pages, and a site that's only an API has no scrapers.

What's usual for a host in an hour is the median of that hour on the other days that are in the filter, when there
are two or more of them. With fewer, it's the host's median hour, when six or more whole hours are there, and the
finding says "its median hour"; quiet hours aren't looked for then, as a night would be one. With less than that,
nothing is said about the host. The first and the last hour of what's in the filter aren't whole and aren't used as
usual. So `since:2h` leaves no overload to find, and `since:3d` does. Hours are those of the clock in UTC, shown in
local time.

The score is the weight of the kind (10 for a scanner, 9 for login attempts, 8 for an overload, 7 for a scraper, 6 for
a burst or a quiet host, down to 2 for a search crawler) times one more than the number of digits of how much there is
of it: the misses of a scanner, the failed logins, the pages of a scraper, the requests in a burst's minute or an
overloaded hour (or its 5xx), the requests a quiet host is short of, the requests of a crawler. Ten times as much adds
the weight once more; a network scores a fifth more. It ranks, and means nothing else.

These are rules of thumb on what's in the log, and they can be wrong both ways:

- An agent is what a client says it is. A request with a crawler's name can come from anyone, and tlog doesn't check
  its network or its DNS name: a finding says that it names itself so, not that it is.
- Many clients behind one address (an office, a proxy, a load balancer that doesn't pass the client on) add up to
  one client, which can then look like a scanner or have many agents.
- A scanner that asks for two paths, or spreads over many networks, stays under the thresholds. A filter on the path
  (`path:/.env`) or **Group by** network finds those.
- A site that answers every path with a 200 hides the probes for software it doesn't have; one that answers a wrong
  password with a 302 hides failed logins.
- A scraper that takes its time between pages as a person does, loads the assets, or sends a referrer isn't found; one
  that names itself as a known crawler is listed as that. A person who pages steadily through a site whose assets are
  on another server (a CDN) can look like one.
- A burst can be a page with many assets, a download manager or a monitoring check; an overload can be a newsletter.
  They say that it was busy, not that it was meant badly.
- What's usual comes from what's loaded and in the filter. A week that was all busy has no overload in it, and a host
  that's new has nothing to compare with. A host that's quiet up to the end of the log is only seen while other hosts
  still get requests.

The lists are in `internal/patterns`: `agents.go` for the agents and `paths.go` for the paths, a line each. The
thresholds are constants in `patterns.go` and `rates.go`.

## Countries

With a country database tlog knows the country of each client: a `CC` column in the requests when the window is wide
enough, the country in the details, the top countries in the summary, **Group by** country and `tlog top country`,
and the filter word `country:`.

```sh
tlog --geoip /var/lib/tlog/country.mmdb          # or TLOG_GEOIP; without either, that same file when it's there
tlog top country -f 'status:4xx since:24h'
tlog -f 'country:NL,DE'                          # from one of these countries
tlog -f '-country:NL path:/wp-*'                 # not from this one
tlog -f country:none                             # addresses without a country: private ones, and unknown ones
```

The codes are ISO 3166's two letters, in capitals or not. An empty `TLOG_GEOIP` is as none. Without a database
everything else works as it does, and `country:` and `top country` say how to give one.

The database is a file in MMDB format with `country.iso_code` for an address, such as the free
[IP to Country Lite](https://db-ip.com/db/download/ip-to-country-lite) database of [DB-IP](https://db-ip.com), which
has a new one each month. **tlog never downloads it**: it only reads the file, and getting it there, and a newer one
each month, is yours to arrange. By hand: download the MMDB file of this month from that page, `gunzip` it, and put
it at `/var/lib/tlog/country.mmdb` (or anywhere, with `--geoip`), readable by who runs tlog. A database that was
built more than 60 days ago is used, with a line that says how old it is.

IP Geolocation by [DB-IP](https://db-ip.com): their Lite databases are licensed under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), which asks for that credit where their data is shown. tlog
shows it at the bottom of the browser and under what `summary` and `top country` print when the database says it's
theirs; another database is named there as it names itself.

The file comes from elsewhere and tlog is often run as root, so it's read with care: only a regular file of at most
256 MiB, never through a link (the file itself; the folders above it are yours to keep safe) and never a pipe or a
device, and every place and size in it is checked against the file. A damaged or made-up database gives an error, or
wrong or no countries, and nothing else. Each different client is looked up once, when the log is read: with the
database's 8 MB in memory, that costs about 10 MB and no time that shows.

## Installing

`install-tlog.sh` downloads a release, checks it against the release's `SHA256SUMS` and installs it; with `--countries`
it also gets DB-IP's country database (see [Countries](#countries)). Read it before you run it as root:

```sh
curl -fsSLO https://raw.githubusercontent.com/infrahackers/tlog/main/install-tlog.sh
sudo sh install-tlog.sh                       # the latest release, to /usr/local/bin/tlog
sudo sh install-tlog.sh v0.4.0 --countries    # that release, and this month's country database
sudo sh install-tlog.sh --countries-only      # only a newer country database
```

`DEST` and `GEOIP_DEST` change where they go (`/usr/local/bin/tlog`, `/var/lib/tlog/country.mmdb`). The country
database is replaced only when the download passes `gzip -t` and tlog itself reads it, and only when a newer month
is out, so a monthly cron job is cheap:

```
17 4 2 * * root sh /usr/local/sbin/install-tlog.sh --countries-only
```

By hand: each release has `tlog` for Linux (amd64, arm64) and macOS (arm64), and `SHA256SUMS`:

```sh
version=X.Y.Z
curl -fsSLO "https://github.com/infrahackers/tlog/releases/download/v$version/tlog-linux-amd64"
curl -fsSLO "https://github.com/infrahackers/tlog/releases/download/v$version/SHA256SUMS"
sha256sum --ignore-missing -c SHA256SUMS && sudo install -m 0755 tlog-linux-amd64 /usr/local/bin/tlog
```

With Ansible, pin the checksum next to the version, so that the binary is what you looked at when you chose that
version, whatever the release holds later:

```yaml
- name: Ensure tlog is installed
  ansible.builtin.get_url:
    url: "https://github.com/infrahackers/tlog/releases/download/v{{ tlog_version }}/tlog-linux-amd64"
    checksum: "sha256:{{ tlog_sha256 }}" # the line of tlog-linux-amd64 in that release's SHA256SUMS
    dest: /usr/local/bin/tlog
    mode: "0755"
```

Simpler, but it trusts the release each time it downloads: let `get_url` look the checksum up itself.

```yaml
    checksum: "sha256:https://github.com/infrahackers/tlog/releases/download/v{{ tlog_version }}/SHA256SUMS"
```

## Development

```sh
go test -race ./...                               # the tests
go test ./internal/logs -fuzz QuickIsAs -fuzztime 1m   # the quick line reader against encoding/json
go test ./internal/mmdb -fuzz Database -fuzztime 1m    # the reader of country databases
gofmt -l . && go vet ./...
go run ./internal/sample/cmd /tmp/logs 2000 4     # made-up logs to try it on (-nginx for nginx's)
go run ./internal/sample/cmd -patterns /tmp/logs  # a log that has each of the patterns
go run . --home 198.51.100.200 /tmp/logs
```

## Releases

A tag `vX.Y.Z` on a commit of `main` publishes the release `X.Y.Z` with the binaries and their checksums
(`.github/workflows/release.yml`), after the formatting check, `go vet` and the tests, which run in a job of their
own: the job that builds and publishes runs no test code. A tag elsewhere, or a version
that exists already, fails: a published version is never replaced. Servers pin the version in their playbook, and
Renovate there proposes a newer one.

## License

MIT, see [LICENSE](LICENSE). Report a vulnerability privately, see [SECURITY.md](SECURITY.md).

tlog comes without a country database. The one you give it has its own licence: for DB-IP's Lite databases that's
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), with the credit "IP Geolocation by
[DB-IP](https://db-ip.com)".
