# tlog

A terminal browser for JSON access logs from Traefik and nginx.

![tlog in a terminal: the requests of a made-up log, newest first](docs/screenshot.svg)

Give tlog log files, a log folder or a pipe, and ask that log your questions: who is hammering a site, which scanners
probe for which paths, which hosts get requests without a route, what fails and what is slow. It is in the spirit of
goaccess, for one server at a time.

- **One static binary**, written in Go with [Bubble Tea](https://github.com/charmbracelet/bubbletea). Nothing to
  install next to it, no database, no daemon.
- **A browser and commands**: the same filter works in the terminal browser and in `tlog list`, `summary`, `top` and
  `patterns`, which print text for scripts and cron.
- **Reads what logrotate leaves**: today's file, the rotated days, gzipped or not.
- **Quick the next time**: what was read of each file is kept in a cache, so starting it again on the same logs
  only reads what's new. See [The cache](#the-cache).
- **Finds what stands out**: scanners, login attempts, scrapers, crawlers, bursts, and hosts that are overloaded or
  quiet. See [Patterns](#patterns).
- **Countries and providers**, when you give it a country or an ASN database. See [Countries](#countries) and
  [Providers](#providers).

Contents: [Installing](#installing) · [Quick start](#quick-start) · [The browser](#the-browser) ·
[The filter](#the-filter) · [Patterns](#patterns) · [Countries](#countries) · [Providers](#providers) ·
[Recipes](#recipes) · [Commands](#commands) · [The cache](#the-cache) · [Memory](#memory) ·
[Log formats](#log-formats) · [Good to know](#good-to-know) · [Development](#development) ·
[Releases](#releases) · [License](#license)

## Installing

Each release has `tlog` for Linux (amd64, arm64) and macOS (arm64, Apple silicon), and a `SHA256SUMS` file. There is
none for an Intel Mac: build it there with `go build`, see [Development](#development).

From v0.17.0 on, each of those files has a build provenance attestation: signed proof that it was built by the release
workflow of this repository, from which commit and tag. It is made on the same self-hosted runner that builds the
files, so it proves where a file comes from, not that the runner was clean. Check a download with the
[GitHub CLI](https://cli.github.com) (logged in):

```sh
gh attestation verify tlog-linux-amd64 --repo infrahackers/tlog
```

### With the script

`install-tlog.sh` downloads a release, checks it against the release's `SHA256SUMS` and installs it. Read it before
you run it as root. Take it from a release's tag, not from main, so that what runs is the script as it was released;
any release's script installs the latest release unless it's given a version:

```sh
curl -fsSLO https://raw.githubusercontent.com/infrahackers/tlog/v0.21.0/install-tlog.sh
sudo sh install-tlog.sh                       # the latest release, to /usr/local/bin/tlog
sudo sh install-tlog.sh v0.7.0                # that release
sudo sh install-tlog.sh --countries           # the latest release and this month's country database
sudo sh install-tlog.sh --countries-only      # only a newer country database
sudo sh install-tlog.sh --countries --asn     # the latest release, and this month's country and ASN databases
sudo sh install-tlog.sh --asn-only            # only a newer ASN database (with --countries-only: both)
sh install-tlog.sh --help
```

| Setting | What it does | Default |
| --- | --- | --- |
| `VERSION` argument (`v0.7.0` or `0.7.0`) | the release to install | the latest |
| `--countries` | also install DB-IP's country database (see [Countries](#countries)) | off |
| `--countries-only` | only the country database, not tlog | off |
| `--asn` | also install DB-IP's ASN database (see [Providers](#providers)) | off |
| `--asn-only` | only the ASN database, not tlog | off |
| `DEST` (environment) | where tlog goes | `/usr/local/bin/tlog` |
| `GEOIP_DEST` (environment) | where the country database goes | `/var/lib/tlog/country.mmdb` |
| `ASN_DEST` (environment) | where the ASN database goes | `/var/lib/tlog/asn.mmdb` |

The script needs `curl`, `gzip`, and `sha256sum` (Linux) or `shasum` (macOS). It downloads over HTTPS only (TLS 1.2
or later), also after a redirect. sudo doesn't pass the environment on, so with sudo write
`sudo DEST=/opt/bin/tlog sh install-tlog.sh`.

When `gh` (the GitHub CLI) is installed and logged in, the script also checks the release's build provenance with
`gh attestation verify`, and installs nothing when that fails. Without `gh`, or when it isn't logged in (as is usual for
root, with sudo), it says that it didn't check it and goes on with the checksum only; so it does for a release before
v0.17.0, which has none.

How the script replaces the databases, and a monthly cron job that keeps them up to date, are in
[docs/databases.md](docs/databases.md#installing-them-with-the-script).

### By hand

```sh
version=X.Y.Z
curl -fsSLO "https://github.com/infrahackers/tlog/releases/download/v$version/tlog-linux-amd64"
curl -fsSLO "https://github.com/infrahackers/tlog/releases/download/v$version/SHA256SUMS"
sha256sum --ignore-missing -c SHA256SUMS && sudo install -m 0755 tlog-linux-amd64 /usr/local/bin/tlog
```

### With Ansible

Pin the checksum next to the version. Then the binary is the one you looked at when you chose that version, whatever
the release holds later:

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

## Quick start

```sh
sudo tlog                                   # browse the server's log (the log is usually root's)
tlog /var/log/traefik                       # or name a folder, a file, or several files
tlog -f 'status:5xx since:2h'               # start with a filter
tlog summary -f since:24h                   # print a summary of the last day
tlog patterns -f since:3d                   # print what stands out in the last three days
```

In the browser, `f` edits the filter, `s`, `g` and `p` open the other tabs, Enter opens what the cursor is on, and
`q` quits. `tlog help` and `tlog help filter` print the short version of this page.

No log at hand? Make one up and browse that:

```sh
go run ./internal/sample/cmd /tmp/logs 2000 4    # from a checkout: 4 days of 2,000 made-up requests
tlog --home 198.51.100.200 /tmp/logs
```

## The browser

`tlog [OPTIONS] [FILE...]` opens the browser. The top bar says what was read and how much memory tlog takes. The
line below it is the filter, then the tabs, and at the bottom the counts and the keys. `?` shows the help: every key,
what the colours mean, and the kinds of findings.

| Tab | Key | What it shows |
| --- | --- | --- |
| **Requests** | (start) | The requests in the filter, newest first, a line each. |
| **Summary** | `s` | Requests over time, by status, and the top hosts, clients, paths with 4xx, and agents. |
| **Group by** | `g` | The requests counted per client, network, country, provider, host, path, route, agent or status. |
| **Patterns** | `p` | What stands out: scanners, scrapers, bursts and more. See [Patterns](#patterns). |

The keys used most:

| Key | What it does |
| --- | --- |
| `f` or `/` | Edit the filter, with a list of what can be filtered on. |
| `x` | Clear the filter and the time range. |
| `4`, `5` | Switch `status:4xx`, `status:5xx` on and off. |
| `t` | Next time range: all days, last 24 h, last hour, today, last 7 days. |
| `s`, `g`, `p` | The Summary, Group by and Patterns tabs. |
| ↑ ↓, Page up, Page down | Move a row, or a page. |
| Enter | Open what the cursor is on: a request's details, or the requests of a row or a finding. |
| Esc | Back to Requests, or back to the list. |
| `F` | Follow the log, like `tail -f`; `F` again stops. |
| `r` | Read the files again. |
| `?` | The help. |
| `q`, Ctrl+C | Quit. |

The mouse works too. All the keys, the tabs in detail, the colours, and following the log are in
[docs/browser.md](docs/browser.md).

## The filter

A filter is a row of words. A request is shown when **all** words match it.

| Word | Matches | Example |
| --- | --- | --- |
| `status:` | The status: one, a class, a range, or several with commas. | `status:4xx` `status:400-403` |
| `host:` | The host, with wildcards. | `host:shop.*` |
| `path:` | The path, with wildcards. Case matters. | `path:/wp-*` |
| `method:` | The method. | `method:POST` |
| `route:` | The router's name; `none` for requests that matched no route. | `route:none` |
| `client:` | An address, a network, or `home` for your own addresses. | `client:203.0.113.0/24` |
| `country:` | The client's country. Needs a [country database](#countries). | `country:NL,DE` |
| `asn:` | The client's provider, by number or name. Needs an [ASN database](#providers). | `asn:64496` |
| `ua:` | Text in the user agent; `~` for a regular expression. | `ua:~^python` |
| `ref:` | Text in the referrer. | `ref:search` |
| `slow:` | Requests that took at least this long. | `slow:1s` |
| `since:` `until:` | A time range. | `since:2h` `since:today` |
| any other word | Text in the host, path, client or agent. | `example` |
| `kind:` | Not about requests: chooses findings in [Patterns](#patterns). | `kind:scanner` |

The rules:

- **Not**: a leading `-` turns a word around: `-client:home`, `-status:2xx`. `since:` and `until:` can't be turned
  around; use the other one.
- **Spaces**: a value with spaces goes in quotes: `ua:"Mozilla/5.0 (X11"`.
- **Wildcards** are `*`, `?` and `[a-z]`, as in a shell, and have to match the whole value: `path:/wp-*`, not
  `path:wp`.
- **Times** for `since:` and `until:`: a time ago (`30m`, `2h`, `7d`), `today`, `yesterday`, a date (`2026-12-22`),
  or a date and time (`2026-12-22T14:00`), in local time.
- On the command line, put the filter in quotes: `tlog -f 'status:4xx host:shop.*'`. Several `-f` are joined.

Only the requests that the filter asks for are read and kept, so `since:24h` on a large log is quick and small.
Every form of each word, editing the filter with a list of the values in the log, and how the filter decides what is
read are in [docs/filter.md](docs/filter.md).

Some filters to start from:

```sh
tlog -f 'status:5xx since:2h'                 # what failed in the last two hours
tlog -f 'route:none -client:home'             # requests for names this server doesn't serve
tlog -f 'path:/wp-* status:4xx'               # probes for WordPress on a site that isn't
tlog -f 'slow:1s host:shop.*'                 # slow answers of one site
tlog -f 'ua:~^(curl|python) -status:2xx'      # scripts that get errors
```

## Patterns

The Patterns tab (`p`) and `tlog patterns` look through the requests in the filter for traffic that stands out. Each
finding is a line: a score, the kind, who, when it was last seen, and why, in numbers. Some of the lines that
`tlog patterns /tmp/demo` prints for the demo log (see [Development](#development)):

```
34.8  scanner         198.51.100.0/24   2026-12-23 15:59  5 addresses: 4 paths, 20 × 4xx, 4 attack paths, in 12 min
29.0  overload        api.example.net   2026-12-23 16:59  14× its usual at 16:00 (419 requests, usually 30), 5xx 14 %
28.7  login attempts  2001:db8:5::/48   2026-12-23 17:20  9 addresses: 45 POSTs to a login page, 45 failed, in 3 min
24.3  scraper         2001:db8:30::1    2026-12-23 15:26  300 pages, 0 assets, no referrer, 1 per 2 s, for 9 min
20.3  burst           2001:db8:31::1    2026-12-23 17:06  240 requests in 1 min, 240× its usual (1 per min)
18.8  quiet           blog.example.net  2026-12-23 17:59  12 requests at 17:00, usually 150
 8.9  odd method      PROPFIND          2026-12-23 18:51  6 requests from 1 address
 4.8  other bot       ExampleBot        2026-12-23 18:58  25 requests from 1 address, to 1 host
```

| Kind | What it is |
| --- | --- |
| scanner | Many paths that weren't there, or requests for attack paths such as `/.env`. |
| login attempts | POSTs to a login page, most of which failed. |
| overload | A host with far more requests, 5xx or slow answers in an hour than usual. |
| scan tool | The agent of a program made to scan. |
| scraper | Many pages at a steady pace, without assets and mostly without a referrer. |
| burst | Many requests in one minute, from a client, a network or a provider. |
| quiet | A host with a tenth or less of its usual requests in an hour. |
| many agents | One address with many different agents in an hour. |
| odd method | A method that sites rarely use, such as PROPFIND. |
| long URLs | URLs of more than 1,024 characters from one client. |
| unknown host | Requests that matched no route. |
| AI, SEO and search crawler | An agent that names itself as such a crawler. |
| script | The agent of a library or a command-line tool. |
| no agent | Requests without a user agent. |
| address as host | Requests to an address in place of a site's name. |
| other bot | Any other agent that calls itself a bot, a crawler or a spider. |
| link preview | What a chat app or a social network fetches to show a preview of a shared link. |
| old browser | The agent of a browser that has been out of use for years. |
| refused | Addresses that had most of their requests refused (403, 429 or 444), as one finding. |
| monitor | An uptime monitoring service. |

Enter on a finding shows its requests. `kind:` in the filter chooses kinds: `kind:scanner,login-attempts`,
`-kind:*crawler`. Give it a few days, `-f since:3d`: what is usual for a host comes from the days in the filter.

They are rules of thumb, and can be wrong both ways:

- An agent is what a client says it is: tlog doesn't check that a crawler comes from its network.
- Many clients behind one address (an office, a proxy) add up to one client, which can look like a scanner.
- A burst or an overload says that it was busy, not that it was meant badly.

Using it, choosing kinds, every kind with its threshold, and more rules of thumb are in
[docs/patterns.md](docs/patterns.md); how each kind is found and scored in [docs/patterns-rules.md](docs/patterns-rules.md).

## Countries

With a country database tlog knows the country of each client: a `CC` column in Requests and Patterns, the top
countries in the summary, Group by country, `tlog top country` and the filter word `country:`. The database is an
MMDB file, such as the free [IP to Country Lite](https://db-ip.com/db/download/ip-to-country-lite) of DB-IP, with a
new file each month. tlog never downloads it: `install-tlog.sh --countries` does (see [Installing](#installing)).
It is `--geoip FILE`, else `TLOG_GEOIP`, else `/var/lib/tlog/country.mmdb` when it is there.

```sh
tlog top country -f 'status:4xx since:24h'
tlog -f '-country:NL path:/wp-*'                 # not from this country
```

Getting one by hand, the credit it asks for, and how tlog reads it with care: [docs/databases.md](docs/databases.md#countries).

## Providers

With an ASN database tlog knows the provider of each client: the autonomous system its address is in, as
`AS64496 Example Networks`. It is in the details of a request and after the why of a finding, and gives
providers' campaigns in Patterns, Group by provider, `tlog top asn` and the filter word `asn:`. Such as DB-IP's free
[IP to ASN Lite](https://db-ip.com/db/download/ip-to-asn-lite); `install-tlog.sh --asn` installs it. It is
`--asn FILE`, else `TLOG_ASN`, else `/var/lib/tlog/asn.mmdb` when it is there.

```sh
tlog top asn -f 'status:4xx since:24h'        # which providers the 4xx come from
tlog top host -f 'asn:13335'                  # the sites behind Cloudflare (AS13335)
```

How to write `asn:`, example output, and more: [docs/databases.md](docs/databases.md#providers).


## Recipes

Commands for questions that come up often. Each is one `tlog top`, `tlog summary` or `tlog patterns` with a
filter; put `sudo` in front where the log can only be read by root.

On the command line, put the whole filter in single quotes, as here, and write a kind with a space with a `-` for
it: `kind:many-agents`. The shell takes double quotes away, so `-f kind:"many agents"` reaches tlog as
`kind:many agents`: two words, and no kind "many".

Add `-client:home` to leave your own addresses out: the private networks always, and those of `--home` or
`TLOG_HOME`.

**Attacks and probes**

```sh
tlog top client -f 'path:/wp-* status:4xx'                        # who looks for WordPress
tlog top path -f 'path:/.env* status:2xx'                         # a secret that was answered: look at it first
tlog top path -f 'path:/.git/* status:2xx'                        # the same for a Git folder
tlog top client -f 'method:POST path:*login* status:4xx'          # failed logins, per address
tlog top network/16 -f 'status:4xx since:24h'                     # the widest sources of errors today
tlog top host -f 'route:none'                                     # host names no router knows: often guessed
tlog patterns -f 'kind:scanner,login-attempts'                    # the scanners and login attempts
tlog patterns -f 'kind:small-scans' --limit 0                     # all the small scanners, a line each
```

**Bots and crawlers**

```sh
tlog top agent -f 'ua:bot since:24h'                              # which bots, and how much
tlog patterns -f 'kind:*crawler'                                  # the crawlers, a line each
tlog patterns -f 'kind:small-bots' --limit 0                      # the long tail of bots, a line each
tlog patterns -f 'kind:link-preview,monitor'                      # link previews and uptime checks
tlog top host -f 'ua:~(GPTBot|ClaudeBot)'                         # the sites these crawlers read most (a regex)
tlog top agent -f 'ua:~^(curl|python|go-http|wget)'               # scripts and tools
```

A comma in `path:` or `ua:` is part of the text, not "or": use a regex in `ua:~…`, or one command for each path.

**Countries and providers** (with a [country](#countries) or an [ASN database](#providers); `asn:13335` and
`asn:AS13335` are the same)

```sh
tlog top country -f 'status:403,429,444 since:24h'                # where refused requests come from
tlog top asn -f 'since:24h'                                       # who sends the most
tlog top asn -f 'status:4xx'                                      # providers by errors
tlog top host -f 'asn:AS64496'                                    # the sites that get requests from one provider
tlog top host -f 'asn:13335'                                      # sites behind Cloudflare (see below)
tlog patterns -f 'asn:"*example cloud*"'                          # what stands out from one provider
```

A site behind a CDN or a proxy logs the address of the CDN, not of the visitor, unless the web server takes the
visitor's from a header (for nginx: `real_ip_header` and `set_real_ip_from` with the CDN's addresses). Then many
visitors look like a few clients, which can look like bursts or many agents in Patterns. `tlog top host` with the
CDN's `asn:` shows which sites that is; `tlog top asn` shows how the provider names are written.

**Speed and errors**

```sh
tlog top host -f 'slow:2s since:today'                            # the slow sites today
tlog top path -f 'slow:1s host:shop.example.org'                  # the slow pages of one site
tlog top host -f 'status:5xx since:24h'                           # where the errors are
tlog top status -f 'host:www.example.org since:1h'                # how one site is doing right now
tlog summary -f 'since:yesterday until:today'                     # yesterday, as one summary
```

**Patterns**

```sh
tlog patterns -f 'since:24h' --min-score 30                       # only what stands out most today
tlog patterns -f 'since:7d' --measure                             # how the thresholds fit this log: counts only
tlog patterns -f 'since:7d kind:burst' --near                     # what just misses: has addresses, don't share
```

## Commands

```
tlog [OPTIONS] [FILE...]              the browser
tlog list [OPTIONS] [FILE...]         print the requests, oldest first
tlog summary [OPTIONS] [FILE...]      print the summary
tlog top FIELD [OPTIONS] [FILE...]    print the requests grouped by a field
tlog patterns [OPTIONS] [FILE...]     print what stands out
tlog help [filter]                    the short help, or the filter words
```

### Which log is read

| You give | tlog reads |
| --- | --- |
| a file | That file, gzipped or not. It may be a link. |
| several files (`access.log*`) | All of them. |
| a folder | Its `access.log` and the rotated files, oldest first. Only regular files, never a link. |
| `-` | Standard input: `zcat access.log-*.gz \| tlog -`. |
| nothing, with `TLOG_LOGS` set | That folder, or that file with its rotated copies. |
| nothing | The first of these that exists: `/var/log/traefik` (a folder), then `/var/log/nginx/combined.json` (a file, with its rotated copies). |

For nginx, tlog looks for `combined.json`, a log in JSON (see [Log formats](#log-formats)), not for nginx's standard
`access.log`: that one is in the text format `combined`, which tlog doesn't read. Give another JSON log by name or
with `TLOG_LOGS`.

Rotated files are named with a date (`access.log-20261222`, logrotate's `dateext`) or a number (`access.log.1`,
Debian's default), with or without `.gz`.

### Options

| Option | Environment | What it is |
| --- | --- | --- |
| `-f`, `--filter TEXT` | | The filter. See [The filter](#the-filter). |
| `--home LIST` | `TLOG_HOME` | Your own addresses and networks, with commas; the private networks are home too. |
| `--name NAME` | `TLOG_NAME` | The name in the browser's top bar. Without it: the host name. |
| `--geoip FILE` | `TLOG_GEOIP` | A country database. See [Countries](#countries). |
| `--asn FILE` | `TLOG_ASN` | An ASN database. See [Providers](#providers). |
| `--min-score N` | | For `tlog patterns`: only the findings with a score of N or more. |
| `--limit N` | | For `tlog patterns`: at most N findings, the highest scores; 0 for all. 500 without it. |
| `--measure`, `--near` | | For `tlog patterns`: how the thresholds fit the log, or what is just under one. |
| `--max-memory SIZE` | `TLOG_MAX_MEMORY` | How much memory tlog may take before it asks; `0` for no limit. See [Memory](#memory). |
| `--no-query-string` | `TLOG_NO_QUERY_STRING=1` | Leave query strings out of the paths, to save memory. Hides what scanners send in them. |
| `--no-cache` | `TLOG_CACHE=off` | Leave the cache alone. See [The cache](#the-cache). |
| | `TLOG_CACHE`, `TLOG_CACHE_SIZE` | The cache's folder, and the most that it takes. |
| `-v`, `--version` | | Print the version. |
| `-h`, `--help` | | Print the short help. |

An option wins over its environment variable. `--` ends the options: what follows are files. The log is usually
root's, so on a server: `sudo tlog`. sudo doesn't pass the environment on, so there the options are what works.

Each option in full, what each command prints, and what scripts can count on (standard error, the exit status) are
in [docs/commands.md](docs/commands.md).


## The cache

tlog keeps what it read of each log file in a cache, so that starting it again on the same files is quick: a file
that didn't change is loaded from there, and of a file that grew only what was added is read. It's on by default.

- It is in `/var/cache/tlog` for root, and else in `~/.cache/tlog` (Linux) or `~/Library/Caches/tlog` (macOS).
  `TLOG_CACHE=DIR` puts it elsewhere.
- **It holds log data**: the requests, with their addresses, hosts, paths, agents and referrers, readable for its
  owner only. It keeps them until it's cleared, or until their file is gone. Clear it with
  `sudo rm -r /var/cache/tlog`.
- It takes at most 1 GB, or `TLOG_CACHE_SIZE`. `--no-cache` or `TLOG_CACHE=off` leave it alone.

When a file counts as the same, how a rotated file is recognised, and its size: [docs/cache-and-memory.md](docs/cache-and-memory.md#the-cache).

## Memory

tlog keeps the requests in memory (the browser and `tlog patterns`; `tlog summary` and `tlog top` only count them),
and a log server often has little to spare. So there is a limit: half of the memory that is available when tlog
starts, and 1 GB at most, for the whole process. `--max-memory 2G` or `TLOG_MAX_MEMORY` sets it, `0` for none.

Before reading, tlog estimates what the log will take, and while reading it looks at what it really takes. Past the
limit the browser asks (read anyway, only the last 24 hours or 7 days, or quit), a command at a terminal asks
`Read anyway? [y/N]`, and a command without a terminal (cron) reads nothing and ends with exit status 1. The
remedies: read less (`-f since:24h`), or raise the limit.

How the estimate is made, what is asked when, and what the memory goes to:
[docs/cache-and-memory.md](docs/cache-and-memory.md#memory).


## Log formats

Each line is read on its own, so one run can mix both formats.

**Traefik**, with `accessLog.format: json`. tlog reads:

- `StartUTC` (the request's start), `ClientHost`, `RequestHost`, `RequestMethod`, `RequestPath`, `DownstreamStatus`,
  `Duration` and `DownstreamContentSize`;
- `RouterName`, which is missing when no route matched. A `@file` at its end is left out;
- the headers `User-Agent` and `Referer`, as `request_User-Agent` and `request_Referer`. Traefik drops headers
  unless you tell it to keep them: set `accessLog.fields.headers.names` to `keep` for these two.

**nginx**, with a `log_format ... escape=json` that has these fields. nginx's standard `access.log` is text, not
JSON, so it isn't read; without a file named, tlog looks for `/var/log/nginx/combined.json` (see
[Which log is read](#which-log-is-read)).

- `time` (`$time_iso8601`), `srcip`, `host`, `method`, `uri` and `args`, `status`, `bytes`, `request_time`, `referer`
  and `user_agent`. Numbers may be strings or numbers;
- the details also show `xff`, `proxy_srcip` and `limit_req_status`, when the line has them.

nginx has no routes. So a log with only nginx lines has no Route column and nothing about "no route". Its time is
when the request ended, not when it started.

## Good to know

**Lines that are skipped.** These are skipped and counted, and the count is shown:

- a line that isn't a JSON request, such as those from before the log was switched to JSON;
- a line longer than 1 MiB;
- a line with a time before 1970 or after 2261.

A rotated file that is gone by the time it is read, or a gzipped one that is cut short (logrotate at work), is named
at the bottom, and the rest is shown.

**Text from the log can't steer your terminal.** Everything that isn't a visible character or a space is shown
escaped: control characters, and also the characters that turn the writing direction around or have no width, so a
path can't be shown as something else. That goes for the lists, the details, the raw JSON and what the commands
print.

How much memory and time tlog takes for a log of millions of requests, and its limits: see
[Memory and speed](docs/cache-and-memory.md#memory-and-speed).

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

## License

MIT, see [LICENSE](LICENSE). Report a vulnerability privately, see [SECURITY.md](SECURITY.md).

tlog comes without a country or ASN database. The one you give it has its own licence: for DB-IP's Lite databases that is
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), with the credit "IP Geolocation by
[DB-IP](https://db-ip.com)".
