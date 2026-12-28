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

The country and the ASN database, each:

- It is this month's file from DB-IP, or last month's when this month's isn't out yet.
- It is replaced only when the download passes `gzip -t`, is at most 256 MiB, and the installed tlog can read it.
  It is unpacked no further than that, so a bad download can't fill the disk. A tlog from before `--asn` can't
  check an ASN database: then it isn't installed, and the script says to install a newer tlog first.
- Its folder is made readable for everyone when the script makes it; a folder that is there already keeps its mode.
- The month that is installed is kept next to it, in `country.mmdb.month` (`asn.mmdb.month`). When that month is
  still the newest, nothing is replaced. So a monthly cron job is cheap. Keep the script on the server for it, for
  example:

```
17 4 2 * * root sh /usr/local/sbin/install-tlog.sh --countries-only --asn-only
```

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

`tlog [OPTIONS] [FILE...]` opens the browser. The top bar says what was read and how much memory tlog takes of what
it may (`245 MB of 512 MB`, yellow above 80 %; see [Memory](#memory)). The line below it is the filter: `none`
without one, and in bold with one, since everything below is only what it lets through. Then the tabs, each with
the key that shows it. The bottom two lines are the counts of what the filter shows and the keys. `?` shows the
help: every key, what the colours mean, and the kinds of findings.

### Tabs

| Tab | Key | What it shows |
| --- | --- | --- |
| **Requests** | (start) | The requests in the filter, newest first, a line each. |
| **Summary** | `s` | Requests over time, by status, and the top hosts, clients, paths with 4xx, and agents. |
| **Group by** | `g` | The requests counted per client, network, country, provider, host, path, route, agent or status. |
| **Patterns** | `p` | What stands out: scanners, scrapers, bursts and more. See [Patterns](#patterns). |

**Requests.** The columns are the time, the client, its country (with a country database, when the window is wide
enough), the status, the method, host and path, the route, the duration in ms and the agent. The status has the
colour of its class, the path of a 5xx is red, and a duration is yellow from 250 ms and red from a second. What is
the same on most rows is faint, so that the rest is found sooner: the date, `GET` and `HEAD`, and the `Mozilla/5.0`
that most agents start with. A request that matched no route is faint and slanted, and your own addresses
(`--home`) are faint. See [Colours](#colours).

**Details.** Enter on a request opens all its fields, read from its line in the file, with the client's country
and provider when there are databases for them. For Traefik: the protocol, how
long the app took and how long Traefik did, whether the status came from the app or from Traefik (a middleware, or
no answer from the app), the service it went to, the sizes, TLS, the entry point and the referrer. For nginx: the
forwarded address, the proxy, the rate-limit status and the size.

**Summary.** The requests in the filter over time, and five lists: status, host, client, path with most 4xx,
and agent. With a country database there is a sixth, country. A client with at least 20 requests, of which 90 % or
more got a 4xx or matched no route, is marked `⚑ scanner?`.

![The Summary tab](docs/screenshot-summary.svg)

Under the requests over time are a line for the 4xx and one for the 5xx, and under those the days or the hours.
The number before each line is the most it has in one bar. The two error lines show *when* something was wrong,
not how much: a bar is as high as that time is above what is usual for the line (its median), up to the line's
peak. Nearly every hour of a site has some 4xx, and bars for the numbers themselves would fill the line and hide
the hour that matters. So an hour with the usual number has the lowest bar, one without errors has none, and a
handful of errors, or little difference between the hours, stays low. `usually 7` after the line is that median.

In a window of 100 columns or more, the hosts have the share of their requests that got a 4xx and a 5xx: which
host the errors belong to. From 150 columns they also have a bar of their mix of classes, and the statuses a bar of
their share.

**Group by.** One row per value, with the requests, the statuses, how many hosts, and the first and last time. A
wide window has a bar of the mix of classes too; a narrow one leaves out the first time, and then the hosts. `g`
again goes to the next field: client, network, country, provider, host, path, route, agent, status. Country needs
a country database and provider an ASN database; route is left out for a log without routes.

A network is a /24, or a /48 for IPv6. Grouped by network, `+` makes the networks wider and `-` narrower: a /20, a
/16, a /12 and a /8, and for IPv6 a /40 and a /32, which is where it stays. A provider's range is mostly a /16 or
wider, so this shows what comes from one provider. The width is in the title and above the column, and Enter
filters on the network as wide as it is shown (`client:203.0.0.0/16`). `=` is `+` without Shift.

### Keys

Everywhere, except while you type a filter:

| Key | What it does |
| --- | --- |
| `f` or `/` | Edit the filter, with the list of what can be filtered on under it: see [Editing the filter](#editing-the-filter). |
| `x` | Clear the filter and the time range: back to all the requests. |
| `4`, `5` | Switch `status:4xx`, `status:5xx` on and off in the filter. |
| `n` | Switch `route:none` on and off (not for a log without routes). |
| `t` | Next time range: all days, last 24 h, last hour, today, last 7 days. |
| `s` | The Summary tab; `s` again goes back to Requests. |
| `g` | The Group by tab; `g` again goes to the next field. |
| `+`, `-` | Grouped by network: wider networks, and narrower. |
| `p` | The Patterns tab; `p` again goes back to Requests. |
| `F` | Follow the log, like `tail -f`; `F` again stops. |
| `r` | Read the files again. |
| `?` | The help: every key, the colours and the kinds of findings. ↑ ↓ scroll; `?`, Esc, Enter or `q` closes it. |
| Esc | In Summary, Group by and Patterns: back to Requests. |
| `q`, Ctrl+C | Quit. |

The keys of the tabs are in the tabs line, beside their names. The keys line at the bottom shows what fits in the
window: in a narrow one the keys that are needed least are left out, and it ends with how many, as in
`? Help, 4 more keys`. They still work, and the help lists them.

In the lists:

| Key | What it does |
| --- | --- |
| ↑ ↓ (or `k` `j`) | Move a row. |
| Page up, Page down (Space is Page down too) | Move a page. |
| Home, End | The first and the last row. In Requests: the newest and the oldest. |
| Enter | Requests: open the details. Summary and Group by: add the row to the filter and show its requests. Patterns: show the requests behind the finding. |
| Tab, → (or `l`) | Summary: the next list. Shift+Tab, ← (or `h`): the one before. |

In the details of a request:

| Key | What it does |
| --- | --- |
| `c`, `h`, `p` | Add its client, host or path to the filter. |
| `r` | Show the raw JSON line, and back. |
| ↑ ↓ | Scroll. |
| Esc, Enter or `q` | Back to the list. |

The mouse works too: the wheel scrolls, a click on a row moves the cursor there, and a double click is Enter. A
click on a tab's name opens that tab, and a click on the filter line edits the filter. In the filter's list, a click
chooses a line and a double click opens or adds it.

### Colours

A colour has one meaning, on every tab, and is never the only sign: the status, the name of the kind or a number
says the same.

| Colour | What it means |
| --- | --- |
| Green | 2xx. |
| Blue | 3xx, and in Patterns a crawler that names itself. |
| Yellow | 4xx, a duration from 250 ms, memory above 80 % of its limit, and in Patterns what is odd. |
| Red, and bold | 5xx and the path of one, a duration from a second, a filter word that can't be used, `⚑ scanner?`, and in Patterns what attacks or breaks. |
| Faint | What is the same on most rows, and your own addresses. |
| Faint and slanted | A request that matched no route. |

The row with the cursor keeps its colours, reversed like the rest of the row.

A bar of the mix of classes has a character for each as well, the heavier the worse: `░` 2xx, `▒` 3xx, `▓` 4xx and
`█` 5xx. A class that is there has a cell at least, so one 5xx among a thousand requests is still seen.

![The help, at what the colours and marks mean](docs/screenshot-help.svg)

tlog fits itself to the terminal:

- The colours are the terminal's own first eight, which its theme has chosen for its background.
- On a light background, in a terminal with 256 colours or more, tlog uses darker ones: the yellow and the green
  of most themes are too pale to read there. It asks the terminal for its background when it starts; a terminal
  that doesn't answer is taken to be dark.
- In a terminal with 16 colours it keeps the terminal's own on any background.
- Without colour, with `NO_COLOR` set or `TERM=dumb`, everything is still there: bold, faint and reverse stay,
  5xx is bold, and the bars have their own characters.

While tlog reads the log or looks for patterns, a terminal that has a progress bar of its own (in its tab, its
title bar or the dock) shows how far it is.

### Following and reading again

**Follow** (`F`) reads the new lines every second and puts those that match the filter on top.

- At the top of the list, the newest come into view. Further down, the cursor stays on the request it was on.
- The summary, the groups and the patterns are made again at most every 5 seconds.
- When the log is rotated, tlog reads everything again.
- Gzipped files and standard input can't be followed.
- What follow reads isn't put in the cache: the next time tlog starts, it reads what was added since the cache was
  written.

**Reload** (`r`) reads the files again, for the times in the filter; what didn't change since comes from [the
cache](#the-cache). While they are read the list is empty: the log
that was shown is let go of first, so that the two don't have to fit in memory together. Standard input can't be read
again.

While a large log is read, the top bar shows a bar with how far it is. So does looking for patterns when that
takes more than a moment, in the top bar and in the Patterns tab, with what it is looking at.

## The filter

A filter is a row of words. A request is shown when **all** words match it.

| Word | Matches | Examples |
| --- | --- | --- |
| `status:` | The status sent to the visitor: one, a class, a range, or several with commas. | `status:404` `status:4xx` `status:400-403` `status:4xx,5xx` |
| `host:` | The host, with wildcards, ignoring case. | `host:shop.*` |
| `path:` | The path, with wildcards. Case matters. | `path:/wp-*` `path:/.env` |
| `method:` | The method, ignoring case. | `method:POST` |
| `route:` | The router's name, with wildcards; `none` for requests that matched no route. | `route:shop-1` `route:none` |
| `client:` | An address, a network, or `home` for your own addresses (`--home`) and the private ones. An IPv4 address written as IPv6 is the IPv4 address, in the filter, in `--home` and in the log: `client:::ffff:203.0.113.7` is `client:203.0.113.7`, `::ffff:203.0.113.0/120` is `203.0.113.0/24`. A server that listens on IPv6 for IPv4 too logs such clients as `::ffff:203.0.113.7`: tlog shows, counts and groups them as `203.0.113.7`, one client with those that were logged as IPv4; only the raw line (`r`) has what was logged. | `client:203.0.113.7` `client:203.0.113.0/24` `client:home` |
| `country:` | The client's country, one or several; `none` for an address without one. Needs a [country database](#countries). | `country:NL` `country:NL,DE` `country:none` |
| `asn:` | The client's provider: its AS number, with or without `AS`, or its organisation with wildcards, ignoring case; `none` for an address without one. Needs an [ASN database](#providers). | `asn:64496` `asn:AS64496,AS64497` `asn:"*example*"` `asn:none` |
| `ua:` | Text in the user agent, ignoring case; `~` for a regular expression. | `ua:bot` `ua:~^python` |
| `ref:` | Text in the referrer, ignoring case. | `ref:search` |
| `slow:` | Requests that took at least this long. | `slow:1s` `slow:250ms` |
| `since:` `until:` | A time range. | `since:2h` `since:today` `until:2026-12-22T14:00` |
| any other word | Text in the host, path, client or agent, ignoring case. | `example` |
| `kind:` | Not about requests: chooses findings in [Patterns](#choosing-kinds). | `kind:scanner` |

The rules:

- **Not**: a leading `-` turns a word around: `-client:home`, `-status:2xx`. `since:` and `until:` can't be turned
  around; use the other one.
- **Spaces**: a value with spaces goes in quotes: `ua:"Mozilla/5.0 (X11"`.
- **Wildcards** are `*`, `?` and `[a-z]`, as in a shell, and have to match the whole value: `path:/wp-*`, not
  `path:wp`.
- **Times** for `since:` and `until:`: a time ago (`30m`, `2h`, `7d`), `today`, `yesterday`, a date (`2026-12-22`),
  or a date and time (`2026-12-22T14:00`), in local time.
- On the command line, put the filter in quotes: `tlog -f 'status:4xx host:shop.*'`. Several `-f` are joined.

Some filters to start from:

```sh
tlog -f 'status:5xx since:2h'                 # what failed in the last two hours
tlog -f 'route:none -client:home'             # requests for names this server doesn't serve
tlog -f 'path:/wp-* status:4xx'               # probes for WordPress on a site that isn't
tlog -f 'slow:1s host:shop.*'                 # slow answers of one site
tlog -f 'ua:~^(curl|python) -status:2xx'      # scripts that get errors
```

### Editing the filter

`f` or `/` puts the cursor in the filter line, and shows a list of what can be filtered on under it, each with a
few of its values in the requests that are shown now. You can type the words, pick them, or both.

![The filter while it is edited, with the list of fields](docs/screenshot-filter.svg)

**Picking.** ↓ and ↑ choose a field, Enter opens it:

- Status, Host, Path, Client, Country (with a country database), Provider (with an ASN database), Method, Agent,
  Referrer and Route (when the log has routes) list their most common values in what is shown, with how many requests each has. They are counted
  in the background, at most the 200 most common.
- Time has `since:` and `until:` with 1h, 24h, today and 7d; Slow has 1s and 5s; Kind has the kinds of Patterns,
  `small-scans` and `small-bots` (it is about the findings, not the requests).
- Typing narrows the list. What you typed is also in it as a value of your own, marked "as typed": a pattern
  (`shop.*`, `/wp-*`), a network (`203.0.113.0/24`), a list (`4xx,5xx`), a time (`2h`). A value that can't be used
  says why.
- Enter adds the word to the filter and applies it; Ctrl+N adds it turned around (`-host:shop.example.org`). Values
  with spaces are quoted for you. The list of fields comes back for a next word, with the values of what is left.
- Esc goes back from the values to the fields; Backspace does too when nothing is typed.

**Typing.** As before, with some help:

| Key | What it does |
| --- | --- |
| Enter | Apply the filter. A filter that can't be used stays in the line, to put right. |
| Esc | Close the list; once more leaves the filter as it was. ↓ opens the list again. |
| Tab | Complete the word at the cursor: `ho` becomes `host:`, and then `host:sh` becomes `host:shop.example.org`, from the values in what is shown. Tab again gives the next one that fits, Shift+Tab the one before. |
| Alt+← Alt+→ (Option on a Mac; also Ctrl+← Ctrl+→) | To the start of the word, or the end of the next. A word in quotes is one word. |
| Ctrl+W (also Alt+Backspace) | Remove the whole word at the cursor. |
| Ctrl+U, Ctrl+K | Remove what is before, or after, the cursor. |
| Ctrl+A, Ctrl+E (Home, End) | To the start or the end of the line. |

A word that can't be used turns red while you type, with the reason on the line under the filter: before Enter, so
you don't have to try it first.

### The filter decides what is read

Only the requests that the filter asks for are read and kept: the others take no memory. That goes for every word
about the requests, turned around or not, and for `since:`. Not for `kind:`, which is about the findings.

- With `since:24h`, files that were last written more than a day ago aren't opened, and older lines in the others
  are passed over. That is what makes a look at the last hours of a large log quick and small.
- With `status:5xx` or `-client:home`, every line is still looked at, but only the requests that match are kept. A
  log that doesn't fit in memory whole can so be looked at a part at a time.
- `list`, `summary`, `top` and `patterns` print what they printed before: they only keep less to do it. They also
  pass over what is after `until:`.
- **In the browser**, the log is read with the filter that is there at that moment: the one tlog was started with
  (`-f`), or the one of a later reading. The top bar says so, and counts what was read:
  `1,204 requests in today and 6 days, read with status:5xx` (and `read from 12-22 14:00` for `since:`).
  - A filter that only adds words is answered from what was read.
  - A filter that takes one of those words away or changes it (`x` to clear it, too) reads the log again, with the
    filter as it is then; tlog says `reading again`. The same when `since:` is taken away or moved back.
  - Started without a filter, everything is read, and no filter reads again.
- In the browser, standard input is always read whole: it can't be read again.

## Patterns

The Patterns tab (`p`) and `tlog patterns` look through the requests in the filter for traffic that stands out. Each
finding is a line: a score, the kind, who, when it was last seen, and why, in numbers. With a country database there
is a country column too, and with an ASN database the why ends with the provider (`· AS64496 Example Networks`) of
a client, or of a network whose addresses all have the same one. In a window of 100 columns or more the score is a bar as well, in the colour of the kind:
red for what attacks or breaks, yellow for what is odd, blue for a crawler that names itself. Where a why doesn't
fit its column, the finding with the cursor is in full under the list.

![The Patterns tab](docs/screenshot-patterns.svg)

Some of the lines that `tlog patterns /tmp/demo` prints for the demo log (see [Development](#development)):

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

Who is a client, a network or a wider range of addresses, a host, a method, or the name an agent gives itself. The
columns are as wide as what is printed takes, with two spaces between them; who at most 39 characters, so a longer
one is printed whole and only its own line is pushed along.

### Using it

- **In the tab**, Enter on a finding adds the filter words that show its requests and goes to Requests. For a
  scanner that is `client:203.0.113.7`, for login attempts `client:203.0.113.80 method:POST`, for a bot
  `ua:ExampleBot`. For a burst or a host it also adds the minute or the hour as `since:` and `until:`. `p` again
  shows the findings in what is left. On the one line for many small scanners it adds `kind:small-scans` and
  stays in the tab (see [The kinds](#the-kinds)). `?` opens the help at the kinds.
- **`tlog patterns`** prints the findings, a line each, the most unusual first. It prints nothing when nothing stands
  out, and ends with 0 either way, so it fits in cron. `--min-score 20` leaves out what scores less.
- **Give it a few days**: `-f since:3d`. What is usual for a host is taken from the days in the filter.
- Your home addresses (`--home`) are left out, and so are the private ones (`10.0.0.0/8` and the like, see
  [Options](#options)): an internal server that asks a lot is no burst.
- The tab shows at most 500 findings, the highest scores, and `tlog patterns` prints as many. When there are
  more, both say so: the tab in its title ("500 of 1,234 findings, the highest scores"), the command on standard
  error, so that its output stays a finding a line. `--limit 50` prints at most 50, and `--limit 0` all of them.
  With `--min-score` it is that many of the findings that score enough.

```sh
tlog patterns -f since:3d --min-score 20
```

### Choosing kinds

The filter word `kind:` chooses kinds of findings, in the tab and in `tlog patterns`.

| You write | You get |
| --- | --- |
| `kind:scanner` | The findings of that kind. The name is the one in the Kind column, ignoring case. |
| `kind:login-attempts` or `kind:"login attempts"` | A name with a space: with `-` for the space, or in quotes. The `-` works everywhere, also on the command line. |
| `kind:*crawler` | Wildcards: here the three kinds of crawler. |
| `kind:scanner,scraper` | Either of them. |
| `-kind:script` | All but that kind. |
| `kind:scanner kind:scraper` | Nothing: all words have to match, and a finding has one kind. Use the comma. |
| `kind:small-scans` | The [small scanners](#the-kinds) a line each, where there are so many that they are one line otherwise. |
| `-kind:small-scans` | All but the small scanners: the line for them, or each of them, is left out. |
| `kind:small-bots` | The [small bots](#the-kinds) a line each: other bots with fewer than 100 requests, where there are so many that they are one line otherwise. |
| `-kind:small-bots` | All but the small bots. |

- A kind that doesn't exist is an error that lists the kinds.
- On the command line, write `kind:login-attempts`. A shell takes the double quotes of `-f kind:"login attempts"`
  away, so tlog gets two words; it says so, with the way to write it.
- `small scans` is not a kind but a name for some of the scanners: they are scanners, and `kind:scanner` shows them
  too, as one line when there are many. Only a word that asks for the small scans and not for every scanner (so
  `kind:small-scans`, not `kind:scanner,small-scans` or `kind:s*`) shows them a line each. `small bots` is the
  same for some of the other bots: `kind:small-bots` shows them a line each, `kind:other-bot` in their one line.
- `kind:` doesn't choose requests. The findings are still looked for in all the requests of the rest of the filter.
  Requests, Summary and Group by don't change with it, and say so in the line with the counts.
- The tab says how many findings it shows: "5 of 24 findings, kind:scanner".
- Enter on a finding keeps the word, so `p` comes back to the same kinds.

```sh
tlog patterns -f 'since:3d kind:scanner,login-attempts' --min-score 20
tlog patterns -f 'since:3d -kind:*crawler -kind:script'
```

### The kinds

The weight is what the score starts from; see [The score](#the-score).

| Kind | Weight | When it is a finding |
| --- | --- | --- |
| scanner | 10 | A client with 3 or more requests for attack paths, or with 15 or more different paths of which 90 % weren't there: a 404, a 410 or no route. Or with 1,000 or more requests that weren't there, on 15 or more paths, whatever the share. With an ASN database, a provider whose addresses all over its ranges scan in the same hour. |
| login attempts | 9 | 10 or more POSTs to a login page, of which 70 % failed. |
| overload | 8 | A host with far more requests, 5xx or slow answers in an hour than is usual for it. |
| scan tool | 8 | The agent is that of a program made to scan. |
| scraper | 7 | A client that reads 100 or more different pages at a steady pace, without assets and mostly without a referrer. |
| burst | 6 | A client or network with 60 or more requests in one minute, far above its usual; a network whose addresses have their bursts within minutes of each other, or with 20 or more addresses in one minute; with an ASN database, a provider whose addresses each have a burst in the same hour. A network's bursts within a day are one finding. |
| quiet | 6 | A host that got a tenth or less of what is usual for it in an hour. |
| many agents | 5 | One address with 10 or more different agents in one hour, and on average at most 5 requests with each in it. |
| odd method | 5 | A method that sites rarely use, such as CONNECT, PROPFIND or TRACE. |
| long URLs | 5 | 3 or more URLs of more than 1,024 characters from one client. |
| unknown host | 4 | Requests that matched no route. Who is the name that was asked for most. |
| AI crawler | 4 | An agent that names itself as a crawler or fetcher of an AI company. |
| SEO crawler | 3 | An agent that names itself as a crawler of an SEO service. |
| script | 3 | The agent of a library or a command-line tool. Honest scripts use those too. |
| no agent | 3 | Requests without a user agent. |
| address as host | 3 | 10 or more requests to an address in place of a site's name. |
| search crawler | 2 | An agent that names itself as a search engine's crawler. |
| other bot | 2 | Any other agent that calls itself a bot, a crawler or a spider, or has a URL in it. |
| link preview | 2 | An agent that names itself as what a chat app or a social network fetches a shared link with, to show a preview of it. |
| monitor | 1 | An agent that names itself as an uptime monitoring service. |
| old browser | 2 | The agent of a browser that has been out of use for years. |
| refused | 2 | One finding for all addresses that aren't scanners and had 15 or more requests refused (403, 429 or 444), more than half of theirs. |

The details per kind:

- **scanner.** Attack paths are paths nobody asks for by accident: `/.env`, `/.git/`, `../`, `${jndi:`,
  `union select` and the like. Paths of software that a site may or may not run (`wp-login.php`, `/wp-admin`,
  `/phpmyadmin`, `/cgi-bin/`, `/server-status`) are probe paths. They only count when the answer was a 4xx or
  there was no route, and not:
  - on a host that answered paths of the same software with a 2xx. That host has it, and a 404 for a plugin that
    was removed is no attack. Except on a host that seems to answer everything with a 2xx: 4 or more requests for
    attack paths of which half or more got a 2xx, or a 2xx for the paths of 5 or more programs;
  - when the client names itself as a crawler or a bot: crawlers follow old links. Its attack paths still count;
  - for `/autodiscover/autodiscover.xml`, which mail clients ask for all day.

  401 and 407 (log in first), 408 and 499 (the client went away) and 429 (slow down) never say that a path isn't
  there. So a site that is WordPress isn't full of scanners. `../` and `..\` only count as a whole segment (after
  the start, `/`, `\`, `=`, `?` or `&`, and before `/`, `\`, `?`, `&` or the end): a shop that cuts a long product
  name short, as in `/Some-Name-20../`, has no attack paths. The encoded forms, such as `..%2f` and `%2e%2e`,
  always count. Many different paths that aren't there are only those
  with a 404, a 410 or no route: a 403, a 429 or nginx's 444 says that the request was refused, not that the path
  is missing.
- **Thousands of 404s.** A scanner that also asks for pages that are there can have thousands of requests that
  weren't there, on hundreds of paths, and stay under the 90 %. So 1,000 or more of them (a 404, a 410 or no
  route) on 15 or more different paths that weren't there make a scanner too, whatever their share. Its why says
  so: `7,012 not there on 281 paths, 80 % of its requests`. The 15 paths are so that one missing asset, asked for
  with every page, isn't one. Refused requests (403, 429, 444) don't count, as for the share: a crawler that was
  slowed down gets thousands of 429s for pages that are there.
- **A scanner's why** counts the attack paths that counted: attack paths, and probe paths that missed and count as
  above. It ends with how long its visit took (`in 11 s`), or, when it came over a day or more, on how many days
  of the clock it was seen (`on 3 days`): two visits a week apart aren't one of a week.
- **small scans.** A server on the internet gets thousands of small scanners, and each would be a line of its own
  that hides those that matter. A scanner that scores by less than 100 (its misses plus three for each attack
  path: a score of 30 at most) and got no 2xx for an attack path is a small one. When there are 10 or more, they
  are one scanner line: `2,380 addresses  small scans, nothing answered with a 2xx: 2,104 scanners, 31,977
  requests`. It scores as the largest of them. No filter can name thousands of addresses, so Enter on it adds
  `kind:small-scans` and stays in Patterns: that lists the small scanners a line each, with the same scores, and
  Enter on one of those shows its requests as for any scanner. `tlog patterns -f kind:small-scans` prints them so.
  `-kind:small-scans` leaves them out. A filter such as `status:4xx` or `path:/.env` finds their requests among the
  others.
- **small bots.** A busy server gets a long tail of hundreds of other bots, each with a few to a few hundred
  requests: on one server they were most of the findings, each a line that says next to nothing. An other bot with
  fewer than 100 requests (a score under 6) is a small one, and when there are 10 or more they are one other bot
  line: `1,180 bots  small bots, under 100 requests each: 1,180 bots, 23,412 requests from 1,377 addresses`. It
  scores as the largest of them. As for the small scans, Enter on it adds `kind:small-bots` and stays in Patterns,
  which lists them a line each; `-kind:small-bots` leaves them out. Link previews, monitors and the known crawlers
  are kinds of their own and never small bots.
- **refused.** Rate limits (429) and blocks (403, 444) make a crawler look like a scanner: nearly all its requests
  get a 4xx. A client that isn't a scanner, with 15 or more requests refused that are more than half of its
  requests, is counted in one refused finding: how many addresses, their requests, and the refused ones by status.
  Its weight is low, as refusing them is what was asked for. Enter shows all refused requests
  (`status:403,429,444`). Attack paths count for a scanner whatever the answer, a 403 too; probe paths that were
  refused don't, for a client that is refused more than half of its requests.
- **login attempts.** Login pages are paths such as `/login`, `/wp-login.php`, `/xmlrpc.php` and `/api/auth`. A POST
  failed when it got a 401, 403 or 429, or a 200 after which the client asked for nothing else: a login that works
  is followed by the next page.
- **overload.** One of three, in one hour:
  - 300 or more requests, and 5 times what is usual;
  - 20 or more 5xx answers, that are 5 % of the hour's requests, and 5 times the usual share;
  - the same for slow answers (a second or more).

  A host has one overload finding: the hour with the highest score.
- **quiet.** An hour with a tenth or less of the usual, on a host that usually has 50 or more requests in it. It may
  have been down. The last quiet hour is the finding, with how many hours it had been quiet.
- **scraper.** All of these:
  - 100 or more different pages;
  - assets next to them for at most 5 % of the pages, and a referrer on at most 20 %;
  - for 5 minutes or more. Breaks of over 10 minutes don't count;
  - at a steady pace: the spread of the time between two pages (its standard deviation) is no more than twice its
    average. A loop with a fixed pause is far under its average, one with a random pause about at it, and a person
    reads in fits and starts. On busy servers the clients between once and twice their average were scrapers as
    well.

  A client that names itself as a crawler isn't listed again as a scraper: it has its own line.
- **burst.** 60 or more requests in one minute, and 10 times the client's average in its other minutes; it needs 5
  other minutes. A client that is only there for a moment is compared with the others: 20 times the busiest minute
  of the client in the middle, when there are 20 clients with 10 requests or more. When one agent that is
  recognised (a crawler, a link preview, a monitor, a script or a tool, by the name its own line has) made 80 % or
  more of a burst's requests, the why ends with it: `40 addresses in 1 min, with 900 requests, … ·
  facebookexternalhit`. So also for a network's bursts, those of a day and a provider's. A browser's agent isn't
  named: anyone can send it, and it says nothing.
- **many agents.** An agent that's made up anew for each request comes by the tens in seconds to minutes; the
  address of a proxy, a link preview fetcher or a carrier's NAT has as many over days. So the agents are counted
  per hour: in the hour with the most of them (from any minute on, not a clock hour), with the requests of that
  hour. A client that was there for less than an hour says how long (`90 different agents in 141 requests, in 11
  min`); one that was there longer says that it's its busiest hour (`… in its busiest hour (11 min), of 2,090
  requests in 22 h`), and Enter shows that hour, with `since:` and `until:`.
- **crawlers and bots.** Counted per name, over all their addresses. The known names are in a list; see below.
- **link previews.** What a chat app or a social network fetches when someone shares a link, to show its title and
  picture: `facebookexternalhit`, `Twitterbot`, `LinkedInBot`, `Slackbot`, `Discordbot`, `TelegramBot`,
  `WhatsApp`, `SkypeUriPreview`, `redditbot`. Harmless, and worth seeing: a link that is shared widely brings them
  by the tens of addresses in a minute, which can be a burst too. Weight 2, as the other bots they were before.
- **monitors.** Services that check that a site answers: `UptimeRobot`, `Pingdom`, `StatusCake`, `Site24x7`,
  `GoogleStackdriverMonitoring-UptimeChecks`, `NewRelicPinger`, `Uptime-Kuma`, `HetrixTools`, `Freshping`. Mostly
  one that the site's owner set up, asking for the same few paths all day: the lowest weight, 1.

**Networks.** When 3 or more addresses of one network (a /24, or a /48 for IPv6) each scan or try logins, the
network is the finding, with their numbers added up. When each of them asks for attack paths, 2 are enough:
visitors don't ask for those, and two neighbours with tens of attack paths each are one scanner. The same goes for
scrapers, when each address reads 20 pages or more that way. Bursts of a network are one finding in three ways:

- 3 or more of its addresses each have a burst, each one at most 10 minutes after the one before: a campaign
  spread over the addresses of a /24 has them all within minutes, and was a line for each address.
  `203.0.113.0/24  40 addresses: 288–914 requests in 1 min each, 22,739 in all, within 5 min`. Enter shows those
  minutes. A gap and not a window, so that a campaign that goes from address to address for longer is still one.
- 3 or more addresses are in the network's busiest minute and none of them is a burst alone: the network's minute
  is judged as a client's is. Compared with the others, each of its addresses needs 5 times the busiest minute of
  the client in the middle.
- 20 or more of its addresses in one minute, and 10 times the addresses it usually has in a minute: rotating
  proxies send a request each from tens of addresses of one /24 in the same minute, which no count of requests
  shows. A network that's only there for a moment is compared with the others: 20 times the most addresses in a
  minute of the network in the middle, when there are 20 networks with 10 requests or more.

A network's bursts within a day are one finding too, where they aren't one already: those of single addresses, of
the network, and for a wider range with a burst those of the networks and addresses in it, each at most 12 hours
after the one before and within a day of the first. A /24 with a burst of three addresses and four bursts of single
addresses hours apart in one night is one line: `203.0.113.0/24  5 bursts between 23:02 and 05:58, 2,600 requests
in their minutes, the biggest 1,200`. Twelve hours keep the bursts of one night together, and those of the next
night, seventeen hours later, apart. It scores by its biggest burst, as a network does, not by them all: a network
that is busy all day doesn't outrank a real burst. Enter shows the network from the first burst to the end of the
last, with its other requests of that time too.

**Wider ranges.** A scanner with addresses all over a provider's range has one or two in each /24, and none of
them does enough to be a finding. So scanners, login attempts and scrapers are looked for a step wider too: in a
/20 and a /16, and for IPv6 in a /40 and a /32. A wider range is the finding when:

- 4 or more of its addresses each do some of it, in at least two of the networks a step narrower. With one, that
  one says it more exactly. Three are easily found in a provider's range by chance.
- They started together. A job spread over addresses starts them within minutes of each other, and unrelated
  scanners in a provider's range come and go over days. In the order of their first request, a gap of more than
  15 minutes from the one before splits them, and the largest group that's left is the range's. The others can be
  in a narrower network, or be findings by themselves.
- The range is theirs. At least two in three of the addresses seen in it are doing it, and at least half of its
  requests are theirs. A range that visitors come from too is never named: Enter filters on the range, and it may
  end up blocked. Two in three leaves room for a neighbour that does something else. Half of the requests is
  because a visitor asks for many more pages than a scanner needs: where the others ask for more, it isn't theirs.
- None of your home addresses is in it.

The widest range for which that holds is the finding, and the narrower networks and single addresses in it aren't
findings beside it. It says how many networks and addresses it covers: `198.18.0.0/16: 6 networks, 6 addresses`. It
scores as a network does. It is never wider than a /16 or a /32. Addresses with a burst each can be a wider range
too, where they had their bursts together (with at most 10 minutes from one to the next, not when they started);
a network's busiest minute and a minute with many addresses stay a /24's: what the rest of a wider range did in that
minute isn't kept.

**Providers' campaigns.** With an [ASN database](#providers), a campaign spread over a provider's ranges is found
too: its addresses are in so many networks, one or two in each, that no network or wider range of them is theirs
(the provider's visitors are in them as well), and each address is a small scanner or a burst of its own. So the
findings about single addresses of one provider that are each a scanner (without a 2xx for an attack path) or each
a burst, and that aren't in a network's finding already, are one finding when:

- 10 or more of them start within an hour of the first: a large provider has a few unrelated scanners in any
  hour, and 10 is where small scanners are one line too. A window and not a gap to begin with, as a provider with
  scanners all day would otherwise chain them into one.
- Once begun, it goes on as long as the next address that is in such an hour starts at most an hour after the one
  before: a campaign of three hours is one line (`within 2 h 55 min`), not one for each hour. Addresses in between
  that are in no such hour, a large provider's unrelated scanners, aren't in it.
- That's 5 times the provider's usual: the median of its scanners (or bursts) per hour in the other hours of what
  is looked at, and at least 1. A provider with ten unrelated scanners in many of its hours has no campaign. The
  median, as for an overload, so that a campaign doesn't raise its own usual: after an evening campaign, a
  provider with none in most of its hours still has a usual of 1, and its ten in a morning hour are a campaign
  too.

Who is the provider, and the why says how many addresses in how many networks, with what each did:
`AS64496 Example Cloud  121 addresses in 121 networks: scanners, 3–7 attack paths each, none answered with a 2xx,
824 requests, within 59 min`. It scores as a network does, by what all of them did. Enter filters on the provider
and the time: `asn:AS64496 since:… until:…`, which has the provider's other requests of that time too. A provider's
scanners and its bursts are campaigns apart. Without an ASN database there are none. Its small scanners aren't in
`kind:small-scans` any more: they're in its line.

**Pages, assets and data** are told apart by the path:

- An asset has the extension of a style sheet, a script, a picture, a font or a video, or is in a folder such as
  `/static/` or `/assets/`.
- Data is what programs ask for: a folder such as `/api/` or `/v1/`, a `.json`, `.xml` or `.txt`, or a segment
  of the path that is `graphql`, `feed` or `feeds`, `health` (also `healthz`, `healthcheck`), `metrics` or `ping`,
  as a whole, with or without an extension: `/blog/feed/` and `/feed.php` are data, `/feedback`, `/healthy-recipes`
  and `/pinguin` are pages.
- A page is any other path that was asked for with GET and got a 2xx or 3xx.

So an API client reads no pages, and a site that is only an API has no scrapers.

**What is usual for a host in an hour:**

1. The median of that hour on the other days in the filter, when there are two or more of them.
2. With fewer: the host's median hour, when six or more whole hours are there. The finding then says "its median
   hour". Quiet hours aren't looked for this way, as every night would be one.
3. With less than that, nothing is said about the host.

The first and the last hour of what is in the filter aren't whole, and aren't used as usual. So `since:2h` leaves no
overload to find, and `since:3d` does. Hours are those of the clock in UTC, shown in local time.

### The score

The score is the weight of the kind, times one more than the base-10 logarithm of how much there is of it. So ten
times as much adds the weight once more. A network scores a fifth more, and so does a provider's campaign. A scanner that got a 2xx for an attack path
scores three times as much, and says so ("1 answered with a 2xx"): it may have got what it was after. Not on a host
that seems to answer everything with a 2xx (see scanner). The score ranks the findings, and means nothing else.

"How much" is: for a scanner its 4xx (but 401, 407, 408, 429 and 499) and no-route requests, plus three for each
request for an attack path or a probe path that counts; the failed logins; the pages of a scraper; the requests in a
burst's minute (for a network or a provider: of all its addresses together; for a network's bursts of a day: those of
its biggest burst) or an overloaded hour (or its 5xx or
slow answers); the requests a quiet host is short of; the
different agents of many agents in their busiest hour; the requests of the others.

### Rules of thumb

These are rules of thumb on what is in the log, and they can be wrong both ways:

- **With `--no-query-string` it sees less.** The queries are gone before Patterns looks: an attack that's only in
  the query (`/?file=../../etc/passwd`, `?q=union select`) isn't an attack path then, and many different searches
  are one page.

- **An agent is what a client says it is.** A request with a crawler's name can come from anyone. tlog doesn't check
  its network or its DNS name: a finding says that it names itself so, not that it is.
- **Many clients behind one address** (an office, a proxy, a load balancer that doesn't pass the client on) add up
  to one client, which can then look like a scanner or have many agents.
- **A scanner that asks for two paths** from one address stays under the thresholds, and so does one that spreads
  over a range that visitors come from too. A filter on the path (`path:/.env`) or Group by network, made wider
  with `+`, finds those.
- **A site that answers every path with a 200** hides the probes for software it doesn't have. One that answers a
  wrong password with a 302 hides failed logins.
- **A scraper that behaves like a person** isn't found: one that takes its time between pages, loads the assets, or
  sends a referrer. A person who pages steadily through a site whose assets are on another server can look like one.
- **A burst** can be a page with many assets, a download manager or a monitoring check. **An overload** can be a
  newsletter. They say that it was busy, not that it was meant badly.
- **What is usual comes from what is in the filter**, which is also all that is read (see
  [The filter decides what is read](#the-filter-decides-what-is-read)): with `host:shop.example.org` the other
  hosts aren't compared with, and with `status:5xx` an hour's usual is its usual number of 5xx answers. A week
  that was all busy has no overload in it, and a host that is new has nothing to compare with. A host that is quiet
  up to the end of the log is only seen while other hosts still get requests.

The lists are in `internal/patterns`: `agents.go` for the agents and `paths.go` for the paths, a line each. The
thresholds are constants in `patterns.go`, `rates.go`, `burstdays.go` and `campaigns.go`.

### Measuring the thresholds

Whether a threshold fits is best seen on a real log, which shouldn't leave the server it's on. Two options of
`tlog patterns` help with that:

- **`--measure`** prints, in place of the findings, counts and ranges only: no address, network, host, path,
  agent, country or provider, not even the most of one. So what it prints can be shared, to talk about the
  thresholds. For each threshold it gives how the value that the rule measures spreads around it (per address,
  and per network for addresses that act together, or per host hour), with the threshold's range marked, and how
  many findings the rule gives as it is, a step looser and a step stricter. A step is 1 for small whole numbers,
  and half or twice as much for the others; a share goes halfway to 1 where twice would be more. At the end it
  counts the findings as `tlog patterns` prints them by kind, by how many UTC dates their requests are on, and how
  many a bonus for the days would move into and out of the top 20 and the top 100: 10 % more for each date after
  the first, at most 1.5 times the score (P5). The bonus is only measured; the scores don't have it.
- **`--near`** prints what is just under a threshold: the findings that a threshold one step looser would give,
  in the usual format, each with the threshold it's near at the start of its why (`near ScanAttacks 2, now 3:`).
  Look at them where the log is, and judge whether they're attacks or harmless: `-f client:…` shows a near one's
  requests. **It has addresses, hosts and paths in it: it's for looking at on the server, not for sharing.**

Both look at the requests in the filter, as `tlog patterns` does: `-f`, `since:`, the cache and the memory limit
work the same, and `kind:` chooses the kinds that `--measure` counts the days of and that `--near` prints.
`--measure` takes a few times as long as `tlog patterns`, as each rule is judged again for each step.

```sh
sudo tlog patterns --measure -f since:7d > measure.txt   # counts only: safe to share
sudo tlog patterns --near -f since:7d | less -S         # addresses: look at it here
```

Part of what `--measure` prints for the demo log:

```
ScanAttacks = 3, at least
  scanner: requests for attack paths (and probe paths that count), of each who may scan
  value  addresses  networks
  0              2         1
  1              0         0
  2              0         0
  3              0         0  ← the threshold
  4              0         0
  5–6            0         0
  7–30           1         2
  >30            0         0
  scanners: 3 at 2, 3 at 3 (now), 3 at 4

QuietShare = 0.1, at most
  quiet: requests in an hour over the usual, of the hours with QuietUsual or more usually
  value       host hours
  ≤0.01                0
  0.01–0.025           0
  0.025–0.05           0
  0.05–0.1             1  ← the threshold
  0.1–0.2              2
  0.2–0.4              4
  >0.4               202
  findings: 2 at 0.2, 1 at 0.1 (now), 0 at 0.05
```

A range such as `5–6` has its lower end in it for a threshold of at least, and its upper end for one of at most.
Each threshold counts the findings of its kind, the small scanners and the small bots a line each; the refused ones
count the addresses in the refused finding, `Together` and `TogetherAttacks` the findings about networks,
`ProviderTogether`, `ProviderWindow` and `ProviderFactor` the findings about providers' campaigns, `BurstDayGap` the
burst findings, `SmallScan` and `SmallScans` the scanner lines as they're printed, and `SmallBot` the other bot lines.
The day counts take the days of a finding's clients (or agent, method or host), also their requests that aren't part
of the finding.

## Countries

With a country database tlog knows the country of each client. You get:

- a `CC` column in Requests (when the window is wide enough) and in Patterns, and the country in the details;
- the top countries in the summary;
- **Group by** country and `tlog top country`;
- the filter word `country:`.

```sh
tlog --geoip /var/lib/tlog/country.mmdb          # name the database
tlog top country -f 'status:4xx since:24h'
tlog -f 'country:NL,DE'                          # from one of these countries
tlog -f '-country:NL path:/wp-*'                 # not from this one
tlog -f country:none                             # addresses without a country: private ones, and unknown ones
```

**Which database is used**, the first of:

1. `--geoip FILE`;
2. `TLOG_GEOIP`, when it isn't empty;
3. `/var/lib/tlog/country.mmdb`, when it is there.

Without a database everything else works as it does, and `country:` and `top country` say how to give one. The codes
are ISO 3166's two letters, in capitals or not.

**Getting one.** The database is a file in MMDB format with `country.iso_code` for an address. The free
[IP to Country Lite](https://db-ip.com/db/download/ip-to-country-lite) database of [DB-IP](https://db-ip.com) is
one, with a new file each month.

- **tlog never downloads it.** It only reads the file. Getting it there, and a newer one each month, is yours to
  arrange.
- `install-tlog.sh --countries` does it for you; see [Installing](#installing).
- By hand: download this month's MMDB file from that page, `gunzip` it, and put it at `/var/lib/tlog/country.mmdb`
  (or anywhere, with `--geoip`), readable by who runs tlog.
- A database that was built more than 60 days ago is used, with a line that says how old it is.

**The credit.** IP Geolocation by [DB-IP](https://db-ip.com): their Lite databases are licensed under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), which asks for that credit where their data is shown. tlog
shows it at the bottom of the browser, and under what `summary`, `top country` and `patterns` print, when the
database says it is theirs. Another database is named there as it names itself.

**Read with care.** The file comes from elsewhere and tlog is often run as root:

- Only a regular file of at most 256 MiB is read. Never through a link (the file itself; the folders above it are
  yours to keep safe), and never a pipe or a device.
- Every place and size in the file is checked against the file. A damaged or made-up database gives an error, or
  wrong or no countries, and nothing else.

Each different client is looked up once, when the log is read. With DB-IP's database (8 MB) tlog used 17 MB more
memory for a million requests, and no more time that shows.

## Providers

With an ASN database tlog knows the provider of each client: the autonomous system (AS) its address is in, by its
number and the organisation that runs it, as `AS64496 Example Networks`. You get:

- the provider in the details of a request;
- the provider after the why of a finding in Patterns, of a client or of a network whose addresses share it;
- a provider's campaign in Patterns: its addresses all over its ranges that each scan or burst in the same hour, as
  one finding (Providers' campaigns, in [The kinds](#the-kinds));
- **Group by** provider and `tlog top asn`;
- the filter word `asn:`.

An AS number can be written with or without `AS`, in any case: `asn:13335`, `asn:AS13335` and `asn:as13335` are
the same. The examples here use both. tlog itself shows it as `AS13335`.

```sh
tlog --asn /var/lib/tlog/asn.mmdb             # name the database
tlog top asn -f 'status:4xx since:24h'        # which providers the 4xx come from
tlog -f 'asn:64496'                           # from this AS; AS64496 is the same
tlog -f 'asn:"*example*",64497'               # an organisation by a pattern, or another AS
tlog patterns -f '-asn:64496'                 # what stands out, but not from this AS
```

For the demo log (see [Development](#development)) with a small test database, `tlog top asn` prints:

```
requests     2xx    3xx    4xx    5xx  hosts  last         asn
   24789   24366      0    378     45      4  12-28 17:07  AS64496 Example Networks
    9342    9164      0    165     13      5  12-28 17:07  AS64499 Example IPv6 Networks
      98       0      0     98      0      1  12-28 14:10  AS64497
      20       0      0     20      0      1  12-28 13:21  AS64498 Example Hosting
      12       0      0     12      0      1  12-28 13:47  none
IP Geolocation by DB-IP
```

`AS64497` has a number but no organisation in the database; `none` are addresses that aren't in it. In `tlog
patterns` the provider comes after the why:

```
34.8  scanner         198.51.100.0/24   2026-12-28 13:21  5 addresses: 4 paths, 20 × 4xx, 4 attack paths, in 12 min · AS64498 Example Hosting
28.7  login attempts  2001:db8:5::/48   2026-12-28 14:42  9 addresses: 45 POSTs to a login page, 45 failed, in 3 min · AS64499 Example IPv6 Networks
27.9  scanner         203.0.113.7       2026-12-28 12:12  38 paths, 38 × 4xx, 8 attack paths, in 3 min · AS64497
```

To see which sites get requests from one provider, group the hosts with its `asn:`. For a CDN that's the sites
behind it, whose visitors are logged with the CDN's addresses (see [Recipes](#recipes)):

```sh
tlog top host -f 'asn:13335'                  # the sites behind Cloudflare (AS13335)
tlog top host -f 'asn:"*fastly*","*akamai*"'  # other CDNs, by their names in the database
```

- **The word**: a number (`64496` or `AS64496`) is that AS; anything else is a pattern for the organisation's name,
  with wildcards on the whole name and ignoring case, as `host:` is. `none` is an address without one. Commas
  between them for any of them, and `-` in front for all but them. An organisation with a comma in its name takes a
  `?` for it. Enter on a provider in Group by filters on its number.
- **Which database is used**, as for countries: `--asn FILE`; else `TLOG_ASN` when it isn't empty; else
  `/var/lib/tlog/asn.mmdb` when it is there. Without one everything else works, and `asn:` and `top asn` say how to
  give one.
- **Getting one.** An MMDB file with `autonomous_system_number` (and `autonomous_system_organization`) for an
  address, such as the free [IP to ASN Lite](https://db-ip.com/db/download/ip-to-asn-lite) database of
  [DB-IP](https://db-ip.com), with a new file each month. tlog never downloads it. `install-tlog.sh --asn` does it
  for you (see [Installing](#installing)); by hand, as for countries, put it at `/var/lib/tlog/asn.mmdb`.
- **The credit** is shown as for countries: at the bottom of the browser, and under `top asn` and `patterns`.
  With both of DB-IP's databases it is said once.
- **Read with care**, as the country database is: a regular file of at most 256 MiB, never through a link, and every
  place and size in it checked. A name is kept to 100 characters, on one line.
- Each different client is looked up once, when the log is read, and nothing of it is kept in [the
  cache](#the-cache). It takes the database's file in memory, 4 bytes for each different text of the log, and each
  provider's text once.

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
| `--home LIST` | `TLOG_HOME` | Your own addresses and networks, with commas between them. They are `client:home`, greyed out in the browser, and left out of Patterns. The private networks are home addresses too: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, loopback (`127.0.0.0/8`, `::1`) and `fc00::/7`, as a client from one of them is a server of your own or a proxy in front of it. `-private` in the list leaves them out: `--home 198.51.100.200,-private`, or `--home -private` for none at all. Not `100.64.0.0/10`, the shared space of carrier-grade NAT: a provider's customers can come from it; name it when it's a VPN of yours. |
| `--name NAME` | `TLOG_NAME` | The name in the browser's top bar. Without it: the host name. |
| `--geoip FILE` | `TLOG_GEOIP` | A country database. See [Countries](#countries). |
| `--asn FILE` | `TLOG_ASN` | An ASN database. See [Providers](#providers). |
| `--min-score N` | | For `tlog patterns`: only the findings with a score of N or more. |
| `--limit N` | | For `tlog patterns`: at most N findings, the highest scores; 0 for all of them. 500 without it. |
| `--measure` | | For `tlog patterns`: in place of the findings, how the thresholds fit the log, in counts only, to share. See [Measuring the thresholds](#measuring-the-thresholds). |
| `--near` | | For `tlog patterns`: what is just under a threshold, a finding a line, to look at where the log is; not to share. See [Measuring the thresholds](#measuring-the-thresholds). |
| `--max-memory SIZE` | `TLOG_MAX_MEMORY` | How much memory tlog, the whole process, may take before it asks: `512M`, `2G`, `1.5G`, or bytes; `0` for no limit. See [Memory](#memory). |
| `--no-query-string` | `TLOG_NO_QUERY_STRING=1` | Leave the query string (from the first `?`) out of the paths while reading, to save memory on a site where nearly every request has a query of its own. Never on by itself, and only for that: it **hides what scanners send in queries**, so [Patterns](#patterns) sees less (an attack that's only in the query, such as `/?file=../../etc/passwd`, isn't found), and `path:`, the groups and the browser see the paths without their queries. tlog says so on standard error, and in the browser at the start. See [The cache](#the-cache) for how it's cached. |
| `--no-cache` | `TLOG_CACHE=off` | Leave the cache alone: every file is read from the log, and nothing is kept. See [The cache](#the-cache). |
| | `TLOG_CACHE` | The cache's folder, instead of the usual one. |
| | `TLOG_CACHE_SIZE` | The most that the cache takes: `1G` without it, `0` for no limit. |
| `-v`, `--version` | | Print the version. |
| `-h`, `--help` | | Print the short help. |

An option wins over its environment variable. `--` ends the options: what follows are files.

The log is usually root's, so on a server: `sudo tlog`. sudo doesn't pass the environment on, so there the options
are what works.

### What the commands print

**`tlog list`** prints a line per request, oldest first:

```
$ tlog list -f 'route:none since:2h' /tmp/logs
2026-12-24 00:23:50  198.51.100.9    404 GET    192.0.2.10/  -  15ms  Mozilla/5.0 zgrab/0.x
2026-12-24 00:43:26  198.51.100.9    404 GET    192.0.2.10/  -  29ms  Mozilla/5.0 zgrab/0.x
```

**`tlog summary`** prints the timeline, the statuses, and the top 10 hosts, clients, paths with 4xx and agents (and
countries, with a database):

```
$ tlog summary --home 198.51.100.200 -f -client:home /tmp/logs
7762 requests, 2026-12-20 01:00 to 2026-12-24 00:58
per 1 h: ▇▆▆▇▇▆▇█▇▇▇▇█▇▇▅▇▇▆█▇▆▇█▇█▇▇▇▆▆█▇▇▇▇▆▇▇▇▇▇▆▆▆▇▇▇▇▇█▇▆▇▇▆▇▇▆▆▆▇▆▆█▆▇▆▇▇▇▇▅▇█▇▇▇▆▇▇▇▆▇▇█▇▆▆█▇▇▆▆▇▇  (busiest 102)

Status    2xx 5892  3xx 609  4xx 1203  5xx 58  no route 243

Hosts
      2087  shop.example.org
      1981  www.example.org
      ...

Clients
       243  198.51.100.9                             4xx 100 %  scanner?
       218  203.0.113.7                              4xx 100 %  scanner?
       ...
```

**`tlog top FIELD`** counts the requests per `client`, `network`, `country`, `asn`, `host`, `path`, `route`, `agent`
or `status`, and prints the 100 with the most requests:

```
$ tlog top network -f status:4xx /tmp/logs
requests     2xx    3xx    4xx    5xx  hosts  last         network
     453       0      0    453      0      3  12-24 00:43  198.51.100.0/24
     411       0      0    411      0      2  12-24 00:57  203.0.113.0/24
     267       0      0    267      0      4  12-24 00:29  192.0.2.0/24
      72       0      0     72      0      4  12-24 00:35  2001:db8::/48
```

A network can be wider than a /24: `tlog top network/16` counts per /16, and `network/20`, `network/12` and
`network/8` likewise. The IPv6 width goes along (/40 with a /20, /32 with the others), or is named too:
`network/16,40`, with 48, 40 or 32.

```
$ tlog top network/16 -f status:4xx /tmp/logs
requests     2xx    3xx    4xx    5xx  hosts  last         network/16
     453       0      0    453      0      3  12-24 00:43  198.51.0.0/16
     411       0      0    411      0      2  12-24 00:57  203.0.0.0/16
     267       0      0    267      0      4  12-24 00:29  192.0.0.0/16
      72       0      0     72      0      4  12-24 00:35  2001:db8::/32
```

**`tlog patterns`** prints the findings; see [Patterns](#patterns).

Good to know for scripts:

- The output goes to standard output. Notes go to standard error: skipped lines, an old country or ASN database, a
  file that couldn't be read.
- The exit status is 0 when it worked, also when nothing matched; 2 for a wrong option, filter or log to read; 1
  when reading or writing failed.
- While a large log is read, a bar on standard error shows how far it is, and after it how far `tlog patterns` is
  with looking. Only when that is a terminal and it takes longer than a moment. It is cleared before the output
  starts, and never goes into a file or a pipe.

## The cache

tlog keeps what it read of each log file in a cache, so that starting it again on the same files is quick: a file
that didn't change is loaded from there, without reading or parsing its JSON, and of a file that grew only what was
added is read. It's on by default.

**Where it is:**

| tlog runs as | The cache is in |
| --- | --- |
| root | `/var/cache/tlog` |
| another user, on Linux | `$XDG_CACHE_HOME/tlog`, or `~/.cache/tlog` without it |
| another user, on macOS | `~/Library/Caches/tlog` |
| anyone, with `TLOG_CACHE=DIR` | `DIR` |

**It holds log data**: the requests of the logs that were read, with their addresses, hosts, paths, agents and
referrers. Its folder is made readable for its owner only (`0700`, the files `0600`), and tlog only uses a folder
that belongs to the user it runs as and that nobody else can write in. Keep that in mind when the logs themselves
may only be kept for a while: the cache keeps their requests until it's cleared, or until their file is gone.

**Clearing it:** remove the folder, `sudo rm -r /var/cache/tlog` (or `rm -r ~/.cache/tlog`). tlog makes it again the
next time.

**Its size:** at most 1 GB together, or `TLOG_CACHE_SIZE` (`2G`, `500M`; `0` for no limit). After writing to it, tlog
removes what's there of log files that are gone, and then what was used longest ago, until it's within that. It
takes 48 bytes for each request, and each different text once for each file: 48 to 76 bytes a request in the logs it
was measured on, so 300 to 480 MB for a log of 6.3 million requests.

**Without it:** `--no-cache` or `TLOG_CACHE=off` leave it alone, for that run: nothing is read from it or written to
it. When the folder can't be made or written, tlog says so once and goes on without it.

Good to know:

- One cache serves every filter and command: it has all requests of a file, and the filter (also `since:` and
  `until:`) is applied while loading. So `tlog summary` after `tlog patterns -f status:4xx` loads from the cache too.
- A file counts as the same when its device, inode, size, modification time and its first 4 KB are; it grew when
  it's the same file, larger, and starts the same. Anything else (truncated, written over, replaced) is read in
  full and written to the cache anew. A gzipped file is only ever the same or another one.
- A file that was renamed, as logrotate renames `access.log` to `access.log-20261224` (`dateext`), is recognised:
  when its own name has no cache file that fits, the cache file of the same device and inode, with the same first
  4 KB, is used, also when the file grew after it was renamed, and the file gets one of its own. The new
  `access.log` is another file, and is read. A gzipped copy (`access.log-20261224.gz`, a day later with
  `delaycompress`) is a new file too: it's read once, and then loaded from its own cache file.
- A cache file that's damaged, cut short or of another version of tlog is read from the log and written anew.
- Standard input is never cached.
- With `--no-query-string` a file has a cache file of its own, with the paths cut, beside the one with the whole
  paths: loading it takes as little as reading without query strings does. A run with it and a run without don't
  load each other's, so each reads the file in full once.
- Two tlogs at once don't get in each other's way: a cache file is written in full under another name, and then
  put in place.
- The details of a request (`enter`, `r` for the raw line) are still read from the log file itself, also of a
  gzipped one, so they show what's there now: when the file was rotated away, they're gone.
- The memory that reading will take is estimated by what the cache knows: of a file it has, how many requests there
  are, instead of how long its lines are.

## Memory

tlog keeps the requests in memory (the browser and `tlog patterns`; `tlog summary` and `tlog top` only count
them), and a log server often has little to spare. So there is a limit, and tlog asks
before it goes past it. What it does to need little is in [How tlog keeps memory low](#how-tlog-keeps-memory-low).

**The limit** is half of the memory that is available when tlog starts, and 1 GB at most. It is about all the
memory that the tlog process takes, not only the requests it keeps.

- On Linux, available is `MemAvailable` of `/proc/meminfo` (not `MemFree`). In a container or a systemd unit with a
  memory limit (control groups version 2, `memory.max`), what that limit leaves counts when it is less.
- On macOS there is no such figure to rely on, so it is half of the memory the machine has.
- When neither can be read, it is 1 GB.
- `--max-memory SIZE` or `TLOG_MAX_MEMORY` sets it yourself, and then nothing is measured: `512M`, `2G`, `1.5G`
  (K, M, G and T are steps of 1024), or a number of bytes. `0` means no limit.

**Before reading**, tlog estimates the most that the process will take from the sizes of the files: of a gzipped
file what it unpacks to, and not the files that `since:` leaves out. It counts how long the lines are in the start
of the newest file, and takes about 100 bytes of memory for each request, plus 16 MB. Of a file that's in the
[cache](#the-cache), the cache says how many requests it has. That is an estimate: in the
logs it was measured on, what the process really took was between a fifth less and a third more.
`tlog summary` and `tlog top` count while reading and keep no requests (see below): what they take grows with the
number of different texts (clients, hosts, paths, agents, referrers), not with the number of requests. So tlog
counts those in the first 2 MB of the newest file, and takes each kind to grow on as it grew from the first half of
that to all of it (as a power of the number of requests: few new ones, or one for each request, or between). Each
takes about 200 bytes, on top of 16 MB and 1.5 MB for each processor. In the logs it was measured on, of a few
hundred to four million different texts, what the process really took was 0.5 to 1.1 times that for
`tlog summary`, and 0.45 to 1.6 times for `tlog top`: the estimate is highest for texts with a long tail spread over
several files, and lowest for `tlog top` by the field that has nearly every text. It is the most
for a filter with other words than `since:`: how many requests those leave out isn't known before reading, so tlog
may ask about a log that then takes far less. While reading it goes by what is really in use. When the estimate is
more than the limit:

- **The browser** asks first:

  ```
  These 9 files are 3.4 GB; to read them tlog takes about 1.7 GB of memory, more than the limit of 450 MB
  (900 MB available).

  enter read them anyway
  2     only the last 24 hours
  7     only the last 7 days
  q     quit
  ```

  `2` and `7` set the time range (as `t` does), so the older files are not read.
- **A command at a terminal** asks `Read anyway? [y/N]`. When standard input or standard error is not the terminal
  (`zcat access.log-*.gz | tlog list -`, or `2> errors`), it asks through the terminal it was started from
  (`/dev/tty`), as `sudo` and `ssh` do.
- **A command without a terminal** (cron, a systemd timer) reads nothing, says the same figures and what to do on
  standard error, and ends with exit status 1.

**While reading**, tlog looks at how much the process really takes, ten times a second and after every 4 MB of log:
the estimate can be off, and standard input has no size. Past the limit, reading waits and the browser asks: `c`
continue, without a limit for this once; `s` stop reading and show what is read so far; `q` quit. After `s` the top
bar says `INCOMPLETE`: of each file that was being read, only its start is there, and such a log can't be followed.
A command at a terminal asks the same; without a terminal it stops with exit status 1. When everything is read by
the time tlog looks, it doesn't ask.

Good to know:

- Saying yes holds for that one reading. Reading again (`r`) asks again.
- Following (`F`) that grows the log past the limit stops with a notice. Start tlog with a higher `--max-memory` to
  follow longer.
- What the process takes is what Go's runtime has of the system: in the measurements within a few MB of what the
  system itself reported for the process. tlog can be past the limit by what 4 MB of log takes, less than 1 MB of
  requests, or in the browser 4 MB more from standard input, which it keeps as well.
- `tlog patterns` has Go's garbage collector clean up more often than usual (`GOGC` 25, unless `GOGC` is set):
  it keeps the requests and makes a lot while it looks. In the measurements that took 12 to 24 % less memory at
  most, for 0 to 11 % more time. For the browser, `summary` and `top` it saved less, or cost more time, so they
  don't.
- tlog also tells Go's runtime about the limit, which then cleans up more often near it. Just under the limit that
  makes reading slower: in the measurements up to a third slower, on 2 processors, for a log that took 1 to 3 %
  less than the limit; further under it, and past it (where tlog asks), there was no difference. Telling the
  runtime a higher limit than tlog's would take that away, but then such a log is asked about instead of read.
- **`tlog patterns`** looks at the memory while it looks for patterns too, after reading, and asks the same:
  `c` continue without a limit, `q` quit; without a terminal it stops with exit status 1. Once it was agreed to
  go past the limit, it doesn't ask again. `tlog summary` and `tlog top` count while reading, so reading's
  question covers them.
- **The browser's Patterns tab and Group by** look at it as well, every 16,384 requests, and past the limit ask
  (`Looking for patterns has tlog at 460 MB of memory by now, …`): `c` continue, without a limit for this log;
  `s` stop, `q` quit. After `s` the tab shows nothing of what was found so far, as findings or groups of part of
  the requests aren't what all of them give, but says that it was stopped; coming back to the tab, or another
  filter, tries again. Once it was agreed to go past the limit for a log, while reading it or after, nothing
  about that log asks again, until it's read again.
- The remedies: read less (`-f since:24h`, or `2` in the browser), or raise the limit (`--max-memory 2G`, or `0`).

### How tlog keeps memory low

For who wants to know what the memory goes to. The code is in `internal/logs` (`table.go`, `request.go`, `read.go`)
and `internal/memory`.

**Each different text is kept once.** A client, host, path, agent or referrer is in a table of strings, and a
request holds its number there (32 bits).

- A text is whole or not there: `/product/7` and `/product/8` are two texts, their common start isn't shared.
- The table is filled by all readers at once, in 128 parts with a lock each. Every reader also remembers the 4,096
  texts it saw last, and finds those without a lock.
- A path, agent or referrer is cut at 2 KiB before it goes in, a host at 256 bytes and a method at 32.
- The filter, the summary and the groups keep their answers by those numbers: a bit or a counter for each
  different text, not for each request.

**A request is 44 bytes, without pointers.** So a list of them is nothing that Go's garbage collector has to look
through. The requests are in batches of 16,384, so the list grows without being copied.

| Field | Bytes | Holds | Limit |
| --- | --- | --- | --- |
| time | 8 | when it started, in nanoseconds | |
| duration | 4 | microseconds; above 18 minutes milliseconds | 12 days; more counts as that |
| client, host, path, agent, referrer | 5 × 4 | the text's number in the table | 4 billion different texts |
| place | 4 + 2, and 6 bits | its file (16 bits) and where its line starts (38 bits) | 65,536 files of 256 GB |
| status | 2 | as sent | 65,535 |
| router | 2 | a short number: a log has few | 65,534 routers |
| method | 1 | a short number | 254 methods |
| kind | 2 bits | Traefik or nginx | |

A log with more methods or routers than that still has them all: those requests have theirs in a list beside it.

**What isn't kept.**

- The line itself, and its other fields. The details of a request read its line again, from its place in the file.
- Lines that aren't a JSON request: they're counted.
- What the filter leaves out, while reading, see
  [The filter decides what is read](#the-filter-decides-what-is-read):
  - a file that was last written before `since:` (a minute's margin) isn't opened;
  - a request outside `since:` and `until:`, or that another word of the filter doesn't match, is dropped before
    its texts get a number, so those take nothing either;
  - the browser reads again when a later filter asks for more than that.

**Files are read as a stream**, in blocks of 256 KiB of whole lines that as many readers as there are processors
turn into requests. A gzipped file is unpacked while it's read: never to disk, and never whole in memory.
**Standard input is the exception** in the browser: it can't be read again for the details, so all of it stays in
memory, byte for byte, on top of the requests. A file is cheaper than a pipe there. `tlog summary`, `top`,
`patterns` and `list` show no details, and keep nothing of standard input but its requests.

**The limit** (see above) is about the whole process.

- Before reading: 16 MB and 100 bytes for each request, with the number of requests taken from the sizes of the
  files and the length of the lines at the start of the newest. For `tlog summary` and `tlog top`, 16 MB, 1.5 MB
  for each processor and 200 bytes for each different text, with how many there are taken from the start of the
  newest file: in its first 2 MB, how many there are of each kind and how fast they grew
  (`logs.Texts.Different`).
- While reading: what Go's runtime has of the system (`runtime/metrics`: the total, less what it gave back),
  looked at every 100 ms and after every 4 MB of lines.
- The runtime is told as well (`debug.SetMemoryLimit`), and collects harder near it.
- The default is the lower of 1 GB and half of what is available: on Linux `MemAvailable`, or what a control
  group (version 2) leaves when that is less; on macOS half of all the memory.

**Counting while reading.** `tlog summary` and `tlog top` only need totals, so they count the requests as they
are read, and keep none: what they take grows with the number of different texts (and, for the paths with most
4xx, of different pairs of path and client with a 4xx), not with the number of requests. They print the same as
when the requests were kept. The cache works as always: they load from it and count, and what they read is
written to it whole, for every command. The browser and `tlog patterns` keep the requests: they need them.

**What it comes to.** Measured on made-up logs, on a laptop with 18 cores; it differs with the log, mostly by how
many different paths and agents it has.

| | 3 million requests, 115 different texts | 1 million requests, 362,721 different texts |
| --- | --- | --- |
| The requests | 126 MB | 42 MB |
| The texts | under 1 MB | 12 MB |
| The table around them (the strings' headers, the index) | under 1 MB | 22 MB |
| Kept after reading | 127 MB | 76 MB |
| The most the process took for `tlog summary` before it counted while reading, and for `tlog patterns` before it collected more often | 215 to 230 MB | 138 to 148 MB |
| The most the process took for `tlog patterns`, collecting more often | 184 to 206 MB | 158 to 172 MB |
| The most the process took for `tlog summary`, counting while reading | 48 to 56 MB | 110 to 116 MB |
| The same for `tlog top client`, `tlog top path` | 43 to 44 MB | 99 to 161 MB |

The difference between kept and the most is passing: the blocks that are being read, the list of what is in the
filter (4 bytes for each request), the summary, and what the garbage collector hasn't cleaned up yet. With a filter
less is kept: `tlog summary -f status:4xx` on the first log (458,499 of its requests) took 68 to 72 MB at most, and
47 MB now that it counts.

**What tlog doesn't do.**

- **No table of combinations.** A client with its agent and referrer could be one number instead of three. In a
  real log of 2.8 million requests there were 0.7 million different pairs of client and agent (26 % of the
  requests), and 1.2 million with the referrer (43 %): too many for a table of them to pay off.
- **No cutting off of query strings, unless asked.** It saves the most in a log full of them (see
  `--no-query-string`), and hides what a scanner sends, so it is never done by itself.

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

**Memory and speed.** Months of a busy server fit. Measured with `tlog summary` on made-up logs, on a laptop with 18
cores:

| Requests | Time | Most memory in use |
| --- | --- | --- |
| 1 million | 0.1 to 0.3 s (0.8 s on one core) | 100 to 150 MB |
| 3 million | 0.3 s | 225 MB |

How much depends on how many different paths and agents the log has. tlog asks before it takes more than a
limit: see [Memory](#memory), and [How tlog keeps memory low](#how-tlog-keeps-memory-low) for where it goes.

- A request is kept as 44 bytes: its time, its duration, its status, and a number for each of its texts (the client,
  the host, the path and so on). Each different text is kept once.
- How long a request took is kept in whole microseconds, and above 18 minutes in whole milliseconds; what took longer
  than 12 days counts as 12 days. The raw JSON in the details of a request has what the log says.
- One file can be up to 256 GB (a gzipped one: unpacked), and 65,536 files can be read at once.
- A path, agent or referrer is cut at 2 KiB, a host at 256 bytes and a method at 32, shown with `…`. No real host or
  method is that long, but whoever sends a request chooses them. The details of a request have them in full: they
  are read from the request's line in the file when you open it.
- In the browser, standard input is kept in memory as well, for those details.
- The filter, the summary and the groups ask their questions once for each different text, not for each request. So
  a regex on the agent is as quick as a status.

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
