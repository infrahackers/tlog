# Commands

[tlog](../README.md) · [docs](README.md)

The commands and which log is read are in the [README](../README.md#commands). This is every option, and what the
commands print.

## Options

| Option | Environment | What it is |
| --- | --- | --- |
| `-f`, `--filter TEXT` | | The filter. See [The filter](../README.md#the-filter). |
| `--home LIST` | `TLOG_HOME` | Your own addresses and networks, with commas between them. They are `client:home`, greyed out in the browser, and left out of Patterns. The private networks are home addresses too: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, loopback (`127.0.0.0/8`, `::1`) and `fc00::/7`, as a client from one of them is a server of your own or a proxy in front of it. `-private` in the list leaves them out: `--home 198.51.100.200,-private`, or `--home -private` for none at all. Not `100.64.0.0/10`, the shared space of carrier-grade NAT: a provider's customers can come from it; name it when it's a VPN of yours. |
| `--name NAME` | `TLOG_NAME` | The name in the browser's top bar. Without it: the host name. |
| `--geoip FILE` | `TLOG_GEOIP` | A country database. See [Countries](../README.md#countries). |
| `--asn FILE` | `TLOG_ASN` | An ASN database. See [Providers](../README.md#providers). |
| `--min-score N` | | For `tlog patterns`: only the findings with a score of N or more. |
| `--limit N` | | For `tlog patterns`: at most N findings, the highest scores; 0 for all of them. 500 without it. |
| `--measure` | | For `tlog patterns`: in place of the findings, how the thresholds fit the log, in counts only, to share. See [Measuring the thresholds](patterns-rules.md#measuring-the-thresholds). |
| `--near` | | For `tlog patterns`: what is just under a threshold, a finding a line, to look at where the log is; not to share. See [Measuring the thresholds](patterns-rules.md#measuring-the-thresholds). |
| `--max-memory SIZE` | `TLOG_MAX_MEMORY` | How much memory tlog, the whole process, may take before it asks: `512M`, `2G`, `1.5G`, or bytes; `0` for no limit. See [Memory](../README.md#memory). |
| `--no-query-string` | `TLOG_NO_QUERY_STRING=1` | Leave the query string (from the first `?`) out of the paths while reading, to save memory on a site where nearly every request has a query of its own. Never on by itself, and only for that: it **hides what scanners send in queries**, so [Patterns](../README.md#patterns) sees less (an attack that's only in the query, such as `/?file=../../etc/passwd`, isn't found), and `path:`, the groups and the browser see the paths without their queries. tlog says so on standard error, and in the browser at the start. See [The cache](../README.md#the-cache) for how it's cached. |
| `--no-cache` | `TLOG_CACHE=off` | Leave the cache alone: every file is read from the log, and nothing is kept. See [The cache](../README.md#the-cache). |
| | `TLOG_CACHE` | The cache's folder, instead of the usual one. |
| | `TLOG_CACHE_SIZE` | The most that the cache takes: `1G` without it, `0` for no limit. |
| `-v`, `--version` | | Print the version. |
| `-h`, `--help` | | Print the short help. |

An option wins over its environment variable. `--` ends the options: what follows are files.

The log is usually root's, so on a server: `sudo tlog`. sudo doesn't pass the environment on, so there the options
are what works.

## What the commands print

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

**`tlog patterns`** prints the findings; see [Patterns](../README.md#patterns).

Good to know for scripts:

- The output goes to standard output. Notes go to standard error: skipped lines, an old country or ASN database, a
  file that couldn't be read.
- The exit status is 0 when it worked, also when nothing matched; 2 for a wrong option, filter or log to read; 1
  when reading or writing failed.
- While a large log is read, a bar on standard error shows how far it is, and after it how far `tlog patterns` is
  with looking. Only when that is a terminal and it takes longer than a moment. It is cleared before the output
  starts, and never goes into a file or a pipe.
