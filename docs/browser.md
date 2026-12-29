# The browser

[tlog](../README.md) · [docs](README.md)

`tlog [OPTIONS] [FILE...]` opens the browser. The top bar says what was read and how much memory tlog takes of what
it may (`245 MB of 512 MB`, yellow above 80 %; see [Memory](cache-and-memory.md#memory)). The line below it is the filter: `none`
without one, and in bold with one, since everything below is only what it lets through. Then the tabs, each with
the key that shows it. The bottom two lines are the counts of what the filter shows and the keys. `?` shows the
help: every key, what the colours mean, and the kinds of findings.

## Tabs

| Tab | Key | What it shows |
| --- | --- | --- |
| **Requests** | (start) | The requests in the filter, newest first, a line each. |
| **Summary** | `s` | Requests over time, by status, and the top hosts, clients, paths with 4xx, and agents. |
| **Group by** | `g` | The requests counted per client, network, country, provider, host, path, route, agent or status. |
| **Patterns** | `p` | What stands out: scanners, scrapers, bursts and more. See [Patterns](patterns.md). |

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

![The Summary tab](screenshot-summary.svg)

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

## Keys

Everywhere, except while you type a filter:

| Key | What it does |
| --- | --- |
| `f` or `/` | Edit the filter, with the list of what can be filtered on under it: see [Editing the filter](filter.md#editing-the-filter). |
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

## Colours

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

![The help, at what the colours and marks mean](screenshot-help.svg)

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

## Following and reading again

**Follow** (`F`) reads the new lines every second and puts those that match the filter on top.

- At the top of the list, the newest come into view. Further down, the cursor stays on the request it was on.
- The summary, the groups and the patterns are made again at most every 5 seconds.
- When the log is rotated, tlog reads everything again.
- Gzipped files and standard input can't be followed.
- What follow reads isn't put in the cache: the next time tlog starts, it reads what was added since the cache was
  written.

**Reload** (`r`) reads the files again, for the times in the filter; what didn't change since comes from [the
cache](cache-and-memory.md#the-cache). While they are read the list is empty: the log
that was shown is let go of first, so that the two don't have to fit in memory together. Standard input can't be read
again.

While a large log is read, the top bar shows a bar with how far it is. So does looking for patterns when that
takes more than a moment, in the top bar and in the Patterns tab, with what it is looking at.
