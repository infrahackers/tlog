# Patterns

[tlog](../README.md) · [docs](README.md)

The Patterns tab (`p`) and `tlog patterns` look through the requests in the filter for traffic that stands out. Each
finding is a line: a score, the kind, who, when it was last seen, and why, in numbers. With a country database there
is a country column too, and with an ASN database the why ends with the provider (`· AS64496 Example Networks`) of
a client, or of a network whose addresses all have the same one. In a window of 100 columns or more the score is a bar as well, in the colour of the kind:
red for what attacks or breaks, yellow for what is odd, blue for a crawler that names itself. Where a why doesn't
fit its column, the finding with the cursor is in full under the list.

![The Patterns tab](screenshot-patterns.svg)

Some of the lines that `tlog patterns /tmp/demo` prints for the demo log (see [Development](../CONTRIBUTING.md#development)):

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

## Using it

- **In the tab**, Enter on a finding adds the filter words that show its requests and goes to Requests. For a
  scanner that is `client:203.0.113.7`, for login attempts `client:203.0.113.80 method:POST`, for a bot
  `ua:ExampleBot`. For a burst or a host it also adds the minute or the hour as `since:` and `until:`. `p` again
  shows the findings in what is left. On the one line for many small scanners it adds `kind:small-scans` and
  stays in the tab (see [The kinds](patterns-rules.md#the-details-per-kind)). `?` opens the help at the kinds.
- **`tlog patterns`** prints the findings, a line each, the most unusual first. It prints nothing when nothing stands
  out, and ends with 0 either way, so it fits in cron. `--min-score 20` leaves out what scores less.
- **Give it a few days**: `-f since:3d`. What is usual for a host is taken from the days in the filter.
- Your home addresses (`--home`) are left out, and so are the private ones (`10.0.0.0/8` and the like, see
  [Options](commands.md#options)): an internal server that asks a lot is no burst.
- The tab shows at most 500 findings, the highest scores, and `tlog patterns` prints as many. When there are
  more, both say so: the tab in its title ("500 of 1,234 findings, the highest scores"), the command on standard
  error, so that its output stays a finding a line. `--limit 50` prints at most 50, and `--limit 0` all of them.
  With `--min-score` it is that many of the findings that score enough.

```sh
tlog patterns -f since:3d --min-score 20
```

## Choosing kinds

The filter word `kind:` chooses kinds of findings, in the tab and in `tlog patterns`.

| You write | You get |
| --- | --- |
| `kind:scanner` | The findings of that kind. The name is the one in the Kind column, ignoring case. |
| `kind:login-attempts` or `kind:"login attempts"` | A name with a space: with `-` for the space, or in quotes. The `-` works everywhere, also on the command line. |
| `kind:*crawler` | Wildcards: here the three kinds of crawler. |
| `kind:scanner,scraper` | Either of them. |
| `-kind:script` | All but that kind. |
| `kind:scanner kind:scraper` | Nothing: all words have to match, and a finding has one kind. Use the comma. |
| `kind:small-scans` | The [small scanners](patterns-rules.md#the-details-per-kind) a line each, where there are so many that they are one line otherwise. |
| `-kind:small-scans` | All but the small scanners: the line for them, or each of them, is left out. |
| `kind:small-bots` | The [small bots](patterns-rules.md#the-details-per-kind) a line each: other bots with fewer than 100 requests, where there are so many that they are one line otherwise. |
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

## The kinds

The weight is what the score starts from; see [The score](patterns-rules.md#the-score).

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

How each kind is found, in detail (networks, wider ranges, providers' campaigns, what is usual for a host), how
the score is made, and how to measure the thresholds on your own log: [patterns-rules.md](patterns-rules.md).

## Rules of thumb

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
  [The filter decides what is read](filter.md#the-filter-decides-what-is-read)): with `host:shop.example.org` the other
  hosts aren't compared with, and with `status:5xx` an hour's usual is its usual number of 5xx answers. A week
  that was all busy has no overload in it, and a host that is new has nothing to compare with. A host that is quiet
  up to the end of the log is only seen while other hosts still get requests.
