# Patterns: the rules

[tlog](../README.md) · [docs](README.md)

How each kind of finding in [Patterns](../README.md#patterns) is found, how the findings are scored, and how to
measure the thresholds on a log of your own.

The lists are in `internal/patterns`: `agents.go` for the agents and `paths.go` for the paths, a line each. The
thresholds are constants in `patterns.go`, `rates.go`, `burstdays.go` and `campaigns.go`.

## The details per kind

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

## Networks

When 3 or more addresses of one network (a /24, or a /48 for IPv6) each scan or try logins, the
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

## Wider ranges

A scanner with addresses all over a provider's range has one or two in each /24, and none of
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

## Providers' campaigns

With an [ASN database](../README.md#providers), a campaign spread over a provider's ranges is found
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

## Pages, assets and data

Pages, assets and data are told apart by the path:

- An asset has the extension of a style sheet, a script, a picture, a font or a video, or is in a folder such as
  `/static/` or `/assets/`.
- Data is what programs ask for: a folder such as `/api/` or `/v1/`, a `.json`, `.xml` or `.txt`, or a segment
  of the path that is `graphql`, `feed` or `feeds`, `health` (also `healthz`, `healthcheck`), `metrics` or `ping`,
  as a whole, with or without an extension: `/blog/feed/` and `/feed.php` are data, `/feedback`, `/healthy-recipes`
  and `/pinguin` are pages.
- A page is any other path that was asked for with GET and got a 2xx or 3xx.

So an API client reads no pages, and a site that is only an API has no scrapers.

## What is usual for a host in an hour

1. The median of that hour on the other days in the filter, when there are two or more of them.
2. With fewer: the host's median hour, when six or more whole hours are there. The finding then says "its median
   hour". Quiet hours aren't looked for this way, as every night would be one.
3. With less than that, nothing is said about the host.

The first and the last hour of what is in the filter aren't whole, and aren't used as usual. So `since:2h` leaves no
overload to find, and `since:3d` does. Hours are those of the clock in UTC, shown in local time.

## The score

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

## Measuring the thresholds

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
