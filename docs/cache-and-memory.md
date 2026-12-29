# The cache and memory

[tlog](../README.md) · [docs](README.md)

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
  [The filter decides what is read](filter.md#the-filter-decides-what-is-read):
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

## Memory and speed

Months of a busy server fit. Measured with `tlog summary` on made-up logs, on a laptop with 18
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
