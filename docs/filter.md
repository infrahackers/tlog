# The filter

[tlog](../README.md) · [docs](README.md)

A filter is a row of words. A request is shown when **all** words match it.

| Word | Matches | Examples |
| --- | --- | --- |
| `status:` | The status sent to the visitor: one, a class, a range, or several with commas. | `status:404` `status:4xx` `status:400-403` `status:4xx,5xx` |
| `host:` | The host, with wildcards, ignoring case. | `host:shop.*` |
| `path:` | The path, with wildcards. Case matters. | `path:/wp-*` `path:/.env` |
| `method:` | The method, ignoring case. | `method:POST` |
| `route:` | The router's name, with wildcards; `none` for requests that matched no route. | `route:shop-1` `route:none` |
| `client:` | An address, a network, or `home` for your own addresses (`--home`) and the private ones. An IPv4 address written as IPv6 is the IPv4 address, in the filter, in `--home` and in the log: `client:::ffff:203.0.113.7` is `client:203.0.113.7`, `::ffff:203.0.113.0/120` is `203.0.113.0/24`. A server that listens on IPv6 for IPv4 too logs such clients as `::ffff:203.0.113.7`: tlog shows, counts and groups them as `203.0.113.7`, one client with those that were logged as IPv4; only the raw line (`r`) has what was logged. | `client:203.0.113.7` `client:203.0.113.0/24` `client:home` |
| `country:` | The client's country, one or several; `none` for an address without one. Needs a [country database](databases.md#countries). | `country:NL` `country:NL,DE` `country:none` |
| `asn:` | The client's provider: its AS number, with or without `AS`, or its organisation with wildcards, ignoring case; `none` for an address without one. Needs an [ASN database](databases.md#providers). | `asn:64496` `asn:AS64496,AS64497` `asn:"*example*"` `asn:none` |
| `ua:` | Text in the user agent, ignoring case; `~` for a regular expression. | `ua:bot` `ua:~^python` |
| `ref:` | Text in the referrer, ignoring case. | `ref:search` |
| `slow:` | Requests that took at least this long. | `slow:1s` `slow:250ms` |
| `since:` `until:` | A time range. | `since:2h` `since:today` `until:2026-12-22T14:00` |
| any other word | Text in the host, path, client or agent, ignoring case. | `example` |
| `kind:` | Not about requests: chooses findings in [Patterns](patterns.md#choosing-kinds). | `kind:scanner` |

The rules:

- **Not**: a leading `-` turns a word around: `-client:home`, `-status:2xx`. `since:` and `until:` can't be turned
  around; use the other one.
- **Spaces**: a value with spaces goes in quotes: `ua:"Mozilla/5.0 (X11"`.
- **Wildcards** are `*`, `?` and `[a-z]`, as in a shell, and have to match the whole value: `path:/wp-*`, not
  `path:wp`.
- **Times** for `since:` and `until:`: a time ago (`30m`, `2h`, `7d`), `today`, `yesterday`, a date (`2026-12-22`),
  or a date and time (`2026-12-22T14:00`), in local time.
- On the command line, put the filter in quotes: `tlog -f 'status:4xx host:shop.*'`. Several `-f` are joined.

## Editing the filter

`f` or `/` puts the cursor in the filter line, and shows a list of what can be filtered on under it, each with a
few of its values in the requests that are shown now. You can type the words, pick them, or both.

![The filter while it is edited, with the list of fields](screenshot-filter.svg)

**Picking.** ↓ and ↑ choose a field, Enter opens it:

- Status, Host, Path, Client, Country (with a country database), Provider (with an ASN database), Method, Agent,
  Referrer and Route (when the log has routes) list their most common values in what is shown, with how many requests
  each has. They are counted in the background, at most the 200 most common.
- Time has `since:` and `until:` with 1h, 24h, today and 7d; Slow has 1s and 5s; Kind has the kinds of Patterns,
  `small-scans` and `small-bots` (it is about the findings, not the requests).
- Typing narrows the list. What you typed is also in it as a value of your own, marked "as typed": a pattern
  (`shop.*`, `/wp-*`), a network (`203.0.113.0/24`), a list (`4xx,5xx`), a time (`2h`). A value that can't be used
  says why.
- Enter adds the word to the filter and applies it; Ctrl+N adds it turned around (`-host:shop.example.org`). Values
  with spaces are quoted for you. The list of fields comes back for a next word, with the values of what is left.
- Esc goes back from the values to the fields; Backspace does too when nothing is typed.

**Typing.** Typing the words works too, with some help:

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

## The filter decides what is read

Only the requests that the filter asks for are read and kept: the others take no memory. That goes for every word
about the requests, turned around or not, and for `since:`. Not for `kind:`, which is about the findings.

- With `since:24h`, files that were last written more than a day ago aren't opened, and older lines in the others
  are passed over. That is what makes a look at the last hours of a large log quick and small.
- With `status:5xx` or `-client:home`, every line is still looked at, but only the requests that match are kept. A
  log that doesn't fit in memory whole can so be looked at a part at a time.
- `list`, `summary`, `top` and `patterns` print what they printed before: they only keep less to do it. They also
  pass over what is after `until:`.
- **In the browser**, the log is read with the filter that is there at that moment: the one tlog was started with
  (`-f`), or the one of a later reading. The top bar says so, and counts what was read: `1,204 requests in today and 6
  days, read with status:5xx` (and `read from 12-22 14:00` for `since:`).
  - A filter that only adds words is answered from what was read.
  - A filter that takes one of those words away or changes it (`x` to clear it, too) reads the log again, with the
    filter as it is then; tlog says `reading again`. The same when `since:` is taken away or moved back.
  - Started without a filter, everything is read, and no filter reads again.
- In the browser, standard input is always read whole: it can't be read again.
