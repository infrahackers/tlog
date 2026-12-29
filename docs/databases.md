# Countries and providers

[tlog](../README.md) · [docs](README.md)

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
- `install-tlog.sh --countries` does it for you; see [Installing](../README.md#installing).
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
  one finding ([Providers' campaigns](patterns-rules.md#providers-campaigns));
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

For the demo log (see [Development](../CONTRIBUTING.md#development)) with a small test database, `tlog top asn` prints:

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
behind it, whose visitors are logged with the CDN's addresses (see [Recipes](../README.md#recipes)):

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
  for you (see [Installing](../README.md#installing)); by hand, as for countries, put it at `/var/lib/tlog/asn.mmdb`.
- **The credit** is shown as for countries: at the bottom of the browser, and under `top asn` and `patterns`.
  With both of DB-IP's databases it is said once.
- **Read with care**, as the country database is: a regular file of at most 256 MiB, never through a link, and every
  place and size in it checked. A name is kept to 100 characters, on one line.
- Each different client is looked up once, when the log is read, and nothing of it is kept in [the
  cache](cache-and-memory.md#the-cache). It takes the database's file in memory, 4 bytes for each different text of the log, and each
  provider's text once.

## Installing them with the script

`install-tlog.sh --countries` and `--asn` (see [Installing](../README.md#installing)) install the databases.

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
