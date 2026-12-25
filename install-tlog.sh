#!/bin/sh
# Download a tlog release, check it against the release's SHA256SUMS and install it; optionally also DB-IP's
# free country database ("IP to Country Lite", CC BY 4.0, "IP Geolocation by DB-IP"), which tlog reads from
# /var/lib/tlog/country.mmdb.
#
#   sudo sh install-tlog.sh                      the latest release, to /usr/local/bin/tlog
#   sudo sh install-tlog.sh v0.4.0               that release
#   sudo sh install-tlog.sh --countries          the latest release and this month's country database
#   sudo sh install-tlog.sh --countries-only     only a newer country database, for a monthly cron job
#   DEST=$HOME/.local/bin/tlog sh install-tlog.sh
#
# DEST is where tlog goes, GEOIP_DEST where the country database goes. Needs curl, gzip, and sha256sum
# (Linux) or shasum (macOS).
set -eu

repo=https://github.com/infrahackers/tlog
dest=${DEST:-/usr/local/bin/tlog}
geoip_dest=${GEOIP_DEST:-/var/lib/tlog/country.mmdb}
version=""
install_tlog=yes
countries=no

for arg in "$@"; do
  case $arg in
    --countries) countries=yes ;;
    --countries-only) countries=yes install_tlog=no ;;
    -h | --help) sed -n '2,13p' "$0"; exit 0 ;;
    -*) echo "tlog install: unknown option $arg" >&2; exit 2 ;;
    *) version=$arg ;;
  esac
done

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

# Every download over HTTPS only, also after a redirect, and with TLS 1.2 or later.
fetch() {
  curl --proto '=https' --tlsv1.2 "$@"
}

install_release() {
  # What there's a tlog for, before anything is downloaded.
  case $(uname -s) in
    Linux) os=linux ;;
    Darwin) os=darwin ;;
    *) echo "tlog install: no tlog for $(uname -s)" >&2; exit 1 ;;
  esac
  case $(uname -m) in
    x86_64 | amd64) arch=amd64 ;;
    aarch64 | arm64) arch=arm64 ;;
    *) echo "tlog install: no tlog for $(uname -m)" >&2; exit 1 ;;
  esac
  if [ "$os-$arch" = darwin-amd64 ]; then
    echo "tlog install: the releases have tlog for macOS on Apple silicon (arm64) only, not for an Intel Mac." >&2
    echo "On an Intel Mac, build it from the source: see Development in the README." >&2
    exit 1
  fi
  file=tlog-$os-$arch

  # The latest release: GitHub redirects /releases/latest to its tag.
  if [ -z "$version" ]; then
    version=$(fetch -fsSLI -o /dev/null -w '%{url_effective}' "$repo/releases/latest")
    version=${version##*/}
  fi
  case $version in
    '' | *[!0-9A-Za-z.-]*) echo "tlog install: not a version: $version" >&2; exit 2 ;;
  esac
  case $version in
    v[0-9]*.[0-9]*.[0-9]*) ;;
    [0-9]*.[0-9]*.[0-9]*) version=v$version ;;
    *) echo "tlog install: not a version: $version" >&2; exit 2 ;;
  esac

  echo "Downloading $file $version"
  fetch -fsSL -o "$tmp/$file" "$repo/releases/download/$version/$file"
  fetch -fsSL -o "$tmp/SHA256SUMS" "$repo/releases/download/$version/SHA256SUMS"

  # Only the line of this file; nothing is installed when it doesn't match.
  (
    cd "$tmp"
    grep " $file\$" SHA256SUMS > check || { echo "tlog install: $file is not in SHA256SUMS" >&2; exit 1; }
    if command -v sha256sum > /dev/null; then
      sha256sum -c check
    else
      shasum -a 256 -c check
    fi
  )

  mkdir -p "$(dirname "$dest")"
  install -m 0755 "$tmp/$file" "$dest"
  echo "Installed: $("$dest" --version) in $dest"
}

# DB-IP publishes a month's database in its first days: this month's, else the month before's. Checked
# by gzip and by tlog itself before it replaces the one in use.
install_countries() {
  year=$(date -u +%Y)
  month=$(date -u +%m)
  this=$year-$month
  month=${month#0}
  if [ "$month" -eq 1 ]; then
    before=$((year - 1))-12
  else
    before=$year-$(printf '%02d' $((month - 1)))
  fi

  if [ -f "$geoip_dest" ] && [ -f "$geoip_dest.month" ] && [ "$(cat "$geoip_dest.month")" = "$this" ]; then
    echo "The country database of $this is installed already"
    return
  fi

  got=""
  for m in "$this" "$before"; do
    if fetch -fsSL --max-filesize 67108864 -o "$tmp/country.mmdb.gz" \
      "https://download.db-ip.com/free/dbip-country-lite-$m.mmdb.gz" 2> /dev/null; then
      got=$m
      break
    fi
  done
  if [ -z "$got" ]; then
    echo "tlog install: no country database of $this or $before at DB-IP" >&2
    exit 1
  fi
  if [ -f "$geoip_dest.month" ] && [ "$(cat "$geoip_dest.month")" = "$got" ]; then
    echo "The country database of $got is installed already"
    return
  fi

  # Unpacked no further than one byte past 256 MiB, so that a bad download can't fill the disk; then checked whole.
  gzip -dc "$tmp/country.mmdb.gz" 2> /dev/null | head -c 268435457 > "$tmp/country.mmdb"
  if [ "$(wc -c < "$tmp/country.mmdb")" -gt 268435456 ]; then
    echo "tlog install: the country database is larger than 256 MiB" >&2
    exit 1
  fi
  gzip -t "$tmp/country.mmdb.gz"
  tlog=$dest
  [ -x "$tlog" ] || tlog=$(command -v tlog || true)
  if [ -n "$tlog" ]; then
    "$tlog" summary --geoip "$tmp/country.mmdb" - < /dev/null > /dev/null
  fi

  # In place in one step: a tlog that is running keeps the old file, the next one reads the new one.
  # A folder that is there already keeps its mode: only one made here is opened for everyone to read.
  dir=$(dirname "$geoip_dest")
  if [ ! -d "$dir" ]; then
    mkdir -p "$dir"
    chmod 0755 "$dir"
  fi
  install -m 0644 "$tmp/country.mmdb" "$geoip_dest.new"
  mv -f "$geoip_dest.new" "$geoip_dest"
  echo "$got" > "$geoip_dest.month"
  echo "Installed: the country database of $got in $geoip_dest (IP Geolocation by DB-IP, CC BY 4.0)"
}

[ "$install_tlog" = yes ] && install_release
[ "$countries" = yes ] && install_countries
exit 0
