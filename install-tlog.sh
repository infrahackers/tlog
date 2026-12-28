#!/bin/sh
# Download a tlog release, check it against the release's SHA256SUMS and install it; optionally also DB-IP's
# free country and ASN databases ("IP to Country Lite" and "IP to ASN Lite", CC BY 4.0, "IP Geolocation by
# DB-IP"), which tlog reads from /var/lib/tlog/country.mmdb and /var/lib/tlog/asn.mmdb.
#
#   sudo sh install-tlog.sh                      the latest release, to /usr/local/bin/tlog
#   sudo sh install-tlog.sh v0.4.0               that release
#   sudo sh install-tlog.sh --countries          the latest release and this month's country database
#   sudo sh install-tlog.sh --countries-only     only a newer country database, for a monthly cron job
#   sudo sh install-tlog.sh --asn                the latest release and this month's ASN database
#   sudo sh install-tlog.sh --asn-only           only a newer ASN database; with --countries-only, both
#   DEST=$HOME/.local/bin/tlog sh install-tlog.sh
#
# DEST is where tlog goes, GEOIP_DEST where the country database goes, ASN_DEST where the ASN database goes.
# Needs curl, gzip, and sha256sum (Linux) or shasum (macOS). With the GitHub CLI (gh, logged in) it also checks
# the release's build provenance.
set -eu

repo=https://github.com/infrahackers/tlog
# The first release with build provenance: an older one is checked against its SHA256SUMS only.
attested_from=0.17.0
dest=${DEST:-/usr/local/bin/tlog}
geoip_dest=${GEOIP_DEST:-/var/lib/tlog/country.mmdb}
asn_dest=${ASN_DEST:-/var/lib/tlog/asn.mmdb}
version=""
install_tlog=yes
only=no
countries=no
asn=no

for arg in "$@"; do
  case $arg in
    --countries) countries=yes ;;
    --countries-only) countries=yes only=yes ;;
    --asn) asn=yes ;;
    --asn-only) asn=yes only=yes ;;
    -h | --help) sed -n '2,16p' "$0"; exit 0 ;;
    -*) echo "tlog install: unknown option $arg" >&2; exit 2 ;;
    *) version=$arg ;;
  esac
done
[ "$only" = yes ] && install_tlog=no

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

# Every download over HTTPS only, also after a redirect, and with TLS 1.2 or later.
fetch() {
  curl --proto '=https' --tlsv1.2 "$@"
}

# older tells whether a version (1.2.3, without the v) comes before another.
older() {
  a=$1 b=$2
  for _ in 1 2 3; do
    x=${a%%.*} y=${b%%.*}
    x=${x%%[!0-9]*} y=${y%%[!0-9]*}
    [ "${x:-0}" -lt "${y:-0}" ] && return 0
    [ "${x:-0}" -gt "${y:-0}" ] && return 1
    a=${a#*.} b=${b#*.}
  done
  return 1
}

# provenance checks that a downloaded file was built by tlog's release workflow, from its repository, with gh: a file
# that isn't is not installed. Without gh, or with a gh that isn't logged in, it says so and leaves it to the
# checksum.
provenance() {
  if older "${version#v}" "$attested_from"; then
    echo "No build provenance to check: $version is older than the first release that has it ($attested_from)"
    return
  fi
  if ! command -v gh > /dev/null; then
    echo "Build provenance not checked: gh (GitHub CLI) is not installed; the checksum is checked"
    return
  fi
  status=0
  gh attestation verify "$tmp/$file" --repo infrahackers/tlog \
    --signer-workflow infrahackers/tlog/.github/workflows/release.yml > "$tmp/provenance" 2>&1 || status=$?
  case $status in
    0) echo "Build provenance verified: built by the release workflow of infrahackers/tlog" ;;
    4) echo "Build provenance not checked: gh is not logged in (gh auth login); the checksum is checked" ;;
    *)
      cat "$tmp/provenance" >&2
      echo "tlog install: $file has no build provenance of infrahackers/tlog's release workflow: not installed" >&2
      exit 1
      ;;
  esac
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
  provenance

  mkdir -p "$(dirname "$dest")"
  install -m 0755 "$tmp/$file" "$dest"
  echo "Installed: $("$dest" --version) in $dest"
}

# DB-IP publishes a month's database in its first days: this month's, else the month before's. Checked
# by gzip and by tlog itself before it replaces the one in use.
#
# install_database NAME FILE DEST OPTION: NAME is what it is called here (country, ASN), FILE the name of DB-IP's
# files (dbip-FILE-lite-2026-12.mmdb.gz), DEST where it goes, OPTION the option of tlog that reads it.
install_database() {
  name=$1 file=$2 db_dest=$3 option=$4
  year=$(date -u +%Y)
  month=$(date -u +%m)
  this=$year-$month
  month=${month#0}
  if [ "$month" -eq 1 ]; then
    before=$((year - 1))-12
  else
    before=$year-$(printf '%02d' $((month - 1)))
  fi

  if [ -f "$db_dest" ] && [ -f "$db_dest.month" ] && [ "$(cat "$db_dest.month")" = "$this" ]; then
    echo "The $name database of $this is installed already"
    return
  fi

  got=""
  for m in "$this" "$before"; do
    if fetch -fsSL --max-filesize 67108864 -o "$tmp/$file.mmdb.gz" \
      "https://download.db-ip.com/free/dbip-$file-lite-$m.mmdb.gz" 2> /dev/null; then
      got=$m
      break
    fi
  done
  if [ -z "$got" ]; then
    echo "tlog install: no $name database of $this or $before at DB-IP" >&2
    exit 1
  fi
  if [ -f "$db_dest.month" ] && [ "$(cat "$db_dest.month")" = "$got" ]; then
    echo "The $name database of $got is installed already"
    return
  fi

  # Unpacked no further than one byte past 256 MiB, so that a bad download can't fill the disk; then checked whole.
  gzip -dc "$tmp/$file.mmdb.gz" 2> /dev/null | head -c 268435457 > "$tmp/$file.mmdb"
  if [ "$(wc -c < "$tmp/$file.mmdb")" -gt 268435456 ]; then
    echo "tlog install: the $name database is larger than 256 MiB" >&2
    exit 1
  fi
  gzip -t "$tmp/$file.mmdb.gz"
  tlog=$dest
  [ -x "$tlog" ] || tlog=$(command -v tlog || true)
  if [ -n "$tlog" ]; then
    # A tlog from before the option can't check the file: then it isn't installed.
    if ! "$tlog" --help 2>&1 | grep -q -- "$option FILE"; then
      echo "tlog install: $tlog can't read a $name database ($option): install a newer tlog first" >&2
      exit 1
    fi
    "$tlog" summary "$option" "$tmp/$file.mmdb" - < /dev/null > /dev/null
  fi

  # In place in one step: a tlog that is running keeps the old file, the next one reads the new one.
  # A folder that is there already keeps its mode: only one made here is opened for everyone to read.
  dir=$(dirname "$db_dest")
  if [ ! -d "$dir" ]; then
    mkdir -p "$dir"
    chmod 0755 "$dir"
  fi
  install -m 0644 "$tmp/$file.mmdb" "$db_dest.new"
  mv -f "$db_dest.new" "$db_dest"
  echo "$got" > "$db_dest.month"
  echo "Installed: the $name database of $got in $db_dest (IP Geolocation by DB-IP, CC BY 4.0)"
}

[ "$install_tlog" = yes ] && install_release
[ "$countries" = yes ] && install_database country country "$geoip_dest" --geoip
[ "$asn" = yes ] && install_database ASN asn "$asn_dest" --asn
exit 0
