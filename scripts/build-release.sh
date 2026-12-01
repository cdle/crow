#!/bin/sh
set -eu

# Build one deterministic, self-contained Crow release archive.
# Usage: build-release.sh VERSION GOOS GOARCH OUTPUT_DIR
if [ "$#" -ne 4 ]; then
  echo "usage: $0 VERSION GOOS GOARCH OUTPUT_DIR" >&2
  exit 2
fi
version=$1
goos=$2
goarch=$3
out=$4
case "$version" in *[!0-9A-Za-z.+-]*) echo "invalid release tag characters" >&2; exit 2 ;; esac
if [ "${#version}" -gt 128 ]; then echo "release tag exceeds 128 characters" >&2; exit 2; fi
if ! printf '%s\n' "$version" | LC_ALL=C grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-((0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?(\+([0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*))?$'; then
  echo "version must be a v-prefixed semantic version" >&2
  exit 2
fi
case "$goos" in linux|darwin|windows) ;; *) echo "unsupported GOOS" >&2; exit 2 ;; esac
case "$goarch" in amd64|arm64) ;; *) echo "unsupported GOARCH" >&2; exit 2 ;; esac

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
mkdir -p "$out"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/crow-release.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM
name=crow
[ "$goos" = windows ] && name=crow.exe
binary="$tmp/$name"
archive="$out/crow-${goos}-${goarch}.tar.gz"
CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" go build -tags with_gvisor -trimpath \
  -ldflags "-s -w -X main.version=$version" -o "$binary" "$root/cmd/crow"
chmod 0700 "$binary"
# The archive contains exactly one regular root-level executable. GNU tar is used
# by the Linux Actions runner; fixed metadata keeps SHA256SUMS reproducible.
COPYFILE_DISABLE=1 tar --format=ustar --sort=name --mtime='UTC 1970-01-01' --owner=0 --group=0 --numeric-owner \
  -czf "$archive" -C "$tmp" "$name"
chmod 0644 "$archive"
