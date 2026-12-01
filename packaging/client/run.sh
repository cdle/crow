#!/bin/sh
set -eu
umask 077
base=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$base"
[ "$(uname -s)" = Linux ] || { echo 'Linux is required.' >&2; exit 1; }
case "$(uname -m)" in x86_64|amd64) ;; *) echo 'amd64 / x86_64 is required.' >&2; exit 1 ;; esac
sha256sum -c SHA256SUMS
mkdir -p state
chmod 0700 state
exec ./crow run -config client.json
