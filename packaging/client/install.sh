#!/bin/sh
set -eu
umask 077
fail() { printf '%s\n' "$*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || fail 'Run this installer as root: sudo sh ./install.sh'
[ "$(uname -s)" = Linux ] || fail 'This package requires Linux.'
case "$(uname -m)" in x86_64|amd64) ;; *) fail 'This package requires amd64 / x86_64.' ;; esac
base=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
for cmd in systemctl getent groupadd useradd install sha256sum sed; do
    command -v "$cmd" >/dev/null 2>&1 || fail "Missing command: $cmd"
done
[ -d /run/systemd/system ] || fail 'A running systemd host is required. For manual use, run ./run.sh.'
[ ! -e /etc/crow/server.json ] || fail 'A Crow B configuration already exists on this machine.'
if systemctl is-active --quiet crow-server.service; then
    fail 'A Crow B service is already running on this machine.'
fi
(cd "$base" && sha256sum -c SHA256SUMS)
if ! getent group crow >/dev/null; then groupadd --system crow; fi
if ! getent passwd crow >/dev/null; then
    useradd --system --gid crow --home-dir /var/lib/crow --no-create-home --shell /usr/sbin/nologin crow
fi
[ "$(id -u crow)" != 0 ] || fail 'The crow service account must be unprivileged.'
install -d -m 0755 -o root -g root /opt/crow
install -d -m 0750 -o root -g crow /etc/crow
install -d -m 0700 -o crow -g crow /var/lib/crow
install -d -m 0700 -o root -g root /var/backups/crow
backup=/var/backups/crow/client-before-install-$(date +%Y%m%d%H%M%S)-$$
if [ -f /etc/crow/client.json ] || [ -f /etc/crow/ca.pem ]; then
    install -d -m 0700 -o root -g root "$backup"
    for f in client.json ca.pem; do
        if [ -f "/etc/crow/$f" ]; then cp -p "/etc/crow/$f" "$backup/$f"; fi
    done
    printf 'Previous configuration: %s\n' "$backup"
fi
if systemctl is-active --quiet crow-client.service; then systemctl stop crow-client.service; fi
install -m 0755 -o root -g root "$base/crow" /opt/crow/crow
if [ -f "$base/ca.pem" ]; then
    install -m 0640 -o root -g crow "$base/ca.pem" /etc/crow/ca.pem
fi
temp_config=$(mktemp /etc/crow/client.json.XXXXXX)
trap 'rm -f "$temp_config"' EXIT HUP INT TERM
sed -e 's@"state_file": "state/identity.state.json"@"state_file": "/var/lib/crow/identity.state.json"@' \
    -e 's@"ca_file": "ca.pem"@"ca_file": "/etc/crow/ca.pem"@' \
    "$base/client.json" > "$temp_config"
chown root:crow "$temp_config"
chmod 0640 "$temp_config"
/opt/crow/crow check -config "$temp_config"
mv "$temp_config" /etc/crow/client.json
trap - EXIT HUP INT TERM
install -m 0644 -o root -g root "$base/crow-client.service" /etc/systemd/system/crow-client.service
if command -v systemd-analyze >/dev/null 2>&1; then
    systemd-analyze verify /etc/systemd/system/crow-client.service
fi
systemctl daemon-reload
systemctl enable --now crow-client.service
sleep 1
systemctl is-active --quiet crow-client.service || fail 'Service startup failed. Inspect: journalctl -u crow-client -n 50'
printf '\nCrow A is installed. SOCKS5: 127.0.0.1:1080\n'
printf 'Check assigned IP: journalctl -u crow-client -n 30 --no-pager\n'
printf 'Look for: reverse carrier connected ... virtual_ip=10.253.240.x\n'
printf 'Identity is preserved at /var/lib/crow/identity.state.json\n'
