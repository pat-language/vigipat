#!/bin/sh
# vigipat agent, installed by hand: run as root from this directory.
# It asks for the machine's token (made on vigipat-server) when
# /etc/vigipat/token is missing.
set -eu
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "run as root: sudo ./install.sh" >&2; exit 1; }
install -d -m 755 /etc/vigipat
install -m 755 vigipat /usr/local/bin/vigipat.new && mv /usr/local/bin/vigipat.new /usr/local/bin/vigipat
install -m 644 ca.pem /etc/vigipat/ca.pem
install -m 644 agent.toml /etc/vigipat/agent.toml
install -m 644 vigipat-agent.service /etc/systemd/system/vigipat-agent.service
install -d -m 755 /usr/local/libexec
install -m 755 vigipat-agent-prepare /usr/local/libexec/vigipat-agent-prepare
systemctl daemon-reload
if [ ! -s /etc/vigipat/token ]; then
    printf "token for '%s' (paste it, then Enter): " "$(hostname -s)"
    stty -echo 2>/dev/null || true
    read -r token
    stty echo 2>/dev/null || true
    echo
    [ -n "$token" ] || { echo "no token given" >&2; exit 1; }
    (umask 077; printf '%s\n' "$token" > /etc/vigipat/token)
fi
# every probe under the unit's hardening, compared with an unconfined run
vigipat collect --compact > /tmp/vigipat-free.json
systemd-run --quiet --wait --pipe --collect -p ProtectSystem=strict -p ProtectHome=read-only \
    -p NoNewPrivileges=yes -p PrivateTmp=yes /usr/local/bin/vigipat collect --compact > /tmp/vigipat-sandbox.json
for f in free sandbox; do printf "%s: " $f; grep -o '"errors": *\[.*\]' /tmp/vigipat-$f.json | head -c 600; echo; done
rm -f /tmp/vigipat-free.json /tmp/vigipat-sandbox.json
# the first profile, then the service
vigipat agent --config /etc/vigipat/agent.toml --once
systemctl enable --now vigipat-agent.service
systemctl restart vigipat-agent.service
systemctl --no-pager --lines=3 status vigipat-agent.service
