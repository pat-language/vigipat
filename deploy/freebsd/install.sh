#!/bin/sh
# vigipat agent on FreeBSD or OPNsense, installed by hand: run as root
# from this directory (deploy/make-bundle.sh freebsd). It asks for the
# machine's token (made on the server: `vigipat token add HOST`) when
# /usr/local/etc/vigipat/token is missing.
set -eu
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "run as root: ./install.sh" >&2; exit 1; }
etc=/usr/local/etc/vigipat
install -d -m 755 "$etc"
install -m 755 vigipat /usr/local/bin/vigipat.new && mv /usr/local/bin/vigipat.new /usr/local/bin/vigipat
install -m 644 ca.pem "$etc/ca.pem"
install -m 644 agent.toml "$etc/agent.toml"
install -d -m 755 /usr/local/libexec
install -m 755 vigipat-agent-run /usr/local/libexec/vigipat-agent-run
install -m 555 vigipat_agent /usr/local/etc/rc.d/vigipat_agent
if [ ! -s "$etc/token" ]; then
    printf "token for '%s' (paste it, then Enter): " "$(hostname -s)"
    stty -echo 2>/dev/null || true
    read -r token
    stty echo 2>/dev/null || true
    echo
    [ -n "$token" ] || { echo "no token given" >&2; exit 1; }
    (umask 077; printf '%s\n' "$token" > "$etc/token")
fi
# the probes' errors, if any
vigipat collect --compact | grep -o '"errors": *\[.*\]' | head -c 600; echo
# the first profile, then the service
vigipat agent --config "$etc/agent.toml" --once
sysrc -f /etc/rc.conf.d/vigipat_agent vigipat_agent_enable=YES
service vigipat_agent restart
sleep 2
service vigipat_agent status
