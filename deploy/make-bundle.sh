#!/bin/sh
# A tarball to install the agent by hand on a machine this script cannot
# reach:
#
#     deploy/make-bundle.sh [linux|freebsd] [OUT.tar.gz]
#
# (Linux and ~/vigipat-agent.tar.gz by default; FreeBSD and OPNsense:
# ~/vigipat-agent-freebsd.tar.gz), then, on the machine: `tar xzf
# vigipat-agent.tar.gz && sudo ./vigipat-agent/install.sh`
# (deploy/install-local.sh; deploy/freebsd/install.sh, as root), which
# asks for the machine's token when it has none (`vigipat token add
# HOST` on the server). Settings: VIGIPAT_URL, VIGIPAT_CA, as
# install-agent.sh.
set -eu
os=${1:-linux}
case $os in
linux) out=${2:-$HOME/vigipat-agent.tar.gz} ;;
freebsd) out=${2:-$HOME/vigipat-agent-freebsd.tar.gz} ;;
*) echo "make-bundle: linux or freebsd, not '$os'" >&2; exit 2 ;;
esac
url=${VIGIPAT_URL:?set VIGIPAT_URL to the server URL (https://vigipat-server.example.org:8443)}
ca=${VIGIPAT_CA:-tmp/ca.pem}
cd "$(dirname "$0")/.."
if [ "$os" = freebsd ]; then
    bin=target/x86_64-unknown-freebsd/release/vigipat
else
    bin=target/x86_64-unknown-linux-gnu/release/vigipat
fi
[ -x "$bin" ] || { echo "make-bundle: build first: pat build --release --target x86_64-$os" >&2; exit 2; }
[ -r "$ca" ] || { echo "make-bundle: no CA certificate at $ca (VIGIPAT_CA)" >&2; exit 2; }
d=tmp/bundle/vigipat-agent
rm -rf tmp/bundle
mkdir -p "$d"
cp "$bin" "$d/vigipat"
cp "$ca" "$d/ca.pem"
if [ "$os" = freebsd ]; then
    cp deploy/freebsd/vigipat_agent deploy/freebsd/vigipat-agent-run deploy/freebsd/install.sh "$d/"
    cat > "$d/agent.toml" <<TOML
# vigipat agent
server = "$url"
token_file = "/usr/local/etc/vigipat/token"
ca_file = "/usr/local/etc/vigipat/ca.pem"
state = "/var/db/vigipat-agent"
interval_minutes = 60
heartbeat_hours = 24
# install the signed releases the server offers
auto_update = true
TOML
else
cp deploy/vigipat-agent.service deploy/vigipat-agent-prepare "$d/"
cp deploy/install-local.sh "$d/install.sh"
cat > "$d/agent.toml" <<TOML
# vigipat agent
server = "$url"
token_file = "/etc/vigipat/token"
ca_file = "/etc/vigipat/ca.pem"
state = "/var/lib/vigipat-agent"
interval_minutes = 60
heartbeat_hours = 24
# install the signed releases the server offers
auto_update = true
TOML
fi
COPYFILE_DISABLE=1 tar --no-xattrs -czf "$out" -C tmp/bundle vigipat-agent
echo "make-bundle: $out, vigipat $(sed -n 's/^VERSION = "\(.*\)"/\1/p' src/version.pat)"
