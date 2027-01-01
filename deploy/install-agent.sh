#!/bin/sh
# Install or update vigipat's agent on a Linux host, over ssh with sudo:
#
#     deploy/install-agent.sh HOST [--new-token]
#
# HOST is a plain host name (letters, digits, '-', '.', '_'), not
# user@host: it is validated before it is interpolated into remote
# commands (valid_name below).
#
# - copies the x86_64 Linux build (made first if missing) to
#   /usr/local/bin/vigipat;
# - writes /etc/vigipat/agent.toml (the server's URL, the token and CA
#   files) and copies the private CA to /etc/vigipat/ca.pem;
# - makes the machine's token on the server (`vigipat token add HOST`,
#   over ssh to $VIGIPAT_SERVER_SSH) and writes it to /etc/vigipat/token,
#   mode 600, when the host has none yet or with --new-token: the token
#   goes from the server to the host through this script's pipe only;
# - installs deploy/vigipat-agent.service and the script it runs first,
#   deploy/vigipat-agent-prepare (the binary in the state directory,
#   which the agent's self-update replaces), then checks that every probe
#   works under its hardening (a collection in the same sandbox, its
#   errors compared with an unconfined one), sends a first profile and
#   starts the service.
#
# Settings, from the environment:
#   VIGIPAT_URL         the server's URL, required (https://vigipat-server.example.org:8443)
#   VIGIPAT_CA          the private CA's certificate, a local file (tmp/ca.pem)
#   VIGIPAT_SERVER_SSH  the server's ssh name, required (vigipat-server)
#   VIGIPAT_SERVER_CONF the server's configuration (/etc/vigipat/server.toml)
#   SSH_OPTS            options for ssh and scp to HOST (`-J bastion`); the server is reached directly
set -eu
host=${1:?usage: deploy/install-agent.sh HOST [--new-token]}
new_token=${2:-}
url=${VIGIPAT_URL:?set VIGIPAT_URL to the server URL (https://vigipat-server.example.org:8443)}
ca=${VIGIPAT_CA:-tmp/ca.pem}
server_ssh=${VIGIPAT_SERVER_SSH:?set VIGIPAT_SERVER_SSH to the server ssh name}
server_conf=${VIGIPAT_SERVER_CONF:-/etc/vigipat/server.toml}

# a name the server accepts (src/store.pat valid_host): letters, digits,
# '-', '.', '_', not starting with '.' or '-'.  Both the ssh target and
# the host's own hostname are validated against this charset before they
# are used anywhere: they are interpolated into remote shell commands,
# and an unvalidated name would let a compromised or DHCP-controlled
# host inject commands on the server or on the target.
valid_name() {
    case "$1" in
        ""|.*|-*) return 1 ;;
        *[!a-zA-Z0-9._-]*) return 1 ;;
        *) return 0 ;;
    esac
}
valid_name "$host" || { echo "install-agent: '$host' is not a valid host name (letters, digits, '-', '.', '_')" >&2; exit 2; }

cd "$(dirname "$0")/.."
bin=target/x86_64-unknown-linux-gnu/release/vigipat
if [ ! -x "$bin" ]; then
    pat build --release --target x86_64-linux
fi
[ -r "$ca" ] || { echo "install-agent: no CA certificate at $ca (VIGIPAT_CA)" >&2; exit 2; }
# the agent's name on the server: the host's own short name
name=$(ssh ${SSH_OPTS:-} "$host" hostname -s)
valid_name "$name" || { echo "install-agent: the host's name '$name' is not valid (letters, digits, '-', '.', '_'): refusing to continue" >&2; exit 2; }
echo "install-agent: $host is '$name' for the server"
# shellcheck disable=SC2086
tmp=$(ssh ${SSH_OPTS:-} "$host" "mktemp -d /tmp/vigipat-install.XXXXXX")
# shellcheck disable=SC2086
scp -q ${SSH_OPTS:-} "$bin" "$ca" deploy/vigipat-agent.service deploy/vigipat-agent-prepare "$host:$tmp/"
# the agent's configuration, written to a private temporary file (mktemp:
# a predictable /tmp name would let another local user read or replace it)
agent_toml=$(mktemp /tmp/vigipat-agent.toml.XXXXXX)
cat > "$agent_toml" <<TOML
# vigipat agent (deploy/install-agent.sh)
server = "$url"
token_file = "/etc/vigipat/token"
ca_file = "/etc/vigipat/ca.pem"
state = "/var/lib/vigipat-agent"
interval_minutes = 60
heartbeat_hours = 24
# install the signed releases the server offers
auto_update = true
TOML
# shellcheck disable=SC2086
scp -q ${SSH_OPTS:-} "$agent_toml" "$host:$tmp/agent.toml"
rm -f "$agent_toml"
# shellcheck disable=SC2086
ssh -t ${SSH_OPTS:-} "$host" "sudo sh -euc '
install -d -m 755 /etc/vigipat
install -m 755 $tmp/vigipat /usr/local/bin/vigipat.new && mv /usr/local/bin/vigipat.new /usr/local/bin/vigipat
install -m 644 $tmp/$(basename "$ca") /etc/vigipat/ca.pem
install -m 644 $tmp/agent.toml /etc/vigipat/agent.toml
install -m 644 $tmp/vigipat-agent.service /etc/systemd/system/vigipat-agent.service
install -d -m 755 /usr/local/libexec
install -m 755 $tmp/vigipat-agent-prepare /usr/local/libexec/vigipat-agent-prepare
rm -rf $tmp
systemctl daemon-reload
'"
# the token: made on the server, written on the host, never on disk here
# shellcheck disable=SC2086
has_token=$(ssh ${SSH_OPTS:-} "$host" "sudo test -s /etc/vigipat/token && echo yes || echo no")
if [ "$has_token" = no ] || [ "$new_token" = "--new-token" ]; then
    # shellcheck disable=SC2086
    ssh "$server_ssh" "sudo -u vigipat /usr/local/bin/vigipat token add $name --config $server_conf" 2>/dev/null \
        | ssh ${SSH_OPTS:-} "$host" "sudo sh -c 'umask 077; cat > /etc/vigipat/token.new && test -s /etc/vigipat/token.new && mv /etc/vigipat/token.new /etc/vigipat/token'"
    echo "install-agent: a new token for $name written to $host:/etc/vigipat/token"
fi
# every probe under the unit's hardening: the sandbox's errors against
# an unconfined run's
# shellcheck disable=SC2086
ssh -t ${SSH_OPTS:-} "$host" "sudo sh -euc '
/usr/local/bin/vigipat collect --compact > /tmp/vigipat-free.json
systemd-run --quiet --wait --pipe --collect -p ProtectSystem=strict -p ProtectHome=read-only -p NoNewPrivileges=yes -p PrivateTmp=yes -p ProtectKernelTunables=yes -p ProtectKernelModules=yes -p ProtectControlGroups=yes -p LockPersonality=yes -p RestrictSUIDSGID=yes -p UMask=0077 -p RestrictNamespaces=yes -p \"RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK\" -p PrivateDevices=yes /usr/local/bin/vigipat collect --compact > /tmp/vigipat-sandbox.json
for f in free sandbox; do printf \"%s: \" \$f; grep -o \"\\\"errors\\\": *\\[.*\\]\" /tmp/vigipat-\$f.json | head -c 600; echo; done
if [ \"\$(grep -o \"\\\"errors\\\": *\\[.*\\]\" /tmp/vigipat-free.json)\" != \"\$(grep -o \"\\\"errors\\\": *\\[.*\\]\" /tmp/vigipat-sandbox.json)\" ]; then echo \"install-agent: the hardening changes what the probes see (above)\"; fi
rm -f /tmp/vigipat-free.json /tmp/vigipat-sandbox.json
/usr/local/bin/vigipat agent --config /etc/vigipat/agent.toml --once
systemctl enable --now vigipat-agent.service
systemctl restart vigipat-agent.service
systemctl --no-pager --lines=5 status vigipat-agent.service
'"
