#!/bin/sh
# Run `vigipat collect` on a Linux host and bring its profile back:
#
#     tools/try_on.sh HOST [--user]
#
# Copies the x86_64 Linux build (made first if missing) to HOST over ssh,
# runs it as root through sudo (the agent's normal case; sudo may ask for
# a password), or as the ssh user with --user (the degraded case), and
# writes the profile to tmp/profile-HOST[-user].json. The binary and its
# output are removed from HOST afterwards. The collector only reads.
# SSH_OPTS passes options to ssh and scp (`SSH_OPTS="-J bastion"`).
#
# The remote works in a private `mktemp -d` directory (mode 700): the
# binary is not in a world-writable path where a local user could swap it
# before sudo executes it, and the profile (login users, ssh keys, sudo
# rules) is written with umask 077, readable by root only.
set -eu
host=${1:?usage: tools/try_on.sh HOST [--user]}
mode=${2:-}
# validate HOST: it is used in a local file path and in remote commands
case "$host" in
    ""|.*|-*) echo "try_on: bad host name '$host'" >&2; exit 2 ;;
    *[!a-zA-Z0-9._-]*) echo "try_on: bad host name '$host'" >&2; exit 2 ;;
esac
cd "$(dirname "$0")/.."
bin=target/x86_64-unknown-linux-gnu/release/vigipat
if [ ! -x "$bin" ]; then
    pat build --release --target x86_64-linux
fi
suffix=""
run="sudo"
if [ "$mode" = "--user" ]; then
    suffix="-user"
    run=""
fi
mkdir -p tmp
out="tmp/profile-$host$suffix.json"
# a private directory on the remote, mode 700: no symlink/race on the binary
# shellcheck disable=SC2086
remote=$(ssh ${SSH_OPTS:-} "$host" "mktemp -d /tmp/vigipat-try.XXXXXXXX") || exit 1
# shellcheck disable=SC2086
scp -q ${SSH_OPTS:-} "$bin" "$host:$remote/vigipat"
# the profile goes to a file there, so sudo's prompt and the terminal
# stay out of it; umask 077 keeps it readable by root only
# shellcheck disable=SC2086
ssh -t ${SSH_OPTS:-} "$host" "umask 077; t0=\$(date +%s%N); $run $remote/vigipat collect > $remote/profile.json 2> $remote/err; s=\$?; t1=\$(date +%s%N); cat $remote/err; echo \"collect: exit \$s, \$(( (t1 - t0) / 1000000 )) ms\"; exit \$s" || echo "vigipat exited with status $?"
# shellcheck disable=SC2086
scp -q ${SSH_OPTS:-} "$host:$remote/profile.json" "$out"
# shellcheck disable=SC2086
ssh ${SSH_OPTS:-} "$host" "rm -rf $remote"
echo "profile: $out ($(wc -c < "$out") bytes)"
if command -v python3 > /dev/null; then
    python3 - "$out" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
i = d.get("identity", {})
print(f"{i.get('hostname')}: {i.get('os_name')}, root={i.get('agent_root')}")
k = d.get("kernel", {})
print(f"kernel {k.get('running')}, reboot pending: {k.get('reboot_pending')} {k.get('reboot_reasons')}")
print(f"packages: {d.get('packages', {}).get('count')} ({d.get('packages', {}).get('manager')})")
n = d.get("network", {})
print(f"listening: {len(n.get('listening', []))} ({n.get('listening_source')}), firewall: {n.get('firewall', {}).get('source')}")
s = d.get("ssh", {})
print(f"ssh: {s.get('config_source')}, password auth {s.get('config', {}).get('passwordauthentication')}, {len(s.get('authorized_keys', []))} keys")
a = d.get("accounts", {})
print(f"login users: {len(a.get('login_users', []))}, sudo rules: {len(a.get('sudo_rules', []))}, users logged in (30 d): {len(a.get('logins', []))}")
c = d.get("containers", {})
print(f"containers running: {len(c.get('running', []))}, docker group: {c.get('docker_group')}")
print(f"errors: {len(d.get('errors', []))}")
for e in d.get("errors", []):
    print(f"  {e['probe']}: {e['step']}: {e['reason']}")
PY
fi
