#!/bin/sh
# Sign the builds and put them on the server, where the agents fetch them
# (`auto_update`):
#
#     deploy/publish-release.sh [linux] [freebsd]     # both by default
#
# linux: the x86_64 Linux build (linux-x86_64); freebsd: the x86_64
# FreeBSD build, for FreeBSD and OPNsense (freebsd-x86_64).
# The signing key stays on this machine ($VIGIPAT_RELEASE_KEY,
# ~/.config/vigipat/release.key by default); the server gets the binary,
# its manifest and the manifest's signature, in
# /var/lib/vigipat/releases/<platform>/, the manifest last so that an
# agent never sees a manifest without its binary.
#
# Settings, from the environment:
#   VIGIPAT_RELEASE_KEY the signing key (~/.config/vigipat/release.key)
#   VIGIPAT_SERVER_SSH  the server's ssh name, required
#   SSH_OPTS            options for ssh and scp to the server (`-J bastion`)
set -eu
key=${VIGIPAT_RELEASE_KEY:-$HOME/.config/vigipat/release.key}
server_ssh=${VIGIPAT_SERVER_SSH:?set VIGIPAT_SERVER_SSH to the server ssh name}
cd "$(dirname "$0")/.."
oses=${*:-linux freebsd}
[ -x target/release/vigipat ] || { echo "publish-release: build first: pat build --release" >&2; exit 2; }
rm -rf tmp/releases
for os in $oses; do
    case $os in
    linux) bin=target/x86_64-unknown-linux-gnu/release/vigipat ;;
    freebsd) bin=target/x86_64-unknown-freebsd/release/vigipat ;;
    *) echo "publish-release: linux or freebsd, not '$os'" >&2; exit 2 ;;
    esac
    [ -x "$bin" ] || { echo "publish-release: build first: pat build --release --target x86_64-$os" >&2; exit 2; }
    p=$os-x86_64
    target/release/vigipat release sign --key "$key" --binary "$bin" --platform "$p" --out tmp/releases
    # shellcheck disable=SC2086
    tmp=$(ssh ${SSH_OPTS:-} "$server_ssh" "mktemp -d /tmp/vigipat-release.XXXXXX")
    # shellcheck disable=SC2086
    scp -q ${SSH_OPTS:-} "tmp/releases/$p/vigipat" "tmp/releases/$p/manifest.json" "tmp/releases/$p/manifest.sig" "$server_ssh:$tmp/"
    # shellcheck disable=SC2086
    ssh ${SSH_OPTS:-} "$server_ssh" "sudo sh -euc '
d=/var/lib/vigipat/releases/$p
install -d -o vigipat -g vigipat -m 755 /var/lib/vigipat/releases \$d
install -o vigipat -g vigipat -m 644 $tmp/vigipat \$d/vigipat.new && mv \$d/vigipat.new \$d/vigipat
install -o vigipat -g vigipat -m 644 $tmp/manifest.sig \$d/manifest.sig
install -o vigipat -g vigipat -m 644 $tmp/manifest.json \$d/manifest.json.new && mv \$d/manifest.json.new \$d/manifest.json
rm -rf $tmp
cat \$d/manifest.json
'"
done
