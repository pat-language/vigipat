# vigipat

<img src="assets/logo/vigipat-green-two-tone.svg" alt="vigipat" width="320">

vigipat watches a fleet of servers for security issues, in the manner of
Wazuh but focused (docs/spec.md). One binary is the agent and the server. The agent's
collector, `vigipat collect`, prints the machine's exposure profile as
one JSON document (docs/profile.md). The server receives the profiles,
loads the vulnerability feeds and gives each vulnerability its level on
each machine (docs/server.md).

## Build

vigipat is written in pat (0.7.11, commit 46f796e; `pat.toml`).

```sh
pat build --release          # target/release/vigipat, for this machine
pat test                     # parsers, version comparison, OSV, levels, the HTTP server
```

## Cross-build for the servers

The servers are Linux on x86-64. From the Mac:

```sh
pat build --release --target x86_64-linux
# -> target/x86_64-unknown-linux-gnu/release/vigipat
```

The build links with Homebrew's LLVM clang and lld (`brew install llvm
lld`) against a sysroot in `~/.pat/sysroots/x86_64-unknown-linux-gnu`
(or `$PAT_SYSROOT`): a copy of a Debian or Ubuntu machine's C library,
made once with pat's `tools/sysroot.sh <ssh host>`. The sysroot in place
is Debian 11's (glibc 2.31); the binary needs glibc 2.29 or later, and
`libc`, `libm`, `libz`, so it runs on Debian 12 and 13, Ubuntu 24.04 and
26.04, and AlmaLinux 9.

## Run

```sh
vigipat collect                    # every probe, indented JSON
vigipat collect --compact          # on one line
vigipat collect kernel ssh         # some probes only
vigipat version
```

Run it as root: `sshd -T`, /etc/shadow, sudoers, every account's
authorized_keys, the firewall ruleset and the processes behind sockets
need it. Without root each of those steps is listed in `errors` and the
rest of the profile is still collected. The collector only reads: it
runs read-only commands (`dpkg-query`, `rpm -qa`, `ss`, `ip`, `nft
list`, `iptables-save`, `sshd -T`, `last`, `docker ps`/`inspect`,
`podman ps`/`inspect`, `uname`, `hostname`) and reads files and
links; each command runs in the C locale and is killed after 60 s.

To try it on a server:

```sh
tools/try_on.sh HOST            # as root through sudo
tools/try_on.sh HOST --user     # as the ssh user
SSH_OPTS="-J bastion" tools/try_on.sh bastion3
```

It copies the Linux build over ssh, runs it, brings the profile back to
`tmp/profile-HOST.json`, prints a summary and removes its files from
the host.

## The server

```sh
vigipat token add HOST --config server.toml   # an agent's token, shown once
vigipat server --config server.toml           # TLS on 8443: API, dashboard, alerts
vigipat agent --config agent.toml             # the agent as a service
vigipat alerts preview --config server.toml   # what the alerts would post now
vigipat feeds fetch --config server.toml      # OSV, KEV, EPSS
vigipat feeds load --config server.toml       # the index
vigipat report [HOST] --config server.toml    # the threats of the moment
```

docs/server.md has the API, the storage, the configuration and the
matching; docs/alerts.md the alerts and acknowledgements;
docs/deploy.md the deployment (the CA, the units, the installer).

## Layout

- `src/main.pat`: the command line.
- `src/collect.pat`: the runner; it calls each probe in turn.
- `src/ctx.pat`: commands and files for the probes; records each failed
  step with its reason.
- `src/probe/*.pat`: one module per probe (identity, kernel, packages,
  network, firewall, ssh, accounts, containers). Each has pure parsers,
  text in and data out, and one `collect_*` function that runs the
  commands and reads the files.
- `tests/`: one test file per probe; `tests/data/` holds sample outputs
  for Ubuntu 24.04, Debian 12 and AlmaLinux 9, and hand-made OSV records
  (`tests/data/osv`). The server's tests: `test_vercmp`, `test_osv`,
  `test_levels` (hand-made profiles), `test_server`.
- The server: `src/web.pat` and `src/http.pat` (HTTP), `src/store.pat`
  (tokens, profiles, history; `src/history.pat` for the changes),
  `src/config.pat`, `src/feeds.pat` and `src/osv.pat` (the feeds and the
  index), `src/vercmp.pat` (dpkg's and rpm's version order),
  `src/matcher.pat`, `src/exposure.pat`, `src/levels.pat` (the level
  rules), `src/report.pat`.
- `PAT_GAPS.md`: what pat lacked and how vigipat works around it; each
  workaround is marked `# pat gap N` in the code.

## History

The git history starts at the initial public release (0.4.0): the
earlier development history was not published, as it named internal
machines and addresses.

## Credits

Logo by Benjamin Duplan (`assets/logo/`).

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or
  <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or
  <http://opensource.org/licenses/MIT>)

The logo, by Benjamin Duplan (`assets/logo/`), is under the same licence.
