# The server

`vigipat` is one binary for the agent and the server. The server
receives the agents' profiles over HTTP, keeps them with their history,
loads the vulnerability feeds into an index, matches each machine's
packages against it and gives each vulnerability a level on each
machine (docs/spec.md, *How a vulnerability gets its level*).

## Commands

On vigipat-server the server runs as the user `vigipat`: run the
commands as that user (`sudo -u vigipat vigipat ...`). `server`, `token`,
`feeds`, `store`, `m365`, `user` and `bans` refuse to run as root, whose files
in the data directory would lock the server out.

```sh
vigipat server --config /etc/vigipat/server.toml        # TLS on 8443: the API, the dashboard, the alerts
vigipat alerts preview --config /etc/vigipat/server.toml # what the alerts would post now
vigipat m365 poll [HOURS] --config /etc/vigipat/server.toml # the Microsoft 365 events of the last hours
vigipat token add HOST --config /etc/vigipat/server.toml # prints a new token once
vigipat feeds fetch --config /etc/vigipat/server.toml    # downloads OSV, VuXML, KEV, EPSS
vigipat feeds load --config /etc/vigipat/server.toml     # builds the index from them
vigipat report --config /etc/vigipat/server.toml         # the fleet's threats of the moment
vigipat report HOST [--all] --config /etc/vigipat/server.toml
vigipat store HOST PROFILE.json --config /etc/vigipat/server.toml
vigipat user add NAME --can admin [--zulip EMAIL] --config /etc/vigipat/server.toml   # asks the password
vigipat user remove NAME --config /etc/vigipat/server.toml
vigipat user list --config /etc/vigipat/server.toml
vigipat events status --config /etc/vigipat/server.toml # the agents' log readers, one line each
vigipat bans list --config /etc/vigipat/server.toml
vigipat bans add ADDR [--days N] [--reason TEXT] --config /etc/vigipat/server.toml
vigipat bans remove ADDR --config /etc/vigipat/server.toml
vigipat bans restore-local [MACHINE] --config /etc/vigipat/server.toml # fail2ban's imports given back to the agents
```

- `server` listens on the configuration's `listen` addresses, over TLS
  with `[tls]` (`tls_listen`), plain HTTP on the loopback otherwise
  (tests). It also runs the scheduler (the daily feeds, the
  re-assessments, the alerts' clock and digest), reads the Zulip
  stream (docs/alerts.md) and, with `[m365]`, the Microsoft 365 audit
  log (docs/m365.md). Deployment and the full configuration:
  docs/deploy.md.
- `token add` makes a token for a machine and prints it on stdout, once;
  the server keeps its SHA-256 only. A new token replaces the machine's
  old one.
- `feeds fetch` downloads the feeds into `<data>/feeds`; `feeds load`
  builds `<data>/index` from them and prints the counts and timings.
  `vigipat server` runs both daily, at `[alerts] feeds_at`.
- `report` matches every machine that sent a profile and prints the
  threats at MAJOR and above, grouped by vulnerability, with each
  machine's level, the reasons and the action. `report HOST` gives one
  machine's exposure, its threats, and its MINOR findings counted by
  package; `--all` lists every finding.
- `store` keeps a profile from a file as if its agent had sent it.
- `user add NAME --can PERMISSIONS` adds a dashboard user, or gives an
  existing one a new password and permissions; the password (12
  characters or more) is asked twice on the terminal, echo off, or read
  on the first line of stdin without a terminal; its Argon2id hash kept in
  `<data>/users.json`. The permissions are `view` (the dashboard and the
  settings' pages), `machines`, `mitigations` and `acks` (editing those
  settings), comma-separated, or `admin` for all; an edit permission
  gives `view` too. `--zulip EMAIL` gives the user's Zulip e-mail: an
  acknowledgement from the dashboard counts as this address's
  (docs/alerts.md); a new password without it keeps the one kept, and
  an administrator sets or clears it on the settings' page. `user
  remove NAME` removes one, `user list` lists them with their
  permissions and e-mail.
- `events status` and `bans`: docs/logs.md.
- `report` and `alerts preview` read the dashboard's settings
  (`<data>/settings.json`) over the configuration, as the server does.

## The HTTP API

- `POST /api/v1/profile` with `Authorization: Bearer <token>` and the
  profile (`vigipat collect`'s JSON) as the body: `200 {"host": ...,
  "changes": n}`. The machine is the token's, never the name inside the
  profile. `401` without a known token, `400` for a body that is not a
  profile of schema 1, `413` over 16 MiB.
- `POST /api/v1/events` with the token and a batch of log events
  (docs/logs.md): `200 {"host", "seq", "stored", "duplicate"}`; `400`
  for a body that is not a batch of schema 1, `413` over 16 MiB.
- `GET /api/v1/bans[?have=V][&restored=ID]` with the token: `200
  {"enabled", "now", "never_ban", "bans": [{"addr", "expires", "kind"}],
  "jails", "spare", "unban": [{"addr", "until"}], "restore": {"id",
  "bans"}, "version"}` (`restore` while the machine has one and
  `restored` does not name it), or
  `{"same": true, "version", "now"}` when `V` is the list's version
  (docs/logs.md); `enabled` false and no bans for a machine whose bans
  are off.
- `GET /api/v1/health`: `200 ok`.
- `GET /`: the dashboard (the open alerts, one row per machine with its
  exposure) under the logo (assets/logo/vigipat-white.svg, embedded
  in the binary when it is built), to the client addresses of
  `[dashboard] allow` only, behind HTTP Basic authentication; 404 to the
  others. The user name and password are those of a user of
  `<data>/users.json`; while it holds no user, any name with the shared
  `[dashboard] password_hash` logs in with the `view` permission only
  (create a user with `vigipat user add` for edit rights).
  A name and address that fail to log in too often are locked out: 8
  failures within 10 minutes lock the pair out for 15 minutes, answered
  429 before the password is checked (src/dashlock.pat, the state in
  `<data>/logs/_dashboard/failures.json`; the name's case is ignored,
  a successful login clears the count, and a state that cannot be read
  locks no one). Behind a reverse proxy all clients share one address,
  so the lockout is per name there — it still stops a password tried
  again and again against one account. The trade-off is the classic
  one: someone who knows a name can lock its owner out for a quarter
  of an hour; delete the entry in `failures.json` to lift it at once.
- `GET /settings`: the machines' declarations, the mitigations and the
  acknowledgement rules, each with its source (the configuration file
  or the dashboard). `GET /machine/NAME`: a machine's listening sockets
  from its latest profile, each with its reach and why, and its
  declaration. Same address and login checks as `/`, permission
  `view`; the forms show to the users who may edit.
- `GET /alerts` (permission `view`): the alerts waiting for an
  acknowledgement, with who may acknowledge each.
- `POST /settings/machine/NAME` (permission `machines`),
  `POST /settings/mitigation` (`mitigations`), `POST /settings/ack`
  (`acks`), `POST /settings/user` (`name`, `zulip`; every permission),
  `POST /alerts/ack` (`id`, repeated; `acks`): the pages' forms. Each is checked in order: the client's
  address, the login (401), the permission (403), the `Origin` header
  (or without one the `Referer`) naming the request's `Host` (403), and
  the form's `csrf` token, an HMAC-SHA256 of the user's name and the
  day under `<data>/secret`, valid on its day and the next (403). A
  bad value answers 400; a change answers 303 back to its page.
- `GET /attacks` (permission `view`): the attacks page.
  `POST /attacks/ban`, `/attacks/unban`, `/attacks/never` (permission
  `mitigations`, the same checks): ban an address, lift a ban, add to
  or remove from the never-ban list; each is logged with the user.

Bodies come with a Content-Length (the agents send them so); a chunked
body is refused with 411. A TLS connection is cut after 60 s without
traffic.

## Storage

Plain files in the data directory, so that a backup is a copy of the
directory (`tar` or `rsync` of `<data>`; `feeds` and `index` can be
left out, `feeds fetch` and `feeds load` rebuild them):

```
<data>/tokens.json                      the agents' tokens: host, SHA-256, creation time (mode 600)
<data>/machines/<host>/profile.json     the latest profile
<data>/machines/<host>/history.jsonl    one line per profile that changed something
<data>/machines/<host>/seen.json        when the last profile came, from which agent version
<data>/alerts.json                      the alerts and their life (docs/alerts.md)
<data>/events.jsonl                     every security event seen
<data>/pending/<host>.jsonl             profiles received, not yet assessed, and their events
<data>/dashboard.html                   the dashboard, written after each assessment
<data>/users.json                       the dashboard's users: name, Argon2id hash, permissions, Zulip e-mail (mode 600)
<data>/ack_replies.jsonl                the dashboard's acknowledgements, until the scheduler answers them on Zulip
<data>/secret                           the key of the forms' tokens, made on first use (mode 600)
<data>/settings.json                    the settings edited in the dashboard
<data>/reassess                         a settings change waiting for the scheduler
<data>/logs/<host>/<day>.jsonl         the machine's log events of a UTC day ([attacks] retention_days)
<data>/logs/<host>/<day>.fw.jsonl      its firewall's blocked packets (14 days)
<data>/logs/_dashboard/seen.json       the dashboard logins already recorded (an hour apart)
<data>/logs/_dashboard/failures.json   the dashboard's failed logins, for the lockout (docs/deploy.md)
<data>/machines/<host>/rate.json       the machine's post rate-limit buckets (profiles, event batches)
<data>/patterns.json                   the fetched public patterns, signed (docs/patterns.md)
<data>/patterns.sig                    their signature, verified against the release key before keeping
<data>/logs/<host>/status.json         its log reader: last batch, sequence, sources, bans
<data>/logs/<host>/restore.json        the bans it imported from fail2ban, to give back once
<data>/restore_local.done              the restore made at the first start
<data>/logs/_pending/<host>.jsonl      events received, not yet correlated
<data>/logs/_hours/<hour>.json         the counts by rule and address, for the dashboard
<data>/logs/_findings/<day>.jsonl      the correlation's findings
<data>/attacks.json                    the correlation's state: failures, logins, networks seen
<data>/bans.json                       the bans
<data>/unbans.json                     the agents' local bans lifted, with until when
<data>/spare.json                      the addresses the agents' jails spare (fleet, logged in)
<data>/feeds/                           the downloaded feeds
<data>/index/                           the index built from them
```

`settings.json` overrides the configuration file entry by entry: a
machine's declaration (`reach`, `internet_ports`, `ecosystem`) replaces
its `[machines.NAME]` table whole, a mitigation its CVE's note, an
acknowledgement rule the `[[acknowledge]]` rule of the same name; an
entry the file lacks is added. Reverting an entry in the dashboard
removes it from `settings.json`, and the file's value applies again. The
scheduler reads it at each tick (15 s) and re-assesses every machine
after a change; the change is logged on stderr (journald) with the
user, the setting, and its value before and after. It raises no alert,
no event and no Zulip message.

A history line holds when the profile was received and collected, and
the changes in words: packages installed, upgraded and removed, the
running kernel, a pending reboot, listening sockets, login accounts,
administrators, the docker group, ssh keys and settings, sudo rules,
containers. A profile that changes nothing but its time adds no line.
Every file is written beside its old copy and renamed over it; the
history is appended to.

## The index

`<data>/index`, written by `feeds load` (src/feeds.pat):

- `osv-<release>.tsv`: one line per affected package of a vulnerability
  in a release: release, package, CVE, advisory, range events, the
  distribution's rating.
- `vulns.tsv`: CVE, CVSS vector, title.
- `kev.tsv`, `epss.tsv` (the CVEs of the index only), `meta.json`.

### The OSV dumps

Use the ecosystems' own dumps, `Ubuntu/all.zip`, `Debian/all.zip` and
`AlmaLinux/all.zip`
(`https://osv-vulnerabilities.storage.googleapis.com/<Ecosystem>/all.zip`).
The per-release dumps the bucket also holds (`Ubuntu:24.04:LTS/all.zip`,
`Debian:12/all.zip`) stopped in October 2024, and OSV's listing still
offers them. A record names its affected packages by release:

| Distribution | Release in OSV | Records kept | Package named |
|---|---|---|---|
| Ubuntu | `Ubuntu:24.04:LTS`, `Ubuntu:26.04:LTS` (`Ubuntu:25.10` for an interim release) | `UBUNTU-CVE-*` | source |
| Debian | `Debian:12`, `Debian:13` | `DEBIAN-CVE-*` | source |
| AlmaLinux | `AlmaLinux:9` | `ALSA-*` (its CVEs in `upstream`) | binary |

`USN-*`, `LSN-*`, `DSA-*`, `DLA-*` and `DTSA-*` repeat the per-CVE
records; `ALBA-*` and `ALEA-*` are bug fixes and enhancements. Ubuntu
Pro releases (`Ubuntu:Pro:24.04:LTS`) are not kept. Linux Mint 22 is
matched as Ubuntu 24.04.

### Matching

- Debian and Ubuntu: the installed packages grouped by source package,
  compared by source version with dpkg's order. A package whose version
  marks another release (`+deb11u2` on Debian 12, `~22.04.1` on Ubuntu
  24.04) or a third party's build (`+debian11`, `+ubuntu24.04`, as
  Zabbix's own repository builds them) is left out: the release's
  advisories do not describe it.
- FreeBSD: each package compared by its version with pkg's order.
- AlmaLinux: each binary package compared by its version with rpm's
  order, the findings grouped by source package. A fix in a module
  stream (`.module_el9...`) applies to that stream only.
- The kernel apart: the running kernel's version against its OSV
  package (`linux` or `linux-hwe-7.0` from the image's source
  `linux-signed*`; `kernel` on AlmaLinux). Installed kernels that do not
  run are not exposed; a fix installed and not running is `fixed after
  reboot`.

Version comparison is dpkg's, rpm's and pkg's own (src/vercmp.pat;
pkg's checked against `pkg version -t` on 32 pairs), checked on
their test vectors (tests/test_vercmp.pat).

### Levels

The rules are in one module, src/levels.pat, with the table they
follow at its top. The facts they weigh come from the profile
(src/exposure.pat) and the configuration: the accounts able to log in
besides the administrators, the docker group, running containers,
unprivileged user namespaces, network services that run application
code, and each listening socket with the reach the configuration
declares.

## Configuration

```toml
listen = "127.0.0.1:8740"
data = "/var/lib/vigipat"

[feeds]
osv = ["Ubuntu", "Debian", "AlmaLinux"]
ecosystems = ["Ubuntu:24.04:LTS", "Ubuntu:26.04:LTS", "Debian:12", "Debian:13", "AlmaLinux:9"]
# kev = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# epss = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

[levels]
epss = 0.1        # EPSS at or above: likely exploited
many_users = 5    # login accounts besides the administrators for a full local exposure

# each listening port's reach comes from the host firewall the agent
# reports (src/reach.pat): open to any source with a public address is
# the internet, open to listed sources is restricted, not opened is
# filtered; an unread firewall counts as the VPN. A declaration
# overrides it:
[machines.app1]
reach = "internet"          # every port: internet, vpn or internal
internet_ports = [80, 443]  # these ports from the internet

# mitigations a person checked, by CVE: they cap the level at MINOR
[mitigations]
"CVE-2024-1086" = "nf_tables blocked by modprobe.d on every machine"
```

## Sizes and timings

Measured on 2026-12-18, Apple M2 Pro, `--release`:

| Feed | Download | Kept |
|---|---|---|
| OSV Ubuntu | 971 MB (9.7 GB unzipped, 81,363 records) | 72,039 records; 681,049 rows for 24.04, 149,301 for 26.04 |
| OSV Debian | 93 MB (81,515 records) | 69,333 records; 68,164 rows for 12, 67,089 for 13 |
| OSV AlmaLinux | 8 MB (7,104 records) | 5,902 advisories; 191,467 rows for 9 |
| CISA KEV | 2 MB | 1,853 CVEs |
| EPSS | 3 MB gzipped, 429,432 CVEs | 70,106 |

Most of `feeds load` goes to Ubuntu's dump: std.zip reads it one
record at a time, and the version and binary lists, five sixths of each
record's bytes, are emptied before the JSON is parsed (without that,
the load takes twice as long: PAT_GAPS.md, gap 7). The index is 130 MB.
`report` over five machines takes 4 s.
