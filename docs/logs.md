# Logs, attacks and bans

The agent reads the machine's logs, applies its rules to each line and
sends the events they find to the server once a minute. Its local jails
read the same lines every two seconds and ban an attacking address on
the machine at once, as fail2ban does. The server keeps the events,
correlates them across the fleet, raises the attack alerts, and keeps
the list of banned addresses (brute forces, scanners, the jails' bans)
that every Linux agent applies in its own nftables table (or iptables
chain, where nft is not installed). This is the part of a traditional HIDS that
vigipat replaces with log collection, its rules, and its active
response, and it replaces fail2ban.

## What the agent reads

| Source | Linux | FreeBSD, OPNsense |
|---|---|---|
| authentication | journald (`journalctl`), else `/var/log/auth.log` or `/var/log/secure` | `/var/log/auth.log`, `/var/log/audit/latest.log`, `/var/log/system/latest.log` |
| firewall | the kernel's packet lines in journald, else `/var/log/kern.log` | `/var/log/filter/latest.log` (filterlog) |
| VPN | OpenVPN's lines in journald or syslog | `/var/log/openvpn/latest.log` |
| web | `/var/log/nginx/*access*.log`, `/var/log/apache2/*access*.log`, `/var/log/httpd/*access_log`, `/var/log/lighttpd/access.log` | `/var/log/lighttpd/latest.log`, `/var/log/nginx/*access*.log`, `/var/log/httpd-access.log` |
| mail | Postfix's smtpd in journald (`SYSLOG_IDENTIFIER` `postfix/smtpd`, `postfix/submission/smtpd`, `postfix/smtps/smtpd`), else `/var/log/mail.log` or `/var/log/maillog` | `/var/log/maillog` |

A source missing on a machine is passed over and reported as missing.
journald is read with the authentication facilities (4, 10), the
kernel's transport and Postfix's smtpd; the syslog files that copy them
are then left out.
The access logs are in the combined format (nginx's and Apache's
default, with or without a virtual host before the address); a syslog
line that wraps one (OPNsense's lighttpd) is read as well.

### Rules

Each rule gives an event: its time, the source (`auth`, `vpn`, `web`,
`fw`), the rule, the program, the client's address, the account and a
detail.

| Rule | Lines |
|---|---|
| `ssh_fail` | sshd: `Failed password`, `Failed keyboard-interactive/pam`, FreeBSD's `PAM: Authentication error` |
| `ssh_invalid_user` | sshd: `Invalid user` (its `Failed ... for invalid user` line is the same attempt) |
| `ssh_maxauth`, `ssh_preauth` | sshd: too many authentication failures; a connection closed by an authenticating user before success |
| `ssh_login` | sshd: `Accepted` |
| `sudo_fail`, `sudo_denied` | sudo: incorrect password attempts; user not in sudoers |
| `su_fail` | su: `FAILED SU`, `BAD SU` |
| `pam_fail` | pam_unix authentication failure of another service (cockpit, login, ...) |
| `passwd_change` | a password changed |
| `account_add`, `account_del`, `account_mod`, `group_add`, `group_del` | useradd, userdel, usermod, gpasswd, groupadd, groupdel |
| `gui_fail`, `gui_login` | OPNsense's web interface |
| `vpn_fail`, `vpn_login` | OpenVPN: password or certificate refused, `AUTH_FAILED`; a peer connected |
| `web_sqli`, `web_cmdi`, `web_traversal`, `web_leak` | a request with SQL injection, command injection, path traversal (plain or percent-encoded), or one asking for a secret (`/.env`, `/.git`, keys, backups) |
| `web_scan`, `web_scanner_ua` | a request for a path scanners try (`/wp-login.php`, `/phpmyadmin`); a scanner's user agent (sqlmap, nuclei, zgrab, ...) |
| `web_auth_fail`, `web_errors` | an answer 401; another answer 4xx |
| `fw_block` | a packet blocked coming in (filterlog `block,in`; a kernel line with `SRC=`, except ALLOW, ACCEPT and AUDIT prefixes) |
| `mail_auth_fail` | Postfix: `SASL LOGIN authentication failed` (and PLAIN, ...): a failed authentication, counted for brute force |
| `mail_reject` | Postfix: what fail2ban's stock `postfix` filter counts: a command rejected with a 4xx/5xx `[45][50][04]` (`Relay access denied`, `User unknown`, `Undeliverable address`, `Client host rejected`, `Helo command rejected: need fully-qualified hostname`, `Sender address rejected: Domain not found`, `Service unavailable`, ...), `improper command pipelining`, `too many errors` |
| `mail_unresolved` | Postfix: `warning: hostname NAME does not resolve to address ADDRESS` (fail2ban's `postfix-illegaladdress`) |
| `local_ban` | not a line: a ban a local jail made (below), its jail as the program |

An sshd `Failed none` and `Failed publickey` are left out: clients probe
with them before the method that works. `vigipat logs FILE [syslog|web|
journal]` prints the events the rules find in a file, one JSON line
each.

### Positions and rotation

The agent keeps each file's position in its state directory
(`logpos.json`) and journald's cursor. On its first start it reads
from the end: the past is not sent. It follows each file through
rotation: when the file at a path changes (renamed to `PATH.1` and
replaced, copied and truncated, or OPNsense's `latest.log` link moved to
the next day's file) it finishes the old file, then reads the new one
from its start. A file shorter than its position is read again from its
start. A file's identity is the SHA-256 of its first 256 bytes.

journald is read after the cursor of the last entry read
(`--after-cursor`), or with no cursor since a time (`--since`):
journalctl takes one of them, never both. The read goes back a day at
most: a cursor whose entry is older than a day gives way to `--since`
the last day (the agent was stopped longer). A cursor journalctl
refuses ("Failed to seek to cursor": its entry rotated away) is
dropped, and the reader starts again from a minute ago. Each batch
takes at most 200000 entries; the rest comes with the next.

### Batches

Every `log_interval_seconds` (60) the agent reads what is new and sends
it as one batch, `POST /api/v1/events`. Equal events (same rule,
address, account, program and status) are one, with a count and the
times of the first and the last. A batch holds at most 2000 events; the
rest goes in the next one, sent at once. When nothing happened, an empty
batch goes every `log_heartbeat_minutes` (5): the server then knows the
reader is alive.

Each batch has the reader's id (drawn at its first start) and a number.
The agent keeps the batch on disk (`logbatch.json`) and sends the same
one again until the server answers 200; the positions move then only.
The server stores a batch once: one with a number it has already taken
from that reader is acknowledged and dropped. Nothing is lost when the
server is away, and nothing is counted twice when its answer is.

```toml
# agent.toml
logs = true                  # read the logs (default)
log_interval_seconds = 60    # 10 or more
log_heartbeat_minutes = 5
# the sources instead of the defaults: journal, syslog:PATH, web:PATH
# (PATH a file or a glob)
# log_sources = ["journal", "web:/srv/www/logs/*.access.log"]
```

## Local jails

The agent counts, as it reads its logs, each address's matches of each
jail's rule; when an address reaches the jail's `maxretry` matches
within its `findtime`, the agent bans it on the machine at once, for the
jail's `bantime` (60 days at most), and the server makes it a fleet
ban, unless the jail's `fleet` is false. The jails read every
`jail_poll_seconds` (2): a file whose size is its position is not
opened; journald is read after the jails' own cursor. The batch reads the same lines again from the positions the
server acknowledged, as above: the jails' reading moves no position the
batch keeps.

A jail counts the events of decoder rules (`rules`), or web requests
by their request and answer: `statuses`, the answers it counts (a
status, or a class: `4xx`); `methods`; and either one of its `rules`
(the web rules above) or its patterns: `path`, a regular expression
(POSIX extended) the request's target matches, percent-decoded once
and in lower case; `ignore_path`, the targets it passes over;
`request`, one the request line matches as sent (`GET /.env
HTTP/1.1`, the way fail2ban's `failregex` reads it, case included). A
jail of rules with `statuses` and no `path` or `request` counts the
requests of its rules only.

| Jail | Counts | maxretry / findtime | Local ban | Fleet ban |
|---|---|---|---|---|
| `sshd` | `ssh_fail`, `ssh_invalid_user`, `ssh_maxauth`, `ssh_preauth` | 3 / 20 min | 30 d | brute force |
| `web-intrusion` | an intrusion attempt (below), any method, answered 4xx or 5xx | 1 / 5 min | 30 d | scan |
| `web-attack` | a request `web_sqli`, `web_cmdi`, `web_traversal` or `web_leak` answered 2xx (the web attack that worked, below) | 1 / 5 min | 30 d | scan |
| `web-bad-request` | a request answered 400 (nginx's answer to a request it cannot read) | 3 / 30 min | 10 d | none (`fleet = false`) |
| `mail-reject` | `mail_reject` | 5 / 24 h | 1 d | scan |
| `mail-unresolved` | `mail_unresolved` | 2 / 24 h | 1 d | scan |
| `mail-auth` | `mail_auth_fail` | 5 / 24 h | 1 d | brute force |

`sshd`, `web-bad-request`, `mail-reject` and `mail-unresolved` are
fail2ban's jails of the fleet, their failregex translated line by line,
under generic names: `sshd`, `nginx-bad-request`, `postfix-auth`
(fail2ban's stock `postfix` filter), `postfix-illegaladdress`.
`mail-auth` adds the SASL password guesses, which no fail2ban jail of
the fleet counts. A 400 may be a client's honest mistake: `web-bad-request`
bans on its machine only.

#### Intrusion attempts

A web request is a legitimate error or an intrusion attempt. An
intrusion attempt asks for what no legitimate client asks for; it is
banned on the machine at once and on the fleet. `web-intrusion` counts
the requests the web rules find an attack in (`web_sqli`, `web_cmdi`,
`web_traversal`, `web_leak`) and those whose path (the target
percent-decoded once, in lower case, before any `?`) holds:

| Family | Paths |
|---|---|
| environment files | `.env` as a file's name or extension, anywhere: `/.env`, `/app/.env.local`, `/.env.bak`, `/prod.env` |
| version control | `/.git`, `/.svn`, `/.hg`, `/.bzr`, the directory or a file in it |
| credentials and secrets | `/.aws/`, `/.ssh/`, `/.kube/`, `/.docker/`; `/id_rsa`, `/id_dsa`, `/id_ecdsa`, `/id_ed25519`; `/.htpasswd`, `/.htaccess`, `/.npmrc`, `/.pypirc`, `/.netrc`, `/.git-credentials`, `/.bash_history`; `credentials.json`, `secrets.json`, `secrets.yml`, `secrets.yaml` |
| private keys and certificates | a path ending in `.pem`, `.key`, `.p12`, `.pfx`, `.jks`, `.keystore` |
| system files | `/etc/passwd`, `/etc/shadow`, `/etc/hosts`, `/proc/self/`, `win.ini`, `boot.ini` (and every traversal, through `web_traversal`) |
| dumps and backups | a path ending in `.sql`, `.sqlite`, `.sqlite3`, `.db`, `.bak`, `.old`, `.orig`, `.swp` (with `.gz`, `.bz2`, `.xz`, `.zip`, `.tgz` or `.tar` after it), `.php~`, `.conf~`; `wp-config.php` with any suffix; the directories `/backup`, `/backups`, `/dump`, `/dumps`; `/backup.zip`, `.tar`, `.tar.gz`, `.tgz` |
| administration and debugging | `/phpinfo.php`, `/info.php`, `/actuator`, `/server-status`, `/jenkins`, `/traefik`, `/phpmyadmin`, `/pma`, `/adminer`, `/wp-login.php`, `/xmlrpc.php`, `/cgi-bin/`, `/vendor/phpunit/` |
| an API's configuration | `config.json`, `.yml`, `.yaml` or `.ini` under `/api/`. Further scanner-target paths (specific application or industry names) are added per instance as `[[jail]]` tables in `server.toml`, so the built-in defaults stay meaningful to any reader. |

`/.well-known/` is passed over: ACME's challenges, `security.txt` and
`assetlinks.json` are legitimate requests.

An intrusion attempt answered 2xx is banned too, when the web rules
find an attack in it (`web-attack`): that answer also raises the web
attack that worked (MAJOR). An administration page answered 2xx
(`/wp-login.php` on a WordPress site) and a 3xx (a redirect to HTTPS)
count for no jail.

Every other request answered 4xx is a legitimate error and bans
nothing: a missing `.json`, `.yaml`, `.yml`, `.ini`, `.conf` or `.cjs`
file, a `:port` in the target, `/private/`, any other 404. These
errors are counted on the dashboard (`web_errors`).

A `[[jail]]` named `web-bad-url` (the jail's older name) changes
`web-intrusion`.

`mail-unresolved` bans the mail servers whose reverse DNS is broken
along with the spammers: a legitimate server sending twice within a day
from such an address is banned for a day, as fail2ban does on mail1
today; `enabled = false` in a `[[jail]]` named `mail-unresolved` turns
it off.

The server's `[[jail]]` tables change them, add others and restrict one
to some machines (below).

The jails run on the Linux machines whose bans are on, once the server
answered with its list (kept in `<state>/bansdoc.json` for the next
start). A local ban spares, as the server's bans do, the loopback,
private, link-local and CGNAT addresses, the machine's own addresses,
the server's, `never_ban`, and the addresses the server spares: the
fleet's and those that logged in successfully within
`login_grace_days`, which the server's list carries (`spare`).

A local ban goes in the agent's table or chain with the server's bans,
its element's timeout the time it has left (in iptables' chain without
ipset, one rule per address, until the agent lifts it). The agent keeps
its local bans in `<state>/localbans.json` and applies them again at its
start: a reboot empties the kernel's sets, not this file. An expired
ban is dropped.

The next batch carries each local ban once (2000 at most a batch, the
rest in the next, a few seconds later), as an event `local_ban`:
its jail, its address, and `KIND SECONDS` (`brute_force 2592000`,
`scan 864000 imported`), with `local` for a ban that stays on the
machine (`scan 864000 local`). The server then:

- bans the address on the fleet: a brute force for `ban_days`, raised
  as a brute force alert (once a day an address, INFO: on the
  dashboard, `banned on bastion by its jail sshd for 30d`); a scanner (`scan` jails) for
  `scan_ban_days`, silently;
- bans an imported fail2ban ban silently, for `ban_days` (or
  `scan_ban_days`) or the time it has left when shorter;
- makes no fleet ban of a `local` ban (a jail with `fleet = false`) nor
  of a ban imported from a fail2ban web jail;
- when its own exclusions spare the address (it logged in
  successfully on a machine, it is a fleet machine's, in `never_ban`),
  bans nothing and lifts the address's local bans on every machine: the
  list carries `unban`, each address with until when its local bans are
  lifted; the agents drop them, and their jails spare it until then.

`vigipat bans remove ADDR` and the dashboard's unban lift the agents'
local bans of the address too, and spare it from their jails for 60
days; `vigipat bans add ADDR` ends that.

```toml
# agent.toml
jail_poll_seconds = 2        # 0: no local jails; else 0.5 to log_interval_seconds
```

### `[[jail]]`

```toml
# server.toml: each table changes the jail of its name, or adds one;
# the keys it gives replace the jail's
[[jail]]
name = "sshd"                # mail1: five failures within a day
machines = ["mail1"]          # the machines it applies to; all when absent
maxretry = 5
findtime = "24h"             # seconds, or 90s, 20m, 24h, 30d, 1w
bantime = "1d"

[[jail]]
name = "web-rstudio-probe"   # bastion: RStudio's start page asked for in a loop
machines = ["bastion"]
request = '^GET /rstudio/ HTTP/1\.[01]$'
statuses = [302]
maxretry = 20
findtime = 60
bantime = "7d"
kind = "scan"                # the fleet ban: brute_force (raised) or scan (silent)

[[jail]]
name = "web-app-errors"      # bans here only: no fleet ban
path = '^/app/'
statuses = ["5xx", 403]      # statuses and classes
maxretry = 10
findtime = "10m"
bantime = "1h"
kind = "scan"
fleet = false

[[jail]]
name = "mail-reject"
enabled = false              # the jail taken away
```

The keys: `name`, `rules` (decoder rules), `request`, `path`,
`ignore_path`, `statuses`, `methods`, `maxretry`, `findtime`, `bantime`, `kind`,
`fleet` (true by default; false: the jail's bans stay on the machine),
`machines`, `enabled`. The tables apply in their order over the
built-in jails; the server refuses to start on a table without a name,
an unknown key, a jail without rules or web criterion, a bad kind or a
regular expression that does not compile. Each agent gets its machine's
jails in the bans' list, whose version changes with them.

### fail2ban

While fail2ban runs (`fail2ban-client ping` answers `pong`), the
agent imports its bans at its start: `fail2ban-client
status` for the jails, then each jail's bans with the time they have
left (`fail2ban-client get JAIL banip --with-time`), else its banned
list (`status JAIL`) for the jail's whole `bantime` (`get JAIL
bantime`). It then follows `/var/log/fail2ban.log`: a `Ban` (and
`Restore Ban`, `Increase Ban`) is imported for the jail's `bantime`.
An imported ban ends at its own expiry: the agent passes over
fail2ban's `Unban` lines, which fail2ban writes for every ban it holds
when it stops (`apt purge fail2ban` among them).

Each imported ban is a local ban of the jail `fail2ban:JAIL`, for the
time it has left (60 days at most), with the exclusions above. Its kind
follows the jail's name: `scan` for a web jail (`nginx-*`, `apache-*`,
`web*`, a name with `probe`, `bad-url`, `bad-request`, `badbots`,
`botsearch`, `noscript`) and for Postfix's rejections (`postfix`,
`postfix-auth`, `postfix-illegaladdress`, `postfix-rbl`); `brute_force`
for the others (`sshd`, `postfix-sasl`, any other).

A web jail's ban stays on the machine that imported it, for the time it
has left, as fail2ban kept it: its filter (`nginx-bad-url`,
`nginx-bad-request`) counts legitimate errors with the intrusion
attempts, and an imported ban does not say which it was. The server
bans every other imported ban on the fleet silently: no Zulip message
for a thousand imported bans. Past `max_bans`, the list drops the
scanners' bans first, as always.

At its start, the server drops from the fleet's list the bans made of a
fail2ban web jail's import: those whose author is `jail fail2ban:JAIL`,
JAIL a web jail as above (`jail fail2ban:nginx-bad-url`, `jail
fail2ban:nginx`). It logs how many. The machines that imported them
keep them as local bans: no lift goes to the agents. The bans of
`sshd`'s and Postfix's imports stay on the fleet.

The server also gives each machine back the bans it imported from
fail2ban and still in force: at its first start with this (it then
writes `<data>/restore_local.done`), and on `vigipat bans restore-local
[MACHINE]`, it reads the `local_ban` events the machine sent (its day
files, `retention_days`), keeps each address imported from a
`fail2ban:JAIL` once with its latest end, and writes the list in
`<data>/logs/<machine>/restore.json`. The machine's bans' list carries
it (`restore`: an id and the bans) until the agent asks for the list
naming that id (`restored=ID`); the list is then dropped. The agent
merges it once: a ban is added when the address is not banned locally
or its ban ends sooner, with its kind and whether it is local, and as
already sent: the restore makes no fleet ban and raises nothing. The
exclusions apply as for any local ban.

To remove fail2ban from a machine:

1. Let the agent run with its jails (bans on): `vigipat events status`
   shows `fail2ban=running, imported N` once every imported ban was
   sent (`, K to send` while some wait).
2. `apt purge fail2ban` (`dnf remove 'fail2ban*'` on Rocky; its own
   nftables table or iptables chains go with it).
3. The machine's bans stay in force: the agent keeps the imported ones
   for the time they have left, and its jails ban from then on.
   `events status` shows `fail2ban=absent` once `fail2ban-client` is
   gone (`stopped` while it is installed and does not answer).

## What the server does with them

An event's time more than a minute after the server's clock (a
machine whose clock is ahead, a syslog line without its zone read in
another) is taken as the server's now: no event lies in the future of
the correlation's windows.

The server keeps each machine's events by day, in
`<data>/logs/<machine>/<YYYY-MM-DD>.jsonl`, the firewall's apart
(`<YYYY-MM-DD>.fw.jsonl`, 14 days), for `retention_days` (90). Each
machine's reader has its status (`status.json`): last batch, sources
read, missing, errors, bans. The scheduler correlates the new events
every minute.

| Alert | When | Level |
|---|---|---|
| login after failures | a login (ssh, VPN, OPNsense, dashboard) from an address with 5 failures or more, on any machine, within the hour before | CRITICAL |
| login after a scan | a login from an address found scanning within `scan_ban_days` before; with failures too, the login after failures alert names both | CRITICAL |
| new network | a user logs in from a /24 (IPv4) or /64 (IPv6) not seen for that user within 90 days; not during a machine's first 7 days, which learn | MAJOR |
| root login | root logs in over ssh from a /24 or /64 not seen for root within 90 days (as a new network, which it replaces for root); a known network raises nothing | MAJOR |
| account change | an account or group added, deleted or changed, a password changed, sudo or su refused | MAJOR |
| web attack that worked | an injection, traversal or leak answered 2xx; from an address found scanning, the alert says so (`after a scan`) | MAJOR |
| brute force | 10 failures or more from one address on one machine within 10 minutes, or failures on 2 machines or more within the hour; the address banned | INFO |

CRITICAL follows the CRITICAL flow: repeated, escalated by e-mail when
nobody acknowledges it. MAJOR and MINOR attack alerts are posted at
once, one message each, and close themselves after a day. A ban is an
action vigipat takes, not news: the brute force alert that records it
is INFO, on the dashboard, and posted on Zulip only with
`zulip_min_level = "INFO"`. An address raises one brute force alert a
day. Past `brute_alerts_per_hour` (6) brute force alerts, the next ones
go into one summary at the end of the hour. An `[[acknowledge]]` rule whose `events` names an alert's kind
(`login_after_failures`, `new_login_address`, `root_login`,
`login_after_scan`, `account_change`, `web_attack`, `brute_force`)
turns it into a question
to acknowledge, as the profile's events.

A web attack answered 2xx whose size is the size a site gives to every
path (learned from the scanners' requests answered 2xx) is a site that
answers anything with its start page: it raises nothing.

`web_allow` names the pages a site gives on purpose to paths an attack
looks for: entries `HOST PATH_PREFIX`, HOST a machine's name or `*` for
every machine. A web attack answered 2xx on that machine, to a path
starting with the prefix, raises no `web_attack` alert. The path is the
request's, its query cut; a path that climbs (`..`, `%2e`) is never
excepted, since the web server may resolve it outside the prefix. The
event is kept, counted and banned as any other: only the alert goes. On
a Zulip server, `/new/<anything>` is the page that creates an
organization, so `GET /new/.env` answers 200 with HTML, not a leak;
`web_allow = ["mail1 /new/"]` silences it on the machine `mail1`.

The scanners' requests, the 401s and the other 4xx go to the dashboard
only; the firewall's blocked packets go to the dashboard and to the scan rule.

### Scans

An address is a scanner when the firewalls blocked it on `scan_ports`
(10) distinct destination ports of one machine within `scan_minutes`
(10), a vertical scan, or on `scan_machines` (3) machines within an
hour, a sweep. The ports add up across batches: each `fw_block` event
names its first 10 ports in its detail (`tcp on eth0 ports
22,23,80 +12`) and counts them all; the server keeps up to 64 ports per
address and machine. It follows the 50000 addresses blocked last, over
the windows only.

A scanner is banned for `scan_ban_days` (3), silently: no message, no
e-mail. The Attacks page lists the scanners of the last 24 hours, and
`vigipat bans list --kind scan` their bans. A scanner keeps scanning: it
is found again, its ban renewed, a day after.

Scanners are outside addresses only. An address the bans spare
(below: loopback, private, link-local and CGNAT addresses, `never_ban`,
the fleet's addresses, the server's among them, and any address that
logged in successfully within `login_grace_days`) is not followed at
all: its blocked packets are counted on the dashboard, and it is never
recorded as a scanner. An administrator's address blocked on several
machines (a monitoring probe, a port test) raises nothing, and its
next login neither.

What a scanner does next is raised: a login from it is CRITICAL (login
after a scan), a web attack that works says it came after a scan. The
Linux machines drop a banned scanner; these alerts come from the
machines whose bans are off (OPNsense, FreeBSD, any set `bans =
false`), and from a scanner whose ban was lifted.

## Bans

A brute forcing address is banned `ban_days` (3) on every machine whose
bans are on, a scanner `scan_ban_days` (3). The ban is renewed when the
address goes on. The brute force alert says until when, or why the
address is not banned.

Each ban has its kind: `brute_force`, `scan`, or `manual` (by hand,
from the dashboard or `vigipat bans add`). A ban kept before bans had a
kind takes it from its author: `rule brute_force` is a brute force, a
user a ban by hand. An address banned again keeps the kind that goes
last when the list is full: a brute force found scanning stays a brute
force.

An address is never banned when it is loopback, private, link-local or
CGNAT; when it is in `never_ban` (the configuration's and the
dashboard's); when it is a fleet machine's (from their profiles); when
it logged in successfully within `login_grace_days` (30). The agent also
spares its own addresses and the server's. The list holds at most
`max_bans` (20000); past it, the scanners' bans go first, then the
brute forces', then the bans by hand, each kind's that expire first
before the others.

Each agent asks for the list, `GET /api/v1/bans?have=V`, after each
batch. The list has a version, `V`: the SHA-256 (16 hex digits) of the
list without its time (whether the machine's bans are on, `never_ban`,
each ban in force with its expiry and kind), so a ban made, renewed,
lifted or expired changes it, as does a change of the machine's jails
(`jails`), of the addresses its jails spare (`spare`) or of the local
bans lifted (`unban`). When the agent's version is the
server's, the answer is `{"same": true, "version", "now"}` and the
agent applies the list it kept, its times counted from the new `now`;
else the answer is the whole list with its version. An agent that sends
no version gets the whole list. The agent makes its table or chain
equal to the list at every cycle either way.
A machine's bans are on by default on Linux and off on FreeBSD and
OPNsense (OPNsense has its own blocking); the machine's page in the
dashboard or `bans = true|false` in its `[machines.NAME]` table sets
them, and a firewall machine declares `bans = false`.

The agent applies them in a table of its own, `inet vigipat`: two sets
with timeouts, `ban4` and `ban6`, and a chain on the prerouting hook at
priority -150 that drops their addresses. It makes the table equal to
the list with one `nft -f` script, applied whole or not at all: the
missing addresses added with the time they have left, the lifted ones
deleted; a table the agent did not make is made anew. The agent touches
no other table: the machine's firewall (ufw, firewalld, nftables
rules) stays as it is, and the ban table's chain drops before it. When
bans are turned off the agent deletes its table. Its state reads
`on (N)`, or `on (N, K excluded here)` when its own exclusions spared K
addresses. nftables' sets hold every kind of ban, scanners' included.

A machine without `nft` and with iptables (`iptables-save` and
`iptables-restore`; `ip6tables-save` and `ip6tables-restore` for IPv6)
applies the bans in a chain of its own, `VIGIPAT`, in the `raw` table
of iptables and of ip6tables, jumped to from the top of `PREROUTING`
(before Docker's DNAT, as the nftables chain). Each cycle reads
`iptables-save`'s raw table; when the chain differs from what it should
hold, or its jump is missing, one `iptables-restore --noflush` script
declares the chain (which empties it), adds the jump when it is
missing, and adds the rules, applied whole or not at all. The agent
writes no other chain or table. IPv6 bans on a machine without
ip6tables count as excluded here. When bans are turned off the agent
removes its chain and the jump. A machine with neither nft nor iptables
reports `bans: unsupported (no nft, no iptables)`.

With `ipset` installed, the addresses go in two ipset sets of its own,
`vigipat4` (`hash:ip family inet timeout 0 maxelem 65536`) and
`vigipat6` (`family inet6`), each element with the time its ban has
left, and the chain is one rule per family: `-A VIGIPAT -m set
--match-set vigipat4 src -j DROP` (`vigipat6` in ip6tables). Each cycle
reads `ipset save vigipat4` and applies the difference with one `ipset
-exist restore`: the missing addresses added, the renewed ones added
again with their new time, the lifted ones deleted. A `hash:ip` set of
that name without timeouts or too small is filled anew under
`vigipat4-new` and swapped with it (`ipset swap`, atomic); a set of
another type is an error to settle by hand (`ipset destroy vigipat4`).
The state reads `on (N) iptables+ipset`. When bans are turned off the
agent removes its chain, then destroys its sets.

Without ipset, the chain holds one rule `-s ADDR/32 -j DROP` (`/128`
for IPv6) per address. Every packet walks it, so it holds the brute
forces' bans and the bans by hand, not the scanners' (thousands). The
state reads `on (N) iptables`, and counts the scanners' bans left out:
`on (12, 2310 scan bans need ipset) iptables`; `apt install ipset`
applies them at the next cycle. These rules have no timeout: a ban ends
when the server's list drops it, at the agent's next cycle (a machine
that cannot reach the server keeps its bans until it can).

With `logs = false` the agent leaves its table or chain as they are;
remove them by hand:

```sh
nft delete table inet vigipat
# or, with iptables
iptables -t raw -D PREROUTING -j VIGIPAT; iptables -t raw -F VIGIPAT; iptables -t raw -X VIGIPAT
ip6tables -t raw -D PREROUTING -j VIGIPAT; ip6tables -t raw -F VIGIPAT; ip6tables -t raw -X VIGIPAT
ipset destroy vigipat4; ipset destroy vigipat6
```

The dashboard's Attacks page (permission `view`) shows the alerts of the
week, the scanners of the last 24 hours (their count, and the 20 with
most ports, then machines: why, banned or why not), the addresses that
failed most, the bans with their kind, the never-ban list and the
readers' status, and the web exceptions. Banning, lifting a ban, adding
to the never-ban list and to the web exceptions take the permission
`mitigations`; each is logged with the user. The dashboard's never-ban
blocks and web exceptions (kept in `<data>/settings.json`) add to the
file's; those from the file are shown without a remove button.

```toml
# server.toml; the values are the defaults
[attacks]
brute_failures = 10        # on one machine
brute_minutes = 10
spread_hosts = 2           # failures on this many machines
spread_minutes = 60
login_failures = 5         # before a login: CRITICAL
login_minutes = 60
new_address_days = 90
bootstrap_days = 7         # a machine's first days learn its users' networks
ban_days = 3               # 0: no bans
max_bans = 20000
never_ban = []             # addresses and CIDR blocks
login_grace_days = 30
retention_days = 90
brute_alerts_per_hour = 6
scan_ports = 10            # distinct ports blocked on one machine
scan_minutes = 10
scan_machines = 3          # machines blocked on within an hour
scan_ban_days = 3          # 0: scanners found, not banned
web_allow = []             # "HOST PATH_PREFIX": no web_attack alert there, e.g. "mail1 /new/"
```

## Commands

```
vigipat events status --config server.toml
vigipat bans list [--kind scan|brute_force|manual] --config server.toml
vigipat bans add ADDR [--days N] [--reason TEXT] --config server.toml
vigipat bans remove ADDR --config server.toml   # the agents' local bans lifted too
vigipat bans restore-local [MACHINE] --config server.toml   # fail2ban's imports given back
vigipat logs FILE [syslog|web|journal]
```

`events status` prints one line per machine: its name, its last batch
(ISO, UTC), the age of that batch in minutes, its sources, the missing
ones, its errors, its bans, and its local jails: `jails=7  local=12
fail2ban=running, imported 1313` (`jails=-` where they do not run); a
machine that never sent a batch shows `never`. The Attacks page shows
each machine's local jails: its local bans, fail2ban, and each jail's
matches since the agent started and bans in force. `bans list` prints one line per ban in force, the latest to
expire first: `ADDR  until ISO  KIND  by WHO  REASON`. `bans add`
refuses an address that is never banned.
