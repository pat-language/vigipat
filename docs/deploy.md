# Deploying vigipat

The server runs on vigipat-server and serves the agents' API and the
dashboard over TLS on port 8443, with a private CA. The agents run as a
systemd service on each Linux machine. The alerts go to Zulip, the
escalations by e-mail.

## The private CA and the server's certificate

pat's std.crypto makes no RSA or ECDSA key and no X.509 certificate, so
vigipat has no `ca` command: two openssl commands make them (OpenSSL 3,
as on Ubuntu 24.04), on a machine kept for it, the CA's key staying
there:

```sh
# the CA, ten years
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout ca.key -out ca.pem -days 3650 -subj "/CN=vigipat CA"
# the server's certificate, signed by it, for its names and addresses
openssl req -x509 -CA ca.pem -CAkey ca.key \
    -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout server.key -out server.pem -days 825 -subj "/CN=vigipat-server.example.org" \
    -addext "subjectAltName=DNS:vigipat-server.example.org,IP:192.0.2.10" \
    -addext "basicConstraints=critical,CA:FALSE" -addext "extendedKeyUsage=serverAuth"
```

The agents name the server as the certificate does (`server =
"https://vigipat-server.example.org:8443"`); an IP address in the URL works
when the certificate lists it. tests/data/tls holds a test CA made by
these commands.

On vigipat-server: `server.pem` to /etc/vigipat/server.pem (644),
`server.key` to /etc/vigipat/server.key (root, 600). `ca.pem` goes to
every agent.

## The server

```sh
sudo useradd --system --home /var/lib/vigipat --shell /usr/sbin/nologin vigipat
sudo install -m 755 vigipat /usr/local/bin/vigipat
sudo install -m 644 server.toml /etc/vigipat/server.toml
sudo install -m 644 deploy/vigipat-server.service /etc/systemd/system/
vigipat password   # asks the dashboard's password, prints its hash for server.toml
sudo systemctl daemon-reload && sudo systemctl enable --now vigipat-server
sudo ufw allow from <fleet address> to any port 8443 proto tcp   # one rule per machine outside the VPN
```

The unit runs as `vigipat`; the secrets stay root's (mode 600) and
systemd hands the service a copy (`LoadCredential`) in
/run/credentials/vigipat-server.service, which the configuration names.

- `/etc/vigipat/zulip.env`: `EMAIL=` and `API_KEY=`, the bot's.
- `/etc/vigipat/email.env`: `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`,
  `SMTP_PASSWORD`; `FROM` is optional and defaults to `SMTP_USER`.
  Microsoft 365: `SMTP_HOST=smtp.office365.com`, `SMTP_PORT=587`
  (STARTTLS, then AUTH LOGIN), and no other From address than the login
  (365 refuses it: SendAsDenied). Port 465 is TLS from the start.
- `/etc/vigipat/m365.env`: `TENANT_ID`, `CLIENT_ID`, `CLIENT_SECRET`,
  the app the Microsoft 365 connector reads the audit log with
  (docs/m365.md).

### server.toml

```toml
# the agents' API and the dashboard on every address; the dashboard
# answers to the VPN's clients only ([dashboard] allow)
listen = "0.0.0.0:8443"
data = "/var/lib/vigipat"

[tls]
cert = "/etc/vigipat/server.pem"
key = "/run/credentials/vigipat-server.service/server.key"

[feeds]
osv = ["Ubuntu", "Debian", "AlmaLinux"]
ecosystems = ["Ubuntu:24.04:LTS", "Ubuntu:26.04:LTS", "Debian:12", "Debian:13", "AlmaLinux:9"]

[levels]
epss = 0.1
many_users = 5

[alerts]
language = "fr"          # or "en"
repeat_hours = 4         # a CRITICAL alert again, until acknowledged or resolved
escalate_hours = 8       # an unacknowledged CRITICAL alert e-mailed
digest_at = "09:00"      # the daily MAJOR digest, local time
feeds_at = "04:30"       # the daily feeds fetch and load, local time
zulip_min_level = "MINOR"   # the lowest level posted on Zulip; INFO (the bans) stays on the dashboard

[zulip]
site = "https://zulip.example.org"
env = "/run/credentials/vigipat-server.service/zulip.env"
stream = "security"
digest_topic = "digest"
ack_emoji = ""           # the reaction that acknowledges; "" for none (default-deny)
ack_users = []           # who may acknowledge a CRITICAL vulnerability: no one when empty (default-deny)

[email]
env = "/run/credentials/vigipat-server.service/email.env"
to = ["admin@example.org"]

[m365]                   # docs/m365.md
env = "/run/credentials/vigipat-server.service/m365.env"
admins = ["admin@example.org"]

[dashboard]
allow = ["10.200.0.0/24"]  # the client addresses it answers to
password_hash = "$argon2id$v=19$m=65536,t=3,p=4$..."   # vigipat password

# machines: the host firewall the agent reports gives each port's reach;
# a declaration overrides it
[machines.app1]
internet_ports = [80, 443]
# a port on one protocol, and on one listening address: edge1's OpenVPN on
# its WAN address, not the web interface on 0.0.0.0:443
[machines.edge1]
internet_ports = ["udp/80", "tcp/443@192.0.2.20"]

[mitigations]
# "CVE-2024-1086" = "nf_tables blocked by modprobe.d on every machine"

[attacks]                # docs/logs.md
never_ban = []           # addresses and CIDR blocks
# the web attack alerts' exceptions, "HOST PATH_PREFIX" (HOST a machine or
# "*"): a web attack answered 2xx under the prefix raises no alert, its
# bans and scan counting stay. Zulip answers 200 to /new/<anything>, its
# organization-creation page, so GET /new/.env on mail1 is no leak
web_allow = ["mail1 /new/"]

[[acknowledge]]
name = "root-key"
events = ["root_key_added"]
users = ["operator@example.org", "admin@example.org"]
delay_hours = 4

[[acknowledge]]
name = "admins"
events = ["admin_added", "login_added"]
users = ["operator@example.org", "admin@example.org"]
delay_hours = 24

[[acknowledge]]
name = "new-port"
events = ["port_opened"]
hosts = []               # every machine
contains = "tcp/"        # TCP only: NFS's UDP ports move at each restart
users = ["operator@example.org", "admin@example.org"]
delay_hours = 24

[[acknowledge]]
name = "m365-admin"
events = ["m365_admin_signin", "m365_admin_failed"]
users = ["operator@example.org", "admin@example.org"]
delay_hours = 4

[[acknowledge]]
name = "m365-changes"
events = [
    "m365_role_added",
    "m365_app_consent",
    "m365_app_credentials",
    "m365_mfa_disabled",
    "m365_user_added",
    "m365_domain",
    "m365_mail_forward",
    "m365_mailbox_access",
]
users = ["operator@example.org", "admin@example.org"]
delay_hours = 24

[[acknowledge]]
name = "m365-microsoft-alerts"
events = ["m365_security_alert", "m365_dlp"]
users = ["operator@example.org", "admin@example.org"]
delay_hours = 8
```

**The dashboard's address check.** The dashboard answers to the
clients whose address is in `allow`, and 404 to the others: with
`allow = ["10.200.0.0/24"]`, a client reaches it only through the VPN,
whatever address it connects to. The agents' API answers every
address the firewall lets through.

## The dashboard behind nginx

The dashboard is https://vigipat.example.org/, through nginx on the
server's port 443, which the firewall opens to the VPN only. nginx can
share 443 by name (SNI, `ssl_preread`) without decrypting, routing each
hostname to its own backend. The vigipat site holds Let's Encrypt's
certificate and forwards to vigipat on 8443, checking vigipat's
certificate against the private CA; vigipat's `[dashboard]
allow = ["127.0.0.1"]` makes nginx the dashboard's only way in.

- deploy/nginx/443-sni.conf: /etc/nginx/streams-enabled/, included by a
  top-level `stream { include /etc/nginx/streams-enabled/*.conf; }` in
  nginx.conf (packages nginx and libnginx-mod-stream). Optional: only
  needed when sharing 443 with other services.
- deploy/nginx/vigipat-site.conf: /etc/nginx/sites-available/vigipat,
  linked from sites-enabled; the default site removed.
- The certificate: `certbot certonly --standalone -d vigipat.example.org`.
  certbot's standalone server answers on port 80, which the pre and post
  hooks in /etc/letsencrypt/renewal-hooks open and close. Each deploy hook
  acts on its own certificate only (`$RENEWED_LINEAGE`): a hook reloads
  nginx after renewal.
- The dashboard's shared password: /etc/vigipat/dashboard.password
  (root, 600); its hash is in server.toml. It logs in, with any user
  name, with the `view` permission only, while the server keeps no
  dashboard user.

## The dashboard's users and settings

Each person gets a user of their own, with the permissions it needs:

```sh
sudo -u vigipat vigipat user add operator --can admin --config /etc/vigipat/server.toml
sudo -u vigipat vigipat user add admin --can view --config /etc/vigipat/server.toml
sudo -u vigipat vigipat user list --config /etc/vigipat/server.toml
```

On a terminal, `user add` and `password` ask the password twice, without
showing it. From another machine, give `ssh` a terminal (`ssh -t
vigipat-server sudo -u vigipat vigipat user add …`). Without a terminal
they read the password on the first line of stdin (`< password-file`).

The first user added closes the shared password: from then on only the
users' own passwords log in. Removing the last user opens it again
(with `view` only). Permissions: `view`; `machines`, `mitigations`,
`acks` to edit those settings; `admin` for all.

The settings' page (https://vigipat.example.org/settings, linked from the
dashboard's header) and each machine's page (a machine's name on the
dashboard) edit the machines' reach and internet ports, the
mitigations and the acknowledgement rules; the Attacks page
(https://vigipat.example.org/attacks) edits the never-ban list and the web
exceptions (`[attacks] web_allow`). On a machine's page each
listening socket has a selector: *as the host firewall says* or
*internet*. *internet* declares `PROTO/PORT@ADDRESS` for a socket bound
to one address, `PROTO/PORT` for one bound to every address (`0.0.0.0`,
`::`, `*`); the further ports field keeps the declarations no socket
listens on (a port forwarded to another machine). The edits are kept
in /var/lib/vigipat/settings.json, written by the server;
/etc/vigipat/server.toml stays as written, and each entry shows
whether it comes from it or from the dashboard. The forms work through
nginx as configured here: it passes the `Host` header, which the forms'
`Origin` check compares with.

## The agents

```sh
VIGIPAT_CA=tmp/ca.pem deploy/install-agent.sh app1
```

`deploy/install-agent.sh HOST [--new-token]`, over ssh with sudo:
copies the binary, /etc/vigipat/agent.toml and the CA; makes the
machine's token on the server (`vigipat token add`, over ssh to
vigipat-server) and writes it to /etc/vigipat/token, mode 600, the
token passing through the script's pipe only; installs
`deploy/vigipat-agent.service` and `deploy/vigipat-agent-prepare`; runs one collection under the unit's
hardening and one without, and prints both error lists (they must be
the same); sends a first profile (`vigipat agent --once`) and starts
the service. Settings: `VIGIPAT_URL`, `VIGIPAT_CA`,
`VIGIPAT_SERVER_SSH`, `VIGIPAT_SERVER_CONF`, `SSH_OPTS`.

### agent.toml

```toml
server = "https://vigipat-server.example.org:8443"
token_file = "/etc/vigipat/token"     # mode 600: the agent refuses another
ca_file = "/etc/vigipat/ca.pem"
state = "/var/lib/vigipat-agent"
interval_minutes = 60
heartbeat_hours = 24
auto_update = true                    # install the signed releases the server offers
logs = true                           # read the logs, apply the bans (docs/logs.md)
log_interval_seconds = 60
jail_poll_seconds = 2                 # the local jails (docs/logs.md); 0: none
```

The agent collects at start and every `interval_minutes`, and sends
the profile when it changed (history.pat's changes: packages, kernel,
ports, accounts, keys, ...) or `heartbeat_hours` after the last one
sent. Between two collections it looks at the package database every
minute and collects as soon as it changed and then stayed still for a
minute: an upgrade closes its alerts within about two minutes. A failed
send is tried six times, 30 s apart and doubling; a profile still
unsent goes at the next collection.

Beside the profile, the agent reads the logs and sends their events
every `log_interval_seconds`, and applies the server's bans in its
nftables table `inet vigipat`, or, on a machine without `nft`, in the
chain `VIGIPAT` of iptables' and ip6tables' `raw` table (docs/logs.md).
Its first start reads from the end of each log. Every
`jail_poll_seconds` its local jails read the new lines and ban an
attacking address on the machine at once; while fail2ban runs, its bans
are imported (docs/logs.md, which gives the steps to remove fail2ban).
`vigipat events status` on the server shows each machine's reader and
jails; `logs = false`
stops both; the table or chain then stays as it was until removed by
hand: `nft delete table inet vigipat`, or `iptables -t raw -D
PREROUTING -j VIGIPAT; iptables -t raw -F VIGIPAT; iptables -t raw -X
VIGIPAT` and the same with `ip6tables`.

### Releases and self-update

The agents update themselves from releases signed by a key that never
leaves the machine that builds them: whoever controls the server can
withhold a release, not give the agents a binary of their own.

**Building vigipat for your own machines:** make your own release key
first (`vigipat release keygen --key <your key file>`) and put its public
half in `keys/release.pub` *before* building. An agent accepts only
releases signed by the key built into it: with this repository's
`keys/release.pub`, your agents would accept releases signed by our key
and refuse yours. Do not change this repository's `keys/release.pub`
itself: the fleet it serves relies on it.

```sh
vigipat release keygen --key ~/.config/vigipat/release.key   # once; prints the public key for keys/release.pub
pat build --release --target x86_64-linux && pat build --release
deploy/publish-release.sh
```

`deploy/publish-release.sh [linux] [freebsd]` signs the builds (`vigipat release
sign`: a manifest with the version, platform, size and SHA-256, and its
Ed25519 signature) and copies the three files to the server's
`/var/lib/vigipat/releases/linux-x86_64/`, which serves them to valid
agent tokens at `/api/v1/release/<platform>/{manifest.json,
manifest.sig, vigipat}`. Raise `VERSION` (src/version.pat) first: an
agent installs only a version above its own.

After each collection an agent with `auto_update = true` (the default)
fetches the manifest and installs the release when the manifest is
signed by the key built into the agent (`keys/release.pub`), names its
platform, and has a higher version, once the binary matches the
manifest's size and SHA-256 and answers its version. The binary lives
in the state directory, `/var/lib/vigipat-agent/bin/vigipat`, the only
place the unit lets the agent write; the old one stays as
`vigipat.prev`. The agent then exits and systemd starts the new one,
through `deploy/vigipat-agent-prepare`
(`/usr/local/libexec/vigipat-agent-prepare`): a binary that does not
start goes back to `vigipat.prev`, and a newer `/usr/local/bin/vigipat`
(an update by hand, `install-agent.sh`) replaces the state directory's.
The server's log names each agent that fetched a release binary
(`release binary ... to HOST`).

### FreeBSD and OPNsense

The agent runs on FreeBSD 14.2 and later, OPNsense 25.1 and later
(FreeBSD 14.2 underneath; tested on OPNsense 26.7, FreeBSD 15.1). Build
it with `pat build --release --target x86_64-freebsd` (a FreeBSD 14.2
sysroot in `~/.pat/sysroots/x86_64-unknown-freebsd`), then make the
bundle and install it by hand as root:

```sh
VIGIPAT_CA=tmp/ca.pem deploy/make-bundle.sh freebsd      # ~/vigipat-agent-freebsd.tar.gz
# on the machine, as root:
tar xzf vigipat-agent-freebsd.tar.gz && ./vigipat-agent/install.sh
```

| | FreeBSD, OPNsense | Linux |
|---|---|---|
| configuration, token, CA | /usr/local/etc/vigipat/ | /etc/vigipat/ |
| state, the running binary | /var/db/vigipat-agent/ | /var/lib/vigipat-agent/ |
| service | rc.d `vigipat_agent` under daemon(8) `-r`, enabled in /etc/rc.conf.d/vigipat_agent | systemd `vigipat-agent.service` |
| before each start | /usr/local/libexec/vigipat-agent-run | /usr/local/libexec/vigipat-agent-prepare |
| log | syslog, tag `vigipat-agent` | journald |

The probes: `pkg query` for the packages, `sockstat` and `ifconfig` for
the network, `freebsd-version` for the kernel; OPNsense's `admins`
group counts as an administrator group. pf's rules are not read: declare
the machine's reach in the server's configuration (`[machines.NAME]
reach`, `internet_ports`; on a firewall, `"PROTO/PORT@ADDRESS"` names
the socket the WAN rule reaches). The server reads VuXML when its `ecosystems`
list holds `FreeBSD`. The self-update fetches the `freebsd-x86_64`
release (`deploy/publish-release.sh` signs both platforms); with no
/proc, the agent finds its own binary with `procstat -b`.

### The unit's hardening

The agent runs as root (it reads /etc/shadow and the sudoers, runs
`sshd -T`, `nft list ruleset`, `docker ps`, and `ss -p` reads other
processes' sockets; it runs `journalctl`, reads /var/log, and applies
the bans with `nft -f`, or `iptables-restore --noflush` where nft is
not installed). The unit keeps it read-only: `ProtectSystem=strict`
and `ProtectHome=read-only` (the authorized keys are read in the
homes), `StateDirectory=vigipat-agent` the only writable place,
`NoNewPrivileges`, `PrivateTmp`. It leaves the capabilities and /proc
as they are: `ss -p` needs CAP_SYS_PTRACE and every process visible,
`nft` and iptables CAP_NET_ADMIN (`CapabilityBoundingSet` stays
unset); `fail2ban-client` connects to
fail2ban's socket in /run, allowed on a read-only mount. iptables' legacy backend locks
/run/xtables.lock: the unit makes it writable when it exists. Connecting to /run/docker.sock is allowed on a
read-only mount. The installer's sandboxed collection checks this on
each machine; it could not be run from here.

Beyond that, applied and tested on a machine (the collect comparison
and a ban applied then withdrawn, docs/logs.md):

- `ProtectKernelTunables`, `ProtectKernelModules`,
  `ProtectControlGroups`, `LockPersonality`, `RestrictSUIDSGID`: the
  agent only reads sysctls, never loads a module, never writes cgroups.
  `ProtectKernelModules` blocks the module syscalls and drops
  CAP_SYS_MODULE; it cannot block the kernel's own on-demand loading
  (`request_module` runs the modprobe helper outside the unit's seccomp
  filter, and blocking that needs kernel LSM support systemd does not
  have), so nft's expression modules and ipset's set types still load
  when the bans first use them after a reboot. No preload unit is
  needed.
- `RestrictNamespaces=yes`: the agent never creates a namespace.
- `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`: its
  sockets are the journal's and docker's (unix), the server's (inet)
  and the firewall tools' (netlink).
- `PrivateDevices=yes`: the probes read no device but the basic ones
  it keeps (only the interactive password reader opens /dev/tty, and
  it is not the service).
- `UMask=0077`: the state files are mode 600.

Considered and left out, with the reason:

- `CapabilityBoundingSet`: an allowlist would have to name every
  capability every probe tool may need on every distribution
  (CAP_SYS_PTRACE for `ss -p` and /proc/<pid>, CAP_NET_ADMIN for the
  bans, CAP_DAC_OVERRIDE for the reads, ...); one missing there breaks
  a probe subtly, on one machine only.
- `SystemCallFilter`: the unit execs many tools (nft, iptables,
  journalctl, docker, systemctl, ...), each with its own syscalls; an
  allowlist cannot cover them all, and a denylist (`@mount`,
  `@privileged`) risks the same subtle breakage.
- FreeBSD and OPNsense have no systemd: the agent there runs as root
  without this sandbox. The bans are off there by default
  (docs/logs.md), which removes the most sensitive part; a jail or
  capsicum around the agent is future work.

## Commands

```sh
vigipat server --config /etc/vigipat/server.toml
vigipat agent --config /etc/vigipat/agent.toml [--once]
vigipat alerts preview --config FILE   # what would be posted now; the state is left as it is
vigipat m365 poll [HOURS] [--env FILE] --config FILE   # the audit log's events of the last hours
vigipat password                       # the dashboard password's hash (asks it; stdin without a terminal)
vigipat user add NAME --can PERMS --config FILE   # a dashboard user (asks the password; stdin without a terminal)
vigipat user remove NAME --config FILE
vigipat user list --config FILE
vigipat token add HOST --config FILE
vigipat feeds fetch|load --config FILE # the server runs both daily at feeds_at
vigipat report [HOST] [--all] --config FILE
vigipat events status --config FILE    # the agents' log readers
vigipat bans list|add ADDR [--days N] [--reason TEXT]|remove ADDR --config FILE   # remove lifts the agents' local bans too
vigipat logs FILE [syslog|web|journal] # the events the agent's rules find in a file
```
