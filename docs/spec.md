# vigipat: specification

vigipat watches Example Org's servers for security issues and replaces Wazuh. It
raises few alerts, and each alert it raises is one a person must act on.
It is written in pat. One binary runs as the agent on each server and as
the server on vigipat-server.

## Goals

- **Loud on what matters.** A vulnerability that can be exploited on a
  given machine, as that machine is exposed, raises a CRITICAL alert that
  repeats until someone acts.
- **Sparse.** Everything else goes to a daily digest or to the dashboard
  only. An alert is raised when a state changes, not each time a state is
  observed.
- **Actionable.** Every alert states the fix ("upgrade to X and reboot")
  or, when there is no fix yet, says so and gives the mitigation with the
  way to check that it is in place.
- **Easy to run.** Agents update themselves; the server never needs a
  person on each machine.

## Levels

| Level | Meaning | Channel |
|---|---|---|
| CRITICAL | Exploitable now on this machine, given its exposure | Primary channel at once, repeated until acknowledged; secondary channel if nobody acknowledges |
| MAJOR | Serious, with a precondition this machine half meets | Daily digest |
| MINOR | Real, but no known exploitation, no exposure, or no fix yet and no mitigation needed | Dashboard; next maintenance |
| INFO | Inventory and context | Dashboard only |
| ACKNOWLEDGE | A rare, sensitive event that may be legitimate | Primary channel at once; becomes CRITICAL if nobody acknowledges it within the rule's delay |

ACKNOWLEDGE is a question with a deadline, not a severity. Typical events:
the Microsoft 365 global admin signs in, a user runs `sudo` for the first
time on a machine, a new root ssh key appears, a new port opens to the
internet. An acknowledgement records who and when, and closes the event.

### How a vulnerability gets its level

A vulnerability's level on a machine follows three independent questions,
in the manner of CISA's SSVC:

1. **Exploitation:** is it in CISA's Known Exploited Vulnerabilities
   catalog, or does a public exploit exist; else its EPSS probability.
2. **Exposure on this machine:** see the exposure profile below. A local
   privilege escalation matters where untrusted or many users can run
   code (shell accounts, containers); a remote flaw matters where the
   service is reachable, and how far (internet, VPN, through bastion only).
3. **Fix and mitigation:** whether the distribution ships a fix, whether
   it is installed and running (a kernel installed but not booted counts
   as not running), whether a mitigation applies and is in place.

CVSS is kept as context; it does not set the level. Rule levels from
other tools (such as OSSEC's 0-15 scale) are vendor-specific, not
standards: vigipat does not use them. Under these rules most kernel CVEs
become MINOR, and CRITICAL only on a machine where they are exploitable.

## Exposure profile (collected by the agent)

- Listening sockets and the process behind each; for each, whether it is
  reachable from the internet, from the VPN only, or through bastion only
  (from the firewall rules the server knows, and declared per machine
  where needed).
- ssh: the effective configuration (`sshd -T`): password authentication,
  root login, allowed users; the authorized keys of every account.
- Accounts: who has a login shell, who is in sudo/wheel, who logged in
  over the last 30 days.
- Containers: Docker or Podman present, containers running, whether
  users other than admins can start them.
- Kernel: running version, installed versions (pending reboot), loaded
  and loadable modules, relevant sysctls (unprivileged user namespaces,
  BPF, ptrace scope).
- Packages: name, version, source, for the distribution's matching.

## Logs and attacks (read by the agent)

The agent reads the authentication, firewall, VPN and web logs, applies
its rules and sends the events once a minute; the server correlates
them across the fleet (docs/logs.md):

| Attack | Level |
|---|---|
| a login from an address with 5 failures within the hour | CRITICAL |
| a user logs in from a network new to them within 90 days | MAJOR |
| root logs in over ssh | MAJOR |
| an account or group changed, sudo or su refused | MAJOR |
| a web attack answered 2xx | MAJOR |
| brute force (10 failures in 10 minutes, or on 2 machines; or a local jail's ban) | MINOR, and the address banned 3 days on every Linux machine |

Attack alerts below CRITICAL are posted at once, one message each: an
attack is news of the moment, not a state for the digest. Scans, failed
web requests and the firewall's blocked packets go to the dashboard
only.

## Knowledge sources (server side)

- **OSV.dev**: advisories for Ubuntu, Debian and AlmaLinux in one format,
  with the fixed versions.
- **CISA KEV** catalog; **EPSS** daily scores; the kernel CVE list.
- **FreeBSD VuXML** for edge1.example.org (OPNsense), through `pkg audit`.
- **Mitigation rules**, written by hand for the few issues that deserve a
  CRITICAL: preconditions, the mitigation, and the check that it is in
  place. Claude drafts them from the advisories (the oss-security list and
  KEV additions serve as early warning); a person validates them.

## Channels

- **Primary: Zulip.** The server posts to a stream through a Zulip bot and
  reads the stream's events: an acknowledgement is a reply or a reaction
  on the alert's message, from a member of the allowed group.
- **Secondary: escalation.** Used when a CRITICAL or an ACKNOWLEDGE is not
  acknowledged within its delay: an e-mail through an SMTP account
  (Microsoft 365, port 587, STARTTLS).
- **Daily digest**: the MAJOR alerts that changed, posted once a day.

## Server

- Runs on vigipat-server (Ubuntu 24.04). Serves TLS itself on 8443 with
  a private CA pinned in the agents; ufw admits the fleet's addresses.
- Receives the agents' reports over HTTPS (push), keeps the history,
  computes the levels, sends the alerts.
- Dashboard, protected by a password for now (the VPN is the outer wall):
  - **threats of the moment**: each issue at MAJOR or above, the machines
    it affects, its level on each, the fix or mitigation;
  - **exposure per machine**: its profile and the reasons for its levels
    ("password ssh, 40 accounts, Docker").
  - agent status: last report, version;
  - **attacks**: the attack alerts of the week, the addresses that
    failed most, the bans and the never-ban list, the log readers'
    status.
- Microsoft 365 connector: reads the Office 365 Management Activity API
  (Azure AD, General, SharePoint, Exchange, DLP content types) with an
  app registration (docs/m365.md).

## Agent

- One static binary, pat. Linux: a systemd service with `Restart=always`.
  OPNsense: an rc.d service under `daemon(8)` with restart.
- Reports its profile at start and on change, and a heartbeat.
- **Self-update:** fetches a new version from the server, checks its
  Ed25519 signature (pat's std.crypto), replaces itself atomically, keeps
  the previous binary, exits; the service manager restarts it. A version
  that fails its health check is rolled back. The server rolls a version
  out to one machine first, then to the rest.
- Changes one thing on the machine: its own nftables table, `inet
  vigipat`, holding the server's bans and its local jails' (docs/logs.md:
  an address banned within seconds, as fail2ban does, and fail2ban's
  bans imported). It reads everything else.

## Fleet

A fleet of Linux servers (Ubuntu, Debian, AlmaLinux) and an OPNsense
firewall on FreeBSD.

## Plan

1. An HTTPS client in pat (needed by the server's feeds and the agents).
2. The agent: profile and packages, Linux.
3. The server: ingestion, the feeds, the levels.
4. Zulip alerts and the ACKNOWLEDGE flow.
5. The dashboard.
6. Self-update.
7. Microsoft 365 connector.
8. pat cross target x86_64-unknown-freebsd; the agent on OPNsense.
9. Logs: the agent's rules, the server's correlation, the attack
   alerts, the bans.

## Open

- Which group may acknowledge.
- The exposure of each machine that the agent cannot see (behind the VPN,
  reachable through bastion only): declared in the server's configuration.

## Trust model: the agent and the bans

An agent's token authenticates its machine, and the server trusts the
agent's reports. This has consequences for the ban system that are worth
stating explicitly:

- **A compromised agent can exempt addresses from banning.** The
  addresses a machine reports in its profile's network interfaces join
  the fleet's `spare` list, which every agent's jails and the server's
  `ban_exclusion` honour. A compromised agent can add its own addresses
  there and make them un-bannable fleet-wide.
- **A compromised agent can fabricate events.** Fake `ssh_login` events
  give an address the `login_grace_days` ban exemption; fake `local_ban`
  events become fleet bans of arbitrary valid public addresses.
- **What a compromised agent cannot do:** inject nftables/iptables/ipset
  syntax (every address is canonicalized at each layer), execute commands
  on the server, traverse paths (the host comes from the token, validated
  by `valid_host`), or push a binary to other agents (releases are
  Ed25519-signed by a key that never leaves the build machine).

The mitigation is operational: protect the agent tokens (mode 600, never
on a command line), and treat a machine whose behaviour looks wrong as
compromised — rotate its token with `vigipat token add HOST --new-token`.
