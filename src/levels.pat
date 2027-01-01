"""The level rules: how a vulnerability on a machine gets its level.

Three independent questions (docs/spec.md, after CISA's SSVC):

1. **Exploitation.** `kev`: in CISA's KEV catalog. `likely`: an EPSS
   probability at or above the threshold (`[levels] epss`, 0.1). `none`
   otherwise.
2. **Exposure on this machine**, by the flaw's type, which the CVSS
   vector's attack vector gives (AV:N or AV:A remote, AV:L or AV:P
   local; a kernel flaw without a vector is local). CVSS sets the type,
   never the level.
   - A local flaw (privilege escalation) weighs by who can run code:
     `high` with `many_users` or more login accounts besides the
     administrators, or with at least one when the flaw is the kernel's
     and unprivileged user namespaces are open; `partial` with one or
     more such accounts, running containers or rootless container
     users, or network services that run application code (a web
     application's flaw gives the foothold); `none` when only
     administrators log in and no such service runs.
   - A remote flaw weighs by the service: `high` when the package's
     service listens on an address reachable from the internet;
     `partial` when it listens on one reachable from the VPN or
     internally only, or when the package is a library that listening
     services load; `none` when it listens on the loopback only or not
     at all. A remote flaw that needs a user to act (CVSS UI:R) and has
     no listening service weighs as a local one.
3. **Fix**: `available`, `reboot` (installed, not running: the risk is
   the same until the reboot), `none` (no fix released), or a mitigation
   declared in the configuration.

| exploitation | exposure high | partial | none |
|---|---|---|---|
| kev | CRITICAL | MAJOR | MINOR |
| likely | CRITICAL (remote), MAJOR (local) | MAJOR | MINOR |
| none | MINOR | MINOR | INFO |

A flaw with no known exploitation and no fix released is INFO: there
is nothing to do at the next maintenance. Then: a flaw the distribution rates negligible or unimportant is INFO
with no known exploitation and MINOR at most otherwise, KEV included:
the distribution's rating says whether the flaw applies to its build
(Debian rates `unimportant` an OpenSSH flaw of musl builds that KEV
lists); a declared mitigation caps the level at MINOR.
"""

from config import Config
from exposure import Exposure, Listener
from matcher import Finding
from index import Index

LEVELS = ["CRITICAL", "MAJOR", "MINOR", "INFO"]

# the processes of a source package's service: a listening socket held
# by one of them exposes the package (a name matches by its start, as
# `ss` cuts process names at 15 characters)
SERVICES: dict[str, list[str]] = {
    "openssh": ["sshd"],
    "nginx": ["nginx"],
    "apache2": ["apache2"],
    "httpd": ["httpd"],
    "bind9": ["named"],
    "bind": ["named"],
    "unbound": ["unbound"],
    "dnsmasq": ["dnsmasq"],
    "mysql-8.0": ["mysqld"],
    "mysql-8.4": ["mysqld"],
    "mysql": ["mysqld"],
    "mariadb": ["mariadbd", "mysqld"],
    "postgresql-15": ["postgres"],
    "postgresql-16": ["postgres"],
    "postgresql-17": ["postgres"],
    "postgresql": ["postgres"],
    "redis": ["redis-server"],
    "memcached": ["memcached"],
    "exim4": ["exim4", "exim"],
    "postfix": ["master", "smtpd"],
    "dovecot": ["dovecot"],
    "samba": ["smbd", "nmbd", "samba"],
    "rpcbind": ["rpcbind"],
    "nfs-utils": ["rpc.mountd", "rpc.statd", "rpc.nfsd"],
    "cups": ["cupsd"],
    "cups-browsed": ["cups-browsed"],
    "avahi": ["avahi-daemon"],
    "ntp": ["ntpd"],
    "ntpsec": ["ntpd"],
    "chrony": ["chronyd"],
    "isc-dhcp": ["dhclient", "dhcpd"],
    "dhcp": ["dhclient", "dhcpd"],
    "systemd": ["systemd-resolve", "systemd-network", "systemd"],
    "php8.3": ["php-fpm"],
    "php8.2": ["php-fpm"],
    "php": ["php-fpm"],
    "nodejs": ["node"],
    "python3.12": ["python3"],
    "python3.11": ["python3"],
    "python3.13": ["python3"],
    "python3": ["python3"],
    "openjdk-17": ["java"],
    "openjdk-21": ["java"],
    "haproxy": ["haproxy"],
    "squid": ["squid"],
    "vsftpd": ["vsftpd"],
    "proftpd-dfsg": ["proftpd"],
    "xrdp": ["xrdp"],
    "cockpit": ["cockpit-ws"],
    "containerd": ["containerd"],
    "docker.io": ["dockerd", "docker-proxy"],
    "openvpn": ["openvpn"],
    "slurm-wlm": ["slurmd", "slurmctld"],
    "munge": ["munged"],
    "mosquitto": ["mosquitto"],
    "grafana": ["grafana"],
    "zabbix": ["zabbix_agent", "zabbix_server"],
    "rsync": ["rsync"],
    "net-snmp": ["snmpd"],
    "openldap": ["slapd"],
    "krb5": ["krb5kdc", "kadmind"],
    "tomcat10": ["java"],
}

# libraries that listening services load: a remote flaw in one weighs
# on every service listening beyond the loopback
LIBRARIES = [
    "openssl",
    "openssl3",
    "glibc",
    "gnutls28",
    "gnutls",
    "zlib",
    "libxml2",
    "expat",
    "nghttp2",
    "libssh",
    "libssh2",
    "krb5",
    "cyrus-sasl2",
    "cyrus-sasl",
    "pam",
    "libgcrypt20",
    "libgcrypt",
    "nss",
    "pcre2",
    "libtasn1-6",
    "libtasn1",
    "libidn2",
    "systemd",
    "sqlite3",
    "libxslt",
    "curl",
    "brotli",
]

# a distribution's ratings that mean "of no practical consequence"
NEGLIGIBLE = ["negligible", "unimportant"]

@clone
class Assessment:
    """A finding with its level and the reasons for it.

    finding: the finding.
    level: `CRITICAL`, `MAJOR`, `MINOR` or `INFO`.
    kind: `local`, `remote` or `unknown`.
    exploitation: `kev`, `likely` or `none`.
    exposure: `high`, `partial` or `none`.
    epss: the EPSS probability, -1 when unknown.
    reasons: the reasons in words.
    action: what to do.
    """
    finding: Finding
    level: str
    kind: str
    exploitation: str
    exposure: str
    epss: float
    reasons: list[str]
    action: str

def level_rank(level: str) -> int:
    """A level's rank, 0 the highest.

    level: the level.
    returns: its rank.
    """
    for i, l in enumerate(LEVELS):
        if l == level:
            return i
    return len(LEVELS)

def vector_part(vector: str, key: str) -> str:
    """One metric of a CVSS vector.

    vector: `CVSS:3.1/AV:N/AC:L/...`.
    key: `AV`, `UI`, ...
    returns: its value, "" when absent.
    """
    for part in vector.split("/"):
        if part.starts_with(key + ":"):
            return part.byte_slice(key.byte_len() + 1, part.byte_len())
    return ""

def kind_of(vector: str, kernel: bool) -> str:
    """A flaw's type from its CVSS vector.

    vector: the vector, "" when unknown.
    kernel: whether it is the kernel's.
    returns: `remote`, `local` or `unknown`.
    """
    av = vector_part(vector, "AV")
    if av == "N" or av == "A":
        return "remote"
    if av == "L" or av == "P":
        return "local"
    return "local" if kernel else "unknown"

def plural(n: int, word: str) -> str:
    """A count and a noun.

    n: the count.
    word: the noun, singular.
    returns: `1 user`, `3 users`.
    """
    return f"{n} {word}" if n == 1 else f"{n} {word}s"

def local_exposure(x: Exposure, kernel: bool, c: Config) -> (str, list[str]):
    """How exposed a machine is to a local privilege escalation.

    x: the machine's exposure.
    kernel: whether the flaw is the kernel's.
    c: the configuration.
    returns: `high`, `partial` or `none`, and the reasons.
    """
    var why: list[str] = []
    n = len(x.users)
    if n > 0:
        why.append(plural(n, "login account") + " besides the administrators")
    if len(x.docker_users) > 0:
        why.append(plural(len(x.docker_users), "docker group member") + " (root already)")
    if x.containers > 0:
        why.append(plural(x.containers, "container") + " running")
    if len(x.rootless_users) > 0 and n > 0:
        why.append(plural(len(x.rootless_users), "rootless container user"))
    if kernel and x.userns_open and n > 0:
        why.append("unprivileged user namespaces open")
    if n >= c.many_users:
        return ("high", why)
    if n > 0 and kernel and x.userns_open:
        return ("high", why)
    if n > 0 or x.containers > 0 or len(x.rootless_users) > 0:
        return ("partial", why)
    if len(x.app_services) > 0:
        return (
            "partial",
            [
                f"only administrators log in, but {", ".join(x.app_services)} serve the network and run application code",
            ],
        )
    return ("none", ["only administrators log in"])

def service_listeners(x: Exposure, component: str) -> list[Listener]:
    """The listening sockets of a package's service.

    x: the machine's exposure.
    component: the source package.
    returns: the sockets held by its processes.
    """
    var out: list[Listener] = []
    match SERVICES.get(component):
        case Some(names):
            for l in x.listeners:
                var hit = false
                for p in l.processes:
                    for n in names:
                        if p.starts_with(n):
                            hit = true
                if hit:
                    out.append(l.clone())
        case None:
            pass
    return out

def reach_rank(r: str) -> int:
    """A reach's rank, 0 the widest.

    r: the reach.
    returns: its rank.
    """
    for i, x in enumerate(["internet", "vpn", "restricted", "filtered", "internal"]):
        if x == r:
            return i
    return 5

def reach_words(r: str) -> str:
    """A reach narrower than the internet, in words.

    r: `vpn`, `restricted`, `filtered` or `internal`.
    returns: the words.
    """
    if r == "restricted":
        return "reachable from listed sources only"
    if r == "filtered":
        return "not opened to the internet"
    return f"reachable from the {r} only"

def remote_exposure(x: Exposure, f: Finding, user_action: bool, c: Config) -> (str, list[str]):
    """How exposed a machine is to a remote flaw of a package.

    x: the machine's exposure.
    f: the finding.
    user_action: whether the flaw needs a user to act (UI:R).
    c: the configuration.
    returns: `high`, `partial` or `none`, and the reasons.
    """
    ls = service_listeners(x, f.component)
    if len(ls) > 0:
        var open: list[Listener] = [l.clone() for l in ls if l.scope != "loopback"]
        if len(open) == 0:
            return ("none", [f"{ls[0].processes[0]} listens on the loopback only"])
        # the widest reach first: internet, then vpn, restricted,
        # filtered, internal
        var best = open[0].clone()
        for l in open:
            if reach_rank(l.reach) < reach_rank(best.reach):
                best = l.clone()
        proc = best.processes[0] if len(best.processes) > 0 else f.component
        if best.reach == "internet":
            return (
                "high",
                [f"{proc} listens on port {best.port}, reachable from the internet ({best.why})"],
            )
        return (
            "partial",
            [f"{proc} listens on port {best.port}, {reach_words(best.reach)} ({best.why})"],
        )
    if f.component in LIBRARIES:
        var n = 0
        for l in x.listeners:
            if l.scope != "loopback":
                n += 1
        if n > 0:
            return ("partial", [f"a library of the services listening on {plural(n, "socket")}"])
        return ("none", ["a library, and no service listens beyond the loopback"])
    if user_action:
        lv, why = local_exposure(x, false, c)
        var w = ["needs a user to open or fetch the attacker's data"]
        w.extend(why.clone())
        return ("partial" if lv == "high" else lv, w)
    return ("none", ["no listening service of this package"])

def exploitation_of(vuln: str, ix: Index, c: Config) -> (str, float, str):
    """Whether a vulnerability is exploited.

    vuln: the CVE.
    ix: the index (KEV, EPSS).
    c: the configuration.
    returns: `kev`, `likely` or `none`; the EPSS probability (-1 when
        unknown); the reason.
    """
    p = ix.epss.get(vuln).unwrap_or(-1.0)
    match ix.kev.get(vuln):
        case Some(k):
            var r = f"in KEV since {k.added}"
            if k.ransomware == "Known":
                r += ", used by ransomware"
            return ("kev", p, r)
        case None:
            pass
    if p >= c.epss:
        return ("likely", p, f"EPSS {p:.2f}")
    if p >= 0.0:
        return ("none", p, f"not in KEV, EPSS {p:.3f}")
    return ("none", p, "not in KEV, no EPSS score")

def action_of(f: Finding) -> str:
    """What fixes a finding.

    f: the finding.
    returns: the action in words.
    """
    if f.fix == "reboot":
        return f"reboot into the installed kernel {f.fixed}"
    if f.fix == "available":
        if f.kernel:
            return f"upgrade the kernel ({f.component}) to {f.fixed} and reboot"
        return f"upgrade {f.component} to {f.fixed}"
    return "no fix released yet"

def fix_reason(f: Finding) -> str:
    """The fix's state in words.

    f: the finding.
    returns: the text.
    """
    if f.fix == "reboot":
        return "fix installed, reboot pending"
    if f.fix == "available":
        return "fix available"
    return "no fix yet"

def assess(
    f: Finding,
    x: Exposure,
    ix: Index,
    c: Config,
    mitigations: dict[str, str],
) -> Assessment:
    """The level of a finding on a machine.

    f: the finding.
    x: the machine's exposure.
    ix: the index.
    c: the configuration.
    mitigations: the declared mitigations, by CVE: the note saying what
        is in place.
    returns: the assessment.
    """
    v = ix.vuln(f.vuln)
    kind = kind_of(v.vector, f.kernel)
    ex, p, ex_reason = exploitation_of(f.vuln, ix, c)
    var why: list[str] = [ex_reason]
    var expo = "none"
    # the type the level is decided by: a flaw of unknown type weighs as
    # the one its machine is more exposed to
    var eff = kind
    if kind == "local":
        why.append("kernel local flaw" if f.kernel else "local flaw")
        lv, w = local_exposure(x, f.kernel, c)
        expo = lv
        why.extend(w.clone())
    elif kind == "remote":
        why.append("remote flaw")
        lv, w = remote_exposure(x, f, vector_part(v.vector, "UI") == "R", c)
        expo = lv
        why.extend(w.clone())
    else:
        why.append("type unknown (no CVSS vector)")
        l1, w1 = local_exposure(x, f.kernel, c)
        r1, w2 = remote_exposure(x, f, false, c)
        if level_rank_exposure(r1) < level_rank_exposure(l1):
            expo = r1
            eff = "remote"
            why.extend(w2.clone())
        else:
            expo = l1
            why.extend(w1.clone())
    why.append(fix_reason(f))
    var level = "INFO"
    if ex == "kev":
        level = "CRITICAL" if expo == "high" else ("MAJOR" if expo == "partial" else "MINOR")
    elif ex == "likely":
        if expo == "high":
            level = "CRITICAL" if eff == "remote" else "MAJOR"
        elif expo == "partial":
            level = "MAJOR"
        else:
            level = "MINOR"
    else:
        # nothing to do at the next maintenance without a fix
        level = "INFO" if expo == "none" or f.fix == "none" else "MINOR"
    if f.priority.lower() in NEGLIGIBLE:
        # the distribution judged it of no practical consequence
        why.append(f"rated {f.priority} by the distribution")
        if ex == "none":
            level = "INFO"
        elif level_rank(level) < level_rank("MINOR"):
            level = "MINOR"
    match mitigations.get(f.vuln):
        case Some(note):
            why.append("mitigated: " + note)
            if level_rank(level) < level_rank("MINOR"):
                level = "MINOR"
        case None:
            pass
    return Assessment(f.clone(), level, kind, ex, expo, p, why, action_of(f))

def level_rank_exposure(e: str) -> int:
    """An exposure's rank, 0 the highest.

    e: `high`, `partial` or `none`.
    returns: 0, 1 or 2.
    """
    if e == "high":
        return 0
    if e == "partial":
        return 1
    return 2
