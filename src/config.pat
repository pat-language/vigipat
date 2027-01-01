"""The server's configuration: one TOML file (docs/server.md).

```toml
listen = "127.0.0.1:8740"     # or a list; TLS with [tls], plain on the loopback only
data = "/var/lib/vigipat"

[tls]
cert = "/etc/vigipat/server.pem"
key = "/etc/vigipat/server.key"

[feeds]
osv = ["Ubuntu", "Debian", "AlmaLinux"]
ecosystems = ["Ubuntu:24.04:LTS", "Debian:12", "AlmaLinux:9"]

[levels]
epss = 0.1
many_users = 5

[machines.app1]
reach = "internet"
internet_ports = [80, 443]

[mitigations]
"CVE-2024-1086" = "nf_tables blocked by modprobe.d"

[alerts]                 # docs/deploy.md
[zulip]
[email]
[dashboard]
[m365]                   # docs/m365.md
[attacks]                # docs/logs.md
[[jail]]                 # docs/logs.md: the local jails
[patterns]               # docs/patterns.md: the public pattern database
[[acknowledge]]
```
"""

from std.json import Json, JsonNull, JsonObject
from std.toml import toml_loads
from text import rfind, words
from netaddr import valid_cidr
from jails import check_specs
from store import valid_host

OSV_BASE = "https://osv-vulnerabilities.storage.googleapis.com"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
VUXML_URL = "https://vuxml.freebsd.org/freebsd/vuln.xml"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

# the fleet's distributions, as OSV names them
DEFAULT_ECOSYSTEMS = [
    "Ubuntu:24.04:LTS",
    "Ubuntu:26.04:LTS",
    "Debian:12",
    "Debian:13",
    "AlmaLinux:9",
]

@clone
class Machine:
    """What the configuration declares of a machine, beyond its profile.

    reach: where its services listening on every address are reachable
        from: `internet`, `vpn` or `internal` (through another machine
        only); "" (the default) to derive each port's reach from the
        host firewall the agent reports.
    internet_ports: the ports reachable from the internet even when the
        machine's reach is narrower (a port forwarded by the firewall),
        on either protocol and every address.
    ecosystem: the OSV ecosystem to match it against, "" to take it from
        its profile.
    internet_sockets: the sockets reachable from the internet, as
        `internet_ports`' strings give them: `PROTO/PORT[@ADDRESS]`
        (`udp/80`, `tcp/443@192.0.2.20`).
    source: where the declaration comes from: `dashboard` for one
        edited in the dashboard (settings.pat), "" for the
        configuration file.
    bans: whether the machine's agent applies the bans: `on`, `off`,
        or "" for the default (on for Linux, off for FreeBSD; a
        firewall machine declares `off`).
    """
    reach: str = ""
    internet_ports: list[int] = []
    ecosystem: str = ""
    internet_sockets: list[str] = []
    source: str = ""
    bans: str = ""

    def declared(self) -> list[str]:
        """The declared internet ports, as `internet_ports` writes them.

        returns: the ports (`443`), then the sockets (`udp/80`).
        """
        var out: list[str] = [str(p) for p in self.internet_ports]
        out.extend(self.internet_sockets.clone())
        return out

@clone
class AckRule:
    """A rule that asks for an acknowledgement.

    name: the rule's name.
    events: the kinds of event it matches (events.pat: `admin_added`,
        `root_key_added`, `port_opened`, `login_added`, ...).
    hosts: the machines it applies to, every one when empty.
    contains: a text the event's subject or detail must hold, "" for any.
    users: the Zulip users (e-mails) who may acknowledge it.
    delay_hours: the time to acknowledge before it turns CRITICAL.
    """
    name: str
    events: list[str] = []
    hosts: list[str] = []
    contains: str = ""
    users: list[str] = []
    delay_hours: float = 4.0

@clone
class M365Conf:
    """The Microsoft 365 connector (m365.pat).

    env: the file with `TENANT_ID`, `CLIENT_ID`, `CLIENT_SECRET`; ""
        (no `[m365]`): the connector is off.
    name: the name its events carry as their machine, the alerts' topic.
    admins: the administrators' accounts, whose sign-ins are events.
    content_types: the audit content types read.
    poll_minutes: the time between two polls.
    """
    env: str = ""
    name: str = "microsoft365"
    admins: list[str] = []
    content_types: list[str] = ["Audit.AzureActiveDirectory", "Audit.Exchange", "Audit.General", "DLP.All"]
    poll_minutes: float = 5.0

@clone
class ZulipConf:
    """Where the alerts are posted.

    site: the Zulip server (`https://zulip.example.org`), "" for none: the
        alerts are then only logged.
    env: the file with the bot's `EMAIL=` and `API_KEY=`.
    stream: the stream (channel).
    digest_topic: the digest's topic.
    ack_emoji: the reaction that acknowledges, "" for none (default-deny:
        set it to a reaction name such as "check" to allow reaction acks).
    ack_users: who may acknowledge a CRITICAL alert of a vulnerability
        (no one when empty: default-deny; set it to the operators'
        e-mails).
    """
    site: str = ""
    env: str = "/etc/vigipat/zulip.env"
    stream: str = "security"
    digest_topic: str = "digest"
    ack_emoji: str = ""
    ack_users: list[str] = []

@clone
class AlertConf:
    """When the alerts go out.

    language: `fr` or `en`.
    repeat_hours: a CRITICAL alert is posted again this often until
        acknowledged or resolved.
    escalate_hours: an unacknowledged CRITICAL alert is e-mailed after
        this long.
    digest_at: the daily digest's local time, `HH:MM`; "" for none (the
        MAJOR alerts on the dashboard only).
    feeds_at: the daily feeds fetch's local time, `HH:MM`.
    zulip_min_level: the lowest level posted on Zulip (`INFO`, `MINOR`,
        `MAJOR` or `CRITICAL`); the alerts below it are on the dashboard
        only. Events to acknowledge are always posted.
    """
    language: str = "fr"
    repeat_hours: float = 4.0
    escalate_hours: float = 8.0
    digest_at: str = "09:00"
    feeds_at: str = "04:30"
    zulip_min_level: str = "MINOR"

@clone
class MailConf:
    """The escalation e-mail.

    env: the file with `SMTP_HOST`, `SMTP_PORT` (465: TLS from the start;
        587: STARTTLS), `SMTP_USER`, `SMTP_PASSWORD`, `FROM`.
    to: the recipients, none for no e-mail.
    """
    env: str = "/etc/vigipat/email.env"
    to: list[str] = []

@clone
class DashConf:
    """The dashboard (`GET /`).

    allow: the client addresses it answers to, as CIDR blocks
        (`10.200.0.0/24`): none, no dashboard.
    password_hash: the shared password's Argon2id hash (`vigipat
        password`), which logs in while `<data>/users.json` holds no
        user (users.pat).
    """
    allow: list[str] = []
    password_hash: str = ""

@clone
class AttackConf:
    """The correlation of the agents' log events, and the bans
    (`[attacks]`, docs/logs.md).

    brute_failures: the authentication failures from one address on one
        machine within `brute_minutes` that make a brute force.
    brute_minutes: their window.
    spread_hosts: the machines one address fails on within
        `spread_minutes` that make a brute force.
    spread_minutes: their window.
    login_failures: the failures from an address (any machine) within
        `login_minutes` before a successful login that make it CRITICAL.
    login_minutes: their window.
    new_address_days: a login from a network (/24, /64) the user did
        not log in from within this many days is MAJOR.
    bootstrap_days: a machine's first days sending logs, while its
        logins' networks are learned without alerting.
    ban_days: how long a brute-forcing address is banned.
    max_bans: the most bans in force; beyond, the scanners' bans go
        first, then the brute forces', then those made by hand, each
        kind's that expire first before the others.
    never_ban: the addresses and blocks never banned (CIDR).
    login_grace_days: an address that logged in successfully within
        this many days is never banned.
    retention_days: how long the events are kept.
    brute_alerts_per_hour: the brute-force alerts posted one by one in
        an hour; the others are summed up in one message an hour.
    scan_ports: the distinct destination ports one address is blocked
        on, on one machine within `scan_minutes`, that make it a scanner.
    scan_minutes: their window.
    scan_machines: the machines one address is blocked on within an
        hour that make it a scanner.
    scan_ban_days: how long a scanner is banned (silently), and how long
        it is remembered as one.
    web_allow: the exceptions to the web attack alerts, `HOST PATH_PREFIX`
        each (HOST a machine's name, or `*` for every machine): a web
        attack answered 2xx on that machine, to a path (its query cut)
        starting with the prefix, raises no `web_attack` finding. The
        bans and the scan counting are unchanged.
    """
    brute_failures: int = 10
    brute_minutes: float = 10.0
    spread_hosts: int = 2
    spread_minutes: float = 60.0
    login_failures: int = 5
    login_minutes: float = 60.0
    new_address_days: float = 90.0
    bootstrap_days: float = 7.0
    ban_days: float = 3.0
    max_bans: int = 20000
    never_ban: list[str] = []
    login_grace_days: float = 30.0
    retention_days: float = 90.0
    brute_alerts_per_hour: int = 6
    scan_ports: int = 10
    scan_minutes: float = 10.0
    scan_machines: int = 3
    scan_ban_days: float = 3.0
    web_allow: list[str] = []

# the public pattern database's home by default: the repository's dist/
# (docs/patterns.md). Set [patterns] url = "" to opt out.
DEFAULT_PATTERNS_URL = "https://raw.githubusercontent.com/pat-language/vigipat/main/dist"

@clone
class Config:
    """The server's configuration.

    path: the file it was read from.
    host: the first address to listen on.
    port: its port.
    listens: every address and port to listen on.
    tls_cert: the server's certificate chain (PEM), "" for plain HTTP
        (on the loopback only).
    tls_key: its private key.
    data: the data directory.
    osv: the OSV ecosystem dumps to fetch (`Ubuntu`, `Debian`, ...).
    ecosystems: the releases to keep from them (`Debian:12`, ...).
    vuxml_url: FreeBSD's VuXML, read when `ecosystems` holds `FreeBSD`.
    kev_url: the CISA KEV catalog.
    epss_url: the EPSS scores, gzipped CSV.
    epss: the EPSS probability at or above which a vulnerability counts
        as likely exploited.
    many_users: the accounts able to log in, besides the administrators,
        at or above which a local flaw is fully exposed.
    machines: the declared machines, by name.
    mitigations: the mitigations a person declared, by CVE: what is in
        place (`[mitigations]`, `"CVE-2024-1086" = "nf_tables blocked
        by modprobe.d on every machine"`).
    alerts: when the alerts go out.
    zulip: where.
    mail: the escalation e-mail.
    dashboard: the dashboard.
    rules: the acknowledgement rules.
    m365: the Microsoft 365 connector.
    attacks: the logs' correlation and the bans.
    jails: the `[[jail]]` tables, checked (jails.pat's jails_for makes
        each machine's jails of them).
    patterns_url: the base URL the public pattern database is fetched
        from (`[patterns] url`, docs/patterns.md), the repository's
        dist/ by default, "" to opt out.
    """
    path: str = ""
    host: str = "127.0.0.1"
    port: int = 8740
    listens: list[(str, int)] = []
    tls_cert: str = ""
    tls_key: str = ""
    data: str = "/var/lib/vigipat"
    osv: list[str] = ["Ubuntu", "Debian", "AlmaLinux"]
    ecosystems: list[str] = []
    vuxml_url: str = VUXML_URL
    kev_url: str = KEV_URL
    epss_url: str = EPSS_URL
    epss: float = 0.1
    many_users: int = 5
    machines: dict[str, Machine] = {}
    mitigations: dict[str, str] = {}
    alerts: AlertConf = AlertConf()
    zulip: ZulipConf = ZulipConf()
    mail: MailConf = MailConf()
    dashboard: DashConf = DashConf()
    rules: list[AckRule] = []
    m365: M365Conf = M365Conf()
    attacks: AttackConf = AttackConf()
    jails: list[Json] = []
    patterns_url: str = ""

    def machine(self, name: str) -> Machine:
        """A machine's declaration.

        name: the machine.
        returns: it, the defaults when it is not declared.
        """
        match self.machines.get(name):
            case Some(m):
                return m.clone()
            case None:
                return Machine()

    def feeds_dir(self) -> str:
        """Where the downloaded feeds are kept.

        returns: the directory.
        """
        return self.data + "/feeds"

    def index_dir(self) -> str:
        """Where the loaded index is kept.

        returns: the directory.
        """
        return self.data + "/index"

def str_list(j: Json, key: str, dflt: list[str]) -> list[str] throws ValueError:
    """A list of strings of a table.

    j: the table.
    key: the key.
    dflt: the value when it is absent.
    returns: the strings.
    throws ValueError: it is not a list of strings.
    """
    match j.get(key):
        case Some(v):
            var out: list[str] = []
            match v.as_list():
                case Some(xs):
                    for x in xs:
                        match x.as_str():
                            case Some(s):
                                out.append(s)
                            case None:
                                raise ValueError(f"'{key}' holds strings only")
                case None:
                    raise ValueError(f"'{key}' is a list of strings")
            return out
        case None:
            return dflt.clone()

def int_list(j: Json, key: str) -> list[int] throws ValueError:
    """A list of integers of a table, empty when absent.

    j: the table.
    key: the key.
    returns: the integers.
    throws ValueError: it is not a list of integers.
    """
    var out: list[int] = []
    match j.get(key):
        case Some(v):
            for x in v.as_list().unwrap_or([]):
                match x.as_int():
                    case Some(n):
                        out.append(n)
                    case None:
                        raise ValueError(f"'{key}' holds integers only")
        case None:
            pass
    return out

def port_list(j: Json, key: str, where: str) -> (list[int], list[str]) throws ValueError:
    """A list of ports of a table: integers (a port on either protocol
    and every address) and strings `PROTO/PORT[@ADDRESS]`.

    j: the table.
    key: the key.
    where: the table's name, for the errors.
    returns: the integers, and the strings as given.
    throws ValueError: an entry is neither.
    """
    var ports: list[int] = []
    var sockets: list[str] = []
    match j.get(key):
        case Some(v):
            for x in v.as_list().unwrap_or([]):
                match x.as_int():
                    case Some(n):
                        ports.append(n)
                    case None:
                        e = x.as_str().unwrap_or("")
                        if parse_socket(e).is_none():
                            raise ValueError(
                                f"{where}.{key}: '{e}' is a port or tcp/PORT, udp/PORT (with @ADDRESS or not)",
                            )
                        sockets.append(e)
        case None:
            pass
    return (ports, sockets)

def parse_socket(e: str) -> Option[(str, int, str)]:
    """A socket declaration `PROTO/PORT[@ADDRESS]`.

    e: the declaration.
    returns: its protocol, port and address ("": every address), None
        when malformed.
    """
    slash = e.find("/")
    if slash < 0:
        return None
    proto = e[:slash]
    if proto != "tcp" and proto != "udp":
        return None
    var rest = e[slash + 1:]
    var address = ""
    at = rest.find("@")
    if at >= 0:
        address = rest[at + 1:]
        rest = rest[:at]
        if address == "":
            return None
    if rest == "" or len(rest) > 5:
        return None
    for ch in rest:
        if ch < '0' or ch > '9':
            return None
    port = int(rest)
    if port < 1 or port > 65535:
        return None
    return Some((proto, port, address))

def str_of(j: Json, key: str, dflt: str) -> str throws ValueError:
    """A string of a table.

    j: the table.
    key: the key.
    dflt: the value when absent.
    returns: the string.
    throws ValueError: it is not a string.
    """
    match j.get(key):
        case Some(v):
            match v.as_str():
                case Some(s):
                    return s
                case None:
                    raise ValueError(f"'{key}' is a string")
        case None:
            return dflt
    return dflt

def parse_config(text: str, path: str) -> Config throws ValueError:
    """A configuration from its TOML text.

    text: the text.
    path: where it was read, for messages.
    returns: the configuration.
    throws ValueError: bad TOML or a bad value.
    """
    j = toml_loads(text)
    var c = Config()
    c.path = path
    var listens: list[str] = []
    match j.get("listen"):
        case Some(v):
            match v.as_str():
                case Some(one):
                    listens.append(one)
                case None:
                    listens = str_list(j, "listen", [])
        case None:
            listens.append("127.0.0.1:8740")
    if len(listens) == 0:
        raise ValueError(f"{path}: listen names no address")
    for listen in listens:
        c.listens.append(host_port(listen, path))
    c.host = c.listens[0][0]
    c.port = c.listens[0][1]
    tls = j.get("tls").unwrap_or(JsonObject({}))
    c.tls_cert = str_of(tls, "cert", "")
    c.tls_key = str_of(tls, "key", "")
    if (c.tls_cert == "") != (c.tls_key == ""):
        raise ValueError(f"{path}: [tls] needs both cert and key")
    c.data = str_of(j, "data", c.data)
    feeds = j.get("feeds").unwrap_or(JsonObject({}))
    c.osv = str_list(feeds, "osv", c.osv)
    c.ecosystems = str_list(feeds, "ecosystems", DEFAULT_ECOSYSTEMS)
    c.kev_url = str_of(feeds, "kev", c.kev_url)
    c.vuxml_url = str_of(feeds, "vuxml", c.vuxml_url)
    c.epss_url = str_of(feeds, "epss", c.epss_url)
    feed_url(path, "kev", c.kev_url)
    feed_url(path, "vuxml", c.vuxml_url)
    feed_url(path, "epss", c.epss_url)
    pu = j.get("patterns").unwrap_or(JsonObject({}))
    c.patterns_url = str_of(pu, "url", DEFAULT_PATTERNS_URL)
    if c.patterns_url != "" and not c.patterns_url.starts_with("https://"):
        raise ValueError(f"{path}: patterns.url is an https:// URL, not '{c.patterns_url}'")
    levels = j.get("levels").unwrap_or(JsonObject({}))
    match levels.get("epss"):
        case Some(v):
            c.epss = v.as_float().unwrap_or(c.epss)
        case None:
            pass
    match levels.get("many_users"):
        case Some(v):
            c.many_users = v.as_int().unwrap_or(c.many_users)
        case None:
            pass
    machines = j.get("machines").unwrap_or(JsonObject({}))
    for name, m in machines.as_dict().unwrap_or({}).items():
        c.machines[name] = parse_machine(name, m, path)
    mit = j.get("mitigations").unwrap_or(JsonObject({}))
    for cve, note in mit.as_dict().unwrap_or({}).items():
        match note.as_str():
            case Some(t):
                c.mitigations[cve] = t
            case None:
                raise ValueError(f"{path}: mitigations.{cve} is a text saying what is in place")
    al = j.get("alerts").unwrap_or(JsonObject({}))
    c.alerts.language = str_of(al, "language", c.alerts.language)
    if c.alerts.language != "fr" and c.alerts.language != "en":
        raise ValueError(f"{path}: alerts.language is fr or en")
    c.alerts.repeat_hours = float_of(al, "repeat_hours", c.alerts.repeat_hours)
    c.alerts.escalate_hours = float_of(al, "escalate_hours", c.alerts.escalate_hours)
    match al.get("digest_at"):
        case Some(v):
            if v.as_str().unwrap_or("x") == "":
                c.alerts.digest_at = ""
            else:
                c.alerts.digest_at = clock_of(al, "digest_at", c.alerts.digest_at, path)
        case None:
            pass
    c.alerts.feeds_at = clock_of(al, "feeds_at", c.alerts.feeds_at, path)
    c.alerts.zulip_min_level = str_of(al, "zulip_min_level", c.alerts.zulip_min_level).upper()
    if not (c.alerts.zulip_min_level in ["INFO", "MINOR", "MAJOR", "CRITICAL"]):
        raise ValueError(f"{path}: alerts.zulip_min_level is INFO, MINOR, MAJOR or CRITICAL")
    z = j.get("zulip").unwrap_or(JsonObject({}))
    c.zulip.site = strip_slash(str_of(z, "site", ""))
    c.zulip.env = str_of(z, "env", c.zulip.env)
    c.zulip.stream = str_of(z, "stream", c.zulip.stream)
    c.zulip.digest_topic = str_of(z, "digest_topic", c.zulip.digest_topic)
    c.zulip.ack_emoji = str_of(z, "ack_emoji", "")
    c.zulip.ack_users = str_list(z, "ack_users", [])
    m = j.get("email").unwrap_or(JsonObject({}))
    c.mail.env = str_of(m, "env", c.mail.env)
    c.mail.to = str_list(m, "to", [])
    d = j.get("dashboard").unwrap_or(JsonObject({}))
    c.dashboard.allow = str_list(d, "allow", [])
    c.dashboard.password_hash = str_of(d, "password_hash", "")
    if len(c.dashboard.allow) > 0 and c.dashboard.password_hash == "":
        raise ValueError(f"{path}: [dashboard] needs a password_hash (vigipat password)")
    match j.get("m365"):
        case Some(ms):
            c.m365.env = str_of(ms, "env", "/etc/vigipat/m365.env")
            c.m365.name = str_of(ms, "name", c.m365.name)
            c.m365.admins = [a.lower() for a in str_list(ms, "admins", [])]
            c.m365.content_types = str_list(ms, "content_types", c.m365.content_types)
            c.m365.poll_minutes = float_of(ms, "poll_minutes", c.m365.poll_minutes)
            if c.m365.poll_minutes < 1.0:
                raise ValueError(f"{path}: m365.poll_minutes is 1 or more")
        case None:
            pass
    c.attacks = parse_attacks(j.get("attacks").unwrap_or(JsonObject({})), path)
    c.jails = j.get("jail").unwrap_or(JsonNull).as_list().unwrap_or([])
    check_specs(c.jails, path)
    var names: set[str] = set()
    for r in j.get("acknowledge").unwrap_or(JsonNull).as_list().unwrap_or([]):
        rule = parse_rule(r, path)
        if rule.name in names:
            raise ValueError(f"{path}: each [[acknowledge]] rule has a name of its own")
        names.add(rule.name)
        c.rules.append(move rule)
    return c

def int_of(j: Json, key: str, dflt: int) -> int throws ValueError:
    """An integer of a table.

    j: the table.
    key: the key.
    dflt: the value when absent.
    returns: the integer.
    throws ValueError: it is not an integer.
    """
    match j.get(key):
        case Some(v):
            match v.as_int():
                case Some(x):
                    return x
                case None:
                    raise ValueError(f"'{key}' is an integer")
        case None:
            return dflt
    return dflt

def web_allow_entry(raw: str) -> str:
    """A `web_allow` exception as kept: `HOST PATH_PREFIX`, one space
    between.

    raw: the entry as written: a machine's name or `*`, then a path
        prefix starting with `/`, separated by blanks.
    returns: it, "" when it is not one.
    """
    ws = words(raw)
    if len(ws) != 2 or not ws[1].starts_with("/"):
        return ""
    if ws[0] != "*" and not valid_host(ws[0]):
        return ""
    return ws[0] + " " + ws[1]

def parse_attacks(a: Json, path: str) -> AttackConf throws ValueError:
    """The `[attacks]` table.

    a: the table.
    path: where it was read, for messages.
    returns: the settings.
    throws ValueError: a bad value.
    """
    var x = AttackConf()
    x.brute_failures = int_of(a, "brute_failures", x.brute_failures)
    x.brute_minutes = float_of(a, "brute_minutes", x.brute_minutes)
    x.spread_hosts = int_of(a, "spread_hosts", x.spread_hosts)
    x.spread_minutes = float_of(a, "spread_minutes", x.spread_minutes)
    x.login_failures = int_of(a, "login_failures", x.login_failures)
    x.login_minutes = float_of(a, "login_minutes", x.login_minutes)
    x.new_address_days = float_of(a, "new_address_days", x.new_address_days)
    x.bootstrap_days = float_of(a, "bootstrap_days", x.bootstrap_days)
    x.ban_days = float_of(a, "ban_days", x.ban_days)
    x.max_bans = int_of(a, "max_bans", x.max_bans)
    x.never_ban = str_list(a, "never_ban", [])
    x.login_grace_days = float_of(a, "login_grace_days", x.login_grace_days)
    x.retention_days = float_of(a, "retention_days", x.retention_days)
    x.brute_alerts_per_hour = int_of(a, "brute_alerts_per_hour", x.brute_alerts_per_hour)
    x.scan_ports = int_of(a, "scan_ports", x.scan_ports)
    x.scan_minutes = float_of(a, "scan_minutes", x.scan_minutes)
    x.scan_machines = int_of(a, "scan_machines", x.scan_machines)
    x.scan_ban_days = float_of(a, "scan_ban_days", x.scan_ban_days)
    var allow: list[str] = []
    for raw in str_list(a, "web_allow", []):
        e = web_allow_entry(raw)
        if e == "":
            raise ValueError(
                f"{path}: attacks.web_allow: '{raw}' is not `HOST PATH_PREFIX` (a machine or `*`, then a path starting with /)",
            )
        if not (e in allow):
            allow.append(e)
    x.web_allow = move allow
    if x.scan_ports < 2 or x.scan_machines < 2 or x.scan_minutes <= 0.0 or x.scan_ban_days < 0.0:
        raise ValueError(
            f"{path}: attacks: scan_ports and scan_machines are 2 or more, scan_minutes more than 0, scan_ban_days 0 or more",
        )
    if x.brute_failures < 1 or x.spread_hosts < 2 or x.login_failures < 1:
        raise ValueError(
            f"{path}: attacks: brute_failures and login_failures are 1 or more, spread_hosts 2 or more",
        )
    if x.ban_days < 0.0 or x.max_bans < 0 or x.retention_days < 1.0:
        raise ValueError(
            f"{path}: attacks: ban_days and max_bans are 0 or more, retention_days 1 or more",
        )
    for c in x.never_ban:
        if not valid_cidr(c):
            raise ValueError(f"{path}: attacks.never_ban: '{c}' is not an address or a CIDR block")
    return x

def parse_machine(name: str, m: Json, path: str) -> Machine throws ValueError:
    """A machine's declaration, a `[machines.NAME]` table.

    name: the machine.
    m: the table.
    path: where it was read, for messages.
    returns: the declaration.
    throws ValueError: a bad reach or port.
    """
    reach = str_of(m, "reach", "")
    if reach != "" and reach != "internet" and reach != "vpn" and reach != "internal":
        raise ValueError(
            f"{path}: machines.{name}.reach is internet, vpn or internal, not '{reach}'",
        )
    ports, sockets = port_list(m, "internet_ports", f"{path}: machines.{name}")
    var d = Machine(reach, ports, str_of(m, "ecosystem", ""), sockets)
    match m.get("bans"):
        case Some(v):
            match v.as_bool():
                case Some(b):
                    d.bans = "on" if b else "off"
                case None:
                    t = v.as_str().unwrap_or("?")
                    if t != "on" and t != "off" and t != "":
                        raise ValueError(f"{path}: machines.{name}.bans is true or false")
                    d.bans = t
        case None:
            pass
    return d

def parse_rule(r: Json, path: str) -> AckRule throws ValueError:
    """An acknowledgement rule, an `[[acknowledge]]` table.

    r: the table.
    path: where it was read, for messages.
    returns: the rule.
    throws ValueError: no name, no events or no users, or a bad value.
    """
    name = str_of(r, "name", "")
    if name == "":
        raise ValueError(f"{path}: each [[acknowledge]] rule has a name of its own")
    rule = AckRule(
        name,
        str_list(r, "events", []),
        str_list(r, "hosts", []),
        str_of(r, "contains", ""),
        str_list(r, "users", []),
        float_of(r, "delay_hours", 4.0),
    )
    if len(rule.events) == 0 or len(rule.users) == 0:
        raise ValueError(f"{path}: acknowledge rule '{name}' needs events and users")
    return rule

def host_port(listen: str, path: str) -> (str, int) throws ValueError:
    """An address to listen on.

    listen: `HOST:PORT`.
    path: the configuration file, for messages.
    returns: the host and the port.
    throws ValueError: it is not one.
    """
    i = rfind(listen, ":")
    if i <= 0:
        raise ValueError(f"{path}: listen is HOST:PORT, not '{listen}'")
    match listen.byte_slice(i + 1, listen.byte_len()).parse_int():
        case Some(p):
            if p <= 0 or p > 65535:
                raise ValueError(f"{path}: bad port in '{listen}'")
            var h = listen.byte_slice(0, i)
            if h.starts_with("[") and h.ends_with("]"):
                h = h.byte_slice(1, h.byte_len() - 1)
            return (h, p)
        case None:
            raise ValueError(f"{path}: bad port in '{listen}'")
    return ("", 0)

def strip_slash(s: str) -> str:
    """A URL without its trailing slashes.

    s: the URL.
    returns: it.
    """
    var t = s
    while t.ends_with("/"):
        t = t.byte_slice(0, t.byte_len() - 1)
    return t

def float_of(j: Json, key: str, dflt: float) -> float throws ValueError:
    """A number of a table.

    j: the table.
    key: the key.
    dflt: the value when absent.
    returns: the number.
    throws ValueError: it is not a number.
    """
    match j.get(key):
        case Some(v):
            match v.as_float():
                case Some(x):
                    return x
                case None:
                    raise ValueError(f"'{key}' is a number")
        case None:
            return dflt
    return dflt

def clock_of(j: Json, key: str, dflt: str, path: str) -> str throws ValueError:
    """A local time of day, `HH:MM`.

    j: the table.
    key: the key.
    dflt: the value when absent.
    path: the file, for messages.
    returns: it.
    throws ValueError: it is not one.
    """
    t = str_of(j, key, dflt)
    if clock_minutes(t) < 0:
        raise ValueError(f"{path}: {key} is a time HH:MM, not '{t}'")
    return t

def feed_url(path: str, name: str, u: str) throws ValueError:
    """Check a feed's URL: https only, when one is set.

    path: the file, for messages.
    name: the feed's key (`kev`, `vuxml`, `epss`).
    u: the URL, "" when none is set.
    throws ValueError: it is not an https URL. The feeds carry
        vulnerability data and are fetched without a secret; a
        cleartext http URL would let a network attacker choose the
        data the server matches its machines against.
    """
    if u != "" and not u.starts_with("https://"):
        raise ValueError(f"{path}: feeds.{name} is an https:// URL, not '{u}'")

def clock_minutes(t: str) -> int:
    """The minutes after midnight of `HH:MM`.

    t: the time.
    returns: them, -1 when it is not a time.
    """
    parts = t.split(":")
    if len(parts) != 2:
        return -1
    h = parts[0].parse_int().unwrap_or(-1)
    m = parts[1].parse_int().unwrap_or(-1)
    if h < 0 or h > 23 or m < 0 or m > 59:
        return -1
    return h * 60 + m

def default_config() -> Config:
    """The configuration with every default.

    returns: it.
    """
    var c = Config()
    c.ecosystems = DEFAULT_ECOSYSTEMS.clone()
    return c

def load_config(path: str) -> Config throws IoError, ValueError:
    """Read the configuration file.

    path: the file.
    returns: the configuration.
    throws IoError: it cannot be read.
    throws ValueError: it is not a valid configuration.
    """
    return parse_config(read_file(path)?, path)
