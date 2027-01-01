"""The local jails: the agent counts each address's matches of a jail's
rule as it reads its logs, and bans the address on its own machine at
once when they reach `maxretry` within `findtime` (docs/logs.md). The
server learns each local ban from the next batch and makes it a fleet
ban, or tells the agents to lift it.

A jail counts the events of decoder rules (`rules`: `ssh_fail`,
`mail_auth_fail`, ...), or the web requests whose answer has one of
`statuses` (a status, or a class: 4 for 4xx), whose method is one of
`methods`, and which match one of the jail's `rules` or its patterns: a
regular expression (`path`, POSIX extended, matched against the target
percent-decoded once and in lower case; `ignore_path` the targets it
passes over) and another the request line matches (`request`, matched
against `GET /a HTTP/1.1` as sent, the way fail2ban's `failregex` reads
it). A jail with `fleet = false` bans on its machine only. The built-in
jails:

| jail | counts | maxretry / findtime | local ban | fleet ban |
|---|---|---|---|---|
| `sshd` | `ssh_fail`, `ssh_invalid_user`, `ssh_maxauth`, `ssh_preauth` | 3 / 20 min | 30 d | brute force |
| `web-intrusion` | an intrusion attempt answered 4xx or 5xx: a target INTRUSION_PATH matches, or a request `web_sqli`, `web_cmdi`, `web_traversal`, `web_leak`; `/.well-known/` passed over | 1 / 5 min | 30 d | scan |
| `web-attack` | a request `web_sqli`, `web_cmdi`, `web_traversal`, `web_leak` answered 2xx | 1 / 5 min | 30 d | scan |
| `web-bad-request` | a request answered 400 | 3 / 30 min | 10 d | none |
| `mail-reject` | `mail_reject` | 5 / 24 h | 1 d | scan |
| `mail-unresolved` | `mail_unresolved` | 2 / 24 h | 1 d | scan |
| `mail-auth` | `mail_auth_fail` | 5 / 24 h | 1 d | brute force |

The server's `[[jail]]` tables override them by name, add others, and
restrict one to some machines (jails_for).
"""

from std.json import (
    Json,
    JsonNull,
    JsonInt,
    JsonFloat,
    JsonStr,
    JsonArray,
    JsonObject,
    JsonBool,
    json_loads,
    json_dumps,
)
from std.re import regex, Regex
from logs import LogEvent, jget_str, jget_int, jget_float, pct_decode
from fail2ban import f2b_fleet
from netaddr import canon_ip
from bans import local_exclusion
from text import words

# the longest local ban, in seconds (60 days)
LOCAL_MAX_SECONDS = 5184000.0

# the kinds of fleet ban a jail's local ban becomes
JAIL_KINDS = ["brute_force", "scan"]

# the most counters kept (address and jail); beyond, the oldest go
MAX_COUNTERS = 100000

# the most local ban events one batch carries
MAX_BAN_EVENTS = 2000

# the intrusion attempts `web-intrusion` bans, matched against the
# target percent-decoded once and in lower case, its path only (before
# any `?`): each one is a request no legitimate client sends
INTRUSION_FAMILIES = [
    # `.env` as a file's name or extension
    "\\.env(\\.[^/?]*)?([/?]|$)",
    # version control
    "/\\.(git|svn|hg|bzr)([/?]|$)",
    # credentials and secrets
    "/\\.(aws|ssh|kube|docker)/",
    "/id_(rsa|dsa|ecdsa|ed25519)",
    "/\\.(htpasswd|htaccess|npmrc|pypirc|netrc|git-credentials|bash_history)",
    "credentials\\.json",
    "secrets\\.(json|ya?ml)",
    # private keys and certificates
    "\\.(pem|key|p12|pfx|jks|keystore)([?]|$)",
    # system files
    "/etc/(passwd|shadow|hosts)",
    "/proc/self/",
    "win\\.ini",
    "boot\\.ini",
    # dumps and backups
    "\\.(sql|sqlite3?|db|bak|old|orig|swp)(\\.(gz|bz2|xz|zip|tgz|tar))?([?]|$)",
    "\\.(php|conf)~([?]|$)",
    "wp-config\\.php",
    "/(backups?|dumps?)([/?]|$)",
    "/backup\\.(zip|tar|tar\\.gz|tgz)",
    # administration and debugging
    "/(phpinfo|info)\\.php",
    "/actuator([/?]|$)",
    "/server-status",
    "/(jenkins|traefik)([/?]|$)",
    "/phpmyadmin",
    "/pma([/?]|$)",
    "/adminer",
    "/wp-login\\.php",
    "/xmlrpc\\.php",
    "/cgi-bin/",
    "/vendor/phpunit/",
    # an API's configuration file: /api/config.json and similar.  Other
    # scanner-target paths (specific application names, industry paths)
    # are added per-instance as [[jail]] tables in server.toml, so the
    # built-in defaults stay meaningful to any reader and carry no
    # organization-specific names.
    "/api/[^?]*config\\.(json|ya?ml|ini)([?]|$)",
]

# the targets `web-intrusion` counts: one family, in the path
INTRUSION_PATH = "^[^?]*(" + "|".join(INTRUSION_FAMILIES) + ")"

# the rules of an attack in a request (logs.pat's WEB_ATTACK_RULES)
ATTACK_RULES = ["web_sqli", "web_cmdi", "web_traversal", "web_leak"]

# the targets `web-intrusion` passes over: the files browsers and
# services ask for and a site may not have (ACME's challenges,
# `security.txt`, `assetlinks.json`)
WELL_KNOWN = "^/\\.well-known/"

# the name a `[[jail]]` table may give `web-intrusion`
INTRUSION_ALIASES = ["web-bad-url"]

# the ssh rules of a failed authentication
SSH_FAIL_RULES = ["ssh_fail", "ssh_invalid_user", "ssh_maxauth", "ssh_preauth"]

@clone
class Jail:
    """A jail.

    name: its name (`sshd`, `web-intrusion`).
    rules: the decoder rules whose events it counts; with `statuses`
        or `methods`, a web request of one of them counts when it
        meets those.
    path: a regular expression (POSIX extended) the request's target,
        percent-decoded once and in lower case, matches; "" for any
        target. With `statuses` and `methods`, it makes the jail count
        web requests.
    statuses: the answers' statuses it counts, every one when empty; 1
        to 5 stands for a class (4: 400 to 499).
    methods: the requests' methods it counts, every one when empty.
    maxretry: the matches that ban.
    findtime: their window, in seconds.
    bantime: the local ban, in seconds.
    kind: the fleet ban it becomes: `brute_force` or `scan`.
    ignore_path: a regular expression of the targets (percent-decoded
        once, in lower case) it passes over, "" for none.
    request: a regular expression (POSIX extended) the request line
        (`GET /a HTTP/1.1`, as sent) matches; "" for any.
    fleet: its local bans become fleet bans; false: they stay on the
        machine.
    """
    name: str
    rules: list[str] = []
    path: str = ""
    statuses: list[int] = []
    methods: list[str] = []
    maxretry: int = 3
    findtime: float = 600.0
    bantime: float = 86400.0
    kind: str = "brute_force"
    ignore_path: str = ""
    request: str = ""
    fleet: bool = true

    def web(self) -> bool:
        """Whether it counts web requests by their target and answer.

        returns: true when it has a `path`, `request`, `statuses` or
            `methods`.
        """
        return (
            self.path != ""
            or self.request != ""
            or len(self.statuses) > 0
            or len(self.methods) > 0
        )

def builtin_jails() -> list[Jail]:
    """The built-in jails (the module's table).

    returns: them.
    """
    return [
        Jail("sshd", SSH_FAIL_RULES.clone(), "", [], [], 3, 1200.0, 30.0 * 86400.0, "brute_force"),
        Jail(
            "web-intrusion",
            ATTACK_RULES.clone(),
            INTRUSION_PATH,
            [4, 5],
            [],
            1,
            300.0,
            30.0 * 86400.0,
            "scan",
            WELL_KNOWN,
        ),
        Jail("web-attack", ATTACK_RULES.clone(), "", [2], [], 1, 300.0, 30.0 * 86400.0, "scan"),
        Jail(
            "web-bad-request",
            [],
            "",
            [400],
            [],
            3,
            1800.0,
            10.0 * 86400.0,
            "scan",
            "",
            "",
            false,
        ),
        Jail("mail-reject", ["mail_reject"], "", [], [], 5, 86400.0, 86400.0, "scan"),
        Jail("mail-unresolved", ["mail_unresolved"], "", [], [], 2, 86400.0, 86400.0, "scan"),
        Jail("mail-auth", ["mail_auth_fail"], "", [], [], 5, 86400.0, 86400.0, "brute_force"),
    ]

# ---- durations -------------------------------------------------------------------------------

def seconds_of(v: Json, what: str) -> float throws ValueError:
    """A duration as `[[jail]]` gives it: a number of seconds, or a text
    with its unit (`90s`, `20m`, `24h`, `30d`, `1w`).

    v: the value.
    what: its name, for the message.
    returns: the seconds, more than 0.
    throws ValueError: another value.
    """
    match v.as_float():
        case Some(x):
            if x <= 0.0:
                raise ValueError(f"{what} is more than 0")
            return x
        case None:
            pass
    s = v.as_str().unwrap_or("").trim()
    if s.byte_len() >= 2:
        unit = s.byte_slice(s.byte_len() - 1, s.byte_len())
        var mult = 0.0
        if unit == "s":
            mult = 1.0
        elif unit == "m":
            mult = 60.0
        elif unit == "h":
            mult = 3600.0
        elif unit == "d":
            mult = 86400.0
        elif unit == "w":
            mult = 7.0 * 86400.0
        match s.byte_slice(0, s.byte_len() - 1).parse_float():
            case Some(n):
                if mult > 0.0 and n > 0.0:
                    return n * mult
            case None:
                pass
    raise ValueError(f"{what} is a number of seconds or a duration such as 20m, 24h, 30d")

def duration_text(secs: float) -> str:
    """A duration in words.

    secs: the seconds.
    returns: `30d`, `20m`, `90s`, `1.5h`.
    """
    for unit, n in [("d", 86400.0), ("h", 3600.0), ("m", 60.0)]:
        if secs >= n:
            return f"{secs / n:g}{unit}"
    return f"{secs:g}s"

# ---- `[[jail]]` --------------------------------------------------------------------------------

# the keys of a `[[jail]]` table
SPEC_KEYS = [
    "name",
    "rules",
    "path",
    "statuses",
    "methods",
    "maxretry",
    "findtime",
    "bantime",
    "kind",
    "ignore_path",
    "request",
    "fleet",
    "machines",
    "enabled",
]

def spec_strs(spec: Json, key: str, where: str) -> list[str] throws ValueError:
    """A list of texts of a `[[jail]]`.

    spec: the table.
    key: the key.
    where: the jail, for messages.
    returns: the texts.
    throws ValueError: not a list of texts.
    """
    var out: list[str] = []
    for x in spec.get(key).unwrap_or(JsonArray([])).as_list().unwrap_or([]):
        match x.as_str():
            case Some(s):
                out.append(s)
            case None:
                raise ValueError(f"{where}: {key} is a list of texts")
    return out

def apply_spec(base: Jail, spec: Json, where: str) -> Jail throws ValueError:
    """A `[[jail]]` table over a jail: the keys it gives replace the
    jail's.

    base: the jail (a built-in of that name, or one with its name only).
    spec: the table.
    where: the jail, for messages.
    returns: the jail.
    throws ValueError: an unknown key or a bad value.
    """
    for k, _v in spec.as_dict().unwrap_or({}).items():
        if not (k in SPEC_KEYS):
            raise ValueError(f"{where}: '{k}' is not a jail's key ({", ".join(SPEC_KEYS)})")
    var j = base.clone()
    match spec.get("rules"):
        case Some(_r):
            j.rules = spec_strs(spec, "rules", where)
        case None:
            pass
    match spec.get("path"):
        case Some(p):
            match p.as_str():
                case Some(s):
                    j.path = s
                case None:
                    raise ValueError(f"{where}: path is a regular expression")
        case None:
            pass
    match spec.get("statuses"):
        case Some(st):
            var xs: list[int] = []
            for x in st.as_list().unwrap_or([]):
                match x.as_int():
                    case Some(n):
                        if n < 100 or n > 999:
                            raise ValueError(f"{where}: statuses are HTTP statuses")
                        xs.append(n)
                    case None:
                        xs.append(status_class(x.as_str().unwrap_or(""), where))
            j.statuses = xs
        case None:
            pass
    match spec.get("methods"):
        case Some(_m):
            j.methods = [m.upper() for m in spec_strs(spec, "methods", where)]
        case None:
            pass
    match spec.get("maxretry"):
        case Some(m):
            j.maxretry = m.as_int().unwrap_or(0)
            if j.maxretry < 1:
                raise ValueError(f"{where}: maxretry is 1 or more")
        case None:
            pass
    match spec.get("findtime"):
        case Some(f):
            j.findtime = seconds_of(f, where + ": findtime")
        case None:
            pass
    match spec.get("bantime"):
        case Some(b):
            j.bantime = seconds_of(b, where + ": bantime")
        case None:
            pass
    match spec.get("kind"):
        case Some(k2):
            j.kind = k2.as_str().unwrap_or("")
        case None:
            pass
    match spec.get("ignore_path"):
        case Some(ip):
            match ip.as_str():
                case Some(s2):
                    j.ignore_path = s2
                case None:
                    raise ValueError(f"{where}: ignore_path is a regular expression")
        case None:
            pass
    match spec.get("request"):
        case Some(rq):
            match rq.as_str():
                case Some(s3):
                    j.request = s3
                case None:
                    raise ValueError(f"{where}: request is a regular expression")
        case None:
            pass
    match spec.get("fleet"):
        case Some(fl):
            match fl.as_bool():
                case Some(b):
                    j.fleet = b
                case None:
                    raise ValueError(f"{where}: fleet is true or false")
        case None:
            pass
    check_jail(j, where)
    return j

def status_class(s: str, where: str) -> int throws ValueError:
    """A class of statuses as `[[jail]]` gives it.

    s: `1xx` to `5xx`.
    where: the jail, for messages.
    returns: its digit, 1 to 5.
    throws ValueError: another text.
    """
    t = s.lower()
    if t.byte_len() == 3 and t.ends_with("xx"):
        d = t.byte_slice(0, 1).parse_int().unwrap_or(0)
        if d >= 1 and d <= 5:
            return d
    raise ValueError(f"{where}: statuses is a list of HTTP statuses and classes (4xx)")

def status_counts(statuses: list[int], status: int) -> bool:
    """Whether a jail's statuses take an answer.

    statuses: the statuses and classes (1 to 5), every answer when
        empty.
    status: the answer's.
    returns: true when the status or its class is among them.
    """
    return len(statuses) == 0 or status in statuses or status // 100 in statuses

def check_jail(j: Jail, where: str) throws ValueError:
    """Whether a jail can work.

    j: the jail.
    where: the jail, for messages.
    throws ValueError: no rule and no web criterion, a bad kind, or a
        regular expression that does not compile.
    """
    if len(j.rules) == 0 and not j.web():
        raise ValueError(f"{where}: a jail has rules, or a path, request, statuses or methods")
    if not (j.kind in JAIL_KINDS):
        raise ValueError(f"{where}: kind is brute_force or scan, not '{j.kind}'")
    for key, p in [("path", j.path), ("ignore_path", j.ignore_path), ("request", j.request)]:
        if p != "":
            match regex(p):
                case Ok(_r):
                    pass
                case Err(e):
                    raise ValueError(f"{where}: {key} '{p}': {e.message()}")

def spec_name(spec: Json) -> str:
    """A `[[jail]]` table's name, `web-intrusion` for its older name.

    spec: the table.
    returns: it, "" when absent.
    """
    n = jget_str(spec, "name")
    if n in INTRUSION_ALIASES:
        return "web-intrusion"
    return n

def spec_enabled(spec: Json) -> bool:
    """Whether a `[[jail]]` table turns its jail on.

    spec: the table.
    returns: its `enabled`, true when absent.
    """
    return spec.get("enabled").unwrap_or(JsonBool(true)).as_bool().unwrap_or(true)

def check_specs(specs: list[Json], path: str) throws ValueError:
    """The `[[jail]]` tables of the configuration, checked in their order
    over the built-ins: each one's machines aside, as if every table
    applied.

    specs: the tables.
    path: the configuration's file, for messages.
    throws ValueError: a table without a name, or a bad jail.
    """
    var have: dict[str, Jail] = {}
    for j in builtin_jails():
        have[j.name] = j.clone()
    for spec in specs:
        name = spec_name(spec)
        if name == "" or name.contains(" ") or name.byte_len() > 40:
            raise ValueError(f"{path}: each [[jail]] has a name, one word of 40 bytes at most")
        where = f"{path}: jail {name}"
        machines = spec_strs(spec, "machines", where)
        match spec.get("enabled"):
            case Some(e):
                if e.as_bool().is_none():
                    raise ValueError(f"{where}: enabled is true or false")
            case None:
                pass
        if not spec_enabled(spec):
            continue
        base = have.get(name).unwrap_or(Jail(name))
        j = apply_spec(base, spec, where)
        if len(machines) == 0:
            have[name] = j

def jails_for(host: str, specs: list[Json]) -> list[Jail]:
    """A machine's jails: the built-ins, then each `[[jail]]` table that
    applies to it (no `machines`, or the machine among them) in its
    order: it replaces the jail of its name, its keys over the jail's,
    or adds one; `enabled = false` takes it away.

    host: the machine.
    specs: the tables (checked by check_specs).
    returns: the jails.
    """
    var out = builtin_jails()
    for spec in specs:
        name = spec_name(spec)
        var machines: list[str] = []
        try:
            machines = spec_strs(spec, "machines", name)
        except ValueError:
            continue
        if len(machines) > 0 and not (host in machines):
            continue
        var at = -1
        for i, j in enumerate(out):
            if j.name == name:
                at = i
        if not spec_enabled(spec):
            if at >= 0:
                out.pop(at)
            continue
        base = out[at].clone() if at >= 0 else Jail(name)
        try:
            j2 = apply_spec(base, spec, name)
            if at >= 0:
                out[at] = j2
            else:
                out.append(j2)
        except ValueError:
            pass
    return out

# ---- the jails as the bans' list carries them ---------------------------------------------------

def jail_json(j: Jail) -> Json:
    """A jail as JSON.

    j: the jail.
    returns: the object.
    """
    return JsonObject(
        {
            "name": JsonStr(j.name),
            "rules": JsonArray([JsonStr(r) for r in j.rules]),
            "path": JsonStr(j.path),
            "statuses": JsonArray([JsonInt(s) for s in j.statuses]),
            "methods": JsonArray([JsonStr(m) for m in j.methods]),
            "maxretry": JsonInt(j.maxretry),
            "findtime": JsonFloat(j.findtime),
            "bantime": JsonFloat(j.bantime),
            "kind": JsonStr(j.kind),
            "ignore_path": JsonStr(j.ignore_path),
            "request": JsonStr(j.request),
            "fleet": JsonBool(j.fleet),
        },
    )

def jail_of_json(o: Json) -> Jail:
    """A jail from JSON.

    o: the object.
    returns: the jail.
    """
    var rules: list[str] = []
    for r in o.get("rules").unwrap_or(JsonNull).as_list().unwrap_or([]):
        rules.append(r.as_str().unwrap_or(""))
    var statuses: list[int] = []
    for s in o.get("statuses").unwrap_or(JsonNull).as_list().unwrap_or([]):
        statuses.append(s.as_int().unwrap_or(0))
    var methods: list[str] = []
    for m in o.get("methods").unwrap_or(JsonNull).as_list().unwrap_or([]):
        methods.append(m.as_str().unwrap_or(""))
    return Jail(
        jget_str(o, "name"),
        rules,
        jget_str(o, "path"),
        statuses,
        methods,
        max(jget_int(o, "maxretry", 3), 1),
        jget_float(o, "findtime", 600.0),
        jget_float(o, "bantime", 86400.0),
        jget_str(o, "kind"),
        jget_str(o, "ignore_path"),
        jget_str(o, "request"),
        o.get("fleet").unwrap_or(JsonNull).as_bool().unwrap_or(true),
    )

def jails_of_doc(doc: Json) -> list[Jail]:
    """The jails a bans' list gives this machine.

    doc: the server's answer to `GET /api/v1/bans`.
    returns: its `jails`; the built-ins when it has none (a server
        before jails).
    """
    match doc.get("jails"):
        case Some(js):
            var out: list[Jail] = []
            for o in js.as_list().unwrap_or([]):
                out.append(jail_of_json(o))
            return out
        case None:
            return builtin_jails()
    return builtin_jails()

# ---- what a line shows a jail -----------------------------------------------------------------

@clone
class Hit:
    """A line, as the jails see it.

    t: when.
    src: the client's address, canonical.
    tags: the rules its event matched (`ssh_fail`, `web_leak`).
    method: a web request's method, "" for another line.
    target: its target.
    status: its answer's status, 0 for another line.
    request: its request line, as sent (`GET /a HTTP/1.1`).
    """
    t: float
    src: str
    tags: list[str] = []
    method: str = ""
    target: str = ""
    status: int = 0
    request: str = ""

def jail_matches(
    j: Jail,
    re: Option[Regex],
    h: Hit,
    ignore: Option[Regex],
    req: Option[Regex],
) -> bool:
    """Whether a line counts for a jail.

    j: the jail.
    re: its `path` compiled, None when it has none (or it does not
        compile: the jail's web criterion then matches nothing).
    h: the line.
    ignore: its `ignore_path` compiled, None for none.
    req: its `request` compiled, None for none (or one that does not
        compile: the jail's web criterion then matches nothing).
    returns: for a jail of rules only, true when one of the line's
        tags is one of them; for a jail with a web criterion, true when
        the line is a web request that meets its `statuses` and
        `methods`, and either holds one of its rules or meets its
        `path` and `request` and not its `ignore_path` (a jail of rules
        and statuses without `path` or `request` counts its rules'
        requests only).
    """
    var tagged = false
    for r in j.rules:
        if r in h.tags:
            tagged = true
    if h.status == 0 or not j.web():
        return tagged
    if not status_counts(j.statuses, h.status):
        return false
    if len(j.methods) > 0 and not (h.method.upper() in j.methods):
        return false
    if tagged:
        return true
    if len(j.rules) > 0 and j.path == "" and j.request == "":
        return false
    target = pct_decode(h.target).lower()
    match ignore:
        case Some(ig):
            if ig.matches(target):
                return false
        case None:
            pass
    if j.path != "":
        match re:
            case Some(r):
                if not r.matches(target):
                    return false
            case None:
                return false
    if j.request != "":
        match req:
            case Some(rq):
                if not rq.matches(h.request):
                    return false
            case None:
                return false
    return true

# ---- the exclusions ----------------------------------------------------------------------------

@clone
class Exclusions:
    """The addresses an agent never bans locally.

    mine: this machine's addresses.
    server: the server's addresses.
    never: the server's `never_ban` blocks.
    spare: the addresses the server spares: the fleet's, and those that
        logged in successfully within `login_grace_days`.
    unban: the addresses whose local bans the server lifted, with until
        when.
    """
    mine: list[str] = []
    server: list[str] = []
    never: list[str] = []
    spare: set[str] = set()
    unban: dict[str, float] = {}

    def reason(self, addr: str, now: float) -> str:
        """Why an address is not banned locally.

        addr: the address.
        now: the agent's time.
        returns: the reason, "" when it may be banned.
        """
        r = local_exclusion(addr, self.mine, self.server, self.never)
        if r != "":
            return r
        a = canon_ip(addr)
        if a in self.spare:
            return "spared by the server"
        if self.unban.get(a).unwrap_or(0.0) > now:
            return "lifted by the server"
        return ""

def exclusions_of_doc(doc: Json, mine: list[str], server: list[str], now: float) -> Exclusions:
    """The exclusions of a bans' list.

    doc: the server's answer to `GET /api/v1/bans`: `never_ban`, `spare`,
        `unban` (`[{"addr", "until"}]`).
    mine: this machine's addresses.
    server: the server's addresses.
    now: the agent's time (an unban's end is counted from the server's
        `now`).
    returns: them.
    """
    var ex = Exclusions()
    ex.mine = mine.clone()
    ex.server = server.clone()
    for c in doc.get("never_ban").unwrap_or(JsonNull).as_list().unwrap_or([]):
        ex.never.append(c.as_str().unwrap_or(""))
    for a in doc.get("spare").unwrap_or(JsonNull).as_list().unwrap_or([]):
        c = canon_ip(a.as_str().unwrap_or(""))
        if c != "":
            ex.spare.add(c)
    srv_now = jget_float(doc, "now", now)
    for u in doc.get("unban").unwrap_or(JsonNull).as_list().unwrap_or([]):
        c = canon_ip(jget_str(u, "addr"))
        if c != "":
            ex.unban[c] = jget_float(u, "until", 0.0) - srv_now + now
    return ex

# ---- the agent's jails -------------------------------------------------------------------------

def compile_or(pattern: str, what: str, errors: var list[str]) -> Option[Regex]:
    """A jail's regular expression, compiled.

    pattern: it, "" for none.
    what: what it is, for the message.
    errors: the failures, appended to.
    returns: it compiled, None for none or when it does not compile.
    """
    if pattern == "":
        return None
    match regex(pattern):
        case Ok(x):
            return Some(x)
        case Err(e):
            errors.append(f"{what}: {e.message()}")
            return None
    return None

@clone
class LocalBan:
    """An address banned on this machine by its jails, or imported from
    fail2ban.

    addr: the address.
    jail: the jail (`sshd`, `fail2ban:sshd`).
    kind: the fleet ban it becomes (`brute_force`, `scan`).
    at: when it was banned.
    until: when the local ban ends.
    imported: it comes from fail2ban: the server bans it silently.
    reported: a batch carries it to the server.
    fleet: the server makes it a fleet ban; false: it stays here.
    """
    addr: str
    jail: str
    kind: str
    at: float
    until: float
    imported: bool = false
    reported: bool = false
    fleet: bool = true

@clone
class JailEngine:
    """The agent's jails: their counters and the local bans.

    jails: the jails.
    res: each jail's `path` compiled (None for none).
    ignores: each jail's `ignore_path` compiled (None for none).
    reqs: each jail's `request` compiled (None for none).
    counts: the times of each address's recent matches, by `jail|address`.
    hits: the matches of each jail since the agent started.
    bans: the local bans, by address.
    errors: the jails that cannot work, in words.
    f2b_imported: the bans imported from fail2ban at the last import.
    f2b_at: when it was, 0 for never.
    restore_id: the server's restore list applied last (take_restore),
        "" for none.
    """
    jails: list[Jail] = []
    res: list[Option[Regex]] = []
    ignores: list[Option[Regex]] = []
    reqs: list[Option[Regex]] = []
    counts: dict[str, list[float]] = {}
    hits: dict[str, int] = {}
    bans: dict[str, LocalBan] = {}
    errors: list[str] = []
    f2b_imported: int = 0
    f2b_at: float = 0.0
    restore_id: str = ""

    def set_jails(var self, jails: list[Jail]):
        """Take a list of jails; the counters of jails gone are dropped.

        jails: the jails.
        """
        var names: list[str] = []
        self.jails = []
        self.res = []
        self.ignores = []
        self.reqs = []
        self.errors = []
        for j in jails:
            r = compile_or(j.path, f"jail {j.name}: path", self.errors)
            ig = compile_or(j.ignore_path, f"jail {j.name}: ignore_path", self.errors)
            rq = compile_or(j.request, f"jail {j.name}: request", self.errors)
            names.append(j.name)
            self.jails.append(j.clone())
            self.res.append(r)
            self.ignores.append(ig)
            self.reqs.append(rq)
        var kept: dict[str, list[float]] = {}
        for k, ts in self.counts.items():
            if k.split("|")[0] in names:
                kept[k] = ts.clone()
        self.counts = move kept

    def same_jails(self, jails: list[Jail]) -> bool:
        """Whether a list of jails is the one in force.

        jails: the jails.
        returns: true when they are equal, in the same order.
        """
        if len(jails) != len(self.jails):
            return false
        for i, j in enumerate(jails):
            if json_dumps(jail_json(j)) != json_dumps(jail_json(self.jails[i])):
                return false
        return true

    def banned(self, addr: str, now: float) -> bool:
        """Whether an address is banned locally now.

        addr: the address.
        now: the time.
        returns: true when a local ban is in force.
        """
        match self.bans.get(addr):
            case Some(b):
                return b.until > now
            case None:
                return false
        return false

    def feed(var self, h: Hit, now: float, ex: Exclusions) -> list[LocalBan]:
        """Count a line: each jail it matches counts it for its address;
        the jail that reaches its `maxretry` within its `findtime` bans
        the address. A line older than the jail's `findtime`, an address
        banned already or one excluded counts for nothing.

        h: the line.
        now: the time.
        ex: the exclusions.
        returns: the new local bans.
        """
        var out: list[LocalBan] = []
        if h.src == "":
            return out
        for i, j in enumerate(self.jails):
            if not jail_matches(j, self.res[i], h, self.ignores[i], self.reqs[i]):
                continue
            self.hits[j.name] = self.hits.get(j.name).unwrap_or(0) + 1
            if h.t < now - j.findtime or self.banned(h.src, now):
                continue
            if ex.reason(h.src, now) != "":
                continue
            k = j.name + "|" + h.src
            var ts: list[float] = []
            for x in self.counts.get(k).unwrap_or([]):
                if x > h.t - j.findtime:
                    ts.append(x)
            ts.append(h.t)
            if len(ts) >= j.maxretry:
                self.counts.remove(k)
                b = LocalBan(
                    h.src,
                    j.name,
                    j.kind,
                    now,
                    now + min(j.bantime, LOCAL_MAX_SECONDS),
                    false,
                    false,
                    j.fleet,
                )
                self.bans[h.src] = b.clone()
                out.append(b)
            else:
                self.counts[k] = ts
        return out

    def add_ban(var self, b: LocalBan, now: float, ex: Exclusions) -> bool:
        """Keep a ban from elsewhere (fail2ban's), its end capped at
        `LOCAL_MAX_SECONDS` from now.

        b: the ban.
        now: the time.
        ex: the exclusions.
        returns: true when it is new: the address was not banned until
            then already, and it is not excluded.
        """
        a = canon_ip(b.addr)
        if a == "" or b.until <= now or ex.reason(a, now) != "":
            return false
        match self.bans.get(a):
            case Some(old):
                if (
                    old.until >= b.until
                    or old.until > now and old.until >= now + LOCAL_MAX_SECONDS - 60.0
                ):
                    return false
            case None:
                pass
        var x = b.clone()
        x.addr = a
        x.until = min(b.until, now + LOCAL_MAX_SECONDS)
        x.reported = false
        self.bans[a] = x
        return true

    def take_restore(var self, doc: Json, now: float, ex: Exclusions) -> int:
        """Merge the server's restore list (the bans this machine
        imported from fail2ban, still in force) once: each ban added
        when it is new or ends later than the one kept (add_ban), as
        already reported: it makes no fleet ban again.

        doc: the server's bans' list, its `restore` `{"id", "bans"}`
            and `now`.
        now: the agent's time (a ban's times are counted from the
            server's `now`).
        ex: the exclusions.
        returns: the bans added.
        """
        r = doc.get("restore").unwrap_or(JsonNull)
        id = jget_str(r, "id")
        if id == "" or id == self.restore_id:
            return 0
        shift = now - jget_float(doc, "now", now)
        var n = 0
        for o in r.get("bans").unwrap_or(JsonNull).as_list().unwrap_or([]):
            var b = local_ban_of_json(o)
            b.at += shift
            b.until += shift
            b.imported = true
            if self.add_ban(b, now, ex):
                self.bans[b.addr].reported = true
                n += 1
        self.restore_id = id
        return n

    def prune(var self, now: float, ex: Exclusions) -> int:
        """Forget the expired bans, those the server lifted or spares, and
        the counters past their window; keep the `MAX_COUNTERS` latest.

        now: the time.
        ex: the exclusions.
        returns: the bans lifted for the server.
        """
        var lifted = 0
        var kept: dict[str, LocalBan] = {}
        for a, b in self.bans.items():
            if b.until <= now:
                continue
            if ex.reason(a, now) != "":
                lifted += 1
                continue
            kept[a] = b.clone()
        self.bans = move kept
        var window: dict[str, float] = {}
        for j in self.jails:
            window[j.name] = j.findtime
        var counts: dict[str, list[float]] = {}
        var order: list[(float, str)] = []
        for k, ts in self.counts.items():
            w = window.get(k.split("|")[0]).unwrap_or(0.0)
            var keep: list[float] = []
            for t in ts:
                if t > now - w:
                    keep.append(t)
            if len(keep) > 0:
                order.append((-keep[len(keep) - 1], k))
                counts[k] = keep
        if len(counts) > MAX_COUNTERS:
            var kept2: dict[str, list[float]] = {}
            for _t, k in sorted(order)[:MAX_COUNTERS]:
                kept2[k] = counts[k].clone()
            counts = move kept2
        self.counts = move counts
        return lifted

    def wanted(self, now: float, ex: Exclusions) -> list[(str, int)]:
        """The local bans to apply.

        now: the time.
        ex: the exclusions.
        returns: the addresses with their seconds left, the excluded
            ones left out.
        """
        var out: list[(str, int)] = []
        for a, b in self.bans.items():
            left = int(b.until - now)
            if left >= 1 and ex.reason(a, now) == "":
                out.append((a, left))
        return out

    def to_report(self, cap: int) -> list[LogEvent]:
        """The local bans no batch carried yet, as `local_ban` events:
        source `jail`, the jail as the service, the detail `KIND SECONDS`,
        `imported` for fail2ban's, `local` for one that stays here.

        cap: the most events.
        returns: the events, the oldest bans first.
        """
        var bs: list[LocalBan] = []
        for _a, b in self.bans.items():
            if not b.reported:
                bs.append(b.clone())
        var out: list[LogEvent] = []
        for b in sorted(bs, key = lambda x: x.at)[:cap]:
            out.append(local_ban_event(b))
        return out

    def mark_reported(var self, evs: list[LogEvent]):
        """Note the bans a batch carries.

        evs: the batch's `local_ban` events.
        """
        for e in evs:
            if e.rule == "local_ban" and e.src in self.bans:
                self.bans[e.src].reported = true

    def unreported(self) -> int:
        """The local bans no batch carried yet.

        returns: their count.
        """
        var n = 0
        for _a, b in self.bans.items():
            if not b.reported:
                n += 1
        return n

def local_ban_event(b: LocalBan) -> LogEvent:
    """A local ban as the batch carries it.

    b: the ban.
    returns: the `local_ban` event.
    """
    secs = max(int(b.until - b.at), 1)
    detail = (
        f"{b.kind} {secs}"
        + (" imported" if b.imported else "")
        + ("" if b.fleet else " local")
    )
    return LogEvent(b.at, b.at, "jail", "local_ban", b.jail, b.addr, "", detail)

@clone
class BanReport:
    """A `local_ban` event read by the server.

    jail: the jail.
    kind: `brute_force` or `scan`.
    seconds: the local ban's length.
    imported: it comes from fail2ban.
    fleet: it becomes a fleet ban.
    """
    jail: str
    kind: str
    seconds: float
    imported: bool
    fleet: bool = true

def ban_report(e: LogEvent) -> BanReport:
    """What a `local_ban` event says.

    e: the event.
    returns: its jail, kind (`brute_force` when it names another),
        length and origin; it stays local when the detail says `local`
        or it comes from a fail2ban web jail (f2b_fleet).
    """
    w = words(e.detail)
    var kind = w[0] if len(w) > 0 else "brute_force"
    if not (kind in JAIL_KINDS):
        kind = "brute_force"
    var secs = 86400.0
    if len(w) > 1:
        secs = w[1].parse_float().unwrap_or(86400.0)
    imported = "imported" in w
    var fleet = not ("local" in w)
    if imported and e.service.starts_with("fail2ban:"):
        fleet = fleet and f2b_fleet(e.service.byte_slice(9, e.service.byte_len()))
    return BanReport(e.service, kind, max(secs, 1.0), imported, fleet)

# ---- the local bans kept ------------------------------------------------------------------------

def local_ban_json(b: LocalBan) -> Json:
    """A local ban as JSON.

    b: the ban.
    returns: the object.
    """
    return JsonObject(
        {
            "addr": JsonStr(b.addr),
            "jail": JsonStr(b.jail),
            "kind": JsonStr(b.kind),
            "at": JsonFloat(b.at),
            "until": JsonFloat(b.until),
            "imported": JsonBool(b.imported),
            "reported": JsonBool(b.reported),
            "fleet": JsonBool(b.fleet),
        },
    )

def local_ban_of_json(o: Json) -> LocalBan:
    """A local ban from JSON.

    o: the object.
    returns: the ban; one kept without `fleet` becomes a fleet ban
        unless fail2ban's web jail made it (f2b_fleet).
    """
    jail = jget_str(o, "jail")
    imported = o.get("imported").unwrap_or(JsonNull).as_bool().unwrap_or(false)
    var fleet = true
    if imported and jail.starts_with("fail2ban:"):
        fleet = f2b_fleet(jail.byte_slice(9, jail.byte_len()))
    return LocalBan(
        canon_ip(jget_str(o, "addr")),
        jail,
        jget_str(o, "kind"),
        jget_float(o, "at", 0.0),
        jget_float(o, "until", 0.0),
        imported,
        o.get("reported").unwrap_or(JsonNull).as_bool().unwrap_or(false),
        o.get("fleet").unwrap_or(JsonNull).as_bool().unwrap_or(fleet),
    )

def local_path(state: str) -> str:
    """The local bans' file.

    state: the agent's directory.
    returns: `<state>/localbans.json`.
    """
    return state + "/localbans.json"

def save_local(state: str, eng: JailEngine) throws IoError:
    """Keep the local bans and the fail2ban import's count, so a restart
    or a reboot (which empties the kernel's sets) applies them again.

    state: the agent's directory.
    eng: the jails.
    throws IoError: the file cannot be written.
    """
    makedirs(state)?
    p = local_path(state)
    var arr: list[Json] = []
    for _a, b in eng.bans.items():
        arr.append(local_ban_json(b))
    write_file(
        p + ".new",
        json_dumps(JsonObject({"bans": JsonArray(move arr), "fail2ban_imported": JsonInt(eng.f2b_imported), "fail2ban_at": JsonFloat(eng.f2b_at), "restore_id": JsonStr(eng.restore_id)})) + "\n",
    )?
    chmod(p + ".new", 0o600)?
    rename(p + ".new", p)?

def load_local(state: str, now: float) -> JailEngine:
    """The local bans kept, the expired ones dropped.

    state: the agent's directory.
    now: the time.
    returns: the jails' state with them (no jails yet); empty when there
        is no file or it cannot be read.
    """
    var eng = JailEngine()
    p = local_path(state)
    if not exists(p):
        return eng
    try:
        j = json_loads(read_file(p)?)
        for o in j.get("bans").unwrap_or(JsonNull).as_list().unwrap_or([]):
            b = local_ban_of_json(o)
            a = b.addr
            if a != "" and b.until > now:
                eng.bans[a] = b
        eng.f2b_imported = jget_int(j, "fail2ban_imported", 0)
        eng.f2b_at = jget_float(j, "fail2ban_at", 0.0)
        eng.restore_id = jget_str(j, "restore_id")
    except IoError:
        pass
    except ValueError:
        pass
    return eng

def jails_state(eng: JailEngine, f2b: str, now: float) -> Json:
    """The jails' state as a batch carries it.

    eng: the jails.
    f2b: fail2ban's state (`running`, `running, imported 1313`,
        `stopped`, `absent`).
    now: the time.
    returns: `{"active": N, "local_bans": N, "fail2ban": "...", "by_jail":
        {name: [hits, bans]}}`.
    """
    var by: dict[str, list[int]] = {}
    for j in eng.jails:
        by[j.name] = [eng.hits.get(j.name).unwrap_or(0), 0]
    var n = 0
    for _a, b in eng.bans.items():
        if b.until <= now:
            continue
        n += 1
        if not (b.jail in by):
            by[b.jail] = [0, 0]
        by[b.jail][1] += 1
    var o: dict[str, Json] = {}
    for name, v in by.items():
        o[name] = JsonArray([JsonInt(v[0]), JsonInt(v[1])])
    return JsonObject(
        {
            "active": JsonInt(len(eng.jails)),
            "local_bans": JsonInt(n),
            "fail2ban": JsonStr(f2b),
            "by_jail": JsonObject(move o),
        },
    )
