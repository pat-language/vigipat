"""The accounts probe: the accounts with a login shell and whether they
have a password, the members of the administrator groups, the sudoers
rules in summary, and the logins of the last 30 days."""

from std.json import Json, JsonNull, JsonBool, JsonStr, JsonInt, JsonArray, JsonObject
from text import lines_of, words, after, before, rfind
from jx import jopt, jstrs, jstrs_dict
from ctx import Ctx

# the groups whose members are administrators
ADMIN_GROUPS = ["sudo", "wheel", "admin", "root"]

# the shells that refuse a login
NO_LOGIN_SHELLS = [
    "/usr/sbin/nologin",
    "/sbin/nologin",
    "/bin/false",
    "/usr/bin/false",
    "/bin/sync",
    "/sbin/shutdown",
    "/sbin/halt",
    "/usr/bin/nologin",
]

# the days of logins collected
LOGIN_DAYS = 30

@clone
class PasswdEntry:
    """An account of /etc/passwd.

    name: the user name.
    uid: the user id.
    gid: the primary group id.
    home: the home directory.
    shell: the login shell.
    """
    name: str
    uid: int
    gid: int
    home: str
    shell: str

    def can_login(self) -> bool:
        """Whether the shell lets the account log in.

        returns: false for nologin, false and the like, and an empty
            shell's /bin/sh counts as a login shell.
        """
        return self.shell not in NO_LOGIN_SHELLS

@clone
class Group:
    """A group of /etc/group.

    name: the group name.
    gid: the group id.
    members: its listed members (not those whose primary group it is).
    """
    name: str
    gid: int
    members: list[str]

def parse_passwd(text: str) -> list[PasswdEntry]:
    """Read /etc/passwd (`name:x:uid:gid:gecos:home:shell`).

    text: the file's text.
    returns: the accounts, in file order.
    """
    var out: list[PasswdEntry] = []
    for line in lines_of(text):
        f = line.split(":")
        if len(f) < 7 or f[0].starts_with("+") or f[0].starts_with("-"):
            continue
        out.append(
            PasswdEntry(
                f[0],
                f[2].parse_int().unwrap_or(-1),
                f[3].parse_int().unwrap_or(-1),
                f[5],
                f[6],
            ),
        )
    return out

def parse_group(text: str) -> list[Group]:
    """Read /etc/group (`name:x:gid:member,member`).

    text: the file's text.
    returns: the groups, in file order.
    """
    var out: list[Group] = []
    for line in lines_of(text):
        f = line.split(":")
        if len(f) < 4:
            continue
        out.append(
            Group(
                f[0],
                f[2].parse_int().unwrap_or(-1),
                [m.trim() for m in f[3].split(",") if m.trim() != ""],
            ),
        )
    return out

def parse_shadow(text: str) -> dict[str, str]:
    """The password state of each account, from /etc/shadow; the hash
    itself is not kept.

    text: the file's text.
    returns: per account, `set` (a usable password), `locked` (`!` or
        `*` before or in place of a hash), or `empty` (no password at
        all: anyone may log in where the service allows it).
    """
    var out: dict[str, str] = {}
    for line in lines_of(text):
        f = line.split(":")
        if len(f) < 2:
            continue
        h = f[1]
        if h == "":
            out[f[0]] = "empty"
        elif h.starts_with("!") or h.starts_with("*"):
            out[f[0]] = "locked"
        else:
            out[f[0]] = "set"
    return out

def group_members(name: str, groups: list[Group], users: list[PasswdEntry]) -> list[str]:
    """The members of a group: those listed, and those whose primary
    group it is.

    name: the group.
    groups: the groups.
    users: the accounts.
    returns: the members, sorted; empty when the group does not exist.
    """
    var out: list[str] = []
    for g in groups:
        if g.name == name:
            for m in g.members:
                if m not in out:
                    out.append(m)
            for u in users:
                if u.gid == g.gid and u.name not in out:
                    out.append(u.name)
    return sorted(out)

@clone
class SudoRule:
    """A sudoers rule in summary.

    who: the users, `%groups` and aliases it applies to.
    nopasswd: whether it runs commands without a password.
    commands: the commands' part, as written (`ALL`, `/usr/bin/apt`).
    file: the file holding it.
    """
    who: list[str]
    nopasswd: bool
    commands: str
    file: str

    def to_json(self) -> Json:
        """The rule as JSON.

        returns: an object with who, nopasswd, commands and file.
        """
        return JsonObject(
            {
                "who": jstrs(self.who),
                "nopasswd": JsonBool(self.nopasswd),
                "commands": JsonStr(self.commands),
                "file": JsonStr(self.file),
            },
        )

class Sudoers:
    """What sudoers files say, in summary.

    rules: the user specifications.
    aliases: the User_Alias definitions, by name.
    includes: the `@includedir`/`#includedir` and `@include`/`#include`
        targets.
    """
    rules: list[SudoRule]
    aliases: dict[str, list[str]]
    includes: list[str]

def parse_sudoers(text: str, file: str) -> Sudoers:
    """Read a sudoers file in summary: its user specifications (`who
    host = (runas) [NOPASSWD:] commands`), its User_Alias lines, and its
    includes. Defaults and the other aliases are skipped.

    text: the file's text.
    file: its path, recorded in each rule.
    returns: the summary.
    """
    var rules: list[SudoRule] = []
    var aliases: dict[str, list[str]] = {}
    var includes: list[str] = []
    var joined = ""
    for raw in lines_of(text):
        if raw.ends_with("\\"):
            joined += raw[:-1] + " "
            continue
        line = (joined + raw).trim()
        joined = ""
        if line == "":
            continue
        if line.starts_with("#include") or line.starts_with("@include"):
            w = words(line)
            if len(w) >= 2:
                includes.append(w[1])
            continue
        if line.starts_with("#"):
            continue
        w = words(line)
        first = w[0]
        if (
            first.starts_with("Defaults")
            or first == "Cmnd_Alias"
            or first == "Host_Alias"
            or first == "Runas_Alias"
        ):
            continue
        if first == "User_Alias":
            rest = line[len("User_Alias"):]
            for def_ in rest.split(":"):
                name = before(def_, "=").trim()
                if name != "":
                    aliases[name] = [m.trim() for m in after(def_, "=").split(",") if m.trim() != ""]
            continue
        if not line.contains("="):
            continue
        left = before(line, "=").trim()
        right = after(line, "=").trim()
        lw = words(left)
        if len(lw) < 2:
            continue
        who = [x.trim() for x in " ".join(lw[:-1]).split(",") if x.trim() != ""]
        var cmds = right
        if cmds.starts_with("("):
            cmds = after(cmds, ")").trim()
        nopasswd = right.contains("NOPASSWD:")
        for tag in [
            "NOPASSWD:",
            "PASSWD:",
            "NOEXEC:",
            "EXEC:",
            "SETENV:",
            "NOSETENV:",
            "LOG_INPUT:",
            "NOLOG_INPUT:",
            "LOG_OUTPUT:",
            "NOLOG_OUTPUT:",
        ]:
            cmds = cmds.replace(tag, "").trim()
        rules.append(SudoRule(move who, nopasswd, cmds, file))
    return Sudoers(move rules, move aliases, move includes)

@clone
class LoginSummary:
    """The logins of one user over the period.

    user: the user.
    count: the sessions.
    last: the start of the latest, as `last` wrote it.
    sources: the hosts or addresses they came from, `0.0.0.0` and ""
        for a local console.
    """
    user: str
    count: int
    last: str
    sources: list[str]

    def to_json(self) -> Json:
        """The summary as JSON.

        returns: an object with user, count, last and sources.
        """
        return JsonObject(
            {
                "user": JsonStr(self.user),
                "count": JsonInt(self.count),
                "last": JsonStr(self.last),
                "sources": jstrs(self.sources),
            },
        )

MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

def full_time_iso(w: list[str], at: int) -> str:
    """An ISO date and time from `last -F`'s five words (`Mon Dec 15
    09:12:01 2025`).

    w: the line's words.
    at: the first one's index (the weekday).
    returns: `2025-12-15T09:12:01`, "" when they do not parse.
    """
    if at + 5 > len(w):
        return ""
    var month = 0
    for i, m in enumerate(MONTHS):
        if w[at + 1] == m:
            month = i + 1
    day = w[at + 2].parse_int().unwrap_or(0)
    year = w[at + 4].parse_int().unwrap_or(0)
    if month == 0 or day == 0 or year == 0:
        return ""
    return f"{year:04d}-{month:02d}-{day:02d}T{w[at + 3]}"

def parse_last(text: str, since: str) -> list[LoginSummary]:
    """Read `last -i -w --time-format iso` (`alice pts/0 10.200.0.6
    2025-12-15T09:12:01+01:00 - ...`) or `last -i -w -F` (`alice pts/0
    10.200.0.6 Mon Dec 15 09:12:01 2025 - ...`) into one summary per user.
    The reboot, shutdown and runlevel records and the closing `wtmp
    begins` line are skipped.

    text: the output.
    since: the earliest start kept, `YYYY-MM-DD` ("" keeps every one).
    returns: the summaries, by user name.
    """
    var by: dict[str, LoginSummary] = {}
    for line in lines_of(text):
        w = words(line)
        if len(w) < 4:
            continue
        user = w[0]
        if (
            user == "reboot"
            or user == "shutdown"
            or user == "runlevel"
            or user == "wtmp"
            or user == "btmp"
            or line.contains("begins ")
        ):
            continue
        source = w[2]
        var start = ""
        if len(w[3]) >= 19 and w[3][4] == '-' and w[3][10] == 'T':
            start = w[3]
        else:
            start = full_time_iso(w, 3)
        if start == "" or (since != "" and start[:10] < since):
            continue
        if user not in by:
            by[user] = LoginSummary(user, 0, start, [])
        by[user].count += 1
        if start > by[user].last:
            by[user].last = start
        if source not in by[user].sources:
            by[user].sources.append(source)
    var out: list[LoginSummary] = []
    for k in sorted(by.keys()):
        out.append(by[k].clone())
    return out

def days_ago(days: int) -> str:
    """The UTC date some days before now.

    days: how many days.
    returns: `YYYY-MM-DD`.
    """
    now = datetime_fromtimestamp(float(time_ns()) / 1000000000, offset = Some(0))
    d = now.date() + TimeDelta(days = -days)
    return d.isoformat()

def collect_accounts(ctx: var Ctx) -> (Json, list[PasswdEntry], list[Group]):
    """Collect the accounts, groups, sudoers rules and logins.

    ctx: the collection's context.
    returns: the accounts section, and the accounts and groups for the
        ssh and containers probes.
    """
    # getent sees the directory's accounts too (SSSD, LDAP), which
    # /etc/passwd and /etc/group leave out; the files are the fallback
    var users: list[PasswdEntry] = []
    var users_source = "getent"
    match ctx.run("accounts", ["getent", "passwd"], record = false):
        case Some(t):
            users = parse_passwd(t)
        case None:
            users_source = "/etc/passwd"
            match ctx.read("accounts", "/etc/passwd"):
                case Some(t):
                    users = parse_passwd(t)
                case None:
                    pass
    var groups: list[Group] = []
    match ctx.run("accounts", ["getent", "group"], record = false):
        case Some(t):
            groups = parse_group(t)
        case None:
            match ctx.read("accounts", "/etc/group"):
                case Some(t):
                    groups = parse_group(t)
                case None:
                    pass
    var shadow: dict[str, str] = {}
    var shadow_read = false
    # FreeBSD keeps the hashes in master.passwd, in the same first two fields
    shadow_file = "/etc/master.passwd" if not exists("/etc/shadow") and exists("/etc/master.passwd") else "/etc/shadow"
    match ctx.read("accounts", shadow_file):
        case Some(t):
            shadow = parse_shadow(t)
            shadow_read = true
        case None:
            pass
    var login: list[Json] = []
    for u in users:
        if u.can_login():
            var o: dict[str, Json] = {}
            o["name"] = JsonStr(u.name)
            o["uid"] = JsonInt(u.uid)
            o["home"] = JsonStr(u.home)
            o["shell"] = JsonStr(u.shell)
            o["password"] = JsonStr(
                shadow.get(u.name).unwrap_or("unknown" if not shadow_read else "absent"),
            )
            login.append(JsonObject(move o))
    var admins: dict[str, list[str]] = {}
    var admin_groups = ADMIN_GROUPS.clone()
    if exists("/usr/local/opnsense/version/core"):
        # OPNsense's administrators, of the web interface and the shell
        admin_groups.append("admins")
    for g in admin_groups:
        for gr in groups:
            if gr.name == g:
                admins[g] = group_members(g, groups, users)
    var rules: list[SudoRule] = []
    var aliases: dict[str, list[str]] = {}
    var sudo_readable = false
    # FreeBSD's sudo is a package, its configuration under /usr/local
    sudoers = "/usr/local/etc/sudoers" if not exists("/etc/sudoers") and exists("/usr/local/etc/sudoers") else "/etc/sudoers"
    var files = [sudoers]
    var k = 0
    while k < len(files) and k < 64:
        path = files[k]
        k += 1
        match ctx.read("accounts", path, missing_ok = path != sudoers):
            case Some(t):
                sudo_readable = true
                s = parse_sudoers(t, path)
                rules.extend(s.rules.clone())
                for name, ms in s.aliases.items():
                    aliases[name] = ms.clone()
                for inc in s.includes:
                    if is_dir(inc):
                        # sudo skips names ending in ~ or holding a dot
                        for n in ctx.list("accounts", inc):
                            if not n.ends_with("~") and not n.contains("."):
                                files.append(inc + "/" + n)
                    else:
                        files.append(inc)
            case None:
                pass
    var logins: list[LoginSummary] = []
    since = days_ago(LOGIN_DAYS)
    if not exists("/bin/freebsd-version"):
        # FreeBSD's last has none of util-linux's options: the logins
        # are not read there
        match ctx.run("accounts", ["last", "-i", "-w", "--time-format", "iso"], record = false):
            case Some(t):
                logins = parse_last(t, since)
            case None:
                match ctx.run("accounts", ["last", "-i", "-w", "-F"]):
                    case Some(t2):
                        logins = parse_last(t2, since)
                    case None:
                        pass
    var o: dict[str, Json] = {}
    o["users_source"] = JsonStr(users_source)
    o["login_users"] = JsonArray(move login)
    o["passwords_read"] = JsonBool(shadow_read)
    o["admin_groups"] = jstrs_dict(admins)
    o["sudoers_readable"] = JsonBool(sudo_readable)
    o["sudo_rules"] = JsonArray([r.to_json() for r in rules])
    o["sudo_user_aliases"] = jstrs_dict(aliases)
    o["logins_since"] = JsonStr(since)
    o["logins"] = JsonArray([l.to_json() for l in logins])
    return (JsonObject(move o), move users, move groups)
