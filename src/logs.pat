"""The agent's log rules: each log line decoded (journald's JSON, a
syslog line, a web server's access line), and kept as a `LogEvent` when
one of vigipat's rules matches it (docs/logs.md). The lines themselves
never leave the machine: an event holds the time, the rule, the
service, the source address, the user and a short detail.

The rules, by source:

| rule | source | what |
|---|---|---|
| `ssh_fail` | auth | a failed ssh password, keyboard-interactive or key; root refused |
| `ssh_invalid_user` | auth | an ssh attempt for an account that does not exist |
| `ssh_maxauth` | auth | ssh's maximum authentication attempts exceeded |
| `ssh_preauth` | auth | a connection closed while authenticating, with no failure logged for it |
| `ssh_login` | auth | an ssh login accepted (password, key, ...) |
| `sudo_fail` | auth | sudo's incorrect password attempts |
| `sudo_denied` | auth | a user not in the sudoers runs sudo |
| `su_fail` | auth | a failed su |
| `pam_fail` | auth | a PAM authentication failure of another service |
| `account_add`, `account_del`, `account_mod` | auth | useradd, userdel, usermod, gpasswd |
| `group_add`, `group_del` | auth | groupadd, groupdel |
| `passwd_change` | auth | a password changed (passwd, chpasswd) |
| `gui_fail`, `gui_login` | auth | OPNsense's web GUI: a failed and a successful login |
| `vpn_fail`, `vpn_login` | vpn | OpenVPN: an authentication failure, a client connected |
| `fw_block` | fw | packets blocked by pf (OPNsense's filterlog) or logged by nftables/iptables |
| `web_sqli`, `web_traversal`, `web_cmdi` | web | an SQL injection, a path traversal, a command injection in a request |
| `web_leak` | web | a request for a file that must not be served (`/.env`, `/.git/config`) |
| `web_scan` | web | a request for a well-known scanner's path (`/wp-login.php`, `/cgi-bin/`) |
| `web_scanner_ua` | web | a scanner's user agent (sqlmap, nikto, nuclei, ...) |
| `web_auth_fail` | web | a 401 answer |
| `web_errors` | web | another 4xx answer |
| `mail_auth_fail` | auth | Postfix: a SASL authentication failed |
| `mail_reject` | auth | Postfix: a client's command rejected (relay access denied, unknown user, host not found, ...), as fail2ban's `postfix` filter reads it |
| `mail_unresolved` | auth | Postfix: a client whose name does not resolve to its address |
"""

from std.json import Json, JsonNull, JsonInt, JsonFloat, JsonStr, JsonObject, json_loads
from std.re import regex
from netaddr import canon_ip, ip_family
from text import words, rfind

# the rules whose event is a failed authentication, counted for brute
# force and before a login
FAIL_RULES = [
    "ssh_fail",
    "ssh_invalid_user",
    "ssh_maxauth",
    "ssh_preauth",
    "sudo_fail",
    "su_fail",
    "pam_fail",
    "gui_fail",
    "vpn_fail",
    "web_auth_fail",
    "dash_fail",
    "mail_auth_fail",
]

# the rules whose event is a successful authenticated login
LOGIN_RULES = ["ssh_login", "vpn_login", "gui_login", "dash_login"]

# the rules of an account change
ACCOUNT_RULES = [
    "account_add",
    "account_del",
    "account_mod",
    "group_add",
    "group_del",
    "passwd_change",
    "sudo_fail",
    "sudo_denied",
    "su_fail",
]

# the web rules whose 2xx answer means the attack worked
WEB_ATTACK_RULES = ["web_sqli", "web_traversal", "web_cmdi", "web_leak"]

# the longest detail an event carries
MAX_DETAIL = 160

@clone
class LogEvent:
    """An event kept from the logs.

    t: when (seconds since the epoch), its first occurrence.
    last: its last occurrence (several coalesced).
    source: `auth`, `web`, `vpn`, `fw`, or `jail` for a local ban.
    rule: the rule's id (the module's table).
    service: the program (`sshd`, `sudo`, `nginx`, `openvpn`, `pf`,
        `postfix/smtpd`); for `local_ban`, the jail.
    src: the client's address, "" when the line has none.
    user: the account, "" when none.
    detail: a short detail (a method, a path, ports).
    status: a web answer's status, 0 otherwise.
    size: a web answer's size in bytes.
    count: the occurrences it stands for.
    ports: the distinct destination ports (`fw_block`).
    port: one destination port, before the batch's aggregation.
    """
    t: float
    last: float
    source: str
    rule: str
    service: str
    src: str
    user: str
    detail: str
    status: int = 0
    size: int = 0
    count: int = 1
    ports: int = 0
    port: int = 0

    def key(self) -> str:
        """What equal events share: they are coalesced into one.

        returns: `rule|src|user|service|status`.
        """
        return f"{self.rule}|{self.src}|{self.user}|{self.service}|{self.status}"

def ev(
    t: float,
    source: str,
    rule: str,
    service: str,
    src: str,
    user: str,
    detail: str,
) -> LogEvent:
    """A new event, once.

    t: when.
    source: the source.
    rule: the rule.
    service: the program.
    src: the address (made canonical).
    user: the account.
    detail: the detail.
    returns: the event.
    """
    return LogEvent(
        t,
        t,
        source,
        rule,
        clean(service, 40),
        canon_ip(src),
        clean(user, 64),
        clean(detail, MAX_DETAIL),
    )

def clean(s: str, n: int) -> str:
    """A text as an event carries it: printable ASCII only (another byte
    becomes `?`), at most `n` bytes.

    s: the text.
    n: the longest.
    returns: it.
    """
    var ok = true
    m = s.byte_len()
    for i in range(m):
        b = int(s.byte(i))
        if b < 32 or b > 126:
            ok = false
            break
    if ok and m <= n:
        return s
    var out = ""
    for i in range(min(m, n)):
        b = int(s.byte(i))
        out += str(char(b)) if b >= 32 and b <= 126 else "?"
    return out

def log_event_json(e: LogEvent) -> Json:
    """An event as JSON (the batch's and the server's files).

    e: the event.
    returns: the object; the members at their zero left out.
    """
    var o: dict[str, Json] = {}
    o["t"] = JsonFloat(e.t)
    if e.last != e.t:
        o["last"] = JsonFloat(e.last)
    o["source"] = JsonStr(e.source)
    o["rule"] = JsonStr(e.rule)
    o["service"] = JsonStr(e.service)
    if e.src != "":
        o["src"] = JsonStr(e.src)
    if e.user != "":
        o["user"] = JsonStr(e.user)
    if e.detail != "":
        o["detail"] = JsonStr(e.detail)
    if e.status != 0:
        o["status"] = JsonInt(e.status)
    if e.size != 0:
        o["size"] = JsonInt(e.size)
    if e.count != 1:
        o["count"] = JsonInt(e.count)
    if e.ports != 0:
        o["ports"] = JsonInt(e.ports)
    return JsonObject(move o)

def jget_str(j: Json, key: str) -> str:
    """A string member.

    j: the object.
    key: the member.
    returns: it, "" when absent.
    """
    return j.get(key).unwrap_or(JsonNull).as_str().unwrap_or("")

def jget_int(j: Json, key: str, dflt: int) -> int:
    """An integer member.

    j: the object.
    key: the member.
    dflt: the value when absent.
    returns: it.
    """
    return j.get(key).unwrap_or(JsonNull).as_int().unwrap_or(dflt)

def jget_float(j: Json, key: str, dflt: float) -> float:
    """A number member.

    j: the object.
    key: the member.
    dflt: the value when absent.
    returns: it.
    """
    return j.get(key).unwrap_or(JsonNull).as_float().unwrap_or(dflt)

def log_event_of_json(j: Json) -> LogEvent:
    """An event from JSON, read leniently (a sender's values are cut to
    the lengths an event holds).

    j: the object.
    returns: the event.
    """
    t = jget_float(j, "t", 0.0)
    var e = ev(
        t,
        clean(jget_str(j, "source"), 10),
        clean(jget_str(j, "rule"), 40),
        jget_str(j, "service"),
        jget_str(j, "src"),
        jget_str(j, "user"),
        jget_str(j, "detail"),
    )
    e.last = jget_float(j, "last", t)
    e.status = jget_int(j, "status", 0)
    e.size = jget_int(j, "size", 0)
    e.count = max(jget_int(j, "count", 1), 1)
    e.ports = jget_int(j, "ports", 0)
    return e

# ---- time ----------------------------------------------------------------------------------

MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

def days_from_civil(y: int, m: int, d: int) -> int:
    """The days from 1970-01-01 to a date of the Gregorian calendar.

    y: the year.
    m: the month, 1 to 12.
    d: the day.
    returns: the days.
    """
    yy = y - 1 if m <= 2 else y
    era = (yy if yy >= 0 else yy - 399) // 400
    yoe = yy - era * 400
    mp = m + 9 if m <= 2 else m - 3
    doy = (153 * mp + 2) // 5 + d - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    return era * 146097 + doe - 719468

def civil_of(days: int) -> (int, int, int):
    """The date of a day counted from 1970-01-01.

    days: the day.
    returns: the year, the month and the day.
    """
    z = days + 719468
    era = (z if z >= 0 else z - 146096) // 146097
    doe = z - era * 146097
    yoe = (doe - doe // 1460 + doe // 36524 - doe // 146096) // 365
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    mp = (5 * doy + 2) // 153
    d = doy - (153 * mp + 2) // 5 + 1
    m = mp + 3 if mp < 10 else mp - 9
    y = yoe + era * 400 + (1 if m <= 2 else 0)
    return (y, m, d)

def utc_iso(t: float) -> str:
    """A time in UTC, to the second.

    t: seconds since the epoch.
    returns: `2026-12-20T10:11:12Z`.
    """
    s = int(floor(t))
    days = s // 86400
    rem = s - days * 86400
    y, m, d = civil_of(days)
    return f"{y:04d}-{m:02d}-{d:02d}T{rem // 3600:02d}:{(rem // 60) % 60:02d}:{rem % 60:02d}Z"

def utc_day(t: float) -> str:
    """A time's day in UTC.

    t: seconds since the epoch.
    returns: `2026-12-20`.
    """
    return utc_iso(t).byte_slice(0, 10)

def utc_hour(t: float) -> str:
    """A time's hour in UTC.

    t: seconds since the epoch.
    returns: `2026-12-20T10`.
    """
    return utc_iso(t).byte_slice(0, 13)

def epoch_of(y: int, mo: int, d: int, h: int, mi: int, s: float, offset: int) -> float:
    """A time of a clock as seconds since the epoch.

    y: the year.
    mo: the month.
    d: the day.
    h: the hour.
    mi: the minute.
    s: the seconds.
    offset: the clock's offset from UTC, seconds east.
    returns: the seconds.
    """
    return float(days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 - offset) + s

def num(s: str) -> int:
    """A run of digits.

    s: the text.
    returns: its value, -1 when it is not digits only.
    """
    if s == "":
        return -1
    var n = 0
    for i in range(s.byte_len()):
        b = int(s.byte(i))
        if b < 48 or b > 57:
            return -1
        n = n * 10 + (b - 48)
    return n

def iso_epoch(s: str) -> float:
    """An ISO 8601 time (`2026-12-20T10:11:12.123456+01:00`, `Z`).

    s: the text.
    returns: the seconds since the epoch, -1.0 when it is not one.
    """
    if s.byte_len() < 19 or s.byte(4) != uint8(45) or s.byte(10) != uint8(84):
        return -1.0
    y = num(s.byte_slice(0, 4))
    mo = num(s.byte_slice(5, 7))
    d = num(s.byte_slice(8, 10))
    h = num(s.byte_slice(11, 13))
    mi = num(s.byte_slice(14, 16))
    sec = num(s.byte_slice(17, 19))
    if y < 0 or mo < 1 or mo > 12 or d < 1 or h < 0 or mi < 0 or sec < 0:
        return -1.0
    var i = 19
    var frac = 0.0
    if i < s.byte_len() and (s.byte(i) == uint8(46) or s.byte(i) == uint8(44)):
        var j = i + 1
        var scale = 0.1
        while j < s.byte_len() and int(s.byte(j)) >= 48 and int(s.byte(j)) <= 57:
            frac += float(int(s.byte(j)) - 48) * scale
            scale /= 10.0
            j += 1
        i = j
    var off = 0
    if i < s.byte_len():
        c = s.byte(i)
        if c == uint8(43) or c == uint8(45):
            rest = s.byte_slice(i + 1, s.byte_len()).replace(":", "")
            if rest.byte_len() < 4:
                return -1.0
            oh = num(rest.byte_slice(0, 2))
            om = num(rest.byte_slice(2, 4))
            if oh < 0 or om < 0:
                return -1.0
            off = oh * 3600 + om * 60
            if c == uint8(45):
                off = -off
        elif c != uint8(90):
            return -1.0
    return epoch_of(y, mo, d, h, mi, float(sec) + frac, off)

def bsd_epoch(mon: str, day: str, hms: str, now: float, offset: int) -> float:
    """A traditional syslog time (`Dec 20 10:11:12`), which has no year
    and no zone: the server's local clock, the year that puts it at most
    a day ahead of now.

    mon: the month's name.
    day: the day.
    hms: `HH:MM:SS`.
    now: the time now.
    offset: the local clock's offset from UTC.
    returns: the seconds since the epoch, -1.0 when it is not a time.
    """
    var m = -1
    for i, name in enumerate(MONTHS):
        if name == mon:
            m = i + 1
    d = num(day)
    parts = hms.split(":")
    if m < 0 or d < 1 or d > 31 or len(parts) != 3:
        return -1.0
    h = num(parts[0])
    mi = num(parts[1])
    s = num(parts[2])
    if h < 0 or mi < 0 or s < 0:
        return -1.0
    local_now = now + float(offset)
    y = int(local_now / 31556952.0) + 1970
    var best = -1.0
    for yy in [y - 1, y, y + 1]:
        t = epoch_of(yy, m, d, h, mi, float(s), offset)
        if t <= now + 86400.0 and t > best:
            best = t
    return best

# ---- syslog lines --------------------------------------------------------------------------

@clone
class SysLine:
    """A syslog line, decoded.

    t: when.
    host: the machine it names.
    program: the program (`sshd`), its pid left out.
    pid: the pid, "" when none.
    msg: the message.
    """
    t: float
    host: str
    program: str
    pid: str
    msg: str

def tag_of(tag: str) -> (str, str):
    """A syslog tag's program and pid.

    tag: `sshd[123]:`, `sudo:`, `kernel:`.
    returns: the program and the pid ("" when none).
    """
    var t = tag
    if t.ends_with(":"):
        t = t.byte_slice(0, t.byte_len() - 1)
    b = t.find("[")
    if b >= 0 and t.ends_with("]"):
        return (t.byte_slice(0, b), t.byte_slice(b + 1, t.byte_len() - 1))
    return (t, "")

def next_word(s: str, at: int) -> (str, int):
    """The word that starts at an offset, after any spaces.

    s: the text.
    at: the offset.
    returns: the word and the offset past it ("" and the text's end
        when there is none).
    """
    var i = at
    n = s.byte_len()
    while i < n and s.byte(i) == uint8(32):
        i += 1
    var j = i
    while j < n and s.byte(j) != uint8(32):
        j += 1
    return (s.byte_slice(i, j), j)

def rest_from(s: str, at: int) -> str:
    """The text from an offset, the spaces there left out.

    s: the text.
    at: the offset.
    returns: it.
    """
    var i = at
    while i < s.byte_len() and s.byte(i) == uint8(32):
        i += 1
    return s.byte_slice(i, s.byte_len())

def parse_syslog(line: str, now: float, offset: int) -> Option[SysLine]:
    """A syslog line in one of the formats the fleet writes: RFC 5424
    (OPNsense: `<38>1 2026-12-20T10:11:12+01:00 edge1 sshd 123 - [meta ...]
    msg`), an ISO time first (rsyslog's on Debian 12 and later), or the
    traditional `Dec 20 10:11:12 host sshd[123]: msg`.

    line: the line.
    now: the time now (the traditional format has no year).
    offset: the local clock's offset from UTC.
    returns: the line decoded, None when it is none of them.
    """
    if line.byte_len() < 16:
        return None
    if line.byte(0) == uint8(60):
        gt = line.find(">")
        if gt < 0 or gt > 5:
            return None
        var at = gt + 1
        ver, a1 = next_word(line, at)
        if ver != "1":
            # RFC 3164 with a priority: the rest is traditional
            return parse_syslog(line.byte_slice(gt + 1, line.byte_len()), now, offset)
        ts, a2 = next_word(line, a1)
        host, a3 = next_word(line, a2)
        app, a4 = next_word(line, a3)
        procid, a5 = next_word(line, a4)
        _msgid, a6 = next_word(line, a5)
        var rest = rest_from(line, a6)
        if rest.starts_with("["):
            # structured data: [id k="v" ...] blocks, `]` inside a value escaped
            var i = 0
            var depth = 0
            var inq = false
            while i < rest.byte_len():
                c = rest.byte(i)
                if inq:
                    if c == uint8(92):
                        i += 1
                    elif c == uint8(34):
                        inq = false
                elif c == uint8(34):
                    inq = true
                elif c == uint8(91):
                    depth += 1
                elif c == uint8(93):
                    depth -= 1
                    if depth == 0 and (i + 1 >= rest.byte_len() or rest.byte(i + 1) != uint8(91)):
                        i += 1
                        break
                i += 1
            rest = rest_from(rest, i)
        elif rest.starts_with("- "):
            rest = rest.byte_slice(2, rest.byte_len())
        elif rest == "-":
            rest = ""
        t = iso_epoch(ts)
        if t < 0.0:
            return None
        return Some(SysLine(t, host, app, procid if procid != "-" else "", rest))
    c0 = int(line.byte(0))
    if c0 >= 48 and c0 <= 57:
        ts, a1 = next_word(line, 0)
        t = iso_epoch(ts)
        if t < 0.0:
            return None
        host, a2 = next_word(line, a1)
        tag, a3 = next_word(line, a2)
        prog, pid = tag_of(tag)
        return Some(SysLine(t, host, prog, pid, rest_from(line, a3)))
    mon, a1 = next_word(line, 0)
    day, a2 = next_word(line, a1)
    hms, a3 = next_word(line, a2)
    t = bsd_epoch(mon, day, hms, now, offset)
    if t < 0.0:
        return None
    h0, a4 = next_word(line, a3)
    var host = h0
    var tag = ""
    var a5 = a4
    if h0.ends_with(":") or h0.contains("["):
        # no host: FreeBSD's local lines may lack it
        tag = h0
        host = ""
    else:
        tw, a = next_word(line, a4)
        tag = tw
        a5 = a
    prog, pid = tag_of(tag)
    return Some(SysLine(t, host, prog, pid, rest_from(line, a5)))

# ---- the auth rules ------------------------------------------------------------------------

def word_after(msg: str, key: str) -> str:
    """The word that follows a key.

    msg: the message.
    key: the key, its trailing space included (`from `).
    returns: the word, "" when the key is absent.
    """
    i = msg.find(key)
    if i < 0:
        return ""
    w, _e = next_word(msg, i + key.byte_len())
    return w

def word_after_last(msg: str, key: str) -> str:
    """The word that follows the last occurrence of a key.

    msg: the message.
    key: the key, its trailing space included (`from `).
    returns: the word, "" when the key is absent.

    In sshd messages the source address comes after the user name, which
    is attacker-controlled and may itself hold the key (`Invalid user
    bob from 6.6.6.6 from 203.0.113.9 port 22`): the first occurrence
    would give the forged address, the last the real one.
    """
    i = rfind(msg, key)
    if i < 0:
        return ""
    w, _e = next_word(msg, i + key.byte_len())
    return w

def quoted_after(msg: str, key: str) -> str:
    """The text in single quotes after a key (`user 'bob'`).

    msg: the message.
    key: the key, up to the quote (`user '`).
    returns: the text, "" when absent.
    """
    i = msg.find(key)
    if i < 0:
        return ""
    s = i + key.byte_len()
    j = msg.find_from("'", s)
    if j < 0:
        return ""
    return msg.byte_slice(s, j)

def field_value(msg: str, key: str) -> str:
    """A `key=value` field's value, up to a comma or a space.

    msg: the message.
    key: the key with its `=` (`name=`).
    returns: the value, "" when absent.
    """
    var i = msg.find(key)
    while (
        i > 0
        and msg.byte(i - 1) != uint8(32)
        and msg.byte(i - 1) != uint8(44)
        and msg.byte(i - 1) != uint8(59)
    ):
        i = msg.find_from(key, i + 1)
    if i < 0:
        return ""
    s = i + key.byte_len()
    var j = s
    while (
        j < msg.byte_len()
        and msg.byte(j) != uint8(44)
        and msg.byte(j) != uint8(32)
        and msg.byte(j) != uint8(59)
    ):
        j += 1
    return msg.byte_slice(s, j)

def is_sshd(program: str) -> bool:
    """Whether a program is OpenSSH's server.

    program: the program's name.
    returns: true for `sshd`, `sshd-session`, `sshd-auth`.
    """
    return program == "sshd" or program.starts_with("sshd-")

@clone
class Decoder:
    """The rules' memory across lines: the ssh connections (by pid)
    whose failure was logged, so their closing is not counted again.

    failed_pids: the pids, the latest last.
    """
    failed_pids: list[str] = []

    def note_failed(var self, pid: str):
        """Remember a connection's failure.

        pid: the sshd process.
        """
        if pid == "" or pid in self.failed_pids:
            return
        self.failed_pids.append(pid)
        if len(self.failed_pids) > 2000:
            self.failed_pids = self.failed_pids[1000:]

    def ssh_rule(var self, t: float, prog: str, pid: str, msg: str) -> Option[LogEvent]:
        """An sshd message's event.

        t: when.
        prog: the program.
        pid: its pid.
        msg: the message.
        returns: the event, None when no rule matches.
        """
        if msg.starts_with("Accepted "):
            method = word_after(msg, "Accepted ")
            user = word_after(msg, " for ")
            return Some(ev(t, "auth", "ssh_login", prog, word_after_last(msg, " from "), user, method))
        if msg.starts_with("Failed "):
            if msg.contains(" for invalid user "):
                # its `Invalid user` line counted it
                self.note_failed(pid)
                return None
            method = word_after(msg, "Failed ")
            # `none` is a client's first probe; `publickey` (LogLevel
            # VERBOSE) a key the client offers before the one that works
            if method == "none" or method == "publickey":
                return None
            self.note_failed(pid)
            return Some(
                ev(
                    t,
                    "auth",
                    "ssh_fail",
                    prog,
                    word_after_last(msg, " from "),
                    word_after(msg, " for "),
                    method,
                ),
            )
        if msg.starts_with("Invalid user ") or msg.starts_with("invalid user "):
            self.note_failed(pid)
            # `Invalid user bob from 1.2.3.4 port 22`; an empty name leaves `from` first
            var user = word_after(msg, "nvalid user ")
            if user == "from":
                user = ""
            return Some(
                ev(t, "auth", "ssh_invalid_user", prog, word_after_last(msg, " from "), user, ""),
            )
        if msg.contains("maximum authentication attempts exceeded for "):
            var user = word_after(msg, "exceeded for ")
            if user == "invalid":
                user = word_after(msg, "exceeded for invalid user ")
            self.note_failed(pid)
            return Some(ev(t, "auth", "ssh_maxauth", prog, word_after_last(msg, " from "), user, ""))
        if (
            msg.starts_with("Connection closed by authenticating user ")
            and msg.contains("[preauth]")
        ):
            if pid in self.failed_pids:
                return None
            rest = msg.byte_slice(41, msg.byte_len())
            # `<username> <ip> port <port> [preauth]`: the ip is the word
            # before " port ", the username everything before it.  A
            # positional read (w[0], w[1]) breaks when the attacker-
            # controlled username holds a space.
            pi = rfind(rest, " port ")
            if pi < 0:
                return None
            before = rest.byte_slice(0, pi)
            w = words(before)
            if len(w) >= 2:
                ip = w[len(w) - 1]
                user = " ".join(w[0:len(w) - 1])
                return Some(ev(t, "auth", "ssh_preauth", prog, ip, user, ""))
            return None
        if msg.starts_with("error: PAM: Authentication error for "):
            # FreeBSD's sshd through PAM
            var rule = "ssh_fail"
            var user = word_after(msg, "error for ")
            if user == "illegal":
                rule = "ssh_invalid_user"
                user = word_after(msg, "illegal user ")
            self.note_failed(pid)
            return Some(ev(t, "auth", rule, prog, word_after_last(msg, " from "), user, "PAM"))
        if msg.starts_with("ROOT LOGIN REFUSED FROM "):
            self.note_failed(pid)
            return Some(
                ev(
                    t,
                    "auth",
                    "ssh_fail",
                    prog,
                    word_after_last(msg, "REFUSED FROM "),
                    "root",
                    "root refused",
                ),
            )
        return None

    def syslog_event(var self, l: SysLine) -> Option[LogEvent]:
        """The event of a syslog line, every rule tried in turn by its
        program.

        l: the line.
        returns: the event, None when no rule matches.
        """
        prog = l.program
        msg = l.msg
        t = l.t
        if is_sshd(prog):
            return self.ssh_rule(t, prog, l.pid, msg)
        if prog == "kernel" or prog == "":
            if msg.contains(" SRC=") and msg.contains("IN="):
                return kernel_fw_event(t, msg)
            return None
        if prog == "filterlog":
            return filterlog_event(t, msg)
        if prog.starts_with("openvpn"):
            return vpn_event(t, prog, msg)
        if prog.starts_with("postfix"):
            return mail_event(t, prog, msg)
        return auth_event(t, prog, msg)

def auth_event(t: float, prog: str, msg: str) -> Option[LogEvent]:
    """The event of an authentication or account message, from a
    program other than sshd.

    t: when.
    prog: the program.
    msg: the message.
    returns: the event, None when no rule matches.
    """
    if prog == "sudo":
        # `  bob : 3 incorrect password attempts ; TTY=pts/0 ; ...`
        user = msg.trim().split(" ")[0]
        if msg.contains("incorrect password attempt"):
            i = msg.find(" : ")
            var n = ""
            if i >= 0:
                n = word_after(msg, " : ")
            return Some(
                ev(t, "auth", "sudo_fail", prog, "", user, f"{n} incorrect password attempts"),
            )
        if msg.contains("user NOT in sudoers") or msg.contains("is not in the sudoers file"):
            return Some(ev(t, "auth", "sudo_denied", prog, "", user, "not in sudoers"))
        return None
    if msg.starts_with("FAILED SU (to ") or msg.starts_with("FAILED su for "):
        # `FAILED SU (to root) bob on pts/0`
        var target = "root"
        var user = ""
        if msg.starts_with("FAILED SU (to "):
            close = msg.find(") ")
            if close > 0:
                target = msg.byte_slice(14, close)
                user = word_after(msg, ") ")
        else:
            target = word_after(msg, "FAILED su for ")
            user = word_after(msg, " by ")
        return Some(ev(t, "auth", "su_fail", prog, "", user, f"to {target}"))
    if msg.starts_with("BAD SU "):
        # FreeBSD: `BAD SU bob to root on /dev/pts/0`
        return Some(
            ev(
                t,
                "auth",
                "su_fail",
                prog,
                "",
                word_after(msg, "BAD SU "),
                "to " + word_after(msg, " to "),
            ),
        )
    if msg.contains(":chauthtok): password changed for "):
        return Some(
            ev(t, "auth", "passwd_change", prog, "", word_after(msg, "password changed for "), ""),
        )
    if msg.contains(":auth): authentication failure"):
        # `pam_unix(login:auth): authentication failure; ... rhost=1.2.3.4  user=bob`
        p = msg.find("(")
        c = msg.find(":auth)")
        var service = ""
        if p >= 0 and c > p:
            service = msg.byte_slice(p + 1, c)
        if (
            is_sshd(service)
            or service == "sudo"
            or service == "sudo-i"
            or service == "su"
            or service == "su-l"
        ):
            # sshd, sudo and su log the failure in their own words
            return None
        return Some(
            ev(
                t,
                "auth",
                "pam_fail",
                service if service != "" else prog,
                field_value(msg, "rhost="),
                field_value(msg, "user="),
                "",
            ),
        )
    if prog == "useradd":
        if msg.starts_with("new user: "):
            return Some(
                ev(
                    t,
                    "auth",
                    "account_add",
                    prog,
                    "",
                    field_value(msg, "name="),
                    "shell " + field_value(msg, "shell="),
                ),
            )
        return None
    if prog == "userdel":
        if msg.starts_with("delete user '"):
            return Some(
                ev(t, "auth", "account_del", prog, "", quoted_after(msg, "delete user '"), ""),
            )
        return None
    if prog == "groupadd":
        if msg.starts_with("new group: "):
            return Some(ev(t, "auth", "group_add", prog, "", field_value(msg, "name="), ""))
        return None
    if prog == "groupdel":
        if msg.starts_with("group '") and msg.contains("removed"):
            return Some(ev(t, "auth", "group_del", prog, "", quoted_after(msg, "group '"), ""))
        return None
    if prog == "usermod":
        if msg.starts_with("add '") and msg.contains(" to group '"):
            return Some(
                ev(
                    t,
                    "auth",
                    "account_mod",
                    prog,
                    "",
                    quoted_after(msg, "add '"),
                    "added to group " + quoted_after(msg, "to group '"),
                ),
            )
        if msg.starts_with("change user '"):
            return Some(
                ev(t, "auth", "account_mod", prog, "", quoted_after(msg, "change user '"), msg),
            )
        if msg.starts_with("lock user '") or msg.starts_with("unlock user '"):
            return Some(
                ev(t, "auth", "account_mod", prog, "", quoted_after(msg, "lock user '"), msg),
            )
        return None
    if prog == "gpasswd":
        if msg.starts_with("user ") and msg.contains(" added by ") and msg.contains(" to group "):
            return Some(
                ev(
                    t,
                    "auth",
                    "account_mod",
                    prog,
                    "",
                    word_after(msg, "user "),
                    "added to group " + word_after(msg, " to group "),
                ),
            )
        return None
    if msg.contains("Web GUI authentication error for '"):
        # OPNsense: `/index.php: Web GUI authentication error for 'root' from 1.2.3.4`
        return Some(
            ev(
                t,
                "auth",
                "gui_fail",
                "opnsense",
                word_after(msg, "' from "),
                quoted_after(msg, "error for '"),
                "",
            ),
        )
    if msg.contains("Successful login for user '"):
        # OPNsense: `/index.php: Successful login for user 'root' from: 1.2.3.4 (using ...)`
        return Some(
            ev(
                t,
                "auth",
                "gui_login",
                "opnsense",
                word_after(msg, "' from: "),
                quoted_after(msg, "login for user '"),
                "",
            ),
        )
    return None

# ---- Postfix -------------------------------------------------------------------------------

def bracket_addr(msg: str, at: int) -> str:
    """The address in the first brackets after an offset, as Postfix
    names a client: `unknown[1.2.3.4]`, `mx.example.org[2001:db8::1]`.

    msg: the message.
    at: the offset.
    returns: the address, canonical; "" when the brackets hold none.
    """
    b = msg.find_from("[", at)
    if b < 0:
        return ""
    e = msg.find_from("]", b)
    if e < 0:
        return ""
    a = msg.byte_slice(b + 1, e)
    if ip_family(a) == 0:
        return ""
    return canon_ip(a)

# a rejection that makes `mail_reject`, after `NOQUEUE: reject: `: fail2ban's
# stock `postfix` failregex (POSIX extended); group 1 is the client's
# address, group 8 the reason
MAIL_REJECT = "^[A-Z]{4} from [^[]*\\[([^]]*)\\](:[0-9]+)?: [45][50][04] [45]\\.[0-9]\\.[0-9]+ ((<[^>]*>)?: )?((Helo command|(Sender|Recipient) address) rejected: )?(Service unavailable|(Client host|Command|Data command) rejected|Relay access denied|(Host|Domain) not found|need fully-qualified hostname|match|[Uu](ser unknown|ndeliverable address))([^A-Za-z0-9_]|$)"

# the session errors that make `mail_reject`, followed by `after COMMAND from
# CLIENT[ADDRESS]`
MAIL_ERRORS = ["improper command pipelining", "too many errors"]

def mail_rejected(msg: str) -> (str, str):
    """A rejection fail2ban's stock `postfix` filter counts: `QUEUEID:
    reject:` (or `milter-reject:`) then a command's rejection, or a
    session's error.

    msg: the message.
    returns: the client's address and the reason, ("", "") for another
        message.
    """
    for e in MAIL_ERRORS:
        if msg.starts_with(e + " after "):
            sp = msg.find_from(" ", e.byte_len() + 7)
            if sp < 0:
                return ("", "")
            rest = msg.byte_slice(sp + 1, msg.byte_len())
            if not rest.starts_with("from "):
                return ("", "")
            return (bracket_addr(rest, 5), e)
    var r = msg.find(": reject: ")
    var skip = 10
    if r < 0:
        r = msg.find(": milter-reject: ")
        skip = 17
    if r <= 0 or msg.byte_slice(0, r).contains(" "):
        return ("", "")
    content = msg.byte_slice(r + skip, msg.byte_len())
    match regex(MAIL_REJECT):
        case Ok(re):
            match re.groups(content):
                case Some(g):
                    a = g[1]
                    if ip_family(a) == 0:
                        return ("", "")
                    return (canon_ip(a), g[8].lower())
                case None:
                    return ("", "")
        case Err(_e):
            return ("", "")
    return ("", "")

def unresolved_addr(msg: str) -> str:
    """The client of `warning: hostname NAME does not resolve to address
    ADDRESS` (fail2ban's `postfix-illegaladdress` filter).

    msg: the message.
    returns: the address, canonical; "" for another message.
    """
    if not msg.starts_with("warning: hostname "):
        return ""
    key = " does not resolve to address "
    i = msg.find(key)
    if i < 0:
        return ""
    rest = msg.byte_slice(i + key.byte_len(), msg.byte_len())
    if ip_family(rest) != 0:
        return canon_ip(rest)
    c = rest.find(": ")
    if c > 0 and ip_family(rest.byte_slice(0, c)) != 0:
        return canon_ip(rest.byte_slice(0, c))
    c2 = rest.find(":")
    if c2 > 0 and ip_family(rest.byte_slice(0, c2)) != 0:
        return canon_ip(rest.byte_slice(0, c2))
    return ""

def mail_event(t: float, prog: str, msg: str) -> Option[LogEvent]:
    """A Postfix message's event: a SASL authentication failure, a
    command rejected or a session error (mail_rejected), a client whose
    name does not resolve to its address.

    t: when.
    prog: the program (`postfix/smtpd`, `postfix/submission/smtpd`).
    msg: the message: `warning: unknown[1.2.3.4]: SASL LOGIN
        authentication failed: ...`, `NOQUEUE: reject: RCPT from
        unknown[1.2.3.4]: 554 5.7.1 <a@b.org>: Relay access denied; ...`,
        `warning: hostname mx.example.org does not resolve to address
        1.2.3.4: Name or service not known`.
    returns: the event, None when no rule matches.
    """
    if msg.starts_with("warning: ") and msg.contains(" authentication failed"):
        i = msg.find("SASL ")
        if i < 0:
            return None
        method = word_after(msg, "SASL ")
        return Some(
            ev(t, "auth", "mail_auth_fail", prog, bracket_addr(msg, 9), "", "SASL " + method),
        )
    u = unresolved_addr(msg)
    if u != "":
        return Some(ev(t, "auth", "mail_unresolved", prog, u, "", ""))
    a, why = mail_rejected(msg)
    if a != "":
        return Some(ev(t, "auth", "mail_reject", prog, a, "", why))
    return None

# ---- OpenVPN -------------------------------------------------------------------------------

def addr_of_endpoint(s: str) -> str:
    """The address of an OpenVPN endpoint.

    s: `1.2.3.4:51234`, `[AF_INET]1.2.3.4:51234`, `[AF_INET6]2001:db8::1:51234`,
        `bob/1.2.3.4:51234`.
    returns: the address, "" when it holds none.
    """
    var x = s
    if x.starts_with("[AF_INET6]"):
        x = x.byte_slice(10, x.byte_len())
    elif x.starts_with("[AF_INET]"):
        x = x.byte_slice(9, x.byte_len())
    slash = x.find("/")
    if slash >= 0:
        x = x.byte_slice(slash + 1, x.byte_len())
    if x.ends_with(","):
        x = x.byte_slice(0, x.byte_len() - 1)
    if ip_family(x) != 0:
        return canon_ip(x)
    var last = -1
    var i = x.find(":")
    while i >= 0:
        last = i
        i = x.find_from(":", i + 1)
    if last > 0:
        h = x.byte_slice(0, last)
        if ip_family(h) != 0:
            return canon_ip(h)
    return ""

def vpn_event(t: float, prog: str, msg: str) -> Option[LogEvent]:
    """An OpenVPN message's event: an authentication failure, or a
    client connected.

    t: when.
    prog: the program (`openvpn`, `openvpn_server1`).
    msg: the message: `bob/1.2.3.4:51234 ...`, `1.2.3.4:51234 [bob] Peer Connection Initiated with [AF_INET]1.2.3.4:51234`.
    returns: the event, None when no rule matches.
    """
    first, _e = next_word(msg, 0)
    var src = addr_of_endpoint(first)
    var user = ""
    slash = first.find("/")
    if slash > 0 and src != "":
        user = first.byte_slice(0, slash)
    q = quoted_after(msg, "user '")
    if q != "":
        user = q
    elif quoted_after(msg, "username '") != "":
        user = quoted_after(msg, "username '")
    if src == "":
        a = quoted_after(msg, "address '")
        if a != "":
            src = addr_of_endpoint(a)
    if msg.contains("Peer Connection Initiated with "):
        b = msg.find(" [")
        e = msg.find("] Peer Connection")
        if b >= 0 and e > b:
            user = msg.byte_slice(b + 2, e)
        if src == "":
            src = addr_of_endpoint(word_after(msg, "Initiated with "))
        return Some(ev(t, "vpn", "vpn_login", "openvpn", src, user, ""))
    var why = ""
    if msg.contains("AUTH_FAILED"):
        why = "AUTH_FAILED"
    elif msg.contains("Auth Username/Password verification failed"):
        why = "password verification failed"
    elif msg.contains("TLS Auth Error"):
        why = "TLS auth error"
    elif msg.contains("VERIFY ERROR"):
        why = "certificate verify error"
    elif msg.contains("could not authenticate") or msg.contains("authentication failed"):
        why = "authentication failed"
    if why == "":
        return None
    return Some(ev(t, "vpn", "vpn_fail", "openvpn", src, user, why))

# ---- firewalls -----------------------------------------------------------------------------

def filterlog_event(t: float, msg: str) -> Option[LogEvent]:
    """A pf packet OPNsense's filterlog logged, when blocked inbound.

    t: when.
    msg: the CSV: rule, subrule, anchor, label, interface, reason, action,
        direction, IP version, then the version's fields (IPv4: the source at
        18, the destination port at 21; IPv6: 15 and 18).
    returns: an `fw_block` event, None for another packet.
    """
    f = msg.split(",")
    if len(f) < 16 or f[6] != "block" or f[7] != "in":
        return None
    var src = ""
    var proto = ""
    var port = 0
    if f[8] == "4" and len(f) >= 20:
        proto = f[16]
        src = f[18]
        if len(f) >= 22 and (proto == "tcp" or proto == "udp"):
            port = num(f[21])
    elif f[8] == "6" and len(f) >= 17:
        proto = f[12]
        src = f[15]
        if len(f) >= 19 and (proto == "tcp" or proto == "udp"):
            port = num(f[18])
    else:
        return None
    var e = ev(t, "fw", "fw_block", "pf", src, "", proto + " on " + f[4])
    e.port = max(port, 0)
    return Some(e)

def kernel_fw_event(t: float, msg: str) -> Option[LogEvent]:
    """A packet nftables or iptables logged (`[UFW BLOCK] IN=eth0 OUT=
    ... SRC=1.2.3.4 DST=... PROTO=TCP SPT=40000 DPT=22`), when its
    prefix does not say it was let through.

    t: when.
    msg: the kernel's message.
    returns: an `fw_block` event, None for a packet allowed or a line
        that is not a packet.
    """
    i = msg.find("IN=")
    prefix = msg.byte_slice(0, max(i, 0)).upper()
    if prefix.contains("ALLOW") or prefix.contains("ACCEPT") or prefix.contains("AUDIT"):
        return None
    if word_after(msg, "OUT=") != "" and not msg.contains(" OUT= "):
        # a packet going out
        return None
    src = field_value(msg, "SRC=")
    if src == "":
        return None
    proto = field_value(msg, "PROTO=").lower()
    var e = ev(t, "fw", "fw_block", "netfilter", src, "", proto + " on " + field_value(msg, "IN="))
    e.port = max(num(field_value(msg, "DPT=")), 0)
    return Some(e)

# ---- journald ------------------------------------------------------------------------------

def journal_text(j: Json, key: str) -> str:
    """A journal entry's field: a string, or an array of bytes (journald
    writes a field that is not UTF-8 so).

    j: the entry.
    key: the field.
    returns: the text, "" when absent.
    """
    match j.get(key):
        case Some(v):
            match v.as_str():
                case Some(s):
                    return s
                case None:
                    var out = ""
                    for b in v.as_list().unwrap_or([]):
                        n = b.as_int().unwrap_or(63)
                        out += str(char(n)) if n >= 32 and n <= 126 else "?"
                    return out
        case None:
            return ""
    return ""

def journal_line(j: Json) -> SysLine:
    """A journal entry (`journalctl -o json`) as a syslog line.

    j: the entry.
    returns: the line: its time from `__REALTIME_TIMESTAMP`, its program
        `kernel` for the kernel's messages.
    """
    us = journal_text(j, "__REALTIME_TIMESTAMP").parse_int().unwrap_or(0)
    var prog = journal_text(j, "SYSLOG_IDENTIFIER")
    if journal_text(j, "_TRANSPORT") == "kernel":
        prog = "kernel"
    elif prog == "":
        prog = journal_text(j, "_COMM")
    return SysLine(
        float(us) / 1000000.0,
        journal_text(j, "_HOSTNAME"),
        prog,
        journal_text(j, "_PID"),
        journal_text(j, "MESSAGE"),
    )

# ---- web access lines ----------------------------------------------------------------------

@clone
class WebLine:
    """A web server's access line (the combined format).

    t: when.
    src: the client's address.
    user: the authenticated user, "" for none.
    method: the request's method.
    target: its path and query, as sent.
    status: the answer's status.
    size: its body's size.
    agent: the user agent.
    request: the request line, as sent (`GET /a?b HTTP/1.1`).
    """
    t: float
    src: str
    user: str
    method: str
    target: str
    status: int
    size: int
    agent: str
    request: str = ""

def quoted_at(s: str, at: int) -> (str, int):
    """A double-quoted field (`\\"` inside it escaped) that starts at an
    offset, after any spaces.

    s: the text.
    at: the offset.
    returns: its text and the offset past its closing quote; "" and -1
        when there is none.
    """
    var i = at
    while i < s.byte_len() and s.byte(i) == uint8(32):
        i += 1
    if i >= s.byte_len() or s.byte(i) != uint8(34):
        return ("", -1)
    var j = i + 1
    while j < s.byte_len():
        c = s.byte(j)
        if c == uint8(92):
            j += 2
            continue
        if c == uint8(34):
            return (s.byte_slice(i + 1, j), j + 1)
        j += 1
    return ("", -1)

def clf_epoch(s: str) -> float:
    """A common log format time, `10/Oct/2026:13:55:36 +0200`.

    s: the text between the brackets.
    returns: seconds since the epoch, -1.0 when it is not one.
    """
    if s.byte_len() < 26:
        return -1.0
    d = num(s.byte_slice(0, 2))
    mon = s.byte_slice(3, 6)
    y = num(s.byte_slice(7, 11))
    h = num(s.byte_slice(12, 14))
    mi = num(s.byte_slice(15, 17))
    sec = num(s.byte_slice(18, 20))
    var m = -1
    for i, name in enumerate(MONTHS):
        if name == mon:
            m = i + 1
    sign = s.byte(21)
    oh = num(s.byte_slice(22, 24))
    om = num(s.byte_slice(24, 26))
    if d < 1 or m < 0 or y < 0 or h < 0 or mi < 0 or sec < 0 or oh < 0 or om < 0:
        return -1.0
    var off = oh * 3600 + om * 60
    if sign == uint8(45):
        off = -off
    return epoch_of(y, m, d, h, mi, float(sec), off)

def parse_access(line: str) -> Option[WebLine]:
    """An access line in the combined format, with or without a virtual
    host before the address (Apache's `vhost_combined`, lighttpd's
    host after it): `1.2.3.4 - bob [10/Oct/2026:13:55:36 +0200] "GET
    /a?b HTTP/1.1" 200 2326 "referer" "agent"`.

    line: the line.
    returns: it decoded, None when it is not one.
    """
    lb = line.find(" [")
    if lb < 0:
        return None
    rb = line.find_from("] ", lb)
    if rb < 0:
        return None
    pre = words(line.byte_slice(0, lb))
    var src = ""
    for w in pre:
        if src == "" and ip_family(w) != 0:
            src = w
    if src == "":
        return None
    var user = pre[len(pre) - 1] if len(pre) >= 3 else "-"
    if user == "-":
        user = ""
    t = clf_epoch(line.byte_slice(lb + 2, rb))
    if t < 0.0:
        return None
    req, after = quoted_at(line, rb + 2)
    if after < 0:
        return None
    st, a2 = next_word(line, after)
    sz, a3 = next_word(line, a2)
    status = num(st)
    if status < 100 or status > 999:
        return None
    _ref, a4 = quoted_at(line, a3)
    var agent = ""
    if a4 >= 0:
        ua, _a5 = quoted_at(line, a4)
        agent = ua
    rw = req.split(" ")
    var method = ""
    var target = req
    if len(rw) >= 2:
        method = rw[0]
        target = rw[1]
    return Some(WebLine(t, src, user, method, target, status, max(num(sz), 0), agent, req))

def pct_decode(s: str) -> str:
    """A URL's text with its `%XX` decoded (to ASCII; another byte
    becomes `?`) and `+` as a space.

    s: the text.
    returns: it decoded.
    """
    if not s.contains("%") and not s.contains("+"):
        return s
    var out = ""
    var i = 0
    n = s.byte_len()
    while i < n:
        c = int(s.byte(i))
        if c == 37 and i + 2 < n:
            h = hexval(int(s.byte(i + 1))) * 16 + hexval(int(s.byte(i + 2)))
            if hexval(int(s.byte(i + 1))) >= 0 and hexval(int(s.byte(i + 2))) >= 0:
                out += str(char(h)) if h >= 32 and h <= 126 else "?"
                i += 3
                continue
        if c == 43:
            out += " "
        elif c >= 32 and c <= 126:
            out += str(char(c))
        else:
            out += "?"
        i += 1
    return out

def hexval(c: int) -> int:
    """A hexadecimal digit's value.

    c: the byte.
    returns: it, -1 when it is not one.
    """
    if c >= 48 and c <= 57:
        return c - 48
    if c >= 97 and c <= 102:
        return c - 87
    if c >= 65 and c <= 70:
        return c - 55
    return -1

SQLI = [
    "union select",
    "union all select",
    "' or '1'='1",
    "\" or \"1\"=\"1",
    "' or 1=1",
    " or 1=1--",
    "or 1=1#",
    "'--",
    "sleep(",
    "pg_sleep(",
    "benchmark(",
    "waitfor delay",
    "information_schema",
    "extractvalue(",
    "updatexml(",
    "load_file(",
    "into outfile",
    "select @@version",
    "concat(0x",
]

TRAVERSAL = ["../", "..\\", "/etc/passwd", "/etc/shadow", "win.ini", "/proc/self/", "boot.ini"]

CMDI = [
    ";wget ",
    "|wget ",
    "wget http",
    "curl http",
    ";curl ",
    "|curl ",
    "$(",
    "`",
    "/bin/sh",
    "/bin/bash",
    "cmd.exe",
    "powershell",
    "${jndi:",
    "() {",
    "<?php",
    "phpinfo(",
    "base64_decode(",
    "shell_exec(",
    "passthru(",
    "system(",
    ";id;",
    "nc -e ",
    "chmod 777",
]

LEAK = [
    "/.env",
    "/.git",
    "/.svn/",
    "/.hg/",
    "/.aws/",
    "/.ssh/",
    "/.htpasswd",
    "/.ds_store",
    "/.npmrc",
    "/.docker/",
    "/.bash_history",
    "/id_rsa",
    "/server-status",
    "/phpinfo.php",
    "/info.php",
    "/wp-config.php",
    "/config.php.bak",
    "/web.config",
    "/backup.sql",
    "/dump.sql",
    "/database.sql",
    "/db.sql",
]

SCAN = [
    "/wp-login.php",
    "/wp-admin",
    "/wp-includes",
    "/wp-content",
    "/xmlrpc.php",
    "/phpmyadmin",
    "/pma/",
    "/myadmin",
    "/cgi-bin/",
    "/boaform",
    "/hnap1",
    "/vendor/phpunit",
    "/actuator",
    "/solr/",
    "/manager/html",
    "/owa/",
    "/autodiscover",
    "/remote/login",
    "/geoserver",
    "/telescope",
    "/_profiler",
    "/console/",
    "/jenkins",
    "/setup.cgi",
    "/shell",
    "/admin.php",
]

SCANNER_AGENTS = [
    "sqlmap",
    "nikto",
    "nmap",
    "masscan",
    "zgrab",
    "nuclei",
    "wpscan",
    "dirbuster",
    "gobuster",
    "ffuf",
    "feroxbuster",
    "acunetix",
    "nessus",
    "openvas",
    "w3af",
    "hydra",
    "fuzz faster",
    "jaeles",
    "httpx",
    "whatweb",
]

def first_hit(text: str, patterns: list[str]) -> str:
    """The first pattern a text holds.

    text: the text.
    patterns: the patterns.
    returns: the pattern, "" when none.
    """
    for p in patterns:
        if text.contains(p):
            return p
    return ""

def path_hit(path: str, patterns: list[str]) -> str:
    """The first path pattern a request's path holds, as a whole
    component (`/.git` matches `/.git/config` and `/.git`, not
    `/.github`).

    path: the path, decoded and in lower case, its query left out.
    patterns: the patterns.
    returns: the pattern, "" when none.
    """
    for p in patterns:
        i = path.find(p)
        if i < 0:
            continue
        if p.ends_with("/"):
            return p
        e = i + p.byte_len()
        if e >= path.byte_len():
            return p
        c = path.byte(e)
        if c == uint8(47) or c == uint8(46) or c == uint8(63) or c == uint8(95) or c == uint8(45):
            return p
    return ""

def web_rule(w: WebLine) -> (str, str):
    """The rule a request matches, in the order: an injection or a
    traversal, a file that must not be served, a scanner's path, a
    scanner's agent, a 401, another 4xx.

    w: the request.
    returns: the rule and the pattern that matched; ("", "") for none.
    """
    raw = w.target.lower()
    once = pct_decode(w.target).lower()
    dec = pct_decode(once).lower()
    q = dec.find("?")
    path = dec.byte_slice(0, q) if q >= 0 else dec
    agent = w.agent.lower()
    var hit = first_hit(dec, SQLI)
    if hit != "":
        return ("web_sqli", hit)
    hit = first_hit(dec, CMDI)
    if hit == "":
        hit = first_hit(agent, ["${jndi:", "() {"])
    if hit != "":
        return ("web_cmdi", hit)
    hit = first_hit(dec, TRAVERSAL)
    if hit == "" and (raw.contains("%2e%2e") or raw.contains("%252e")):
        hit = "%2e%2e"
    if hit != "":
        return ("web_traversal", hit)
    hit = path_hit(path, LEAK)
    if hit != "":
        return ("web_leak", hit)
    hit = path_hit(path, SCAN)
    if hit != "":
        return ("web_scan", hit)
    hit = first_hit(agent, SCANNER_AGENTS)
    if hit != "":
        return ("web_scanner_ua", hit)
    if w.status == 401:
        return ("web_auth_fail", "")
    if w.status >= 400 and w.status < 500:
        return ("web_errors", "")
    return ("", "")

def web_event(w: WebLine, service: str) -> Option[LogEvent]:
    """A request's event, when a web rule matches it.

    w: the request.
    service: the web server (`nginx`, `apache`, `lighttpd`).
    returns: the event, its detail the method and the path (its query
        cut); None when no rule matches.
    """
    rule, hit = web_rule(w)
    if rule == "":
        return None
    var detail = w.method + " " + w.target
    if rule == "web_auth_fail" or rule == "web_errors":
        detail = w.method + " " + w.target.split("?")[0]
    if hit != "":
        detail = detail + " [" + hit + "]"
    var e = ev(w.t, "web", rule, service, w.src, w.user, detail)
    e.status = w.status
    e.size = w.size
    return Some(e)

def web_line(line: str, now: float, offset: int) -> Option[WebLine]:
    """A web source's line decoded: an access line, or one wrapped in
    syslog (OPNsense's lighttpd).

    line: the line.
    now: the time now.
    offset: the local clock's offset from UTC.
    returns: the request, None when the line is not one.
    """
    match parse_access(line):
        case Some(w):
            return Some(w)
        case None:
            pass
    match parse_syslog(line, now, offset):
        case Some(l):
            return parse_access(l.msg)
        case None:
            return None
    return None

def web_line_event(line: str, service: str, now: float, offset: int) -> Option[LogEvent]:
    """A web source's line's event (web_line).

    line: the line.
    service: the web server.
    now: the time now.
    offset: the local clock's offset from UTC.
    returns: the event, None when no rule matches.
    """
    match web_line(line, now, offset):
        case Some(w):
            return web_event(w, service)
        case None:
            return None
    return None

def journal_event(d: var Decoder, line: str) -> (Option[LogEvent], str):
    """A `journalctl -o json` line's event and cursor.

    d: the decoder.
    line: the line.
    returns: the event (None when no rule matches) and the entry's
        cursor ("" when the line is not an entry).
    """
    try:
        j = json_loads(line)
        cursor = journal_text(j, "__CURSOR")
        return (d.syslog_event(journal_line(j)), cursor)
    except ValueError:
        return (None, "")
    return (None, "")
