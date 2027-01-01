"""fail2ban's decisions, read by the agent while fail2ban runs, so that
removing fail2ban keeps its bans in force (docs/logs.md): its jails and
their banned addresses from `fail2ban-client`, then its new decisions
from `/var/log/fail2ban.log` (`Ban`, `Unban`).

Each imported ban becomes a local ban of the jail `fail2ban:<jail>`,
for the time it has left (`fail2ban-client get JAIL banip --with-time`),
else for the jail's `bantime`. Its kind follows the jail's name
(f2b_kind); a web jail's ban stays local (f2b_fleet).
"""

from logs import epoch_of, num, next_word
from netaddr import canon_ip
from text import words

# fail2ban's log
F2B_LOG = "/var/log/fail2ban.log"

# the Postfix jails that count rejections, not password guesses: the stock
# `postfix` filter (mail1's `postfix-auth`), `postfix-illegaladdress`,
# `postfix-rbl`
POSTFIX_SCANS = ["postfix", "postfix-auth", "postfix-illegaladdress", "postfix-rbl"]

def f2b_web(jail: str) -> bool:
    """Whether a fail2ban jail counts web requests.

    jail: the jail's name.
    returns: true for `nginx-*`, `apache-*`, `web*` and a name holding
        `probe`, `bad-url`, `bad-request`, `badbots`, `botsearch` or
        `noscript`.
    """
    j = jail.lower()
    if j.starts_with("nginx") or j.starts_with("apache") or j.starts_with("web"):
        return true
    for w in ["probe", "bad-url", "bad-request", "badbots", "botsearch", "noscript"]:
        if j.contains(w):
            return true
    return false

def f2b_kind(jail: str) -> str:
    """The fleet ban a fail2ban jail's ban becomes.

    jail: the jail's name.
    returns: `scan` for a web jail (f2b_web) and for Postfix's
        rejections (POSTFIX_SCANS); `brute_force` for any other (`sshd`,
        `postfix-sasl`, an unknown one).
    """
    if jail.lower() in POSTFIX_SCANS or f2b_web(jail):
        return "scan"
    return "brute_force"

def f2b_fleet(jail: str) -> bool:
    """Whether a fail2ban jail's imported ban becomes a fleet ban. A web
    jail's ban stays on the machine that imported it: its filter counts
    legitimate errors with the intrusion attempts.

    jail: the jail's name.
    returns: false for a web jail (f2b_web), true for any other.
    """
    return not f2b_web(jail)

def tab_value(line: str) -> str:
    """The value of a `fail2ban-client status` line: what follows its
    `:`.

    line: `|- Number of jail:\\t2`, `` `- Banned IP list:\\t1.2.3.4 5.6.7.8``.
    returns: the value, trimmed; "" when the line has no `:`.
    """
    i = line.find(":")
    if i < 0:
        return ""
    return line.byte_slice(i + 1, line.byte_len()).trim()

def parse_jail_list(out: str) -> list[str]:
    """The jails of `fail2ban-client status`.

    out: its output (`` `- Jail list:\\tnginx-bad-url, sshd``).
    returns: the jails' names.
    """
    for line in out.split("\n"):
        if line.contains("Jail list:"):
            var names: list[str] = []
            for n in tab_value(line).split(","):
                if n.trim() != "":
                    names.append(n.trim())
            return names
    return []

def parse_banned(out: str) -> list[str]:
    """The addresses `fail2ban-client status JAIL` lists as banned.

    out: its output (`` `- Banned IP list:\\t1.2.3.4 5.6.7.8``).
    returns: the addresses, canonical.
    """
    var addrs: list[str] = []
    for line in out.split("\n"):
        if line.contains("Banned IP list:"):
            for w in words(tab_value(line)):
                a = canon_ip(w)
                if a != "":
                    addrs.append(a)
    return addrs

def local_datetime(day: str, hms: str, offset: int) -> float:
    """A time fail2ban writes, in the machine's local clock.

    day: `2026-12-20`.
    hms: `10:11:12` (a `,345` after the seconds is left out).
    offset: the local clock's offset from UTC.
    returns: seconds since the epoch, -1.0 when it is not a time.
    """
    d = day.split("-")
    var hm = hms
    comma = hm.find(",")
    if comma >= 0:
        hm = hm.byte_slice(0, comma)
    h = hm.split(":")
    if len(d) != 3 or len(h) != 3:
        return -1.0
    y = num(d[0])
    mo = num(d[1])
    dd = num(d[2])
    hh = num(h[0])
    mi = num(h[1])
    ss = num(h[2])
    if y < 0 or mo < 1 or mo > 12 or dd < 1 or hh < 0 or mi < 0 or ss < 0:
        return -1.0
    return epoch_of(y, mo, dd, hh, mi, float(ss), offset)

def parse_banip_with_time(out: str, offset: int) -> list[(str, float)]:
    """The bans of `fail2ban-client get JAIL banip --with-time`, with
    their ends.

    out: its output, a line a ban: `1.2.3.4 \\t2026-12-20 10:11:12 +
        3600000 = 2027-01-31 10:11:12`.
    offset: the local clock's offset from UTC.
    returns: each address with when its ban ends.
    """
    var bans: list[(str, float)] = []
    for line in out.split("\n"):
        w = words(line.replace("\t", " "))
        if len(w) < 7 or w[3] != "+" or w[5] != "=":
            continue
        a = canon_ip(w[0])
        end = local_datetime(w[6], w[7] if len(w) > 7 else "", offset)
        if a != "" and end > 0.0:
            bans.append((a, end))
    return bans

def parse_bantime(out: str) -> float:
    """A jail's ban length, `fail2ban-client get JAIL bantime`.

    out: its output (`3600000`).
    returns: the seconds, 0.0 when it is not a number (or `-1`, for
        ever).
    """
    return max(out.trim().parse_float().unwrap_or(0.0), 0.0)

@clone
class F2bLine:
    """A decision of fail2ban's log.

    t: when.
    jail: the jail.
    action: `ban` or `unban`.
    addr: the address, canonical.
    """
    t: float
    jail: str
    action: str
    addr: str

def parse_f2b_log(line: str, offset: int) -> Option[F2bLine]:
    """A line of `/var/log/fail2ban.log` that bans or unbans: `2026-12-20
    10:11:12,345 fail2ban.actions [1234]: NOTICE [sshd] Ban 1.2.3.4`
    (`Restore Ban` and `Increase Ban` ban too; `Unban` unbans).

    line: the line.
    offset: the local clock's offset from UTC.
    returns: the decision, None for another line.
    """
    if not line.contains("fail2ban.actions"):
        return None
    day, a1 = next_word(line, 0)
    hms, _a2 = next_word(line, a1)
    t = local_datetime(day, hms, offset)
    if t < 0.0:
        return None
    p = line.find("]:")
    if p < 0:
        return None
    b = line.find_from("[", p + 2)
    if b < 0:
        return None
    e = line.find_from("]", b)
    if b < 0 or e < 0:
        return None
    jail = line.byte_slice(b + 1, e)
    w = words(line.byte_slice(e + 1, line.byte_len()))
    if len(w) == 0:
        return None
    var action = ""
    var at = 0
    if w[0] == "Ban":
        action = "ban"
        at = 1
    elif w[0] == "Unban":
        action = "unban"
        at = 1
    elif len(w) >= 2 and (w[0] == "Restore" or w[0] == "Increase") and w[1] == "Ban":
        action = "ban"
        at = 2
    if action == "" or at >= len(w):
        return None
    a = canon_ip(w[at])
    if a == "":
        return None
    return Some(F2bLine(t, jail, action, a))
