"""The attacks page, `GET /attacks`: what the agents' logs show
(docs/logs.md). The counts of the last 24 hours and 7 days by rule
and machine, the addresses most seen with what they did, the attacks
found, the scanners, each machine's log reader and local jails, and the bans with
their forms (ban, unban, never ban) for a user with the permission
`mitigations`."""

from config import Config
from users import Login
from attacks import (
    SrcCount,
    LogStatus,
    Finding,
    Scanner,
    load_attack_state,
    log_machines,
    load_status,
    read_hours,
    read_findings,
    DASHBOARD_HOST,
)
from bans import Ban, load_bans, active_bans
from logs import utc_iso
from store import list_machines
from settings import Settings
from text import words
from dashboard import esc, STYLE, LOGO_SVG
from pages import page_start, PAGE_END, hidden

# the addresses listed
TOP_SOURCES = 50

# the attacks listed
RECENT_FINDINGS = 100

# the scanners listed
TOP_SCANNERS = 20

def when(t: float) -> str:
    """A time as the page shows it, UTC.

    t: seconds since the epoch.
    returns: `2026-12-20 10:11`, `-` for none.
    """
    if t <= 0.0:
        return "-"
    return utc_iso(t).byte_slice(0, 16).replace("T", " ")

def ban_of(bans: list[Ban], addr: str) -> Option[Ban]:
    """The ban of an address.

    bans: the bans in force.
    addr: the address.
    returns: it, None when it is not banned.
    """
    for b in bans:
        if b.addr == addr:
            return Some(b.clone())
    return None

def post_button(action: str, token: str, fields: dict[str, str], label: str) -> str:
    """A form of one button.

    action: the URL it posts to.
    token: the user's token.
    fields: its hidden fields.
    label: the button's text.
    returns: the HTML.
    """
    var h = hidden("csrf", token)
    for k, v in fields.items():
        h += hidden(k, v)
    return f"<form class=\"inline\" method=\"post\" action=\"{esc(action)}\">{h}<button>{esc(label)}</button></form>"

def reader_part(data: str, now: float) -> str throws IoError, ValueError:
    """Each machine's log reader.

    data: the data directory.
    now: the time.
    returns: the HTML.
    throws IoError: a status cannot be read.
    throws ValueError: a status is not JSON.
    """
    var names = log_machines(data)
    for h in list_machines(data):
        if not (h in names):
            names.append(h)
    var out: list[str] = ["<h2>Log readers</h2>"]
    out.append(
        "<table><tr><th>machine</th><th>last batch (UTC)</th><th>age</th><th>sources</th><th>missing</th><th>bans</th><th>errors</th></tr>",
    )
    for h in sorted(names):
        s = load_status(data, h)
        var age = "never"
        var cls = " class=\"bad\""
        if s.last_batch > 0.0:
            m = (now - s.last_batch) / 60.0
            age = f"{m:.0f} min"
            cls = "" if m < 15.0 else " class=\"bad\""
        out.append(
            f"<tr><td>{esc(h)}</td><td class=\"t\">{esc(when(s.last_batch))}</td><td{cls}>{esc(age)}</td>" + f"<td><small>{esc(", ".join(s.sources))}</small></td><td>{esc(", ".join(s.missing))}</td>" + f"<td>{esc(s.bans)}</td><td><small>{esc("; ".join(s.errors))}</small></td></tr>",
        )
    out.append("</table>")
    return "".join(out)

def jails_part(data: str) -> str throws IoError, ValueError:
    """Each machine's local jails: its local bans, fail2ban, and each
    jail's matches since the agent started and bans in force.

    data: the data directory.
    returns: the HTML, "" when no machine reports jails.
    throws IoError: a status cannot be read.
    throws ValueError: a status is not JSON.
    """
    var rows: list[str] = []
    for h in log_machines(data):
        s = load_status(data, h)
        if s.jails < 0:
            continue
        var parts: list[str] = []
        for name, v in s.by_jail.items():
            if v[0] > 0 or v[1] > 0:
                parts.append(f"{name}: {v[0]} hits, {v[1]} bans")
        rows.append(
            f"<tr><td>{esc(h)}</td><td>{s.jails}</td><td>{s.local_bans}</td><td>{esc(s.fail2ban)}</td><td><small>{esc("; ".join(parts))}</small></td></tr>",
        )
    if len(rows) == 0:
        return ""
    return (
        "<h2>Local jails</h2><table><tr><th>machine</th><th>jails</th><th>local bans</th><th>fail2ban</th><th>by jail (hits since the agent started, bans in force)</th></tr>"
        + "".join(rows)
        + "</table>"
    )

def counts_part(rules24: dict[str, int], rules7: dict[str, int]) -> str:
    """The counts by rule and machine.

    rules24: the last 24 hours', by `host|rule`.
    rules7: the last 7 days'.
    returns: the HTML.
    """
    var keys = rules7.keys()
    keys = sorted(keys, key = lambda k: (-rules7.get(k).unwrap_or(0), k))
    var out: list[str] = ["<h2>Events by rule and machine</h2>"]
    if len(keys) == 0:
        return out[0] + "<p>None.</p>"
    out.append(
        "<table><tr><th>rule</th><th>machine</th><th class=\"n\">24 h</th><th class=\"n\">7 days</th></tr>",
    )
    for k in keys[:200]:
        bar = k.find("|")
        host = k.byte_slice(0, bar)
        rule = k.byte_slice(bar + 1, k.byte_len())
        shown = "dashboard" if host == DASHBOARD_HOST else host
        out.append(
            f"<tr><td>{esc(rule)}</td><td>{esc(shown)}</td><td class=\"n\">{rules24.get(k).unwrap_or(0)}</td><td class=\"n\">{rules7.get(k).unwrap_or(0)}</td></tr>",
        )
    out.append("</table>")
    return "".join(out)

def sources_part(srcs: dict[str, SrcCount], bans: list[Ban], edit: bool, token: str) -> str:
    """The addresses most seen in the last 24 hours.

    srcs: the addresses' counts.
    bans: the bans in force.
    edit: the user may ban and unban.
    token: its forms' token.
    returns: the HTML.
    """
    var addrs = srcs.keys()
    addrs = sorted(
        addrs,
        key = lambda a: (-(srcs[a].fails * 100 + srcs[a].web * 10 + srcs[a].errors + srcs[a].blocks), a),
    )
    var out: list[str] = [f"<h2>Source addresses, last 24 hours (top {TOP_SOURCES})</h2>"]
    if len(addrs) == 0:
        return out[0] + "<p>None.</p>"
    out.append(
        "<table><tr><th>address</th><th class=\"n\">failures</th><th class=\"n\">blocked</th><th class=\"n\">web</th><th class=\"n\">4xx</th><th class=\"n\">logins</th><th>machines</th><th>banned</th>" + ("<th></th>" if edit else "") + "</tr>",
    )
    for a in addrs[:TOP_SOURCES]:
        c = srcs[a]
        var banned = ""
        var act = ""
        match ban_of(bans, a):
            case Some(b):
                banned = "until " + when(b.expires)
                if edit:
                    act = post_button("/attacks/unban", token, {"addr": a}, "unban")
            case None:
                if edit:
                    act = post_button(
                        "/attacks/ban",
                        token,
                        {"addr": a, "reason": "banned from the attacks page"},
                        "ban",
                    )
        if edit:
            act += " " + post_button("/attacks/never", token, {"addr": a, "action": "add"}, "never ban")
        notable = " class=\"bad\"" if c.logins > 0 and (c.fails > 0 or c.blocks > 0) else ""
        names = ", ".join(["dashboard" if h == DASHBOARD_HOST else h for h in c.hosts])
        out.append(
            f"<tr><td>{esc(a)}</td><td class=\"n\">{c.fails}</td><td class=\"n\">{c.blocks}</td><td class=\"n\">{c.web}</td><td class=\"n\">{c.errors}</td>" + f"<td class=\"n\"><span{notable}>{c.logins}</span></td><td><small>{esc(names)}</small></td><td class=\"t\">{esc(banned)}</td>" + (f"<td>{act}</td>" if edit else "") + "</tr>",
        )
    out.append("</table>")
    out.append("<p class=\"meta\">Logins in red: an address that also failed or was blocked.</p>")
    return "".join(out)

def findings_part(fs: list[Finding]) -> str:
    """The attacks found in the last 7 days.

    fs: the findings, the latest first.
    returns: the HTML.
    """
    var out: list[str] = [f"<h2>Attacks found, last 7 days ({len(fs)})</h2>"]
    if len(fs) == 0:
        return out[0] + "<p>None.</p>"
    out.append(
        "<table><tr><th>level</th><th>when (UTC)</th><th>machine</th><th>kind</th><th>what</th></tr>",
    )
    for f in fs[:RECENT_FINDINGS]:
        out.append(
            f"<tr><td><span class=\"lv {esc(f.level.lower())}\">{esc(f.level)}</span></td><td class=\"t\">{esc(when(f.t))}</td><td>{esc(f.host)}</td><td>{esc(f.kind.replace("_", " "))}</td><td><small>{esc(f.detail)}</small></td></tr>",
        )
    out.append("</table>")
    return "".join(out)

def scanners_part(scanners: dict[str, Scanner], bans: list[Ban], now: float) -> str:
    """The addresses found scanning in the last 24 hours: their count,
    and the first `TOP_SCANNERS` by ports, then machines.

    scanners: the scanners remembered, by address.
    bans: the bans in force.
    now: the time.
    returns: the HTML.
    """
    var recent: list[(str, Scanner)] = []
    for a, x in scanners.items():
        if now - x.last <= 86400.0:
            recent.append((a, x.clone()))
    recent = sorted(recent, key = lambda p: (-p[1].ports, -len(p[1].hosts), p[0]))
    var out: list[str] = [f"<h2>Scanners, last 24 hours ({len(recent)})</h2>"]
    out.append(
        "<p class=\"meta\">Addresses blocked on many ports of one machine, or on several machines: banned without an alert. A login or a web attack that works from one of them is raised.</p>",
    )
    if len(recent) == 0:
        return "".join(out) + "<p>None.</p>"
    out.append(
        "<table><tr><th>address</th><th>found (UTC)</th><th>last (UTC)</th><th class=\"n\">ports</th><th class=\"n\">machines</th><th>why</th><th>ban</th></tr>",
    )
    for a, x in recent[:TOP_SCANNERS]:
        var state = x.ban
        match ban_of(bans, a):
            case Some(b):
                state = f"banned until {when(b.expires)} ({b.kind})"
            case None:
                if state.starts_with("banned"):
                    state = "ban lifted"
        out.append(
            f"<tr><td>{esc(a)}</td><td class=\"t\">{esc(when(x.first))}</td><td class=\"t\">{esc(when(x.last))}</td><td class=\"n\">{x.ports}</td><td class=\"n\">{len(x.hosts)}</td>" + f"<td><small>{esc(x.why)}</small></td><td><small>{esc(state)}</small></td></tr>",
        )
    out.append("</table>")
    return "".join(out)

def bans_part(bans: list[Ban], edit: bool, token: str) -> str:
    """The bans in force, and the form of a ban by hand.

    bans: the bans in force.
    edit: the user may ban and unban.
    token: its forms' token.
    returns: the HTML.
    """
    var out: list[str] = [f"<h2>Bans in force ({len(bans)})</h2>"]
    if len(bans) == 0:
        out.append("<p>None.</p>")
    else:
        out.append(
            "<table><tr><th>address</th><th>until (UTC)</th><th>kind</th><th>by</th><th>since</th><th>machines</th><th>why</th>" + ("<th></th>" if edit else "") + "</tr>",
        )
        for b in bans:
            var act = ""
            if edit:
                act = (
                    "<td>"
                    + post_button("/attacks/unban", token, {"addr": b.addr}, "unban")
                    + " "
                    + post_button("/attacks/never", token, {"addr": b.addr, "action": "add"}, "never ban")
                    + "</td>"
                )
            out.append(
                f"<tr><td>{esc(b.addr)}</td><td class=\"t\">{esc(when(b.expires))}</td><td>{esc(b.kind)}</td><td>{esc(b.by)}</td><td class=\"t\">{esc(when(b.first))}</td>" + f"<td><small>{esc(", ".join(b.hosts))}</small></td><td><small>{esc(b.reason)}</small></td>{act}</tr>",
            )
        out.append("</table>")
    if edit:
        out.append(
            "<form method=\"post\" action=\"/attacks/ban\"><fieldset><legend>Ban an address</legend>" + hidden("csrf", token) + "<label>address <input type=\"text\" name=\"addr\" placeholder=\"203.0.113.7\"></label>" + "<label>days <input type=\"text\" name=\"days\" placeholder=\"3\"></label>" + "<label>reason <input type=\"text\" name=\"reason\"></label><button>ban</button></fieldset></form>",
        )
    return "".join(out)

def never_part(c: Config, s: Settings, edit: bool, token: str) -> str:
    """The addresses never banned.

    c: the configuration in force (the file's and the dashboard's).
    s: the dashboard's settings.
    edit: the user may change them.
    token: its forms' token.
    returns: the HTML.
    """
    var out: list[str] = ["<h2>Never banned</h2>"]
    out.append(
        "<p class=\"meta\">Besides these: loopback, private (RFC 1918, fc00::/7), link-local and CGNAT addresses, the fleet's addresses, the server's, and any address that logged in successfully in the last " + f"{c.attacks.login_grace_days:g} days.</p>",
    )
    if len(c.attacks.never_ban) == 0:
        out.append("<p>None declared.</p>")
    else:
        out.append(
            "<table><tr><th>address or block</th><th>source</th>" + ("<th></th>" if edit else "") + "</tr>",
        )
        for x in c.attacks.never_ban:
            dash = x in s.never_ban
            var act = ""
            if edit and dash:
                act = (
                    "<td>"
                    + post_button("/attacks/never", token, {"addr": x, "action": "remove"}, "remove")
                    + "</td>"
                )
            elif edit:
                act = "<td></td>"
            out.append(
                f"<tr><td>{esc(x)}</td><td>{"dashboard" if dash else "server.toml"}</td>{act}</tr>",
            )
        out.append("</table>")
    if edit:
        out.append(
            "<form method=\"post\" action=\"/attacks/never\"><fieldset><legend>Never ban</legend>" + hidden("csrf", token) + hidden("action", "add") + "<label>address or block <input type=\"text\" name=\"addr\" placeholder=\"192.0.2.0/24\"></label><button>add</button></fieldset></form>",
        )
    return "".join(out)

def web_allow_part(c: Config, s: Settings, edit: bool, token: str) -> str:
    """The web exceptions: the machines and path prefixes whose web
    attacks answered 2xx raise no alert.

    c: the configuration in force (the file's and the dashboard's).
    s: the dashboard's settings.
    edit: the user may change them.
    token: its forms' token.
    returns: the HTML.
    """
    var out: list[str] = ["<h2>Web exceptions</h2>"]
    out.append(
        "<p class=\"meta\">A web attack answered 2xx on the machine (<code>*</code>: any), to a path starting with the prefix, raises no alert: a page the site gives to any path under it. Its bans and scan counting are unchanged.</p>",
    )
    if len(c.attacks.web_allow) == 0:
        out.append("<p>None declared.</p>")
    else:
        out.append(
            "<table><tr><th>machine</th><th>path prefix</th><th>source</th>" + ("<th></th>" if edit else "") + "</tr>",
        )
        for x in c.attacks.web_allow:
            ws = words(x)
            if len(ws) != 2:
                continue
            dash = x in s.web_allow
            var act = ""
            if edit and dash:
                act = (
                    "<td>"
                    + post_button("/attacks/web_allow", token, {"host": ws[0], "prefix": ws[1], "action": "remove"}, "remove")
                    + "</td>"
                )
            elif edit:
                act = "<td></td>"
            out.append(
                f"<tr><td>{esc(ws[0])}</td><td>{esc(ws[1])}</td><td>{"dashboard" if dash else "server.toml"}</td>{act}</tr>",
            )
        out.append("</table>")
    if edit:
        out.append(
            "<form method=\"post\" action=\"/attacks/web_allow\"><fieldset><legend>Add a web exception</legend>" + hidden("csrf", token) + hidden("action", "add") + "<label>machine <input type=\"text\" name=\"host\" placeholder=\"mail1 or *\"></label>" + "<label>path prefix <input type=\"text\" name=\"prefix\" placeholder=\"/new/\"></label><button>add</button></fieldset></form>",
        )
    return "".join(out)

def attacks_page(
    c: Config,
    s: Settings,
    data: str,
    who: Login,
    token: str,
    now: float,
    notice: str,
) -> str throws IoError, ValueError:
    """The attacks page.

    c: the configuration in force.
    s: the dashboard's settings.
    data: the data directory.
    who: the user.
    token: its forms' token.
    now: the time.
    notice: an error to show above, "" for none.
    returns: the HTML page.
    throws IoError: a file cannot be read.
    throws ValueError: a file is not JSON.
    """
    edit = who.may("mitigations")
    rules24, srcs = read_hours(data, now - 86400.0, now, true)
    rules7, _none = read_hours(data, now - 7.0 * 86400.0, now, false)
    bans = active_bans(load_bans(data), now)
    fs = read_findings(data, now - 7.0 * 86400.0)
    scanners = load_attack_state(data).scanners
    var scanners24 = 0
    for _a, x in scanners.items():
        if now - x.last <= 86400.0:
            scanners24 += 1
    var fails = 0
    var blocks = 0
    var events = 0
    for k, n in rules24.items():
        events += n
    for a, x in srcs.items():
        fails += x.fails
        blocks += x.blocks
    var out: list[str] = [page_start("attacks", who)]
    if notice != "":
        out.append(f"<p class=\"err\">{esc(notice)}</p>")
    out.append(
        "<div class=\"tiles\">" + f"<div class=\"tile\"><b>{events}</b>events, 24 h</div>" + f"<div class=\"tile\"><b>{fails}</b>failed logins, 24 h</div>" + f"<div class=\"tile\"><b>{blocks}</b>packets blocked, 24 h</div>" + f"<div class=\"tile\"><b>{len(srcs)}</b>addresses, 24 h</div>" + f"<div class=\"tile{" hot" if len(fs) > 0 else ""}\"><b>{len(fs)}</b>attacks found, 7 days</div>" + f"<div class=\"tile\"><b>{scanners24}</b>scanners, 24 h</div>" + f"<div class=\"tile\"><b>{len(bans)}</b>bans in force</div></div>",
    )
    out.append(findings_part(fs))
    out.append(scanners_part(scanners, bans, now))
    out.append(sources_part(srcs, bans, edit, token))
    out.append(bans_part(bans, edit, token))
    out.append(never_part(c, s, edit, token))
    out.append(web_allow_part(c, s, edit, token))
    out.append(counts_part(rules24, rules7))
    out.append(reader_part(data, now))
    out.append(jails_part(data))
    out.append(PAGE_END)
    return "".join(out)
