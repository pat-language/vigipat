"""The dashboard's page: the open alerts (the threats of the moment) and
one row per machine with its exposure. The scheduler writes it to
`<data>/dashboard.html` after each assessment; `GET /` serves it."""

from std.json import Json
from report import MachineReport
from alerts import AlertState, Alert
from levels import level_rank
from messages import action_what, local_time
from release import version_above
from version import VERSION
from osv import jstr

# the white logo, by Benjamin Duplan (assets/logo/README.md), for the
# dark header bar; carried by the binary
LOGO_SVG = embed_str("../assets/logo/vigipat-white.svg")

def esc(s: str) -> str:
    """A text for HTML.

    s: the text.
    returns: it, `& < > "` escaped.
    """
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;")

def exposure_summary(r: MachineReport) -> str:
    """A machine's exposure in a few words.

    r: its report.
    returns: `3 login accounts, docker, tcp/443 internet`.
    """
    x = r.exposure
    var parts: list[str] = []
    parts.append(f"{len(x.users)} login account{"" if len(x.users) == 1 else "s"} besides admins")
    if len(x.docker_users) > 0:
        parts.append(f"{len(x.docker_users)} in docker group")
    if x.containers > 0:
        parts.append(f"{x.containers} containers")
    if x.userns_open:
        parts.append("user namespaces open")
    if x.reboot_pending:
        parts.append("reboot pending")
    var internet: list[str] = []
    for l in x.listeners:
        s = f"{l.proto}/{l.port}"
        if l.reach == "internet" and not (s in internet):
            internet.append(s)
    if len(internet) > 0:
        parts.append("internet: " + " ".join(internet))
    return ", ".join(parts)

# a machine whose last profile is older than this has gone silent: the
# agent sends one every `heartbeat_hours` (24) at least
SILENT_AFTER = 26.0 * 3600.0

# what an alert is kept on the page after it closed
CLOSED_SHOWN = 7.0 * 86400.0

def iso_seconds(s: str) -> float:
    """An ISO 8601 time as seconds since the epoch.

    s: `2026-12-19T08:43:47Z`.
    returns: the seconds, 0.0 when it is not a time.
    """
    try:
        return datetime_fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0
    return 0.0

def vulns_summary(a: Alert) -> str:
    """An alert's vulnerabilities counted by level.

    a: the alert.
    returns: `fixes 52 vulnerabilities (4 MAJOR)`, "" for an event.
    """
    if a.source != "vuln":
        return ""
    n = len(a.vulns)
    var by: list[str] = []
    for lv in ["CRITICAL", "MAJOR"]:
        var k = 0
        for v in a.vulns:
            if v.ends_with("(" + lv + ")"):
                k += 1
        if k > 0:
            by.append(f"{k} {lv}")
    what = "fixes" if a.fix != "nofix" else "has"
    detail = f" ({", ".join(by)})" if len(by) > 0 else ""
    return f"{what} {n} vulnerabilit{"ies" if n > 1 else "y"}{detail}"

def vulns_tip(a: Alert) -> str:
    """An alert's vulnerabilities for its tooltip: the CRITICAL and MAJOR
    ones named, the others counted.

    a: the alert.
    returns: `CVE-1 (CRITICAL), CVE-2 (MAJOR) and 50 lesser`.
    """
    var top: list[str] = []
    for v in a.vulns:
        if v.ends_with("(CRITICAL)") or v.ends_with("(MAJOR)"):
            top.append(v)
    lesser = len(a.vulns) - len(top)
    var t = ", ".join(top)
    if lesser > 0:
        t += (" and " if t != "" else "") + f"{lesser} lesser"
    return t

def alert_state(a: Alert) -> str:
    """Where an open alert stands.

    a: the alert.
    returns: `e-mailed 2026-12-19 02:50`, "" when nothing happened.
    """
    if a.acked_by != "":
        return "acknowledged by " + a.acked_by
    if a.level == "ACKNOWLEDGE":
        return "to acknowledge before " + local_time(a.deadline)
    if a.escalated > 0.0:
        return "e-mailed " + local_time(a.escalated)
    return ""

def level_cell(level: str) -> str:
    """A level as a coloured badge.

    level: `CRITICAL`, `MAJOR`, `ACKNOWLEDGE`.
    returns: the cell.
    """
    return f"<td><span class=\"lv {level.lower()}\">{esc(level)}</span></td>"

def alert_row(a: Alert, with_state: bool) -> str:
    """An open alert's table row: the vulnerabilities counted, all of
    them in the tooltip.

    a: the alert.
    with_state: whether the table has the state column.
    returns: the HTML.
    """
    summary = vulns_summary(a)
    tip = esc(vulns_tip(a))
    sub = f"<br><small title=\"{tip}\">{esc(summary)}</small>" if summary != "" else ""
    return (
        f"<tr>{level_cell(a.level)}<td>{esc(a.id)}</td><td><a href=\"#m-{esc(a.host)}\">{esc(a.host)}</a></td>"
        + f"<td>{esc(action_what(a, false))}{sub}</td><td><small>{esc("; ".join(a.reasons))}</small></td>"
        + f"<td class=\"t\">{esc(local_time(a.opened))}</td>"
        + (f"<td>{esc(alert_state(a))}</td>" if with_state else "")
        + "</tr>"
    )

def closed_row(a: Alert) -> str:
    """A recently closed alert's table row.

    a: the alert.
    returns: the HTML.
    """
    return (
        f"<tr class=\"done\">{level_cell(a.level)}<td>{esc(a.id)}</td><td><a href=\"#m-{esc(a.host)}\">{esc(a.host)}</a></td>"
        + f"<td>{esc(action_what(a, false))}</td><td class=\"t\">{esc(local_time(a.opened))}</td><td class=\"t\">{esc(local_time(a.closed))}</td></tr>"
    )

STYLE = (
    "body{font-family:system-ui,sans-serif;margin:0;color:#1d2b36;background:#f7f8fa}"
    + "main{padding:1em 1.5em}"
    + "header{background:#1d2b36;color:#fff;padding:.7em 1.5em;display:flex;align-items:center;gap:2em;flex-wrap:wrap}"
    + "header svg{height:40px;width:auto;display:block}"
    + ".tiles{display:flex;gap:.8em;flex-wrap:wrap;margin:.2em 0 1.2em}"
    + ".tile{background:#fff;border:1px solid #dde2e8;border-radius:6px;padding:.5em .9em;min-width:6.5em}"
    + ".tile b{display:block;font-size:1.6em}.tile.hot{border-color:#b00020;color:#b00020}.tile.warn{border-color:#d49b00}"
    + "h2{font-size:1.15em;margin:1.4em 0 .5em}"
    + "table{border-collapse:collapse;margin-bottom:1em;background:#fff;width:100%}"
    + "td,th{border-bottom:1px solid #e3e7ec;padding:.35em .6em;text-align:left;vertical-align:top;font-size:.88em}"
    + "th{background:#eef1f4;position:sticky;top:0}"
    + "td small{color:#5b6670}small[title]{cursor:help;border-bottom:1px dotted #9aa4ad}"
    + ".lv{display:inline-block;padding:.1em .45em;border-radius:3px;font-size:.85em;font-weight:600}"
    + ".lv.critical{background:#b00020;color:#fff}.lv.major{background:#f6c343}.lv.acknowledge{background:#9ecbff}.lv.minor{background:#dde2e8}"
    + ".n{text-align:right}.t{white-space:nowrap}"
    + "tr.done td{color:#6b7680}td.bad{color:#b00020;font-weight:600}td.old{color:#a36b00}"
    + "a{color:inherit}.meta{color:#5b6670;font-size:.85em}"
    + "tr:target td{background:#fff3c4}td.nc{color:#b00020;font-weight:600}td.nm{color:#a36b00;font-weight:600}"
)

def tile(label: str, n: int, cls: str) -> str:
    """A count in a tile.

    label: what is counted.
    n: the count.
    cls: `hot`, `warn` or "" (applied when the count is not zero).
    returns: the HTML.
    """
    c = f" {cls}" if n > 0 and cls != "" else ""
    return f"<div class=\"tile{c}\"><b>{n}</b>{esc(label)}</div>"

def dashboard_page(rs: list[MachineReport], st: AlertState, meta: Json, now: float) -> str:
    """The dashboard: the counts, the open alerts, the alerts closed in
    the last week, and the machines.

    rs: the machines' reports.
    st: the alerts.
    meta: the index's meta data.
    now: the time.
    returns: the HTML page.
    """
    var out: list[str] = []
    out.append(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><meta http-equiv=\"refresh\" content=\"60\"><meta name=\"viewport\" content=\"width=device-width\"><title>vigipat</title><link rel=\"icon\" href=\"/favicon.ico\" sizes=\"48x48\"><link rel=\"icon\" type=\"image/svg+xml\" href=\"/favicon.svg\"><link rel=\"apple-touch-icon\" href=\"/apple-touch-icon.png\"><style>" + STYLE + "</style></head><body>",
    )
    loaded = iso_seconds(jstr(meta, "loaded_at"))
    out.append(
        "<header>" + LOGO_SVG + f"<span class=\"meta\" style=\"color:#c9d3dc\">assessed {esc(local_time(now))} · feeds loaded {esc(local_time(loaded) if loaded > 0.0 else "never")} · server time</span><a href=\"/alerts\" style=\"color:#c9d3dc\">alerts</a><a href=\"/attacks\" style=\"color:#c9d3dc\">attacks</a><a href=\"/settings\" style=\"color:#c9d3dc\">settings</a></header><main>",
    )
    var open: list[Alert] = [a.clone() for a in st.alerts if a.status == "open"]
    open = sorted(
        open,
        key = lambda a: (level_rank(a.level) if a.level != "ACKNOWLEDGE" else -1, a.host, a.id),
    )
    var closed: list[Alert] = [a.clone() for a in st.alerts if a.status == "closed" and now - a.closed < CLOSED_SHOWN]
    closed = sorted(closed, key = lambda a: -a.closed)
    var silent: list[str] = []
    for r in rs:
        t = iso_seconds(r.collected_at)
        if t > 0.0 and now - t > SILENT_AFTER:
            silent.append(r.host)
    var crit = 0
    var major = 0
    var to_ack = 0
    for a in open:
        if a.level == "CRITICAL":
            crit += 1
        elif a.level == "MAJOR":
            major += 1
        elif a.level == "ACKNOWLEDGE" and a.acked_by == "":
            to_ack += 1
    out.append("<div class=\"tiles\">")
    out.append(tile("critical", crit, "hot"))
    out.append(tile("major", major, "warn"))
    out.append(tile("to acknowledge", to_ack, "hot"))
    out.append(tile("closed this week", len(closed), ""))
    out.append(tile("machines", len(rs), ""))
    out.append(tile("silent machines", len(silent), "hot"))
    out.append("</div>")
    if len(silent) > 0:
        out.append(
            f"<p class=\"meta\"><b style=\"color:#b00020\">No profile for more than {SILENT_AFTER / 3600.0:.0f} hours:</b> {esc(", ".join(silent))}</p>",
        )
    out.append(f"<h2>Threats of the moment ({len(open)} open)</h2>")
    if len(open) == 0:
        out.append("<p>None.</p>")
    else:
        var with_state = false
        for a in open:
            if alert_state(a) != "":
                with_state = true
        out.append(
            "<table><tr><th>level</th><th>id</th><th>machine</th><th>action</th><th>why</th><th>since</th>" + ("<th>state</th>" if with_state else "") + "</tr>",
        )
        for a in open:
            out.append(alert_row(a, with_state))
        out.append("</table>")
    if len(closed) > 0:
        out.append(f"<h2>Closed in the last 7 days ({len(closed)})</h2>")
        out.append(
            "<table><tr><th>level</th><th>id</th><th>machine</th><th>action</th><th>opened</th><th>closed</th></tr>",
        )
        for a in closed:
            out.append(closed_row(a))
        out.append("</table>")
    out.append(
        "<h2>Machines</h2><table><tr><th>machine</th><th>release</th><th class=\"n\">CRIT</th><th class=\"n\">MAJOR</th><th class=\"n\">MINOR</th><th class=\"n\">INFO</th><th>exposure</th><th>last profile</th><th>agent</th></tr>",
    )
    for r in rs:
        note = f" <small>({esc(r.note)})</small>" if r.note != "" else ""
        t = iso_seconds(r.collected_at)
        when_cls = " bad" if t > 0.0 and now - t > SILENT_AFTER else ""
        when = local_time(t) if t > 0.0 else r.collected_at
        agent_cls = " old" if r.agent_version != "" and version_above(VERSION, r.agent_version) else ""
        out.append(
            f"<tr id=\"m-{esc(r.host)}\"><td><a href=\"/machine/{esc(r.host)}\">{esc(r.host)}</a></td><td>{esc(r.ecosystem)}{note}</td><td class=\"n{" nc" if r.count("CRITICAL") > 0 else ""}\">{r.count("CRITICAL")}</td><td class=\"n{" nm" if r.count("MAJOR") > 0 else ""}\">{r.count("MAJOR")}</td><td class=\"n\">{r.count("MINOR")}</td><td class=\"n\">{r.count("INFO")}</td><td><small>{esc(exposure_summary(r))}</small></td><td class=\"t{when_cls}\">{esc(when)}</td><td class=\"{agent_cls.trim()}\">{esc(r.agent_version)}</td></tr>",
        )
    out.append("</table></main></body></html>")
    return "\n".join(out) + "\n"
