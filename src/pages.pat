"""The settings' pages: `GET /settings` (the machines, the mitigations,
the acknowledgement rules) and `GET /machine/NAME` (a machine's
listening sockets and declaration). Plain HTML forms, no script; each
form carries the user's token (users.pat). A user sees the forms of
the settings it may edit, and the values of the others."""

from std.json import Json
from config import Config, Machine, AckRule
from settings import Settings, Sock, merged, declared_internet, other_entries
from exposure import Listener, exposure_of
from users import Login, User
from alerts import Alert, AlertState, ackable, dashboard_refusal
from dashboard import esc, STYLE, LOGO_SVG

# the settings' forms, beside the dashboard's style
FORM_STYLE = (
    "form.inline{display:inline;margin:0}input,select,button{font:inherit;font-size:.9em}"
    + "input[type=text]{width:100%;box-sizing:border-box}"
    + "button{cursor:pointer;padding:.15em .7em}.src{font-size:.85em;color:#5b6670}"
    + ".src.dash{color:#0b5cad;font-weight:600}header a{color:#c9d3dc;text-decoration:none}"
    + "p.who{color:#5b6670;font-size:.85em}p.err{color:#b00020;font-weight:600}"
    + "fieldset{border:1px solid #dde2e8;background:#fff;margin:.6em 0;padding:.6em .9em}"
    + "label{display:block;margin:.3em 0}"
)

def page_start(title: str, who: Login) -> str:
    """The start of a settings page: the head, the header bar, the user.

    title: the page's title.
    who: the user.
    returns: the HTML, up to the main part's first line.
    """
    return (
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\">"
        + f"<title>{esc(title)} - vigipat</title><link rel=\"icon\" href=\"/favicon.ico\" sizes=\"48x48\">"
        + f"<style>{STYLE}{FORM_STYLE}</style></head><body><header><a href=\"/\">{LOGO_SVG}</a>"
        + "<a href=\"/\">dashboard</a><a href=\"/alerts\">alerts</a><a href=\"/attacks\">attacks</a><a href=\"/settings\">settings</a></header><main>"
        + f"<p class=\"who\">Signed in as {esc(who.name)}: {esc(", ".join(who.can))}.</p>"
    )

PAGE_END = "</main></body></html>\n"

def file_label(base: Config) -> str:
    """The configuration file's name, as the pages show it.

    base: the configuration.
    returns: its file's name, `server.toml` when it has none.
    """
    if base.path == "":
        return "server.toml"
    parts = base.path.split("/")
    return parts[len(parts) - 1]

def source_cell(dash: bool, in_file: bool, base: Config) -> str:
    """Where a setting comes from, as a cell.

    dash: the dashboard sets it.
    in_file: the configuration file sets it.
    base: the configuration.
    returns: the cell.
    """
    if dash and in_file:
        return f"<td><span class=\"src dash\">dashboard</span> <span class=\"src\">(over {esc(file_label(base))})</span></td>"
    if dash:
        return "<td><span class=\"src dash\">dashboard</span></td>"
    if in_file:
        return f"<td><span class=\"src\">{esc(file_label(base))}</span></td>"
    return "<td><span class=\"src\">not declared</span></td>"

def hidden(name: str, value: str) -> str:
    """A hidden field.

    name: its name.
    value: its value.
    returns: the HTML.
    """
    return f"<input type=\"hidden\" name=\"{esc(name)}\" value=\"{esc(value)}\">"

def revert_form(action: str, token: str, fields: dict[str, str], label: str) -> str:
    """A form with one button that removes a dashboard setting.

    action: the URL it posts to.
    token: the user's token.
    fields: the fields naming the setting.
    label: the button's text.
    returns: the HTML.
    """
    var h = hidden("csrf", token) + hidden("action", "revert")
    for k, v in fields.items():
        h += hidden(k, v)
    return f"<form class=\"inline\" method=\"post\" action=\"{esc(action)}\">{h}<button>{esc(label)}</button></form>"

def reach_text(m: Machine) -> str:
    """A machine's declared reach.

    m: the declaration.
    returns: it, `none` when it declares none.
    """
    return m.reach if m.reach != "" else "none"

# ---- /settings ---------------------------------------------------------------------------

def settings_page(
    base: Config,
    s: Settings,
    machines: list[str],
    who: Login,
    token: str,
    notice: str,
    users: list[User] = [],
) -> str:
    """The settings' page; for an administrator, the users' Zulip
    e-mails.

    base: the configuration file's.
    s: the dashboard's settings.
    machines: every machine known (a profile or a declaration), sorted.
    who: the user.
    token: its forms' token.
    notice: an error to show above, "" for none.
    users: the dashboard's users (shown to an administrator).
    returns: the HTML page.
    """
    c = merged(base, s)
    var out: list[str] = [page_start("settings", who)]
    if notice != "":
        out.append(f"<p class=\"err\">{esc(notice)}</p>")
    out.append(
        f"<p class=\"meta\">The dashboard's settings override {esc(file_label(base))} entry by entry; reverting one gives {esc(file_label(base))}'s back. A change applies at the scheduler's next tick, within 15 s.</p>",
    )
    out.append("<h2>Machines</h2>")
    out.append(
        "<table><tr><th>machine</th><th>reach</th><th>internet ports</th><th>ecosystem</th><th>source</th></tr>",
    )
    for name in machines:
        m = c.machine(name)
        out.append(
            f"<tr><td><a href=\"/machine/{esc(name)}\">{esc(name)}</a></td><td>{esc(reach_text(m))}</td>" + f"<td>{esc(" ".join(m.declared()))}</td><td>{esc(m.ecosystem)}</td>" + source_cell(name in s.machines, name in base.machines, base) + "</tr>",
        )
    out.append("</table>")
    out.append(mitigations_part(base, s, who, token))
    out.append(rules_part(base, s, who, token))
    if who.admin():
        out.append(users_part(users, token))
    out.append(PAGE_END)
    return "".join(out)

def users_part(users: list[User], token: str) -> str:
    """The dashboard's users and their Zulip e-mails, for an
    administrator: the e-mail maps the user to the acknowledgement
    lists (`ack_users`, the rules' `users`).

    users: the users kept.
    token: the forms' token.
    returns: the HTML.
    """
    var out: list[str] = ["<h2>Users</h2>"]
    out.append(
        "<p class=\"meta\">An acknowledgement from the dashboard counts as the user's Zulip e-mail's. Users and passwords: <code>vigipat user add</code>.</p>",
    )
    if len(users) == 0:
        return "".join(out) + "<p>None: the shared password logs in.</p>"
    out.append("<table><tr><th>user</th><th>permissions</th><th>Zulip e-mail</th></tr>")
    for u in users:
        out.append(
            f"<tr><td>{esc(u.name)}</td><td>{esc(", ".join(u.can))}</td><td><form class=\"inline\" method=\"post\" action=\"/settings/user\">" + hidden("csrf", token) + hidden("name", u.name) + f"<input type=\"text\" name=\"zulip\" value=\"{esc(u.zulip)}\" placeholder=\"alice@example.org\"><button>save</button></form></td></tr>",
        )
    out.append("</table>")
    return "".join(out)

def alerts_page(c: Config, st: AlertState, who: Login, token: str, notice: str) -> str:
    """The alerts waiting for an acknowledgement (ackable): one button
    each, and a box each to acknowledge several at once, for a user with
    the permission `acks`; who may acknowledge each.

    c: the configuration in force (`ack_users`).
    st: the alerts.
    who: the user.
    token: its forms' token.
    notice: what was refused, "" for nothing.
    returns: the HTML page.
    """
    edit = who.may("acks")
    var waiting: list[Alert] = []
    for a in st.alerts:
        if ackable(a):
            waiting.append(a.clone())
    var out: list[str] = [page_start("alerts", who)]
    if notice != "":
        out.append(f"<p class=\"err\">Not acknowledged: {esc(notice)}</p>")
    out.append(f"<h2>Alerts to acknowledge ({len(waiting)})</h2>")
    out.append(
        "<p class=\"meta\">CRITICAL alerts (repeated and e-mailed until acknowledged) and events to acknowledge. An acknowledgement here is answered on Zulip in the alert's topic.</p>",
    )
    if len(waiting) == 0:
        out.append("<p>None.</p>")
        out.append(PAGE_END)
        return "".join(out)
    if edit:
        out.append(
            "<form id=\"one\" method=\"post\" action=\"/alerts/ack\">" + hidden("csrf", token) + "</form>",
        )
        out.append(
            "<form id=\"many\" method=\"post\" action=\"/alerts/ack\">" + hidden("csrf", token) + "</form>",
        )
    out.append(
        "<table><tr>" + ("<th></th>" if edit else "") + "<th>id</th><th>level</th><th>machine</th><th>what</th><th>opened</th><th>may acknowledge</th>" + ("<th></th>" if edit else "") + "</tr>",
    )
    for a in waiting:
        allowed = a.users if a.source == "event" else c.zulip.ack_users
        why = dashboard_refusal(a, who.admin(), who.zulip, c.zulip.ack_users)
        var what = a.reasons[0] if a.source != "vuln" and len(a.reasons) > 0 else a.fix + " " + a.component + (" " + a.fixed if a.fixed != "" else "")
        var box = ""
        var act = ""
        if edit:
            if why == "":
                box = f"<td><input type=\"checkbox\" form=\"many\" name=\"id\" value=\"{esc(a.id)}\"></td>"
                act = f"<td><button form=\"one\" name=\"id\" value=\"{esc(a.id)}\">acknowledge</button></td>"
            else:
                box = "<td></td>"
                act = f"<td><small>{esc(why)}</small></td>"
        out.append(
            f"<tr>{box}<td>{esc(a.id)}</td><td><span class=\"lv {esc(a.level.lower())}\">{esc(a.level)}</span></td><td>{esc(a.host)}</td>" + f"<td><small>{esc(what)}</small></td><td class=\"t\">{esc(local_time_text(a.opened))}</td><td><small>{esc(", ".join(allowed) if len(allowed) > 0 else "anyone")}</small></td>{act}</tr>",
        )
    out.append("</table>")
    if edit:
        out.append("<p><button form=\"many\">acknowledge selected</button></p>")
    out.append(PAGE_END)
    return "".join(out)

def local_time_text(t: float) -> str:
    """A time as the pages show it, the server's clock.

    t: seconds since the epoch.
    returns: `2026-12-20 10:11`, `-` for none.
    """
    if t <= 0.0:
        return "-"
    return datetime_fromtimestamp(t).isoformat(sep = " ", timespec = "minutes")

def mitigations_part(base: Config, s: Settings, who: Login, token: str) -> str:
    """The mitigations' part of the settings' page.

    base: the configuration file's.
    s: the dashboard's settings.
    who: the user.
    token: its forms' token.
    returns: the HTML.
    """
    c = merged(base, s)
    edit = who.may("mitigations")
    var out: list[str] = ["<h2>Mitigations</h2>"]
    out.append("<table><tr><th>vulnerability</th><th>what is in place</th><th>source</th>")
    out.append("<th></th></tr>" if edit else "</tr>")
    for cve in sorted(c.mitigations.keys()):
        note = c.mitigations[cve]
        dash = cve in s.mitigations
        in_file = cve in base.mitigations
        if edit:
            fid = "mit-" + cve
            out.append(
                f"<tr><td>{esc(cve)}</td><td><form id=\"{esc(fid)}\" method=\"post\" action=\"/settings/mitigation\">" + hidden("csrf", token) + hidden("action", "save") + hidden("cve", cve) + f"<input type=\"text\" name=\"note\" value=\"{esc(note)}\"></form></td>" + source_cell(dash, in_file, base) + f"<td><button form=\"{esc(fid)}\">save</button> ",
            )
            if dash:
                out.append(
                    revert_form(
                        "/settings/mitigation",
                        token,
                        {"cve": cve},
                        f"revert to {file_label(base)}" if in_file else "remove",
                    ),
                )
            out.append("</td></tr>")
        else:
            out.append(
                f"<tr><td>{esc(cve)}</td><td>{esc(note)}</td>" + source_cell(dash, in_file, base) + "</tr>",
            )
    out.append("</table>")
    if edit:
        out.append(
            "<form method=\"post\" action=\"/settings/mitigation\"><fieldset><legend>Add a mitigation</legend>" + hidden("csrf", token) + hidden("action", "save") + "<label>vulnerability <input type=\"text\" name=\"cve\" placeholder=\"CVE-2024-1086\"></label>" + "<label>what is in place <input type=\"text\" name=\"note\" placeholder=\"nf_tables blocked by modprobe.d\"></label>" + "<button>add</button></fieldset></form>",
        )
    return "".join(out)

def rule_fields(r: AckRule, with_name: bool) -> str:
    """A rule's fields in a form.

    r: the rule (empty for a new one).
    with_name: whether the name is a field (a new rule) or fixed.
    returns: the HTML.
    """
    var out = ""
    if with_name:
        out += f"<label>name <input type=\"text\" name=\"name\" value=\"{esc(r.name)}\"></label>"
    else:
        out += hidden("name", r.name)
    out += f"<label>events <input type=\"text\" name=\"events\" value=\"{esc(" ".join(r.events))}\" placeholder=\"root_key_added admin_added\"></label>"
    out += f"<label>machines (none: every one) <input type=\"text\" name=\"hosts\" value=\"{esc(" ".join(r.hosts))}\"></label>"
    out += f"<label>contains <input type=\"text\" name=\"contains\" value=\"{esc(r.contains)}\"></label>"
    out += f"<label>who may acknowledge <input type=\"text\" name=\"users\" value=\"{esc(" ".join(r.users))}\" placeholder=\"alice@example.org\"></label>"
    out += f"<label>hours to acknowledge <input type=\"text\" name=\"delay_hours\" value=\"{r.delay_hours:g}\"></label>"
    return out

def rules_part(base: Config, s: Settings, who: Login, token: str) -> str:
    """The acknowledgement rules' part of the settings' page.

    base: the configuration file's.
    s: the dashboard's settings.
    who: the user.
    token: its forms' token.
    returns: the HTML.
    """
    c = merged(base, s)
    edit = who.may("acks")
    var out: list[str] = ["<h2>Acknowledgement rules</h2>"]
    if len(c.rules) == 0:
        out.append("<p>None.</p>")
    var base_names: list[str] = [r.name for r in base.rules]
    for r in c.rules:
        dash = s.rule(r.name).is_some()
        in_file = r.name in base_names
        var src = f"<span class=\"src\">{esc(file_label(base))}</span>"
        if dash:
            src = (
                "<span class=\"src dash\">dashboard</span>"
                + (f" <span class=\"src\">(over {esc(file_label(base))})</span>" if in_file else "")
            )
        if edit:
            out.append(
                f"<form method=\"post\" action=\"/settings/ack\"><fieldset><legend>{esc(r.name)} {src}</legend>" + hidden("csrf", token) + hidden("action", "save") + rule_fields(r, false) + "<button>save</button></fieldset></form>",
            )
            if dash:
                out.append(
                    revert_form(
                        "/settings/ack",
                        token,
                        {"name": r.name},
                        f"{r.name}: revert to {file_label(base)}" if in_file else f"{r.name}: remove",
                    ),
                )
        else:
            out.append(
                f"<fieldset><legend>{esc(r.name)} {src}</legend>events {esc(" ".join(r.events))}; machines {esc(" ".join(r.hosts) if len(r.hosts) > 0 else "every one")}" + (f"; contains {esc(r.contains)}" if r.contains != "" else "") + f"; acknowledged by {esc(" ".join(r.users))} within {r.delay_hours:g} h</fieldset>",
            )
    if edit:
        out.append(
            "<form method=\"post\" action=\"/settings/ack\"><fieldset><legend>Add a rule</legend>" + hidden("csrf", token) + hidden("action", "save") + rule_fields(AckRule(""), true) + "<button>add</button></fieldset></form>",
        )
    return "".join(out)

# ---- /machine/NAME -----------------------------------------------------------------------

def listeners_of(name: str, profile: Option[Json], decl: Machine) -> list[Listener]:
    """A machine's listening sockets, each with its reach under a
    declaration.

    name: the machine.
    profile: its latest profile, None when none came.
    decl: the declaration in force.
    returns: the sockets, none without a profile.
    """
    match profile:
        case Some(p):
            return exposure_of(name, p, decl).listeners
        case None:
            return []
    return []

def socks_of(ls: list[Listener]) -> list[Sock]:
    """The sockets beyond the loopback, one per declaration.

    ls: the listening sockets.
    returns: them.
    """
    var out: list[Sock] = []
    var seen: list[str] = []
    for l in ls:
        if l.scope == "loopback":
            continue
        s = Sock(l.proto, l.address, l.port)
        if not (s.decl() in seen):
            seen.append(s.decl())
            out.append(s)
    return out

def option(value: str, label: str, chosen: str) -> str:
    """A select's option.

    value: its value.
    label: its text.
    chosen: the value selected.
    returns: the HTML.
    """
    sel = " selected" if value == chosen else ""
    return f"<option value=\"{esc(value)}\"{sel}>{esc(label)}</option>"

def machine_page(
    base: Config,
    s: Settings,
    name: str,
    profile: Option[Json],
    who: Login,
    token: str,
    notice: str,
) -> str:
    """A machine's page: its listening sockets, each with its reach and
    why, and its declaration, with the form to change it for a user who
    may.

    base: the configuration file's.
    s: the dashboard's settings.
    name: the machine.
    profile: its latest profile, None when none came.
    who: the user.
    token: its forms' token.
    notice: an error to show above, "" for none.
    returns: the HTML page.
    """
    c = merged(base, s)
    decl = c.machine(name)
    edit = who.may("machines")
    ls = listeners_of(name, profile, decl)
    socks = socks_of(ls)
    var out: list[str] = [page_start(name, who)]
    if notice != "":
        out.append(f"<p class=\"err\">{esc(notice)}</p>")
    out.append(f"<h2>{esc(name)}</h2>")
    dash = name in s.machines
    in_file = name in base.machines
    var src = "not declared"
    if dash:
        src = "the dashboard" + (f", over {file_label(base)}" if in_file else "")
    elif in_file:
        src = file_label(base)
    out.append(
        f"<p>Declaration from {esc(src)}: reach {esc(reach_text(decl))}; internet ports {esc(" ".join(decl.declared()) if len(decl.declared()) > 0 else "none")}; ecosystem {esc(decl.ecosystem if decl.ecosystem != "" else "from the profile")}; bans {esc(decl.bans if decl.bans != "" else "default")}.</p>",
    )
    if profile.is_none():
        out.append("<p>No profile received: no listening socket known.</p>")
    action = f"/settings/machine/{name}"
    if edit:
        out.append(
            f"<form method=\"post\" action=\"{esc(action)}\">" + hidden("csrf", token) + hidden("action", "save"),
        )
        out.append(
            "<label>machine reach <select name=\"reach\">" + option("", "none: each socket from the host firewall", decl.reach) + option("internet", "internet", decl.reach) + option("vpn", "vpn", decl.reach) + option("internal", "internal (through another machine only)", decl.reach) + "</select></label>",
        )
        out.append(
            f"<label>ecosystem (empty: from the profile) <input type=\"text\" name=\"ecosystem\" value=\"{esc(decl.ecosystem)}\" placeholder=\"Debian:12\"></label>",
        )
        out.append(
            "<label>bans (attackers dropped by this machine's nftables) <select name=\"bans\">" + option("", "default: on for Linux, off for FreeBSD", decl.bans) + option("on", "on", decl.bans) + option("off", "off", decl.bans) + "</select></label>",
        )
    out.append("<h2>Listening sockets</h2>")
    out.append(
        "<table><tr><th>proto</th><th>address</th><th>port</th><th>processes</th><th>reach</th>" + ("<th>declare</th>" if edit else "") + "</tr>",
    )
    var loopback: list[str] = []
    var shown: list[str] = []
    for l in ls:
        if l.scope == "loopback":
            loopback.append(f"{l.proto}/{l.port}@{l.address}")
            continue
        sk = Sock(l.proto, l.address, l.port)
        d = sk.decl()
        if d in shown:
            continue
        shown.append(d)
        var cell = ""
        if edit:
            chosen = "internet" if declared_internet(decl, sk) else "firewall"
            cell = (
                f"<td><select name=\"sock:{esc(d)}\">"
                + option("firewall", "as the host firewall says", chosen)
                + option("internet", "internet", chosen)
                + "</select></td>"
            )
        out.append(
            f"<tr><td>{esc(l.proto)}</td><td>{esc(l.address)}</td><td>{l.port}</td><td>{esc(", ".join(l.processes))}</td>" + f"<td><b>{esc(l.reach)}</b>: {esc(l.why)}</td>{cell}</tr>",
        )
    out.append("</table>")
    if len(loopback) > 0:
        out.append(f"<p class=\"meta\">On the loopback only: {esc(" ".join(loopback))}.</p>")
    others = other_entries(decl, socks)
    if edit:
        out.append(
            f"<label>further internet ports (no socket listens on them here: a port forwarded, a service stopped), separated by spaces <input type=\"text\" name=\"other\" value=\"{esc(" ".join(others))}\" placeholder=\"8443 udp/1194 tcp/443@192.0.2.20\"></label>",
        )
        out.append("<button>save</button></form>")
        if dash:
            out.append(
                "<p>" + revert_form(action, token, {}, f"revert to {file_label(base)}" if in_file else "remove the dashboard's declaration") + "</p>",
            )
    elif len(others) > 0:
        out.append(f"<p>Further internet ports declared: {esc(" ".join(others))}.</p>")
    out.append(PAGE_END)
    return "".join(out)

def message_page(title: str, msg: str) -> str:
    """A page with one message (a refusal, an error).

    title: the title.
    msg: the message.
    returns: the HTML page.
    """
    return (
        f"<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>{esc(title)} - vigipat</title>"
        + f"<style>{STYLE}{FORM_STYLE}</style></head><body><main><h2>{esc(title)}</h2><p>{esc(msg)}</p>"
        + "<p><a href=\"/settings\">settings</a></p></main></body></html>\n"
    )
