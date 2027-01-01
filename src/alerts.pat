"""The alerts: what is posted on Zulip, and when (docs/alerts.md).

**The unit is a machine and an action, not a CVE.** The findings of a
machine at MAJOR and above are grouped by what fixes them: one upgrade
of a package (`app1: upgrade nginx to X`, fixing every vulnerability of
the package that the version fixes), one reboot into the installed
kernel, or, with no fix released, the package. The group's level is the
highest of its findings.

An alert is raised when its group appears or its level rises, closed
when it disappears, and is not repeated while unchanged. The state is
`<data>/alerts.json`.

- CRITICAL: posted at once, then again every `repeat_hours` until
  acknowledged or resolved; e-mailed once after `escalate_hours`
  unacknowledged.
- MAJOR: in the daily digest when new or changed since the last one.
- ACKNOWLEDGE (a security event an `[[acknowledge]]` rule matches):
  posted at once; not acknowledged within the rule's delay, it becomes
  CRITICAL and is e-mailed.
- An attack seen in the logs (attacks.pat), at its rule's level:
  posted at once. A CRITICAL one then lives as any CRITICAL alert
  (repeated, e-mailed) until acknowledged; a MAJOR or MINOR one closes
  by itself after `ATTACK_OPEN`, or when acknowledged. An
  `[[acknowledge]]` rule that matches its kind makes it an ACKNOWLEDGE
  alert instead.

The functions here change the state and return the notices to send;
they take the time as an argument and do no input or output but the
state file's, so the tests drive them through every transition.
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
from config import Config, AckRule, clock_minutes
from levels import Assessment, level_rank
from report import MachineReport
from events import SecEvent, ports_in, port_text
from vercmp import pkg_cmp
from jx import jstrs, jints
from osv import jstr, jlist, jobj

# closed alerts are kept this long, then forgotten
KEEP_CLOSED = 30.0 * 86400.0

# an attack alert below CRITICAL stays open this long
ATTACK_OPEN = 86400.0

@clone
class Group:
    """A machine's findings fixed by one action.

    key: `host|upgrade|nginx`, `host|reboot|kernel`, `host|nofix|pkg`.
    host: the machine.
    level: the highest level of its findings.
    fix: `upgrade`, `reboot` or `nofix`.
    component: the source package.
    fixed: the version that fixes them, "" with no fix.
    kernel: whether it is the running kernel.
    vulns: the vulnerabilities, highest level first, `CVE (LEVEL)`.
    reasons: the reasons of its highest finding.
    """
    key: str
    host: str
    level: str
    fix: str
    component: str
    fixed: str
    kernel: bool
    vulns: list[str]
    reasons: list[str]

@clone
class Alert:
    """An alert and its life.

    id: its short id (`A12`), for `ack A12`.
    key: its group's key, or the event's.
    host: the machine.
    source: `vuln`, `event`, or `attack` (attacks.pat).
    level: `CRITICAL`, `MAJOR`, `MINOR` (an attack) or `ACKNOWLEDGE`.
    fix: the group's `upgrade`, `reboot`, `nofix`; the event's kind.
    component: the package; the event's subject.
    fixed: the fixing version.
    kernel: whether it is the kernel's.
    vulns: the vulnerabilities, `CVE (LEVEL)`.
    reasons: the reasons; an event's detail.
    status: `open` or `closed`.
    opened: when it was raised (seconds since the epoch).
    changed: when it last changed.
    closed: when it closed, 0.0 while open.
    posted: when it was last posted on Zulip, 0.0 never.
    messages: the Zulip messages that carried it.
    critical_since: when it became CRITICAL, 0.0 when it is not.
    acked_by: who acknowledged it, "" nobody.
    acked_at: when.
    escalated: when it was e-mailed, 0.0 never.
    digest: whether it changed since the last digest.
    rule: the acknowledgement rule of an event.
    users: who may acknowledge it (the rule's); empty: the
        configuration's `ack_users`.
    deadline: when an event turns CRITICAL unacknowledged.
    """
    id: str
    key: str
    host: str
    source: str
    level: str
    fix: str
    component: str
    fixed: str = ""
    kernel: bool = false
    vulns: list[str] = []
    reasons: list[str] = []
    status: str = "open"
    opened: float = 0.0
    changed: float = 0.0
    closed: float = 0.0
    posted: float = 0.0
    messages: list[int] = []
    critical_since: float = 0.0
    acked_by: str = ""
    acked_at: float = 0.0
    escalated: float = 0.0
    digest: bool = false
    rule: str = ""
    users: list[str] = []
    deadline: float = 0.0

@clone
class AlertState:
    """Every alert, and when the daily jobs last ran.

    next_id: the next alert's number.
    alerts: the alerts, open and recently closed.
    last_digest: when the last digest was made.
    last_feeds: when the feeds were last fetched.
    """
    next_id: int = 1
    alerts: list[Alert] = []
    last_digest: float = 0.0
    last_feeds: float = 0.0

@clone
class Notice:
    """Something to tell.

    kind: `raise` (a new CRITICAL), `rise` (raised to CRITICAL),
        `repeat`, `close` (a posted alert resolved), `ack_ask` (an event
        to acknowledge), `expired` (an event not acknowledged in time),
        `escalate` (the e-mail), `digest`, `attack` (an attack below
        CRITICAL, or a summary of attacks).
    alert: the alert, as it is after the change.
    extra: the digest's other alerts (the digest's `alert` is its
        first), or none.
    rest: the digest's count of open MAJOR alerts not listed.
    """
    kind: str
    alert: Alert
    extra: list[Alert] = []
    rest: int = 0
# ---- grouping ------------------------------------------------------------------------------

def manager_of(eco: str) -> str:
    """The package manager of a release.

    eco: the OSV release.
    returns: `rpm` or `dpkg`.
    """
    return "rpm" if eco.starts_with("AlmaLinux") or eco.starts_with("Rocky") else "dpkg"

def group_findings(r: MachineReport) -> list[Group]:
    """A machine's groups at MAJOR and above.

    r: the machine's assessments, highest level first.
    returns: its groups, highest level first, in the order of their
        first finding.
    """
    mgr = manager_of(r.ecosystem)
    var order: list[str] = []
    var by: dict[str, Group] = {}
    for a in r.items:
        f = a.finding
        var fix = "nofix"
        if f.fix == "reboot":
            fix = "reboot"
        elif f.fix == "available":
            fix = "upgrade"
        key = f"{r.host}|{fix}|{"kernel" if fix == "reboot" else f.component}"
        if not (key in by):
            order.append(key)
            by[key] = Group(
                key,
                r.host,
                a.level,
                fix,
                f.component,
                f.fixed,
                f.kernel,
                [],
                a.reasons.clone(),
            )
        by[key].vulns.append(f"{f.vuln} ({a.level})")
        if f.fixed != "" and pkg_cmp(mgr, f.fixed, by[key].fixed) > 0:
            by[key].fixed = f.fixed
    var out: list[Group] = []
    for k in order:
        if level_rank(by[k].level) <= level_rank("MAJOR"):
            out.append(by[k].clone())
    return out

# ---- the state's file ----------------------------------------------------------------------

def alert_json(a: Alert) -> Json:
    """An alert as JSON.

    a: the alert.
    returns: the object.
    """
    return JsonObject(
        {
            "id": JsonStr(a.id),
            "key": JsonStr(a.key),
            "host": JsonStr(a.host),
            "source": JsonStr(a.source),
            "level": JsonStr(a.level),
            "fix": JsonStr(a.fix),
            "component": JsonStr(a.component),
            "fixed": JsonStr(a.fixed),
            "kernel": JsonBool(a.kernel),
            "vulns": jstrs(a.vulns),
            "reasons": jstrs(a.reasons),
            "status": JsonStr(a.status),
            "opened": JsonFloat(a.opened),
            "changed": JsonFloat(a.changed),
            "closed": JsonFloat(a.closed),
            "posted": JsonFloat(a.posted),
            "messages": jints(a.messages),
            "critical_since": JsonFloat(a.critical_since),
            "acked_by": JsonStr(a.acked_by),
            "acked_at": JsonFloat(a.acked_at),
            "escalated": JsonFloat(a.escalated),
            "digest": JsonBool(a.digest),
            "rule": JsonStr(a.rule),
            "users": jstrs(a.users),
            "deadline": JsonFloat(a.deadline),
        },
    )

def jfloat(j: Json, key: str) -> float:
    """A number member, 0.0 when absent.

    j: the object.
    key: the member.
    returns: the number.
    """
    return jobj(j, key).as_float().unwrap_or(0.0)

def strs(j: Json, key: str) -> list[str]:
    """An array of strings member.

    j: the object.
    key: the member.
    returns: the strings.
    """
    return [x.as_str().unwrap_or("") for x in jlist(j, key)]

def alert_of_json(j: Json) -> Alert:
    """An alert from JSON.

    j: the object.
    returns: the alert.
    """
    return Alert(
        jstr(j, "id"),
        jstr(j, "key"),
        jstr(j, "host"),
        jstr(j, "source"),
        jstr(j, "level"),
        jstr(j, "fix"),
        jstr(j, "component"),
        jstr(j, "fixed"),
        jobj(j, "kernel").as_bool().unwrap_or(false),
        strs(j, "vulns"),
        strs(j, "reasons"),
        jstr(j, "status"),
        jfloat(j, "opened"),
        jfloat(j, "changed"),
        jfloat(j, "closed"),
        jfloat(j, "posted"),
        [x.as_int().unwrap_or(0) for x in jlist(j, "messages")],
        jfloat(j, "critical_since"),
        jstr(j, "acked_by"),
        jfloat(j, "acked_at"),
        jfloat(j, "escalated"),
        jobj(j, "digest").as_bool().unwrap_or(false),
        jstr(j, "rule"),
        strs(j, "users"),
        jfloat(j, "deadline"),
    )

def state_path(data: str) -> str:
    """The alerts' state file.

    data: the data directory.
    returns: the path.
    """
    return data + "/alerts.json"

def load_state(data: str) -> AlertState throws IoError, ValueError:
    """The alerts' state.

    data: the data directory.
    returns: it, empty when there is none yet.
    throws IoError: it cannot be read.
    throws ValueError: it is not JSON.
    """
    p = state_path(data)
    var st = AlertState()
    if not exists(p):
        return st
    j = json_loads(read_file(p)?)
    st.next_id = jobj(j, "next_id").as_int().unwrap_or(1)
    st.last_digest = jfloat(j, "last_digest")
    st.last_feeds = jfloat(j, "last_feeds")
    for a in jlist(j, "alerts"):
        st.alerts.append(alert_of_json(a))
    return st

def save_state(data: str, st: AlertState) throws IoError:
    """Keep the alerts' state, beside the old copy then renamed over it.

    data: the data directory.
    st: the state.
    throws IoError: it cannot be written.
    """
    p = state_path(data)
    j = JsonObject(
        {
            "next_id": JsonInt(st.next_id),
            "last_digest": JsonFloat(st.last_digest),
            "last_feeds": JsonFloat(st.last_feeds),
            "alerts": JsonArray([alert_json(a) for a in st.alerts]),
        },
    )
    write_file(p + ".new", json_dumps(j, indent = 1) + "\n")?
    rename(p + ".new", p)?

# ---- the transitions -----------------------------------------------------------------------

def new_id(st: var AlertState) -> str:
    """A new alert id.

    st: the state.
    returns: `A<n>`.
    """
    id = f"A{st.next_id}"
    st.next_id += 1
    return id

def find_open(st: AlertState, key: str) -> int:
    """The open alert of a key.

    st: the state.
    key: the key.
    returns: its index, -1 when there is none.
    """
    for i, a in enumerate(st.alerts):
        if a.status == "open" and a.key == key:
            return i
    return -1

def apply_group(a: var Alert, g: Group):
    """Copy a group's facts onto its alert.

    a: the alert.
    g: the group.
    """
    a.level = g.level
    a.fixed = g.fixed
    a.vulns = g.vulns.clone()
    a.reasons = g.reasons.clone()

def reconcile(st: var AlertState, host: str, groups: list[Group], now: float) -> list[Notice]:
    """Bring a machine's vulnerability alerts in line with its groups of
    the moment.

    st: the state.
    host: the machine.
    groups: its groups at MAJOR and above.
    now: the time.
    returns: the notices: `raise` and `rise` for CRITICAL ones, `close`
        for alerts that had been posted.
    """
    var out: list[Notice] = []
    var seen: set[str] = set()
    for g in groups:
        seen.add(g.key)
        i = find_open(st, g.key)
        if i < 0:
            var a = Alert(new_id(st), g.key, host, "vuln", g.level, g.fix, g.component)
            a.kernel = g.kernel
            apply_group(a, g)
            a.opened = now
            a.changed = now
            if g.level == "CRITICAL":
                a.critical_since = now
                out.append(Notice("raise", a.clone()))
            else:
                a.digest = true
            st.alerts.append(move a)
            continue
        old = st.alerts[i].level
        same = st.alerts[i].vulns == g.vulns and st.alerts[i].fixed == g.fixed
        if old == g.level and same:
            continue
        apply_group(st.alerts[i], g)
        st.alerts[i].changed = now
        if level_rank(g.level) < level_rank(old):
            # risen: a new situation, acknowledged anew
            st.alerts[i].critical_since = now
            st.alerts[i].acked_by = ""
            st.alerts[i].acked_at = 0.0
            st.alerts[i].escalated = 0.0
            out.append(Notice("rise", st.alerts[i].clone()))
        elif level_rank(g.level) > level_rank(old):
            st.alerts[i].critical_since = 0.0
            st.alerts[i].digest = true
        elif g.level == "MAJOR":
            st.alerts[i].digest = true
    for i in range(len(st.alerts)):
        if (
            st.alerts[i].status == "open"
            and st.alerts[i].source == "vuln"
            and st.alerts[i].host == host
            and not (st.alerts[i].key in seen)
        ):
            st.alerts[i].status = "closed"
            st.alerts[i].closed = now
            st.alerts[i].changed = now
            if len(st.alerts[i].messages) > 0:
                out.append(Notice("close", st.alerts[i].clone()))
    return out

def rule_matches(r: AckRule, e: SecEvent) -> bool:
    """Whether an acknowledgement rule matches an event.

    r: the rule.
    e: the event.
    returns: true when it does.
    """
    if not (e.kind in r.events):
        return false
    if len(r.hosts) > 0 and not (e.host in r.hosts):
        return false
    if (
        r.contains != ""
        and not e.subject.contains(r.contains)
        and not e.detail.contains(r.contains)
    ):
        return false
    return true

def raise_event(st: var AlertState, e: SecEvent, rules: list[AckRule], now: float) -> list[Notice]:
    """Raise an event for acknowledgement when a rule matches it (the
    first that does).

    st: the state.
    e: the event.
    rules: the acknowledgement rules.
    now: the time.
    returns: an `ack_ask` notice, none when no rule matches or the same
        event is already waiting.
    """
    for r in rules:
        if rule_matches(r, e):
            key = e.key()
            j = find_open(st, key)
            if j >= 0:
                if e.kind == "port_opened":
                    join_ports(st.alerts[j], e, now)
                return []
            var a = Alert(new_id(st), key, e.host, "event", "ACKNOWLEDGE", e.kind, e.subject)
            a.reasons = [e.detail]
            a.opened = now
            a.changed = now
            a.rule = r.name
            a.users = r.users.clone()
            a.deadline = now + r.delay_hours * 3600.0
            n = Notice("ack_ask", a.clone())
            st.alerts.append(move a)
            return [n]
    return []

def join_ports(a: var Alert, e: SecEvent, now: float):
    """Add the ports a service opened to its alert still waiting.

    a: the service's `port_opened` alert.
    e: the new `port_opened` event of the same service.
    now: the time.
    """
    var ports = ports_in(a.reasons[0])
    var grew = false
    for p in ports_in(e.detail):
        if not (p in ports):
            ports.append(p)
            grew = true
    if not grew:
        return
    at = a.reasons[0].find(" listening on ")
    if at >= 0:
        a.reasons[0] = port_text(ports) + a.reasons[0].byte_slice(at, a.reasons[0].byte_len())
    else:
        a.reasons[0] = port_text(ports)
    a.changed = now

def resolve_event(st: var AlertState, e: SecEvent, now: float) -> (list[Notice], list[str]):
    """Close the event alerts an event undoes while they wait for their
    acknowledgement: a `port_closed` closes its service's `port_opened`
    once every port that alert names stopped listening (the closings
    are kept in its reasons), and an alert of one of those ports alone.

    st: the state.
    e: the event.
    now: the time.
    returns: the `close` notices of the alerts that had been posted,
        and the ids of the alerts closed.
    """
    var out: list[Notice] = []
    var ids: list[str] = []
    if e.kind != "port_closed":
        return (out, ids)
    gone = ports_in(e.detail)
    var keys: list[str] = [f"{e.host}|port_opened|{e.subject}"]
    for p in gone:
        keys.append(f"{e.host}|port_opened|{p}")
    for key in keys:
        i = find_open(st, key)
        if i < 0:
            continue
        st.alerts[i].reasons.append(e.detail)
        var shut: set[str] = set()
        for r in st.alerts[i].reasons[1:]:
            for p in ports_in(r):
                shut.add(p)
        left = [p for p in ports_in(st.alerts[i].reasons[0]) if not (p in shut)]
        if len(left) > 0:
            st.alerts[i].changed = now
            continue
        st.alerts[i].status = "closed"
        st.alerts[i].closed = now
        st.alerts[i].changed = now
        ids.append(st.alerts[i].id)
        if len(st.alerts[i].messages) > 0:
            out.append(Notice("close", st.alerts[i].clone()))
    return (out, ids)

def raise_attack(
    st: var AlertState,
    e: SecEvent,
    level: str,
    rules: list[AckRule],
    now: float,
) -> list[Notice]:
    """Raise an attack seen in the logs: as an event to acknowledge when
    an `[[acknowledge]]` rule matches it, else at its level.

    st: the state.
    e: the attack, as an event (source `logs`, its kind the attack's).
    level: its level: `CRITICAL`, `MAJOR` or `MINOR`.
    rules: the acknowledgement rules.
    now: the time.
    returns: the notice: `ack_ask`, `raise` (CRITICAL) or `attack`; none
        when the same attack is already open.
    """
    for r in rules:
        if rule_matches(r, e):
            return raise_event(st, e, rules, now)
    key = e.key()
    if find_open(st, key) >= 0:
        return []
    var a = Alert(new_id(st), key, e.host, "attack", level, e.kind, e.subject)
    a.reasons = [e.detail]
    a.opened = now
    a.changed = now
    var kind = "attack"
    if level == "CRITICAL":
        a.critical_since = now
        kind = "raise"
    n = Notice(kind, a.clone())
    st.alerts.append(move a)
    return [n]

def tick(
    st: var AlertState,
    now: float,
    repeat_hours: float,
    escalate_hours: float,
) -> list[Notice]:
    """The alerts' clock: events past their delay turn CRITICAL and are
    e-mailed; CRITICAL alerts are repeated and escalated; old closed
    alerts are forgotten.

    st: the state.
    now: the time.
    repeat_hours: the CRITICAL repetition period.
    escalate_hours: the delay before an unacknowledged CRITICAL alert is
        e-mailed.
    returns: the notices: `expired`, `repeat`, `escalate`.
    """
    var out: list[Notice] = []
    for i in range(len(st.alerts)):
        if st.alerts[i].status != "open" or st.alerts[i].acked_by != "":
            continue
        if (
            st.alerts[i].source == "attack"
            and st.alerts[i].level != "CRITICAL"
            and now - st.alerts[i].opened >= ATTACK_OPEN
        ):
            st.alerts[i].status = "closed"
            st.alerts[i].closed = now
            st.alerts[i].changed = now
            continue
        if st.alerts[i].level == "ACKNOWLEDGE" and now >= st.alerts[i].deadline:
            st.alerts[i].level = "CRITICAL"
            st.alerts[i].critical_since = now
            st.alerts[i].changed = now
            st.alerts[i].escalated = now
            out.append(Notice("expired", st.alerts[i].clone()))
            out.append(Notice("escalate", st.alerts[i].clone()))
            continue
        if st.alerts[i].level != "CRITICAL":
            continue
        if st.alerts[i].posted > 0.0 and now - st.alerts[i].posted >= repeat_hours * 3600.0:
            out.append(Notice("repeat", st.alerts[i].clone()))
        if (
            st.alerts[i].escalated == 0.0
            and now - st.alerts[i].critical_since >= escalate_hours * 3600.0
        ):
            st.alerts[i].escalated = now
            out.append(Notice("escalate", st.alerts[i].clone()))
    var kept: list[Alert] = []
    for a in st.alerts:
        if a.status == "open" or now - a.closed < KEEP_CLOSED:
            kept.append(a.clone())
    st.alerts = move kept
    return out

def mark_posted(st: var AlertState, id: str, message: int, now: float):
    """Note that an alert was posted.

    st: the state.
    id: the alert.
    message: the Zulip message, 0 when there is none.
    now: the time.
    """
    for i in range(len(st.alerts)):
        if st.alerts[i].id == id:
            st.alerts[i].posted = now
            if message > 0:
                st.alerts[i].messages.append(message)

# ---- the daily jobs ------------------------------------------------------------------------

def daily_instant(now: float, offset: int, clock: str) -> float:
    """The last instant at or before `now` when the local clock showed a
    time of day.

    now: the time, seconds since the epoch.
    offset: the local time's offset from UTC, seconds east.
    clock: the time of day, `HH:MM`.
    returns: the instant.
    """
    local = now + float(offset)
    day = floor(local / 86400.0) * 86400.0
    var t = day + float(clock_minutes(clock) * 60) - float(offset)
    if t > now:
        t -= 86400.0
    return t

def digest_due(st: AlertState, now: float, offset: int, clock: str) -> bool:
    """Whether the daily digest is due.

    st: the state.
    now: the time.
    offset: the local time's offset from UTC.
    clock: the digest's time of day.
    returns: true when it is.
    """
    return st.last_digest < daily_instant(now, offset, clock)

def feeds_due(st: AlertState, now: float, offset: int, clock: str) -> bool:
    """Whether the daily feeds fetch is due.

    st: the state.
    now: the time.
    offset: the local time's offset from UTC.
    clock: the fetch's time of day.
    returns: true when it is.
    """
    return st.last_feeds < daily_instant(now, offset, clock)

def make_digest(st: var AlertState, now: float) -> list[Notice]:
    """The daily digest: the open MAJOR alerts new or changed since the
    last digest, and the count of the others. Nothing when none is new
    or changed.

    st: the state.
    now: the time.
    returns: one `digest` notice, or none.
    """
    var listed: list[Alert] = []
    var rest = 0
    for i in range(len(st.alerts)):
        a = st.alerts[i].clone()
        if a.status != "open" or a.level != "MAJOR" or a.source == "attack":
            continue
        if a.digest:
            listed.append(a.clone())
            st.alerts[i].digest = false
        else:
            rest += 1
    st.last_digest = now
    if len(listed) == 0:
        return []
    listed = sorted(listed, key = lambda a: (a.host, a.component))
    first = listed[0].clone()
    return [Notice("digest", first, listed, rest)]

# ---- acknowledgements ----------------------------------------------------------------------

@clone
class AckResult:
    """What an acknowledgement attempt did.

    outcome: `acked`, `refused` (the user may not), `already` (it was
        acknowledged before) or `none` (no alert matches).
    alert: the alert concerned.
    """
    outcome: str
    alert: Alert

def may_ack(a: Alert, user: str, ack_users: list[str]) -> bool:
    """Whether a user may acknowledge an alert.

    a: the alert.
    user: the user's e-mail.
    ack_users: who may acknowledge the CRITICAL vulnerability alerts
        (no one when empty: default-deny).
    returns: true when the user may. The case is ignored, as in
        `dashboard_refusal`: an e-mail's case must not decide an
        acknowledgement.
    """
    u = user.lower()
    allowed = a.users.clone() if a.source == "event" else ack_users.clone()
    for x in allowed:
        if x.lower() == u:
            return true
    return false

def acknowledge(
    st: var AlertState,
    index: int,
    user: str,
    ack_users: list[str],
    now: float,
) -> AckResult:
    """Acknowledge an alert for a user, if allowed. An acknowledged event
    or attack is closed; a vulnerability stays open until fixed, without
    repeats.

    st: the state.
    index: the alert's index.
    user: the user's e-mail.
    ack_users: who may acknowledge CRITICAL vulnerability alerts.
    now: the time.
    returns: the result.
    """
    a = st.alerts[index].clone()
    if a.acked_by != "":
        return AckResult("already", a)
    if not may_ack(a, user, ack_users):
        return AckResult("refused", a)
    return record_ack(st, index, user, now)

def record_ack(st: var AlertState, index: int, who: str, now: float) -> AckResult:
    """Record an acknowledgement already allowed. An acknowledged event
    or attack is closed; a vulnerability stays open until fixed, without
    repeats.

    st: the state.
    index: the alert's index.
    who: who acknowledged, as recorded.
    now: the time.
    returns: the result, `acked`.
    """
    a = st.alerts[index].clone()
    st.alerts[index].acked_by = who
    st.alerts[index].acked_at = now
    st.alerts[index].changed = now
    if a.source == "event" or a.source == "attack":
        st.alerts[index].status = "closed"
        st.alerts[index].closed = now
    return AckResult("acked", st.alerts[index].clone())

def ackable(a: Alert) -> bool:
    """Whether an alert waits for an acknowledgement: open, not yet
    acknowledged, CRITICAL or ACKNOWLEDGE (the messages that end with
    how to acknowledge them).

    a: the alert.
    returns: true when it does.
    """
    return (
        a.id != ""
        and a.status == "open"
        and a.acked_by == ""
        and (a.level == "CRITICAL" or a.level == "ACKNOWLEDGE")
    )

def dashboard_refusal(a: Alert, admin: bool, zulip: str, ack_users: list[str]) -> str:
    """Why a dashboard user (permission `acks` checked before) may not
    acknowledge an alert. Who may is a list of Zulip e-mails (the
    rule's `users` for an event, `ack_users` otherwise): the user's own
    Zulip e-mail must be in it; when the list is empty, no one may
    (default-deny, as may_ack); a user without one may when it has
    every permission (admin) and the list is not empty.

    a: the alert.
    admin: the user has every permission.
    zulip: the user's Zulip e-mail, "" for none.
    ack_users: who may acknowledge the other alerts.
    returns: the reason, "" when the user may.
    """
    allowed = a.users.clone() if a.source == "event" else ack_users.clone()
    if len(allowed) == 0:
        return "no one may acknowledge it: set the acknowledgement users (default-deny)"
    if zulip != "":
        for x in allowed:
            if x.lower() == zulip.lower():
                return ""
        return f"{zulip} is not among those who may acknowledge it ({", ".join(allowed)})"
    if admin:
        return ""
    return f"only {", ".join(allowed)} may acknowledge it, and no Zulip e-mail is set for you"

def ack_from_dashboard(
    st: var AlertState,
    id: str,
    name: str,
    admin: bool,
    zulip: str,
    ack_users: list[str],
    now: float,
) -> (AckResult, str):
    """Acknowledge an alert from the dashboard, recorded as `NAME
    (dashboard)`.

    st: the state.
    id: the alert's id.
    name: the dashboard user's name.
    admin: the user has every permission.
    zulip: the user's Zulip e-mail, "" for none.
    ack_users: who may acknowledge the alerts other than events.
    now: the time.
    returns: the result (`acked`, `refused`, `already`, `none`) and, when
        refused, why.
    """
    for i in range(len(st.alerts)):
        if st.alerts[i].id.lower() == id.lower():
            a = st.alerts[i].clone()
            if a.acked_by != "" or a.status != "open":
                return (AckResult("already", a), "")
            why = dashboard_refusal(a, admin, zulip, ack_users)
            if why != "":
                return (AckResult("refused", a), why)
            return (record_ack(st, i, name + " (dashboard)", now), "")
    return (AckResult("none", Alert("", "", "", "", "", "", "")), "")

def ack_by_message(
    st: var AlertState,
    message: int,
    user: str,
    ack_users: list[str],
    now: float,
) -> AckResult:
    """Acknowledge the alert a Zulip message carried.

    st: the state.
    message: the message's id.
    user: who reacted or quoted it.
    ack_users: who may acknowledge CRITICAL vulnerability alerts.
    now: the time.
    returns: the result, `none` when no alert has that message.
    """
    for i in range(len(st.alerts)):
        if message in st.alerts[i].messages:
            return acknowledge(st, i, user, ack_users, now)
    return AckResult("none", Alert("", "", "", "", "", "", ""))

def ack_by_id(
    st: var AlertState,
    id: str,
    user: str,
    ack_users: list[str],
    now: float,
) -> AckResult:
    """Acknowledge an alert by its id (`ack A12`).

    st: the state.
    id: the id, any case.
    user: who wrote it.
    ack_users: who may acknowledge CRITICAL vulnerability alerts.
    now: the time.
    returns: the result, `none` when there is no such alert.
    """
    for i in range(len(st.alerts)):
        if st.alerts[i].id.lower() == id.lower():
            return acknowledge(st, i, user, ack_users, now)
    return AckResult("none", Alert("", "", "", "", "", "", ""))

# the most alerts one range acknowledges (`ack A1-A200`)
MAX_ACK_RANGE = 200

def alert_number(word: str) -> int:
    """The number of an alert id.

    word: `A12` or `a12`.
    returns: 12, or -1 when the word is not an id.
    """
    w = word.upper()
    if not w.starts_with("A"):
        return -1
    return w.byte_slice(1, w.byte_len()).parse_int().unwrap_or(-1)

def ack_word(word: str) -> (list[str], str, bool):
    """One word after `ack`: an id (`A12`), or a range (`A34-A43`,
    `A34-43`, an en dash too).

    word: the word.
    returns: the ids, the problem in words ("" for none: a reversed
        range, one of more than `MAX_ACK_RANGE` ids), and whether the
        word was an id or a range at all.
    """
    w = word.replace("–", "-")
    dash = w.find("-")
    if dash < 0:
        n = alert_number(w)
        if n < 1:
            return ([], "", false)
        return ([f"A{n}"], "", true)
    lo = alert_number(w.byte_slice(0, dash))
    var rest = w.byte_slice(dash + 1, w.byte_len())
    if rest.upper().starts_with("A"):
        rest = rest.byte_slice(1, rest.byte_len())
    hi = rest.parse_int().unwrap_or(-1)
    if lo < 1 or hi < 1:
        return ([], "", false)
    if hi < lo:
        return ([], f"{word}: the range goes backwards", true)
    if hi - lo + 1 > MAX_ACK_RANGE:
        return ([], f"{word}: more than {MAX_ACK_RANGE} alerts in one range", true)
    var out: list[str] = []
    for k in range(lo, hi + 1):
        out.append(f"A{k}")
    return (out, "", true)

def ack_request(text: str) -> (list[str], list[str]):
    """The ids a message acknowledges: after each `ack`, the ids and
    ranges that follow, separated by spaces or commas (`ack A34-A43`,
    `ack A34 A36, A40`), up to the first other word.

    text: the message's text.
    returns: the ids (`A12`), each once in order, and the problems with
        the ranges refused.
    """
    var out: list[str] = []
    var problems: list[str] = []
    words = [w for w in text.replace("\n", " ").replace(",", " ").split(" ") if w != ""]
    var i = 0
    while i < len(words):
        if words[i].lower() != "ack" and words[i].lower() != "/ack":
            i += 1
            continue
        i += 1
        while i < len(words):
            ids, problem, ok = ack_word(words[i])
            if not ok:
                break
            if problem != "":
                problems.append(problem)
            for id in ids:
                if not (id in out):
                    out.append(id)
            i += 1
    return (out, problems)

def ack_ids_in(text: str) -> list[str]:
    """The ids a message acknowledges (ack_request).

    text: the message's text.
    returns: the ids (`A12`).
    """
    ids, _problems = ack_request(text)
    return ids

def id_ranges(ids: list[str]) -> str:
    """Alert ids in short: consecutive ones as a range.

    ids: the ids (`A34`), any order.
    returns: `A34-A40 A43`.
    """
    var ns: list[int] = []
    for id in ids:
        n = alert_number(id)
        if n > 0 and not (n in ns):
            ns.append(n)
    ns = sorted(ns)
    var parts: list[str] = []
    var k = 0
    while k < len(ns):
        var e = k
        while e + 1 < len(ns) and ns[e + 1] == ns[e] + 1:
            e += 1
        parts.append(f"A{ns[k]}-A{ns[e]}" if e > k else f"A{ns[k]}")
        k = e + 1
    return " ".join(parts)

# the notices whose alert waits for an acknowledgement
ACKABLE_NOTICES = ["raise", "rise", "repeat", "ack_ask", "expired"]

def ack_groups(notices: list[Notice]) -> list[(str, list[str])]:
    """The topics where one delivery posts two alerts or more to
    acknowledge: each is followed by one message acknowledging them
    all at once.

    notices: the notices delivered.
    returns: each topic (the machine) with its alerts' ids, in the
        order of the notices.
    """
    var by: dict[str, list[str]] = {}
    var order: list[str] = []
    for n in notices:
        if not (n.kind in ACKABLE_NOTICES) or n.alert.id == "":
            continue
        h = n.alert.host
        if not (h in by):
            by[h] = []
            order.append(h)
        if not (n.alert.id in by[h]):
            by[h].append(n.alert.id)
    var out: list[(str, list[str])] = []
    for h in order:
        if len(by[h]) >= 2:
            out.append((h, by[h].clone()))
    return out

def quoted_messages(text: str) -> list[int]:
    """The messages a Zulip reply quotes: its quote's link ends in
    `/near/<id>`.

    text: the reply's Markdown.
    returns: the ids.
    """
    var out: list[int] = []
    var i = text.find("/near/")
    while i >= 0:
        var j = i + 6
        var n = 0
        var digits = 0
        while (
            j < text.byte_len()
            and int(text.byte(j)) >= 48
            and int(text.byte(j)) <= 57
            and digits < 18
        ):
            n = n * 10 + (int(text.byte(j)) - 48)
            j += 1
            digits += 1
        if digits > 0:
            out.append(n)
        i = text.find_from("/near/", i + 6)
    return out
