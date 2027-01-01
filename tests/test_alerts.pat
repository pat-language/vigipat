"""The alerts: grouping by machine and action, the state machine (raise,
unchanged, rise, close, repeat, escalation), the digest, the security
events and their acknowledgement (allowed, refused, expired), and the
messages' words."""

from std.json import Json, JsonNull, json_loads
from vigipat.config import AckRule, Machine, parse_config
from vigipat.matcher import Finding
from vigipat.levels import Assessment
from vigipat.exposure import Exposure
from vigipat.report import MachineReport
from vigipat.dashboard import dashboard_page
from vigipat.server import below_zulip
from vigipat.alerts import (
    AlertState,
    Alert,
    Notice,
    Group,
    group_findings,
    reconcile,
    raise_event,
    resolve_event,
    tick,
    mark_posted,
    make_digest,
    digest_due,
    daily_instant,
    ack_by_message,
    ack_by_id,
    ack_ids_in,
    ack_request,
    id_ranges,
    ack_groups,
    ackable,
    dashboard_refusal,
    ack_from_dashboard,
    AckResult,
    quoted_messages,
    load_state,
    save_state,
)
from vigipat.events import SecEvent, profile_events, ports_in, port_text
from vigipat.messages import (
    notice_text,
    acked_text,
    refused_text,
    mail_body,
    mail_subject,
    group_ack_text,
    ack_replies,
)
from std.process import run_process
from std.crypto import random_bytes, hexlify

H = 3600.0
T0 = 1797000000.0

def finding(vuln: str, comp: str, fixed: str, fix: str, kernel: bool = false) -> Finding:
    """A finding.

    vuln: the CVE.
    comp: the source package.
    fixed: the fixed version.
    fix: `available`, `reboot` or `none`.
    kernel: the kernel's.
    returns: it.
    """
    return Finding(vuln, comp, [comp], "1.0-1", fixed, fix, kernel, "UBUNTU-" + vuln, "medium")

def assessed(f: Finding, level: str) -> Assessment:
    """An assessment of a finding.

    f: the finding.
    level: its level.
    returns: it.
    """
    return Assessment(f.clone(), level, "remote", "kev", "high", 0.5, [f"{f.vuln} reason"], "act")

def report(host: str, items: list[Assessment]) -> MachineReport:
    """A machine's report.

    host: the machine.
    items: its assessments, highest first.
    returns: it.
    """
    x = Exposure(host, [], ["root"], [], [], 0, 0, [], false, [], "", [], false, [])
    return MachineReport(host, "Ubuntu:24.04:LTS", "2026-12-18T00:00:00Z", x, items.clone(), "")

def nginx_report(level0: str) -> MachineReport:
    """app1 with five nginx CVEs fixed by two versions, a kernel to
    reboot into, and a MINOR curl finding.

    level0: the first nginx CVE's level.
    returns: the report.
    """
    return report(
        "app1",
        [
            assessed(finding("CVE-1", "nginx", "1.24.0-2", "available"), level0),
            assessed(finding("CVE-2", "nginx", "1.24.0-3", "available"), "MAJOR"),
            assessed(finding("CVE-3", "nginx", "1.24.0-2", "available"), "MAJOR"),
            assessed(finding("CVE-6", "linux", "6.8.0-50.51", "reboot", true), "MAJOR"),
            assessed(finding("CVE-7", "linux", "6.8.0-50.51", "reboot", true), "MAJOR"),
            assessed(finding("CVE-4", "nginx", "1.24.0-1.1", "available"), "MINOR"),
            assessed(finding("CVE-5", "nginx", "1.24.0-2", "available"), "INFO"),
            assessed(finding("CVE-9", "curl", "8.0", "available"), "MINOR"),
        ],
    )

def kinds(ns: list[Notice]) -> list[str]:
    """The kinds of notices.

    ns: the notices.
    returns: `kind id` each.
    """
    return [n.kind + " " + n.alert.id for n in ns]

def test_grouping():
    """Five nginx CVEs make one alert at the highest level, with the
    highest fixed version; two kernel CVEs one reboot; MINOR curl none."""
    gs = group_findings(nginx_report("CRITICAL"))
    assert len(gs) == 2
    assert gs[0].key == "app1|upgrade|nginx"
    assert gs[0].level == "CRITICAL"
    assert gs[0].fixed == "1.24.0-3"
    assert len(gs[0].vulns) == 5
    assert gs[0].vulns[0] == "CVE-1 (CRITICAL)"
    assert gs[1].key == "app1|reboot|kernel"
    assert gs[1].level == "MAJOR"
    assert len(gs[1].vulns) == 2
    var st = AlertState()
    ns = reconcile(st, "app1", gs, T0)
    assert kinds(ns) == ["raise A1"]
    text = notice_text(ns[0], "fr")
    assert text.starts_with(
        "🚨 CRITIQUE app1 : mettre à jour nginx vers 1.24.0-3 (corrige 5 vulnérabilités : CVE-1 (CRITICAL), CVE-2 (MAJOR), CVE-3 (MAJOR) et 2 moindres) [A1]\nRaisons : CVE-1 reason\n",
    )
    assert text.ends_with(
        "\nAcquitter : une réaction, une réponse citant ce message, ou « ack A1 ».",
    )
    en = notice_text(ns[0], "en")
    assert en.starts_with("🚨 CRITICAL app1: upgrade nginx to 1.24.0-3 (fixes 5 vulnerabilities:")
    # the reboot is MAJOR: for the digest
    assert st.alerts[1].level == "MAJOR"
    assert st.alerts[1].digest

def test_state_machine():
    """Raise, unchanged, rise, fall, close, repeat and escalation; a
    reconciled machine leaves the others alone."""
    var st = AlertState()
    other = reconcile(
        st,
        "web1",
        group_findings(
            report("web1", [assessed(finding("CVE-8", "openssh", "9.6", "available"), "MAJOR")]),
        ),
        T0,
    )
    assert len(other) == 0
    # MAJOR first: no message, the digest's
    assert kinds(reconcile(st, "app1", group_findings(nginx_report("MAJOR")), T0)) == []
    a = st.alerts[1].clone()
    assert a.id == "A2" and a.level == "MAJOR" and a.digest
    # unchanged: nothing
    assert len(reconcile(st, "app1", group_findings(nginx_report("MAJOR")), T0 + H)) == 0
    # risen to CRITICAL: at once
    ns = reconcile(st, "app1", group_findings(nginx_report("CRITICAL")), T0 + 2.0 * H)
    assert kinds(ns) == ["rise A2"]
    assert notice_text(ns[0], "fr").starts_with("🚨 CRITIQUE (aggravée) app1")
    mark_posted(st, "A2", 101, T0 + 2.0 * H)
    # not repeated before the period
    assert len(tick(st, T0 + 3.0 * H, 4.0, 8.0)) == 0
    # repeated after it
    r = tick(st, T0 + 6.0 * H, 4.0, 8.0)
    assert kinds(r) == ["repeat A2"]
    assert notice_text(r[0], "en").starts_with("🚨 CRITICAL (reminder) app1")
    mark_posted(st, "A2", 102, T0 + 6.0 * H)
    assert st.alerts[1].messages == [101, 102]
    # escalated once, 8 h after it became CRITICAL
    e = tick(st, T0 + 10.0 * H, 4.0, 8.0)
    assert kinds(e) == ["repeat A2", "escalate A2"]
    mark_posted(st, "A2", 103, T0 + 10.0 * H)
    assert kinds(tick(st, T0 + 11.0 * H, 4.0, 8.0)) == []
    # acknowledged: no more repeats
    ack = ack_by_message(st, 102, "ops@example.org", ["ops@example.org"], T0 + 11.0 * H)
    assert ack.outcome == "acked"
    assert kinds(tick(st, T0 + 20.0 * H, 4.0, 8.0)) == []
    # back to MAJOR: no message, in the digest again
    assert len(reconcile(st, "app1", group_findings(nginx_report("MAJOR")), T0 + 21.0 * H)) == 0
    assert st.alerts[1].level == "MAJOR"
    # fixed: closed, and said, since it was posted
    c = reconcile(st, "app1", [], T0 + 22.0 * H)
    assert kinds(c) == ["close A2"]
    assert notice_text(c[0], "fr").starts_with("✅ Résolu : app1 : mettre à jour nginx")
    # the never-posted reboot closes silently
    assert st.alerts[2].status == "closed"
    # web1 untouched
    assert st.alerts[0].status == "open"
    # it comes back: a new alert
    again = reconcile(st, "app1", group_findings(nginx_report("CRITICAL")), T0 + 23.0 * H)
    assert kinds(again) == ["raise A4"]
    # closed alerts are forgotten after 30 days
    tick(st, T0 + 24.0 * H + 31.0 * 86400.0, 4.0, 8.0)
    assert len([x.id for x in st.alerts if x.status == "closed"]) == 0

def test_digest():
    """The digest lists the new or changed MAJOR alerts once, and counts
    the others."""
    var st = AlertState()
    reconcile(st, "app1", group_findings(nginx_report("MAJOR")), T0)
    reconcile(
        st,
        "web1",
        group_findings(
            report("web1", [assessed(finding("CVE-8", "openssh", "9.6", "available"), "MAJOR")]),
        ),
        T0,
    )
    d = make_digest(st, T0 + H)
    assert len(d) == 1
    assert len(d[0].extra) == 3
    assert d[0].rest == 0
    text = notice_text(d[0], "fr")
    assert text.starts_with(
        "Digest du jour : 3 alertes MAJEURES nouvelles ou modifiées\n- app1 : ",
    )
    assert text.contains(
        "- web1 : mettre à jour openssh vers 9.6 (corrige 1 vulnérabilité : CVE-8 (MAJOR)) [A3]",
    )
    # nothing new: no digest
    assert len(make_digest(st, T0 + 25.0 * H)) == 0
    # one changed: listed, the two others counted
    var r = nginx_report("MAJOR")
    r.items.append(assessed(finding("CVE-10", "nginx", "1.24.0-4", "available"), "MAJOR"))
    reconcile(st, "app1", group_findings(r), T0 + 26.0 * H)
    d2 = make_digest(st, T0 + 49.0 * H)
    assert len(d2[0].extra) == 1
    assert d2[0].rest == 2
    assert notice_text(d2[0], "fr").ends_with("Et 2 autres alertes MAJEURES ouvertes, inchangées.")
    assert notice_text(d2[0], "en").starts_with("Daily digest: 1 MAJOR alert new or changed")
    # the digest asks no acknowledgement
    assert not notice_text(d2[0], "fr").contains("Acquitter")
    assert not notice_text(d2[0], "en").contains("Acknowledge")

def test_daily_clock():
    """The daily jobs are due once a day, after their local time."""
    # 2026-12-18 08:59:00 UTC, a zone 1 h east: 09:59 local
    now = 1797584340.0
    t = daily_instant(now, 3600, "09:00")
    assert now - t == 59.0 * 60.0
    var st = AlertState()
    assert digest_due(st, now, 3600, "09:00")
    st.last_digest = now
    assert not digest_due(st, now + 3600.0, 3600, "09:00")
    assert not digest_due(st, now + 23.0 * H, 3600, "09:00")
    assert digest_due(st, now + 24.0 * H, 3600, "09:00")
    # before today's time, yesterday's counts
    assert daily_instant(now, 3600, "10:00") == t + 60.0 * 60.0 - 86400.0

def rules() -> list[AckRule]:
    """Two rules.

    returns: them.
    """
    return [
        AckRule("root-key", ["root_key_added"], [], "", ["alice@example.org"], 2.0),
        AckRule(
            "admins",
            ["admin_added", "login_added"],
            ["app1"],
            "",
            ["alice@example.org", "bob@example.org"],
            4.0,
        ),
    ]

def test_ack_flow():
    """An event matched by a rule asks for an acknowledgement; the rule's
    users may give it, another user may not; unacknowledged, it turns
    CRITICAL and is e-mailed, then repeated."""
    var st = AlertState()
    e1 = SecEvent(
        "profile",
        "root_key_added",
        "web1",
        "root SHA256:abc",
        "new ssh key for root: ssh-ed25519 SHA256:abc (x@y)",
        "2026-12-18T10:00:00Z",
    )
    ns = raise_event(st, e1, rules(), T0)
    assert kinds(ns) == ["ack_ask A1"]
    t = notice_text(ns[0], "fr")
    assert t.starts_with(
        "❓ À ACQUITTER web1 : new ssh key for root: ssh-ed25519 SHA256:abc (x@y) [A1]\nRègle root-key ; peuvent acquitter : alice@example.org.",
    )
    assert t.ends_with("Acquitter : une réaction, une réponse citant ce message, ou « ack A1 ».")
    # the same event again: nothing new
    assert len(raise_event(st, e1, rules(), T0 + 60.0)) == 0
    # not matched: admin_added on another host
    assert (
        len(raise_event(st, SecEvent("profile", "admin_added", "web1", "eve", "eve added to sudo", ""), rules(), T0))
        == 0
    )
    mark_posted(st, "A1", 500, T0)
    # bob may not
    r = ack_by_message(st, 500, "bob@example.org", [], T0 + 60.0)
    assert r.outcome == "refused"
    assert refused_text(r.alert, "Bob", "fr") == "[A1] Bob ne peut pas acquitter la règle root-key."
    assert refused_text(r.alert, "Bob", "en") == "[A1] Bob may not acknowledge rule root-key."
    # alice may, by id
    r2 = ack_by_id(st, "a1", "alice@example.org", [], T0 + 120.0)
    assert r2.outcome == "acked"
    assert r2.alert.acked_by == "alice@example.org"
    assert r2.alert.acked_at == T0 + 120.0
    assert r2.alert.status == "closed"
    assert acked_text(r2.alert, "Alice", "fr") == "[A1] acquitté par Alice."
    assert ack_by_id(st, "A1", "alice@example.org", [], T0 + 130.0).outcome == "already"
    assert len(tick(st, T0 + 10.0 * H, 4.0, 8.0)) == 0
    # a second event nobody acknowledges
    e2 = SecEvent("profile", "admin_added", "app1", "eve", "eve added to sudo", "")
    assert kinds(raise_event(st, e2, rules(), T0)) == ["ack_ask A2"]
    mark_posted(st, "A2", 501, T0)
    assert len(tick(st, T0 + 3.0 * H, 4.0, 8.0)) == 0
    x = tick(st, T0 + 4.0 * H, 4.0, 8.0)
    assert kinds(x) == ["expired A2", "escalate A2"]
    assert x[0].alert.level == "CRITICAL"
    assert notice_text(x[0], "fr").starts_with(
        "🚨 CRITIQUE app1 : eve added to sudo [A2]\nNon acquitté avant ",
    )
    assert mail_subject(x[1].alert, "fr") == "[vigipat] CRITIQUE non acquittée: app1 [A2]"
    assert mail_body(x[1].alert, "en").starts_with(
        "app1: eve added to sudo\n\nNot acknowledged before ",
    )
    mark_posted(st, "A2", 502, T0 + 4.0 * H)
    # then repeated as any CRITICAL, not e-mailed again
    assert kinds(tick(st, T0 + 8.0 * H, 4.0, 8.0)) == ["repeat A2"]
    # acknowledged late, by a reaction on the CRITICAL message
    assert ack_by_message(st, 502, "bob@example.org", [], T0 + 9.0 * H).outcome == "acked"

def test_vuln_ack_users():
    """A CRITICAL vulnerability alert: only the users of `ack_users` may
    acknowledge it (no one when empty: default-deny)."""
    var st = AlertState()
    reconcile(st, "app1", group_findings(nginx_report("CRITICAL")), T0)
    mark_posted(st, "A1", 7, T0)
    assert ack_by_message(st, 7, "eve@example.org", ["alice@example.org"], T0).outcome == "refused"
    assert ack_by_message(st, 8, "alice@example.org", ["alice@example.org"], T0).outcome == "none"
    r = ack_by_message(st, 7, "alice@example.org", ["alice@example.org"], T0)
    assert r.outcome == "acked"
    # a vulnerability stays open until fixed
    assert r.alert.status == "open"

def crit(id: str, host: str, source: str = "vuln") -> Alert:
    """An open CRITICAL alert.

    id: its id.
    host: its machine.
    source: its source.
    returns: it.
    """
    var a = Alert(id, "k" + id, host, source, "CRITICAL", "upgrade", "nginx")
    a.reasons = ["r"]
    return a

def test_group_ack():
    """Two alerts to acknowledge or more posted in one topic are
    followed by one line acknowledging them all; the answers to a
    group are one message per topic."""
    var ns: list[Notice] = []
    for i in range(34, 41):
        ns.append(Notice("raise", crit(f"A{i}", "app1")))
    ns.append(Notice("ack_ask", crit("A43", "app1", "event")))
    ns.append(Notice("raise", crit("A50", "web1")))
    ns.append(Notice("attack", crit("A51", "web1", "attack")))
    ns.append(Notice("close", crit("A52", "web1")))
    gs = ack_groups(ns)
    assert len(gs) == 1
    topic, ids = gs[0].clone()
    assert topic == "app1" and len(ids) == 8
    assert group_ack_text(ids, "fr") == "Acquitter les 8 d'un coup : « ack A34-A40 A43 »"
    assert group_ack_text(ids, "en") == "Acknowledge all 8 at once: `ack A34-A40 A43`"
    var rs: list[AckResult] = []
    for i in range(34, 38):
        rs.append(AckResult("acked", crit(f"A{i}", "app1")))
    rs.append(AckResult("refused", crit("A43", "app1", "event")))
    rs.append(AckResult("already", crit("A44", "app1")))
    rep_ = ack_replies(rs, ["A9-A1: the range goes backwards"], "Alice", "app1", "fr")
    assert len(rep_) == 1
    t, text = rep_[0].clone()
    assert (
        t == "app1"
        and text == "A34-A37 acquittées par Alice.\n[A43] Alice ne peut pas acquitter la règle .\nNon compris : A9-A1: the range goes backwards."
    )
    # a reaction: answered in each alert's topic; one alert, the usual line
    one = ack_replies(
        [AckResult("acked", crit("A50", "web1")), AckResult("acked", crit("A60", "db1"))],
        [],
        "Bob",
        "",
        "en",
    )
    assert one == [("web1", "[A50] acknowledged by Bob."), ("db1", "[A60] acknowledged by Bob.")]

def test_dashboard_ack():
    """From the dashboard: the user's Zulip e-mail must be among those
    who may acknowledge; when the list is empty no one may (default-deny);
    without an e-mail an administrator may when the list is not empty;
    the acknowledgement is recorded as the user's, from the dashboard."""
    var ev = crit("A2", "web1", "event")
    ev.level = "ACKNOWLEDGE"
    ev.users = ["alice@example.org"]
    v = crit("A1", "app1")
    assert ackable(v) and ackable(ev)
    assert dashboard_refusal(ev, false, "Alice@Example.org", []) == ""
    assert dashboard_refusal(ev, false, "bob@example.org", []).starts_with(
        "bob@example.org is not among",
    )
    assert dashboard_refusal(ev, true, "", []) == ""
    assert dashboard_refusal(ev, false, "", []).starts_with("only alice@example.org may")
    # a vulnerability alert with no ack_users: default-deny, no one may
    assert dashboard_refusal(v, false, "", []) != ""
    assert dashboard_refusal(v, false, "", ["ops@example.org"]) != ""
    var st = AlertState()
    st.alerts = [v.clone(), ev.clone()]
    r, why = ack_from_dashboard(st, "a2", "operator", false, "alice@example.org", [], T0)
    assert r.outcome == "acked" and why == "" and st.alerts[1].acked_by == "operator (dashboard)"
    assert st.alerts[1].status == "closed" and not ackable(st.alerts[1])
    r2, _w = ack_from_dashboard(st, "A2", "operator", false, "alice@example.org", [], T0)
    assert r2.outcome == "already"
    r3, why3 = ack_from_dashboard(
        st,
        "A1",
        "bob",
        false,
        "bob@example.org",
        ["ops@example.org"],
        T0,
    )
    assert r3.outcome == "refused" and why3 != "" and st.alerts[0].acked_by == ""
    r4, _w4 = ack_from_dashboard(st, "A1", "boss", true, "", ["ops@example.org"], T0)
    assert r4.outcome == "acked" and st.alerts[0].status == "open"
    r5, _w5 = ack_from_dashboard(st, "A99", "boss", true, "", [], T0)
    assert r5.outcome == "none"

def test_ack_texts():
    """`ack A12` and quotes are found in a message's text."""
    assert ack_ids_in("ack A12") == ["A12"]
    assert ack_ids_in("OK, ack a3 and ack A4.") == ["A3"]
    assert ack_ids_in("Ack A5, c'est moi") == ["A5"]
    assert len(ack_ids_in("acknowledge A1")) == 0
    # ranges and several ids after one `ack`
    assert ack_ids_in("ack A34-A37") == ["A34", "A35", "A36", "A37"]
    assert ack_ids_in("ack a34–a35") == ["A34", "A35"]
    assert ack_ids_in("ack A34-36") == ["A34", "A35", "A36"]
    assert ack_ids_in("ack A34 A36, A40 ok") == ["A34", "A36", "A40"]
    assert ack_ids_in("ack A1-A2 A2 A7, merci ack A9") == ["A1", "A2", "A7", "A9"]
    ids, problems = ack_request("ack A43-A34 A5")
    assert ids == ["A5"] and problems == ["A43-A34: the range goes backwards"]
    ids2, problems2 = ack_request("ack A1-A500")
    assert len(ids2) == 0 and problems2 == ["A1-A500: more than 200 alerts in one range"]
    assert len(ack_request("ack A1-A200")[0]) == 200
    assert id_ranges(["A43", "A34", "A35", "A36", "A40", "A38", "A39"]) == "A34-A36 A38-A40 A43"
    assert id_ranges(["A7"]) == "A7"
    q = "@_**vigipat|9** [a dit](https://zulip.example.org/#narrow/channel/12-security/topic/app1/near/4567):\n```quote\n🚨 CRITIQUE\n```\nc'est moi"
    assert quoted_messages(q) == [4567]
    assert len(quoted_messages("no quote")) == 0

def temp_dir() -> str:
    """A new directory under tmp/.

    returns: its path.
    """
    d = f"{getcwd()}/tmp/test-alerts-{hexlify(random_bytes(6))}"
    makedirs(d).unwrap()
    return d

def test_state_file() throws IoError, ValueError:
    """The state is kept and read back whole.

    throws IoError: a file failed.
    throws ValueError: the file is not valid.
    """
    d = temp_dir()
    var st = AlertState()
    reconcile(st, "app1", group_findings(nginx_report("CRITICAL")), T0)
    raise_event(
        st,
        SecEvent("profile", "admin_added", "app1", "eve", "eve added to sudo", ""),
        rules(),
        T0,
    )
    mark_posted(st, "A1", 42, T0 + 1.0)
    st.last_digest = T0
    save_state(d, st)
    back = load_state(d)
    assert back.next_id == 4
    assert back.last_digest == T0
    assert len(back.alerts) == 3
    assert back.alerts[0].messages == [42]
    assert back.alerts[0].vulns == st.alerts[0].vulns
    assert back.alerts[2].users == ["alice@example.org", "bob@example.org"]
    assert back.alerts[2].deadline == T0 + 4.0 * H
    run_process(["rm", "-rf", d]).unwrap()

def parse(text: str) -> Json:
    """JSON the test knows is valid.

    text: the text.
    returns: the value.
    """
    try:
        return json_loads(text)
    except ValueError as e:
        eprint(e.message())
        assert false
    return JsonNull

def test_profile_events():
    """A new admin, a root key, a port open beyond the loopback, a login
    account; a loopback port and an unchanged profile give none."""
    old = parse(
        "{\"accounts\": {\"admin_groups\": {\"sudo\": [\"adm\"]}, \"login_users\": [{\"name\": \"adm\", \"shell\": \"/bin/bash\"}]}, \"ssh\": {\"authorized_keys\": [{\"user\": \"adm\", \"fingerprint\": \"SHA256:a\", \"type\": \"ssh-ed25519\", \"comment\": \"\"}]}, \"network\": {\"listening\": [{\"proto\": \"tcp\", \"address\": \"0.0.0.0\", \"port\": 22, \"scope\": \"any\", \"processes\": [{\"name\": \"sshd\"}]}]}}",
    )
    new = parse(
        "{\"accounts\": {\"admin_groups\": {\"sudo\": [\"adm\", \"eve\"], \"docker\": []}, \"login_users\": [{\"name\": \"adm\", \"shell\": \"/bin/bash\"}, {\"name\": \"eve\", \"shell\": \"/bin/zsh\"}]}, \"ssh\": {\"authorized_keys\": [{\"user\": \"adm\", \"fingerprint\": \"SHA256:a\", \"type\": \"ssh-ed25519\", \"comment\": \"\"}, {\"user\": \"root\", \"fingerprint\": \"SHA256:r\", \"type\": \"ssh-rsa\", \"comment\": \"eve@laptop\"}]}, \"network\": {\"listening\": [{\"proto\": \"tcp\", \"address\": \"0.0.0.0\", \"port\": 22, \"scope\": \"any\", \"processes\": [{\"name\": \"sshd\"}]}, {\"proto\": \"tcp\", \"address\": \"::\", \"port\": 8080, \"scope\": \"any\", \"processes\": [{\"name\": \"python3\"}]}, {\"proto\": \"tcp\", \"address\": \"127.0.0.1\", \"port\": 9000, \"scope\": \"loopback\", \"processes\": []}]}}",
    )
    es = profile_events("app1", old, new, "2026-12-18T10:00:00Z")
    assert [e.kind for e in es] == ["admin_added", "root_key_added", "port_opened", "login_added"]
    assert es[0].detail == "eve added to sudo"
    assert es[1].subject == "root SHA256:r"
    assert es[1].detail == "new ssh key for root: ssh-rsa SHA256:r (eve@laptop)"
    assert es[2].detail == "tcp/8080 listening on :: (python3)"
    assert es[3].key() == "app1|login_added|eve"
    assert es[2].key() == "app1|port_opened|python3"
    assert len(profile_events("app1", new, new, "")) == 0
    # back to the old profile: the port closed
    back = [e.clone() for e in profile_events("app1", new, old, "") if e.kind == "port_closed"]
    assert len(back) == 1
    assert back[0].key() == "app1|port_closed|python3"
    assert back[0].detail == "tcp/8080 no longer listening"

def net_profile(policy: str, ports: str, listening: str, readable: str = "true") -> Json:
    """A profile with a host firewall and listening sockets.

    policy: the input chain's policy.
    ports: a port accepted from any source, "" for none.
    listening: the sockets, `PORT PROCESS`, separated by commas.
    readable: whether the firewall was read.
    returns: the profile.
    """
    accepts = "" if ports == "" else f"{{\"family\": \"ip\", \"proto\": \"tcp\", \"ports\": \"{ports}\", \"source\": null, \"iface\": null}}"
    var socks: list[str] = []
    for item in listening.split(","):
        if item == "":
            continue
        w = item.split(" ")
        socks.append(
            f"{{\"proto\": \"tcp\", \"address\": \"*\", \"port\": {w[0]}, \"scope\": \"any\", \"processes\": [{{\"name\": \"{w[1]}\"}}]}}",
        )
    return parse(
        f"{{\"network\": {{\"interfaces\": [{{\"addresses\": [{{\"address\": \"192.0.2.25\"}}]}}], \"firewall\": {{\"readable\": {readable}, \"source\": \"nftables\", \"chains\": [{{\"hook\": \"input\", \"policy\": \"{policy}\"}}], \"port_accepts\": [{accepts}]}}, \"listening\": [{", ".join(socks)}]}}}}",
    )

def ports_between(old: Json, new: Json, decl: Machine = Machine()) -> list[str]:
    """The port events between two profiles, in words.

    old: the previous profile.
    new: the new one.
    decl: the machine's declaration.
    returns: `KIND DETAIL`, ...
    """
    return [f"{e.kind} {e.detail}" for e in profile_events("bastion", old, new, "", decl)]

def test_port_events_follow_the_firewall():
    """A port the host firewall does not open is `port_filtered`, which
    asks for nothing; it is `port_opened` once a rule opens it."""
    rs = [AckRule("ports", ["port_opened"], [], "tcp/", ["alice@example.org"], 4.0)]
    idle = net_profile("drop", "22", "")
    veeam = net_profile("drop", "22", "2501 veeamagent,2502 veeamagent")
    es = profile_events("bastion", idle, veeam, "")
    assert (
        [e.kind + " " + e.detail for e in es]
        == ["port_filtered tcp/2501-2502 listening on * (veeamagent), not opened by the host firewall"]
    )
    var st = AlertState()
    assert len(raise_event(st, es[0], rs, T0)) == 0
    # a rule opens one: that one asks
    opened = net_profile("drop", "2501", "2501 veeamagent,2502 veeamagent")
    up = profile_events("bastion", veeam, opened, "")
    assert (
        [e.kind + " " + e.detail for e in up]
        == ["port_opened tcp/2501 listening on * (veeamagent)"]
    )
    assert kinds(raise_event(st, up[0], rs, T0)) == ["ack_ask A1"]
    # the rule goes: the alert resolves
    down = profile_events("bastion", opened, veeam, "")
    assert (
        [e.kind + " " + e.detail for e in down]
        == ["port_closed tcp/2501 closed by the host firewall"]
    )
    _, ids = resolve_event(st, down[0], T0 + 60.0)
    assert ids == ["A1"]
    assert len(ports_between(veeam, veeam)) == 0
    assert ports_between(veeam, idle) == ["port_closed tcp/2501-2502 no longer listening"]

def test_port_events_keep_asking():
    """An open firewall, one not read, a port Docker publishes and a
    declared one are `port_opened`; a firewall that stops being read
    makes no event of the ports already listening."""
    sock = "2501 veeamagent"
    want = ["port_opened tcp/2501 listening on * (veeamagent)"]
    assert ports_between(net_profile("accept", "", ""), net_profile("accept", "", sock)) == want
    assert (
        ports_between(net_profile("drop", "", "", "false"), net_profile("drop", "", sock, "false"))
        == want
    )
    idle = net_profile("drop", "", "")
    one = net_profile("drop", "", sock)
    assert ports_between(idle, one, Machine(internet_ports = [2501])) == want
    assert ports_between(idle, one, Machine(reach = "internet")) == want
    assert (
        ports_between(idle, net_profile("drop", "", "8080 docker-proxy"))
        == ["port_opened tcp/8080 listening on * (docker-proxy)"]
    )
    unread = net_profile("drop", "", sock, "false")
    assert len(ports_between(one, unread)) == 0
    assert len(ports_between(unread, one)) == 0
    # the firewall taken down: every port it held back asks
    assert ports_between(one, net_profile("accept", "", sock)) == want

def test_rules_config() throws ValueError:
    """The acknowledgement rules and alert settings from the
    configuration; a rule without users is refused.

    throws ValueError: a value the test builds is not valid.
    """
    c = parse_config(
        "[alerts]\nlanguage = \"en\"\nrepeat_hours = 2\ndigest_at = \"08:30\"\n[zulip]\nsite = \"https://zulip.example.org/\"\nack_users = [\"a@x\"]\n[email]\nto = [\"oncall@example.org\"]\n[[acknowledge]]\nname = \"root-key\"\nevents = [\"root_key_added\"]\nusers = [\"a@x\"]\ndelay_hours = 1.5\n[[acknowledge]]\nname = \"ports\"\nevents = [\"port_opened\"]\nhosts = [\"app1\"]\ncontains = \"tcp/\"\nusers = [\"b@x\"]\n",
        "t.toml",
    )
    assert c.alerts.language == "en"
    assert c.alerts.repeat_hours == 2.0
    assert c.alerts.digest_at == "08:30"
    assert parse_config("[alerts]\ndigest_at = \"\"\n", "t.toml").alerts.digest_at == ""
    assert c.alerts.feeds_at == "04:30"
    assert c.zulip.site == "https://zulip.example.org"
    assert c.zulip.stream == "security"
    assert c.mail.to == ["oncall@example.org"]
    assert len(c.rules) == 2
    assert c.rules[0].delay_hours == 1.5
    assert c.rules[1].hosts == ["app1"]
    var bad = 0
    for text in [
        "[[acknowledge]]\nname = \"x\"\nevents = [\"admin_added\"]\n",
        "[alerts]\ndigest_at = \"25:00\"\n",
        "[alerts]\nlanguage = \"de\"\n",
        "[dashboard]\nallow = [\"10.0.0.0/8\"]\n",
        "listen = \"0.0.0.0:8443\"\n[tls]\ncert = \"a.pem\"\n",
    ]:
        try:
            parse_config(text, "t.toml")
        except ValueError:
            bad += 1
    assert bad == 5

def test_dashboard_page() throws ValueError:
    """The dashboard counts the open alerts, lists the ones closed this
    week, links each alert to its machine, and names the silent machines
    and the agents behind the server's version.

    throws ValueError: a bad time or JSON.
    """
    gs = group_findings(nginx_report("CRITICAL"))
    var st = AlertState()
    reconcile(st, "app1", gs, T0)
    # the reboot is done: its alert closes
    reconcile(st, "app1", [gs[0].clone()], T0 + 3600.0)
    var fresh = report("app1", [])
    fresh.collected_at = "2026-12-18T12:00:00Z"
    fresh.agent_version = "0.0.1"
    var old = report("db1", [])
    old.collected_at = "2026-12-15T00:00:00Z"
    now = datetime_fromisoformat("2026-12-18T13:00:00+00:00").timestamp()
    page = dashboard_page(
        [fresh, old],
        st,
        json_loads("{\"loaded_at\": \"2026-12-18T04:00:00Z\"}"),
        now,
    )
    assert page.contains("<b>1</b>critical")
    assert page.contains("<b>1</b>closed this week")
    assert page.contains("<b>1</b>silent machines")
    assert page.contains("No profile for more than 26 hours:</b> db1")
    assert page.contains("<a href=\"#m-app1\">app1</a>")
    assert page.contains("<tr id=\"m-app1\">")
    assert page.contains("fixes 5 vulnerabilities (1 CRITICAL, 2 MAJOR)")
    assert page.contains("title=\"CVE-1 (CRITICAL), CVE-2 (MAJOR), CVE-3 (MAJOR) and 2 lesser\"")
    assert not page.contains("<th>state</th>")
    assert page.contains("<td class=\"old\">0.0.1</td>")

def test_zulip_min_level():
    """An alert below `zulip_min_level` stays off Zulip; the digest and
    the events to acknowledge are posted whatever the setting."""
    var a = Alert("A1", "k", "web1", "attack", "INFO", "brute_force", "203.0.113.7")
    assert below_zulip(a, "attack", "MINOR")
    assert not below_zulip(a, "attack", "INFO")
    a.level = "MINOR"
    assert not below_zulip(a, "attack", "MINOR")
    assert below_zulip(a, "attack", "MAJOR")
    a.level = "ACKNOWLEDGE"
    assert not below_zulip(a, "ack_ask", "CRITICAL")
    a.level = "MAJOR"
    assert not below_zulip(a, "digest", "CRITICAL")

def test_port_closed_resolves():
    """A service's ports that all stop listening close its alert still
    waiting for the acknowledgement, with a resolution posted when the
    question was; part of them, an acknowledged alert, another service
    or another machine are left as they are; an alert of one port from
    before the grouping closes with its port."""
    rs = [AckRule("ports", ["port_opened"], [], "", ["alice@example.org"], 4.0)]
    var st = AlertState()
    op = SecEvent(
        "profile",
        "port_opened",
        "bastion",
        "rpc.mountd",
        "tcp/20048, udp/20048 listening on 0.0.0.0 (rpc.mountd)",
        "",
    )
    half = SecEvent(
        "profile",
        "port_closed",
        "bastion",
        "rpc.mountd",
        "tcp/20048 no longer listening",
        "",
    )
    cl = SecEvent(
        "profile",
        "port_closed",
        "bastion",
        "rpc.mountd",
        "udp/20048 no longer listening",
        "",
    )
    assert kinds(raise_event(st, op, rs, T0)) == ["ack_ask A1"]
    mark_posted(st, "A1", 700, T0)
    # another machine's or another service's closing: nothing
    other, none1 = resolve_event(
        st,
        SecEvent(
            "profile",
            "port_closed",
            "app1",
            "rpc.mountd",
            "tcp/20048 no longer listening",
            "",
        ),
        T0 + 60.0,
    )
    assert len(other) == 0 and len(none1) == 0
    other2, none2 = resolve_event(
        st,
        SecEvent("profile", "port_closed", "bastion", "rpcbind", "tcp/111 no longer listening", ""),
        T0 + 60.0,
    )
    assert len(other2) == 0 and len(none2) == 0
    # half of its ports: still open
    h, none3 = resolve_event(st, half, T0 + 90.0)
    assert len(h) == 0 and len(none3) == 0
    assert st.alerts[0].status == "open"
    ns, ids = resolve_event(st, cl, T0 + 120.0)
    assert kinds(ns) == ["close A1"]
    assert ids == ["A1"]
    assert st.alerts[0].status == "closed"
    assert st.alerts[0].acked_by == ""
    assert (
        notice_text(ns[0], "fr")
        == "✅ Résolu : bastion : tcp/20048, udp/20048 listening on 0.0.0.0 (rpc.mountd) [A1]\nudp/20048 no longer listening"
    )
    # nothing repeats or escalates afterwards
    assert len(tick(st, T0 + 10.0 * H, 4.0, 8.0)) == 0
    # opened again: a new alert; a port opening for it meanwhile joins it
    assert kinds(raise_event(st, op, rs, T0 + 11.0 * H)) == ["ack_ask A2"]
    more = SecEvent(
        "profile",
        "port_opened",
        "bastion",
        "rpc.mountd",
        "tcp/20049 listening on 0.0.0.0 (rpc.mountd)",
        "",
    )
    assert len(raise_event(st, more, rs, T0 + 11.1 * H)) == 0
    assert st.alerts[1].reasons[0] == "tcp/20048-20049, udp/20048 listening on 0.0.0.0 (rpc.mountd)"
    # acknowledged, then closed: it stays acknowledged
    mark_posted(st, "A2", 701, T0 + 11.0 * H)
    assert ack_by_id(st, "A2", "alice@example.org", [], T0 + 11.5 * H).outcome == "acked"
    all3 = SecEvent(
        "profile",
        "port_closed",
        "bastion",
        "rpc.mountd",
        "tcp/20048-20049, udp/20048 no longer listening",
        "",
    )
    after, none4 = resolve_event(st, all3, T0 + 12.0 * H)
    assert len(after) == 0 and len(none4) == 0
    assert st.alerts[1].acked_by == "alice@example.org"
    # opened and closed before the question was posted: closed, no resolution message
    assert kinds(raise_event(st, op, rs, T0 + 13.0 * H)) == ["ack_ask A3"]
    quiet, ids3 = resolve_event(st, all3, T0 + 13.0 * H)
    assert len(quiet) == 0
    assert ids3 == ["A3"]
    # an alert of one port, raised before the grouping, closes with its port
    old = SecEvent(
        "profile",
        "port_opened",
        "bastion",
        "tcp/2049",
        "tcp/2049 listening on 0.0.0.0 (unknown process)",
        "",
    )
    assert kinds(raise_event(st, old, rs, T0 + 14.0 * H)) == ["ack_ask A4"]
    mark_posted(st, "A4", 702, T0 + 14.0 * H)
    k, ids4 = resolve_event(
        st,
        SecEvent(
            "profile",
            "port_closed",
            "bastion",
            "unknown process",
            "tcp/2049, udp/2049 no longer listening",
            "",
        ),
        T0 + 15.0 * H,
    )
    assert kinds(k) == ["close A4"]
    assert ids4 == ["A4"]

def test_port_grouping():
    """The ports a service opens make one event, consecutive ones as a
    range, per protocol; the kernel's ports are one service; the text
    reads back to the same ports."""
    old = parse("{\"network\": {\"listening\": []}}")
    new = parse(
        "{\"network\": {\"listening\": [{\"proto\": \"tcp\", \"address\": \"0.0.0.0\", \"port\": 111, \"scope\": \"any\", \"processes\": [{\"name\": \"rpcbind\"}]}, {\"proto\": \"udp\", \"address\": \"0.0.0.0\", \"port\": 111, \"scope\": \"any\", \"processes\": [{\"name\": \"rpcbind\"}]}, {\"proto\": \"tcp\", \"address\": \"0.0.0.0\", \"port\": 2049, \"scope\": \"any\", \"processes\": []}, {\"proto\": \"tcp\", \"address\": \"::\", \"port\": 2050, \"scope\": \"any\", \"processes\": []}, {\"proto\": \"tcp\", \"address\": \"0.0.0.0\", \"port\": 2052, \"scope\": \"any\", \"processes\": []}]}}",
    )
    es = profile_events("bastion", old, new, "")
    assert [e.subject for e in es] == ["rpcbind", "unknown process"]
    assert es[0].detail == "tcp/111, udp/111 listening on 0.0.0.0 (rpcbind)"
    assert es[1].detail == "tcp/2049-2050, tcp/2052 listening on 0.0.0.0, :: (unknown process)"
    assert ports_in(es[1].detail) == ["tcp/2049", "tcp/2050", "tcp/2052"]
    assert port_text(["udp/7", "tcp/9", "tcp/8", "tcp/10", "tcp/12"]) == "tcp/8-10, tcp/12, udp/7"
    back = profile_events("bastion", new, old, "")
    assert (
        [e.kind + " " + e.subject for e in back]
        == ["port_closed rpcbind", "port_closed unknown process"]
    )
    assert back[1].detail == "tcp/2049-2050, tcp/2052 no longer listening"
