"""The server's side of the logs: a batch stored once, the
correlation's rules at their thresholds, the bans (exclusions, expiry,
cap), the agent's nftables script, the attack alerts, the agents'
endpoints and `vigipat events status`."""

from std.json import Json, JsonNull, JsonInt, JsonStr, JsonArray, JsonObject, json_loads, json_dumps
from vigipat.logs import LogEvent, log_event_json, utc_iso
from vigipat.attacks import (
    AttackState,
    load_attack_state,
    save_attack_state,
    detail_ports,
    Finding,
    store_batch,
    take_log_pending,
    correlate,
    ban_exclusion,
    attack_step,
    events_status,
    status_line,
    load_status,
    read_hours,
    read_findings,
    LogStatus,
)
from vigipat.bans import (
    Ban,
    NftState,
    put_ban,
    put_bans,
    drop_ban,
    active_bans,
    load_bans,
    save_bans,
    nft_script,
    parse_nft_table,
    bans_wanted,
    IptState,
    parse_ipt_raw,
    ipt_script,
    ipt_remove_script,
    ipt_set_script,
    local_exclusion,
    scan_addrs,
    without_scans,
    bans_answer,
    bans_doc,
    IpsetState,
    parse_ipset_save,
    ipset_script,
)
from vigipat.logagent import ipt_state
from vigipat.config import AttackConf, default_config, parse_config, Machine
from vigipat.alerts import AlertState, raise_attack, tick, ack_by_id
from vigipat.events import SecEvent
from vigipat.messages import notice_text
from vigipat.web import Site, route, bans_enabled
from vigipat.http import Request
from vigipat.store import add_token, store_profile
from vigipat.main import ban_line
from fakes import temp_dir, drop

T0 = 1797761472.0

def fail(t: float, src: str, rule: str = "ssh_fail", user: str = "root") -> LogEvent:
    """A failed authentication.

    t: when.
    src: from where.
    rule: the rule.
    user: the account.
    returns: the event.
    """
    return LogEvent(t, t, "auth", rule, "sshd", src, user, "password")

def login(t: float, src: str, user: str) -> LogEvent:
    """A successful ssh login.

    t: when.
    src: from where.
    user: the account.
    returns: the event.
    """
    return LogEvent(t, t, "auth", "ssh_login", "sshd", src, user, "publickey")

def block(t: float, src: str, ports: list[int], total: int = 0) -> LogEvent:
    """A batch's blocked packets from one address, as the agent sends
    them: the ports named (10 at most) and counted.

    t: when.
    src: from where.
    ports: the destination ports.
    total: the distinct ports counted, when more than named.
    returns: the event.
    """
    shown = ",".join([str(p) for p in ports[:10]])
    n = max(total, len(ports))
    more = f" +{n - 10}" if n > 10 else ""
    var e = LogEvent(
        t,
        t,
        "edge1",
        "fw_block",
        "netfilter",
        src,
        "",
        "tcp on eth0 ports " + shown + more,
    )
    e.ports = n
    return e

def kinds(fs: list[Finding]) -> list[str]:
    """The findings as `kind level subject`.

    fs: the findings.
    returns: the texts.
    """
    return [f"{f.kind} {f.level} {f.subject}" for f in fs]

def on(host: str, evs: list[LogEvent]) -> list[(str, LogEvent)]:
    """Events of one machine.

    host: the machine.
    evs: the events.
    returns: the pairs.
    """
    return [(host, e.clone()) for e in evs]

def test_brute_force():
    """Ten failures on one machine within ten minutes make a brute
    force, nine do not; failures on two machines within an hour do;
    one finding per address per day."""
    c = AttackConf()
    var st = AttackState()
    var nine: list[LogEvent] = []
    for i in range(9):
        nine.append(fail(T0 + float(i * 30), "203.0.113.7"))
    assert len(correlate(st, c, on("web1", nine), {}, T0 + 300.0)) == 0
    fs = correlate(st, c, on("web1", [fail(T0 + 290.0, "203.0.113.7")]), {}, T0 + 300.0)
    assert kinds(fs) == ["brute_force INFO 203.0.113.7"] and fs[0].host == "web1"
    # the same address again the same day: no new finding
    var more: list[LogEvent] = []
    for i in range(20):
        more.append(fail(T0 + 300.0 + float(i), "203.0.113.7"))
    assert len(correlate(st, c, on("web1", more), {}, T0 + 400.0)) == 0
    # a coalesced event counts for its count
    var big = fail(T0, "203.0.113.9")
    big.count = 10
    assert (
        kinds(correlate(st, c, on("web2", [big.clone()]), {}, T0 + 10.0))
        == ["brute_force INFO 203.0.113.9"]
    )
    # spread: one failure each on two machines within the hour
    var st2 = AttackState()
    assert len(correlate(st2, c, on("web1", [fail(T0, "198.51.100.77")]), {}, T0)) == 0
    fs2 = correlate(st2, c, on("db1", [fail(T0 + 1800.0, "198.51.100.77")]), {}, T0 + 1800.0)
    assert kinds(fs2) == ["brute_force INFO 198.51.100.77"] and fs2[0].host == "fleet"
    # two machines more than an hour apart: none
    var st3 = AttackState()
    correlate(st3, c, on("web1", [fail(T0, "198.51.100.78")]), {}, T0)
    assert (
        len(correlate(st3, c, on("db1", [fail(T0 + 4000.0, "198.51.100.78")]), {}, T0 + 4000.0))
        == 0
    )
    # a day later, the address is raised again
    var later: list[LogEvent] = []
    for i in range(10):
        later.append(fail(T0 + 90000.0 + float(i), "203.0.113.7"))
    assert len(correlate(st, c, on("web1", later), {}, T0 + 90100.0)) == 1

def test_login_after_failures():
    """A login from an address with five failures (any machine) in the
    hour before is CRITICAL; four failures are not."""
    c = AttackConf()
    var st = AttackState()
    var evs: list[LogEvent] = []
    for i in range(4):
        evs.append(fail(T0 + float(i), "203.0.113.20", "ssh_fail", "alice"))
    correlate(st, c, on("db1", evs), {"web1": true}, T0 + 10.0)
    assert (
        len(correlate(st, c, on("web1", [login(T0 + 100.0, "203.0.113.20", "alice")]), {"web1": true}, T0 + 100.0))
        == 0
    )
    correlate(
        st,
        c,
        on("db1", [fail(T0 + 200.0, "203.0.113.20", "ssh_fail", "alice")]),
        {"db1": true},
        T0 + 200.0,
    )
    fs = correlate(
        st,
        c,
        on("web1", [login(T0 + 300.0, "203.0.113.20", "alice")]),
        {"web1": true},
        T0 + 300.0,
    )
    assert kinds(fs) == ["login_after_failures CRITICAL alice@203.0.113.20"]

def test_new_network():
    """During a machine's first days its logins' networks are learned;
    then a login from a network the user never came from is MAJOR, and
    from a known /24 it is not; root over ssh is MAJOR."""
    c = AttackConf()
    var st = AttackState()
    assert (
        len(correlate(st, c, on("web1", [login(T0, "198.51.100.5", "bob")]), {"web1": true}, T0))
        == 0
    )
    assert (
        len(correlate(st, c, on("web1", [login(T0 + 10.0, "198.51.100.99", "bob")]), {}, T0 + 10.0))
        == 0
    )
    fs = correlate(st, c, on("web1", [login(T0 + 20.0, "192.0.2.50", "bob")]), {}, T0 + 20.0)
    assert kinds(fs) == ["new_login_address MAJOR bob@192.0.2.0/24"]
    fs2 = correlate(
        st,
        c,
        on("web1", [login(T0 + 30.0, "198.51.100.5", "root")]),
        {"web1": true},
        T0 + 30.0,
    )
    assert kinds(fs2) == []
    fs3 = correlate(st, c, on("web1", [login(T0 + 40.0, "203.0.113.7", "root")]), {}, T0 + 40.0)
    assert kinds(fs3) == ["root_login MAJOR 203.0.113.7"]
    fs4 = correlate(st, c, on("web2", [login(T0 + 50.0, "203.0.113.7", "root")]), {}, T0 + 50.0)
    assert kinds(fs4) == []

def test_account_and_web():
    """Account changes are MAJOR, once a day; a web attack answered 2xx
    is MAJOR, one answered 404 is not, nor one answered with the page a
    site gives to every path."""
    c = AttackConf()
    var st = AttackState()
    var add = LogEvent(T0, T0, "auth", "account_add", "useradd", "", "mallory", "shell /bin/bash")
    fs = correlate(st, c, on("web1", [add.clone(), add.clone()]), {}, T0)
    assert kinds(fs) == ["account_change MAJOR mallory"]
    var sqli = LogEvent(
        T0,
        T0,
        "web",
        "web_sqli",
        "nginx",
        "203.0.113.100",
        "",
        "GET /x?q=union select",
    )
    sqli.status = 404
    sqli.size = 153
    assert len(correlate(st, c, on("web1", [sqli.clone()]), {}, T0)) == 0
    var ok = sqli.clone()
    ok.status = 200
    ok.size = 812
    assert (
        kinds(correlate(st, c, on("web1", [ok.clone()]), {}, T0))
        == ["web_attack MAJOR 203.0.113.100"]
    )
    # a site that answers any path with its start page (a 2xx of 5120 bytes to /wp-login.php)
    var scan = LogEvent(
        T0,
        T0,
        "web",
        "web_scan",
        "nginx",
        "203.0.113.101",
        "",
        "GET /wp-login.php",
    )
    scan.status = 200
    scan.size = 5120
    var trav = LogEvent(
        T0 + 1.0,
        T0 + 1.0,
        "web",
        "web_traversal",
        "nginx",
        "203.0.113.102",
        "",
        "GET /../../etc/passwd",
    )
    trav.status = 200
    trav.size = 5120
    assert len(correlate(st, c, on("spa", [trav.clone(), scan.clone()]), {}, T0 + 1.0)) == 0

def web_hit(t: float, src: str, rule: str, detail: str) -> LogEvent:
    """A web attack answered 200 with a page of 2468 bytes.

    t: when.
    src: from where.
    rule: the rule (`web_leak`, `web_traversal`, ...).
    detail: the request, as logs.pat's `web_event` writes it.
    returns: the event.
    """
    var e = LogEvent(t, t, "web", rule, "nginx", src, "", detail)
    e.status = 200
    e.size = 2468
    return e

def test_web_allow():
    """A web attack answered 2xx to a path under an exception of its
    machine (or of `*`) raises no finding; one on another machine, under
    another prefix, or climbing out of the prefix does; the query does
    not count in the path."""
    var c = AttackConf()
    c.web_allow = ["mail1 /new/", "* /static/"]
    var st = AttackState()
    leak = web_hit(T0, "203.0.113.77", "web_leak", "GET /new/.env [/.env]")
    assert len(correlate(st, c, on("mail1", [leak.clone()]), {}, T0)) == 0
    # the query cut: its `/new/` is not the path
    q = web_hit(T0, "203.0.113.5", "web_sqli", "GET /new/x?q=union select [union select]")
    assert len(correlate(st, c, on("mail1", [q.clone()]), {}, T0)) == 0
    q2 = web_hit(T0, "203.0.113.6", "web_sqli", "GET /x?next=/new/union select [union select]")
    assert (
        kinds(correlate(st, c, on("mail1", [q2.clone()]), {}, T0))
        == ["web_attack MAJOR 203.0.113.6"]
    )
    # another machine, another prefix
    assert (
        kinds(correlate(st, c, on("web1", [leak.clone()]), {}, T0))
        == ["web_attack MAJOR 203.0.113.77"]
    )
    other = web_hit(T0, "203.0.113.7", "web_leak", "GET /.env [/.env]")
    assert (
        kinds(correlate(st, c, on("mail1", [other.clone()]), {}, T0))
        == ["web_attack MAJOR 203.0.113.7"]
    )
    # `*`: every machine
    stat = web_hit(T0, "203.0.113.8", "web_leak", "GET /static/.git/config [/.git/]")
    assert len(correlate(st, c, on("web1", [stat.clone()]), {}, T0)) == 0
    assert len(correlate(st, c, on("db", [stat.clone()]), {}, T0)) == 0
    # a path that climbs out of the prefix
    up = web_hit(T0, "203.0.113.9", "web_traversal", "GET /new/../../etc/passwd [../]")
    assert (
        kinds(correlate(st, c, on("mail1", [up.clone()]), {}, T0))
        == ["web_attack MAJOR 203.0.113.9"]
    )
    up2 = web_hit(T0, "203.0.113.10", "web_traversal", "GET /new/%2E%2E/.env [%2e%2e]")
    assert (
        kinds(correlate(st, c, on("mail1", [up2.clone()]), {}, T0))
        == ["web_attack MAJOR 203.0.113.10"]
    )
    # without the exceptions, the same request raises the finding
    var st3 = AttackState()
    assert (
        kinds(correlate(st3, AttackConf(), on("mail1", [leak.clone()]), {}, T0))
        == ["web_attack MAJOR 203.0.113.77"]
    )

def test_never_ban():
    """No ban for a private address, one in never_ban, a fleet
    machine's, or one that logged in within 30 days; the agent also
    spares its own addresses and the server's."""
    var c = AttackConf()
    c.never_ban = ["192.0.2.0/24"]
    var st = AttackState()
    assert ban_exclusion(st, c, "10.200.0.6", [], T0) == "private address"
    assert ban_exclusion(st, c, "100.64.1.1", [], T0) == "CGNAT address"
    assert ban_exclusion(st, c, "192.0.2.77", [], T0) == "in never_ban"
    assert ban_exclusion(st, c, "198.51.100.3", ["198.51.100.3"], T0) == "a fleet machine's address"
    correlate(st, c, on("web1", [login(T0, "203.0.113.30", "bob")]), {"web1": true}, T0)
    assert ban_exclusion(st, c, "203.0.113.30", [], T0 + 86400.0).starts_with(
        "it logged in successfully",
    )
    assert ban_exclusion(st, c, "203.0.113.31", [], T0) == ""
    assert local_exclusion("127.0.0.1", [], [], []) == "loopback"
    assert local_exclusion("203.0.113.40", ["203.0.113.40"], [], []) == "this machine's address"
    assert local_exclusion("203.0.113.41", [], ["203.0.113.41"], []) == "the server's address"
    assert local_exclusion("2001:db8::7", [], [], ["2001:db8::/32"]) == "never_ban"
    assert local_exclusion("203.0.113.42", [], [], []) == ""

def test_ban_list():
    """A ban renewed moves its expiry later; expired bans go; beyond the
    cap, the scanners' bans go first, then the brute forces', then those
    made by hand, each kind's that expire first; a ban lifted."""
    var bans: list[Ban] = []
    assert put_ban(
        bans,
        Ban("203.0.113.1", "a", "rule brute_force", T0, T0, T0 + 100.0, ["web1"], "brute_force"),
        3,
        T0,
    )
    assert not put_ban(bans, Ban("203.0.113.1", "b", "rule brute_force", T0, T0 + 5.0, T0 + 200.0, ["db1"], "brute_force"), 3, T0 + 5.0)
    assert len(bans) == 1 and bans[0].expires == T0 + 200.0 and bans[0].hosts == ["web1", "db1"]
    put_ban(bans, Ban("203.0.113.2", "", "alice", T0, T0, T0 + 50.0, [], "manual"), 3, T0)
    put_ban(bans, Ban("203.0.113.3", "", "alice", T0, T0, T0 + 300.0, [], "manual"), 3, T0)
    assert (
        len(bans) == 3
        and [b.addr for b in active_bans(bans, T0)] == ["203.0.113.3", "203.0.113.1", "203.0.113.2"]
    )
    # full: a brute force goes before a ban by hand, even one expiring later
    put_ban(bans, Ban("203.0.113.4", "", "alice", T0, T0, T0 + 400.0, [], "manual"), 3, T0)
    assert sorted([b.addr for b in bans]) == ["203.0.113.2", "203.0.113.3", "203.0.113.4"]
    assert [b.addr for b in active_bans(bans, T0 + 100.0)] == ["203.0.113.4", "203.0.113.3"]
    assert drop_ban(bans, "203.0.113.4") and not drop_ban(bans, "203.0.113.4")
    # the scanners' bans go first, those expiring first before the others
    var full: list[Ban] = []
    put_ban(
        full,
        Ban("198.51.100.1", "", "rule brute_force", T0, T0, T0 + 100.0, [], "brute_force"),
        4,
        T0,
    )
    put_ban(full, Ban("198.51.100.2", "", "cli", T0, T0, T0 + 50.0, [], "manual"), 4, T0)
    added = put_bans(
        full,
        [
            Ban("198.51.100.3", "", "rule scan", T0, T0, T0 + 900.0, [], "scan"),
            Ban("198.51.100.4", "", "rule scan", T0, T0, T0 + 800.0, [], "scan"),
            Ban("198.51.100.5", "", "rule scan", T0, T0, T0 + 700.0, [], "scan"),
        ],
        4,
        T0,
    )
    assert added == 3
    assert (
        sorted([b.addr for b in full])
        == ["198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4"]
    )
    put_ban(full, Ban("198.51.100.6", "", "cli", T0, T0, T0 + 10.0, [], "manual"), 4, T0)
    assert (
        sorted([b.addr for b in full])
        == ["198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.6"]
    )
    # a brute force found scanning stays a brute force; a scanner then
    # brute forcing becomes one
    put_ban(full, Ban("198.51.100.1", "scan", "rule scan", T0, T0, T0 + 1000.0, [], "scan"), 4, T0)
    put_ban(
        full,
        Ban("198.51.100.3", "bf", "rule brute_force", T0, T0, T0 + 10.0, [], "brute_force"),
        4,
        T0,
    )
    var kinds_of: dict[str, str] = {}
    for b in full:
        kinds_of[b.addr] = b.kind
    assert kinds_of["198.51.100.1"] == "brute_force" and kinds_of["198.51.100.3"] == "brute_force"
    assert [b.expires for b in full if b.addr == "198.51.100.1"] == [T0 + 1000.0]

def test_ban_kinds() throws IoError, ValueError:
    """A bans file kept before bans had a kind reads each one's from
    who made it; the kind is kept and served to the agents.

    throws IoError: a file failed.
    throws ValueError: a bad JSON.
    """
    d = temp_dir("attacks")
    write_file(
        d + "/bans.json",
        "{\"bans\": [{\"addr\": \"203.0.113.1\", \"reason\": \"x\", \"by\": \"rule brute_force\", \"first\": 1.0, \"last\": 1.0, \"expires\": 9e12, \"hosts\": [\"web1\"]}, {\"addr\": \"203.0.113.2\", \"reason\": \"y\", \"by\": \"alice\", \"first\": 1.0, \"last\": 1.0, \"expires\": 9e12}, {\"addr\": \"203.0.113.3\", \"reason\": \"z\", \"by\": \"rule scan\", \"first\": 1.0, \"last\": 1.0, \"expires\": 9e12, \"kind\": \"scan\"}]}\n",
    )?
    bans = load_bans(d)
    assert [b.kind for b in bans] == ["brute_force", "manual", "scan"]
    save_bans(d, bans)
    assert [b.kind for b in load_bans(d)] == ["brute_force", "manual", "scan"]
    assert (
        ban_line(bans[2]).starts_with("203.0.113.3  until ")
        and ban_line(bans[2]).contains("  scan  by rule scan  z")
    )
    drop(d)

def test_nft_script() throws ValueError:
    """The script that makes the table equal to the list: the table made
    when missing; when present, the elements missing added with their
    time left and those gone deleted (one about to expire left alone).

    throws ValueError: never.
    """
    s = nft_script([("203.0.113.1", 3600), ("2001:db8::1", 60)], NftState())
    assert (
        s
        == "table inet vigipat {\n\tset ban4 {\n\t\ttype ipv4_addr\n\t\tflags timeout\n\t}\n\tset ban6 {\n\t\ttype ipv6_addr\n\t\tflags timeout\n\t}\n\tchain prerouting {\n\t\ttype filter hook prerouting priority -150; policy accept;\n\t\tip saddr @ban4 drop\n\t\tip6 saddr @ban6 drop\n\t}\n}\nadd element inet vigipat ban4 { 203.0.113.1 timeout 3600s }\nadd element inet vigipat ban6 { 2001:db8::1 timeout 60s }\n"
    )
    listed = "{\"nftables\": [{\"metainfo\": {\"version\": \"1.0.9\"}}, {\"table\": {\"family\": \"inet\", \"name\": \"vigipat\", \"handle\": 7}}, {\"set\": {\"family\": \"inet\", \"name\": \"ban4\", \"table\": \"vigipat\", \"type\": \"ipv4_addr\", \"handle\": 1, \"flags\": [\"timeout\"], \"elem\": [{\"elem\": {\"val\": \"203.0.113.1\", \"timeout\": 259200, \"expires\": 3000}}, {\"elem\": {\"val\": \"203.0.113.9\", \"timeout\": 259200, \"expires\": 100000}}, {\"elem\": {\"val\": \"203.0.113.8\", \"timeout\": 259200, \"expires\": 3}}]}}, {\"set\": {\"family\": \"inet\", \"name\": \"ban6\", \"table\": \"vigipat\", \"type\": \"ipv6_addr\", \"handle\": 2, \"flags\": [\"timeout\"]}}, {\"chain\": {\"family\": \"inet\", \"table\": \"vigipat\", \"name\": \"prerouting\", \"handle\": 3, \"type\": \"filter\", \"hook\": \"prerouting\", \"prio\": -150, \"policy\": \"accept\"}}, {\"rule\": {\"family\": \"inet\", \"table\": \"vigipat\", \"chain\": \"prerouting\", \"handle\": 4, \"expr\": []}}, {\"rule\": {\"family\": \"inet\", \"table\": \"vigipat\", \"chain\": \"prerouting\", \"handle\": 5, \"expr\": []}}]}"
    have = parse_nft_table(listed)
    assert have.ok and have.elems == ["203.0.113.1", "203.0.113.9", "203.0.113.8"]
    s2 = nft_script([("203.0.113.1", 3600), ("203.0.113.2", 7200), ("2001:DB8:0::1", 60)], have)
    assert (
        s2
        == "add element inet vigipat ban4 { 203.0.113.2 timeout 7200s }\nadd element inet vigipat ban6 { 2001:db8::1 timeout 60s }\ndelete element inet vigipat ban4 { 203.0.113.9 }\n"
    )
    assert nft_script([("203.0.113.1", 3600), ("203.0.113.9", 10)], have) == ""
    # a table without its chain is made anew
    broken = parse_nft_table(
        "{\"nftables\": [{\"table\": {\"family\": \"inet\", \"name\": \"vigipat\"}}]}",
    )
    assert broken.exists and not broken.ok
    assert nft_script([], broken).starts_with("delete table inet vigipat\ntable inet vigipat {")
    # the server's list, the agent's exclusions applied
    doc = json_loads(
        "{\"enabled\": true, \"now\": 1000.0, \"never_ban\": [\"198.51.100.0/24\"], \"bans\": [{\"addr\": \"203.0.113.1\", \"expires\": 4600.0}, {\"addr\": \"198.51.100.7\", \"expires\": 5000.0}, {\"addr\": \"203.0.113.50\", \"expires\": 5000.0}, {\"addr\": \"10.0.0.1\", \"expires\": 5000.0}, {\"addr\": \"203.0.113.60\", \"expires\": 900.0}]}",
    )
    want, skipped = bans_wanted(doc, 99999.0, ["203.0.113.50"], [])
    assert want == [("203.0.113.1", 3600)] and skipped == 3

def test_ipt_script():
    """Where nft is missing: the iptables-restore --noflush script that
    makes the raw table's chain VIGIPAT drop the list, per family; the
    jump from PREROUTING added only when missing; nothing when the chain
    already holds the list; the chain taken away when the bans are off."""
    want = [("203.0.113.1", 3600), ("2001:DB8:0::1", 60), ("203.0.113.2", 7200), ("203.0.113.3", 0)]
    # no raw table yet
    bare = parse_ipt_raw(
        "*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -s 203.0.113.1/32 -j DROP\nCOMMIT\n",
    )
    assert not bare.chain and bare.jumps == 0 and len(bare.elems) == 0
    assert (
        ipt_script(want, bare, 4)
        == "*raw\n:VIGIPAT - [0:0]\n-I PREROUTING -j VIGIPAT\n-A VIGIPAT -s 203.0.113.1/32 -j DROP\n-A VIGIPAT -s 203.0.113.2/32 -j DROP\nCOMMIT\n"
    )
    assert (
        ipt_script(want, bare, 6)
        == "*raw\n:VIGIPAT - [0:0]\n-I PREROUTING -j VIGIPAT\n-A VIGIPAT -s 2001:db8::1/128 -j DROP\nCOMMIT\n"
    )
    # the chain and its jump there (Docker's raw rule beside them)
    saved4 = "# Generated by iptables-save v1.8.9 (nf_tables)\n*filter\n:INPUT ACCEPT [0:0]\n:VIGIPAT - [0:0]\n-A VIGIPAT -s 198.51.100.1/32 -j DROP\nCOMMIT\n*raw\n:PREROUTING ACCEPT [10:600]\n:OUTPUT ACCEPT [4:240]\n:VIGIPAT - [0:0]\n-A PREROUTING -j VIGIPAT\n-A PREROUTING -d 172.17.0.2/32 ! -i docker0 -j DROP\n-A VIGIPAT -s 203.0.113.1/32 -j DROP\n-A VIGIPAT -s 203.0.113.9/32 -j DROP\nCOMMIT\n"
    have4 = parse_ipt_raw(saved4)
    assert have4.chain and have4.jumps == 1 and have4.clean
    assert have4.elems == ["203.0.113.1", "203.0.113.9"]
    assert (
        ipt_script(want, have4, 4)
        == "*raw\n:VIGIPAT - [0:0]\n-A VIGIPAT -s 203.0.113.1/32 -j DROP\n-A VIGIPAT -s 203.0.113.2/32 -j DROP\nCOMMIT\n"
    )
    # the same addresses in another order: no change
    assert (
        ipt_script([("203.0.113.9", 10), ("203.0.113.1", 3600), ("2001:db8::1", 60)], have4, 4)
        == ""
    )
    # IPv6, from ip6tables-save
    saved6 = "*raw\n:PREROUTING ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n:VIGIPAT - [0:0]\n-A PREROUTING -j VIGIPAT\n-A VIGIPAT -s 2001:db8::1/128 -j DROP\nCOMMIT\n"
    have6 = parse_ipt_raw(saved6)
    assert have6.elems == ["2001:db8::1"] and have6.clean
    assert ipt_script(want, have6, 6) == ""
    assert ipt_script([], have6, 6) == "*raw\n:VIGIPAT - [0:0]\nCOMMIT\n"
    # a rule the agent did not write: the chain rewritten
    odd = parse_ipt_raw(
        "*raw\n:VIGIPAT - [0:0]\n-A PREROUTING -j VIGIPAT\n-A VIGIPAT -s 203.0.113.1/32 -j DROP\n-A VIGIPAT -s 203.0.113.2/32 -p tcp -j DROP\nCOMMIT\n",
    )
    assert not odd.clean and odd.elems == ["203.0.113.1"]
    assert (
        ipt_script([("203.0.113.1", 60)], odd, 4)
        == "*raw\n:VIGIPAT - [0:0]\n-A VIGIPAT -s 203.0.113.1/32 -j DROP\nCOMMIT\n"
    )
    # the chain without its jump: the jump added
    nojump = parse_ipt_raw("*raw\n:VIGIPAT - [0:0]\n-A VIGIPAT -s 203.0.113.1/32 -j DROP\nCOMMIT\n")
    assert (
        ipt_script([("203.0.113.1", 60)], nojump, 4)
        == "*raw\n:VIGIPAT - [0:0]\n-I PREROUTING -j VIGIPAT\n-A VIGIPAT -s 203.0.113.1/32 -j DROP\nCOMMIT\n"
    )
    # the bans off: the jump, the rules and the chain taken away
    assert (
        ipt_remove_script(have4)
        == "*raw\n-D PREROUTING -j VIGIPAT\n-F VIGIPAT\n-X VIGIPAT\nCOMMIT\n"
    )
    assert ipt_remove_script(nojump) == "*raw\n-F VIGIPAT\n-X VIGIPAT\nCOMMIT\n"
    assert ipt_remove_script(bare) == "" and ipt_remove_script(IptState()) == ""

def test_scan_vertical() throws IoError, ValueError:
    """Ten distinct ports blocked on one machine within ten minutes make
    a scanner, nine do not; the ports add up across batches, within the
    window only; an event that counts more ports than it names counts
    them all; a scanner is found once a day.

    throws IoError: a file failed.
    throws ValueError: a bad JSON.
    """
    c = AttackConf()
    assert detail_ports("tcp on eth0 ports 22,80,443 +12") == [22, 80, 443]
    assert detail_ports("icmp on eth0") == []
    var st = AttackState()
    a = "203.0.113.70"
    assert len(correlate(st, c, on("web1", [block(T0, a, [1, 2, 3, 4, 5])]), {}, T0)) == 0
    assert (
        len(correlate(st, c, on("web1", [block(T0 + 60.0, a, [5, 6, 7, 8, 9])]), {}, T0 + 60.0))
        == 0
    )
    # the same ports again: still nine
    assert len(correlate(st, c, on("web1", [block(T0 + 120.0, a, [1, 9])]), {}, T0 + 120.0)) == 0
    # on another machine: not added to web1's
    assert len(correlate(st, c, on("db1", [block(T0 + 130.0, a, [10])]), {}, T0 + 130.0)) == 0
    fs = correlate(st, c, on("web1", [block(T0 + 180.0, a, [10])]), {}, T0 + 180.0)
    assert kinds(fs) == ["scan INFO 203.0.113.70"] and fs[0].host == "web1"
    assert fs[0].detail.contains("10 ports blocked on web1 within 10 min (1,2,3,4,5,6,7,8,9,10)")
    assert st.scanners[a].ports == 10 and st.scanners[a].first == T0 + 180.0
    # more ports the same day: noted, not found again
    assert len(correlate(st, c, on("web1", [block(T0 + 240.0, a, [11, 12])]), {}, T0 + 240.0)) == 0
    assert st.scanners[a].ports == 12
    # five ports, then five more eleven minutes later: no scan
    var st2 = AttackState()
    b = "203.0.113.71"
    correlate(st2, c, on("web1", [block(T0, b, [1, 2, 3, 4, 5])]), {}, T0)
    assert (
        len(correlate(st2, c, on("web1", [block(T0 + 660.0, b, [6, 7, 8, 9, 10])]), {}, T0 + 660.0))
        == 0
    )
    # one batch of 25 ports names 10 and counts 25
    fs2 = correlate(
        st2,
        c,
        on("db1", [block(T0, "203.0.113.72", [1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 25)]),
        {},
        T0,
    )
    assert (
        kinds(fs2) == ["scan INFO 203.0.113.72"]
        and fs2[0].detail.contains("25 ports blocked on db1")
    )
    # the memory kept and read back
    d = temp_dir("attacks")
    save_attack_state(d, st)
    back = load_attack_state(d)
    assert back.scanners[a].ports == 12 and len(back.tracks[a].ports["web1"]) == 12
    drop(d)

def test_scan_sweep():
    """An address blocked on three machines within an hour is a
    scanner, on two it is not, nor on three spread over more than an
    hour; the blocked packets past the windows are forgotten."""
    c = AttackConf()
    var st = AttackState()
    a = "198.51.100.80"
    assert len(correlate(st, c, on("web1", [block(T0, a, [22])]), {}, T0)) == 0
    assert len(correlate(st, c, on("db1", [block(T0 + 600.0, a, [22])]), {}, T0 + 600.0)) == 0
    fs = correlate(st, c, on("edge1", [block(T0 + 1800.0, a, [22])]), {}, T0 + 1800.0)
    assert kinds(fs) == ["scan INFO 198.51.100.80"] and fs[0].host == "fleet"
    assert fs[0].detail.contains("blocked on 3 machines within 60 min: db1, edge1, web1")
    var st2 = AttackState()
    b = "198.51.100.81"
    correlate(st2, c, on("web1", [block(T0, b, [22])]), {}, T0)
    correlate(st2, c, on("db1", [block(T0 + 1800.0, b, [22])]), {}, T0 + 1800.0)
    assert len(correlate(st2, c, on("edge1", [block(T0 + 3700.0, b, [22])]), {}, T0 + 3700.0)) == 0
    # two hours on, nothing of b is kept
    correlate(
        st2,
        c,
        on("web1", [fail(T0 + 7200.0 + 3700.0, "192.0.2.1")]),
        {},
        T0 + 7200.0 + 3700.0,
    )
    assert not (b in st2.tracks)

def test_scan_bans_silent() throws IoError, ValueError:
    """The scheduler's step: a scanner is banned for `scan_ban_days`,
    kind `scan`, and no alert is raised; a private address, one in
    never_ban and one that logged in are not scanners at all.

    throws IoError: a file failed.
    throws ValueError: a bad JSON or batch.
    """
    d = temp_dir("attacks")
    var c = AttackConf()
    c.never_ban = ["192.0.2.0/24"]
    c.scan_ban_days = 2.0
    var evs: list[LogEvent] = []
    evs.append(login(T0 - 100.0, "198.51.100.90", "bob"))
    for a in ["203.0.113.80", "10.9.8.7", "192.0.2.80", "198.51.100.90"]:
        evs.append(block(T0, a, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 30))
    store_batch(d, "web1", batch("r1", 1, evs), T0 + 20.0, 90.0)
    out, summary = attack_step(d, c, T0 + 20.0)
    assert len(out) == 0 and summary == ""
    bans = active_bans(load_bans(d), T0 + 30.0)
    assert [b.addr for b in bans] == ["203.0.113.80"]
    assert bans[0].kind == "scan" and bans[0].by == "rule scan" and bans[0].hosts == ["web1"]
    assert bans[0].expires == T0 + 20.0 + 2.0 * 86400.0
    st = load_attack_state(d)
    assert st.scanners["203.0.113.80"].ban.starts_with("banned until ")
    # the addresses the bans spare are not followed at all
    assert len(st.scanners) == 1 and len(st.tracks) == 1
    # no scan in the attacks found
    assert len(read_findings(d, T0 - 10.0)) == 0
    drop(d)

def test_after_scan():
    """A login from a scanner is CRITICAL; with failures before, the one
    CRITICAL alert names both; a web attack answered 2xx from a scanner
    says it came after a scan."""
    c = AttackConf()
    var st = AttackState()
    a = "203.0.113.90"
    correlate(st, c, on("edge1", [block(T0, a, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 40)]), {}, T0)
    fs = correlate(st, c, on("db1", [login(T0 + 600.0, a, "alice")]), {"db1": true}, T0 + 600.0)
    assert kinds(fs) == ["login_after_scan CRITICAL alice@203.0.113.90"]
    assert fs[0].detail.contains(
        "which was found scanning on 2026-12-20 10:11 UTC (40 ports blocked on edge1",
    )
    # failures and a scan: one alert, login_after_failures, both reasons
    b = "203.0.113.91"
    correlate(st, c, on("edge1", [block(T0, b, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10])]), {}, T0)
    var evs: list[LogEvent] = []
    for i in range(5):
        evs.append(fail(T0 + 10.0 + float(i), b, "ssh_fail", "bob"))
    evs.append(login(T0 + 100.0, b, "bob"))
    fs2 = correlate(st, c, on("web1", evs), {"web1": true}, T0 + 100.0)
    assert kinds(fs2) == ["login_after_failures CRITICAL bob@203.0.113.91"]
    assert (
        fs2[0].detail.contains("failed 5 times")
        and fs2[0].detail.contains("; it was found scanning on")
    )
    # an address that scanned no more than a login: nothing
    fs3 = correlate(
        st,
        c,
        on("web1", [login(T0 + 200.0, "203.0.113.92", "bob")]),
        {"web1": true},
        T0 + 200.0,
    )
    assert len(fs3) == 0
    # the web
    var sqli = LogEvent(
        T0 + 300.0,
        T0 + 300.0,
        "web",
        "web_sqli",
        "nginx",
        a,
        "",
        "GET /x?q=union select",
    )
    sqli.status = 200
    sqli.size = 812
    fs4 = correlate(st, c, on("web1", [sqli.clone()]), {}, T0 + 300.0)
    assert kinds(fs4) == ["web_attack MAJOR 203.0.113.90"]
    assert fs4[0].detail.contains("; after a scan: the address was found scanning on")
    # past scan_ban_days, a login is no longer tied to the scan
    fs5 = correlate(
        st,
        c,
        on("db2", [login(T0 + 4.0 * 86400.0, a, "carol")]),
        {"db2": true},
        T0 + 4.0 * 86400.0,
    )
    assert len(fs5) == 0

def test_no_scanner_spared():
    """An admin's address that logged in, blocked on three machines
    within the hour, is no scanner: its next login raises nothing. A
    fleet machine's address neither."""
    var c = AttackConf()
    var st = AttackState()
    st.fleet = ["198.51.100.20"]
    a = "203.0.113.95"
    ports = [22, 25, 80, 111, 443, 3306, 5432, 6379, 8080, 9000]
    correlate(st, c, on("web1", [login(T0, a, "alice")]), {"web1": true}, T0)
    var i = 0
    for h in ["web1", "db1", "edge1"]:
        i += 1
        assert (
            len(correlate(st, c, on(h, [block(T0 + 60.0 * float(i), a, ports)]), {}, T0 + 200.0))
            == 0
        )
    assert not (a in st.scanners) and not (a in st.tracks)
    fs = correlate(st, c, on("db1", [login(T0 + 600.0, a, "alice")]), {"db1": true}, T0 + 600.0)
    assert len(fs) == 0
    for h in ["web1", "db1", "edge1"]:
        correlate(st, c, on(h, [block(T0 + 700.0, "198.51.100.20", ports)]), {}, T0 + 700.0)
    assert len(st.scanners) == 0

def test_bans_version():
    """The bans list's version: an agent that has it gets `same`, and
    applies the list it kept with the server's new time; a ban added,
    or one expired, changes it; an agent without a version gets the
    whole list."""
    bans = [Ban("203.0.113.1", "", "rule scan", T0, T0, T0 + 100.0, [], "scan")]
    full = bans_answer(true, ["192.0.2.0/24"], bans, T0, "")
    v = full.get("version").unwrap().as_str().unwrap()
    assert v.byte_len() == 16 and len(full.get("bans").unwrap().as_list().unwrap()) == 1
    same = bans_answer(true, ["192.0.2.0/24"], bans, T0 + 60.0, v)
    assert same.get("same").unwrap().as_bool().unwrap() and same.get("bans").is_none()
    doc = bans_doc(full, same)
    assert doc.get("now").unwrap().as_float().unwrap() == T0 + 60.0
    want, _n = bans_wanted(doc, 0.0, [], [])
    assert want == [("203.0.113.1", 40)]
    # expired: the active list is empty, the version changes
    later = bans_answer(true, ["192.0.2.0/24"], active_bans(bans, T0 + 200.0), T0 + 200.0, v)
    assert later.get("same").is_none() and later.get("version").unwrap().as_str().unwrap() != v
    assert bans_doc(full, later).get("bans").unwrap().as_list().unwrap().len() == 0
    # off, or never_ban changed: another version
    assert bans_answer(false, ["192.0.2.0/24"], [], T0, v).get("same").is_none()
    assert bans_answer(true, [], bans, T0, v).get("same").is_none()
    # a `same` for a list the agent does not hold: fetched again
    assert bans_doc(JsonNull, same).is_null()

def test_ipset_script():
    """ipset where iptables applies the bans: the set created with its
    form when missing, the missing addresses added with their time
    left, a renewed one added again, those gone deleted, nothing when
    equal; a set of another form replaced through a swap; the chain one
    rule matching the set."""
    want = [("203.0.113.1", 3600), ("2001:DB8:0::1", 60), ("203.0.113.2", 7200), ("203.0.113.3", 0)]
    missing = parse_ipset_save("", 4)
    assert not missing.exists
    assert (
        ipset_script(want, missing, 4)
        == "create vigipat4 hash:ip family inet timeout 0 maxelem 65536\nadd vigipat4 203.0.113.1 timeout 3600\nadd vigipat4 203.0.113.2 timeout 7200\n"
    )
    assert (
        ipset_script(want, parse_ipset_save("", 6), 6)
        == "create vigipat6 hash:ip family inet6 timeout 0 maxelem 65536\nadd vigipat6 2001:db8::1 timeout 60\n"
    )
    saved = "create vigipat4 hash:ip family inet hashsize 1024 maxelem 65536 timeout 0 bucketsize 12 initval 0x5d3c1f2a\nadd vigipat4 203.0.113.1 timeout 3590\nadd vigipat4 203.0.113.9 timeout 100000\nadd vigipat4 203.0.113.8 timeout 3\n"
    have = parse_ipset_save(saved, 4)
    assert have.exists and have.ok and have.elems["203.0.113.1"] == 3590 and len(have.elems) == 3
    assert (
        ipset_script(want, have, 4)
        == "add vigipat4 203.0.113.2 timeout 7200\ndel vigipat4 203.0.113.9\n"
    )
    # equal (an element about to expire left alone): nothing
    assert ipset_script([("203.0.113.1", 3600), ("203.0.113.9", 10)], have, 4) == ""
    # a ban renewed: added again with its new time
    assert (
        ipset_script([("203.0.113.1", 90000), ("203.0.113.9", 10)], have, 4)
        == "add vigipat4 203.0.113.1 timeout 90000\n"
    )
    # IPv6
    have6 = parse_ipset_save(
        "create vigipat6 hash:ip family inet6 hashsize 1024 maxelem 65536 timeout 0\nadd vigipat6 2001:db8::7 timeout 500\n",
        6,
    )
    assert have6.ok
    assert (
        ipset_script(want, have6, 6)
        == "add vigipat6 2001:db8::1 timeout 60\ndel vigipat6 2001:db8::7\n"
    )
    # a set without timeouts: filled anew and swapped
    old = parse_ipset_save(
        "create vigipat4 hash:ip family inet hashsize 1024 maxelem 65536\nadd vigipat4 203.0.113.1\n",
        4,
    )
    assert old.exists and old.same_type and not old.ok
    assert (
        ipset_script([("203.0.113.1", 60)], old, 4)
        == "create vigipat4-new hash:ip family inet timeout 0 maxelem 65536\nflush vigipat4-new\nadd vigipat4-new 203.0.113.1 timeout 60\nswap vigipat4-new vigipat4\ndestroy vigipat4-new\n"
    )
    other = parse_ipset_save(
        "create vigipat4 hash:net family inet hashsize 1024 maxelem 65536 timeout 0\n",
        4,
    )
    assert other.exists and not other.same_type
    # the chain: one rule for the set
    bare = parse_ipt_raw("")
    assert (
        ipt_set_script(bare, 4)
        == "*raw\n:VIGIPAT - [0:0]\n-I PREROUTING -j VIGIPAT\n-A VIGIPAT -m set --match-set vigipat4 src -j DROP\nCOMMIT\n"
    )
    rules = parse_ipt_raw(
        "*raw\n:PREROUTING ACCEPT [0:0]\n:VIGIPAT - [0:0]\n-A PREROUTING -j VIGIPAT\n-A VIGIPAT -s 203.0.113.1/32 -j DROP\nCOMMIT\n",
    )
    assert (
        ipt_set_script(rules, 4)
        == "*raw\n:VIGIPAT - [0:0]\n-A VIGIPAT -m set --match-set vigipat4 src -j DROP\nCOMMIT\n"
    )
    done6 = parse_ipt_raw(
        "*raw\n:PREROUTING ACCEPT [0:0]\n:VIGIPAT - [0:0]\n-A PREROUTING -j VIGIPAT\n-A VIGIPAT -m set --match-set vigipat6 src -j DROP\nCOMMIT\n",
    )
    assert done6.sets == ["vigipat6"] and done6.clean and len(done6.elems) == 0
    assert ipt_set_script(done6, 6) == ""
    assert ipt_set_script(done6, 4).contains("--match-set vigipat4 src")
    # back to one rule per address (ipset removed): the chain rewritten
    assert (
        ipt_script([("2001:db8::1", 60)], done6, 6)
        == "*raw\n:VIGIPAT - [0:0]\n-A VIGIPAT -s 2001:db8::1/128 -j DROP\nCOMMIT\n"
    )

def test_iptables_without_ipset() throws ValueError:
    """Without ipset, the chain of one rule per address applies the
    brute forces' and the hand-made bans, not the scanners'; the state
    says how many wait for ipset.

    throws ValueError: never.
    """
    doc = json_loads(
        "{\"enabled\": true, \"now\": 1000.0, \"never_ban\": [], \"bans\": [{\"addr\": \"203.0.113.1\", \"expires\": 4600.0, \"kind\": \"brute_force\"}, {\"addr\": \"203.0.113.2\", \"expires\": 5000.0, \"kind\": \"scan\"}, {\"addr\": \"203.0.113.3\", \"expires\": 5000.0, \"kind\": \"manual\"}, {\"addr\": \"203.0.113.4\", \"expires\": 5000.0, \"kind\": \"scan\"}]}",
    )
    want, skipped = bans_wanted(doc, 0.0, [], [])
    assert len(want) == 4 and skipped == 0
    kept, n = without_scans(want, scan_addrs(doc))
    assert kept == [("203.0.113.1", 3600), ("203.0.113.3", 4000)] and n == 2
    assert (
        ipt_script(kept, IptState(), 4)
        == "*raw\n:VIGIPAT - [0:0]\n-I PREROUTING -j VIGIPAT\n-A VIGIPAT -s 203.0.113.1/32 -j DROP\n-A VIGIPAT -s 203.0.113.3/32 -j DROP\nCOMMIT\n"
    )
    assert ipt_state(2, 0, 2, false) == "on (2, 2 scan bans need ipset) iptables"
    assert (
        ipt_state(12, 3, 2310, false)
        == "on (12, 3 excluded here, 2310 scan bans need ipset) iptables"
    )
    assert ipt_state(12, 0, 0, false) == "on (12) iptables"
    assert ipt_state(2322, 0, 0, true) == "on (2322) iptables+ipset"

def batch(reader: str, seq: int, evs: list[LogEvent]) -> Json:
    """A batch as an agent sends it.

    reader: the reader's id.
    seq: its number.
    evs: the events.
    returns: the JSON.
    """
    return JsonObject(
        {
            "schema": JsonInt(1),
            "reader": JsonStr(reader),
            "seq": JsonInt(seq),
            "state": JsonObject(
                {
                    "sources": JsonArray([JsonStr("journal")]),
                    "missing": JsonArray([JsonStr("web")]),
                    "errors": JsonArray([]),
                    "bans": JsonStr("on (0)"),
                },
            ),
            "events": JsonArray([log_event_json(e) for e in evs]),
        },
    )

def test_store_once() throws IoError, ValueError:
    """A batch stored twice is kept once; a new reader starts its
    sequence again; the pending events and the hours' counts follow.

    throws IoError: a file failed.
    throws ValueError: a bad JSON or batch.
    """
    d = temp_dir("attacks")
    b1 = batch("r1", 1, [fail(T0, "203.0.113.7"), fail(T0 + 1.0, "203.0.113.8")])
    assert store_batch(d, "web1", b1, T0 + 5.0, 90.0) == ("stored", 2)
    assert store_batch(d, "web1", b1, T0 + 65.0, 90.0) == ("duplicate", 0)
    assert (
        store_batch(d, "web1", batch("r1", 2, [fail(T0 + 70.0, "203.0.113.7")]), T0 + 70.0, 90.0)
        == ("stored", 1)
    )
    assert store_batch(d, "web1", batch("r2", 1, []), T0 + 80.0, 90.0) == ("stored", 0)
    s = load_status(d, "web1")
    assert (
        s.reader == "r2"
        and s.last_seq == 1
        and s.events == 3
        and s.batches == 3
        and s.last_batch == T0 + 80.0
    )
    assert s.sources == ["journal"] and s.bans == "on (0)"
    day = read_file(d + "/logs/web1/2026-12-20.jsonl")?
    assert len([x for x in day.split("\n") if x != ""]) == 3
    pending = take_log_pending(d)
    assert len(pending) == 3 and len(take_log_pending(d)) == 0
    rules, srcs = read_hours(d, T0 - 3600.0, T0 + 3600.0, true)
    assert (
        rules["web1|ssh_fail"] == 3
        and srcs["203.0.113.7"].fails == 2
        and srcs["203.0.113.7"].hosts == ["web1"]
    )
    var bad = false
    try:
        store_batch(d, "web1", JsonObject({"schema": JsonInt(1)}), T0, 90.0)
    except ValueError:
        bad = true
    assert bad
    drop(d)

def test_attack_step_bans() throws IoError, ValueError:
    """The scheduler's step: a brute force is raised and banned for
    `ban_days`; a private address is raised, not banned; beyond the
    hour's posts, the next ones wait for one summary.

    throws IoError: a file failed.
    throws ValueError: a bad JSON or batch.
    """
    d = temp_dir("attacks")
    var c = AttackConf()
    c.brute_alerts_per_hour = 1
    var evs: list[LogEvent] = []
    for i in range(10):
        evs.append(fail(T0 + float(i), "203.0.113.7"))
    for i in range(10):
        evs.append(fail(T0 + float(i), "10.1.2.3"))
    for i in range(10):
        evs.append(fail(T0 + float(i), "203.0.113.99"))
    store_batch(d, "web1", batch("r1", 1, evs), T0 + 20.0, 90.0)
    out, summary = attack_step(d, c, T0 + 20.0)
    assert len(out) == 1
    e, level = out[0].clone()
    assert e.kind == "brute_force" and level == "INFO" and e.subject == "203.0.113.7"
    assert e.detail.contains("banned until")
    assert summary.contains("2 more addresses") and summary.contains("10.1.2.3")
    bans = active_bans(load_bans(d), T0 + 30.0)
    assert sorted([b.addr for b in bans]) == ["203.0.113.7", "203.0.113.99"]
    assert bans[0].expires == T0 + 20.0 + 3.0 * 86400.0
    assert len(active_bans(load_bans(d), T0 + 20.0 + 3.0 * 86400.0 + 1.0)) == 0
    fs = read_findings(d, T0 - 10.0)
    assert len(fs) == 3
    var private_seen = false
    for f in fs:
        if f.subject == "10.1.2.3":
            private_seen = true
            assert f.detail.contains("not banned: private address")
    assert private_seen
    # nothing pending: nothing more
    out2, summary2 = attack_step(d, c, T0 + 40.0)
    assert len(out2) == 0 and summary2 == ""
    drop(d)

def test_attack_alerts() throws ValueError:
    """An attack below CRITICAL is posted once and closes after a day;
    a CRITICAL one is raised and repeated as any; an acknowledgement
    rule on its kind makes it an event to acknowledge; the same one open
    is not raised again.

    throws ValueError: never.
    """
    c = default_config()
    var st = AlertState()
    e = SecEvent(
        "logs",
        "brute_force",
        "web1",
        "203.0.113.7",
        "203.0.113.7: brute force; banned until 2026-12-23 10:00 UTC",
        "",
    )
    ns = raise_attack(st, e, "MINOR", c.rules, T0)
    assert len(ns) == 1 and ns[0].kind == "attack" and ns[0].alert.level == "MINOR"
    assert notice_text(ns[0], "en").starts_with(
        "🔸 MINOR [brute force] web1: 203.0.113.7: brute force",
    )
    # a MINOR or MAJOR attack closes by itself: no line on acknowledging
    assert not notice_text(ns[0], "en").contains("Acknowledge")
    assert not notice_text(ns[0], "fr").contains("Acquitter")
    assert len(raise_attack(st, e, "MINOR", c.rules, T0 + 10.0)) == 0
    tick(st, T0 + 86401.0, 4.0, 8.0)
    assert st.alerts[0].status == "closed"
    crit = SecEvent(
        "logs",
        "login_after_failures",
        "web1",
        "alice@203.0.113.20",
        "alice logged in",
        "",
    )
    ns2 = raise_attack(st, crit, "CRITICAL", c.rules, T0)
    assert ns2[0].kind == "raise" and ns2[0].alert.source == "attack"
    assert (
        notice_text(ns2[0], "fr").starts_with("🚨 CRITIQUE [connexion après des échecs] web1: alice logged in")
        or notice_text(ns2[0], "fr").starts_with("🚨 CRITIQUE [connexion après des échecs] web1 : alice logged in")
    )
    assert notice_text(ns2[0], "fr").contains("\nAcquitter : ")
    r = ack_by_id(st, ns2[0].alert.id, "x@example.org", ["x@example.org"], T0 + 5.0)
    assert r.outcome == "acked" and r.alert.status == "closed"
    c2 = parse_config(
        "[[acknowledge]]\nname = \"new-nets\"\nevents = [\"new_login_address\"]\nusers = [\"a@example.org\"]\n",
        "t.toml",
    )
    newnet = SecEvent(
        "logs",
        "new_login_address",
        "web1",
        "bob@192.0.2.0/24",
        "bob logged in from a new network",
        "",
    )
    ns3 = raise_attack(st, newnet, "MAJOR", c2.rules, T0)
    assert ns3[0].kind == "ack_ask" and ns3[0].alert.level == "ACKNOWLEDGE"
    assert notice_text(ns3[0], "en").contains("\nAcknowledge: a reaction")
    web = SecEvent("logs", "web_attack", "web1", "203.0.113.100", "sqli answered 200", "")
    ns4 = raise_attack(st, web, "MAJOR", c.rules, T0)
    assert ns4[0].kind == "attack" and not notice_text(ns4[0], "en").contains("Acknowledge")

def test_config() throws ValueError:
    """`[attacks]` and a machine's `bans`.

    throws ValueError: never.
    """
    c = parse_config(
        "[attacks]\nbrute_failures = 20\nban_days = 1.5\nnever_ban = [\"192.0.2.0/24\"]\n[machines.edge1]\nbans = false\n[machines.web1]\nbans = true\n",
        "t.toml",
    )
    assert (
        c.attacks.brute_failures == 20
        and c.attacks.ban_days == 1.5
        and c.attacks.never_ban == ["192.0.2.0/24"]
    )
    assert (
        c.attacks.scan_ports == 10
        and c.attacks.scan_machines == 3
        and c.attacks.max_bans == 20000
    )
    c2 = parse_config(
        "[attacks]\nscan_ports = 20\nscan_minutes = 5\nscan_machines = 4\nscan_ban_days = 7\n",
        "t.toml",
    )
    assert (
        c2.attacks.scan_ports == 20
        and c2.attacks.scan_minutes == 5.0
        and c2.attacks.scan_machines == 4
        and c2.attacks.scan_ban_days == 7.0
    )
    assert (
        c.machine("edge1").bans == "off"
        and c.machine("web1").bans == "on"
        and c.machine("x").bans == ""
    )
    var bad = false
    try:
        parse_config("[attacks]\nnever_ban = [\"nope\"]\n", "t.toml")
    except ValueError:
        bad = true
    assert bad
    w = parse_config(
        "[attacks]\nweb_allow = [\"mail1  /new/\", \"* /static/\", \"mail1 /new/\"]\n",
        "t.toml",
    )
    assert w.attacks.web_allow == ["mail1 /new/", "* /static/"]
    assert c.attacks.web_allow == []
    for wrong in ["mail1", "mail1 new/", "mail1 /new/ x", "../x /new/"]:
        var refused = ""
        try:
            parse_config(f"[attacks]\nweb_allow = [\"{wrong}\"]\n", "t.toml")
        except ValueError as e:
            refused = e.message()
        assert refused.contains("attacks.web_allow") and refused.contains(wrong)
    assert bans_enabled(Machine(), None)
    var m = Machine()
    m.bans = "on"
    assert bans_enabled(m, None)
    var m2 = Machine()
    m2.bans = "off"
    assert not bans_enabled(m2, None)
    bsd = json_loads("{\"identity\": {\"os_id\": \"opnsense\", \"os_like\": \"freebsd\"}}")
    assert not bans_enabled(Machine(), Some(bsd.clone()))
    assert bans_enabled(m, Some(bsd))

def test_agent_endpoints() throws IoError, ValueError:
    """`POST /api/v1/events` and `GET /api/v1/bans` with an agent's
    token; a machine that declares `bans = false` gets none.

    throws IoError: a file failed.
    throws ValueError: a bad JSON or batch.
    """
    d = temp_dir("attacks")
    token = add_token(d, "web1")
    token_off = add_token(d, "edge1")
    var c = default_config()
    var off = Machine()
    off.bans = "off"
    c.machines["edge1"] = off
    site = Site(d, c)
    var h: dict[str, str] = {"authorization": "Bearer " + token}
    body = json_dumps(batch("r1", 1, [fail(T0, "203.0.113.7")]))
    r = route(
        site,
        Request("POST", "/api/v1/events", "", h.clone(), body.clone(), "HTTP/1.1"),
        "127.0.0.1",
    )
    assert (
        r.status == 200
        and r.body.contains("\"stored\": 1")
        and r.body.contains("\"duplicate\": false")
    )
    r2 = route(
        site,
        Request("POST", "/api/v1/events", "", h.clone(), body.clone(), "HTTP/1.1"),
        "127.0.0.1",
    )
    assert r2.status == 200 and r2.body.contains("\"duplicate\": true")
    r3 = route(
        site,
        Request("POST", "/api/v1/events", "", {}, body.clone(), "HTTP/1.1"),
        "127.0.0.1",
    )
    assert r3.status == 401
    r4 = route(
        site,
        Request("POST", "/api/v1/events", "", h.clone(), "{\"schema\": 1}", "HTTP/1.1"),
        "127.0.0.1",
    )
    assert r4.status == 400
    var bans: list[Ban] = []
    now = float(time_ns()) / 1000000000.0
    put_ban(
        bans,
        Ban("203.0.113.7", "brute force", "rule brute_force", now, now, now + 3600.0, ["web1"]),
        10,
        now,
    )
    save_bans(d, bans)
    g = route(site, Request("GET", "/api/v1/bans", "", h.clone(), "", "HTTP/1.1"), "127.0.0.1")
    j = json_loads(g.body)
    assert g.status == 200 and j.get("enabled").unwrap().as_bool().unwrap()
    assert len(j.get("bans").unwrap().as_list().unwrap()) == 1
    assert (
        j.get("bans").unwrap().as_list().unwrap()[0].get("kind").unwrap().as_str().unwrap()
        == "brute_force"
    )
    v = j.get("version").unwrap().as_str().unwrap()
    g2 = route(
        site,
        Request("GET", "/api/v1/bans", "have=" + v, h.clone(), "", "HTTP/1.1"),
        "127.0.0.1",
    )
    j2 = json_loads(g2.body)
    assert (
        g2.status == 200
        and j2.get("same").unwrap().as_bool().unwrap()
        and j2.get("bans").is_none()
    )
    g3 = route(
        site,
        Request("GET", "/api/v1/bans", "have=0123", h.clone(), "", "HTTP/1.1"),
        "127.0.0.1",
    )
    assert len(json_loads(g3.body).get("bans").unwrap().as_list().unwrap()) == 1
    var hf: dict[str, str] = {"authorization": "Bearer " + token_off}
    gf = route(site, Request("GET", "/api/v1/bans", "", hf.clone(), "", "HTTP/1.1"), "127.0.0.1")
    jf = json_loads(gf.body)
    assert (
        not jf.get("enabled").unwrap().as_bool().unwrap()
        and len(jf.get("bans").unwrap().as_list().unwrap()) == 0
    )
    drop(d)

def test_events_status() throws IoError, ValueError:
    """`vigipat events status`: one line per machine, its last batch,
    its age in minutes, its sources and bans; a machine with a profile
    and no batch is `never`.

    throws IoError: a file failed.
    throws ValueError: a bad JSON or batch.
    """
    d = temp_dir("attacks")
    store_batch(d, "web1", batch("r1", 1, []), T0 - 120.0, 90.0)
    store_batch(d, "db1", batch("r9", 1, []), T0 - 1200.0, 90.0)
    store_profile(d, "old1", json_loads("{\"schema\": 1}"))
    lines = events_status(d, T0)
    assert (
        lines
        == ["db1  2026-12-20T09:51:12Z  20.0  sources=journal  missing=web  errors=0  bans=on (0)  jails=-", "old1  never  -  sources=-  missing=-  errors=0  bans=-  jails=-", "web1  2026-12-20T10:09:12Z  2.0  sources=journal  missing=web  errors=0  bans=on (0)  jails=-"]
    )
    drop(d)
