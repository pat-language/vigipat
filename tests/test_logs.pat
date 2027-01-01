"""The agent's log rules on real-looking samples (tests/data/logs):
journald's JSON, Debian's auth.log, RHEL's secure, FreeBSD's
auth.log, OPNsense's filterlog, audit and lighttpd lines, OpenVPN,
nginx's and Apache's access lines; the times of each format; and the
addresses (netaddr.pat)."""

from vigipat.logs import (
    LogEvent,
    Decoder,
    parse_syslog,
    parse_access,
    journal_event,
    web_line_event,
    iso_epoch,
    bsd_epoch,
    clf_epoch,
    utc_iso,
    civil_of,
    days_from_civil,
    log_event_json,
    log_event_of_json,
)
from vigipat.logread import Source, Batch, line_event
from vigipat.netaddr import canon_ip, in_cidr, special_kind, net_key, ip_family, valid_cidr

def sample(name: str) -> list[str]:
    """A sample's lines.

    name: the file in tests/data/logs.
    returns: its lines, the empty ones left out.
    """
    var out: list[str] = []
    for l in read_file("tests/data/logs/" + name).unwrap().split("\n"):
        if l.trim() != "":
            out.append(l)
    return out

# a time in December 2026, for the traditional format's year
NOW = 1797800000.0

def events_of(name: str, kind: str) -> list[LogEvent]:
    """The events of a sample, coalesced as a batch does.

    name: the file.
    kind: `syslog`, `web` or `journal`.
    returns: the events.
    """
    var d = Decoder()
    var b = Batch()
    src = Source(kind, name, "nginx" if kind == "web" else "")
    for line in sample(name):
        if kind == "journal":
            e, _c = journal_event(d, line)
            match e:
                case Some(x):
                    b.add(x, 1000)
                case None:
                    pass
        else:
            match line_event(src, d, line, NOW, 3600):
                case Some(x):
                    b.add(x, 1000)
                case None:
                    pass
    return b.finished()

def rules(evs: list[LogEvent]) -> list[str]:
    """The events as `rule src user`.

    evs: the events.
    returns: the texts.
    """
    return [f"{e.rule} {e.src} {e.user}".trim() for e in evs]

def test_journald():
    """journald's entries: ssh failures (an invalid user counted once),
    a login, sudo, useradd, and the kernel's blocked packets as one
    event with its ports; a session line and an AUDIT packet give none."""
    evs = events_of("journal.jsonl", "journal")
    assert (
        rules(evs)
        == ["ssh_fail 203.0.113.7 alice", "ssh_invalid_user 203.0.113.7 oracle", "ssh_login 198.51.100.20 bob", "sudo_fail  bob", "account_add  mallory", "fw_block 192.0.2.99"]
    )
    assert evs[0].t == 1766225472.123456
    assert evs[2].detail == "publickey"
    assert evs[5].count == 2 and evs[5].ports == 2 and evs[5].detail == "tcp on eth0 ports 23,3389"
    var d = Decoder()
    e, cursor = journal_event(d, sample("journal.jsonl")[0])
    assert cursor == "s=a1;i=100;b=b1;m=1;t=1;x=1" and e.is_some()

def test_debian_auth():
    """Debian 12's auth.log (ISO times): ssh, sudo, su, passwd,
    usermod, userdel, groupadd; groupadd's two lines are one event, a
    cron session none.  The last four ssh lines have an attacker-
    controlled username holding ` from `: the real source address (the
    last ` from `) is recorded, not the forged one."""
    evs = events_of("debian-auth.log", "syslog")
    assert (
        rules(evs)
        == ["ssh_fail 203.0.113.50 root", "ssh_maxauth 203.0.113.50 root", "ssh_preauth 203.0.113.51 admin", "ssh_login 198.51.100.9 root", "sudo_denied  eve", "su_fail  eve", "passwd_change  eve", "account_mod  eve", "account_del  olduser", "group_add  ops", "ssh_invalid_user 203.0.113.200 bob", "ssh_login 203.0.113.201 admin", "ssh_fail 203.0.113.202 eve", "ssh_preauth 203.0.113.203 bob from 6.6.6.6"]
    )
    assert evs[0].t == 1797757872.123456
    assert evs[7].detail == "added to group sudo"
    # the spoofing attempts: the real IP is recorded, not the forged 6.6.6.6
    assert evs[10].src == "203.0.113.200" and evs[10].user == "bob"
    assert evs[11].src == "203.0.113.201" and evs[11].user == "admin"
    assert evs[12].src == "203.0.113.202" and evs[12].user == "eve"
    assert evs[13].src == "203.0.113.203"

def test_rhel_secure():
    """RHEL's secure (traditional times): an invalid user, a PAM
    failure counted once with its sshd line, a key login, cockpit's PAM
    failure, sudo."""
    evs = events_of("rhel-secure", "syslog")
    assert (
        rules(evs)
        == ["ssh_invalid_user 203.0.113.60 test", "ssh_fail 203.0.113.61 alice", "ssh_login 198.51.100.30 alice", "pam_fail 203.0.113.62 admin", "sudo_fail  alice"]
    )
    assert evs[3].service == "cockpit"

def test_freebsd_auth():
    """FreeBSD's auth.log: sshd through PAM, su."""
    evs = events_of("freebsd-auth.log", "syslog")
    assert (
        rules(evs)
        == ["ssh_invalid_user 203.0.113.70 admin", "ssh_fail 203.0.113.71 root", "ssh_login 10.200.0.6 root", "su_fail  eve"]
    )

def test_opnsense():
    """OPNsense: filterlog's blocked packets by address (IPv4 and IPv6;
    a pass and an outgoing packet give none), the web GUI's logins,
    OpenVPN's failures and connection, lighttpd's access lines wrapped
    in syslog."""
    evs = events_of("opnsense-filter.log", "syslog")
    assert rules(evs) == ["fw_block 192.0.2.10", "fw_block 2001:db8:bad::1", "fw_block 192.0.2.11"]
    assert (
        evs[0].count == 3
        and evs[0].ports == 2
        and evs[0].detail == "tcp on vtnet0 ports 22,3389"
    )
    assert evs[0].t == 1797759600.0 and evs[0].last == 1797759602.0
    assert evs[1].ports == 1 and evs[2].ports == 0
    gui = events_of("opnsense-audit.log", "syslog")
    assert rules(gui) == ["gui_fail 203.0.113.90 root", "gui_login 10.200.0.6 root"]
    vpn = events_of("openvpn.log", "syslog")
    assert (
        rules(vpn)
        == ["vpn_fail 203.0.113.80", "vpn_fail 203.0.113.81 carol", "vpn_login 198.51.100.40 dave", "vpn_fail 203.0.113.82"]
    )
    var d = Decoder()
    l = sample("lighttpd-latest.log")
    match web_line_event(l[0], "lighttpd", NOW, 3600):
        case Some(e):
            assert e.rule == "web_scan" and e.src == "203.0.113.120" and e.status == 404
        case None:
            assert false
    assert web_line_event(l[1], "lighttpd", NOW, 3600).is_none()

def test_web_rules():
    """nginx's access lines: an injection answered 200 and one answered
    404, traversals (plain and encoded), a leak, a scanner's path, a
    command injection, a scanner's agent, 401s coalesced, a 404, an
    IPv6 client; normal traffic and `/.github` give none."""
    evs = events_of("nginx-access.log", "web")
    assert (
        rules(evs)
        == ["web_sqli 203.0.113.100", "web_sqli 203.0.113.100", "web_traversal 203.0.113.101", "web_traversal 203.0.113.101", "web_leak 203.0.113.102", "web_scan 203.0.113.102", "web_cmdi 203.0.113.103", "web_scanner_ua 203.0.113.104", "web_auth_fail 203.0.113.105", "web_errors 203.0.113.106", "web_leak 2001:db8:77::5"]
    )
    assert evs[0].status == 200 and evs[1].status == 404
    assert evs[3].status == 200 and evs[3].size == 1840
    assert evs[8].count == 2
    assert evs[10].status == 200
    apache = events_of("apache-access.log", "web")
    assert rules(apache) == ["web_cmdi 203.0.113.110", "web_auth_fail 203.0.113.111 bob"]

def test_access_line():
    """The combined format's fields, a virtual host before the address."""
    match parse_access(sample("apache-access.log")[1]):
        case Some(w):
            assert w.src == "198.51.100.22" and w.method == "GET" and w.target == "/about"
            assert w.status == 200 and w.size == 4096 and w.agent == "Mozilla/5.0"
            assert w.t == clf_epoch("20/Dec/2026:11:20:01 +0100")
        case None:
            assert false
    assert parse_access("not a log line").is_none()

def test_times():
    """ISO, RFC 5424, traditional and common log format times, and UTC's
    text."""
    assert iso_epoch("2026-12-20T10:11:12Z") == 1797761472.0
    assert iso_epoch("2026-12-20T11:11:12+01:00") == 1797761472.0
    assert iso_epoch("2026-12-20T10:11:12.5Z") == 1797761472.5
    assert iso_epoch("garbage") == -1.0
    assert clf_epoch("20/Dec/2026:11:11:12 +0100") == 1797761472.0
    # no year: the one that puts it at most a day ahead
    assert bsd_epoch("Dec", "20", "10:11:12", 1797761472.0, 0) == 1797761472.0
    assert bsd_epoch("Dec", "31", "23:00:00", 1799020800.0, 0) == 1798758000.0
    assert utc_iso(1797761472.9) == "2026-12-20T10:11:12Z"
    assert civil_of(days_from_civil(2024, 2, 29)) == (2024, 2, 29)
    match parse_syslog("Dec 20 10:11:12 host sshd[42]: hello world", 1797761472.0, 0):
        case Some(l):
            assert (
                l.host == "host"
                and l.program == "sshd"
                and l.pid == "42"
                and l.msg == "hello world"
            )
        case None:
            assert false
    match parse_syslog("<38>1 2026-12-20T10:11:12Z edge1 sshd 77 - [meta sequenceId=\"1\" x=\"a]b\"] the message", 0.0, 0):
        case Some(l2):
            assert l2.program == "sshd" and l2.pid == "77" and l2.msg == "the message"
        case None:
            assert false

def test_event_json():
    """An event survives JSON; a sender's long or binary text is cut and
    cleaned."""
    var e = LogEvent(10.0, 12.0, "web", "web_sqli", "nginx", "203.0.113.1", "", "GET /x")
    e.status = 200
    e.count = 3
    back = log_event_of_json(log_event_json(e))
    assert (
        back.key() == e.key()
        and back.count == 3
        and back.last == 12.0
        and back.detail == "GET /x"
    )
    var long = ""
    for _i in range(300):
        long += "a"
    var e2 = e.clone()
    e2.detail = long + "é"
    back2 = log_event_of_json(log_event_json(e2))
    assert back2.detail.byte_len() == 160

def test_addresses():
    """Addresses: canonical text, blocks, the kinds never banned, the
    networks of the logins."""
    assert canon_ip("2001:DB8:0:0:0:0:0:1") == "2001:db8::1"
    assert canon_ip("::ffff:192.0.2.1") == "192.0.2.1"
    assert canon_ip("2001:db8:0:1:0:0:0:0") == "2001:db8:0:1::"
    assert canon_ip("1.2.3") == ""
    assert in_cidr("10.200.0.6", "10.200.0.0/24") and not in_cidr("10.201.0.6", "10.200.0.0/24")
    assert in_cidr("2001:db8::5", "2001:db8::/32") and not in_cidr("2001:db9::5", "2001:db8::/32")
    assert in_cidr("192.0.2.7", "192.0.2.7")
    assert special_kind("127.0.0.1") == "loopback"
    assert special_kind("172.20.1.1") == "private"
    assert special_kind("100.70.0.1") == "CGNAT"
    assert special_kind("fe80::1") == "link-local"
    assert special_kind("fd00::1") == "private"
    assert special_kind("203.0.113.7") == ""
    assert net_key("203.0.113.7") == "203.0.113.0/24"
    assert net_key("2001:db8:1:2:3:4:5:6") == "2001:db8:1:2::/64"
    assert ip_family("::1") == 6 and ip_family("x") == 0
    assert valid_cidr("10.0.0.0/8") and not valid_cidr("10.0.0.0/33") and not valid_cidr("host")
