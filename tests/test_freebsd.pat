"""FreeBSD and OPNsense: the probes' parsers on outputs of an OPNsense
26.7 machine, the base system's versions, VuXML's ranges as index rows,
and their matching in pkg's order."""

from vigipat.probe.freebsd import (
    parse_pkg_query,
    parse_sockstat,
    parse_ifconfig,
    parse_boottime,
    base_version,
    mask_bits,
)
from vigipat.vuxml import vuxml_rows, range_events
from vigipat.osv import range_verdict
from vigipat.matcher import ecosystem_of
from std.json import json_loads

SOCKSTAT = "USER    COMMAND    PID   FD  PROTO  LOCAL ADDRESS                        FOREIGN ADDRESS\nroot    sshd       89144  6 tcp6  *:22                                 *:*\nroot    sshd       89144  7 tcp4  *:22                                 *:*\nroot    ntpd       54277 22 udp4  192.168.1.1:123                      *:*\nroot    ntpd       54277 23 udp6  [fe80::5054:ff:fe12:3456%vtnet0]:123 *:*\nroot    ntpd       54277 29 udp4  127.0.0.1:123                        *:*\nunbound unbound    11551  5 udp6  *:53                                 *:*\nunbound unbound    11551  9 udp6  *:53                                 *:*\nroot    syslogd    1234   4 udp4  *:514                                *:*\n"

IFCONFIG = "vtnet0: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500\n\tdescription: LAN (lan)\n\tether 52:54:00:12:34:56\n\tinet 192.168.1.1 netmask 0xffffff00 broadcast 192.168.1.255\n\tinet6 fe80::5054:ff:fe12:3456%vtnet0 prefixlen 64 scopeid 0x1\n\tstatus: active\nvtnet2: flags=8802<BROADCAST,SIMPLEX,MULTICAST> metric 0 mtu 1500\n\tether 52:54:00:12:34:58\n\tstatus: no carrier\nlo0: flags=1008049<UP,LOOPBACK,RUNNING,MULTICAST,LOWER_UP> metric 0 mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\n\tinet6 ::1 prefixlen 128\n"

VUXML = "<vuxml>\n  <vuln vid=\"aaaa-1\">\n    <topic>nginx -- two flaws &amp; more</topic>\n    <affects>\n      <package>\n\t<name>nginx</name>\n\t<name>nginx-devel</name>\n\t<range><ge>1.25.0</ge><lt>1.26.3_1</lt></range>\n\t<range>\n\t  <lt>1.24.0_2,1</lt>\n\t</range>\n      </package>\n    </affects>\n    <description><body xmlns=\"http://www.w3.org/1999/xhtml\"><p>a <name>decoy</name></p></body></description>\n    <references>\n      <cvename>CVE-2026-1</cvename>\n      <cvename>CVE-2026-2</cvename>\n      <url>https://example.org/</url>\n    </references>\n  </vuln>\n  <vuln vid=\"bbbb-2\">\n    <topic>FreeBSD -- kernel flaw</topic>\n    <affects>\n      <package>\n\t<name>FreeBSD-kernel</name>\n\t<range><ge>15.1</ge><lt>15.1_8</lt></range>\n\t<range><gt>14.0</gt><le>14.2_3</le></range>\n      </package>\n    </affects>\n    <references><url>https://example.org/</url></references>\n  </vuln>\n</vuxml>\n"

def test_packages_and_versions():
    """`pkg query`'s lines, the base system's versions, the uptime, the
    release VuXML is matched in."""
    ps = parse_pkg_query(
        "brotli\t1.2.0,1\tFreeBSD:15:amd64\tarchivers/brotli\nbeep\t1.0_2\tFreeBSD:15:amd64\taudio/beep\n",
    )
    assert len(ps) == 2
    assert ps[0].name == "beep"
    assert ps[1].version == "1.2.0,1"
    assert ps[1].arch == "amd64"
    assert ps[1].source == "archivers/brotli"
    assert base_version("15.1-RELEASE-p1") == "15.1_1"
    assert base_version("14.2-RELEASE") == "14.2"
    assert base_version("15.0-STABLE") == "15.0"
    assert base_version("") == ""
    assert (
        parse_boottime("{ sec = 1797678349, usec = 232915 } Sat Dec 19 11:05:49 2026", 1797678449)
        == Some(100)
    )
    assert parse_boottime("junk", 0) == None

def test_ecosystem() throws ValueError:
    """FreeBSD and OPNsense are matched against VuXML's list.

    throws ValueError: an identity the test writes is not JSON.
    """
    assert (
        ecosystem_of(json_loads("{\"os_id\": \"opnsense\", \"os_version\": \"26.7\"}"), "")
        == "FreeBSD"
    )
    assert (
        ecosystem_of(json_loads("{\"os_id\": \"freebsd\", \"os_version\": \"15.1\"}"), "")
        == "FreeBSD"
    )

def test_sockstat():
    """A protocol and address bound by several descriptors is one socket;
    `*` is the family's every address; an IPv6 link-local address keeps
    its interface."""
    ss = parse_sockstat(SOCKSTAT)
    assert len(ss) == 7
    assert ss[0].proto == "tcp"
    assert ss[0].address == "::"
    assert ss[0].port == 22
    assert ss[0].scope() == "any"
    assert ss[0].procs[0].name == "sshd"
    assert ss[0].procs[0].pid == 89144
    assert ss[1].address == "0.0.0.0"
    assert ss[2].scope() == "address"
    assert ss[3].address == "fe80::5054:ff:fe12:3456"
    assert ss[3].interface == "vtnet0"
    assert ss[4].scope() == "loopback"
    assert ss[5].proto == "udp" and ss[5].port == 53 and len(ss[5].procs) == 1
    assert ss[6].port == 514

def test_ifconfig():
    """Interfaces, their state, link address and addresses with their
    prefix lengths and scopes."""
    ifs = parse_ifconfig(IFCONFIG)
    assert len(ifs) == 3
    assert ifs[0].name == "vtnet0"
    assert ifs[0].state == "UP"
    assert ifs[0].mac == "52:54:00:12:34:56"
    assert ifs[0].addrs[0].address == "192.168.1.1"
    assert ifs[0].addrs[0].prefixlen == 24
    assert ifs[0].addrs[0].scope == "global"
    assert ifs[0].addrs[1].address == "fe80::5054:ff:fe12:3456"
    assert ifs[0].addrs[1].scope == "link"
    assert ifs[1].state == "DOWN"
    assert ifs[2].addrs[0].scope == "host"
    assert ifs[2].addrs[1].prefixlen == 128
    assert mask_bits("0xff000000") == 8

def test_vuxml_rows():
    """One row per name, range and CVE, the vid when there is no CVE; the
    topic unescaped; tags in the description are not read as names."""
    rows, vulns = vuxml_rows(VUXML)
    assert len(rows) == 2 * 2 * 2 + 2
    assert rows[0].ecosystem == "FreeBSD"
    assert rows[0].package == "nginx"
    assert rows[0].vuln == "CVE-2026-1"
    assert rows[0].advisory == "aaaa-1"
    assert rows[0].events == "introduced=1.25.0 fixed=1.26.3_1"
    var decoys = 0
    var kernel: list[str] = []
    for r in rows:
        if r.package == "decoy":
            decoys += 1
        if r.package == "FreeBSD-kernel":
            kernel.append(r.vuln + " " + r.events)
    assert decoys == 0
    assert (
        kernel
        == ["bbbb-2 introduced=15.1 fixed=15.1_8", "bbbb-2 introduced_after=14.0 last_affected=14.2_3"]
    )
    assert len(vulns) == 3
    assert vulns[0].title == "nginx -- two flaws & more"
    assert range_events("<eq>2.0</eq>") == "introduced=2.0 last_affected=2.0"
    assert range_events("<ge>3.0</ge>") == "introduced=3.0"
    assert range_events("") == ""

def test_vuxml_matching():
    """The ranges in pkg's order: the fix is the first version out, an
    epoch outranks the version, `<gt>` leaves its bound out."""
    a = range_verdict("pkg", "1.26.3", "introduced=1.25.0 fixed=1.26.3_1")
    assert a.affected and a.fixed == "1.26.3_1"
    assert not range_verdict("pkg", "1.26.3_1", "introduced=1.25.0 fixed=1.26.3_1").affected
    assert not range_verdict("pkg", "1.24.9", "introduced=1.25.0 fixed=1.26.3_1").affected
    assert range_verdict("pkg", "1.24.0_1,1", "introduced=0 fixed=1.24.0_2,1").affected
    assert not range_verdict("pkg", "1.26.0,1", "introduced=0 fixed=1.24.0_2,1").affected
    assert range_verdict("pkg", "1.26.0", "introduced=0 fixed=1.24.0_2,1").affected
    assert not range_verdict("pkg", "14.0", "introduced_after=14.0 last_affected=14.2_3").affected
    assert range_verdict("pkg", "14.2_3", "introduced_after=14.0 last_affected=14.2_3").affected
    assert not range_verdict("pkg", "14.2_4", "introduced_after=14.0 last_affected=14.2_3").affected
    assert range_verdict("pkg", "15.1_1", "introduced=15.1 fixed=15.1_8").affected

def test_vuxml_titles():
    """A CVE named by several entries takes the topic of the one with
    the fewest CVEs."""
    doc = "<vuln vid=\"big\"><topic>qt6-webengine -- multiple vulnerabilities</topic>\n<affects><package><name>qt6-webengine</name><range><lt>6.1</lt></range></package></affects>\n<references><cvename>CVE-1</cvename><cvename>CVE-2</cvename><cvename>CVE-3</cvename></references></vuln>\n<vuln vid=\"own\"><topic>brotli -- decompression flaw</topic>\n<affects><package><name>brotli</name><range><lt>1.2.1,1</lt></range></package></affects>\n<references><cvename>CVE-2</cvename></references></vuln>"
    _rows, vulns = vuxml_rows(doc)
    assert len(vulns) == 3
    assert vulns[0].title.starts_with("qt6")
    assert vulns[1].id == "CVE-2"
    assert vulns[1].title == "brotli -- decompression flaw"
