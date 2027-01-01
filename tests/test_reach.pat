"""Each listening port's reach, from the host firewall and the
addresses: open to any source with a public address, restricted to
listed sources, filtered, an open firewall, an unread one, and the
configuration's override."""

from std.json import Json, JsonNull, json_loads
from vigipat.reach import firewall_of, port_reach, is_public, port_in
from vigipat.exposure import exposure_of, listener_reach
from vigipat.config import Machine, parse_socket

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

# ufw: input dropped by default, 22 and 80,443 open, 10050 from one
# address; a public and a docker address
UFW = "{\"network\": {\"interfaces\": [{\"name\": \"eno1\", \"addresses\": [{\"address\": \"192.0.2.10\"}, {\"address\": \"fe80::1\"}]}, {\"name\": \"docker0\", \"addresses\": [{\"address\": \"172.17.0.1\"}]}], \"firewall\": {\"source\": \"nftables\", \"readable\": true, \"tables\": [\"ip filter\"], \"chains\": [{\"family\": \"ip\", \"table\": \"filter\", \"name\": \"INPUT\", \"hook\": \"input\", \"policy\": \"drop\", \"rules\": 6}], \"port_accepts\": [{\"family\": \"ip\", \"proto\": \"tcp\", \"ports\": \"22\", \"source\": null, \"iface\": null}, {\"family\": \"ip\", \"proto\": \"tcp\", \"ports\": \"80,443\", \"source\": null, \"iface\": null}, {\"family\": \"ip\", \"proto\": \"tcp\", \"ports\": \"10050\", \"source\": \"192.0.2.30/32\", \"iface\": null}, {\"family\": \"ip\", \"proto\": \"udp\", \"ports\": \"60000-61000\", \"source\": null, \"iface\": null}]}, \"listening\": [{\"proto\": \"tcp\", \"address\": \"0.0.0.0\", \"port\": 22, \"scope\": \"any\", \"processes\": [{\"name\": \"sshd\"}]}, {\"proto\": \"tcp\", \"address\": \"0.0.0.0\", \"port\": 3306, \"scope\": \"any\", \"processes\": [{\"name\": \"mysqld\"}]}, {\"proto\": \"tcp\", \"address\": \"127.0.0.1\", \"port\": 5432, \"scope\": \"loopback\", \"processes\": [{\"name\": \"postgres\"}]}]}}"

def test_ufw_reach():
    """Open, restricted and filtered ports behind ufw."""
    fw = firewall_of(parse(UFW))
    assert fw.readable and fw.closed
    assert fw.public == ["192.0.2.10"]
    r = port_reach(fw, "tcp", "0.0.0.0", 22)
    assert r.reach == "internet"
    assert r.why == "host firewall: port 22 open to any source, public address 192.0.2.10"
    assert port_reach(fw, "tcp", "*", 443).reach == "internet"
    z = port_reach(fw, "tcp", "*", 10050)
    assert z.reach == "restricted"
    assert z.why == "host firewall: port 10050 from 192.0.2.30/32 only"
    assert port_reach(fw, "tcp", "0.0.0.0", 3306).reach == "filtered"
    assert port_reach(fw, "udp", "0.0.0.0", 60500).reach == "internet"
    # an IPv4 rule does not open an IPv6-only socket
    assert port_reach(fw, "tcp", "fe80::1", 22).reach == "filtered"
    # bound to the docker address only: no public address behind it
    assert port_reach(fw, "tcp", "172.17.0.1", 80).reach == "vpn"

def test_open_and_unread():
    """No input policy: every port open; an unread ruleset: unknown;
    firewalld's table: closed by default."""
    open = firewall_of(
        parse(
            "{\"network\": {\"interfaces\": [{\"addresses\": [{\"address\": \"2001:db8:1::1\"}, {\"address\": \"192.168.1.50\"}]}], \"firewall\": {\"readable\": true, \"tables\": [], \"chains\": [], \"port_accepts\": []}}}",
        ),
    )
    assert not open.closed
    assert port_reach(open, "tcp", "::", 22).reach == "internet"
    # IPv4 only, behind a home router's NAT
    assert port_reach(open, "tcp", "0.0.0.0", 22).reach == "vpn"
    unread = firewall_of(parse("{\"network\": {\"firewall\": {\"readable\": false}}}"))
    assert port_reach(unread, "tcp", "0.0.0.0", 22).reach == "unknown"
    fd = firewall_of(
        parse(
            "{\"network\": {\"firewall\": {\"readable\": true, \"tables\": [\"inet firewalld\"], \"chains\": [{\"hook\": \"input\", \"policy\": \"accept\"}], \"port_accepts\": []}}}",
        ),
    )
    assert fd.closed

def test_words():
    """Public addresses and port lists."""
    assert is_public("192.0.2.10")
    assert not is_public("10.200.0.1")
    assert not is_public("172.20.1.1")
    assert is_public("172.32.1.1")
    assert not is_public("100.64.0.1")
    assert is_public("2001:db8::5")
    assert not is_public("fd00::1")
    assert not is_public("fe80::1")
    assert port_in("80,443", 443)
    assert port_in("6000-6010", 6005)
    assert port_in("6000:6010", 6010)
    assert not port_in("6000-6010", 6011)

def test_exposure_reach():
    """The exposure's sockets carry their reach: derived from the
    firewall, or the configuration's when it declares one."""
    p = parse(UFW)
    x = exposure_of("app1", p, Machine())
    assert x.listeners[0].reach == "internet"
    assert x.listeners[1].reach == "filtered"
    assert x.listeners[2].reach == ""
    d = exposure_of("app1", p, Machine("vpn", [3306], ""))
    assert d.listeners[0].reach == "vpn"
    assert d.listeners[0].why == "declared in the configuration"
    assert d.listeners[1].reach == "internet"

def test_declared_sockets():
    """`internet_ports` takes `PROTO/PORT[@ADDRESS]`: a port on one
    protocol, on one listening address."""
    assert parse_socket("udp/80").unwrap() == ("udp", 80, "")
    assert parse_socket("tcp/443@192.0.2.20").unwrap() == ("tcp", 443, "192.0.2.20")
    assert parse_socket("443").is_none()
    assert parse_socket("sctp/443").is_none()
    assert parse_socket("tcp/70000").is_none()
    assert parse_socket("tcp/443@").is_none()
    fw = firewall_of(JsonNull)
    m = Machine("", [], "", ["udp/80", "tcp/443@192.0.2.20"])
    assert listener_reach(fw, m, "udp", "*", 80)[0] == "internet"
    assert listener_reach(fw, m, "tcp", "0.0.0.0", 80)[0] == "vpn"
    assert listener_reach(fw, m, "tcp", "192.0.2.20", 443)[0] == "internet"
    assert listener_reach(fw, m, "tcp", "0.0.0.0", 443)[0] == "vpn"
