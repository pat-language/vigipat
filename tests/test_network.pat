"""Tests of the network probe's parsers: ss, /proc/net with the fd
links, `ip -j addr` and `ip -o addr`."""

from vigipat.probe.network import (
    parse_ss,
    parse_proc_net,
    fd_links,
    parse_ip_json,
    parse_ip_oneline,
    split_endpoint,
    hex_ipv4,
    hex_ipv6,
)
from std.process import run_process
from vigipat.text import rfind
from std.crypto import random_bytes, hexlify

def data(name: str) -> str:
    """A sample file of tests/data.

    name: its path under tests/data.
    returns: its text.
    """
    return read_file("tests/data/" + name).unwrap()

def test_endpoints():
    """Every endpoint form ss prints."""
    a, i, p = split_endpoint("127.0.0.53%lo:53")
    assert a == "127.0.0.53" and i == "lo" and p == 53
    a2, i2, p2 = split_endpoint("[fe80::5054:ff:fe3a:1b2c]%enp1s0:546")
    assert a2 == "fe80::5054:ff:fe3a:1b2c" and i2 == "enp1s0" and p2 == 546
    a3, i3, p3 = split_endpoint("*:9100")
    assert a3 == "*" and i3 == "" and p3 == 9100
    a4, _, p4 = split_endpoint("[::]:22")
    assert a4 == "::" and p4 == 22

def test_ss():
    """ss on Ubuntu 24.04: twelve sockets, their processes and scopes."""
    ss = parse_ss(data("ubuntu2404/ss.txt"))
    assert len(ss) == 12
    assert ss[0].proto == "udp" and ss[0].address == "127.0.0.54" and ss[0].scope() == "loopback"
    wg = ss[3]
    assert wg.port == 51820 and wg.scope() == "any" and len(wg.procs) == 0
    ssh = ss[6]
    assert ssh.proto == "tcp" and ssh.port == 22 and ssh.scope() == "any"
    assert len(ssh.procs) == 2 and ssh.procs[0].name == "sshd" and ssh.procs[0].pid == 1021
    assert ssh.procs[1].name == "systemd" and ssh.procs[1].pid == 1
    nginx = ss[7]
    assert len(nginx.procs) == 3 and nginx.procs[2].pid == 1178
    assert ss[8].scope() == "loopback" and ss[8].port == 5432
    assert ss[10].address == "::1" and ss[10].scope() == "loopback"
    assert ss[11].address == "*" and ss[11].scope() == "any"
    assert ss[2].interface == "enp1s0" and ss[2].scope() == "address"

def test_hex_addresses():
    """/proc/net's addresses, little-endian words."""
    assert hex_ipv4("3500007F") == "127.0.0.53"
    assert hex_ipv4("0500000A") == "10.0.0.5"
    assert hex_ipv6("00000000000000000000000000000000") == "::"
    assert hex_ipv6("00000000000000000000000001000000") == "::1"
    assert hex_ipv6("000080FE00000000FF0054502C1B3AFE") == "fe80::5054:ff:fe3a:1b2c"
    assert hex_ipv6("0000000000000000FFFF00000100007F") == "::ffff:127.0.0.1"

def test_proc_net():
    """LISTEN TCP sockets and unconnected UDP ones; the rest left out."""
    tcp = parse_proc_net(data("proc-net-tcp.txt"), "tcp", false)
    assert len(tcp) == 3
    assert (
        tcp[0].sock.address == "127.0.0.53"
        and tcp[0].sock.port == 53
        and tcp[0].uid == 991
        and tcp[0].inode == "21633"
    )
    assert tcp[1].sock.address == "0.0.0.0" and tcp[1].sock.port == 22
    assert tcp[2].sock.port == 5432
    tcp6 = parse_proc_net(data("proc-net-tcp6.txt"), "tcp", true)
    assert (
        len(tcp6) == 3
        and tcp6[0].sock.address == "::"
        and tcp6[1].sock.address == "::1"
        and tcp6[1].sock.port == 631
    )
    udp = parse_proc_net(data("proc-net-udp.txt"), "udp", false)
    assert len(udp) == 2 and udp[0].sock.port == 53 and udp[1].sock.port == 52000

def test_fd_links() throws IoError:
    """The processes holding each socket inode, from a /proc made of
    links: the files and pipes are passed over, and so is what is not a
    process.

    throws IoError: a file or a process failed.
    """
    d = f"{getcwd()}/tmp/test-proc-{hexlify(random_bytes(6))}"
    makedirs(d + "/self")?
    for line in data("proc-fd-links.txt").split("\n"):
        if line == "":
            continue
        path, target = line.split(" ")[0], line.split(" ")[1]
        link = d + path.byte_slice(5, path.byte_len())
        makedirs(link.byte_slice(0, rfind(link, "/")))?
        assert run_process(["ln", "-s", target, link])?.status == 0
    links = fd_links(d)
    assert links["23001"] == [1, 1021]
    assert links["21633"] == [598]
    assert "99" not in links
    assert len(links) == 5
    remove_tree(d)?

def test_ip_json() throws ValueError:
    """`ip -j addr` on Ubuntu 24.04: four interfaces with their addresses.

    throws ValueError: the sample is not JSON.
    """
    ifs = parse_ip_json(data("ubuntu2404/ip-addr.json"))
    assert len(ifs) == 4
    assert ifs[1].name == "enp1s0" and ifs[1].state == "UP" and ifs[1].mac == "52:54:00:3a:1b:2c"
    assert (
        len(ifs[1].addrs) == 2
        and ifs[1].addrs[0].address == "10.0.0.5"
        and ifs[1].addrs[0].prefixlen == 24
    )
    assert ifs[1].addrs[1].scope == "link"
    assert ifs[2].name == "wg0" and ifs[2].mac == ""
    assert ifs[3].state == "DOWN"

def test_ip_oneline():
    """`ip -o addr`: addresses grouped by interface; a veth's `@ifN`
    dropped."""
    ifs = parse_ip_oneline(data("ip-addr-oneline.txt"))
    assert len(ifs) == 3
    assert (
        ifs[1].name == "eth0"
        and len(ifs[1].addrs) == 2
        and ifs[1].addrs[0].address == "192.0.2.10"
    )
    assert ifs[2].name == "veth1a2b"
