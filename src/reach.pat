"""Where a listening port is reachable from, derived from the host
firewall the collector recorded (`network.firewall`) and the machine's
addresses (`network.interfaces`).

- The firewall's input is **closed by default** when a chain hooked on
  input has the policy `drop` or `reject`, or the ruleset is
  firewalld's (its chains end in a reject); otherwise every port is
  open.
- A port is **open to any source** when the firewall is open, or when a
  rule accepts its protocol and port without a source or an interface.
  On a machine with a public address it is then reachable from the
  internet.
- It is **restricted** when the rules that accept it name sources (or
  an input interface) only.
- It is **filtered** when no rule accepts it by its port: what reaches
  it comes through the rules that accept whole sources (the VPN), which
  the collector does not list.

A ruleset that could not be read gives no answer: the configuration's
reach applies.
"""

from std.json import Json, JsonNull
from osv import jstr, jlist, jobj

@clone
class PortRule:
    """A rule accepting traffic to destination ports.

    family: `ip`, `ip6` or `inet`.
    proto: `tcp`, `udp` or "" for both.
    ports: `22`, `80,443`, `6000-6010`.
    source: the source addresses it is limited to, "" for any.
    iface: the input interface it is limited to, "" for any.
    """
    family: str
    proto: str
    ports: str
    source: str
    iface: str

@clone
class Firewall:
    """A machine's host firewall, as the reach derivation reads it.

    readable: whether the ruleset was read.
    source: `nftables`, `iptables` or "".
    closed: whether its input is closed by default.
    rules: the rules accepting destination ports.
    public: the machine's public addresses.
    """
    readable: bool
    source: str
    closed: bool
    rules: list[PortRule]
    public: list[str]

@clone
class Reach:
    """A port's derived reach.

    reach: `internet`, `restricted`, `filtered`, `vpn` (open to any
        source on a machine without a public address) or `unknown`.
    why: the reason in words.
    """
    reach: str
    why: str

def octets(a: str) -> list[int]:
    """The four numbers of an IPv4 address.

    a: the address.
    returns: them, [] when it is not one.
    """
    parts = a.split(".")
    if len(parts) != 4:
        return []
    var out: list[int] = []
    for p in parts:
        match p.parse_int():
            case Some(n):
                if n < 0 or n > 255:
                    return []
                out.append(n)
            case None:
                return []
    return out

def is_public(a: str) -> bool:
    """Whether an address is reachable from the internet in principle:
    not private (RFC 1918, CGNAT, ULA), loopback, link-local or
    documentation.

    a: the address, IPv4 or IPv6.
    returns: true when public.
    """
    o = octets(a)
    if len(o) == 4:
        if o[0] == 10 or o[0] == 127 or o[0] == 0:
            return false
        if o[0] == 172 and o[1] >= 16 and o[1] < 32:
            return false
        if o[0] == 192 and o[1] == 168:
            return false
        if o[0] == 169 and o[1] == 254:
            return false
        if o[0] == 100 and o[1] >= 64 and o[1] < 128:
            return false
        return o[0] < 224
    if not a.contains(":"):
        return false
    l = a.lower()
    if (
        l == "::1"
        or l == "::"
        or l.starts_with("fe80")
        or l.starts_with("fc")
        or l.starts_with("fd")
    ):
        return false
    # global unicast is 2000::/3
    return l.starts_with("2") or l.starts_with("3")

def firewall_of(profile: Json) -> Firewall:
    """A profile's firewall and public addresses.

    profile: the profile.
    returns: the firewall.
    """
    net = jobj(profile, "network")
    fw = jobj(net, "firewall")
    readable = jobj(fw, "readable").as_bool().unwrap_or(false)
    var closed = false
    for t in jobj(fw, "tables").as_list().unwrap_or([]):
        if t.as_str().unwrap_or("").ends_with(" firewalld"):
            closed = true
    for c in jlist(fw, "chains"):
        p = jstr(c, "policy")
        if jstr(c, "hook") == "input" and (p == "drop" or p == "reject"):
            closed = true
    var rules: list[PortRule] = []
    for r in jlist(fw, "port_accepts"):
        rules.append(
            PortRule(
                jstr(r, "family"),
                jstr(r, "proto"),
                jstr(r, "ports"),
                jstr(r, "source"),
                jstr(r, "iface"),
            ),
        )
    var public: list[str] = []
    for i in jlist(net, "interfaces"):
        for a in jlist(i, "addresses"):
            addr = jstr(a, "address")
            if is_public(addr) and not (addr in public):
                public.append(addr)
    return Firewall(readable, jstr(fw, "source"), closed, rules, public)

def port_in(ports: str, port: int) -> bool:
    """Whether a rule's ports hold a port.

    ports: `22`, `80,443`, `6000-6010`, `6000:6010`.
    port: the port.
    returns: true when they do.
    """
    for part in ports.split(","):
        p = part.trim()
        var dash = p.find("-")
        if dash < 0:
            dash = p.find(":")
        if dash > 0:
            lo = p.byte_slice(0, dash).parse_int().unwrap_or(-1)
            hi = p.byte_slice(dash + 1, p.byte_len()).parse_int().unwrap_or(-1)
            if port >= lo and port <= hi:
                return true
        elif p.parse_int().unwrap_or(-1) == port:
            return true
    return false

def family_fits(rule: str, address: str) -> bool:
    """Whether a rule's family covers a socket's address.

    rule: `ip`, `ip6`, `inet` or "".
    address: the socket's local address (`0.0.0.0`, `::`, `*`, ...).
    returns: true when it does: a socket on `::` or `*` takes both.
    """
    if rule == "inet" or rule == "" or address == "*" or address == "::":
        return true
    v6 = address.contains(":")
    return v6 if rule == "ip6" else not v6

def port_reach(fw: Firewall, proto: str, address: str, port: int) -> Reach:
    """Where a socket listening beyond the loopback is reachable from,
    by the host firewall.

    fw: the machine's firewall.
    proto: `tcp` or `udp`.
    address: the socket's local address.
    port: its port.
    returns: the reach and the reason.
    """
    if not fw.readable:
        return Reach("unknown", "host firewall not read")
    var any = not fw.closed
    var sources: list[str] = []
    for r in fw.rules:
        if (
            (r.proto == "" or r.proto == proto)
            and family_fits(r.family, address)
            and port_in(r.ports, port)
        ):
            if r.source == "" and r.iface == "":
                any = true
            elif r.source != "":
                if not (r.source in sources):
                    sources.append(r.source)
            elif not (("iface " + r.iface) in sources):
                sources.append("iface " + r.iface)
    var public: list[str] = []
    specific = address != "*" and address != "::" and address != "0.0.0.0"
    for a in fw.public:
        v6 = a.contains(":")
        fits = (a == address if specific else (address == "0.0.0.0" and not v6) or address != "0.0.0.0")
        if fits:
            public.append(a)
    if any:
        how = "no input policy" if not fw.closed else f"port {port} open to any source"
        if len(public) > 0:
            return Reach("internet", f"host firewall: {how}, public address {public[0]}")
        return Reach("vpn", f"host firewall: {how}, no public address")
    if len(sources) > 0:
        return Reach("restricted", f"host firewall: port {port} from {", ".join(sources)} only")
    return Reach("filtered", f"host firewall: port {port} not opened")
