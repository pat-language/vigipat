"""The network probe: the listening sockets with the process behind
each, and the interfaces with their addresses. The firewall is
firewall.pat's."""

from std.json import Json, JsonNull, JsonBool, JsonStr, JsonInt, JsonArray, JsonObject, json_loads
from text import lines_of, words, after, before, rfind, hex_value
from jx import jopt, jstrs
from ctx import Ctx
from probe.firewall import collect_firewall

@clone
class Proc:
    """A process holding a socket.

    name: its command name.
    pid: its process id.
    """
    name: str
    pid: int

@clone
class Socket:
    """A listening socket (TCP in LISTEN, UDP bound).

    proto: `tcp` or `udp`.
    address: the local address: `0.0.0.0`, `::`, `*` (every address of
        both families), or one address.
    port: the local port.
    interface: the device it is bound to (`127.0.0.53%lo`), "" for none.
    procs: the processes holding it, empty when not visible.
    """
    proto: str
    address: str
    port: int
    interface: str
    procs: list[Proc]

    def scope(self) -> str:
        """How far the socket's address reaches.

        returns: `any` (every address), `loopback`, or `address` (one
            address of the machine).
        """
        a = self.address
        if a == "*" or a == "0.0.0.0" or a == "::":
            return "any"
        if a.starts_with("127.") or a == "::1" or a.starts_with("::ffff:127."):
            return "loopback"
        return "address"

    def to_json(self) -> Json:
        """The socket as JSON.

        returns: an object with proto, address, port, scope, interface
            and processes.
        """
        var o: dict[str, Json] = {}
        o["proto"] = JsonStr(self.proto)
        o["address"] = JsonStr(self.address)
        o["port"] = JsonInt(self.port)
        o["scope"] = JsonStr(self.scope())
        o["interface"] = jopt(self.interface)
        o["processes"] = JsonArray(
            [JsonObject({"name": JsonStr(p.name), "pid": JsonInt(p.pid)}) for p in self.procs],
        )
        return JsonObject(move o)

def split_endpoint(s: str) -> (str, str, int):
    """An `ss` endpoint's address, interface and port (`0.0.0.0:22`,
    `[::]:22`, `*:5355`, `127.0.0.53%lo:53`, `[fe80::1]%eth0:546`).

    s: the endpoint.
    returns: the address, the interface ("" for none), the port (-1
        for `*` or a bad text).
    """
    i = rfind(s, ":")
    if i < 0:
        return (s, "", -1)
    host = s.byte_slice(0, i)
    port = s.byte_slice(i + 1, s.byte_len()).parse_int().unwrap_or(-1)
    var addr = host
    var iface = ""
    if addr.contains("%"):
        iface = after(addr, "%")
        addr = before(addr, "%")
    if addr.starts_with("[") and addr.ends_with("]"):
        addr = addr[1:-1]
    return (addr, iface, port)

def parse_ss_users(s: str) -> list[Proc]:
    """The processes of `ss -p`'s column
    (`users:(("sshd",pid=1012,fd=3),("sshd",pid=990,fd=3))`).

    s: the column.
    returns: the processes, each pid once.
    """
    var out: list[Proc] = []
    var rest = after(s, "users:(")
    while rest.contains("(\""):
        rest = after(rest, "(\"")
        name = before(rest, "\"")
        rest = after(rest, "\"")
        item = before(rest, ")")
        var pid = -1
        for part in item.split(","):
            if part.starts_with("pid="):
                pid = part[4:].parse_int().unwrap_or(-1)
        var dup = false
        for p in out:
            if p.pid == pid:
                dup = true
        if not dup:
            out.append(Proc(name, pid))
    return out

def parse_ss(text: str) -> list[Socket]:
    """Read `ss -tulpnH`: `Netid State Recv-Q Send-Q Local Peer
    [Process]`, without a header.

    text: the output.
    returns: the sockets, in ss's order.
    """
    var out: list[Socket] = []
    for line in lines_of(text):
        w = words(line)
        if len(w) < 6:
            continue
        proto = w[0]
        if proto != "tcp" and proto != "udp":
            continue
        addr, iface, port = split_endpoint(w[4])
        var procs: list[Proc] = []
        if line.contains("users:("):
            procs = parse_ss_users(line)
        out.append(Socket(proto, addr, port, iface, move procs))
    return out

def hex_ipv4(h: str) -> str:
    """An IPv4 address from /proc/net's hex (the 32-bit word in the
    host's order, little-endian on x86: `0100007F` is 127.0.0.1).

    h: eight hex digits.
    returns: the dotted address.
    """
    var parts: list[str] = []
    var i = 6
    while i >= 0:
        parts.append(str(hex_value(h[i:i + 2]).unwrap_or(0)))
        i -= 2
    return ".".join(parts)

def hex_ipv6(h: str) -> str:
    """An IPv6 address from /proc/net's hex (four 32-bit words, each
    little-endian), compressed as RFC 5952 writes it.

    h: 32 hex digits.
    returns: the address (`::`, `::1`, `fe80::1`).
    """
    var bytes: list[int] = []
    for w in range(4):
        word = h[w * 8:w * 8 + 8]
        var i = 6
        while i >= 0:
            bytes.append(hex_value(word[i:i + 2]).unwrap_or(0))
            i -= 2
    var groups: list[int] = []
    for g in range(8):
        groups.append(bytes[2 * g] * 256 + bytes[2 * g + 1])
    if (
        groups[0] == 0
        and groups[1] == 0
        and groups[2] == 0
        and groups[3] == 0
        and groups[4] == 0
        and groups[5] == 65535
    ):
        return f"::ffff:{bytes[12]}.{bytes[13]}.{bytes[14]}.{bytes[15]}"
    # the longest run of zero groups, at least two, becomes ::
    var best = -1
    var best_len = 0
    var g = 0
    while g < 8:
        if groups[g] == 0:
            var e = g
            while e < 8 and groups[e] == 0:
                e += 1
            if e - g > best_len and e - g >= 2:
                best = g
                best_len = e - g
            g = e
        else:
            g += 1
    var parts: list[str] = []
    var k = 0
    while k < 8:
        if k == best:
            parts.append("")
            if k == 0:
                parts.append("")
            k += best_len
            if k == 8:
                parts.append("")
        else:
            parts.append(f"{groups[k]:x}")
            k += 1
    return ":".join(parts)

class RawSocket:
    """A socket of /proc/net, before its processes are known.

    sock: the socket.
    inode: its inode, which /proc/<pid>/fd links name.
    uid: the user that owns it.
    """
    sock: Socket
    inode: str
    uid: int

def parse_proc_net(text: str, proto: str, v6: bool) -> list[RawSocket]:
    """Read /proc/net/{tcp,tcp6,udp,udp6}: the TCP sockets in LISTEN
    (state 0A) and the UDP sockets bound and unconnected (state 07, no
    remote port).

    text: the file's text.
    proto: `tcp` or `udp`.
    v6: whether it is a tcp6 or udp6 file.
    returns: the listening sockets.
    """
    var out: list[RawSocket] = []
    for line in lines_of(text):
        w = words(line)
        if len(w) < 10 or w[0] == "sl":
            continue
        local = w[1]
        remote = w[2]
        st = w[3]
        if proto == "tcp" and st != "0A":
            continue
        if proto == "udp" and (st != "07" or not remote.ends_with(":0000")):
            continue
        h = before(local, ":")
        port = hex_value(after(local, ":")).unwrap_or(-1)
        addr = hex_ipv6(h) if v6 else hex_ipv4(h)
        uid = w[7].parse_int().unwrap_or(-1)
        out.append(RawSocket(Socket(proto, addr, port, "", []), w[9], uid))
    return out

def fd_links(proc: str) -> dict[str, list[int]]:
    """The processes holding each socket inode, from the links of
    `<proc>/<pid>/fd` (`/proc/1012/fd/3` -> `socket:[21633]`). A process
    whose descriptors cannot be read (another user's, without root), or
    that ends meanwhile, is passed over.

    proc: the /proc directory.
    returns: the pids holding each socket inode.
    """
    var out: dict[str, list[int]] = {}
    for name in list_dir(proc).unwrap_or([]):
        pid = name.parse_int().unwrap_or(-1)
        if pid < 0:
            continue
        dir = f"{proc}/{name}/fd"
        for fd in list_dir(dir).unwrap_or([]):
            match readlink(dir + "/" + fd):
                case Ok(t):
                    if not t.starts_with("socket:["):
                        continue
                    inode = before(after(t, "["), "]")
                    if inode not in out:
                        out[inode] = []
                    if pid not in out[inode]:
                        out[inode].append(pid)
                case Err(_e):
                    pass
    return out

@clone
class Address:
    """An address of an interface.

    family: `inet` or `inet6`.
    address: the address.
    prefixlen: its prefix length.
    scope: `global`, `link`, `host`.
    """
    family: str
    address: str
    prefixlen: int
    scope: str

@clone
class Interface:
    """A network interface.

    name: its name.
    state: its operational state (`UP`, `DOWN`, `UNKNOWN`).
    mac: its link address, "" when it has none.
    addrs: its addresses.
    """
    name: str
    state: str
    mac: str
    addrs: list[Address]

    def to_json(self) -> Json:
        """The interface as JSON.

        returns: an object with name, state, mac and addresses.
        """
        var o: dict[str, Json] = {}
        o["name"] = JsonStr(self.name)
        o["state"] = JsonStr(self.state)
        o["mac"] = jopt(self.mac)
        o["addresses"] = JsonArray(
            [JsonObject({"family": JsonStr(a.family), "address": JsonStr(a.address), "prefixlen": JsonInt(a.prefixlen), "scope": JsonStr(a.scope)}) for a in self.addrs],
        )
        return JsonObject(move o)

def parse_ip_json(text: str) -> list[Interface] throws ValueError:
    """Read `ip -j addr`: an array of interfaces, each with its
    `addr_info`.

    text: the output.
    returns: the interfaces.
    throws ValueError: the text is not JSON.
    """
    doc = json_loads(text)
    var out: list[Interface] = []
    for it in doc.as_list().unwrap_or([]):
        var addrs: list[Address] = []
        for a in it.get("addr_info").and_then(lambda v: v.as_list()).unwrap_or([]):
            addrs.append(
                Address(
                    a.get("family").and_then(lambda v: v.as_str()).unwrap_or(""),
                    a.get("local").and_then(lambda v: v.as_str()).unwrap_or(""),
                    a.get("prefixlen").and_then(lambda v: v.as_int()).unwrap_or(0),
                    a.get("scope").and_then(lambda v: v.as_str()).unwrap_or(""),
                ),
            )
        out.append(
            Interface(
                it.get("ifname").and_then(lambda v: v.as_str()).unwrap_or(""),
                it.get("operstate").and_then(lambda v: v.as_str()).unwrap_or(""),
                it.get("address").and_then(lambda v: v.as_str()).unwrap_or(""),
                move addrs,
            ),
        )
    return out

def parse_ip_oneline(text: str) -> list[Interface]:
    """Read `ip -o addr` (one address a line: `2: eth0    inet
    10.0.0.5/24 brd 10.0.0.255 scope global eth0\\ ...`), for an `ip`
    without JSON output. The state and link address are not in it.

    text: the output.
    returns: the interfaces, in order of first appearance.
    """
    var out: list[Interface] = []
    for line in lines_of(text):
        w = words(line)
        if len(w) < 4:
            continue
        name = before(w[1], "@")
        fam = w[2]
        if fam != "inet" and fam != "inet6":
            continue
        addr = before(w[3], "/")
        plen = after(w[3], "/").parse_int().unwrap_or(0)
        var scope = ""
        for i, x in enumerate(w):
            if x == "scope" and i + 1 < len(w):
                scope = w[i + 1]
        var idx = -1
        for i, itf in enumerate(out):
            if itf.name == name:
                idx = i
        if idx < 0:
            out.append(Interface(name, "", "", []))
            idx = len(out) - 1
        out[idx].addrs.append(Address(fam, addr, plen, scope))
    return out

def proc_name(pid: int) -> str:
    """A process's command name, from /proc/<pid>/comm.

    pid: the process.
    returns: the name, "" when it cannot be read.
    """
    match read_file(f"/proc/{pid}/comm"):
        case Ok(t):
            return t.trim()
        case Err(_):
            return ""

def sockets_from_proc(ctx: var Ctx) -> list[Socket]:
    """The listening sockets from /proc/net, their processes from the
    /proc/<pid>/fd links (those of other users are seen by root only).

    ctx: the collection's context.
    returns: the sockets.
    """
    var raws: list[RawSocket] = []
    for name, proto, v6 in [
        ("tcp", "tcp", false),
        ("tcp6", "tcp", true),
        ("udp", "udp", false),
        ("udp6", "udp", true),
    ]:
        match ctx.read("network", "/proc/net/" + name, missing_ok = true):
            case Some(t):
                raws.extend(parse_proc_net(t, proto, v6))
            case None:
                pass
    if len(raws) == 0:
        return []
    links = fd_links("/proc")
    var out: list[Socket] = []
    for r in raws:
        var s = r.sock.clone()
        for pid in links.get(r.inode).unwrap_or([]):
            s.procs.append(Proc(proc_name(pid), pid))
        out.append(move s)
    return out

def collect_network(ctx: var Ctx) -> Json:
    """Collect the listening sockets, the interfaces and the firewall.

    ctx: the collection's context.
    returns: the network section.
    """
    var source = "ss"
    var socks: list[Socket] = []
    var got = false
    if ctx.which("ss").is_some():
        match ctx.run("network", ["ss", "-tulpnH"]):
            case Some(t):
                socks = parse_ss(t)
                got = true
            case None:
                pass
    if not got:
        source = "proc"
        socks = sockets_from_proc(ctx)
    var ifaces: list[Interface] = []
    match ctx.run("network", ["ip", "-j", "addr"], record = false):
        case Some(t):
            try:
                ifaces = parse_ip_json(t)
            except ValueError as e:
                ctx.fail("network", "ip -j addr", e.message())
        case None:
            match ctx.run("network", ["ip", "-o", "addr"]):
                case Some(t2):
                    ifaces = parse_ip_oneline(t2)
                case None:
                    pass
    var o: dict[str, Json] = {}
    o["listening_source"] = JsonStr(source)
    o["listening"] = JsonArray([s.to_json() for s in socks])
    o["interfaces"] = JsonArray([i.to_json() for i in ifaces])
    o["firewall"] = collect_firewall(ctx)
    return JsonObject(move o)
