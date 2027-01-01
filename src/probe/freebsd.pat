"""The FreeBSD probes (OPNsense included): identity, packages, kernel and
network, in the same sections as Linux's (docs/profile.md); the ssh,
accounts and containers probes are shared.

- identity: `opnsense-version` on OPNsense (`os_id` `opnsense`,
  `os_like` `freebsd`), else `freebsd-version -u` (`os_id` `freebsd`);
  the uptime from `kern.boottime`; `/etc/hostid` as the machine id.
- packages: `pkg query`, manager `pkg`, the origin (`www/nginx`) as the
  source. On FreeBSD proper the base system is added as the packages
  VuXML names: `FreeBSD` (`freebsd-version -u`) and `FreeBSD-kernel`
  (the running kernel, `freebsd-version -r`), as `15.1_3` for
  `15.1-RELEASE-p3`. OPNsense ships its own base, versioned by its
  release: it is left out there, as `pkg audit` leaves it out.
- kernel: the running release, the installed one (`freebsd-version -k`);
  a reboot is pending when they differ.
- network: `sockstat -46lq` (wide with `-w` where it exists), `ifconfig
  -a`; pf's rules are not read (the machine's reach is declared in the
  server's configuration).
"""

from std.json import Json, JsonNull, JsonBool, JsonStr, JsonInt, JsonArray, JsonObject
from text import lines_of, words, after, before, rfind
from jx import jopt, jopt_int, jstrs, jstr_dict
from ctx import Ctx
from probe.identity import OsRelease
from probe.packages import Package
from probe.network import Socket, Proc, Interface, Address

def is_freebsd(ctx: Ctx) -> bool:
    """Whether the machine runs FreeBSD (OPNsense included).

    ctx: the collection's context.
    returns: true when `freebsd-version` is there.
    """
    return ctx.which("freebsd-version").is_some() or exists("/bin/freebsd-version")

def is_opnsense() -> bool:
    """Whether the machine is an OPNsense firewall.

    returns: true when OPNsense's version files are there.
    """
    return exists("/usr/local/opnsense/version/core")

def base_version(fv: str) -> str:
    """A FreeBSD release as VuXML versions the base system.

    fv: `15.1-RELEASE-p3`, `14.2-RELEASE`, `15.0-STABLE`.
    returns: `15.1_3`, `14.2`, `15.0`; "" for an empty text.
    """
    t = fv.trim()
    if t == "":
        return ""
    v = before(t, "-")
    i = t.find("-p")
    if i > 0:
        p = t.byte_slice(i + 2, t.byte_len())
        if p.parse_int().is_some():
            return v + "_" + p
    return v

def parse_boottime(text: str, now: int) -> Option[int]:
    """The seconds since boot, from `sysctl -n kern.boottime`.

    text: `{ sec = 1797678349, usec = 232915 } Sat Dec 19 11:05:49 2026`.
    now: the time now, seconds since the epoch.
    returns: the seconds, None when it does not parse.
    """
    i = text.find("sec = ")
    if i < 0:
        return None
    rest = text.byte_slice(i + 6, text.byte_len())
    match before(rest, ",").trim().parse_int():
        case Some(s):
            return Some(max(0, now - s))
        case None:
            return None

def parse_pkg_query(text: str) -> list[Package]:
    """Read `pkg query "%n\t%v\t%q\t%o"`.

    text: the output.
    returns: the packages, the ABI's architecture (`FreeBSD:15:amd64`
        gives `amd64`) and the origin as the source.
    """
    var out: list[Package] = []
    for line in lines_of(text):
        f = line.split("\t")
        if len(f) < 4 or f[0] == "":
            continue
        abi = f[2].split(":")
        arch = abi[len(abi) - 1]
        out.append(Package(f[0], f[1], arch, f[3], f[1]))
    return sorted(out, key = lambda p: p.name)

def parse_sockstat(text: str) -> list[Socket]:
    """Read `sockstat -46lq[w]`: `USER COMMAND PID FD PROTO LOCAL FOREIGN`.
    Every protocol and address bound by several descriptors or processes
    is one socket.

    text: the output.
    returns: the sockets, in the output's order.
    """
    var out: list[Socket] = []
    var at: dict[str, int] = {}
    for line in lines_of(text):
        w = words(line)
        if len(w) < 7:
            continue
        p = w[4]
        var proto = ""
        if p.starts_with("tcp"):
            proto = "tcp"
        elif p.starts_with("udp"):
            proto = "udp"
        else:
            continue
        local = w[5]
        c = rfind(local, ":")
        if c < 0:
            continue
        match local.byte_slice(c + 1, local.byte_len()).parse_int():
            case Some(port):
                var addr = local.byte_slice(0, c)
                if addr.starts_with("[") and addr.ends_with("]"):
                    addr = addr.byte_slice(1, addr.byte_len() - 1)
                var iface = ""
                pct = addr.find("%")
                if pct >= 0:
                    iface = addr.byte_slice(pct + 1, addr.byte_len())
                    addr = addr.byte_slice(0, pct)
                if addr == "*":
                    if p == "tcp4" or p == "udp4":
                        addr = "0.0.0.0"
                    elif p == "tcp6" or p == "udp6":
                        addr = "::"
                key = f"{proto} {addr} {port} {iface}"
                pid = w[2].parse_int().unwrap_or(0)
                pr = Proc(w[1], pid)
                match at.get(key):
                    case Some(i):
                        var dup = false
                        for q in out[i].procs:
                            if q.pid == pid:
                                dup = true
                        if not dup and pid > 0:
                            out[i].procs.append(pr)
                    case None:
                        at[key] = len(out)
                        out.append(Socket(proto, addr, port, iface, [pr] if pid > 0 else []))
            case None:
                pass
    return out

def mask_bits(hex: str) -> int:
    """The prefix length of an IPv4 netmask as ifconfig prints it.

    hex: `0xffffff00`.
    returns: 24.
    """
    var n = 0
    var h = hex.lower()
    if h.starts_with("0x"):
        h = h.byte_slice(2, h.byte_len())
    for i in range(h.byte_len()):
        b = int(h.byte(i))
        var d = 0
        if b >= 48 and b <= 57:
            d = b - 48
        elif b >= 97 and b <= 102:
            d = b - 87
        var k = d
        while k > 0:
            n += k & 1
            k = k >> 1
    return n

def addr_scope(a: str) -> str:
    """The scope of an address, as `ip` names them.

    a: the address.
    returns: `host` (loopback), `link` (link-local) or `global`.
    """
    if a.starts_with("127.") or a == "::1":
        return "host"
    if a.lower().starts_with("fe80:") or a.starts_with("169.254."):
        return "link"
    return "global"

def parse_ifconfig(text: str) -> list[Interface]:
    """Read `ifconfig -a`.

    text: the output.
    returns: the interfaces: `UP` when their flags say so and their
        status, if any, is active; their link address; their inet and
        inet6 addresses.
    """
    var out: list[Interface] = []
    for line in lines_of(text):
        if line == "":
            continue
        if not line.starts_with("\t") and not line.starts_with(" "):
            name = before(line, ":")
            state = "UP" if line.contains("<UP") or line.contains(",UP,") or line.contains(",UP>") else "DOWN"
            out.append(Interface(name, state, "", []))
            continue
        if len(out) == 0:
            continue
        w = words(line)
        if len(w) < 2:
            continue
        i = len(out) - 1
        if w[0] == "ether":
            out[i].mac = w[1]
        elif w[0] == "status:" and w[1] != "active":
            out[i].state = "DOWN"
        elif w[0] == "inet":
            var plen = 32
            for k in range(len(w) - 1):
                if w[k] == "netmask":
                    plen = mask_bits(w[k + 1])
            out[i].addrs.append(Address("inet", w[1], plen, addr_scope(w[1])))
        elif w[0] == "inet6":
            a = before(w[1], "%")
            var plen = 128
            for k in range(len(w) - 1):
                if w[k] == "prefixlen":
                    plen = w[k + 1].parse_int().unwrap_or(128)
            out[i].addrs.append(Address("inet6", a, plen, addr_scope(a)))
    return out

def run_trim(ctx: var Ctx, probe: str, argv: list[str]) -> str:
    """A command's output, trimmed; "" when it failed (recorded).

    ctx: the collection's context.
    probe: the probe.
    argv: the command.
    returns: the output.
    """
    match ctx.run(probe, argv):
        case Some(t):
            return t.trim()
        case None:
            return ""

def freebsd_os(ctx: var Ctx) -> OsRelease:
    """The system, as os-release would say it.

    ctx: the collection's context.
    returns: `opnsense` (like `freebsd`) or `freebsd`.
    """
    u = run_trim(ctx, "identity", ["freebsd-version", "-u"])
    if is_opnsense():
        v = run_trim(ctx, "identity", ["opnsense-version", "-v"])
        return OsRelease("opnsense", "freebsd", v, "", f"OPNsense {v} (FreeBSD {u})")
    return OsRelease("freebsd", "", before(u, "-"), "", f"FreeBSD {u}")

def collect_identity_freebsd(ctx: var Ctx, version: str) -> (Json, OsRelease):
    """Collect the identity.

    ctx: the collection's context.
    version: the agent's version.
    returns: the identity as JSON, and the system for the other probes.
    """
    hostname = run_trim(ctx, "identity", ["hostname"])
    var fqdn = ""
    if hostname.contains("."):
        fqdn = hostname
    os = freebsd_os(ctx)
    arch = run_trim(ctx, "identity", ["uname", "-m"])
    var uptime: Option[int] = None
    match ctx.run("identity", ["sysctl", "-n", "kern.boottime"]):
        case Some(t):
            uptime = parse_boottime(t, int(time_ns() / 1000000000))
        case None:
            pass
    var machine_id = ""
    match ctx.read("identity", "/etc/hostid", missing_ok = true):
        case Some(t):
            machine_id = t.trim()
        case None:
            pass
    var o: dict[str, Json] = {}
    o["hostname"] = JsonStr(before(hostname, "."))
    o["fqdn"] = jopt(fqdn)
    o["machine_id"] = jopt(machine_id)
    o["os_id"] = jopt(os.id)
    o["os_like"] = jopt(os.id_like)
    o["os_family"] = JsonStr("freebsd")
    o["os_version"] = jopt(os.version_id)
    o["os_codename"] = JsonNull
    o["os_name"] = jopt(os.pretty_name)
    o["arch"] = jopt(arch)
    o["uptime_seconds"] = jopt_int(uptime)
    o["agent_version"] = JsonStr(version)
    o["agent_root"] = JsonBool(ctx.root)
    return (JsonObject(move o), move os)

def collect_packages_freebsd(ctx: var Ctx) -> (Json, list[Package]):
    """Collect the installed packages, and on FreeBSD proper the base
    system as VuXML names it.

    ctx: the collection's context.
    returns: the packages section, and the packages.
    """
    var pkgs: list[Package] = []
    match ctx.run("packages", ["pkg", "query", "%n\t%v\t%q\t%o"]):
        case Some(t):
            pkgs = parse_pkg_query(t)
        case None:
            pass
    if not is_opnsense():
        arch = run_trim(ctx, "packages", ["uname", "-m"])
        u = base_version(run_trim(ctx, "packages", ["freebsd-version", "-u"]))
        r = base_version(run_trim(ctx, "packages", ["freebsd-version", "-r"]))
        if u != "":
            pkgs.append(Package("FreeBSD", u, arch, "base", u))
        if r != "":
            pkgs.append(Package("FreeBSD-kernel", r, arch, "base", r))
    var o: dict[str, Json] = {}
    o["manager"] = JsonStr("pkg")
    o["count"] = JsonInt(len(pkgs))
    o["list"] = JsonArray([p.to_json() for p in pkgs])
    return (JsonObject(move o), move pkgs)

def collect_kernel_freebsd(ctx: var Ctx) -> Json:
    """Collect the kernel's state.

    ctx: the collection's context.
    returns: the kernel section: the running release, the installed
        one, and a reboot pending when they differ.
    """
    running = run_trim(ctx, "kernel", ["freebsd-version", "-r"])
    installed = run_trim(ctx, "kernel", ["freebsd-version", "-k"])
    build = run_trim(ctx, "kernel", ["uname", "-v"])
    var reasons: list[str] = []
    if installed != "" and running != "" and installed != running:
        reasons.append(f"kernel {installed} installed, {running} running")
    var o: dict[str, Json] = {}
    o["running"] = jopt(running)
    o["build"] = jopt(build)
    o["installed"] = JsonArray(
        [JsonObject({"release": JsonStr(installed), "package": JsonStr("FreeBSD-kernel"), "version": JsonStr(base_version(installed))})] if installed != "" else [],
    )
    o["reboot_pending"] = JsonBool(len(reasons) > 0)
    o["reboot_reasons"] = jstrs(reasons)
    o["modules_loaded"] = jstrs([])
    o["modules_disabled"] = JsonNull
    o["modules_blocked"] = JsonArray([])
    o["sysctl"] = jstr_dict({})
    return JsonObject(move o)

def collect_network_freebsd(ctx: var Ctx) -> Json:
    """Collect the listening sockets and the interfaces; pf is named,
    its rules not read.

    ctx: the collection's context.
    returns: the network section.
    """
    var socks: list[Socket] = []
    match ctx.run("network", ["sockstat", "-46lqw"], record = false):
        case Some(t):
            socks = parse_sockstat(t)
        case None:
            match ctx.run("network", ["sockstat", "-46lq"]):
                case Some(t2):
                    socks = parse_sockstat(t2)
                case None:
                    pass
    var ifaces: list[Interface] = []
    match ctx.run("network", ["ifconfig", "-a"]):
        case Some(t):
            ifaces = parse_ifconfig(t)
        case None:
            pass
    var fw: dict[str, Json] = {}
    fw["source"] = JsonStr("pf")
    fw["readable"] = JsonBool(false)
    fw["reason"] = JsonStr(
        "pf's rules are not read: the machine's reach is declared in the server's configuration",
    )
    var o: dict[str, Json] = {}
    o["listening_source"] = JsonStr("sockstat")
    o["listening"] = JsonArray([s.to_json() for s in socks])
    o["interfaces"] = JsonArray([i.to_json() for i in ifaces])
    o["firewall"] = JsonObject(move fw)
    return JsonObject(move o)
