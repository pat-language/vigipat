"""The identity probe: hostname, distribution, architecture, uptime."""

from std.json import Json, JsonBool, JsonStr, JsonObject
from text import lines_of, unquote, before
from jx import jopt, jopt_int
from ctx import Ctx

class OsRelease:
    """What /etc/os-release says of the distribution.

    id: ID (`ubuntu`, `debian`, `almalinux`).
    id_like: ID_LIKE's words (`rhel centos fedora`).
    version_id: VERSION_ID (`24.04`, `12`, `9.4`).
    version_codename: VERSION_CODENAME (`noble`, `bookworm`), "" when absent.
    pretty_name: PRETTY_NAME.
    """
    id: str
    id_like: str
    version_id: str
    version_codename: str
    pretty_name: str

def parse_os_release(text: str) -> OsRelease:
    """Read os-release(5): `KEY=value` lines, values quoted or not.

    text: the file's text.
    returns: the fields vigipat keeps; "" for each absent one.
    """
    var d: dict[str, str] = {}
    for line in lines_of(text):
        t = line.trim()
        if t == "" or t.starts_with("#") or not t.contains("="):
            continue
        k = before(t, "=")
        v = unquote(t[len(k) + 1:])
        d[k] = v.replace("\\\"", "\"").replace("\\$", "$").replace("\\\\", "\\")
    return OsRelease(
        d.get("ID").unwrap_or(""),
        d.get("ID_LIKE").unwrap_or(""),
        d.get("VERSION_ID").unwrap_or(""),
        d.get("VERSION_CODENAME").unwrap_or(""),
        d.get("PRETTY_NAME").unwrap_or(""),
    )

def parse_uptime(text: str) -> Option[int]:
    """The seconds since boot, from /proc/uptime (`35.27 120.5`).

    text: the file's text.
    returns: the whole seconds, None when it does not parse.
    """
    w = before(text.trim(), " ")
    match w.parse_float():
        case Some(f):
            return Some(int(f))
        case None:
            return None

def distro_family(os: OsRelease) -> str:
    """The family of a distribution, which says its package manager.

    os: the distribution.
    returns: `debian` (dpkg), `rhel` (rpm), or the ID itself.
    """
    like = " " + os.id + " " + os.id_like + " "
    if like.contains(" debian ") or like.contains(" ubuntu "):
        return "debian"
    if like.contains(" rhel ") or like.contains(" fedora ") or like.contains(" centos "):
        return "rhel"
    return os.id

def collect_identity(ctx: var Ctx, version: str) -> (Json, OsRelease):
    """Collect the identity.

    ctx: the collection's context.
    version: the agent's version.
    returns: the identity as JSON, and the distribution for the other
        probes.
    """
    var hostname = ""
    match ctx.read("identity", "/proc/sys/kernel/hostname", missing_ok = true):
        case Some(t):
            hostname = t.trim()
        case None:
            match ctx.run("identity", ["hostname"]):
                case Some(t):
                    hostname = t.trim()
                case None:
                    pass
    var fqdn = ""
    match ctx.run("identity", ["hostname", "-f"]):
        case Some(t):
            fqdn = t.trim()
        case None:
            pass
    var os = OsRelease("", "", "", "", "")
    match ctx.read("identity", "/etc/os-release", missing_ok = true):
        case Some(t):
            os = parse_os_release(t)
        case None:
            match ctx.read("identity", "/usr/lib/os-release"):
                case Some(t):
                    os = parse_os_release(t)
                case None:
                    pass
    var arch = ""
    match ctx.run("identity", ["uname", "-m"]):
        case Some(t):
            arch = t.trim()
        case None:
            pass
    var uptime: Option[int] = None
    match ctx.read("identity", "/proc/uptime", missing_ok = true):
        case Some(t):
            uptime = parse_uptime(t)
        case None:
            pass
    var machine_id = ""
    match ctx.read("identity", "/etc/machine-id", missing_ok = true):
        case Some(t):
            machine_id = t.trim()
        case None:
            pass
    var o: dict[str, Json] = {}
    o["hostname"] = JsonStr(hostname)
    o["fqdn"] = jopt(fqdn)
    o["machine_id"] = jopt(machine_id)
    o["os_id"] = jopt(os.id)
    o["os_like"] = jopt(os.id_like)
    o["os_family"] = jopt(distro_family(os))
    o["os_version"] = jopt(os.version_id)
    o["os_codename"] = jopt(os.version_codename)
    o["os_name"] = jopt(os.pretty_name)
    o["arch"] = jopt(arch)
    o["uptime_seconds"] = jopt_int(uptime)
    o["agent_version"] = JsonStr(version)
    o["agent_root"] = JsonBool(ctx.root)
    return (JsonObject(move o), move os)
