"""The packages probe: every installed package with its version,
architecture and source package, from dpkg or rpm."""

from std.json import Json, JsonNull, JsonStr, JsonInt, JsonArray, JsonObject
from text import lines_of, rfind
from jx import jopt
from ctx import Ctx

# dpkg-query's format: one line per package, tab-separated
DPKG_FORMAT = "${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\t${db:Status-Abbrev}\n"

# rpm's format: one line per package, tab-separated
RPM_FORMAT = "%{NAME}\t%{EPOCH}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n"

@clone
class Package:
    """An installed package.

    name: the binary package's name.
    version: its full version: dpkg's `[epoch:]upstream-revision`, rpm's
        `[epoch:]version-release`.
    arch: its architecture (`amd64`, `all`, `x86_64`, `noarch`).
    source: the source package it was built from.
    source_version: the source package's version.
    """
    name: str
    version: str
    arch: str
    source: str
    source_version: str

    def to_json(self) -> Json:
        """The package as JSON.

        returns: an object with name, version, arch, source and
            source_version.
        """
        return JsonObject(
            {
                "name": JsonStr(self.name),
                "version": JsonStr(self.version),
                "arch": JsonStr(self.arch),
                "source": JsonStr(self.source),
                "source_version": JsonStr(self.source_version),
            },
        )

def parse_dpkg(text: str) -> list[Package]:
    """Read `dpkg-query -W -f` output in DPKG_FORMAT; packages that are not
    installed (`rc`: removed, its configuration kept; `un`) are left out.

    text: the output.
    returns: the installed packages, in dpkg's order (by name).
    """
    var out: list[Package] = []
    for line in lines_of(text):
        f = line.split("\t")
        if len(f) < 6:
            continue
        status = f[5]
        if len(status) < 2 or status[1] == 'n' or status[1] == 'c':
            continue
        var source = f[3]
        var sv = f[4]
        if source == "":
            source = f[0]
        if sv == "":
            sv = f[1]
        out.append(Package(f[0], f[1], f[2], source, sv))
    return out

def split_source_rpm(srpm: str) -> (str, str):
    """The name and version-release of a source rpm's file name
    (`bash-5.1.8-9.el9.src.rpm` gives `bash`, `5.1.8-9.el9`).

    srpm: the file name.
    returns: the name and the version-release; two "" for `(none)`.
    """
    var s = srpm
    if s.ends_with(".src.rpm"):
        s = s[:-8]
    elif s.ends_with(".nosrc.rpm"):
        s = s[:-10]
    else:
        return ("", "")
    i = rfind(s, "-")
    if i < 0:
        return (s, "")
    j = rfind(s.byte_slice(0, i), "-")
    if j < 0:
        return (s.byte_slice(0, i), s.byte_slice(i + 1, s.byte_len()))
    return (s.byte_slice(0, j), s.byte_slice(j + 1, s.byte_len()))

def parse_rpm(text: str) -> list[Package]:
    """Read `rpm -qa --queryformat` output in RPM_FORMAT. The `gpg-pubkey`
    entries, which are keys rather than packages, are left out.

    text: the output.
    returns: the packages, sorted by name.
    """
    var out: list[Package] = []
    for line in lines_of(text):
        f = line.split("\t")
        if len(f) < 6 or f[0] == "gpg-pubkey":
            continue
        var ver = f[2] + "-" + f[3]
        if f[1] != "(none)" and f[1] != "" and f[1] != "0":
            ver = f[1] + ":" + ver
        name, sv = split_source_rpm(f[5])
        var source = name
        var source_version = sv
        if source == "":
            source = f[0]
            source_version = ver
        elif f[1] != "(none)" and f[1] != "" and f[1] != "0":
            source_version = f[1] + ":" + sv
        out.append(Package(f[0], ver, f[4], source, source_version))
    return sorted(out, key = lambda p: (p.name, p.arch))

def collect_packages(ctx: var Ctx) -> (Json, list[Package]):
    """Collect the installed packages: dpkg where it is, else rpm.

    ctx: the collection's context.
    returns: the packages section, and the packages for the kernel probe.
    """
    var manager = ""
    var pkgs: list[Package] = []
    if ctx.which("dpkg-query").is_some():
        manager = "dpkg"
        match ctx.run("packages", ["dpkg-query", "-W", "-f", DPKG_FORMAT]):
            case Some(t):
                pkgs = parse_dpkg(t)
            case None:
                pass
    elif ctx.which("rpm").is_some():
        manager = "rpm"
        match ctx.run("packages", ["rpm", "-qa", "--queryformat", RPM_FORMAT]):
            case Some(t):
                pkgs = parse_rpm(t)
            case None:
                pass
    else:
        ctx.fail("packages", "dpkg-query, rpm", "no package manager found")
    var o: dict[str, Json] = {}
    o["manager"] = jopt(manager)
    o["count"] = JsonInt(len(pkgs))
    o["list"] = JsonArray([p.to_json() for p in pkgs])
    return (JsonObject(move o), move pkgs)
