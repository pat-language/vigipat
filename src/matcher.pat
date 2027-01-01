"""Matching a machine's packages against the index.

- Debian and Ubuntu: OSV names source packages, so the installed
  packages are grouped by source and compared by source version.
- AlmaLinux: OSV names binary packages; each binary is compared by its
  own version, and the findings are grouped by source package.
- The kernel is matched apart, by the running kernel's version: the
  kernel packages installed but not running are not exposed, and a fix
  that is installed but not running yet is `reboot`. On Debian and
  Ubuntu the running image's source (`linux-signed-amd64`,
  `linux-signed-hwe-7.0`) gives the OSV package (`linux`,
  `linux-hwe-7.0`); on AlmaLinux it is `kernel`.
"""

from std.json import Json, JsonNull
from osv import Affect, range_verdict, jstr, jlist, jobj
from vercmp import pkg_cmp
from index import Index

@clone
class Finding:
    """A vulnerability of a machine's package.

    vuln: the vulnerability (a CVE id where there is one).
    component: the source package (the kernel's OSV package for the
        kernel).
    binaries: the installed binary packages concerned.
    installed: the affected version (the running one for the kernel).
    fixed: the fixed version, "" when there is no fix.
    fix: `none` (no fix released), `available` (released, not
        installed), `reboot` (the kernel: installed, not running).
    kernel: whether it is the running kernel.
    advisory: the OSV record.
    priority: the distribution's own rating.
    """
    vuln: str
    component: str
    binaries: list[str]
    installed: str
    fixed: str
    fix: str
    kernel: bool
    advisory: str
    priority: str

def ecosystem_of(ident: Json, declared: str) -> str:
    """The OSV release a machine is matched against.

    ident: the profile's identity section.
    declared: the configuration's choice, "" for none.
    returns: `Ubuntu:24.04:LTS`, `Debian:12`, `AlmaLinux:9`, `FreeBSD`;
        "" when the system is not known.
    """
    if declared != "":
        return declared
    id = jstr(ident, "os_id")
    ver = jstr(ident, "os_version")
    major = ver.split(".")[0]
    if id == "ubuntu":
        parts = ver.split(".")
        if len(parts) == 2 and parts[1] == "04" and (parts[0].parse_int().unwrap_or(1) % 2) == 0:
            return f"Ubuntu:{ver}:LTS"
        return f"Ubuntu:{ver}"
    if id == "debian":
        return f"Debian:{major}"
    if id == "almalinux":
        return f"AlmaLinux:{major}"
    if id == "freebsd" or id == "opnsense":
        # VuXML: one list for every release (vuxml.pat)
        return "FreeBSD"
    if id == "linuxmint":
        # Linux Mint 20, 21, 22 are built on Ubuntu 20.04, 22.04, 24.04
        match major.parse_int():
            case Some(m):
                if m >= 20 and m <= 22:
                    return f"Ubuntu:{(m - 20) * 2 + 20}.04:LTS"
            case None:
                pass
    return ""

# Ubuntu's kernel lines besides the generic one: their sources are
# `linux-<line>` or `linux-<line>-<version>`
KERNEL_LINES = [
    "linux-aws",
    "linux-azure",
    "linux-gcp",
    "linux-gke",
    "linux-gkeop",
    "linux-oracle",
    "linux-kvm",
    "linux-ibm",
    "linux-nvidia",
    "linux-raspi",
    "linux-realtime",
    "linux-intel",
    "linux-riscv",
    "linux-xilinx",
    "linux-bluefield",
    "linux-fips",
]

def is_kernel_source(src: str) -> bool:
    """Whether a Debian or Ubuntu source package builds the kernel
    (matched apart, by the running kernel).

    src: the source package.
    returns: true for `linux`, `linux-signed*`, `linux-meta*` and the
        kernel lines: `linux-hwe-*`, `linux-oem-*`, `linux-lowlatency*`
        and the cloud and hardware ones (`linux-aws-7.0`, `linux-azure`,
        `linux-gcp-6.8`, ...), whose old headers and modules stay
        installed after the running kernel moved on.
    """
    if src == "linux":
        return true
    for p in [
        "linux-signed",
        "linux-meta",
        "linux-hwe-",
        "linux-oem-",
        "linux-lowlatency",
        "linux-restricted-modules",
    ]:
        if src.starts_with(p):
            return true
    for line in KERNEL_LINES:
        if src == line or src.starts_with(line + "-"):
            return true
    return false

def kernel_osv_name(src: str) -> str:
    """The OSV package of a kernel image's source.

    src: the source (`linux-signed-amd64`, `linux-signed-hwe-7.0`,
        `linux`).
    returns: `linux`, `linux-hwe-7.0`.
    """
    if src.starts_with("linux-signed"):
        rest = src.byte_slice(12, src.byte_len())
        if rest == "" or rest == "-amd64" or rest == "-arm64" or rest == "-i386":
            return "linux"
        return "linux" + rest
    return src

@clone
class Component:
    """An installed source package and its binaries.

    name: the package OSV names.
    source: the source package.
    version: the version compared (the lowest installed).
    binaries: the binary packages.
    """
    name: str
    source: str
    version: str
    binaries: list[str]

def digits_at(s: str, i: int) -> str:
    """The run of ASCII digits starting at a byte offset.

    s: the text.
    i: the offset.
    returns: the digits, "" when none.
    """
    var j = i
    n = s.byte_len()
    while j < n and int(s.byte(j)) >= 48 and int(s.byte(j)) <= 57:
        j += 1
    return s.byte_slice(i, j)

def release_at(s: str, i: int) -> str:
    """An Ubuntu release (`24.04`) starting at a byte offset.

    s: the text.
    i: the offset.
    returns: `YY.MM`, "" when there is none.
    """
    yy = digits_at(s, i)
    if yy.byte_len() != 2 or i + 2 >= s.byte_len() or s.byte(i + 2) != uint8(46):
        return ""
    mm = digits_at(s, i + 3)
    if mm != "04" and mm != "10":
        return ""
    return yy + "." + mm

def foreign_origin(eco: str, version: str) -> str:
    """Whether a Debian or Ubuntu package was built for another release
    or by a third party, from the markers its version carries: such a
    package is not covered by this release's advisories, whose ranges
    would match it wrongly (a Debian 11 `libssl1.1` left on Debian 12
    is not affected by OpenSSL 3's flaws; Zabbix's own `+debian11`
    builds are not Debian's `zabbix`).

    eco: the machine's release (`Debian:12`, `Ubuntu:24.04:LTS`).
    version: the package's version.
    returns: `from Debian 11`, `from Ubuntu 22.04`, `a third-party
        build (+debian11)`; "" for a package of the release.
    """
    var i = version.find("+debian")
    if i < 0:
        i = version.find("+ubuntu")
    if i >= 0 and digits_at(version, i + 7) != "":
        return "a third-party build (" + version.byte_slice(i, version.byte_len()) + ")"
    if eco.starts_with("Debian:"):
        cur = eco.byte_slice(7, eco.byte_len())
        var j = version.find("deb")
        while j >= 0:
            d = digits_at(version, j + 3)
            if (
                d != ""
                and d != cur
                and (j == 0 or version.byte(j - 1) == uint8(43) or version.byte(j - 1) == uint8(126))
            ):
                return "from Debian " + d
            j = version.find_from("deb", j + 3)
        return ""
    if eco.starts_with("Ubuntu:"):
        cur = eco.byte_slice(7, 12)
        for mark in ["~", "ubuntu0.", "build0."]:
            var k = version.find(mark)
            while k >= 0:
                r = release_at(version, k + mark.byte_len())
                if r != "" and r != cur:
                    return "from Ubuntu " + r
                k = version.find_from(mark, k + 1)
        return ""
    return ""

@clone
class Foreign:
    """An installed package left out of the matching: built for another
    release, or by a third party.

    name: the binary package.
    version: its version.
    origin: where it comes from, in words.
    """
    name: str
    version: str
    origin: str

def foreign_packages(profile: Json, eco: str) -> list[Foreign]:
    """The Debian and Ubuntu packages left out of the matching.

    profile: the profile.
    eco: the machine's release.
    returns: them.
    """
    var out: list[Foreign] = []
    pk = jobj(profile, "packages")
    if jstr(pk, "manager") != "dpkg" and jstr(pk, "manager") != "":
        return out
    for p in jlist(pk, "list"):
        v = jstr(p, "version")
        o = foreign_origin(eco, v)
        if o != "":
            out.append(Foreign(jstr(p, "name"), v, o))
    return out

def components(profile: Json, eco: str) -> list[Component]:
    """The installed packages to match: the kernel's are left out (matched
    by the running kernel), and so are the Debian and Ubuntu packages of
    another release or of a third party (`foreign_origin`).

    profile: the profile.
    eco: the machine's release.
    returns: by source package (dpkg) or by binary package (rpm, pkg).
    """
    pk = jobj(profile, "packages")
    manager = jstr(pk, "manager")
    var by: dict[str, Component] = {}
    var order: list[str] = []
    for p in jlist(pk, "list"):
        name = jstr(p, "name")
        src = jstr(p, "source")
        if manager == "pkg":
            # FreeBSD: VuXML names the packages themselves
            ver = jstr(p, "version")
            if not (name in by):
                by[name] = Component(name, name, ver, [name])
                order.append(name)
            continue
        if manager != "rpm" and foreign_origin(eco, jstr(p, "version")) != "":
            continue
        if manager == "rpm":
            if src == "kernel":
                continue
            key = name
            ver = jstr(p, "version")
            match by.get(key):
                case Some(c):
                    if pkg_cmp(manager, ver, c.version) < 0:
                        by[key].version = ver
                case None:
                    by[key] = Component(name, src if src != "" else name, ver, [name])
                    order.append(key)
        else:
            s = src if src != "" else name
            if is_kernel_source(s):
                continue
            sv = jstr(p, "source_version")
            ver = sv if sv != "" else jstr(p, "version")
            match by.get(s):
                case Some(c):
                    if pkg_cmp(manager, ver, c.version) < 0:
                        by[s].version = ver
                    if not (name in c.binaries):
                        by[s].binaries.append(name)
                case None:
                    by[s] = Component(s, s, ver, [name])
                    order.append(s)
    return [by[k].clone() for k in order]

def installed_kernel_name(manager: str, src_of: dict[str, str], pkg: str, ver: str) -> str:
    """The OSV package of an installed kernel.

    manager: `dpkg` or `rpm`.
    src_of: `package=version` to its source package.
    pkg: the kernel's binary package.
    ver: its version.
    returns: the name.
    """
    if manager == "rpm":
        return "kernel"
    return kernel_osv_name(src_of.get(pkg + "=" + ver).unwrap_or("linux"))

@clone
class KernelState:
    """The kernel as the matcher sees it.

    name: its OSV package (`linux`, `linux-hwe-7.0`, `kernel`).
    running: the running kernel's package version, "" when unknown.
    newest: the newest installed version of the same package.
    package: the running image's binary package.
    """
    name: str
    running: str
    newest: str
    package: str

def kernel_state(profile: Json) -> Option[KernelState]:
    """The running kernel's package and version, and the newest installed
    of the same line.

    profile: the profile.
    returns: the state, None when the running kernel is not among the
        installed ones, and on FreeBSD.
    """
    k = jobj(profile, "kernel")
    pk = jobj(profile, "packages")
    manager = jstr(pk, "manager")
    if manager == "pkg":
        # FreeBSD's kernel is the `FreeBSD-kernel` package, matched with
        # the others (probe/freebsd.pat)
        return None
    running = jstr(k, "running")
    var src_of: dict[str, str] = {}
    for p in jlist(pk, "list"):
        src_of[jstr(p, "name") + "=" + jstr(p, "version")] = jstr(p, "source")
    var version = ""
    var package = ""
    for e in jlist(k, "installed"):
        if jstr(e, "release") == running:
            package = jstr(e, "package")
            version = jstr(e, "version")
    if version == "":
        return None
    name = installed_kernel_name(manager, src_of, package, version)
    var newest = version
    for e in jlist(k, "installed"):
        v = jstr(e, "version")
        if (
            installed_kernel_name(manager, src_of, jstr(e, "package"), v) == name
            and pkg_cmp(manager, v, newest) > 0
        ):
            newest = v
    return Some(KernelState(name, version, newest, package))

def upstream_minor(v: str) -> str:
    """An rpm version's first two numbers, its module stream's name.

    v: `2:1.26.3-9.module_el9.8.0+247`.
    returns: `1.26`.
    """
    var rest = v
    c = rest.find(":")
    if c >= 0:
        rest = rest.byte_slice(c + 1, rest.byte_len())
    parts = rest.split(".")
    if len(parts) < 2:
        return rest
    return parts[0] + "." + digits_at(parts[1], 0)

def same_stream(installed: str, fixed: str) -> bool:
    """Whether an AlmaLinux fix is for the installed package's stream. A
    modular package (`.module_el9...`) is fixed in its module stream
    only: nginx 1.20 from the base repository is not affected by an
    advisory on the nginx:1.26 module, though rpm orders 1.20 first.

    installed: the installed version.
    fixed: the fixed version, "" when there is none.
    returns: true when the fix applies to it.
    """
    if fixed == "":
        return true
    a = installed.find(".module_") >= 0
    b = fixed.find(".module_") >= 0
    if a != b:
        return false
    if a and b:
        return upstream_minor(installed) == upstream_minor(fixed)
    return true

def match_profile(profile: Json, eco: str, ix: Index) -> list[Finding]:
    """The vulnerabilities of a machine's packages.

    profile: the profile.
    eco: its OSV release.
    ix: the index.
    returns: one finding per vulnerability and component.
    """
    manager = jstr(jobj(profile, "packages"), "manager")
    var out: list[Finding] = []
    var seen: set[str] = set()
    # source package (rpm) to the index of its findings, to group binaries
    var at: dict[str, int] = {}
    for c in components(profile, eco):
        for a in ix.packages(eco, c.name):
            v = range_verdict(manager, c.version, a.events)
            if not v.affected:
                continue
            if manager == "rpm" and not same_stream(c.version, v.fixed):
                continue
            key = c.source + " " + a.vuln
            if key in seen:
                if manager == "rpm":
                    i = at[key]
                    for b in c.binaries:
                        if not (b in out[i].binaries):
                            out[i].binaries.append(b)
                continue
            seen.add(key)
            at[key] = len(out)
            fix = "available" if v.fixed != "" else "none"
            out.append(
                Finding(
                    a.vuln,
                    c.source,
                    c.binaries.clone(),
                    c.version,
                    v.fixed,
                    fix,
                    false,
                    a.advisory,
                    a.priority,
                ),
            )
    match kernel_state(profile):
        case Some(ks):
            for a in ix.packages(eco, ks.name):
                v = range_verdict(manager, ks.running, a.events)
                if not v.affected:
                    continue
                key = ks.name + " " + a.vuln
                if key in seen:
                    continue
                seen.add(key)
                var fix = "available" if v.fixed != "" else "none"
                var fixed = v.fixed
                if (
                    ks.newest != ks.running
                    and not range_verdict(manager, ks.newest, a.events).affected
                ):
                    fix = "reboot"
                    fixed = ks.newest
                out.append(
                    Finding(
                        a.vuln,
                        ks.name,
                        [ks.package],
                        ks.running,
                        fixed,
                        fix,
                        true,
                        a.advisory,
                        a.priority,
                    ),
                )
        case None:
            pass
    return out
