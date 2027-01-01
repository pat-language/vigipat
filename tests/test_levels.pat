"""Matching and the level rules on hand-made profiles: the kernel by its
running version, foreign packages left out, module streams, and each
rule of levels.pat."""

from std.json import Json, JsonNull, json_loads
from vigipat.osv import Affect, Vuln
from vigipat.feeds import Kev
from vigipat.index import Index
from vigipat.config import Config, Machine, default_config
from vigipat.matcher import (
    Finding,
    match_profile,
    ecosystem_of,
    kernel_osv_name,
    foreign_origin,
    same_stream,
    components,
)
from vigipat.exposure import Exposure, exposure_of
from vigipat.levels import Assessment, assess, kind_of

UBU = "Ubuntu:24.04:LTS"
ALMA = "AlmaLinux:9"

def q(s: str) -> str:
    """A JSON string literal.

    s: the text (no quotes or backslashes in these tests).
    returns: it in quotes.
    """
    return "\"" + s + "\""

def parse(text: str) -> Json:
    """JSON that the test builds valid.

    text: the text.
    returns: the value.
    """
    try:
        return json_loads(text)
    except ValueError as e:
        eprint(e.message())
        eprint(text)
        assert false
    return JsonNull

@clone
class Shape:
    """What a hand-made profile holds.

    os_id: `ubuntu` or `almalinux`.
    os_version: `24.04`, `9.5`.
    users: the login accounts and their password states.
    sudo: the sudo group's members.
    listening: (port, scope, process) of each TCP socket.
    userns: `kernel.unprivileged_userns_clone`.
    running: the running kernel release.
    kernels: (release, package, version) of each installed kernel.
    packages: (name, version, source, source version) of each package.
    containers: the running containers.
    keys: (user, options) of each authorized key.
    """
    os_id: str = "ubuntu"
    os_version: str = "24.04"
    users: list[(str, str)] = []
    sudo: list[str] = []
    listening: list[(int, str, str)] = []
    userns: str = "1"
    running: str = "6.8.0-40-generic"
    kernels: list[(str, str, str)] = []
    packages: list[(str, str, str, str)] = []
    containers: int = 0
    keys: list[(str, str)] = []

def ubuntu_shape() -> Shape:
    """The Ubuntu sample machine: admin only, sshd on every address, the
    kernel 6.8.0-40 running and 6.8.0-50 installed, a Ubuntu 22.04
    libssl1.1 left over.

    returns: it.
    """
    var s = Shape()
    s.users = [("root", "locked"), ("admin1", "set")]
    s.sudo = ["admin1"]
    s.listening = [(22, "any", "sshd")]
    s.kernels = [
        ("6.8.0-40-generic", "linux-image-6.8.0-40-generic", "6.8.0-40.40"),
        ("6.8.0-50-generic", "linux-image-6.8.0-50-generic", "6.8.0-50.50"),
    ]
    s.packages = [
        ("openssh-server", "1:9.6p1-3ubuntu13.1", "openssh", "1:9.6p1-3ubuntu13.1"),
        ("openssh-client", "1:9.6p1-3ubuntu13.1", "openssh", "1:9.6p1-3ubuntu13.1"),
        ("libssl3t64", "3.0.13-0ubuntu3.1", "openssl", "3.0.13-0ubuntu3.1"),
        ("libssl1.1", "1.1.1f-1ubuntu2.20~22.04.1", "openssl", "1.1.1f-1ubuntu2.20~22.04.1"),
        ("linux-image-6.8.0-40-generic", "6.8.0-40.40", "linux-signed", "6.8.0-40.40"),
        ("linux-image-6.8.0-50-generic", "6.8.0-50.50", "linux-signed", "6.8.0-50.50"),
        ("linux-modules-6.8.0-40-generic", "6.8.0-40.40", "linux", "6.8.0-40.40"),
        ("vim", "2:9.1.0016-1ubuntu7.1", "vim", "2:9.1.0016-1ubuntu7.1"),
    ]
    return s

def profile_of(s: Shape) -> Json:
    """A profile from its shape.

    s: the shape.
    returns: the profile, as the agent sends it.
    """
    var users: list[str] = []
    for n, pw in s.users:
        users.append(
            f"{{\"name\": {q(n)}, \"uid\": 1000, \"home\": \"/home/x\", \"shell\": \"/bin/bash\", \"password\": {q(pw)}}}",
        )
    var listen: list[str] = []
    for port, scope, proc in s.listening:
        addr = "127.0.0.1" if scope == "loopback" else "0.0.0.0"
        listen.append(
            f"{{\"proto\": \"tcp\", \"address\": {q(addr)}, \"port\": {port}, \"scope\": {q(scope)}, \"interface\": null, \"processes\": [{{\"name\": {q(proc)}, \"pid\": 100}}]}}",
        )
    var kernels: list[str] = []
    for r, p, v in s.kernels:
        kernels.append(f"{{\"release\": {q(r)}, \"package\": {q(p)}, \"version\": {q(v)}}}")
    var pk: list[str] = []
    for n, v, src, sv in s.packages:
        pk.append(
            f"{{\"name\": {q(n)}, \"version\": {q(v)}, \"arch\": \"amd64\", \"source\": {q(src)}, \"source_version\": {q(sv)}}}",
        )
    var cts: list[str] = []
    for i in range(s.containers):
        cts.append(
            f"{{\"engine\": \"docker\", \"id\": \"c{i}\", \"name\": \"c{i}\", \"image\": \"img\", \"ports\": [], \"status\": \"Up\", \"privileged\": false, \"network_mode\": \"bridge\", \"pid_mode\": \"\", \"cap_add\": [], \"sensitive_mounts\": []}}",
        )
    var keys: list[str] = []
    for u, opt in s.keys:
        opts = "[]" if opt == "" else "[" + q(opt) + "]"
        keys.append(
            f"{{\"user\": {q(u)}, \"file\": \"/home/x/.ssh/authorized_keys\", \"type\": \"ssh-ed25519\", \"bits\": 256, \"fingerprint\": \"SHA256:x\", \"comment\": \"\", \"options\": {opts}}}",
        )
    family = "rhel" if s.os_id == "almalinux" else "debian"
    manager = "rpm" if s.os_id == "almalinux" else "dpkg"
    text = f"{{\"schema\": 1, \"collected_at\": \"2099-01-01T00:00:00Z\",\n\"identity\": {{\"hostname\": \"sample1\", \"os_id\": {q(s.os_id)}, \"os_family\": {q(family)}, \"os_version\": {q(s.os_version)}, \"agent_root\": true}},\n\"kernel\": {{\"running\": {q(s.running)}, \"installed\": [{", ".join(kernels)}], \"reboot_pending\": false,\n  \"sysctl\": {{\"kernel.unprivileged_userns_clone\": {q(s.userns)}, \"user.max_user_namespaces\": \"1000\"}}}},\n\"packages\": {{\"manager\": {q(manager)}, \"count\": {len(s.packages)}, \"list\": [{", ".join(pk)}]}},\n\"network\": {{\"listening\": [{", ".join(listen)}]}},\n\"ssh\": {{\"authorized_keys\": [{", ".join(keys)}]}},\n\"accounts\": {{\"login_users\": [{", ".join(users)}], \"admin_groups\": {{\"sudo\": [{", ".join([q(x) for x in s.sudo])}]}}, \"logins\": []}},\n\"containers\": {{\"docker_group\": [], \"running\": [{", ".join(cts)}], \"rootless_users\": []}},\n\"errors\": []}}"
    return parse(text)

def ubuntu_index(kev: list[str]) -> Index:
    """The index the Ubuntu tests match against.

    kev: the CVEs to put in KEV.
    returns: it.
    """
    var ix = Index()
    var rows: dict[str, list[Affect]] = {}
    rows["openssh"] = [
        Affect(
            UBU,
            "openssh",
            "CVE-T-SSH",
            "UBUNTU-CVE-T-SSH",
            "introduced=0 fixed=1:9.6p1-3ubuntu13.3",
            "high",
        ),
        Affect(UBU, "openssh", "CVE-T-NEG", "UBUNTU-CVE-T-NEG", "introduced=0", "negligible"),
    ]
    rows["openssl"] = [
        Affect(
            UBU,
            "openssl",
            "CVE-T-SSL",
            "UBUNTU-CVE-T-SSL",
            "introduced=0 fixed=3.0.13-0ubuntu3.5",
            "medium",
        ),
        Affect(
            UBU,
            "openssl",
            "CVE-T-OLD",
            "UBUNTU-CVE-T-OLD",
            "introduced=0 fixed=3.0.0-1",
            "medium",
        ),
    ]
    rows["linux"] = [
        Affect(
            UBU,
            "linux",
            "CVE-T-KERN",
            "UBUNTU-CVE-T-KERN",
            "introduced=0 fixed=6.8.0-45.45",
            "high",
        ),
        Affect(
            UBU,
            "linux",
            "CVE-T-KERN2",
            "UBUNTU-CVE-T-KERN2",
            "introduced=0 fixed=6.8.0-60.60",
            "medium",
        ),
        Affect(
            UBU,
            "linux",
            "CVE-T-KOLD",
            "UBUNTU-CVE-T-KOLD",
            "introduced=0 fixed=6.8.0-31.31",
            "medium",
        ),
    ]
    rows["vim"] = [Affect(UBU, "vim", "CVE-T-VIM", "UBUNTU-CVE-T-VIM", "introduced=0", "medium")]
    ix.rows[UBU] = move rows
    ix.vulns["CVE-T-SSH"] = Vuln(
        "CVE-T-SSH",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "sshd flaw",
    )
    ix.vulns["CVE-T-NEG"] = Vuln(
        "CVE-T-NEG",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "scp flaw",
    )
    ix.vulns["CVE-T-SSL"] = Vuln(
        "CVE-T-SSL",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "TLS flaw",
    )
    ix.vulns["CVE-T-KERN"] = Vuln(
        "CVE-T-KERN",
        "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        "kernel flaw",
    )
    ix.vulns["CVE-T-VIM"] = Vuln(
        "CVE-T-VIM",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
        "editor flaw",
    )
    for c in kev:
        ix.kev[c] = Kev(c, "2099-01-10", "Unknown", "sample")
    ix.epss["CVE-T-SSL"] = 0.3
    ix.epss["CVE-T-NEG"] = 0.5
    ix.epss["CVE-T-KERN2"] = 0.001
    return ix

def find(xs: list[Assessment], vuln: str) -> Assessment:
    """The assessment of a vulnerability.

    xs: the assessments.
    vuln: the vulnerability.
    returns: it (the test fails when it is absent).
    """
    for a in xs:
        if a.finding.vuln == vuln:
            return a.clone()
    eprint(f"no finding {vuln}")
    assert false
    return xs[0].clone()

def has(xs: list[Assessment], vuln: str) -> bool:
    """Whether a vulnerability was found.

    xs: the assessments.
    vuln: the vulnerability.
    returns: true when it was.
    """
    for a in xs:
        if a.finding.vuln == vuln:
            return true
    return false

def run(s: Shape, ix: Index, decl: Machine, c: Config) -> list[Assessment]:
    """Match and assess a hand-made machine.

    s: its shape.
    ix: the index.
    decl: its declaration.
    c: the configuration.
    returns: the assessments.
    """
    p = profile_of(s)
    eco = ecosystem_of(p.get("identity").unwrap_or(JsonNull), decl.ecosystem)
    x = exposure_of("sample1", p, decl)
    return [assess(f, x, ix, c, c.mitigations) for f in match_profile(p, eco, ix)]

def test_matching_ubuntu():
    """By source package; the kernel by its running version; a package
    of another release left out."""
    xs = run(ubuntu_shape(), ubuntu_index([]), Machine(), default_config())
    ssh = find(xs, "CVE-T-SSH")
    assert ssh.finding.component == "openssh"
    assert ssh.finding.binaries == ["openssh-server", "openssh-client"]
    assert ssh.finding.fix == "available"
    assert ssh.finding.fixed == "1:9.6p1-3ubuntu13.3"
    # libssl1.1 from Ubuntu 22.04 is not matched against 24.04's ranges
    assert not has(xs, "CVE-T-OLD")
    # the running kernel 40 is affected; 50 is installed and fixed
    k = find(xs, "CVE-T-KERN")
    assert k.finding.kernel
    assert k.finding.component == "linux"
    assert k.finding.installed == "6.8.0-40.40"
    assert k.finding.fix == "reboot"
    assert k.action == "reboot into the installed kernel 6.8.0-50.50"
    k2 = find(xs, "CVE-T-KERN2")
    assert k2.finding.fix == "available"
    assert k2.action == "upgrade the kernel (linux) to 6.8.0-60.60 and reboot"
    assert not has(xs, "CVE-T-KOLD")
    # linux-modules (source linux) is the kernel's: one finding only
    var n = 0
    for a in xs:
        if a.finding.vuln == "CVE-T-KERN":
            n += 1
    assert n == 1

def test_local_flaw_levels():
    """A KEV kernel flaw: CRITICAL with many users, MAJOR with an
    application serving the network, MINOR with administrators only."""
    ix = ubuntu_index(["CVE-T-KERN"])
    c = default_config()
    var s = ubuntu_shape()
    xs = run(s, ix, Machine(), c)
    a = find(xs, "CVE-T-KERN")
    assert a.level == "MINOR"
    assert a.exposure == "none"
    assert a.reasons.contains("only administrators log in")
    var many = ubuntu_shape()
    for i in range(6):
        many.users.append((f"user{i}", "set"))
    b = find(run(many, ix, Machine(), c), "CVE-T-KERN")
    assert b.level == "CRITICAL"
    assert (
        "; ".join(b.reasons)
        == "in KEV since 2099-01-10; kernel local flaw; 6 login accounts besides the administrators; unprivileged user namespaces open; fix installed, reboot pending"
    )
    # one user: partial, but high for the kernel with user namespaces open
    var one = ubuntu_shape()
    one.users.append(("user0", "set"))
    assert find(run(one, ix, Machine(), c), "CVE-T-KERN").level == "CRITICAL"
    one.userns = "0"
    assert find(run(one, ix, Machine(), c), "CVE-T-KERN").level == "MAJOR"
    # a locked account with a forced-command key cannot run code
    var git = ubuntu_shape()
    git.users.append(("git", "locked"))
    git.keys = [("git", "command=/usr/bin/git-shell")]
    assert find(run(git, ix, Machine(), c), "CVE-T-KERN").level == "MINOR"
    git.keys = [("git", "")]
    assert find(run(git, ix, Machine(), c), "CVE-T-KERN").level == "CRITICAL"
    # an application behind a web front
    var app = ubuntu_shape()
    app.listening = [(22, "any", "sshd"), (443, "any", "nginx"), (9000, "loopback", "php-fpm8.3")]
    d = find(run(app, ix, Machine(), c), "CVE-T-KERN")
    assert d.level == "MAJOR"
    assert d.reasons.contains(
        "only administrators log in, but php-fpm8.3 serve the network and run application code",
    )
    # containers running
    var ct = ubuntu_shape()
    ct.containers = 2
    assert find(run(ct, ix, Machine(), c), "CVE-T-KERN").level == "MAJOR"

def test_remote_flaw_levels():
    """A KEV sshd flaw: MAJOR from the VPN, CRITICAL from the internet,
    MINOR on the loopback; a library weighs on the listening services."""
    ix = ubuntu_index(["CVE-T-SSH"])
    c = default_config()
    s = ubuntu_shape()
    a = find(run(s, ix, Machine(), c), "CVE-T-SSH")
    assert a.level == "MAJOR"
    assert a.kind == "remote"
    assert a.reasons.contains(
        "sshd listens on port 22, reachable from the vpn only (host firewall not read, the VPN assumed)",
    )
    assert find(run(s, ix, Machine("internet", [], ""), c), "CVE-T-SSH").level == "CRITICAL"
    assert find(run(s, ix, Machine("vpn", [22], ""), c), "CVE-T-SSH").level == "CRITICAL"
    assert find(run(s, ix, Machine("vpn", [443], ""), c), "CVE-T-SSH").level == "MAJOR"
    var lo = ubuntu_shape()
    lo.listening = [(22, "loopback", "sshd")]
    b = find(run(lo, ix, Machine("internet", [], ""), c), "CVE-T-SSH")
    assert b.level == "MINOR"
    assert b.reasons.contains("sshd listens on the loopback only")
    # EPSS 0.3 on openssl, a library of sshd: likely, partial
    t = find(run(s, ix, Machine(), c), "CVE-T-SSL")
    assert t.exploitation == "likely"
    assert t.level == "MAJOR"
    assert t.reasons[0] == "EPSS 0.30"
    # a higher threshold: no known exploitation, a fix: MINOR
    var c2 = default_config()
    c2.epss = 0.5
    assert find(run(s, ix, Machine(), c2), "CVE-T-SSL").level == "MINOR"

def test_rating_fix_and_mitigation():
    """A negligible rating, a flaw without a fix, a declared mitigation."""
    ix = ubuntu_index(["CVE-T-KERN", "CVE-T-NEG"])
    var c = default_config()
    s = ubuntu_shape()
    # in KEV and EPSS 0.5, but rated negligible: MINOR at most
    n = find(run(s, ix, Machine(), c), "CVE-T-NEG")
    assert n.level == "MINOR"
    assert n.reasons.contains("rated negligible by the distribution")
    # no exploitation, no fix: INFO, whatever the exposure
    var many = ubuntu_shape()
    for i in range(6):
        many.users.append((f"user{i}", "set"))
    v = find(run(many, ix, Machine(), c), "CVE-T-VIM")
    assert v.level == "INFO"
    assert v.action == "no fix released yet"
    # a remote flaw that needs a user and has no service weighs as local
    assert v.reasons.contains("needs a user to open or fetch the attacker's data")
    # no exploitation, a fix, users: MINOR
    assert find(run(many, ix, Machine(), c), "CVE-T-KERN2").level == "MINOR"
    # a mitigation caps at MINOR
    assert find(run(many, ix, Machine(), c), "CVE-T-KERN").level == "CRITICAL"
    c.mitigations["CVE-T-KERN"] = "the module is blocked"
    m = find(run(many, ix, Machine(), c), "CVE-T-KERN")
    assert m.level == "MINOR"
    assert m.reasons.contains("mitigated: the module is blocked")

def test_almalinux():
    """Binary packages grouped by source; the base nginx not matched
    against the module stream's fix; the kernel by its running release."""
    var s = Shape()
    s.os_id = "almalinux"
    s.os_version = "9.5"
    s.users = [("root", "locked")]
    s.listening = [(443, "any", "nginx")]
    s.running = "5.14.0-503.14.1.el9_5.x86_64"
    s.kernels = [
        ("5.14.0-427.13.1.el9_4.x86_64", "kernel", "5.14.0-427.13.1.el9_4"),
        ("5.14.0-503.14.1.el9_5.x86_64", "kernel", "5.14.0-503.14.1.el9_5"),
    ]
    s.packages = [
        ("nginx", "2:1.20.1-28.el9", "nginx", "2:1.20.1-28.el9"),
        ("nginx-core", "2:1.20.1-28.el9", "nginx", "2:1.20.1-28.el9"),
        ("kernel", "5.14.0-427.13.1.el9_4", "kernel", "5.14.0-427.13.1.el9_4"),
        ("kernel", "5.14.0-503.14.1.el9_5", "kernel", "5.14.0-503.14.1.el9_5"),
        ("kernel-core", "5.14.0-503.14.1.el9_5", "kernel", "5.14.0-503.14.1.el9_5"),
    ]
    var ix = Index()
    var rows: dict[str, list[Affect]] = {}
    rows["nginx"] = [
        Affect(
            ALMA,
            "nginx",
            "CVE-T-NGX",
            "ALSA-T:1",
            "introduced=0 fixed=2:1.26.3-9.module_el9.8.0+247+aa936373",
            "Important",
        ),
        Affect(
            ALMA,
            "nginx",
            "CVE-T-NGX",
            "ALSA-T:2",
            "introduced=0 fixed=2:1.20.1-30.el9_9.1.alma.1",
            "Important",
        ),
        Affect(
            ALMA,
            "nginx",
            "CVE-T-NGM",
            "ALSA-T:3",
            "introduced=0 fixed=2:1.24.0-4.module_el9.5.0+122",
            "Important",
        ),
    ]
    rows["nginx-core"] = [
        Affect(
            ALMA,
            "nginx-core",
            "CVE-T-NGX",
            "ALSA-T:2",
            "introduced=0 fixed=2:1.20.1-30.el9_9.1.alma.1",
            "Important",
        ),
    ]
    rows["kernel"] = [
        Affect(
            ALMA,
            "kernel",
            "CVE-T-K",
            "ALSA-T:4",
            "introduced=0 fixed=5.14.0-503.15.1.el9_5",
            "Important",
        ),
    ]
    rows["kernel-core"] = [
        Affect(
            ALMA,
            "kernel-core",
            "CVE-T-K",
            "ALSA-T:4",
            "introduced=0 fixed=5.14.0-503.15.1.el9_5",
            "Important",
        ),
    ]
    ix.rows[ALMA] = move rows
    ix.epss["CVE-T-NGX"] = 0.4
    c = default_config()
    xs = run(s, ix, Machine("internet", [], ""), c)
    ngx = find(xs, "CVE-T-NGX")
    assert ngx.finding.component == "nginx"
    assert ngx.finding.binaries == ["nginx", "nginx-core"]
    assert ngx.finding.fixed == "2:1.20.1-30.el9_9.1.alma.1"
    assert ngx.level == "CRITICAL"
    assert ngx.kind == "unknown"
    assert not has(xs, "CVE-T-NGM")
    k = find(xs, "CVE-T-K")
    assert k.finding.kernel
    assert k.finding.installed == "5.14.0-503.14.1.el9_5"
    assert k.finding.fix == "available"
    var n = 0
    for a in xs:
        if a.finding.vuln == "CVE-T-K":
            n += 1
    assert n == 1

def test_helpers():
    """Release names, kernel package names, foreign packages, streams,
    flaw types."""
    assert (
        ecosystem_of(parse("{\"os_id\": \"ubuntu\", \"os_version\": \"24.04\"}"), "")
        == "Ubuntu:24.04:LTS"
    )
    assert (
        ecosystem_of(parse("{\"os_id\": \"ubuntu\", \"os_version\": \"25.10\"}"), "")
        == "Ubuntu:25.10"
    )
    assert ecosystem_of(parse("{\"os_id\": \"debian\", \"os_version\": \"12\"}"), "") == "Debian:12"
    assert (
        ecosystem_of(parse("{\"os_id\": \"almalinux\", \"os_version\": \"9.8\"}"), "")
        == "AlmaLinux:9"
    )
    assert (
        ecosystem_of(parse("{\"os_id\": \"linuxmint\", \"os_version\": \"22.3\"}"), "")
        == "Ubuntu:24.04:LTS"
    )
    assert (
        ecosystem_of(parse("{\"os_id\": \"debian\", \"os_version\": \"12\"}"), "Debian:13")
        == "Debian:13"
    )
    assert kernel_osv_name("linux-signed-amd64") == "linux"
    assert kernel_osv_name("linux-signed") == "linux"
    assert kernel_osv_name("linux-signed-hwe-7.0") == "linux-hwe-7.0"
    assert kernel_osv_name("linux") == "linux"
    assert foreign_origin("Debian:12", "1.1.1w-0+deb11u2") == "from Debian 11"
    assert foreign_origin("Debian:12", "1:9.2p1-2+deb12u10") == ""
    assert foreign_origin("Debian:12", "3.0.20-1~deb12u2") == ""
    assert foreign_origin("Debian:12", "1:6.0.48-1+debian11") == "a third-party build (+debian11)"
    assert foreign_origin("Debian:12", "1:6.0.48-1+debian12") == "a third-party build (+debian12)"
    assert foreign_origin("Ubuntu:24.04:LTS", "1.1.1f-1ubuntu2.20~22.04.1") == "from Ubuntu 22.04"
    assert foreign_origin("Ubuntu:24.04:LTS", "7.0.0-44.44~24.04.1") == ""
    assert foreign_origin("Ubuntu:24.04:LTS", "1.9.15p5-3ubuntu5.24.04.5") == ""
    assert foreign_origin("Ubuntu:24.04:LTS", "2.6-1ubuntu0.22.04.3") == "from Ubuntu 22.04"
    assert foreign_origin("Ubuntu:24.04:LTS", "1.0~rc1-1") == ""
    assert same_stream("2:1.20.1-28.el9", "2:1.20.1-30.el9_9.1")
    assert not same_stream("2:1.20.1-28.el9", "2:1.26.3-9.module_el9.8.0+247")
    assert same_stream("2:1.24.0-1.module_el9.5.0+1", "2:1.24.0-4.module_el9.5.0+122")
    assert not same_stream("2:1.24.0-1.module_el9.5.0+1", "2:1.26.3-9.module_el9.8.0+247")
    assert kind_of("CVSS:3.1/AV:A/AC:L", false) == "remote"
    assert kind_of("CVSS:4.0/AV:P/AC:L", false) == "local"
    assert kind_of("", true) == "local"
    assert kind_of("", false) == "unknown"
