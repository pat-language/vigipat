"""Tests of the packages probe's parsers on dpkg-query output (Ubuntu
24.04, Debian 12) and rpm output (AlmaLinux 9)."""

from vigipat.probe.packages import parse_dpkg, parse_rpm, split_source_rpm, Package

def data(name: str) -> str:
    """A sample file of tests/data.

    name: its path under tests/data.
    returns: its text.
    """
    return read_file("tests/data/" + name).unwrap()

def find(pkgs: list[Package], name: str) -> Package:
    """The package of a name.

    pkgs: the packages.
    name: the name.
    returns: the first package of that name.
    """
    for p in pkgs:
        if p.name == name:
            return p.clone()
    assert false, f"no package {name}"
    return Package("", "", "", "", "")

def test_dpkg_ubuntu():
    """Installed packages kept, `rc` and `un` left out, sources read."""
    pkgs = parse_dpkg(data("ubuntu2404/dpkg-query.txt"))
    assert len(pkgs) == 10, f"{len(pkgs)}"
    ssl = find(pkgs, "libssl3t64")
    assert ssl.source == "openssl" and ssl.version == "3.0.13-0ubuntu3.4" and ssl.arch == "amd64"
    ssh = find(pkgs, "openssh-server")
    assert ssh.version == "1:9.6p1-3ubuntu13.5" and ssh.source_version == "1:9.6p1-3ubuntu13.5"
    for p in pkgs:
        assert p.name != "telnet" and p.name != "linux-image-6.8.0-40-generic"

def test_dpkg_debian():
    """A held package (`hi`) is installed; a signed kernel's source
    version differs from its own."""
    pkgs = parse_dpkg(data("debian12/dpkg-query.txt"))
    assert len(pkgs) == 6
    assert find(pkgs, "sudo").version == "1.9.13p3-1+deb12u1"
    k = find(pkgs, "linux-image-6.1.0-28-amd64")
    assert k.source == "linux-signed-amd64" and k.source_version == "6.1.119+1"
    assert find(pkgs, "libc6").source == "glibc"

def test_rpm_alma():
    """Epochs prefixed, gpg-pubkey left out, sources from the source rpm."""
    pkgs = parse_rpm(data("alma9/rpm-qa.txt"))
    assert len(pkgs) == 7, f"{len(pkgs)}"
    ssl = find(pkgs, "openssl-libs")
    assert ssl.version == "1:3.2.2-6.el9_5"
    assert ssl.source == "openssl" and ssl.source_version == "1:3.2.2-6.el9_5"
    ssh = find(pkgs, "openssh-server")
    assert ssh.version == "8.7p1-43.el9.alma.1" and ssh.source == "openssh"
    assert find(pkgs, "tzdata").arch == "noarch"
    assert pkgs[0].name == "bash"

def test_source_rpm():
    """A source rpm's name splits at its last two dashes."""
    n, v = split_source_rpm("python3-libs-3.9.18-3.el9.src.rpm")
    assert n == "python3-libs" and v == "3.9.18-3.el9"
    n2, v2 = split_source_rpm("(none)")
    assert n2 == "" and v2 == ""
