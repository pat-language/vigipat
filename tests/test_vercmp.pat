"""Version comparison against dpkg's and rpm's own test vectors, and
real pairs from the fleet's distributions."""

from vigipat.vercmp import (
    dpkg_cmp,
    rpm_cmp,
    rpm_vercmp,
    dpkg_verrevcmp,
    split_evr,
    pkg_version_cmp,
    pkg_cmp,
)

def check_dpkg(a: str, b: str, want: int):
    """Assert a dpkg comparison both ways.

    a: the first version.
    b: the second version.
    want: the expected result of a against b.
    """
    got = dpkg_cmp(a, b)
    if got != want:
        eprint(f"dpkg_cmp({a}, {b}) = {got}, want {want}")
    assert got == want
    assert dpkg_cmp(b, a) == -want

def check_rpm(a: str, b: str, want: int):
    """Assert an rpmvercmp comparison both ways.

    a: the first version.
    b: the second version.
    want: the expected result of a against b.
    """
    got = rpm_vercmp(a, b)
    if got != want:
        eprint(f"rpm_vercmp({a}, {b}) = {got}, want {want}")
    assert got == want
    assert rpm_vercmp(b, a) == -want

def test_dpkg_vectors():
    """lib/dpkg/t/t-version.c and the Debian policy's examples (5.6.12)."""
    # equality, the epoch, the upstream version, the revision
    check_dpkg("0:0-0", "0:0-0", 0)
    check_dpkg("0:0-00", "0:00-0", 0)
    check_dpkg("1:2-3", "1:2-3", 0)
    check_dpkg("0:0-0", "1:0-0", -1)
    check_dpkg("0:a-0", "0:b-0", -1)
    check_dpkg("1:a-0", "1:b-0", -1)
    check_dpkg("0:0-a", "0:0-b", -1)
    check_dpkg("1:a-1", "1:a-0", 1)
    check_dpkg("0:a-0", "a-0", 0)
    # the tilde sorts before anything, even the end: ~~ < ~~a < ~ < "" < a
    assert dpkg_verrevcmp("~~", "~~a") == -1
    assert dpkg_verrevcmp("~~a", "~") == -1
    assert dpkg_verrevcmp("~", "") == -1
    assert dpkg_verrevcmp("", "a") == -1
    check_dpkg("1.0~rc1", "1.0", -1)
    check_dpkg("1.0~rc1-1", "1.0-1", -1)
    check_dpkg("1.0~~", "1.0~", -1)
    check_dpkg("1.0~~a", "1.0~", -1)
    check_dpkg("1.0~~", "1.0~~a", -1)
    # letters before the other characters, and after the end
    check_dpkg("1.0", "1.0a", -1)
    check_dpkg("1.0a", "1.0+", -1)
    check_dpkg("1.0", "1.0+b1", -1)
    check_dpkg("1.0", "1.0.", -1)
    check_dpkg("1.0+dfsg-1", "1.0-1", 1)
    # digit runs as numbers, leading zeros ignored
    check_dpkg("1.0", "1.00", 0)
    check_dpkg("1.10", "1.9", 1)
    check_dpkg("1.002", "1.2", 0)
    check_dpkg("1.2-1", "1.2-1ubuntu1", -1)
    check_dpkg("2:1.0", "10.0", 1)
    # no revision against a revision
    check_dpkg("1.0", "1.0-0", 0)
    check_dpkg("1.0", "1.0-1", -1)
    # a hyphen in the upstream version: the revision is after the last
    check_dpkg("1.0-beta-1", "1.0-beta-2", -1)
    check_dpkg("1.0-beta-1", "1.0-alpha-9", 1)

def test_dpkg_real_pairs():
    """Pairs from the fleet's Debian and Ubuntu machines and advisories."""
    check_dpkg("1:9.6p1-3ubuntu13.20", "1:9.6p1-3ubuntu13.3", 1)
    check_dpkg("1:9.2p1-2+deb12u10", "1:9.2p1-2+deb12u3", 1)
    check_dpkg("2.39-0ubuntu8.12", "2.39-0ubuntu8.13", -1)
    check_dpkg("3.0.20-1~deb12u2", "3.0.20-1", -1)
    check_dpkg("3.0.20-1~deb12u2", "3.0.20-1~deb12u1", 1)
    check_dpkg("1.9.15p5-3ubuntu5.24.04.5", "1.9.15p5-3ubuntu5.24.04.1", 1)
    check_dpkg("6.8.0-155.155", "6.8.0-139.139", 1)
    check_dpkg("7.0.0-44.44~24.04.1", "7.0.0-44.44", -1)
    check_dpkg("6.1.180-1", "6.1.119-1", 1)
    check_dpkg("5.2.15-2+b13", "5.2.15-2", 1)
    check_dpkg("2.36-9+deb12u14", "2.36-9+deb12u9", 1)

def test_rpm_vectors():
    """rpm's tests/rpmvercmp.at."""
    check_rpm("1.0", "1.0", 0)
    check_rpm("1.0", "2.0", -1)
    check_rpm("2.0.1", "2.0.1", 0)
    check_rpm("2.0", "2.0.1", -1)
    check_rpm("2.0.1a", "2.0.1a", 0)
    check_rpm("2.0.1a", "2.0.1", 1)
    check_rpm("5.5p1", "5.5p1", 0)
    check_rpm("5.5p1", "5.5p2", -1)
    check_rpm("5.5p10", "5.5p10", 0)
    check_rpm("5.5p1", "5.5p10", -1)
    check_rpm("10xyz", "10.1xyz", -1)
    check_rpm("xyz10", "xyz10", 0)
    check_rpm("xyz10", "xyz10.1", -1)
    check_rpm("xyz.4", "xyz.4", 0)
    check_rpm("xyz.4", "8", -1)
    check_rpm("xyz.4", "2", -1)
    check_rpm("5.5p2", "5.6p1", -1)
    check_rpm("5.6p1", "6.5p1", -1)
    check_rpm("6.0.rc1", "6.0", 1)
    check_rpm("10b2", "10a1", 1)
    check_rpm("10a2", "10b2", -1)
    check_rpm("1.0aa", "1.0aa", 0)
    check_rpm("1.0a", "1.0aa", -1)
    check_rpm("10.0001", "10.0001", 0)
    check_rpm("10.0001", "10.1", 0)
    check_rpm("10.0001", "10.0039", -1)
    check_rpm("4.999.9", "5.0", -1)
    check_rpm("20101121", "20101121", 0)
    check_rpm("20101121", "20101122", -1)
    check_rpm("2_0", "2_0", 0)
    check_rpm("2.0", "2_0", 0)
    check_rpm("a", "a", 0)
    check_rpm("a+", "a+", 0)
    check_rpm("a+", "a_", 0)
    check_rpm("+a", "+a", 0)
    check_rpm("+a", "_a", 0)
    check_rpm("+_", "+_", 0)
    check_rpm("_+", "+_", 0)
    check_rpm("+", "_", 0)
    check_rpm("1.0~rc1", "1.0~rc1", 0)
    check_rpm("1.0~rc1", "1.0", -1)
    check_rpm("1.0~rc1", "1.0~rc2", -1)
    check_rpm("1.0~rc1~git123", "1.0~rc1~git123", 0)
    check_rpm("1.0~rc1~git123", "1.0~rc1", -1)
    check_rpm("1.0^", "1.0^", 0)
    check_rpm("1.0^", "1.0", 1)
    check_rpm("1.0^git1", "1.0^git1", 0)
    check_rpm("1.0^git1", "1.0", 1)
    check_rpm("1.0^git1", "1.0^git2", -1)
    check_rpm("1.0^git1", "1.01", -1)
    check_rpm("1.0^20160101", "1.0^20160101", 0)
    check_rpm("1.0^20160101", "1.0.1", -1)
    check_rpm("1.0^20160101^git1", "1.0^20160101^git1", 0)
    check_rpm("1.0^20160102", "1.0^20160101^git1", 1)
    check_rpm("1.0~rc1^git1", "1.0~rc1^git1", 0)
    check_rpm("1.0~rc1^git1", "1.0~rc1", 1)
    check_rpm("1.0^git1~pre", "1.0^git1~pre", 0)
    check_rpm("1.0^git1", "1.0^git1~pre", 1)
    check_rpm("1b.fc17", "1b.fc17", 0)
    check_rpm("1b.fc17", "1.fc17", -1)
    check_rpm("1g.fc17", "1g.fc17", 0)
    check_rpm("1g.fc17", "1.fc17", 1)

def test_rpm_evr():
    """Epoch, version and release, and pairs from AlmaLinux 9."""
    assert rpm_cmp("1:3.5.5-6.el9_8", "1:3.0.7-28.el9_4") == 1
    assert rpm_cmp("1:3.0.7-27.el9", "1:3.0.7-28.el9_4") == -1
    assert rpm_cmp("1:1.0-1", "2.0-1") == 1
    assert rpm_cmp("0:2.0-1", "2.0-1") == 0
    assert rpm_cmp("9.9p1-9.el9_8.alma.1", "8.7p1-38.el9_4.1") == 1
    assert rpm_cmp("5.14.0-687.36.1.el9_8", "5.14.0-611.13.1.el9_7") == 1
    assert rpm_cmp("5.14.0-503.23.2.el9_5", "5.14.0-503.31.1.el9_5") == -1
    assert rpm_cmp("2.34-275.el9_8", "2.34-100.el9_4.2") == 1
    # a release on one side only: the versions decide
    assert rpm_cmp("1.0", "1.0-5") == 0
    e = split_evr("12:1.2-3-4")
    assert e.epoch == 12
    assert e.version == "1.2-3"
    assert e.release == "4"

def check_pkg(a: str, b: str, want: int):
    """Assert a pkg comparison both ways.

    a: the first version.
    b: the second version.
    want: the expected result of a against b.
    """
    got = pkg_version_cmp(a, b)
    if got != want:
        eprint(f"pkg_version_cmp({a}, {b}) = {got}, want {want}")
    assert got == want
    assert pkg_version_cmp(b, a) == -want

def test_pkg_rules():
    """pkg's own rules (libpkg/pkg_version.c's comment): missing
    components are 0, letters after a number sort after it, stages
    before it, `pl` before every letter, `*` lowest, separators other
    than the dot count as dots; then the revision and the epoch."""
    check_pkg("10", "10.0.0", 0)
    check_pkg("10", "10a", -1)
    check_pkg("10a", "10b", -1)
    check_pkg("10alpha", "10", -1)
    check_pkg("10.a", "10", -1)
    check_pkg("a", "0", -1)
    check_pkg("pl11", "alpha3", -1)
    check_pkg("alpha3", "0.1beta2", -1)
    check_pkg("0.1beta2", "0.1.b2", 0)
    check_pkg("0.1beta2", "0.1", -1)
    check_pkg("1.d2", "1.dev2", 0)
    check_pkg("1.dev2", "1.Development2", 0)
    check_pkg("2.*", "2pl1", -1)
    check_pkg("2pl1", "2alpha3", -1)
    check_pkg("2alpha3", "2.9f7", -1)
    check_pkg("2.9f7", "3.*", -1)
    check_pkg("10..1", "10.1", 0)
    check_pkg("10a1b2", "10a1.b2", 0)
    check_pkg("1.0:2003.09.16", "1.0.2003.09.16", 0)
    check_pkg("1.0.1:2003.09.16", "1.0:2003.09.16", -1)
    check_pkg("1.0rc1", "1.0", -1)
    check_pkg("1.0rc1", "1.0beta9", 1)

def test_pkg_ports():
    """Real port versions: the revision after `_`, the epoch after `,`
    outranking both."""
    check_pkg("1.26.3", "1.26.3_1", -1)
    check_pkg("1.26.3_2", "1.26.10", -1)
    check_pkg("3.0.15_1,1", "3.1.0", 1)
    check_pkg("3.0.15,1", "3.0.15_1,1", -1)
    check_pkg("2.11.1_1", "2.11.1_1", 0)
    check_pkg("9.9p2", "9.9p1", 1)
    check_pkg("1.1.1w,1", "1.1.1v,1", 1)
    check_pkg("14.2_5", "14.2_10", -1)
    check_pkg("15.1_1", "14.2_10", 1)
    check_pkg("25.7.11_1", "25.7.9", 1)
    assert pkg_cmp("pkg", "1.0a", "1.0") == 1
