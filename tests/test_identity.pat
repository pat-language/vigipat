"""Tests of the identity probe's parsers on the os-release of Ubuntu
24.04, Debian 12 and AlmaLinux 9."""

from vigipat.probe.identity import parse_os_release, parse_uptime, distro_family

def data(name: str) -> str:
    """A sample file of tests/data.

    name: its path under tests/data.
    returns: its text.
    """
    return read_file("tests/data/" + name).unwrap()

def test_ubuntu():
    """Ubuntu 24.04 is of the debian family."""
    os = parse_os_release(data("ubuntu2404/os-release"))
    assert os.id == "ubuntu"
    assert os.version_id == "24.04"
    assert os.version_codename == "noble"
    assert os.pretty_name == "Ubuntu 24.04.1 LTS"
    assert distro_family(os) == "debian"

def test_debian():
    """Debian 12 has no ID_LIKE and is its own family."""
    os = parse_os_release(data("debian12/os-release"))
    assert os.id == "debian" and os.version_id == "12" and os.version_codename == "bookworm"
    assert distro_family(os) == "debian"

def test_alma():
    """AlmaLinux 9 quotes every value and is of the rhel family."""
    os = parse_os_release(data("alma9/os-release"))
    assert os.id == "almalinux"
    assert os.version_id == "9.5"
    assert os.id_like == "rhel centos fedora"
    assert os.version_codename == ""
    assert distro_family(os) == "rhel"

def test_uptime():
    """/proc/uptime's first number, in whole seconds."""
    assert parse_uptime("350735.47 234388.90\n").unwrap() == 350735
    assert parse_uptime("").is_none()
