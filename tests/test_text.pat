"""Tests of the text helpers: words, hex, version comparison."""

from vigipat.text import words, lines_of, hex_value, version_cmp, rfind, unquote

def test_words():
    """Words split at runs of spaces and tabs."""
    assert words("  a\tb   c ") == ["a", "b", "c"]
    assert words("") == []
    assert lines_of("a\r\nb\n") == ["a", "b"]
    assert rfind("a:b:c", ":") == 3
    assert unquote("\"x y\"") == "x y"

def test_hex():
    """Hexadecimal text reads as /proc/net writes it."""
    assert hex_value("0016").unwrap() == 22
    assert hex_value("CB20").unwrap() == 52000
    assert hex_value("zz").is_none()

def test_version_cmp():
    """Kernel releases order as dpkg and rpm order them."""
    assert version_cmp("6.8.0-51-generic", "6.8.0-45-generic") == 1
    assert version_cmp("6.8.0-45-generic", "6.8.0-45-generic") == 0
    assert version_cmp("6.1.0-9-amd64", "6.1.0-18-amd64") == -1
    assert version_cmp("5.14.0-503.14.1.el9_5.x86_64", "5.14.0-427.13.1.el9_4.x86_64") == 1
    assert version_cmp("1.0~rc1", "1.0") == -1
    assert version_cmp("1.0", "1.0a") == -1
    assert version_cmp("1.10", "1.9") == 1
    assert version_cmp("6.14.0-37-generic", "7.0.0-44-generic") == -1
    assert version_cmp("1.0^git1", "1.0") == 1
    assert version_cmp("6.1.0-26-amd64", "6.1.0-26-amd64") == 0
    # rpm's own vectors (tests/rpmvercmp.at), as test_vercmp checks them
    assert version_cmp("2.0.1a", "2.0.1") == 1
    assert version_cmp("6.0.rc1", "6.0") == 1
    assert version_cmp("1b.fc17", "1.fc17") == -1
    assert version_cmp("1g.fc17", "1.fc17") == 1
    assert version_cmp("10.0001", "10.1") == 0
