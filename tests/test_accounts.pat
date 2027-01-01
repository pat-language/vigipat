"""Tests of the accounts probe's parsers: passwd, group, shadow,
sudoers (Ubuntu 24.04 and AlmaLinux 9), and `last` in both time
formats."""

from vigipat.probe.accounts import (
    parse_passwd,
    parse_group,
    parse_shadow,
    group_members,
    parse_sudoers,
    parse_last,
)

def data(name: str) -> str:
    """A sample file of tests/data.

    name: its path under tests/data.
    returns: its text.
    """
    return read_file("tests/data/" + name).unwrap()

def test_passwd():
    """Login shells told from nologin, false and sync."""
    us = parse_passwd(data("ubuntu2404/passwd"))
    assert len(us) == 16
    names = [u.name for u in us if u.can_login()]
    assert (
        names
        == ["root", "postgres", "ubuntu", "alice", "bob", "carol", "deploy"]
    ), ", ".join(names)
    assert us[13].shell == "/usr/bin/zsh" and us[13].uid == 1002

def test_groups():
    """Members listed and members by primary group."""
    us = parse_passwd(data("ubuntu2404/passwd"))
    gs = parse_group(data("ubuntu2404/group"))
    assert group_members("sudo", gs, us) == ["alice", "deploy", "ubuntu"]
    assert group_members("docker", gs, us) == ["bob", "ubuntu"]
    assert group_members("wheel", gs, us) == []

def test_shadow():
    """The password state, the hash itself never kept."""
    s = parse_shadow(data("ubuntu2404/shadow"))
    assert s["root"] == "locked" and s["ubuntu"] == "locked" and s["deploy"] == "locked"
    assert s["alice"] == "set" and s["bob"] == "set"
    assert s["carol"] == "empty"

def test_sudoers_ubuntu():
    """Ubuntu's sudoers: four rules, a User_Alias over two lines, the
    includedir."""
    s = parse_sudoers(data("ubuntu2404/sudoers"), "/etc/sudoers")
    assert len(s.rules) == 4, f"{len(s.rules)}"
    assert s.rules[0].who == ["root"] and not s.rules[0].nopasswd and s.rules[0].commands == "ALL"
    assert s.rules[2].who == ["%sudo"]
    assert (
        s.rules[3].who == ["ADMINS", "deploy"]
        and s.rules[3].nopasswd
        and s.rules[3].commands == "SERVICES"
    )
    assert s.aliases["ADMINS"] == ["carol", "dave"]
    assert s.includes == ["/etc/sudoers.d"]

def test_sudoers_d():
    """cloud-init's rule: NOPASSWD for all."""
    s = parse_sudoers(
        data("ubuntu2404/sudoers.d-90-cloud-init-users"),
        "/etc/sudoers.d/90-cloud-init-users",
    )
    assert len(s.rules) == 1
    assert s.rules[0].who == ["ubuntu"] and s.rules[0].nopasswd and s.rules[0].commands == "ALL"

def test_sudoers_alma():
    """AlmaLinux's sudoers: `#includedir` is a directive, `# %wheel` a
    comment."""
    s = parse_sudoers(data("alma9/sudoers"), "/etc/sudoers")
    assert len(s.rules) == 2
    assert s.rules[1].who == ["%wheel"] and not s.rules[1].nopasswd
    assert s.includes == ["/etc/sudoers.d"]

def test_last_iso():
    """util-linux's ISO times: per user, the sessions since the date, the
    latest and the sources; reboots and older sessions left out."""
    ls = parse_last(data("ubuntu2404/last-iso.txt"), "2026-11-18")
    assert len(ls) == 3, f"{len(ls)}"
    assert ls[0].user == "alice" and ls[0].count == 2 and ls[0].last == "2026-12-15T09:12:01+01:00"
    assert ls[0].sources == ["10.200.0.6", "10.200.0.7"]
    assert ls[1].user == "bob" and ls[1].count == 1
    assert ls[2].user == "root" and ls[2].sources == ["0.0.0.0"]
    assert len(parse_last(data("ubuntu2404/last-iso.txt"), "")) == 4

def test_last_full():
    """`last -F`'s times read into the same summary."""
    ls = parse_last(data("debian12/last-F.txt"), "2026-11-18")
    assert len(ls) == 3
    assert ls[0].user == "alice" and ls[0].count == 2 and ls[0].last == "2026-12-15T09:12:01"
    assert ls[2].last == "2026-12-02T10:05:00"
