"""Tests of the ssh probe's parsers: `sshd -T` (Ubuntu 24.04),
sshd_config (Debian 12), authorized_keys with keys made by ssh-keygen,
whose fingerprints are `ssh-keygen -lf`'s."""

from vigipat.probe.ssh import (
    parse_sshd_t,
    parse_sshd_config,
    parse_authorized_keys,
    key_files,
    expand_includes,
)
from vigipat.ctx import new_ctx
from std.crypto import random_bytes, hexlify
from vigipat.probe.accounts import PasswdEntry

def data(name: str) -> str:
    """A sample file of tests/data.

    name: its path under tests/data.
    returns: its text.
    """
    return read_file("tests/data/" + name).unwrap()

def test_sshd_t():
    """The settings kept, several values for the repeated ones."""
    c = parse_sshd_t(data("ubuntu2404/sshd-T.txt"))
    assert c["passwordauthentication"] == ["yes"]
    assert c["permitrootlogin"] == ["without-password"]
    assert c["port"] == ["22"]
    assert c["listenaddress"] == ["[::]:22", "0.0.0.0:22"]
    assert c["allowusers"] == ["alice", "bob@10.200.0.*"]
    assert c["authorizedkeysfile"] == [".ssh/authorized_keys", ".ssh/authorized_keys2"]
    assert "subsystem" not in c and "maxsessions" not in c

def test_sshd_config():
    """The first value wins (the included file's, before the main
    file's), ports and AllowUsers accumulate, Match ends the global part."""
    c = parse_sshd_config(data("debian12/sshd_config.expanded"))
    assert c["passwordauthentication"] == ["no"]
    assert c["permitrootlogin"] == ["prohibit-password"]
    assert c["port"] == ["2222", "22"]
    assert c["allowusers"] == ["alice", "bob", "carol"]
    assert c["usepam"] == ["yes"]

def test_includes() throws IoError:
    """An Include's pattern brings its matching files in sorted order;
    one that matches nothing brings nothing.

    throws IoError: a file failed.
    """
    d = f"{getcwd()}/tmp/test-ssh-{hexlify(random_bytes(6))}"
    makedirs(d + "/conf.d")?
    write_file(d + "/conf.d/20-b.conf", "Port 2222\n")?
    write_file(d + "/conf.d/10-a.conf", "PasswordAuthentication no\n")?
    write_file(d + "/conf.d/README", "not read\n")?
    write_file(
        d + "/sshd_config",
        f"Include {d}/conf.d/*.conf\nInclude {d}/none/*.conf\nPort 22\n",
    )?
    var ctx = new_ctx()
    t = expand_includes(ctx, d + "/sshd_config", 0)
    assert t == "PasswordAuthentication no\nPort 2222\nPort 22", t
    assert len(ctx.errors) == 0
    remove_tree(d)?

def test_authorized_keys():
    """Four keys, options split, the bad line skipped, fingerprints and
    sizes as ssh-keygen gives them."""
    ks = parse_authorized_keys(data("authorized_keys"), "alice", "/home/alice/.ssh/authorized_keys")
    assert len(ks) == 4, f"{len(ks)}"
    assert ks[0].type == "ssh-ed25519" and ks[0].bits == 256 and ks[0].comment == "alice@laptop"
    assert (
        ks[0].fingerprint
        == "SHA256:DLOt9Uxg0sOF9oVc8bwMfrCKkLgaiB9L+cqKWuk9Xm4"
    ), ks[0].fingerprint
    assert ks[1].type == "ssh-rsa" and ks[1].bits == 3072
    assert ks[1].fingerprint == "SHA256:elHQwedG3gnamncVsME0EyMwyzizV12ZB2YiuWCY/3A"
    assert ks[1].options == ["from=\"10.200.0.0/24\"", "no-pty", "no-port-forwarding"]
    assert (
        ks[2].type == "ecdsa-sha2-nistp256"
        and ks[2].bits == 256
        and ks[2].comment == "deploy key"
    )
    assert ks[2].fingerprint == "SHA256:YfGoE2eKNsh+X2heoas5FXrQ9zpomaWbFzlcrHf049A"
    assert len(ks[2].options) == 2 and ks[2].options[1] == "restrict"
    assert ks[3].bits == 2048 and ks[3].comment == ""
    assert ks[3].fingerprint == "SHA256:w0I9iZIa2nehnsSD6wYMJfpY+pXg7VYSSOjbX6jrwUE"
    assert ks[0].user == "alice" and ks[0].file == "/home/alice/.ssh/authorized_keys"

def test_key_files():
    """AuthorizedKeysFile's tokens and relative paths."""
    u = PasswdEntry("bob", 1002, 1002, "/home/bob", "/bin/bash")
    fs = key_files([".ssh/authorized_keys", "/etc/ssh/keys/%u", "%h/.ssh/extra_%%", "none"], u)
    assert fs == ["/home/bob/.ssh/authorized_keys", "/etc/ssh/keys/bob", "/home/bob/.ssh/extra_%"]
