"""Tests of the containers probe's parsers: `docker ps` and `docker
inspect` (Ubuntu 24.04), `podman ps` and /etc/subuid (AlmaLinux 9)."""

from vigipat.probe.containers import (
    parse_docker_ps,
    apply_inspect,
    parse_podman_ps,
    parse_subid,
    sensitive,
)

def data(name: str) -> str:
    """A sample file of tests/data.

    name: its path under tests/data.
    returns: its text.
    """
    return read_file("tests/data/" + name).unwrap()

def test_docker() throws ValueError:
    """Three containers; inspect marks the privileged one, the host
    network and PID namespace, and the sensitive mounts.

    throws ValueError: a sample is not JSON.
    """
    var cs = parse_docker_ps(data("ubuntu2404/docker-ps.txt"))
    assert len(cs) == 3
    assert cs[0].id == "3f9c2a1b7d4e" and cs[0].name == "web" and cs[0].image == "nginx:1.27"
    assert cs[0].ports == ["0.0.0.0:8080->80/tcp", ":::8080->80/tcp"]
    assert cs[1].ports == []
    apply_inspect(cs, data("ubuntu2404/docker-inspect.json"))
    assert not cs[0].privileged and cs[0].network_mode == "bridge" and cs[0].sensitive_mounts == []
    assert (
        cs[1].network_mode == "host"
        and cs[1].pid_mode == "host"
        and cs[1].cap_add == ["SYS_TIME"]
    )
    assert cs[1].sensitive_mounts == ["/"]
    assert cs[2].privileged and cs[2].sensitive_mounts == ["/var/run/docker.sock"]

def test_podman() throws ValueError:
    """Podman's array, its ports written as Docker writes them.

    throws ValueError: the sample is not JSON.
    """
    cs = parse_podman_ps(data("alma9/podman-ps.json"))
    assert len(cs) == 1
    assert cs[0].engine == "podman" and cs[0].name == "cache" and cs[0].id == "5d2c7e9a1f3b"
    assert cs[0].ports == ["127.0.0.1:6379->6379/tcp", "0.0.0.0:18001->8001/tcp"]

def test_subuid():
    """The users allowed rootless containers."""
    assert parse_subid(data("alma9/subuid")) == ["alice", "bob"]

def test_sensitive():
    """The host paths that hand over the host."""
    assert sensitive("/") and sensitive("/var/run/docker.sock") and sensitive("/etc")
    assert not sensitive("/srv/web") and not sensitive("/var/lib/docker/volumes/x/_data")
