"""The containers probe: Docker and Podman, whether installed and
running, the running containers with what makes one dangerous
(privileged, host network or PID namespace, the Docker socket or / bound
in), and who may start containers."""

from std.json import (
    Json,
    JsonNull,
    JsonBool,
    JsonStr,
    JsonInt,
    JsonArray,
    JsonObject,
    json_loads,
    json_dumps,
)
from text import lines_of, before
from jx import jopt, jstrs
from ctx import Ctx
from probe.accounts import PasswdEntry, Group, group_members

@clone
class Container:
    """A running container.

    engine: `docker` or `podman`.
    id: its id, 12 characters.
    name: its name.
    image: its image.
    ports: its published ports as the engine writes them
        (`0.0.0.0:8080->80/tcp`).
    status: its status (`Up 2 weeks`).
    privileged: whether it runs privileged (false when unknown).
    network_mode: `host`, `bridge`, ... ("" when unknown).
    pid_mode: `host` when it shares the host's PID namespace.
    cap_add: the capabilities added.
    sensitive_mounts: the bound host paths that hand over the host
        (`/`, the Docker or Podman socket, /etc, /root, /var/run).
    """
    engine: str
    id: str
    name: str
    image: str
    ports: list[str]
    status: str
    privileged: bool
    network_mode: str
    pid_mode: str
    cap_add: list[str]
    sensitive_mounts: list[str]

    def to_json(self) -> Json:
        """The container as JSON.

        returns: an object with every field.
        """
        var o: dict[str, Json] = {}
        o["engine"] = JsonStr(self.engine)
        o["id"] = JsonStr(self.id)
        o["name"] = JsonStr(self.name)
        o["image"] = JsonStr(self.image)
        o["ports"] = jstrs(self.ports)
        o["status"] = JsonStr(self.status)
        o["privileged"] = JsonBool(self.privileged)
        o["network_mode"] = jopt(self.network_mode)
        o["pid_mode"] = jopt(self.pid_mode)
        o["cap_add"] = jstrs(self.cap_add)
        o["sensitive_mounts"] = jstrs(self.sensitive_mounts)
        return JsonObject(move o)

def jget(j: Json, key: str) -> str:
    """A string member, "" when absent or not a string.

    j: the object.
    key: the member.
    returns: the string.
    """
    return j.get(key).and_then(lambda v: v.as_str()).unwrap_or("")

def parse_docker_ps(text: str) -> list[Container] throws ValueError:
    """Read `docker ps --no-trunc --format '{{json .}}'`: one JSON object
    a line (`ID`, `Names`, `Image`, `Ports`, `Status`).

    text: the output.
    returns: the containers, their inspect fields unknown.
    throws ValueError: a line is not JSON.
    """
    var out: list[Container] = []
    for line in lines_of(text):
        if line.trim() == "":
            continue
        j = json_loads(line)
        ports_text = jget(j, "Ports")
        ports = [p.trim() for p in ports_text.split(",") if p.trim() != ""]
        out.append(
            Container(
                "docker",
                jget(j, "ID")[:12],
                jget(j, "Names"),
                jget(j, "Image"),
                move ports,
                jget(j, "Status"),
                false,
                "",
                "",
                [],
                [],
            ),
        )
    return out

def sensitive(path: str) -> bool:
    """Whether a bound host path hands the host to the container.

    path: the host path.
    returns: true for /, the engines' sockets, and the directories of
        the host's configuration and secrets.
    """
    for p in [
        "/",
        "/etc",
        "/root",
        "/var/run",
        "/run",
        "/var/run/docker.sock",
        "/run/docker.sock",
        "/run/podman/podman.sock",
        "/var/lib/docker",
        "/proc",
        "/sys",
        "/dev",
        "/boot",
        "/home",
    ]:
        if path == p or path == p + "/":
            return true
    return (
        path.ends_with("/docker.sock")
        or path.ends_with("/podman.sock")
        or path.ends_with("/containerd.sock")
    )

def apply_inspect(cs: var list[Container], text: str) throws ValueError:
    """Fill the containers' privileges from `docker inspect` or `podman
    inspect` (a JSON array: `Id`, `HostConfig.Privileged`,
    `HostConfig.NetworkMode`, `HostConfig.PidMode`, `HostConfig.CapAdd`,
    `Mounts[].Source`).

    cs: the containers, matched by id prefix.
    text: the output.
    throws ValueError: the text is not JSON.
    """
    doc = json_loads(text)
    for item in doc.as_list().unwrap_or([]):
        id = jget(item, "Id")
        hc = item.get("HostConfig").unwrap_or(JsonNull)
        for i in range(len(cs)):
            if cs[i].id != "" and id.starts_with(cs[i].id):
                cs[i].privileged = hc.get("Privileged").and_then(lambda v: v.as_bool()).unwrap_or(
                    false,
                )
                cs[i].network_mode = jget(hc, "NetworkMode")
                cs[i].pid_mode = jget(hc, "PidMode")
                var caps: list[str] = []
                for c in hc.get("CapAdd").and_then(lambda v: v.as_list()).unwrap_or([]):
                    caps.append(c.as_str().unwrap_or(""))
                cs[i].cap_add = move caps
                var mounts: list[str] = []
                for m in item.get("Mounts").and_then(lambda v: v.as_list()).unwrap_or([]):
                    src = jget(m, "Source")
                    if sensitive(src) and src not in mounts:
                        mounts.append(src)
                cs[i].sensitive_mounts = move mounts

def parse_podman_ps(text: str) -> list[Container] throws ValueError:
    """Read `podman ps --format json`: an array of containers (`Id`,
    `Names` an array, `Image`, `Ports` an array of `host_ip`,
    `host_port`, `container_port`, `protocol`, `Status`).

    text: the output.
    returns: the containers, their inspect fields unknown.
    throws ValueError: the text is not JSON.
    """
    doc = json_loads(text)
    var out: list[Container] = []
    for j in doc.as_list().unwrap_or([]):
        var names: list[str] = []
        for n in j.get("Names").and_then(lambda v: v.as_list()).unwrap_or([]):
            names.append(n.as_str().unwrap_or(""))
        var ports: list[str] = []
        for p in j.get("Ports").and_then(lambda v: v.as_list()).unwrap_or([]):
            host_ip = jget(p, "host_ip")
            hp = p.get("host_port").and_then(lambda v: v.as_int()).unwrap_or(0)
            cp = p.get("container_port").and_then(lambda v: v.as_int()).unwrap_or(0)
            proto = jget(p, "protocol")
            ip = host_ip if host_ip != "" else "0.0.0.0"
            ports.append(f"{ip}:{hp}->{cp}/{proto}")
        out.append(
            Container(
                "podman",
                jget(j, "Id")[:12],
                ",".join(names),
                jget(j, "Image"),
                move ports,
                jget(j, "Status"),
                false,
                "",
                "",
                [],
                [],
            ),
        )
    return out

def parse_subid(text: str) -> list[str]:
    """The users given subordinate ids in /etc/subuid (`user:start:count`),
    who may run rootless containers.

    text: the file's text.
    returns: the users, in file order.
    """
    var out: list[str] = []
    for line in lines_of(text):
        u = before(line.trim(), ":")
        if u != "" and not u.starts_with("#") and u not in out:
            out.append(u)
    return out

def running_commands(ctx: var Ctx) -> set[str]:
    """The command names of the running processes, from /proc/<pid>/comm
    (readable by every user).

    ctx: the collection's context.
    returns: the names.
    """
    var out: set[str] = set()
    for n in ctx.list("containers", "/proc"):
        if n.parse_int().is_some():
            match read_file("/proc/" + n + "/comm"):
                case Ok(t):
                    out.add(t.trim())
                case Err(_):
                    pass
    return out

def collect_containers(ctx: var Ctx, users: list[PasswdEntry], groups: list[Group]) -> Json:
    """Collect Docker's and Podman's state.

    ctx: the collection's context.
    users: the accounts.
    groups: the groups.
    returns: the containers section.
    """
    procs = running_commands(ctx)
    docker = ctx.which("docker").is_some()
    dockerd = "dockerd" in procs
    podman = ctx.which("podman").is_some()
    var containers: list[Container] = []
    if docker and dockerd:
        match ctx.run("containers", ["docker", "ps", "--no-trunc", "--format", "{{json .}}"]):
            case Some(t):
                try:
                    var cs = parse_docker_ps(t)
                    if len(cs) > 0:
                        var argv = ["docker", "inspect"]
                        for c in cs:
                            argv.append(c.id)
                        match ctx.run("containers", argv):
                            case Some(t2):
                                apply_inspect(cs, t2)
                            case None:
                                pass
                    containers.extend(cs)
                except ValueError as e:
                    ctx.fail("containers", "docker ps", e.message())
            case None:
                pass
    if podman:
        match ctx.run("containers", ["podman", "ps", "--format", "json"]):
            case Some(t):
                try:
                    var cs = parse_podman_ps(t)
                    if len(cs) > 0:
                        var argv = ["podman", "inspect"]
                        for c in cs:
                            argv.append(c.id)
                        match ctx.run("containers", argv):
                            case Some(t2):
                                apply_inspect(cs, t2)
                            case None:
                                pass
                    containers.extend(cs)
                except ValueError as e:
                    ctx.fail("containers", "podman ps", e.message())
            case None:
                pass
    var subuid: list[str] = []
    match ctx.read("containers", "/etc/subuid", missing_ok = true):
        case Some(t):
            subuid = parse_subid(t)
        case None:
            pass
    var o: dict[str, Json] = {}
    o["docker_installed"] = JsonBool(docker)
    o["docker_running"] = JsonBool(dockerd)
    o["docker_group"] = jstrs(group_members("docker", groups, users))
    o["podman_installed"] = JsonBool(podman)
    o["containerd_running"] = JsonBool("containerd" in procs)
    o["rootless_users"] = jstrs(subuid)
    o["running"] = JsonArray([c.to_json() for c in containers])
    return JsonObject(move o)
