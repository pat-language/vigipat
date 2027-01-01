"""What changed between two profiles of a machine, in words, for its
history: packages, kernel, listening sockets, accounts, administrators,
ssh keys and settings, sudo rules, containers. Times and counters that
change on every collection (`collected_at`, the uptime) are left out."""

from std.json import Json, JsonNull, json_dumps
from osv import jstr, jlist, jobj

# the most package changes listed one by one; beyond, a count
MAX_PACKAGE_LINES = 40

def section(p: Json, name: str) -> Json:
    """A profile's section.

    p: the profile.
    name: the section.
    returns: it, null when absent.
    """
    return jobj(p, name)

def package_map(p: Json) -> dict[str, str]:
    """A profile's packages, `name:arch` (`name` alone for the first
    architecture seen) to version.

    p: the profile.
    returns: the map.
    """
    var out: dict[str, str] = {}
    for pk in jlist(section(p, "packages"), "list"):
        out[jstr(pk, "name") + ":" + jstr(pk, "arch")] = jstr(pk, "version")
    return out

def set_changes(label: str, old: list[str], new: list[str], out: var list[str]):
    """The items added and removed between two lists, in words.

    label: what the items are (`listening`).
    old: the old items.
    new: the new items.
    out: the changes, appended to.
    """
    o = set(old)
    n = set(new)
    for x in new:
        if not (x in o):
            out.append(f"{label} added: {x}")
    for x in old:
        if not (x in n):
            out.append(f"{label} removed: {x}")

def listening_items(p: Json) -> list[str]:
    """A profile's listening sockets, one text each.

    p: the profile.
    returns: `tcp 0.0.0.0:22 sshd`, sorted, each once.
    """
    var out: list[str] = []
    for l in jlist(section(p, "network"), "listening"):
        var procs: list[str] = []
        for pr in jlist(l, "processes"):
            n = jstr(pr, "name")
            if not (n in procs):
                procs.append(n)
        port = jobj(l, "port").as_int().unwrap_or(0)
        s = f"{jstr(l, "proto")} {jstr(l, "address")}:{port} {",".join(procs)}"
        if not (s in out):
            out.append(s)
    return sorted(out)

def login_items(p: Json) -> list[str]:
    """A profile's accounts able to log in.

    p: the profile.
    returns: `name (shell, password state)`.
    """
    return [f"{jstr(u, "name")} ({jstr(u, "shell")}, password {jstr(u, "password")})" for u in jlist(section(p, "accounts"), "login_users")]

def admin_items(p: Json) -> list[str]:
    """A profile's administrators, by group.

    p: the profile.
    returns: `group: member`.
    """
    var out: list[str] = []
    groups = jobj(section(p, "accounts"), "admin_groups")
    for g, members in groups.as_dict().unwrap_or({}).items():
        for m in members.as_list().unwrap_or([]):
            out.append(g + ": " + m.as_str().unwrap_or(""))
    return out

def key_items(p: Json) -> list[str]:
    """A profile's ssh authorized keys.

    p: the profile.
    returns: `user type fingerprint comment`.
    """
    return [f"{jstr(k, "user")} {jstr(k, "type")} {jstr(k, "fingerprint")} {jstr(k, "comment")}".trim() for k in jlist(section(p, "ssh"), "authorized_keys")]

def ssh_items(p: Json) -> list[str]:
    """A profile's sshd settings.

    p: the profile.
    returns: `setting values`.
    """
    var out: list[str] = []
    cfg = jobj(section(p, "ssh"), "config")
    for k, v in cfg.as_dict().unwrap_or({}).items():
        out.append(
            k + " " + " ".join([x.as_str().unwrap_or("") for x in v.as_list().unwrap_or([])]),
        )
    return out

def sudo_items(p: Json) -> list[str]:
    """A profile's sudo rules.

    p: the profile.
    returns: `who: commands (file)`.
    """
    var out: list[str] = []
    for r in jlist(section(p, "accounts"), "sudo_rules"):
        who = json_dumps(jobj(r, "who"))
        cmds = json_dumps(jobj(r, "commands"))
        np = " NOPASSWD" if jobj(r, "nopasswd").as_bool().unwrap_or(false) else ""
        out.append(f"{who}{np}: {cmds} ({jstr(r, "file")})")
    return out

def container_items(p: Json) -> list[str]:
    """A profile's running containers.

    p: the profile.
    returns: `engine name image`.
    """
    return [f"{jstr(c, "engine")} {jstr(c, "name")} {jstr(c, "image")}" for c in jlist(section(p, "containers"), "running")]

def strs(j: Json) -> list[str]:
    """An array of strings.

    j: the array.
    returns: its strings.
    """
    return [x.as_str().unwrap_or("") for x in j.as_list().unwrap_or([])]

def profile_changes(old: Json, new: Json) -> list[str]:
    """The changes between two profiles of one machine.

    old: the previous profile.
    new: the new one.
    returns: the changes in words, none when nothing that matters
        changed.
    """
    var out: list[str] = []
    oi = section(old, "identity")
    ni = section(new, "identity")
    for k in ["hostname", "os_version", "agent_version", "agent_root"]:
        a = json_dumps(jobj(oi, k))
        b = json_dumps(jobj(ni, k))
        if a != b:
            out.append(f"{k}: {a} -> {b}")
    ok = section(old, "kernel")
    nk = section(new, "kernel")
    if jstr(ok, "running") != jstr(nk, "running") or jstr(ok, "build") != jstr(nk, "build"):
        out.append(f"kernel running: {jstr(ok, "running")} -> {jstr(nk, "running")}")
    a = jobj(ok, "reboot_pending").as_bool().unwrap_or(false)
    b = jobj(nk, "reboot_pending").as_bool().unwrap_or(false)
    if a != b:
        out.append(f"reboot pending: {a} -> {b}")
    set_changes(
        "kernel installed",
        [jstr(x, "release") for x in jlist(ok, "installed")],
        [jstr(x, "release") for x in jlist(nk, "installed")],
        out,
    )
    set_changes(
        "sysctl",
        [f"{k}={v.as_str().unwrap_or("")}" for k, v in jobj(ok, "sysctl").as_dict().unwrap_or({}).items()],
        [f"{k}={v.as_str().unwrap_or("")}" for k, v in jobj(nk, "sysctl").as_dict().unwrap_or({}).items()],
        out,
    )
    # packages
    op = package_map(old)
    np = package_map(new)
    var pk: list[str] = []
    for name, v in np.items():
        match op.get(name):
            case Some(ov):
                if ov != v:
                    pk.append(f"package upgraded: {name} {ov} -> {v}")
            case None:
                pk.append(f"package installed: {name} {v}")
    for name, v in op.items():
        if not (name in np):
            pk.append(f"package removed: {name} {v}")
    if len(pk) > MAX_PACKAGE_LINES:
        out.extend(pk[:MAX_PACKAGE_LINES])
        out.append(f"... and {len(pk) - MAX_PACKAGE_LINES} more package changes")
    else:
        out.extend(move pk)
    set_changes("listening", listening_items(old), listening_items(new), out)
    set_changes("login account", login_items(old), login_items(new), out)
    set_changes("administrator", admin_items(old), admin_items(new), out)
    set_changes(
        "docker group",
        strs(jobj(section(old, "containers"), "docker_group")),
        strs(jobj(section(new, "containers"), "docker_group")),
        out,
    )
    set_changes("ssh key", key_items(old), key_items(new), out)
    set_changes("sshd setting", ssh_items(old), ssh_items(new), out)
    set_changes("sudo rule", sudo_items(old), sudo_items(new), out)
    set_changes("container", container_items(old), container_items(new), out)
    return out
