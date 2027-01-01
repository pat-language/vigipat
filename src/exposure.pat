"""A machine's exposure, read from its profile: who can run code on it,
what listens and where it is reachable from. The level rules
(levels.pat) weigh these facts."""

from std.json import Json, JsonNull
from osv import jstr, jlist, jobj
from config import Machine, parse_socket
from reach import Firewall, firewall_of, port_reach

@clone
class Listener:
    """A listening socket.

    proto: `tcp` or `udp`.
    address: the local address.
    port: the port.
    scope: `any`, `loopback` or `address`.
    processes: the names of the processes holding it.
    reach: where it is reachable from, beyond the loopback: `internet`,
        `vpn`, `internal`, `restricted` (listed sources only) or
        `filtered` (not opened by the host firewall); "" on the loopback.
    why: how the reach was found (the host firewall, the configuration).
    """
    proto: str
    address: str
    port: int
    scope: str
    processes: list[str]
    reach: str = ""
    why: str = ""

@clone
class Exposure:
    """What the level rules weigh on a machine.

    host: the machine.
    users: the accounts able to log in that are not administrators
        (their shell allows a login, and their password is not locked,
        or they have an ssh key without a forced command).
    admins: the administrators (root, the sudo, wheel and admin groups).
    docker_users: the docker group's members who are not administrators:
        the daemon is root, so they are root too.
    recent_logins: the accounts that logged in over the last 30 days.
    containers: the running containers.
    privileged_containers: those running privileged or with the host's
        processes or a sensitive mount.
    rootless_users: the users who may run rootless containers.
    userns_open: whether unprivileged users may create user namespaces
        (what many kernel exploits need).
    listeners: the listening sockets.
    reach: where the machine's services are reachable from (`internet`,
        `vpn`, `internal`) as the configuration declares, "" when it
        does not: each socket's reach is then the host firewall's.
    internet_ports: the ports the configuration declares reachable
        from the internet.
    reboot_pending: whether the kernel or libraries wait for a reboot.
    app_services: the processes that run application code (web
        applications, interpreters) and serve the network: listening
        beyond the loopback, or on it behind a web front that does. A
        flaw in the application gives a foothold for a local flaw.
    """
    host: str
    users: list[str]
    admins: list[str]
    docker_users: list[str]
    recent_logins: list[str]
    containers: int
    privileged_containers: int
    rootless_users: list[str]
    userns_open: bool
    listeners: list[Listener]
    reach: str
    internet_ports: list[int]
    reboot_pending: bool
    app_services: list[str]

# the processes that run application code when they serve the network
APP_PROCESSES = [
    "php-fpm",
    "httpd",
    "apache2",
    "node",
    "java",
    "python",
    "ruby",
    "perl",
    "gunicorn",
    "uwsgi",
    "puma",
    "tomcat",
    "dotnet",
    "beam.smp",
]

# the reverse proxies that pass the network's requests to applications
# listening on the loopback
WEB_FRONTS = ["nginx", "apache2", "httpd", "haproxy", "caddy", "traefik", "envoy"]

def strs(j: Json) -> list[str]:
    """An array of strings.

    j: the array.
    returns: its strings.
    """
    return [x.as_str().unwrap_or("") for x in j.as_list().unwrap_or([])]

def listener_reach(fw: Firewall, decl: Machine, proto: str, address: str, port: int) -> (str, str):
    """Where a socket listening beyond the loopback is reachable from: the
    configuration's declaration when it makes one, else the host
    firewall's (reach.pat), else the VPN.

    fw: the machine's firewall.
    decl: the machine's declaration.
    proto: `tcp` or `udp`.
    address: the socket's address.
    port: its port.
    returns: the reach and how it was found.
    """
    declared = "declared in the dashboard" if decl.source == "dashboard" else "declared in the configuration"
    if port in decl.internet_ports:
        return ("internet", declared)
    for e in decl.internet_sockets:
        match parse_socket(e):
            case Some(d):
                p, n, a = d
                if p == proto and n == port and (a == "" or a == address):
                    return ("internet", declared)
            case None:
                pass
    if decl.reach != "":
        return (decl.reach, declared)
    r = port_reach(fw, proto, address, port)
    if r.reach == "unknown":
        return ("vpn", r.why + ", the VPN assumed")
    return (r.reach, r.why)

def exposure_of(host: str, profile: Json, decl: Machine) -> Exposure:
    """Read a machine's exposure from its profile and declaration.

    host: the machine.
    profile: its profile.
    decl: what the configuration declares of it.
    returns: the exposure.
    """
    acc = jobj(profile, "accounts")
    var admins: list[str] = ["root"]
    for g, members in jobj(acc, "admin_groups").as_dict().unwrap_or({}).items():
        for m in strs(members):
            if not (m in admins):
                admins.append(m)
    # a key with a forced command (gitolite's, a backup's) gives no shell
    var keyed: set[str] = set()
    for k in jlist(jobj(profile, "ssh"), "authorized_keys"):
        var forced = false
        for o in strs(jobj(k, "options")):
            if o.starts_with("command="):
                forced = true
        if not forced:
            keyed.add(jstr(k, "user"))
    var users: list[str] = []
    for u in jlist(acc, "login_users"):
        name = jstr(u, "name")
        pw = jstr(u, "password")
        # `absent`: no shadow line, as for a directory (SSSD, LDAP) account
        usable = pw != "locked" or name in keyed
        if usable and not (name in admins) and not (name in users):
            users.append(name)
    var recent: list[str] = []
    for l in jlist(acc, "logins"):
        recent.append(jstr(l, "user"))
    ct = jobj(profile, "containers")
    var docker_users: list[str] = []
    for m in strs(jobj(ct, "docker_group")):
        if not (m in admins):
            docker_users.append(m)
    var running = 0
    var privileged = 0
    for c in jlist(ct, "running"):
        running += 1
        p = jobj(c, "privileged").as_bool().unwrap_or(false)
        if p or jstr(c, "pid_mode") == "host" or len(jlist(c, "sensitive_mounts")) > 0:
            privileged += 1
    var rootless: list[str] = []
    for m in strs(jobj(ct, "rootless_users")):
        if not (m in admins):
            rootless.append(m)
    k = jobj(profile, "kernel")
    sc = jobj(k, "sysctl")
    # user namespaces are Linux's: FreeBSD has none (its jails are root's)
    linux = jstr(jobj(profile, "identity"), "os_family") != "freebsd"
    clone_ok = linux and jstr(sc, "kernel.unprivileged_userns_clone") != "0"
    max_ns = jstr(sc, "user.max_user_namespaces") != "0"
    apparmor = jstr(sc, "kernel.apparmor_restrict_unprivileged_userns") == "1"
    fw = firewall_of(profile)
    var ls: list[Listener] = []
    for l in jlist(jobj(profile, "network"), "listening"):
        var procs: list[str] = []
        for p in jlist(l, "processes"):
            n = jstr(p, "name")
            if not (n in procs):
                procs.append(n)
        proto = jstr(l, "proto")
        address = jstr(l, "address")
        port = jobj(l, "port").as_int().unwrap_or(0)
        scope = jstr(l, "scope")
        var reach = ""
        var why = ""
        if scope != "loopback":
            reach, why = listener_reach(fw, decl, proto, address, port)
        ls.append(Listener(proto, address, port, scope, procs, reach, why))
    # an application behind a web front on the same machine (nginx to
    # php-fpm on the loopback) serves the network as much as one that
    # listens itself
    var front = false
    for l in ls:
        if l.scope != "loopback":
            for n in l.processes:
                for f in WEB_FRONTS:
                    if n.starts_with(f):
                        front = true
    var apps: list[str] = []
    for l in ls:
        if l.scope != "loopback" or front:
            for n in l.processes:
                for a in APP_PROCESSES:
                    if n.starts_with(a) and not (n in apps):
                        apps.append(n)
    return Exposure(
        host,
        users,
        admins,
        docker_users,
        recent,
        running,
        privileged,
        rootless,
        clone_ok and max_ns and not apparmor,
        ls,
        decl.reach,
        decl.internet_ports.clone(),
        jobj(k, "reboot_pending").as_bool().unwrap_or(false),
        apps,
    )
