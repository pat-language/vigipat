"""Security events: rare, sensitive changes that may be legitimate and
that a person acknowledges (docs/alerts.md).

An event has a source (`profile` for the agents' profiles, `m365` for
the Microsoft 365 connector's, m365.pat), a kind,
the machine or tenant it concerns, a subject and a detail in words. The
acknowledgement rules (`[[acknowledge]]`) match events by kind, machine
and text.

The kinds a profile yields, comparing it with the machine's previous
one:

| kind | when |
|---|---|
| `admin_added` | an account joins sudo, wheel, admin or root |
| `root_key_added` | an ssh key is authorized for root |
| `key_added` | an ssh key is authorized for another account |
| `port_opened` | protocols and ports become reachable: they start listening beyond the loopback, or the host firewall opens them |
| `port_filtered` | protocols and ports start listening beyond the loopback, and the host firewall does not open them |
| `port_closed` | protocols and ports stop listening beyond the loopback, or the host firewall closes them |
| `login_added` | an account able to log in appears |

The port events are one per service: its subject is the processes
holding the ports (`unknown process` for the kernel's, as nfsd's), its
detail the ports, consecutive ones as a range (`tcp/111, tcp/2049,
udp/111 listening on 0.0.0.0 (rpcbind)`). A port that opens for a
service whose alert waits for its acknowledgement joins that alert; a
`port_closed` event resolves it once every port it names stopped
listening or was closed by the firewall (alerts.pat, `resolve_event`).

Whether the firewall opens a port is `listener_reach`'s answer
(exposure.pat): `filtered` is a port no rule accepts, which only the
sources accepted whole (the VPN) reach. A port Docker publishes
(`docker-proxy`) passes beside the input rules: it counts as opened. A
change of the firewall alone makes an event only when both profiles
could read it.

The first profile of a machine is its baseline: it yields none.
"""

from std.json import Json, JsonStr, JsonObject
from osv import jstr, jlist, jobj
from config import Machine
from reach import firewall_of
from exposure import listener_reach

@clone
class SecEvent:
    """A security event.

    source: `profile`, or `m365` for the Microsoft 365 connector.
    kind: what happened (`admin_added`, `root_key_added`, ...;
        `m365_signin`, ... from the connector).
    host: the machine, or the tenant for an event of a cloud service.
    subject: who or what (`bob`, `tcp/8080`).
    detail: the event in words.
    at: when it was seen, ISO 8601 UTC.
    """
    source: str
    kind: str
    host: str
    subject: str
    detail: str
    at: str

    def key(self) -> str:
        """The event's identity: the same change seen twice is one event.

        returns: `host|kind|subject`.
        """
        return f"{self.host}|{self.kind}|{self.subject}"

def event_json(e: SecEvent) -> Json:
    """An event as JSON.

    e: the event.
    returns: the object.
    """
    return JsonObject(
        {
            "source": JsonStr(e.source),
            "kind": JsonStr(e.kind),
            "host": JsonStr(e.host),
            "subject": JsonStr(e.subject),
            "detail": JsonStr(e.detail),
            "at": JsonStr(e.at),
        },
    )

def event_of_json(j: Json) -> SecEvent:
    """An event from JSON.

    j: the object.
    returns: the event.
    """
    return SecEvent(
        jstr(j, "source"),
        jstr(j, "kind"),
        jstr(j, "host"),
        jstr(j, "subject"),
        jstr(j, "detail"),
        jstr(j, "at"),
    )

def admins(p: Json) -> dict[str, list[str]]:
    """A profile's administrators.

    p: the profile.
    returns: each member to its admin groups.
    """
    var out: dict[str, list[str]] = {}
    for g, members in jobj(jobj(p, "accounts"), "admin_groups").as_dict().unwrap_or({}).items():
        for m in members.as_list().unwrap_or([]):
            name = m.as_str().unwrap_or("")
            if not (name in out):
                out[name] = []
            out[name].append(g)
    return out

def keys(p: Json) -> dict[str, (str, str, str)]:
    """A profile's authorized ssh keys.

    p: the profile.
    returns: `user fingerprint` to the user, the key's type and comment.
    """
    var out: dict[str, (str, str, str)] = {}
    for k in jlist(jobj(p, "ssh"), "authorized_keys"):
        u = jstr(k, "user")
        out[u + " " + jstr(k, "fingerprint")] = (u, jstr(k, "type"), jstr(k, "comment"))
    return out

def open_ports(p: Json) -> dict[str, (str, list[str])]:
    """A profile's ports listening beyond the loopback.

    p: the profile.
    returns: `tcp/8080` to an address and the processes.
    """
    var out: dict[str, (str, list[str])] = {}
    for l in jlist(jobj(p, "network"), "listening"):
        if jstr(l, "scope") == "loopback":
            continue
        k = f"{jstr(l, "proto")}/{jobj(l, "port").as_int().unwrap_or(0)}"
        if k in out:
            continue
        var procs: list[str] = []
        for pr in jlist(l, "processes"):
            n = jstr(pr, "name")
            if not (n in procs):
                procs.append(n)
        out[k] = (jstr(l, "address"), procs)
    return out

def reachable_ports(p: Json, decl: Machine) -> set[str]:
    """The ports of `open_ports` that the host firewall, or the machine's
    declaration, leaves reachable: every one but the filtered.

    p: the profile.
    decl: what the configuration declares of the machine.
    returns: `tcp/8080`, ...; a port is there when one of its sockets is
        reachable.
    """
    fw = firewall_of(p)
    var out: set[str] = set()
    for l in jlist(jobj(p, "network"), "listening"):
        if jstr(l, "scope") == "loopback":
            continue
        proto = jstr(l, "proto")
        port = jobj(l, "port").as_int().unwrap_or(0)
        reach, _ = listener_reach(fw, decl, proto, jstr(l, "address"), port)
        var docker = false
        for pr in jlist(l, "processes"):
            if jstr(pr, "name") == "docker-proxy":
                docker = true
        if reach != "filtered" or docker:
            out.add(f"{proto}/{port}")
    return out

def port_events(host: str, old: Json, new: Json, at: str, decl: Machine) -> list[SecEvent]:
    """The port events between two profiles: one per service (the
    processes holding the ports) and kind.

    host: the machine.
    old: its previous profile.
    new: its new one.
    at: when the new one arrived.
    decl: what the configuration declares of it.
    returns: the events.
    """
    op = open_ports(old)
    np = open_ports(new)
    before = reachable_ports(old, decl)
    after = reachable_ports(new, decl)
    both_read = firewall_of(old).readable and firewall_of(new).readable
    var ports: dict[str, list[str]] = {}
    var addrs: dict[str, list[str]] = {}
    for k, v in np.items():
        var kind = "port_opened" if k in after else "port_filtered"
        if k in op and (kind == "port_filtered" or k in before or not both_read):
            continue
        addr, procs = v.clone()
        group = kind + "|" + service_of(procs)
        if not (group in ports):
            ports[group] = []
            addrs[group] = []
        ports[group].append(k)
        if not (addr in addrs[group]):
            addrs[group].append(addr)
    var out: list[SecEvent] = []
    for wanted in ["port_opened", "port_filtered"]:
        for group, ks in ports.items():
            if not group.starts_with(wanted + "|"):
                continue
            who = group.byte_slice(wanted.byte_len() + 1, group.byte_len())
            note = "" if wanted == "port_opened" else ", not opened by the host firewall"
            out.append(
                SecEvent(
                    "profile",
                    wanted,
                    host,
                    who,
                    f"{port_text(ks)} listening on {", ".join(addrs[group])} ({who}){note}",
                    at,
                ),
            )
    var gone: dict[str, list[str]] = {}
    var shut: dict[str, list[str]] = {}
    for k, v in op.items():
        _, procs = v.clone()
        who = service_of(procs)
        if not (k in np):
            if not (who in gone):
                gone[who] = []
            gone[who].append(k)
        elif both_read and k in before and not (k in after):
            if not (who in shut):
                shut[who] = []
            shut[who].append(k)
    for who, ks in gone.items():
        out.append(
            SecEvent(
                "profile",
                "port_closed",
                host,
                who,
                f"{port_text(ks)} no longer listening",
                at,
            ),
        )
    for who, ks in shut.items():
        out.append(
            SecEvent(
                "profile",
                "port_closed",
                host,
                who,
                f"{port_text(ks)} closed by the host firewall",
                at,
            ),
        )
    return out

def logins(p: Json) -> dict[str, str]:
    """A profile's accounts able to log in.

    p: the profile.
    returns: the name to its shell.
    """
    var out: dict[str, str] = {}
    for u in jlist(jobj(p, "accounts"), "login_users"):
        out[jstr(u, "name")] = jstr(u, "shell")
    return out

def service_of(procs: list[str]) -> str:
    """The service a port belongs to: the processes holding it.

    procs: their names.
    returns: the names joined, `unknown process` when none is known (a
        port the kernel holds: nfsd, lockd).
    """
    return ", ".join(procs) if len(procs) > 0 else "unknown process"

def port_text(ports: list[str]) -> str:
    """Ports in words, by protocol, consecutive ones as a range.

    ports: `tcp/2049`, ...
    returns: `tcp/111, tcp/2049, tcp/8000-8010, udp/111`.
    """
    var by: dict[str, list[int]] = {}
    for p in ports:
        parts = p.split("/")
        if len(parts) != 2:
            continue
        n = parts[1].parse_int().unwrap_or(-1)
        if n < 0:
            continue
        if not (parts[0] in by):
            by[parts[0]] = []
        if not (n in by[parts[0]]):
            by[parts[0]].append(n)
    var protos: list[str] = [k for k in by.keys()]
    protos.sort()
    var out: list[str] = []
    for proto in protos:
        var ns = by[proto].clone()
        ns.sort()
        var i = 0
        while i < len(ns):
            var j = i
            while j + 1 < len(ns) and ns[j + 1] == ns[j] + 1:
                j += 1
            out.append(f"{proto}/{ns[i]}" if j == i else f"{proto}/{ns[i]}-{ns[j]}")
            i = j + 1
    return ", ".join(out)

def ports_in(text: str) -> list[str]:
    """The ports a port event's detail names, ranges expanded.

    text: `tcp/111, tcp/8000-8002 listening on ...` or `... no longer
        listening`.
    returns: `tcp/111`, `tcp/8000`, `tcp/8001`, `tcp/8002`.
    """
    var head = text
    for sep in [" listening on ", " no longer listening", " closed by the host firewall"]:
        at = text.find(sep)
        if at >= 0:
            head = text.byte_slice(0, at)
    var out: list[str] = []
    for item in head.split(", "):
        parts = item.split("/")
        if len(parts) != 2:
            continue
        bounds = parts[1].split("-")
        lo = bounds[0].parse_int().unwrap_or(-1)
        hi = bounds[len(bounds) - 1].parse_int().unwrap_or(-1)
        if lo < 0 or hi < lo:
            continue
        for n in range(lo, hi + 1):
            out.append(f"{parts[0]}/{n}")
    return out

def profile_events(
    host: str,
    old: Json,
    new: Json,
    at: str,
    decl: Machine = Machine(),
) -> list[SecEvent]:
    """The events between two profiles of a machine.

    host: the machine.
    old: its previous profile.
    new: the new one.
    at: when the new one was received.
    decl: what the configuration declares of the machine.
    returns: the events, in the table's order.
    """
    var out: list[SecEvent] = []
    oa = admins(old)
    for name, groups in admins(new).items():
        if not (name in oa):
            out.append(
                SecEvent(
                    "profile",
                    "admin_added",
                    host,
                    name,
                    f"{name} added to {", ".join(groups)}",
                    at,
                ),
            )
    ok = keys(old)
    for k, v in keys(new).items():
        if not (k in ok):
            user, typ, comment = v.clone()
            fp = k.byte_slice(user.byte_len() + 1, k.byte_len())
            kind = "root_key_added" if user == "root" else "key_added"
            c = f" ({comment})" if comment != "" else ""
            out.append(
                SecEvent(
                    "profile",
                    kind,
                    host,
                    f"{user} {fp}",
                    f"new ssh key for {user}: {typ} {fp}{c}",
                    at,
                ),
            )
    out.extend(port_events(host, old, new, at, decl))
    ol = logins(old)
    for name, shell in logins(new).items():
        if not (name in ol):
            out.append(
                SecEvent(
                    "profile",
                    "login_added",
                    host,
                    name,
                    f"new login account {name} ({shell})",
                    at,
                ),
            )
    return out
