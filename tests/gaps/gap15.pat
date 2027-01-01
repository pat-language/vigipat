"""pat gap 15: comparing two package maps inside a task spawned for an
accepted connection corrupts the heap (PAT_GAPS.md). Run from the
repository's root: patc tests/gaps/gap15.pat -o /tmp/gap15, then
DYLD_INSERT_LIBRARIES=/usr/lib/libgmalloc.dylib /tmp/gap15 (SIGSEGV)."""

from std.json import Json, JsonNull, json_loads
from std.net import listen, connect, Listener, Conn

def jstr(j: Json, key: str) -> str:
    """A string member.

    j: the object.
    key: the member.
    returns: its text.
    """
    match j.get(key):
        case Some(v):
            return v.as_str().unwrap_or("")
        case None:
            return ""

def jlist(j: Json, key: str) -> list[Json]:
    """An array member.

    j: the object.
    key: the member.
    returns: its elements.
    """
    match j.get(key):
        case Some(v):
            return v.as_list().unwrap_or([])
        case None:
            return []

def package_map(p: Json) -> dict[str, str]:
    """Packages to versions.

    p: the profile.
    returns: the map.
    """
    var out: dict[str, str] = {}
    for pk in jlist(p.get("packages").unwrap_or(JsonNull), "list"):
        out[jstr(pk, "name") + ":" + jstr(pk, "arch")] = jstr(pk, "version")
    return out

def work(n: int) -> int throws IoError, ValueError:
    """Compare two profiles' packages as vigipat's history does.

    n: unused.
    returns: the changes kept.
    throws IoError: a file.
    throws ValueError: not JSON.
    """
    old = json_loads(read_file(OLD)?)
    new = json_loads(read_file(NEW)?)
    op = package_map(old)
    np = package_map(new)
    var out: list[str] = []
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
    if len(pk) > 40:
        out.extend(pk[:40])
        out.append(f"... and {len(pk) - 40} more package changes")
    else:
        out.extend(move pk)
    return len(out)

OLD = "tmp/gap15/packages.json"
NEW = "tests/gaps/empty.json"

async def serve(c: own Conn):
    """Do the work for a connection.

    c: the connection.
    """
    try:
        print("served", work(N))
    except IoError as e:
        print(e.message())
    except ValueError as e:
        print(e.message())

async def accept_loop(l: Listener) throws IoError:
    """Accept, a task each.

    l: the listener.
    throws IoError: accepting failed.
    """
    while true:
        c = await l.accept()
        spawn_local(serve(move c)).detach()

N = 2200

async def run() throws IoError:
    """Connect, then wait.

    throws IoError: a socket failed.
    """
    l = listen("127.0.0.1", 0)?
    port = l.port()
    spawn_local(accept_loop(move l)).detach()
    c = await connect("127.0.0.1", port)
    await sleep(2.0)
    print("done")

def main() throws IoError:
    """Run it.

    throws IoError: a socket failed.
    """
    block_on(run())
