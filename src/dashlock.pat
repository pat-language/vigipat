"""The dashboard's failed logins: a name and an address that fail too
often within a window are locked out for a time, so a password tried
again and again is slowed, then refused. The state is one small JSON
file beside the logins' seen.json. A state that cannot be read locks
no one: the dashboard must not lock itself out."""

from std.json import Json, JsonInt, JsonFloat, JsonObject, json_loads, json_dumps
from users import basic_credentials
from logs import jget_int, jget_float

# the failures counted within this window before a lockout
FAIL_WINDOW = 600.0
# the failures within the window that lock
FAIL_MAX = 8
# how long a lockout lasts
LOCK_SECONDS = 900.0

@clone
class Failure:
    """One name and address's failures.

    n: the failures within the window.
    t: the last one's time.
    until: the lockout's end, 0 when none runs.
    """
    n: int
    t: float
    until: float

def path_of(data: str) -> str:
    """The file the failures are kept in.

    data: the data directory.
    returns: the path.
    """
    return data + "/logs/_dashboard/failures.json"

def key_of(user: str, peer: str) -> str:
    """The key of a name and an address; the name's case is ignored,
    so that varying it does not start a fresh count.

    user: the name tried.
    peer: the client's address.
    returns: the key.
    """
    return user.lower() + "|" + peer

def attempted_name(header: str) -> str:
    """The name a Basic `Authorization` header tries.

    header: the header's value.
    returns: the name, "" when the header is not Basic or names none.
    """
    match basic_credentials(header):
        case Some(cred):
            name, pw = cred
            return name
        case None:
            return ""
    return ""

def read_failures(data: str) -> dict[str, Failure] throws IoError, ValueError:
    """The failures kept, by key.

    data: the data directory.
    returns: them, empty when the file is absent.
    throws IoError: the file cannot be read.
    throws ValueError: it is not JSON.
    """
    var out: dict[str, Failure] = {}
    p = path_of(data)
    if not exists(p):
        return out
    for k, v in json_loads(read_file(p)?).as_dict().unwrap_or({}).items():
        out[k] = Failure(jget_int(v, "n", 0), jget_float(v, "t", 0.0), jget_float(v, "until", 0.0))
    return out

def write_failures(data: str, fs: dict[str, Failure], now: float) throws IoError:
    """Keep the failures, the old entries pruned.

    data: the data directory.
    fs: the failures, by key.
    now: the time; an entry whose last failure is past the window and
        whose lockout has ended is dropped.
    throws IoError: a file cannot be written.
    """
    var o: dict[str, Json] = {}
    for k, f in fs.items():
        if now - f.t > FAIL_WINDOW and now > f.until:
            continue
        o[k] = JsonObject(
            {
                "n": JsonInt(f.n),
                "t": JsonFloat(f.t),
                "until": JsonFloat(f.until),
            },
        )
    makedirs(data + "/logs/_dashboard")?
    p = path_of(data)
    write_file(p + ".new", json_dumps(JsonObject(move o)) + "\n")?
    rename(p + ".new", p)?

def locked(data: str, user: str, peer: str, now: float) -> bool:
    """Whether a name and an address are locked out.

    data: the data directory.
    user: the name tried.
    peer: the client's address.
    now: the time.
    returns: true when a lockout runs; a state that cannot be read
        locks no one.
    """
    try:
        fs = read_failures(data)
        match fs.get(key_of(user, peer)):
            case Some(f):
                return now < f.until
            case None:
                return false
    except IoError as e:
        return false
    except ValueError as e:
        return false
    return false

def count_failure(data: str, user: str, peer: str, now: float):
    """Record a failed login; too many within the window lock the name
    and address out.

    data: the data directory.
    user: the name tried, "" counted as no one's.
    peer: the client's address.
    now: the time.
    """
    if user == "":
        return
    try:
        var fs = read_failures(data)
        k = key_of(user, peer)
        var f = Failure(0, now, 0.0)
        match fs.get(k):
            case Some(x):
                f = x.clone()
            case None:
                pass
        if now - f.t > FAIL_WINDOW:
            f.n = 0
        f.n += 1
        f.t = now
        if f.n >= FAIL_MAX:
            f.until = now + LOCK_SECONDS
            f.n = 0
        fs[k] = f
        write_failures(data, fs, now)
    except IoError as e:
        eprint(f"vigipat server: dashboard lockout: {e.message()}")
    except ValueError as e:
        eprint(f"vigipat server: dashboard lockout: {e.message()}")

def clear_failures(data: str, user: str, peer: str, now: float):
    """Forget a name and address's failures, on a successful login.

    data: the data directory.
    user: the name that logged in.
    peer: the client's address.
    now: the time.
    """
    if user == "":
        return
    try:
        var fs = read_failures(data)
        k = key_of(user, peer)
        if k in fs:
            fs[k] = Failure(0, now, 0.0)
            write_failures(data, fs, now)
    except IoError as e:
        eprint(f"vigipat server: dashboard lockout: {e.message()}")
    except ValueError as e:
        eprint(f"vigipat server: dashboard lockout: {e.message()}")
