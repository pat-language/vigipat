"""The server's storage: plain files in its data directory, so that a
backup is a copy of the directory (docs/server.md).

```
<data>/tokens.json                      the agents' tokens, hashed
<data>/machines/<host>/profile.json     the latest profile
<data>/machines/<host>/history.jsonl    one line per profile that changed something
<data>/machines/<host>/seen.json        when the last profile came, from which agent
<data>/feeds/                           the downloaded feeds (feeds.pat)
<data>/index/                           the index built from them
```

Every file is written beside its old copy and renamed over it; the
history is appended to.
"""

from std.json import Json, JsonNull, JsonInt, JsonFloat, JsonStr, JsonArray, JsonObject, json_loads, json_dumps
from std.crypto import (
    random_bytes,
    sha256,
    sha256_hex,
    encode_utf8,
    urlsafe_b64encode_nopad,
    compare_digest,
    unhexlify,
)
from history import profile_changes
from osv import jstr, jlist
from logs import jget_float

# a token: this prefix, then 32 random bytes in base64url
TOKEN_PREFIX = "vgp_"

def valid_host(h: str) -> bool:
    """Whether a text is a machine name the server accepts: letters,
    digits, `-`, `.` and `_`, 1 to 253 characters, not starting with a
    dot. It names a directory.

    h: the name.
    returns: true when it is one.
    """
    if h == "" or h.byte_len() > 253 or h.starts_with(".") or h.starts_with("-"):
        return false
    for c in h:
        ok = (
            (c >= 'a' and c <= 'z')
            or (c >= 'A' and c <= 'Z')
            or (c >= '0' and c <= '9')
            or c == '-'
            or c == '.'
            or c == '_'
        )
        if not ok:
            return false
    return true

def write_atomic(path: str, text: str) throws IoError:
    """Write a file beside its old copy, then rename it over.  The file
    is mode 600: the data directory holds profiles, events and alerts
    that no other local user may read.

    path: the file.
    text: the contents.
    throws IoError: the write failed.
    """
    write_file(path + ".new", text)?
    chmod(path + ".new", 0o600)?
    rename(path + ".new", path)?

# the most bytes an audit log that nothing but an operator reads grows
# to before append_capped rewrites it with its newer half
EVENTS_LOG_CAP = 33554432
HISTORY_LOG_CAP = 8388608

def append_capped(path: str, text: str, cap: int) throws IoError:
    """Append text to a log file, bound to `cap` bytes: past the cap
    the file is rewritten with its newer half only, so an audit log
    cannot fill the disk (`events.jsonl`, a machine's `history.jsonl`:
    the software never reads them, an operator does).

    path: the file.
    text: the lines to append, newlines included.
    cap: the most bytes the file may hold before a rewrite.
    throws IoError: a file cannot be read or written.
    """
    if file_size(path).unwrap_or(0) > cap:
        var t = read_file(path).unwrap_or("")
        var ls = t.split("\n")
        var half = len(ls) / 2
        var tail: list[str] = []
        for i in range(len(ls)):
            if i >= half:
                tail.append(ls[i])
        write_atomic(path, "\n".join(tail))
    var f = open(path, "a")?
    f.write(text)?
    f.close()

# the post rate limit of one machine, per kind, as a token bucket:
# each accepted post spends a token, the bucket refills one token every
# RATE_*_SECONDS up to RATE_*_BURST. A burst passes (an install's two
# profiles, a retry after a refusal), a sustained flood is bounded: an
# agent collects and sends a profile at most once a minute
# (interval_minutes is 1 at least) and a batch of events at most once
# a minute.
RATE_PROFILE_SECONDS = 60.0
RATE_PROFILE_BURST = 2.0
RATE_EVENTS_SECONDS = 10.0
RATE_EVENTS_BURST = 6.0

def rate_ok(data: str, host: str, kind: str, now: float, refill_seconds: float, burst: float) -> bool:
    """Whether a machine's post is accepted now, by a token bucket:
    each accepted post spends a token, the bucket refills one token
    every `refill_seconds` up to `burst`. The bucket is kept in
    `<data>/machines/<host>/rate.json`; a state that cannot be read or
    written lets the post through, so a file trouble never locks the
    agents out.

    data: the data directory.
    host: the machine, from its token.
    kind: `profile` or `events`.
    now: the time.
    refill_seconds: the seconds per token refilled.
    burst: the most tokens the bucket holds.
    returns: true to accept, the token then spent; false when the
        bucket is empty, the refilled bucket then written back.
    """
    p = machine_dir(data, host) + "/rate.json"
    var buckets: dict[str, Json] = {}
    if exists(p):
        try:
            buckets = json_loads(read_file(p).unwrap_or("")).as_dict().unwrap_or({})
        except ValueError as e:
            buckets = {}
    var tokens = burst
    var at = now
    match buckets.get(kind):
        case Some(v):
            tokens = jget_float(v, "tokens", burst)
            at = jget_float(v, "at", now)
        case None:
            pass
    var refill = now - at
    if refill < 0.0:
        refill = 0.0
    tokens = min(burst, tokens + refill / refill_seconds)
    at = now
    var ok = tokens >= 1.0
    if ok:
        tokens -= 1.0
    buckets[kind] = JsonObject({"tokens": JsonFloat(tokens), "at": JsonFloat(at)})
    try:
        makedirs(machine_dir(data, host))?
        write_file(p + ".new", json_dumps(JsonObject(move buckets)) + "\n")?
        chmod(p + ".new", 0o600)?
        rename(p + ".new", p)?
    except IoError as e:
        eprint(f"vigipat server: rate: {e.message()}")
    return ok

def now_iso() -> str:
    """The time now, in UTC.

    returns: `2026-12-18T11:38:41Z`.
    """
    t = datetime_fromtimestamp(float(time_ns() / 1000000000), offset = Some(0))
    return t.isoformat(sep = "T", timespec = "seconds").replace("+00:00", "Z")

# ---- tokens ------------------------------------------------------------------------------

@clone
class TokenEntry:
    """A machine's token, as kept: its SHA-256 only. A token is 32 random
    bytes, so a fast hash is enough: no dictionary attack applies.

    host: the machine.
    sha256: the token's SHA-256, hexadecimal.
    created: when it was made.
    """
    host: str
    sha256: str
    created: str

def tokens_path(data: str) -> str:
    """The tokens file.

    data: the data directory.
    returns: the path.
    """
    return data + "/tokens.json"

def read_tokens(data: str) -> list[TokenEntry] throws IoError, ValueError:
    """The tokens kept.

    data: the data directory.
    returns: them, none when the file does not exist.
    throws IoError: it cannot be read.
    throws ValueError: it is not valid.
    """
    p = tokens_path(data)
    var out: list[TokenEntry] = []
    if not exists(p):
        return out
    j = json_loads(read_file(p)?)
    for t in jlist(j, "tokens"):
        out.append(TokenEntry(jstr(t, "host"), jstr(t, "sha256"), jstr(t, "created")))
    return out

def write_tokens(data: str, tokens: list[TokenEntry]) throws IoError:
    """Keep the tokens, readable by the server's user only.

    data: the data directory.
    tokens: them.
    throws IoError: the write failed.
    """
    var arr: list[Json] = []
    for t in tokens:
        arr.append(
            JsonObject(
                {
                    "host": JsonStr(t.host),
                    "sha256": JsonStr(t.sha256),
                    "created": JsonStr(t.created),
                },
            ),
        )
    p = tokens_path(data)
    write_file(
        p + ".new",
        json_dumps(JsonObject({"tokens": JsonArray(move arr)}), indent = 2) + "\n",
    )?
    chmod(p + ".new", 0o600)?
    rename(p + ".new", p)?

def token_hash(token: str) -> str:
    """A token's hash as kept.

    token: the token.
    returns: its SHA-256, hexadecimal.
    """
    return sha256_hex(encode_utf8(token))

def add_token(data: str, host: str) -> str throws IoError, ValueError:
    """Make a new token for a machine, replacing its old one.

    data: the data directory.
    host: the machine.
    returns: the token, which is kept nowhere: shown once.
    throws IoError: the tokens file cannot be read or written.
    throws ValueError: a bad machine name.
    """
    if not valid_host(host):
        raise ValueError(f"'{host}' is not a machine name (letters, digits, '-', '.', '_')")
    makedirs(data)?
    token = TOKEN_PREFIX + urlsafe_b64encode_nopad(random_bytes(32))
    var kept: list[TokenEntry] = []
    for t in read_tokens(data):
        if t.host != host:
            kept.append(t.clone())
    kept.append(TokenEntry(host, token_hash(token), now_iso()))
    write_tokens(data, kept)
    return token

def authenticate(tokens: list[TokenEntry], header: str) -> Option[str]:
    """The machine an `Authorization` header's bearer token belongs to.

    tokens: the tokens kept.
    header: the header's value, `Bearer vgp_...`.
    returns: the machine, None when no token matches.
    """
    if not header.starts_with("Bearer "):
        return None
    token = header.byte_slice(7, header.byte_len()).trim()
    if not token.starts_with(TOKEN_PREFIX):
        return None
    h = sha256(encode_utf8(token))
    var found: Option[str] = None
    for t in tokens:
        var want: list[uint8] = []
        try:
            want = unhexlify(t.sha256)
        except ValueError:
            continue
        # every entry is compared, in constant time each
        if compare_digest(h, want) and found.is_none():
            found = Some(t.host)
    return found

# ---- profiles ----------------------------------------------------------------------------

def machine_dir(data: str, host: str) -> str:
    """A machine's directory.

    data: the data directory.
    host: the machine.
    returns: the path.
    """
    return f"{data}/machines/{host}"

def read_profile(data: str, host: str) -> Option[Json] throws IoError, ValueError:
    """A machine's latest profile.

    data: the data directory.
    host: the machine.
    returns: it, None when none was received.
    throws IoError: it cannot be read.
    throws ValueError: it is not JSON.
    """
    p = machine_dir(data, host) + "/profile.json"
    if not exists(p):
        return None
    return Some(json_loads(read_file(p)?))

def list_machines(data: str) -> list[str] throws IoError:
    """The machines that sent a profile, sorted.

    data: the data directory.
    returns: their names.
    throws IoError: the directory cannot be read.
    """
    d = data + "/machines"
    if not exists(d):
        return []
    var out: list[str] = []
    for name in list_dir(d)?:
        if exists(f"{d}/{name}/profile.json"):
            out.append(name)
    return out

def store_profile(data: str, host: str, profile: Json) -> list[str] throws IoError, ValueError:
    """Keep a machine's new profile: it replaces the latest one, the
    changes from that one are appended to the history, and the time it
    came is noted.

    data: the data directory.
    host: the machine (from its token, never from the profile).
    profile: the profile.
    returns: the changes, `first profile` for the first.
    throws IoError: a file cannot be written.
    throws ValueError: the old profile is not JSON.
    """
    dir = machine_dir(data, host)
    makedirs(dir)?
    var changes: list[str] = []
    match read_profile(data, host):
        case Some(old):
            changes = profile_changes(old, profile)
        case None:
            changes = ["first profile"]
    received = now_iso()
    ident = profile.get("identity").unwrap_or(JsonNull)
    if len(changes) > 0:
        line = JsonObject(
            {
                "received": JsonStr(received),
                "collected_at": JsonStr(jstr(profile, "collected_at")),
                "changes": JsonArray([JsonStr(c) for c in changes]),
            },
        )
        append_capped(dir + "/history.jsonl", json_dumps(line) + "\n", HISTORY_LOG_CAP)
    write_atomic(dir + "/profile.json", json_dumps(profile) + "\n")
    seen = JsonObject(
        {
            "received": JsonStr(received),
            "collected_at": JsonStr(jstr(profile, "collected_at")),
            "agent_version": JsonStr(jstr(ident, "agent_version")),
            "hostname": JsonStr(jstr(ident, "hostname")),
            "changes": JsonInt(len(changes)),
        },
    )
    write_atomic(dir + "/seen.json", json_dumps(seen, indent = 2) + "\n")
    return changes
