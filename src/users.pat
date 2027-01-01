"""The dashboard's users: each with its own password and permissions,
kept in `<data>/users.json` (mode 600), and the secret the forms'
tokens are signed with, `<data>/secret` (mode 600).

The permissions: `view` (the dashboard and the settings' pages),
`machines`, `mitigations` and `acks` (editing those settings); `admin`
gives them all. An edit permission gives `view` too.

While `users.json` holds no user, the configuration's shared
`[dashboard] password_hash` logs in with the `view` permission only;
once it holds one, the users' own passwords do, and the shared one no
longer.
"""

from std.json import Json, JsonStr, JsonArray, JsonObject, json_loads, json_dumps
from std.crypto import (
    argon2_verify,
    b64decode,
    decode_utf8,
    encode_utf8,
    hexlify,
    unhexlify,
    hmac_sha256,
    random_bytes,
    compare_digest,
)
from osv import jstr, jlist
from store import now_iso

# the permissions, `admin` aside
PERMISSIONS = ["view", "machines", "mitigations", "acks"]

@clone
class User:
    """A dashboard user, as kept.

    name: the name typed at the browser's prompt.
    hash: the password's Argon2id hash.
    can: the permissions (PERMISSIONS).
    created: when it was added or last changed.
    zulip: the user's Zulip e-mail, "" for none: an acknowledgement
        from the dashboard counts as this address's (`ack_users`, the
        rules' `users`).
    """
    name: str
    hash: str
    can: list[str]
    created: str = ""
    zulip: str = ""

@clone
class Login:
    """Who a request comes from.

    name: the user's name.
    can: the permissions.
    zulip: its Zulip e-mail, "" for none.
    """
    name: str
    can: list[str]
    zulip: str = ""

    def may(self, what: str) -> bool:
        """Whether the user has a permission.

        what: the permission.
        returns: true when it does.
        """
        return what in self.can

    def admin(self) -> bool:
        """Whether the user has every permission (`--can admin`).

        returns: true when it does.
        """
        for p in PERMISSIONS:
            if not (p in self.can):
                return false
        return true

def users_path(data: str) -> str:
    """The users file.

    data: the data directory.
    returns: the path.
    """
    return data + "/users.json"

def valid_user_name(name: str) -> bool:
    """Whether a text is a user name: letters, digits, `.`, `_`, `-`
    and `@`, 1 to 64 characters. A Basic header holds no `:` in it.

    name: the name.
    returns: true when it is one.
    """
    if name == "" or name.byte_len() > 64:
        return false
    for c in name:
        ok = (
            (c >= 'a' and c <= 'z')
            or (c >= 'A' and c <= 'Z')
            or (c >= '0' and c <= '9')
            or c == '-'
            or c == '.'
            or c == '_'
            or c == '@'
        )
        if not ok:
            return false
    return true

def parse_can(text: str) -> list[str] throws ValueError:
    """The permissions `--can` gives: `admin`, or a comma list of
    PERMISSIONS.

    text: `view,machines` or `admin`.
    returns: the permissions in PERMISSIONS' order, `view` included.
    throws ValueError: an unknown permission, or none.
    """
    var asked: list[str] = []
    for w in text.split(","):
        p = w.trim()
        if p == "":
            continue
        if p == "admin":
            return PERMISSIONS.clone()
        if not (p in PERMISSIONS):
            raise ValueError(f"'{p}' is not a permission: {", ".join(PERMISSIONS)} or admin")
        asked.append(p)
    if len(asked) == 0:
        raise ValueError(f"--can names one permission at least: {", ".join(PERMISSIONS)} or admin")
    var out: list[str] = ["view"]
    for p in PERMISSIONS:
        if p != "view" and p in asked:
            out.append(p)
    return out

def read_users(data: str) -> list[User] throws IoError, ValueError:
    """The users kept.

    data: the data directory.
    returns: them, none when the file does not exist.
    throws IoError: it cannot be read.
    throws ValueError: it is not valid.
    """
    p = users_path(data)
    var out: list[User] = []
    if not exists(p):
        return out
    j = json_loads(read_file(p)?)
    for u in jlist(j, "users"):
        var can: list[str] = []
        for x in jlist(u, "can"):
            s = x.as_str().unwrap_or("")
            if s in PERMISSIONS:
                can.append(s)
        out.append(
            User(jstr(u, "name"), jstr(u, "hash"), can, jstr(u, "created"), jstr(u, "zulip")),
        )
    return out

def write_users(data: str, users: list[User]) throws IoError:
    """Keep the users, readable by the server's user only.

    data: the data directory.
    users: them.
    throws IoError: the write failed.
    """
    var arr: list[Json] = []
    for u in users:
        arr.append(
            JsonObject(
                {
                    "name": JsonStr(u.name),
                    "hash": JsonStr(u.hash),
                    "can": JsonArray([JsonStr(c) for c in u.can]),
                    "created": JsonStr(u.created),
                    "zulip": JsonStr(u.zulip),
                },
            ),
        )
    makedirs(data)?
    p = users_path(data)
    write_file(
        p + ".new",
        json_dumps(JsonObject({"users": JsonArray(move arr)}), indent = 2) + "\n",
    )?
    chmod(p + ".new", 0o600)?
    rename(p + ".new", p)?

def valid_zulip(email: str) -> bool:
    """Whether a text may be a Zulip e-mail: `x@y`, no space, 254
    characters at most.

    email: the text.
    returns: true when it may.
    """
    at = email.find("@")
    return (
        at > 0
        and at < email.byte_len() - 1
        and email.byte_len() <= 254
        and not email.contains(" ")
        and not email.contains("<")
        and not email.contains("\"")
    )

def add_user(
    data: str,
    name: str,
    hash: str,
    can: list[str],
    zulip: str = "",
) -> bool throws IoError, ValueError:
    """Add a user, or replace the password and permissions of one.

    data: the data directory.
    name: the user's name.
    hash: its password's Argon2id hash.
    can: its permissions (parse_can's).
    zulip: its Zulip e-mail; "" keeps the one a user that exists has.
    returns: true when the user is new.
    throws IoError: the users file cannot be read or written.
    throws ValueError: a bad name or e-mail.
    """
    if not valid_user_name(name):
        raise ValueError(f"'{name}' is not a user name (letters, digits, '.', '_', '-', '@')")
    if zulip != "" and not valid_zulip(zulip):
        raise ValueError(f"'{zulip}' is not an e-mail address")
    var kept: list[User] = []
    var fresh = true
    var mail = zulip
    for u in read_users(data):
        if u.name == name:
            fresh = false
            if mail == "":
                mail = u.zulip
        else:
            kept.append(u.clone())
    kept.append(User(name, hash, can.clone(), now_iso(), mail))
    write_users(data, kept)
    return fresh

def set_zulip(data: str, name: str, zulip: str) -> bool throws IoError, ValueError:
    """Set or clear a user's Zulip e-mail.

    data: the data directory.
    name: the user's name.
    zulip: the e-mail, "" to clear it.
    returns: true when the user exists.
    throws IoError: the users file cannot be read or written.
    throws ValueError: a bad e-mail.
    """
    if zulip != "" and not valid_zulip(zulip):
        raise ValueError(f"'{zulip}' is not an e-mail address")
    var users = read_users(data)
    var found = false
    for i in range(len(users)):
        if users[i].name == name:
            users[i].zulip = zulip
            found = true
    if found:
        write_users(data, users)
    return found

def remove_user(data: str, name: str) -> bool throws IoError, ValueError:
    """Remove a user.

    data: the data directory.
    name: the user's name.
    returns: true when it existed.
    throws IoError: the users file cannot be read or written.
    throws ValueError: it is not valid.
    """
    var kept: list[User] = []
    var found = false
    for u in read_users(data):
        if u.name == name:
            found = true
        else:
            kept.append(u.clone())
    if found:
        write_users(data, kept)
    return found

def basic_credentials(header: str) -> Option[(str, str)]:
    """The user name and password of a Basic `Authorization` header.

    header: the header's value.
    returns: them, None when the header is not Basic.
    """
    if not header.starts_with("Basic "):
        return None
    try:
        text = decode_utf8(b64decode(header.byte_slice(6, header.byte_len()).trim()))
        colon = text.find(":")
        if colon < 0:
            return None
        return Some((text.byte_slice(0, colon), text.byte_slice(colon + 1, text.byte_len())))
    except ValueError:
        return None
    return None

def login_of(data: str, legacy_hash: str, header: str) -> Option[Login] throws IoError, ValueError:
    """Who an `Authorization` header logs in.

    data: the data directory.
    legacy_hash: the configuration's shared `password_hash`, which logs
        in with the `view` permission only while no user is kept (the
        shared password must not grant edit rights: create a user with
        `vigipat user add` for that).
    header: the header's value.
    returns: the login, None when the credentials are wrong or absent.
    throws IoError: the users file cannot be read.
    throws ValueError: it is not valid.
    """
    match basic_credentials(header):
        case Some(cred):
            name, pw = cred
            users = read_users(data)
            if len(users) == 0:
                if legacy_hash != "" and argon2_verify(pw, legacy_hash):
                    return Some(Login(name if name != "" else "dashboard", ["view"]))
                return None
            for u in users:
                if u.name == name:
                    if argon2_verify(pw, u.hash):
                        return Some(Login(u.name, u.can.clone(), u.zulip))
                    return None
            # an unknown name costs the same time as a known one
            argon2_verify(pw, users[0].hash)
            return None
        case None:
            return None
    return None

# ---- the forms' tokens ---------------------------------------------------------------------

def secret_path(data: str) -> str:
    """The file of the secret the forms' tokens are signed with.

    data: the data directory.
    returns: the path.
    """
    return data + "/secret"

def server_secret(data: str) -> list[uint8] throws IoError, ValueError:
    """The secret the forms' tokens are signed with: 32 random bytes,
    made on the first use, kept in hexadecimal, mode 600.

    data: the data directory.
    returns: the secret.
    throws IoError: the file cannot be read or written.
    throws ValueError: it is not hexadecimal.
    """
    p = secret_path(data)
    if exists(p):
        return unhexlify(read_file(p)?.trim())
    s = random_bytes(32)
    makedirs(data)?
    write_file(p + ".new", hexlify(s) + "\n")?
    chmod(p + ".new", 0o600)?
    rename(p + ".new", p)?
    return s

def day_of(now: float) -> int:
    """The day a time falls in, counted from the epoch, UTC.

    now: seconds since the epoch.
    returns: the day.
    """
    return int(now / 86400.0)

def csrf_token(secret: list[uint8], user: str, day: int) -> str:
    """A form's token: HMAC-SHA256 of the user's name and the day.

    secret: the server's secret.
    user: the user.
    day: the day (day_of).
    returns: the token, hexadecimal.
    """
    return hexlify(hmac_sha256(secret, encode_utf8(f"{user}\n{day}")))

def csrf_ok(secret: list[uint8], user: str, token: str, now: float) -> bool:
    """Whether a form's token is the user's, of today or yesterday (a
    page loaded before midnight).

    secret: the server's secret.
    user: the user.
    token: the token the form carried.
    now: the time.
    returns: true when it is.
    """
    var got: list[uint8] = []
    try:
        got = unhexlify(token)
    except ValueError:
        return false
    d = day_of(now)
    var ok = false
    for day in [d, d - 1]:
        if compare_digest(hmac_sha256(secret, encode_utf8(f"{user}\n{day}")), got):
            ok = true
    return ok
