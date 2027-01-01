"""The ssh probe: the server's effective configuration (`sshd -T`, or
the configuration files when it cannot run), and the authorized keys of
every account, as fingerprints."""

from std.json import Json, JsonNull, JsonBool, JsonStr, JsonInt, JsonArray, JsonObject
from std.crypto import sha256, b64decode, b64encode_nopad
from text import lines_of, words, after, before, rfind
from jx import jopt, jstrs, jstrs_dict
from ctx import Ctx
from probe.accounts import PasswdEntry

# the sshd settings kept, by sshd -T's lower-case names
SSHD_KEYS = [
    "port",
    "listenaddress",
    "passwordauthentication",
    "kbdinteractiveauthentication",
    "challengeresponseauthentication",
    "permitrootlogin",
    "pubkeyauthentication",
    "permitemptypasswords",
    "usepam",
    "authenticationmethods",
    "allowusers",
    "allowgroups",
    "denyusers",
    "denygroups",
    "authorizedkeysfile",
    "authorizedkeyscommand",
    "x11forwarding",
    "allowtcpforwarding",
    "gatewayports",
    "maxauthtries",
]

# the settings whose value is a list of words, one entry each
SSHD_LISTS = [
    "allowusers",
    "allowgroups",
    "denyusers",
    "denygroups",
    "authorizedkeysfile",
    "authenticationmethods",
]

# the key types an authorized_keys line may carry
KEY_TYPES = [
    "ssh-ed25519",
    "ssh-rsa",
    "ssh-dss",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "ssh-ed25519-cert-v01@openssh.com",
    "ssh-rsa-cert-v01@openssh.com",
    "ecdsa-sha2-nistp256-cert-v01@openssh.com",
]

def add_value(d: var dict[str, list[str]], key: str, value: str):
    """Add a setting's value, split into words for the list settings.

    d: the settings.
    key: the setting, lower case.
    value: its value as written.
    """
    if key not in d:
        d[key] = []
    if key in SSHD_LISTS:
        for w in words(value):
            d[key].append(w)
    else:
        d[key].append(value.trim())

def parse_sshd_t(text: str) -> dict[str, list[str]]:
    """Read `sshd -T`: one `key value` line per setting, a setting with
    several values (port, listenaddress) on several lines.

    text: the output.
    returns: the settings of SSHD_KEYS present, each with its values.
    """
    var d: dict[str, list[str]] = {}
    for line in lines_of(text):
        t = line.trim()
        if t == "":
            continue
        key = before(t, " ").lower()
        if key in SSHD_KEYS:
            add_value(d, key, after(t, " "))
    return d

def parse_sshd_config(text: str) -> dict[str, list[str]]:
    """Read an sshd_config text, its includes expanded in place, as sshd
    reads it outside `Match` blocks: the first value of a setting wins
    (port, listenaddress and the user and group lists accumulate);
    `Match` ends the global part.

    text: the text.
    returns: the settings of SSHD_KEYS set, each with its values.
    """
    var d: dict[str, list[str]] = {}
    for line in lines_of(text):
        t = line.trim()
        if t == "" or t.starts_with("#"):
            continue
        w = words(t.replace("=", " "))
        if len(w) < 2:
            continue
        key = w[0].lower()
        if key == "match":
            return d
        if key not in SSHD_KEYS:
            continue
        accumulates = (
            key == "port"
            or key == "listenaddress"
            or key == "allowusers"
            or key == "allowgroups"
            or key == "denyusers"
            or key == "denygroups"
        )
        if key in d and not accumulates:
            continue
        add_value(d, key, " ".join(w[1:]))
    return d

def expand_includes(ctx: var Ctx, path: str, depth: int) -> str:
    """An sshd_config file's text with each `Include` line replaced by
    the files it names, in order (a relative pattern is under /etc/ssh;
    a pattern is a glob, its matches in sorted order, as sshd reads
    them).

    ctx: the collection's context.
    path: the file.
    depth: the nesting so far; past 4 an Include is left out.
    returns: the text.
    """
    var out: list[str] = []
    match ctx.read("ssh", path):
        case Some(t):
            for line in lines_of(t):
                w = words(line.trim())
                if len(w) >= 2 and w[0].lower() == "include":
                    if depth >= 4:
                        continue
                    for pat in w[1:]:
                        var full = pat
                        if not full.starts_with("/"):
                            full = "/etc/ssh/" + full
                        found = glob(full)
                        if len(found) == 0:
                            # an unreadable directory matches nothing:
                            # listing it records why
                            ctx.list("ssh", full.byte_slice(0, rfind(full, "/")))
                        for f in found:
                            out.append(expand_includes(ctx, f, depth + 1))
                else:
                    out.append(line)
        case None:
            pass
    return "\n".join(out)

@clone
class AuthorizedKey:
    """A key of an authorized_keys file.

    user: the account.
    file: the file.
    type: the key type (`ssh-ed25519`).
    bits: the key's size in bits, 0 when unknown.
    fingerprint: `SHA256:` and the base64 of the key blob's SHA-256, as
        `ssh-keygen -lf` prints it.
    comment: the comment after the key.
    options: the options before the key (`from="10.0.0.0/8"`,
        `command="..."`), as written.
    """
    user: str
    file: str
    type: str
    bits: int
    fingerprint: str
    comment: str
    options: list[str]

    def to_json(self) -> Json:
        """The key as JSON, without its body.

        returns: an object with user, file, type, bits, fingerprint,
            comment and options.
        """
        var o: dict[str, Json] = {}
        o["user"] = JsonStr(self.user)
        o["file"] = JsonStr(self.file)
        o["type"] = JsonStr(self.type)
        o["bits"] = JsonInt(self.bits) if self.bits > 0 else JsonNull
        o["fingerprint"] = JsonStr(self.fingerprint)
        o["comment"] = jopt(self.comment)
        o["options"] = jstrs(self.options)
        return JsonObject(move o)

def split_quoted(line: str) -> list[str]:
    """Split a line at blanks outside double quotes (an option's value
    may hold blanks: `command="a b"`).

    line: the line.
    returns: the words, quotes kept.
    """
    var out: list[str] = []
    var cur = ""
    var quoted = false
    var esc = false
    for c in line:
        if esc:
            cur += c
            esc = false
        elif c == '\\' and quoted:
            cur += c
            esc = true
        elif c == '"':
            cur += c
            quoted = not quoted
        elif (c == ' ' or c == '\t') and not quoted:
            if cur != "":
                out.append(cur)
                cur = ""
        else:
            cur += c
    if cur != "":
        out.append(cur)
    return out

def split_options(s: str) -> list[str]:
    """Split an options field at commas outside double quotes.

    s: the field.
    returns: the options.
    """
    var out: list[str] = []
    var cur = ""
    var quoted = false
    for c in s:
        if c == '"':
            quoted = not quoted
            cur += c
        elif c == ',' and not quoted:
            out.append(cur)
            cur = ""
        else:
            cur += c
    if cur != "":
        out.append(cur)
    return out

def be_uint32(b: list[uint8], at: int) -> int:
    """A big-endian 32-bit integer.

    b: the bytes.
    at: its offset.
    returns: the integer, -1 past the end.
    """
    if at + 4 > len(b):
        return -1
    return (int(b[at]) << 24) | (int(b[at + 1]) << 16) | (int(b[at + 2]) << 8) | int(b[at + 3])

def key_bits(typ: str, blob: list[uint8]) -> int:
    """A key's size in bits: the RSA modulus's (the blob is the type,
    the exponent and the modulus, each length-prefixed), the curve's for
    the others.

    typ: the key type.
    blob: the decoded key.
    returns: the bits, 0 when unknown.
    """
    if typ.contains("ed25519"):
        return 256
    if typ.contains("nistp256"):
        return 256
    if typ.contains("nistp384"):
        return 384
    if typ.contains("nistp521"):
        return 521
    if typ == "ssh-dss":
        return 1024
    if typ != "ssh-rsa":
        return 0
    var at = 0
    for _ in range(2):
        n = be_uint32(blob, at)
        if n < 0:
            return 0
        at += 4 + n
    n = be_uint32(blob, at)
    if n <= 0 or at + 4 + n > len(blob):
        return 0
    var i = at + 4
    var end = at + 4 + n
    while i < end and blob[i] == uint8(0):
        i += 1
    if i == end:
        return 0
    var top = int(blob[i])
    var bits = (end - i - 1) * 8
    while top > 0:
        bits += 1
        top = top >> 1
    return bits

def blob_has_type(blob: list[uint8], typ: str) -> bool:
    """Whether a decoded key starts with its type, as the key format
    requires (a length, then the type's name).

    blob: the decoded key.
    typ: the type the line names.
    returns: true when they agree.
    """
    n = be_uint32(blob, 0)
    if n != typ.byte_len() or 4 + n > len(blob):
        return false
    for i in range(n):
        if blob[4 + i] != typ.byte(i):
            return false
    return true

def parse_authorized_keys(text: str, user: str, file: str) -> list[AuthorizedKey]:
    """Read an authorized_keys file (sshd(8), AUTHORIZED_KEYS FILE
    FORMAT): `[options] type base64 [comment]` lines. A line whose key
    does not decode is skipped.

    text: the file's text.
    user: the account.
    file: the file's path.
    returns: the keys.
    """
    var out: list[AuthorizedKey] = []
    for line in lines_of(text):
        t = line.trim()
        if t == "" or t.starts_with("#"):
            continue
        w = split_quoted(t)
        var k = -1
        for i, x in enumerate(w):
            if k < 0 and x in KEY_TYPES:
                k = i
        if k < 0 or k + 1 >= len(w) or k > 1:
            continue
        var blob: list[uint8] = []
        try:
            blob = b64decode(w[k + 1])
        except ValueError:
            continue
        if not blob_has_type(blob, w[k]):
            continue
        fp = "SHA256:" + b64encode_nopad(sha256(blob))
        var opts: list[str] = []
        if k == 1:
            opts = split_options(w[0])
        out.append(
            AuthorizedKey(
                user,
                file,
                w[k],
                key_bits(w[k], blob),
                fp,
                " ".join(w[k + 2:]),
                move opts,
            ),
        )
    return out

def key_files(patterns: list[str], user: PasswdEntry) -> list[str]:
    """The authorized keys files of an account, from AuthorizedKeysFile's
    patterns: `%h` the home, `%u` the user, `%%` a percent; a relative
    path is under the home.

    patterns: the patterns.
    user: the account.
    returns: the paths.
    """
    var out: list[str] = []
    for p in patterns:
        if p == "none":
            continue
        var s = p.replace("%%", "\x01").replace("%h", user.home).replace("%u", user.name).replace("%U", str(user.uid)).replace(
            "\x01",
            "%",
        )
        if not s.starts_with("/"):
            s = user.home + "/" + s
        if s not in out:
            out.append(s)
    return out

def collect_ssh(ctx: var Ctx, users: list[PasswdEntry]) -> Json:
    """Collect the sshd configuration and every account's authorized
    keys.

    ctx: the collection's context.
    users: the accounts of /etc/passwd.
    returns: the ssh section.
    """
    var installed = false
    var source = ""
    var cfg: dict[str, list[str]] = {}
    match ctx.which("sshd"):
        case Some(_):
            installed = true
            match ctx.run("ssh", ["sshd", "-T"]):
                case Some(t):
                    cfg = parse_sshd_t(t)
                    source = "sshd -T"
                case None:
                    pass
        case None:
            pass
    for conf in ["/etc/ssh/sshd_config", "/usr/local/etc/ssh/sshd_config"]:
        # the second: OpenSSH from FreeBSD's packages (OPNsense)
        if source == "" and exists(conf):
            installed = true
            source = "sshd_config"
            cfg = parse_sshd_config(expand_includes(ctx, conf, 0))
    var patterns = cfg.get("authorizedkeysfile").unwrap_or(
        [".ssh/authorized_keys", ".ssh/authorized_keys2"],
    )
    var keys: list[AuthorizedKey] = []
    var hidden = 0
    var seen: set[str] = set()
    for u in users:
        for f in key_files(patterns, u):
            if f in seen:
                continue
            seen.add(f)
            if exists(f):
                match ctx.read("ssh", f):
                    case Some(t):
                        keys.extend(parse_authorized_keys(t, u.name, f))
                    case None:
                        pass
            elif (
                not ctx.root
                and not is_dir(u.home + "/.ssh")
                and is_dir(u.home)
                and list_dir(u.home).is_err()
            ):
                hidden += 1
    if hidden > 0:
        ctx.fail(
            "ssh",
            "authorized_keys",
            f"{hidden} home directories cannot be listed (not root): their keys are not seen",
        )
    var o: dict[str, Json] = {}
    o["installed"] = JsonBool(installed)
    o["config_source"] = jopt(source)
    o["config"] = jstrs_dict(cfg)
    o["authorized_keys"] = JsonArray([k.to_json() for k in keys])
    return JsonObject(move o)
