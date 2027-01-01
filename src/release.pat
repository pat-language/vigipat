"""Signed agent releases: what the agents update themselves from.

A release is three files under the server's `releases/<platform>/`:

- `vigipat`, the binary;
- `manifest.json`, its version, platform, size and SHA-256;
- `manifest.sig`, the Ed25519 signature of `manifest.json`'s bytes, in
  base64.

The signing key stays on the machine that builds the releases (`vigipat
release keygen`, `vigipat release sign`); the agents carry its public
key, built in from `keys/release.pub`, and install only a binary whose
manifest that key signed, of a version above their own, for their
platform. The server only hosts the files: whoever controls it still
cannot make an agent run a binary of their own.
"""

from std.json import Json, JsonObject, JsonStr, JsonInt, json_loads, json_dumps
from std.crypto import (
    ed25519_keypair,
    ed25519_public_key,
    ed25519_sign,
    ed25519_verify,
    sha256_hex,
    b64encode,
    b64decode,
    encode_utf8,
    decode_utf8,
)
from std.process import run_process
from osv import jstr

# the public key the agents trust, base64 of its 32 bytes
RELEASE_PUB = embed_str("../keys/release.pub")

@clone
class Manifest:
    """A release's description, as signed.

    version: the agent's version (`0.2.0`).
    platform: `<os>-<arch>` as `platform_of` gives it (`linux-x86_64`).
    size: the binary's size in bytes.
    sha256: the binary's SHA-256, hexadecimal.
    """
    version: str
    platform: str
    size: int
    sha256: str

def manifest_text(m: Manifest) -> str:
    """A manifest as written and signed.

    m: the manifest.
    returns: its JSON text.
    """
    return (
        json_dumps(JsonObject({"version": JsonStr(m.version), "platform": JsonStr(m.platform), "size": JsonInt(m.size), "sha256": JsonStr(m.sha256)}))
        + "\n"
    )

def parse_manifest(text: str) -> Manifest throws ValueError:
    """Read a manifest.

    text: its JSON text.
    returns: the manifest.
    throws ValueError: it is not a manifest.
    """
    j = json_loads(text)
    m = Manifest(
        jstr(j, "version"),
        jstr(j, "platform"),
        j.get("size").and_then(lambda x: x.as_int()).unwrap_or(-1),
        jstr(j, "sha256"),
    )
    if m.version == "" or m.platform == "" or m.size < 0 or len(m.sha256) != 64:
        raise ValueError("not a release manifest")
    return m

def version_parts(v: str) -> list[int] throws ValueError:
    """A version's numbers.

    v: `MAJOR.MINOR.PATCH` (any count of numbers).
    returns: them.
    throws ValueError: a part is not a number.
    """
    var out: list[int] = []
    for p in v.trim().split("."):
        if p == "" or p.byte_len() > 9:
            raise ValueError(f"not a version: {v}")
        for ch in p:
            if not "0123456789".contains(str(ch)):
                raise ValueError(f"not a version: {v}")
        out.append(int(p))
    return out

def version_above(a: str, b: str) -> bool:
    """Whether version `a` is above `b`; false when either is not a
    version.

    a: a version.
    b: another.
    returns: a > b.
    """
    try:
        x = version_parts(a)
        y = version_parts(b)
        for i in range(max(len(x), len(y))):
            xi = x[i] if i < len(x) else 0
            yi = y[i] if i < len(y) else 0
            if xi != yi:
                return xi > yi
        return false
    except ValueError:
        return false
    return false

def platform_of(sysname: str, machine: str) -> str:
    """A platform's name from `uname -s` and `uname -m`.

    sysname: `Linux`, `FreeBSD`.
    machine: `x86_64`, `amd64`, `aarch64`.
    returns: `linux-x86_64`, `freebsd-x86_64`, ...
    """
    var m = machine.trim()
    if m == "amd64":
        m = "x86_64"
    if m == "arm64":
        m = "aarch64"
    return sysname.trim().lower() + "-" + m

def this_platform() -> str throws IoError:
    """This machine's platform.

    returns: `linux-x86_64`, ...
    throws IoError: `uname` failed.
    """
    s = run_process(["uname", "-s"])?
    m = run_process(["uname", "-m"])?
    if s.status != 0 or m.status != 0:
        raise IoError("uname failed")
    return platform_of(s.out, m.out)

def verify_manifest(public_b64: str, text: str, sig_b64: str) -> bool:
    """Whether a manifest is signed by a key.

    public_b64: the public key, base64.
    text: the manifest's text, as received.
    sig_b64: its signature, base64.
    returns: true when the signature is good.
    """
    try:
        pk = b64decode(public_b64.trim())
        sig = b64decode(sig_b64.trim())
        if len(pk) != 32 or len(sig) != 64:
            return false
        return ed25519_verify(pk, encode_utf8(text), sig)
    except ValueError:
        return false
    return false

def keygen(key_path: str) -> str throws IoError:
    """Make a signing key: its 64-byte secret in `key_path` (mode 600, refused when
    the file exists).

    key_path: where the secret goes.
    returns: the public key, base64.
    throws IoError: the file exists or cannot be written.
    """
    if exists(key_path):
        raise IoError(f"{key_path} exists: a key is never overwritten")
    seed, pk = ed25519_keypair()
    tmp = key_path + ".new"
    write_file(tmp, "")?
    chmod(tmp, 0o600)?
    write_file(tmp, b64encode(seed) + "\n")?
    rename(tmp, key_path)?
    return b64encode(pk)

def read_seed(key_path: str) -> list[uint8] throws IoError, ValueError:
    """A signing key's secret.

    key_path: the key file.
    returns: its bytes: the 32-byte seed or the 64-byte secret key.
    throws IoError: it cannot be read, or others than its owner can.
    throws ValueError: it is not a key.
    """
    if file_mode(key_path)? & 0o077 != 0:
        raise IoError(f"{key_path}: others than its owner can read it (chmod 600)")
    seed = b64decode(read_file(key_path)?.trim())
    if len(seed) != 32 and len(seed) != 64:
        raise ValueError(f"{key_path}: not an Ed25519 key")
    return seed

def sign_release(
    key_path: str,
    binary: str,
    version: str,
    platform: str,
    out_dir: str,
) -> Manifest throws IoError, ValueError:
    """Sign a binary into `out_dir/<platform>/`: the binary, its manifest
    and the manifest's signature. The key must match the agents'
    built-in public key.

    key_path: the signing key.
    binary: the binary.
    version: its version.
    platform: its platform (`linux-x86_64`).
    out_dir: where the release goes.
    returns: the manifest.
    throws IoError: a file failed, or the key is not the one the agents trust.
    throws ValueError: a bad key or version.
    """
    version_parts(version)
    seed = read_seed(key_path)
    pk = ed25519_public_key(seed)
    if b64encode(pk) != RELEASE_PUB.trim():
        raise IoError(f"{key_path} is not the key of keys/release.pub")
    data = read_bytes(binary)?
    m = Manifest(version, platform, len(data), sha256_hex(data))
    text = manifest_text(m)
    sig = b64encode(ed25519_sign(seed, encode_utf8(text)))
    d = out_dir + "/" + platform
    makedirs(d)?
    write_bytes(d + "/vigipat.new", data)?
    chmod(d + "/vigipat.new", 0o755)?
    rename(d + "/vigipat.new", d + "/vigipat")?
    write_file(d + "/manifest.json", text)?
    write_file(d + "/manifest.sig", sig + "\n")?
    if not verify_manifest(RELEASE_PUB, text, sig):
        raise IoError("the signature just made does not verify")
    return m
