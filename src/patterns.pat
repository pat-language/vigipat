"""The public pattern database: jail specs the project publishes for
everyone, signed with the release key, that a server fetches and adds
to the jails it sends its agents (docs/patterns.md).

A patterns file is `{"version": 1, "patterns": [spec, ...]}`, each spec
the shape of a `[[jail]]` table (jails.pat's apply_spec reads it). The
repository keeps the sources, one spec per `.json` file in `patterns/`;
`vigipat patterns build` merges them into `patterns.json` and signs it
with the release key into `patterns.sig` (the Ed25519 signature of the
file's exact bytes, base64, as release.pat signs a manifest). A server
with `[patterns] url` fetches both daily and on `vigipat patterns
fetch`, verifies the signature against the built-in release public key,
and only then replaces the kept copy: a fetch that fails for any
reason leaves the last good patterns in place. The fetched specs go
before the configuration's `[[jail]]` tables, so a local table wins a
name it shares with a fetched pattern, and a fetched pattern replaces a
built-in jail of its name (it is signed by the same key that signs the
agents' binaries).
"""

from std.json import Json, JsonNull, JsonInt, JsonObject, JsonArray, json_loads, json_dumps
from std.crypto import b64encode, ed25519_sign, encode_utf8
from release import RELEASE_PUB, read_seed, verify_manifest
from jails import check_specs
from feeds import download
from store import write_atomic
from logs import jget_str

# the patterns file's version this vigipat reads
PATTERNS_VERSION = 1

def patterns_path(data: str) -> str:
    """Where the fetched patterns are kept.

    data: the server's data directory.
    returns: the path.
    """
    return data + "/patterns.json"

def sig_path(data: str) -> str:
    """Where the fetched patterns' signature is kept.

    data: the server's data directory.
    returns: the path.
    """
    return data + "/patterns.sig"

def parse_patterns(text: str, where: str) -> list[Json] throws ValueError:
    """The patterns of a patterns.json text, checked.

    text: the file's text.
    where: where it came from, for messages.
    returns: the jail specs.
    throws ValueError: another version, no patterns, a bad spec.
    """
    j = json_loads(text)
    v = j.get("version").unwrap_or(JsonInt(0)).as_int().unwrap_or(0)
    if v != PATTERNS_VERSION:
        raise ValueError(f"{where}: patterns version {v}, this vigipat reads {PATTERNS_VERSION}")
    var specs: list[Json] = []
    for s in j.get("patterns").unwrap_or(JsonNull).as_list().unwrap_or([]):
        specs.append(s.clone())
    if len(specs) == 0:
        raise ValueError(f"{where}: no patterns")
    check_specs(specs, where)
    return specs

def load_specs(data: str) -> list[Json] throws IoError, ValueError:
    """The fetched patterns, as jail specs; none when never fetched.

    data: the server's data directory.
    returns: the specs, empty when no patterns.json is kept.
    throws IoError: the file cannot be read.
    throws ValueError: it is not valid patterns.
    """
    p = patterns_path(data)
    if not exists(p):
        return []
    return parse_patterns(read_file(p)?, p)

def build_specs(dir: str) -> list[Json] throws IoError, ValueError:
    """The patterns of a directory: each `.json` file one jail spec.

    dir: the directory (the repository's `patterns/`).
    returns: the specs, in the files' name order.
    throws IoError: a file cannot be read.
    throws ValueError: a file is not JSON or a spec, or the set is not valid.
    """
    var specs: list[Json] = []
    for name in list_dir(dir)?:
        if not name.ends_with(".json"):
            continue
        specs.append(json_loads(read_file(dir + "/" + name)?))
    if len(specs) == 0:
        raise ValueError(f"{dir}: no .json pattern files")
    check_specs(specs, dir)
    return specs

def patterns_text(specs: own list[Json]) -> str:
    """The patterns as patterns.json's text, the bytes that get signed.

    specs: the jail specs (moved into the text).
    returns: the text.
    """
    return json_dumps(
        JsonObject({"version": JsonInt(PATTERNS_VERSION), "patterns": JsonArray(move specs)}),
        indent = 1,
    ) + "\n"

def sign_patterns(key_path: str, text: str) -> str throws IoError, ValueError:
    """The patterns' signature, base64, made with the release key.

    key_path: the signing key (the release key, `vigipat release keygen`'s).
    text: the patterns.json text, exactly as published.
    returns: the signature, base64.
    throws IoError: the key cannot be read.
    throws ValueError: it is not a key.
    """
    seed = read_seed(key_path)
    return b64encode(ed25519_sign(seed, encode_utf8(text)))

def keep_patterns(text: str, sig: str, data: str, where: str, pub_b64: str) -> str throws IoError, ValueError:
    """Verify downloaded patterns and keep them; the last good ones
    stay on any failure.

    text: the patterns.json bytes, as downloaded.
    sig: the signature file's text, base64.
    data: the server's data directory.
    where: the URL they came from, for messages.
    pub_b64: the public key to verify against (the built-in release
        key's, RELEASE_PUB, at the fetch's call site).
    returns: a line saying what was kept.
    throws ValueError: the signature does not verify with pub_b64, or
        the patterns are not valid; nothing is replaced then.
    throws IoError: a file cannot be written.
    """
    if not verify_manifest(pub_b64, text, sig):
        raise ValueError(f"{where}: the signature is not the release key's: the patterns are not kept")
    specs = parse_patterns(text, where)
    write_atomic(patterns_path(data), text)
    write_atomic(sig_path(data), sig)
    return f"{len(specs)} patterns from {where} kept in {patterns_path(data)}"

def fetch_patterns(base: str, data: str) -> str throws IoError, ValueError:
    """Download the patterns, verify their signature, and keep them.

    base: the base URL (`https://host/dir`: patterns.json and
        patterns.sig under it).
    data: the server's data directory.
    returns: a line saying what was kept.
    throws IoError: a download or a file failed.
    throws ValueError: the signature is not the release key's, or the
        patterns are not valid. In both cases, and on any failure, the
        last good patterns are kept: nothing is replaced before the
        new ones have passed every check.
    """
    url = base + "/patterns.json"
    tmp = patterns_path(data) + ".part"
    sig_tmp = sig_path(data) + ".part"
    download(url, tmp)
    download(base + "/patterns.sig", sig_tmp)
    var text = read_file(tmp)?
    var sig = read_file(sig_tmp)?
    remove(tmp)?
    remove(sig_tmp)?
    return keep_patterns(text, sig, data, url, RELEASE_PUB)
