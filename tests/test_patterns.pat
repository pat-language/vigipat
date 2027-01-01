"""The public pattern database: the repository's patterns build, sign,
verify and keep (the last good ones on a failure), merge under the
local tables, and the false-positive gate: no pattern counts an
ordinary URL, every attack URL is counted by one."""

from std.json import Json, JsonObject, JsonStr, JsonInt, JsonArray, json_loads
from std.crypto import ed25519_keypair, b64encode, ed25519_sign, encode_utf8
from std.re import regex
from vigipat.patterns import (
    PATTERNS_VERSION,
    patterns_path,
    sig_path,
    parse_patterns,
    load_specs,
    build_specs,
    patterns_text,
    sign_patterns,
    keep_patterns,
)
from vigipat.jails import Jail, Hit, jails_for, jail_matches
from vigipat.release import verify_manifest, RELEASE_PUB
from fakes import temp_dir, drop

def pattern_jails() -> list[Jail] throws IoError, ValueError:
    """The repository's patterns as jails (the db- ones).

    returns: them.
    throws IoError: a file cannot be read.
    throws ValueError: a pattern is not valid.
    """
    specs = build_specs("patterns")
    var out: list[Jail] = []
    for j in jails_for("", specs):
        if j.name.starts_with("db-"):
            out.append(j.clone())
    return out

def matches_any(jails: list[Jail], target: str, status: int) -> bool:
    """Whether any pattern jail counts a GET of `target` answered `status`.

    jails: the pattern jails.
    target: the request's target.
    status: the answer's status.
    returns: whether one counts it.
    """
    for j in jails:
        if j.path == "":
            continue
        re = regex(j.path).unwrap()
        h = Hit(0.0, "203.0.113.1", [], "GET", target, status, "GET " + target + " HTTP/1.1")
        if jail_matches(j, Some(re), h, None, None):
            return true
    return false

def corpus(path: str) -> list[str] throws IoError:
    """The non-comment lines of a corpus file.

    path: the file.
    returns: the lines, trimmed.
    throws IoError: the file cannot be read.
    """
    var out: list[str] = []
    for line in read_file(path)?.split("\n"):
        t = line.trim()
        if t != "" and not t.starts_with("#"):
            out.append(t)
    return out

def test_fp_gate() throws IoError, ValueError:
    """No pattern counts an ordinary URL; every attack URL is counted;
    a 200 answer counts for none (the patterns count 4xx and 5xx, as
    the built-in web-intrusion does).

    throws IoError: a file cannot be read.
    throws ValueError: a pattern is not valid.
    """
    jails = pattern_jails()
    assert len(jails) >= 5
    for t in corpus("tests/data/patterns-ordinary.txt"):
        assert not matches_any(jails, t, 404)
        assert not matches_any(jails, t, 403)
    var hits = 0
    for t in corpus("tests/data/patterns-attacks.txt"):
        assert matches_any(jails, t, 404)
        assert not matches_any(jails, t, 200)
        hits += 1
    assert hits >= 10

def test_build_sign_verify() throws IoError, ValueError:
    """The patterns build to a text that parses back to the same
    specs; a key's signature verifies with its public half, and not
    with the release key's.

    throws IoError: a file cannot be read or written.
    throws ValueError: a pattern or key is not valid.
    """
    specs = build_specs("patterns")
    n = len(specs)
    text = patterns_text(specs)
    back = parse_patterns(text, "test")
    assert len(back) == n
    # a throwaway key signs; its public half verifies, the release key's does not
    seed, pk = ed25519_keypair()
    d = temp_dir("patterns-sign")
    kp = d + "/key"
    write_file(kp, b64encode(seed) + "\n")?
    chmod(kp, 0o600)?
    sig = sign_patterns(kp, text)
    assert verify_manifest(b64encode(pk), text, sig)
    assert not verify_manifest(RELEASE_PUB, text, sig)
    drop(d)

def test_keep_last_good() throws IoError, ValueError:
    """Patterns are kept only after the signature verifies and they
    parse; a bad signature, bad patterns or another version leave the
    last good ones in place.

    throws IoError: a file cannot be read or written.
    throws ValueError: a pattern or key is not valid.
    """
    d = temp_dir("patterns-keep")
    seed, pk = ed25519_keypair()
    pub = b64encode(pk)
    specs = build_specs("patterns")
    good = patterns_text(specs.clone())
    good_sig = b64encode(ed25519_sign(seed, encode_utf8(good)))
    # a good fetch keeps them
    msg = keep_patterns(good, good_sig, d, "https://x/patterns.json", pub)
    assert msg.contains("kept")
    assert len(load_specs(d)) == len(specs)
    kept = read_file(patterns_path(d))?
    # a bad signature changes nothing
    try:
        keep_patterns(good, b64encode(ed25519_sign(seed, encode_utf8("other"))), d, "https://x/patterns.json", pub)
        assert false
    except ValueError as e:
        assert e.message().contains("signature")
    assert read_file(patterns_path(d))? == kept
    # patterns that do not parse change nothing either
    bad = JsonObject({"version": JsonInt(PATTERNS_VERSION), "patterns": JsonArray([])})
    bad_text = json_dumps(bad) + "\n"
    bad_sig = b64encode(ed25519_sign(seed, encode_utf8(bad_text)))
    try:
        keep_patterns(bad_text, bad_sig, d, "https://x/patterns.json", pub)
        assert false
    except ValueError as e:
        assert e.message().contains("no patterns")
    assert read_file(patterns_path(d))? == kept
    # another version neither
    v2 = JsonObject({"version": JsonInt(PATTERNS_VERSION + 1), "patterns": JsonArray([JsonObject({"name": JsonStr("db-x")})])})
    v2_text = json_dumps(v2) + "\n"
    v2_sig = b64encode(ed25519_sign(seed, encode_utf8(v2_text)))
    try:
        keep_patterns(v2_text, v2_sig, d, "https://x/patterns.json", pub)
        assert false
    except ValueError as e:
        assert e.message().contains("version")
    assert read_file(patterns_path(d))? == kept
    assert exists(sig_path(d))
    drop(d)

def test_merge_precedence() throws IoError, ValueError:
    """The fetched specs go before the local [[jail]] tables: a local
    table wins a shared name, a fetched pattern replaces a built-in
    jail of its name.

    throws IoError: a file cannot be read.
    throws ValueError: a pattern is not valid.
    """
    fetched = json_loads(read_file("patterns/go-pprof.json")?)
    local = JsonObject(
        {
            "name": JsonStr("db-go-pprof"),
            "path": JsonStr("/local-pprof([/?]|$)"),
            "statuses": JsonArray([JsonStr("4xx")]),
        },
    )
    var specs: list[Json] = [fetched.clone(), local]
    var found = ""
    for j in jails_for("", specs):
        if j.name == "db-go-pprof":
            found = j.path
    assert found == "/local-pprof([/?]|$)"
    # a fetched pattern named as a built-in replaces it
    replace = JsonObject(
        {
            "name": JsonStr("web-bad-request"),
            "path": JsonStr("/never([?]|$)"),
            "statuses": JsonArray([JsonStr("4xx")]),
        },
    )
    var specs2: list[Json] = [replace]
    var path = ""
    var statuses: list[int] = []
    for j in jails_for("", specs2):
        if j.name == "web-bad-request":
            path = j.path
            statuses = j.statuses.clone()
    assert path == "/never([?]|$)"
    assert len(statuses) == 1

def test_bad_specs_refused() throws IoError, ValueError:
    """A pattern with an unknown key, a bad regex or no name is refused
    at the build.

    throws IoError: a file cannot be read or written.
    throws ValueError: expected, for each bad spec.
    """
    d = temp_dir("patterns-bad")
    write_file(d + "/bad-key.json", "{\"name\": \"db-x\", \"bogus\": 1}")?
    try:
        build_specs(d)
        assert false
    except ValueError as e:
        assert e.message().contains("bogus")
    write_file(d + "/bad-key.json", "{\"name\": \"db-x\", \"path\": \"/x(\"}")?
    try:
        build_specs(d)
        assert false
    except ValueError as e:
        assert e.message().contains("path")
    write_file(d + "/bad-key.json", "{\"path\": \"/x\"}")?
    try:
        build_specs(d)
        assert false
    except ValueError as e:
        assert e.message().contains("name")
    drop(d)
