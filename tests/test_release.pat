"""Signed releases: versions in order, the manifest's signature, the
platform's name, and the server's release endpoint behind the agents'
tokens."""

from std.crypto import ed25519_keypair, ed25519_sign, b64encode, encode_utf8, sha256_hex
from vigipat.release import (
    Manifest,
    manifest_text,
    parse_manifest,
    verify_manifest,
    version_above,
    platform_of,
)
from vigipat.store import add_token
from vigipat.web import route, Site, release_path
from vigipat.config import default_config
from vigipat.http import Request
from fakes import temp_dir

def test_version_order():
    """Versions compare by their numbers, a missing part counting 0; a
    bad version is never above."""
    assert version_above("0.2.0", "0.1.0")
    assert version_above("0.10.0", "0.9.9")
    assert version_above("1.0.1", "1.0")
    assert not version_above("1.0", "1.0.0")
    assert not version_above("0.1.0", "0.2.0")
    assert not version_above("0.2.0-rc1", "0.1.0")
    assert not version_above("", "0.1.0")

def test_platform_names():
    """`uname`'s names give one platform name per OS and CPU."""
    assert platform_of("Linux\n", "x86_64\n") == "linux-x86_64"
    assert platform_of("FreeBSD", "amd64") == "freebsd-x86_64"
    assert platform_of("Linux", "arm64") == "linux-aarch64"

def test_manifest_signature() throws ValueError:
    """A manifest verifies under its key only, and not once changed.

    throws ValueError: a key failed.
    """
    secret, public = ed25519_keypair()
    m = Manifest("0.2.0", "linux-x86_64", 3, sha256_hex([1, 2, 3]))
    text = manifest_text(m)
    sig = b64encode(ed25519_sign(secret, encode_utf8(text)))
    pk = b64encode(public)
    assert verify_manifest(pk, text, sig)
    assert not verify_manifest(pk, text.replace("0.2.0", "0.9.0"), sig)
    _s2, other = ed25519_keypair()
    assert not verify_manifest(b64encode(other), text, sig)
    assert not verify_manifest(pk, text, "not base64!")
    back = parse_manifest(text)
    assert back.version == "0.2.0" and back.size == 3 and back.sha256 == m.sha256

def test_release_paths():
    """Only a release's three files, under a plain platform name."""
    assert (
        release_path("/d", "/api/v1/release/linux-x86_64/manifest.json").unwrap()
        == "/d/releases/linux-x86_64/manifest.json"
    )
    assert release_path("/d", "/api/v1/release/linux-x86_64/vigipat").is_some()
    assert release_path("/d", "/api/v1/release/../vigipat").is_none()
    assert release_path("/d", "/api/v1/release/linux-x86_64/token").is_none()
    assert release_path("/d", "/api/v1/release/..%2f/manifest.json").is_none()
    assert release_path("/d", "/api/v1/release/Linux/manifest.json").is_none()

def get(data: str, path: str, token: str) -> (int, str, int):
    """GET a release file.

    data: the data directory.
    path: the path.
    token: the bearer token, "" for none.
    returns: the status, the text body and the binary body's size.
    """
    var h: dict[str, str] = {}
    if token != "":
        h["authorization"] = "Bearer " + token
    r = route(Site(data, default_config()), Request("GET", path, "", h, "", "HTTP/1.1"), "10.0.0.9")
    return (r.status, r.body, len(r.body_bytes))

def test_release_endpoint() throws IoError, ValueError:
    """The server gives a release's files to a valid token only.

    throws IoError: a file failed.
    throws ValueError: a token failed.
    """
    d = temp_dir("release")
    t = add_token(d, "web1")
    makedirs(d + "/releases/linux-x86_64")?
    write_file(d + "/releases/linux-x86_64/manifest.json", "{\"version\": \"0.2.0\"}\n")?
    write_bytes(d + "/releases/linux-x86_64/vigipat", [0, 255, 7, 128])?
    s1, _b1, _n1 = get(d, "/api/v1/release/linux-x86_64/manifest.json", "")
    assert s1 == 401
    s2, _b2, _n2 = get(d, "/api/v1/release/linux-x86_64/manifest.json", "wrong")
    assert s2 == 401
    s3, b3, _n3 = get(d, "/api/v1/release/linux-x86_64/manifest.json", t)
    assert s3 == 200 and b3.contains("0.2.0")
    s4, b4, n4 = get(d, "/api/v1/release/linux-x86_64/vigipat", t)
    assert s4 == 200 and b4 == "" and n4 == 4
    s5, _b5, _n5 = get(d, "/api/v1/release/freebsd-x86_64/manifest.json", t)
    assert s5 == 404
