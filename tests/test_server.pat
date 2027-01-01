"""The server: tokens kept hashed, the profile endpoint's
authentication, the storage and its history, the configuration, and one
exchange over a real socket."""

from std.json import Json, JsonNull, json_loads
from std.net import Conn, Listener, listen, connect
from std.future import spawn_local, block_on
from std.process import run_process
from std.crypto import random_bytes, hexlify
from vigipat.store import (
    add_token,
    read_tokens,
    authenticate,
    store_profile,
    read_profile,
    list_machines,
    valid_host,
)
from vigipat.web import route, serve_conn, Site
from vigipat.conn import plain_stream
from vigipat.config import default_config
from vigipat.http import Request
from vigipat.config import parse_config
from vigipat.history import profile_changes

PROFILE = "{\"schema\": 1, \"collected_at\": \"2099-01-01T00:00:00Z\",\n\"identity\": {\"hostname\": \"sample1\", \"os_id\": \"debian\", \"os_version\": \"12\", \"agent_version\": \"0.1.0\", \"agent_root\": true},\n\"kernel\": {\"running\": \"6.1.0-9-amd64\", \"installed\": [], \"reboot_pending\": false, \"sysctl\": {}},\n\"packages\": {\"manager\": \"dpkg\", \"count\": 2, \"list\": [\n  {\"name\": \"openssh-server\", \"version\": \"1:9.2p1-2+deb12u3\", \"arch\": \"amd64\", \"source\": \"openssh\", \"source_version\": \"1:9.2p1-2+deb12u3\"},\n  {\"name\": \"vim\", \"version\": \"2:9.0.1378-2\", \"arch\": \"amd64\", \"source\": \"vim\", \"source_version\": \"2:9.0.1378-2\"}]},\n\"network\": {\"listening\": [{\"proto\": \"tcp\", \"address\": \"0.0.0.0\", \"port\": 22, \"scope\": \"any\", \"processes\": [{\"name\": \"sshd\", \"pid\": 1}]}]},\n\"accounts\": {\"login_users\": [{\"name\": \"admin1\", \"shell\": \"/bin/bash\", \"password\": \"set\"}], \"admin_groups\": {\"sudo\": [\"admin1\"]}},\n\"errors\": []}"

def temp_dir() -> str:
    """A new directory under tmp/ for one test.

    returns: its path.
    """
    d = f"{getcwd()}/tmp/test-server-{hexlify(random_bytes(6))}"
    makedirs(d).unwrap()
    return d

def drop(d: str):
    """Remove a test's directory.

    d: the directory.
    """
    if d.contains("/tmp/test-server-"):
        remove_tree(d).unwrap()

def parse(text: str) -> Json:
    """JSON the test knows is valid.

    text: the text.
    returns: the value.
    """
    try:
        return json_loads(text)
    except ValueError as e:
        eprint(e.message())
        assert false
    return JsonNull

def post(data: str, auth: str, body: str) -> (int, str):
    """POST a body to the profile endpoint.

    data: the data directory.
    auth: the Authorization header, "" for none.
    body: the body.
    returns: the status and the response's body.
    """
    var h: dict[str, str] = {}
    if auth != "":
        h["authorization"] = auth
    r = route(
        Site(data, default_config()),
        Request("POST", "/api/v1/profile", "", h, body, "HTTP/1.1"),
        "127.0.0.1",
    )
    return (r.status, r.body)

def test_tokens() throws IoError, ValueError:
    """A token is shown once and kept as its SHA-256; a new one replaces
    the machine's old one; a bad name is refused.

    throws IoError: a file or a socket failed.
    throws ValueError: a value the test builds is not valid.
    """
    d = temp_dir()
    t1 = add_token(d, "web1")
    assert t1.starts_with("vgp_")
    assert t1.byte_len() == 47
    t2 = add_token(d, "db1")
    text = read_file(d + "/tokens.json")?
    assert not text.contains(t1)
    assert not text.contains(t2.byte_slice(4, 47))
    assert file_mode(d + "/tokens.json")? == 0o600
    ts = read_tokens(d)
    assert len(ts) == 2
    assert authenticate(ts, "Bearer " + t1).unwrap() == "web1"
    assert authenticate(ts, "Bearer " + t2).unwrap() == "db1"
    assert authenticate(ts, "Bearer vgp_nope").is_none()
    assert authenticate(ts, t1).is_none()
    assert authenticate(ts, "").is_none()
    t3 = add_token(d, "web1")
    ts2 = read_tokens(d)
    assert len(ts2) == 2
    assert authenticate(ts2, "Bearer " + t1).is_none()
    assert authenticate(ts2, "Bearer " + t3).unwrap() == "web1"
    var refused = false
    try:
        add_token(d, "../etc")
    except ValueError:
        refused = true
    assert refused
    assert valid_host("app1.example-1")
    assert not valid_host("a/b")
    assert not valid_host(".hidden")
    drop(d)

def test_profile_endpoint() throws IoError, ValueError:
    """401 without a known token, 400 for a body that is not a profile,
    405 for another method; a profile is stored under the token's
    machine, whatever its own name.

    throws IoError: a file or a socket failed.
    throws ValueError: a value the test builds is not valid.
    """
    d = temp_dir()
    t = add_token(d, "web1")
    s1, b1 = post(d, "", PROFILE)
    assert s1 == 401
    assert b1.contains("token")
    s2, _b2 = post(d, "Bearer vgp_x", PROFILE)
    assert s2 == 401
    s3, b3 = post(d, "Bearer " + t, "not json")
    assert s3 == 400
    assert b3.contains("not JSON")
    s4, b4 = post(d, "Bearer " + t, "{\"schema\": 2}")
    assert s4 == 400
    assert b4.contains("schema 2")
    s5, _b5 = post(d, "Bearer " + t, "[1]")
    assert s5 == 400
    s6, b6 = post(d, "Bearer " + t, PROFILE)
    assert s6 == 200
    assert b6 == "{\"host\": \"web1\", \"changes\": 1}\n"
    assert list_machines(d) == ["web1"]
    p = read_profile(d, "web1").unwrap()
    assert p.get("identity").unwrap().get("hostname").unwrap().as_str().unwrap() == "sample1"
    g = route(
        Site(d, default_config()),
        Request("GET", "/api/v1/profile", "", {}, "", "HTTP/1.1"),
        "127.0.0.1",
    )
    assert g.status == 405
    h = route(
        Site(d, default_config()),
        Request("GET", "/api/v1/health", "", {}, "", "HTTP/1.1"),
        "127.0.0.1",
    )
    assert h.status == 200
    assert (
        route(Site(d, default_config()), Request("GET", "/", "", {}, "", "HTTP/1.1"), "127.0.0.1").status
        == 404
    )
    drop(d)

def test_history() throws IoError, ValueError:
    """A profile that changes something appends its changes; one that
    changes nothing but the time appends nothing.

    throws IoError: a file or a socket failed.
    throws ValueError: a value the test builds is not valid.
    """
    d = temp_dir()
    first = store_profile(d, "web1", parse(PROFILE))
    assert first == ["first profile"]
    same = store_profile(
        d,
        "web1",
        parse(PROFILE.replace("2099-01-01T00:00:00Z", "2099-01-02T00:00:00Z")),
    )
    assert len(same) == 0
    changed = PROFILE.replace("1:9.2p1-2+deb12u3\", \"arch\"", "1:9.2p1-2+deb12u5\", \"arch\"").replace(
        "\"port\": 22",
        "\"port\": 2222",
    )
    ch = store_profile(d, "web1", parse(changed))
    assert ch.contains(
        "package upgraded: openssh-server:amd64 1:9.2p1-2+deb12u3 -> 1:9.2p1-2+deb12u5",
    )
    assert ch.contains("listening added: tcp 0.0.0.0:2222 sshd")
    assert ch.contains("listening removed: tcp 0.0.0.0:22 sshd")
    lines = read_file(d + "/machines/web1/history.jsonl")?.split("\n")
    # two entries and the final line end
    assert len(lines) == 3
    assert lines[1].contains("2222")
    seen = parse(read_file(d + "/machines/web1/seen.json")?)
    assert seen.get("changes").unwrap().as_int().unwrap() == 3
    added = profile_changes(
        parse(PROFILE),
        parse(PROFILE.replace("\"sudo\": [\"admin1\"]", "\"sudo\": [\"admin1\", \"bob\"]")),
    )
    assert added == ["administrator added: sudo: bob"]
    drop(d)

def test_config() throws ValueError:
    """The configuration's values and defaults; bad values refused.

    throws ValueError: a value the test builds is not valid.
    """
    c = parse_config(
        "listen = \"127.0.0.1:9000\"\ndata = \"/srv/v\"\n[levels]\nepss = 0.2\nmany_users = 3\n[machines.web1]\nreach = \"internet\"\ninternet_ports = [443, \"udp/80\"]\n[mitigations]\n\"CVE-2099-1\" = \"blocked\"\n",
        "t.toml",
    )
    assert c.host == "127.0.0.1"
    assert c.port == 9000
    assert c.data == "/srv/v"
    assert c.epss == 0.2
    assert c.many_users == 3
    assert c.machine("web1").reach == "internet"
    assert c.machine("web1").internet_ports == [443]
    assert c.machine("web1").internet_sockets == ["udp/80"]
    assert c.machine("other").reach == ""
    assert c.mitigations["CVE-2099-1"] == "blocked"
    assert c.ecosystems.contains("Debian:12")
    assert c.index_dir() == "/srv/v/index"
    var bad = 0
    for text in [
        "listen = \"nohost\"",
        "listen = \"127.0.0.1:0\"",
        "[machines.x]\nreach = \"mars\"",
        "[feeds]\nosv = [1]",
    ]:
        try:
            parse_config(text, "t.toml")
        except ValueError:
            bad += 1
    assert bad == 4

async def exchange(port: int, request: str) -> str throws IoError:
    """Send one request over a socket and read the whole answer.

    port: the server's port.
    request: the request's text.
    returns: the response's text.
    throws IoError: the socket failed.
    """
    var c = await connect("127.0.0.1", port)
    await c.write(request)
    var out = ""
    while true:
        chunk = await c.read(65536)
        if chunk == "":
            break
        out += chunk
    return out

async def serve_one(data: str, l: Listener) throws IoError:
    """Accept one connection and serve it.

    data: the data directory.
    l: the listener.
    throws IoError: the socket failed.
    """
    c = await l.accept()
    await serve_conn(Site(data, default_config()), plain_stream(move c))

async def round_trip(data: str, token: str) -> (str, str) throws IoError:
    """Serve two connections over a real socket: one without a token,
    one with.

    data: the data directory.
    token: the agent's token.
    returns: the two responses.
    throws IoError: a socket failed.
    """
    l = listen("127.0.0.1", 0)?
    port = l.port()
    body = PROFILE
    srv = spawn_local(serve_one(data, l))
    a = await exchange(
        port,
        f"POST /api/v1/profile HTTP/1.1\r\nHost: x\r\nContent-Length: {body.byte_len()}\r\nConnection: close\r\n\r\n{body}",
    )
    await srv
    srv2 = spawn_local(serve_one(data, l))
    b = await exchange(
        port,
        f"POST /api/v1/profile HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {body.byte_len()}\r\nConnection: close\r\n\r\n{body}",
    )
    await srv2
    return (a, b)

def test_over_a_socket() throws IoError, ValueError:
    """A request over TCP: refused without the token, stored with it.

    throws IoError: a file or a socket failed.
    throws ValueError: a value the test builds is not valid.
    """
    d = temp_dir()
    t = add_token(d, "web1")
    a, b = block_on(round_trip(d, t))
    assert a.starts_with("HTTP/1.1 401 Unauthorized\r\n")
    assert a.contains("WWW-Authenticate: Bearer\r\n")
    assert b.starts_with("HTTP/1.1 200 OK\r\n")
    assert b.contains("X-Content-Type-Options: nosniff\r\n")
    assert b.ends_with("{\"host\": \"web1\", \"changes\": 1}\n")
    assert exists(d + "/machines/web1/profile.json")
    drop(d)
