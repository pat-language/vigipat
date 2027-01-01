"""Over real local sockets: the agent's profile to the server over TLS
with a test CA, the dashboard's address and password checks, the Zulip
client and the acknowledgements against a fake Zulip, the e-mail
against fake SMTP servers (TLS from the start in pat, STARTTLS in
Python), and the feeds' downloads. Nothing here reaches a real server."""

from std.json import Json, JsonNull, json_loads
from std.net import Listener, TlsListener, TlsConn, listen, tls_listen, connect
from std.future import spawn_local, block_on, sleep
from std.http import http_request
from std.process import run_process, start_process
from std.crypto import argon2id_hash, b64encode, encode_utf8, b64decode, decode_utf8
from vigipat.config import Config, default_config, AckRule
from vigipat.store import add_token, read_profile
from vigipat.web import Site, route, address_in
from vigipat.http import Request, Response
from vigipat.server import accept_tls, deliver, handle_event
from vigipat.agent import AgentConf, send_profile, should_send, read_token
from vigipat.alerts import (
    AlertState,
    Alert,
    Notice,
    load_state,
    save_state,
    raise_event,
    mark_posted,
)
from vigipat.events import SecEvent
from vigipat.zulip import Zulip, post_message, register_queue, get_events, own_id
from vigipat.mail import (
    Smtp,
    send_mail,
    smtps_send,
    message_text,
    load_smtp,
    auth_offers,
    ehlo_offers,
)
from vigipat.feeds import download
from fakes import temp_dir, drop, requests_of, fake_server, zulip_handler

TLS = "tests/data/tls"

PROFILE = "{\"schema\": 1, \"collected_at\": \"2099-01-01T00:00:00Z\", \"identity\": {\"hostname\": \"web1\"}, \"packages\": {\"list\": []}}"

def jparse(text: str) -> Json:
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

def js(j: Json, key: str) -> str:
    """A string member.

    j: the object.
    key: the member.
    returns: it, "" when absent.
    """
    return j.get(key).unwrap_or(JsonNull).as_str().unwrap_or("")

async def agent_round(site: Site, token: str) -> (str, str, str, int) throws IoError:
    """The agent's POST over TLS, behind a client that connects and
    stays silent: with the test CA, with another CA, and with the
    system's CAs only; then the dashboard, asked from 127.0.0.1.

    site: the server.
    token: the agent's token.
    returns: the answer, the two errors, and the dashboard's status.
    throws IoError: the listener failed.
    """
    l = tls_listen("127.0.0.1", 0, TLS + "/server.pem", TLS + "/server.key")?
    port = l.port()
    # one accepting task: the silent client holds only its own
    spawn_local(accept_tls(site, move l, "127.0.0.1")).detach()
    silent = await connect("127.0.0.1", port)
    var a = AgentConf()
    a.server = f"https://localhost:{port}"
    a.ca_file = TLS + "/ca.pem"
    ans = await send_profile(a, token, jparse(PROFILE))
    var e1 = ""
    var b = a.clone()
    b.ca_file = TLS + "/other-ca.pem"
    try:
        await send_profile(b, token, jparse(PROFILE))
    except IoError as e:
        e1 = e.message()
    var e2 = ""
    var cc = a.clone()
    cc.ca_file = ""
    try:
        await send_profile(cc, token, jparse(PROFILE))
    except IoError as e:
        e2 = e.message()
    dash = await http_request("GET", f"https://localhost:{port}/", ca_file = TLS + "/ca.pem")
    return (ans, e1, e2, dash.status)

def test_tls_agent_to_server() throws IoError, ValueError:
    """The agent sends its profile over TLS, the server's certificate
    checked against the private CA, while a silent client waits; another
    CA, or none, is refused. The dashboard knows the client's address.

    throws IoError: a file or a socket failed.
    throws ValueError: a value the test builds is not valid.
    """
    d = temp_dir("tls")
    t = add_token(d, "web1")
    var c = default_config()
    c.data = d
    # the client's address is the dashboard's: the password is asked
    c.dashboard.allow = ["127.0.0.1/32"]
    ans, e1, e2, dash = block_on(agent_round(Site(d, c), t))
    assert ans == "{\"host\": \"web1\", \"changes\": 1}"
    assert read_profile(d, "web1").is_some()
    # the profile is marked for the scheduler
    assert exists(d + "/pending/web1.jsonl")
    assert e1.contains("certificate verify failed")
    assert e2.contains("certificate verify failed")
    assert dash == 401
    drop(d)

def test_agent_decisions() throws IoError:
    """The agent sends a first profile, a changed one, and a heartbeat;
    not an unchanged one; its token file must be its owner's only.

    throws IoError: a file failed.
    """
    p = jparse(PROFILE)
    p2 = jparse(PROFILE.replace("\"web1\"", "\"web2\""))
    s1, w1 = should_send(None, 0.0, p, 1000.0, 24.0)
    assert s1 and w1 == "first profile"
    s2, w2 = should_send(Some(p.clone()), 1000.0, p, 2000.0, 24.0)
    assert not s2 and w2 == "unchanged"
    s3, w3 = should_send(Some(p.clone()), 1000.0, p2, 2000.0, 24.0)
    assert s3 and w3 == "1 changes"
    s4, w4 = should_send(Some(p.clone()), 1000.0, p, 1000.0 + 24.0 * 3600.0, 24.0)
    assert s4 and w4 == "heartbeat"
    d = temp_dir("agent")
    write_file(d + "/token", "vgp_abc\n")?
    chmod(d + "/token", 0o644)?
    var refused = false
    try:
        read_token(d + "/token")
    except IoError as e:
        refused = e.message().contains("chmod 600")
    assert refused
    chmod(d + "/token", 0o600)?
    assert read_token(d + "/token") == "vgp_abc"
    drop(d)

def basic(pw: str) -> dict[str, str]:
    """An Authorization header with a password.

    pw: the password.
    returns: the headers.
    """
    var h: dict[str, str] = {}
    h["authorization"] = "Basic " + b64encode(encode_utf8("admin:" + pw))
    return h

def test_dashboard_checks() throws IoError, ValueError:
    """The dashboard answers to the allowed client addresses only, with
    the right password; the API answers every address.

    throws IoError: a file failed.
    throws ValueError: a value the test builds is not valid.
    """
    d = temp_dir("dash")
    var c = default_config()
    c.data = d
    c.dashboard.allow = ["10.200.0.0/24", "127.0.0.1"]
    c.dashboard.password_hash = argon2id_hash(
        "correct horse battery",
        memory_kib = 8192,
        time_cost = 1,
        parallelism = 1,
    )
    write_file(d + "/dashboard.html", "<html>fleet</html>\n")?
    site = Site(d, c)
    assert (
        route(site, Request("GET", "/", "", basic("correct horse battery"), "", "HTTP/1.1"), "192.0.2.10").status
        == 404
    )
    no = route(site, Request("GET", "/", "", {}, "", "HTTP/1.1"), "10.200.0.1")
    assert no.status == 401
    assert no.headers["WWW-Authenticate"].starts_with("Basic ")
    assert (
        route(site, Request("GET", "/", "", basic("wrong"), "", "HTTP/1.1"), "10.200.0.1").status
        == 401
    )
    ok = route(
        site,
        Request("GET", "/", "", basic("correct horse battery"), "", "HTTP/1.1"),
        "10.200.0.1",
    )
    assert ok.status == 200
    assert ok.body == "<html>fleet</html>\n"
    assert ok.content_type.starts_with("text/html")
    ico = route(site, Request("GET", "/favicon.ico", "", {}, "", "HTTP/1.1"), "10.200.0.1")
    assert ico.status == 200
    assert ico.content_type == "image/x-icon"
    assert len(ico.body_bytes) > 1000
    assert (
        route(site, Request("GET", "/apple-touch-icon.png", "", {}, "", "HTTP/1.1"), "10.200.0.1").content_type
        == "image/png"
    )
    assert (
        route(site, Request("GET", "/favicon.svg", "", {}, "", "HTTP/1.1"), "192.0.2.10").status
        == 404
    )
    assert (
        route(site, Request("GET", "/api/v1/health", "", {}, "", "HTTP/1.1"), "192.0.2.10").status
        == 200
    )
    assert address_in("10.200.0.200", ["10.200.0.0/24"])
    assert not address_in("10.201.0.1", ["10.200.0.0/24"])
    assert address_in("192.168.1.1", ["0.0.0.0/0"])
    assert not address_in("1.2.3.4", [])
    drop(d)

def zulip_site(d: str, port: int) -> Site:
    """A server whose Zulip is the fake.

    d: the data directory.
    port: the fake's port.
    returns: the server.
    """
    var c = default_config()
    c.data = d
    c.zulip.site = f"http://127.0.0.1:{port}"
    c.zulip.ack_emoji = "check"
    c.alerts.language = "fr"
    c.rules = [AckRule("root-key", ["root_key_added"], [], "", ["alice@example.org"], 2.0)]
    return Site(d, c)

async def zulip_round(d: str) -> (int, str, int) throws IoError, ValueError:
    """Post through the fake, register, read events, and handle a
    refused reaction, an allowed one and an `ack` message.

    d: the data directory (the fake's too).
    returns: the first message id, the queue, the events read.
    throws IoError: a socket failed.
    throws ValueError: never.
    """
    l = listen("127.0.0.1", 0)?
    port = l.port()
    spawn_local(fake_server(move l, d, zulip_handler)).detach()
    site = zulip_site(d, port)
    z = Zulip(site.config.zulip.site, "bot@example.org", "KEY", "security")
    # an event to acknowledge, posted
    var st = AlertState()
    ns = raise_event(
        st,
        SecEvent(
            "profile",
            "root_key_added",
            "web1",
            "root SHA256:r",
            "new ssh key for root: ssh-rsa SHA256:r",
            "",
        ),
        site.config.rules,
        1000.0,
    )
    save_state(d, st)
    await deliver(site, Some(z.clone()), None, ns)
    st2 = load_state(d)
    first = st2.alerts[0].messages[0]
    me = await own_id(z)
    q, last = await register_queue(z)
    write_file(d + "/events.json", "[{\"type\": \"heartbeat\", \"id\": 0}]")?
    evs = await get_events(z, q, last)
    var bad = ""
    try:
        await get_events(z, "expired", last)
    except IoError as e:
        bad = e.message()
    assert bad.contains("BAD_EVENT_QUEUE_ID")
    # Mallory reacts: refused; Alice reacts: acknowledged
    await handle_event(
        site,
        z,
        jparse(
            f"{{\"type\": \"reaction\", \"op\": \"add\", \"user_id\": 8, \"message_id\": {first}, \"emoji_name\": \"check\"}}",
        ),
        me,
    )
    await handle_event(
        site,
        z,
        jparse(
            f"{{\"type\": \"reaction\", \"op\": \"add\", \"user_id\": 7, \"message_id\": {first}, \"emoji_name\": \"check\"}}",
        ),
        me,
    )
    # the bot's own reaction is passed over
    await handle_event(
        site,
        z,
        jparse(
            f"{{\"type\": \"reaction\", \"op\": \"add\", \"user_id\": 1, \"message_id\": {first}, \"emoji_name\": \"check\"}}",
        ),
        me,
    )
    # a second event, acknowledged by `ack` in another topic
    var st3 = load_state(d)
    ns2 = raise_event(
        st3,
        SecEvent(
            "profile",
            "root_key_added",
            "web2",
            "root SHA256:s",
            "new ssh key for root: ssh-rsa SHA256:s",
            "",
        ),
        site.config.rules,
        1000.0,
    )
    save_state(d, st3)
    await deliver(site, Some(z.clone()), None, ns2)
    await handle_event(
        site,
        z,
        jparse(
            "{\"type\": \"message\", \"message\": {\"type\": \"stream\", \"sender_id\": 7, \"subject\": \"web2\", \"content\": \"vu, ack A2\"}}",
        ),
        me,
    )
    return (first, q, len(evs))

def test_zulip_fake() throws IoError, ValueError:
    """Messages posted on the stream with basic auth, the event queue,
    and the acknowledgements' answers.

    throws IoError: a file or a socket failed.
    throws ValueError: a value the test builds is not valid.
    """
    d = temp_dir("zulip")
    first, q, n = block_on(zulip_round(d))
    assert first == 1000
    assert q == "q1"
    assert n == 1
    rs = requests_of(d)
    posts = [r.clone() for r in rs if js(r, "path") == "/api/v1/messages"]
    assert len(posts) == 5
    p0 = posts[0]
    assert js(p0, "authorization") == "Basic " + b64encode(encode_utf8("bot@example.org:KEY"))
    assert js(p0, "content_type") == "application/x-www-form-urlencoded"
    b0 = js(p0, "body")
    assert b0.starts_with("type=stream&to=security&topic=web1&content=")
    assert b0.contains("%C3%80%20ACQUITTER%20web1")
    assert js(posts[1], "body").contains(
        "Mallory%20ne%20peut%20pas%20acquitter%20la%20r%C3%A8gle%20root-key",
    )
    assert js(posts[2], "body").contains("acquitt%C3%A9%20par%20Alice")
    assert js(posts[3], "body").contains("topic=web2")
    assert (
        js(posts[4], "body")
        == "type=stream&to=security&topic=web2&content=%5BA2%5D%20acquitt%C3%A9%20par%20Alice."
    )
    reg = [r.clone() for r in rs if js(r, "path") == "/api/v1/register"][0].clone()
    assert js(reg, "body").contains("event_types=%5B%22message%22%2C%20%22reaction%22%5D")
    assert js(reg, "body").contains("narrow=%5B%5B%22stream%22%2C%20%22security%22%5D%5D")
    st = load_state(d)
    assert st.alerts[0].acked_by == "alice@example.org"
    assert st.alerts[0].status == "closed"
    # the ack in a message: answered in that message's topic
    assert st.alerts[1].acked_by == "alice@example.org"
    acks = [js(r, "body") for r in rs if js(r, "path") == "/api/v1/messages" and js(r, "body").contains("acquitt%C3%A9%20par")]
    assert len(acks) == 2
    drop(d)

async def smtp_fake(l: TlsListener, log: str) throws IoError:
    """An SMTPS server for one session, offering AUTH LOGIN only, as
    Microsoft 365: its transcript to a file.

    l: the listener.
    log: the transcript's file.
    throws IoError: the socket failed.
    """
    var c = await l.accept()
    var buf = ""
    var out: list[str] = []
    await c.write("220 fake ESMTP\r\n")
    var in_data = false
    while true:
        nl = buf.find("\r\n")
        if nl < 0:
            chunk = await c.read(4096)
            if chunk == "":
                break
            buf += chunk
            continue
        line = buf.byte_slice(0, nl)
        buf = buf.byte_slice(nl + 2, buf.byte_len())
        out.append(line)
        if in_data:
            if line == ".":
                in_data = false
                await c.write("250 queued\r\n")
            continue
        if line.starts_with("EHLO"):
            await c.write("250-fake\r\n250-SIZE 1000000\r\n250 AUTH LOGIN XOAUTH2\r\n")
        elif line == "AUTH LOGIN":
            await c.write("334 VXNlcm5hbWU6\r\n")
        elif line.starts_with("MAIL") or line.starts_with("RCPT"):
            await c.write("250 OK\r\n")
        elif line == "DATA":
            in_data = true
            await c.write("354 go ahead\r\n")
        elif line == "QUIT":
            await c.write("221 bye\r\n")
            break
        elif len(out) == 3:
            await c.write("334 UGFzc3dvcmQ6\r\n")
        elif len(out) == 4:
            await c.write("235 ok\r\n")
        else:
            await c.write("502 what\r\n")
    write_file(log, "\n".join(out) + "\n")?

async def smtps_round(d: str) throws IoError:
    """Send a mail to the SMTPS fake.

    d: the test's directory.
    throws IoError: the sending failed.
    """
    l = tls_listen("127.0.0.1", 0, TLS + "/server.pem", TLS + "/server.key")?
    port = l.port()
    srv = spawn_local(smtp_fake(l, d + "/smtps.log"))
    s = Smtp(
        "localhost",
        465,
        "alerts@example.org",
        "s3cret",
        "alerts@example.org",
        TLS + "/ca.pem",
    )
    # the fake listens on a free port: the account's port says SMTPS
    var s2 = s.clone()
    s2.port = port
    await send_mail_smtps(s2, ["oncall@example.org"], "CRITIQUE non acquittée", "corps é\n")
    await srv

async def send_mail_smtps(s: Smtp, to: list[str], subject: str, body: str) throws IoError:
    """send_mail's SMTPS route on another port than 465.

    s: the account.
    to: the recipients.
    subject: the subject.
    body: the text.
    throws IoError: the sending failed.
    """
    await smtps_send(s, to, message_text(s.sender, to, subject, body, 1797584340.0))

def test_smtps_fake() throws IoError, ValueError:
    """TLS from the start, EHLO offering LOGIN only, AUTH LOGIN, one
    recipient, the message in base64 with its UTF-8 subject encoded.

    throws IoError: a file or a socket failed.
    throws ValueError: the login is not base64.
    """
    d = temp_dir("smtps")
    block_on(smtps_round(d))
    t = read_file(d + "/smtps.log")?.split("\n")
    assert t[0] == "EHLO vigipat"
    assert t[1] == "AUTH LOGIN"
    assert decode_utf8(b64decode(t[2])) == "alerts@example.org"
    assert decode_utf8(b64decode(t[3])) == "s3cret"
    assert t[4] == "MAIL FROM:<alerts@example.org>"
    assert t[5] == "RCPT TO:<oncall@example.org>"
    assert t[6] == "DATA"
    all = "\n".join(t)
    assert all.contains("Subject: =?UTF-8?B?")
    assert all.contains("Date: Fri, 18 Dec 2026 08:59:00 +0000")
    assert all.contains("\nQUIT\n")
    drop(d)

def test_starttls_fake() throws IoError:
    """Port 587: EHLO, STARTTLS, the upgrade, EHLO again, AUTH LOGIN,
    against a Python fake that behaves as Microsoft 365; FROM defaults
    to the login.

    throws IoError: a file or a process failed.
    """
    d = temp_dir("starttls")
    write_file(
        d + "/email.env",
        "SMTP_HOST=localhost\nSMTP_PORT=587\nSMTP_USER=alerts@example.org\nSMTP_PASSWORD=\"pa ss\\\"word\"\n",
    )?
    chmod(d + "/email.env", 0o600)?
    s0 = load_smtp(d + "/email.env")
    assert s0.sender == "alerts@example.org"
    assert s0.port == 587
    var p = start_process(
        [
            "python3",
            "tests/fake_smtp_starttls.py",
            TLS + "/server.pem",
            TLS + "/server.key",
            d + "/port",
            d + "/log",
        ],
    )?
    var waited = 0
    while not exists(d + "/port") and waited < 100:
        run_process(["sleep", "0.1"])?
        waited += 1
    port = read_file(d + "/port")?.parse_int().unwrap_or(0)
    var s = s0.clone()
    s.port = port
    s.ca_file = TLS + "/ca.pem"
    block_on(send_mail(s, ["oncall@example.org"], "test", "body\n", 1797584340.0))
    p.wait()
    t = read_file(d + "/log")?
    assert t.starts_with("EHLO vigipat\nSTARTTLS\n<tls>\nEHLO vigipat\nAUTH LOGIN\n")
    assert t.contains("<login alerts@example.org pa ss\\\"word>")
    assert t.contains("MAIL FROM:<alerts@example.org>")
    assert t.contains("RCPT TO:<oncall@example.org>")
    drop(d)

def test_smtp_words():
    """The EHLO reply's mechanisms; a bad address refused."""
    assert auth_offers("fake SIZE 100 AUTH LOGIN XOAUTH2", "LOGIN")
    assert not auth_offers("fake SIZE 100 AUTH LOGIN XOAUTH2", "PLAIN")
    assert auth_offers("fake AUTH=PLAIN LOGIN", "PLAIN")
    assert ehlo_offers("fake.example.org SIZE 100 starttls", "STARTTLS")
    assert not ehlo_offers("fake.example.org AUTH LOGIN", "STARTTLS")
    var refused = false
    try:
        block_on(
            send_mail(Smtp("h", 465, "u", "p", "a@b"), ["x@y\r\nRCPT TO:<z@w>"], "s", "b", 0.0),
        )
    except IoError as e:
        refused = e.message().contains("bad recipient")
    assert refused

def feed_handler(req: Request, dir: str) -> Response:
    """A feed server: two feeds, and a 404 for the rest.

    req: the request.
    dir: the fake's directory.
    returns: the answer.
    """
    var h: dict[str, str] = {}
    if req.path == "/small" or req.path == "/big":
        return Response(200, "feed " + req.path + "\n", "application/octet-stream", h)
    return Response(404, "", "", h)

async def serve_feeds(d: str) -> int throws IoError:
    """Start the feed fake.

    d: its directory.
    returns: its port.
    throws IoError: the listener failed.
    """
    l = listen("127.0.0.1", 0)?
    port = l.port()
    spawn_local(fake_server(move l, d, feed_handler)).detach()
    return port

async def fetch_both(d: str) throws IoError:
    """Download two feeds, from a pool thread as the server does, and a
    missing one.

    d: the test's directory.
    throws IoError: a download failed.
    """
    port = await serve_feeds(d)
    from std.task import spawn_blocking
    dd = d
    await spawn_blocking(download(f"http://127.0.0.1:{port}/small", dd + "/small"))
    await spawn_blocking(download(f"http://127.0.0.1:{port}/big", dd + "/big"))
    var gone = ""
    try:
        await spawn_blocking(download(f"http://127.0.0.1:{port}/none", dd + "/none"))
    except IoError as e:
        gone = e.message()
    assert gone.contains("HTTP 404")

def test_feed_download() throws IoError:
    """A feed is written to its file as it arrives; a 404 leaves no
    file.

    throws IoError: a file or a socket failed.
    """
    d = temp_dir("feeds")
    block_on(fetch_both(d))
    assert read_file(d + "/small")? == "feed /small\n"
    assert read_file(d + "/big")? == "feed /big\n"
    assert not exists(d + "/none")
    methods = [js(r, "method") + " " + js(r, "path") for r in requests_of(d)]
    assert methods == ["GET /small", "GET /big", "GET /none"]
    assert not exists(d + "/none.part")
    drop(d)
