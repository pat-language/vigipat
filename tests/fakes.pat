"""Local fakes for the tests: an HTTP server that logs each request to a
file and answers from a handler (Zulip's API, a feed), and helpers for
temporary directories. Nothing here reaches a real server."""

from std.json import Json, JsonNull, JsonStr, JsonObject, json_loads, json_dumps
from std.net import Conn, Listener, listen
from std.future import spawn_local
from std.process import run_process
from std.crypto import random_bytes, hexlify
from vigipat.http import Request, Response, Reader, Caps, read_request, response_text
from vigipat.conn import plain_stream, stream_write

def temp_dir(tag: str) -> str:
    """A new directory under tmp/ for one test.

    tag: a word for its name.
    returns: its path.
    """
    d = f"{getcwd()}/tmp/test-{tag}-{hexlify(random_bytes(6))}"
    makedirs(d).unwrap()
    return d

def drop(d: str):
    """Remove a test's directory.

    d: the directory.
    """
    if d.contains("/tmp/test-"):
        remove_tree(d).unwrap()

def requests_of(dir: str) -> list[Json]:
    """The requests a fake received, in order.

    dir: the fake's directory.
    returns: each as `{method, path, query, authorization, body}`.
    """
    p = dir + "/requests.jsonl"
    var out: list[Json] = []
    if not exists(p):
        return out
    for line in read_file(p).unwrap().split("\n"):
        if line != "":
            out.append(try json_loads(line) except JsonNull)
    return out

def log_request(dir: str, req: Request):
    """Append a request to the fake's log.

    dir: the fake's directory.
    req: the request.
    """
    var f = open(dir + "/requests.jsonl", "a").unwrap()
    j = JsonObject(
        {
            "method": JsonStr(req.method),
            "path": JsonStr(req.path),
            "query": JsonStr(req.query),
            "authorization": JsonStr(req.header("authorization")),
            "content_type": JsonStr(req.header("content-type")),
            "body": JsonStr(req.body),
        },
    )
    f.write(json_dumps(j) + "\n").unwrap()
    f.close()

async def fake_conn(c: own Conn, dir: str, handler: fn(Request, str) -> Response):
    """Serve one connection of a fake.

    c: the connection.
    dir: the fake's directory.
    handler: the answers.
    """
    st = plain_stream(move c)
    var r = Reader()
    try:
        match await read_request(st, r, Caps(16384, 64, 268435456)):
            case Some(req):
                log_request(dir, req)
                await stream_write(st, response_text(handler(req, dir), false))
            case None:
                pass
    except:
        pass

async def fake_server(l: Listener, dir: str, handler: fn(Request, str) -> Response):
    """Accept connections for ever (the test's block_on ends it).

    l: the listener.
    dir: the fake's directory.
    handler: the answers.
    """
    while true:
        try:
            c = await l.accept()
            spawn_local(fake_conn(move c, dir, handler)).detach()
        except IoError:
            return

def zulip_handler(req: Request, dir: str) -> Response:
    """Zulip's API, as far as vigipat calls it: messages get ids 1000,
    1001, ...; users 7 (allowed) and 8 (not); the bot is 1; the events
    are those of `events.json` in the fake's directory.

    req: the request.
    dir: the fake's directory.
    returns: the answer.
    """
    if not req.header("authorization").starts_with("Basic "):
        return Response(
            401,
            "{\"result\": \"error\", \"msg\": \"no auth\"}",
            "application/json",
            {},
        )
    if req.method == "POST" and req.path == "/api/v1/messages":
        var n = 0
        for x in requests_of(dir):
            if x.get("path").unwrap_or(JsonNull).as_str().unwrap_or("") == "/api/v1/messages":
                n += 1
        return Response(
            200,
            f"{{\"result\": \"success\", \"msg\": \"\", \"id\": {999 + n}}}",
            "application/json",
            {},
        )
    if req.path == "/api/v1/users/me":
        return Response(200, "{\"result\": \"success\", \"user_id\": 1}", "application/json", {})
    if req.path == "/api/v1/users/7":
        return Response(
            200,
            "{\"result\": \"success\", \"user\": {\"user_id\": 7, \"email\": \"user7@zulip.example.org\", \"delivery_email\": \"Alice@example.org\", \"full_name\": \"Alice\"}}",
            "application/json",
            {},
        )
    if req.path == "/api/v1/users/8":
        return Response(
            200,
            "{\"result\": \"success\", \"user\": {\"user_id\": 8, \"email\": \"user8@zulip.example.org\", \"delivery_email\": \"\", \"full_name\": \"Mallory\"}}",
            "application/json",
            {},
        )
    if req.method == "POST" and req.path == "/api/v1/register":
        return Response(
            200,
            "{\"result\": \"success\", \"queue_id\": \"q1\", \"last_event_id\": -1}",
            "application/json",
            {},
        )
    if req.path == "/api/v1/events":
        if not req.query.contains("queue_id=q1"):
            return Response(
                400,
                "{\"result\": \"error\", \"code\": \"BAD_EVENT_QUEUE_ID\", \"msg\": \"Bad event queue id: x\"}",
                "application/json",
                {},
            )
        evs = read_file(dir + "/events.json").unwrap_or("[]")
        return Response(
            200,
            "{\"result\": \"success\", \"events\": " + evs + "}",
            "application/json",
            {},
        )
    return Response(404, "{\"result\": \"error\", \"msg\": \"not found\"}", "application/json", {})
