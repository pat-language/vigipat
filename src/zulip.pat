"""A Zulip client, on Zulip's REST API directly: post a message, and
read the stream's messages and reactions through an event queue
(`POST /api/v1/register`, then `GET /api/v1/events`, long-polled).

The bot's e-mail and API key come from an env file (`EMAIL=`,
`API_KEY=`), with no access for others and no group write (mode 600,
or 440 under systemd's LoadCredential).
"""

from std.json import Json, JsonNull, json_loads, json_dumps
from std.http import http_request, HttpResponse
from std.crypto import b64encode, encode_utf8
from http import form_encode, url_encode
from osv import jstr, jlist, jobj

# a long poll's wait: Zulip answers with a heartbeat within a minute
POLL_TIMEOUT = 120.0

@clone
class Zulip:
    """A bot on a Zulip server.

    site: the server (`https://zulip.example.org`).
    email: the bot's e-mail.
    key: its API key.
    stream: the stream it posts to.
    ca_file: a CA to trust besides the system's ("" none: tests).
    """
    site: str
    email: str
    key: str
    stream: str
    ca_file: str = ""

@clone
class ZulipUser:
    """A Zulip user, as an acknowledgement names them.

    id: the user's id.
    email: the e-mail Zulip shows (a placeholder when the
        organization hides addresses).
    delivery_email: the real address, when the bot may see it ("").
    name: the full name.
    """
    id: int
    email: str
    delivery_email: str
    name: str

    def addresses(self) -> list[str]:
        """The addresses the user is known by.

        returns: them, the real one first.
        """
        var out: list[str] = []
        if self.delivery_email != "":
            out.append(self.delivery_email.lower())
        if self.email != "" and not (self.email.lower() in out):
            out.append(self.email.lower())
        return out

def env_file(path: str) -> dict[str, str] throws IoError:
    """The `NAME=value` lines of an env file; blank lines and `#`
    comments skipped, quotes around a value removed.

    path: the file, which holds credentials. It must give no access to
        others and no write to the group: mode 600, or 440 when systemd
        delivers it as a LoadCredential (the group is the service's
        own). What is refused is world access and group write.
    returns: the values.
    throws IoError: it cannot be read, or its mode gives others access
        or the group write.
    """
    mode = file_mode(path)?
    if mode & 0o027 != 0:
        raise IoError(
            f"{path}: mode {mode:o}: it holds credentials, no access for others and no group write (chmod 600, or 440 under systemd's LoadCredential)",
        )
    var out: dict[str, str] = {}
    for raw in read_file(path)?.split("\n"):
        line = raw.trim()
        if line == "" or line.starts_with("#"):
            continue
        var l = line
        if l.starts_with("export "):
            l = l.byte_slice(7, l.byte_len()).trim()
        eq = l.find("=")
        if eq <= 0:
            continue
        var v = l.byte_slice(eq + 1, l.byte_len()).trim()
        if (
            v.byte_len() >= 2
            and ((v.starts_with("\"") and v.ends_with("\"")) or (v.starts_with("'") and v.ends_with("'")))
        ):
            v = v.byte_slice(1, v.byte_len() - 1)
        out[l.byte_slice(0, eq).trim()] = v
    return out

def load_zulip(site: str, env: str, stream: str) -> Zulip throws IoError:
    """The bot, its credentials read from the env file.

    site: the server.
    env: the env file.
    stream: the stream.
    returns: the bot.
    throws IoError: the file cannot be read or lacks EMAIL or API_KEY.
    """
    e = env_file(env)
    email = e.get("EMAIL").unwrap_or("")
    key = e.get("API_KEY").unwrap_or("")
    if email == "" or key == "":
        raise IoError(f"{env}: EMAIL= and API_KEY= are needed")
    return Zulip(site, email, key, stream, e.get("CA_FILE").unwrap_or(""))

def auth_header(z: Zulip) -> dict[str, str]:
    """The headers every call sends.

    z: the bot.
    returns: Authorization (basic, the e-mail and the key).
    """
    var h: dict[str, str] = {}
    h["Authorization"] = "Basic " + b64encode(encode_utf8(z.email + ":" + z.key))
    h["User-Agent"] = "vigipat"
    return h

def answer(r: HttpResponse, what: str) -> Json throws IoError:
    """A call's JSON answer, checked.

    r: the response.
    what: the call, for messages.
    returns: the answer.
    throws IoError: an HTTP error or `"result": "error"` (its `code`
        and `msg` in the message: `BAD_EVENT_QUEUE_ID` when a queue
        expired).
    """
    var j = JsonNull
    try:
        j = json_loads(r.text())
    except ValueError:
        raise IoError(f"zulip {what}: HTTP {r.status}, not JSON")
    if r.status != 200 or jstr(j, "result") != "success":
        raise IoError(f"zulip {what}: HTTP {r.status} {jstr(j, "code")}: {jstr(j, "msg")}")
    return j

async def zulip_call(
    z: Zulip,
    method: str,
    path: str,
    fields: list[(str, str)],
    timeout: float = 30.0,
) -> Json throws IoError:
    """One API call.

    z: the bot.
    method: GET or POST.
    path: `/api/v1/...`.
    fields: the parameters (the query of a GET, the form of a POST).
    timeout: the longest wait at any one point.
    returns: the JSON answer.
    throws IoError: the call failed.
    """
    var h = auth_header(z)
    var url = z.site + path
    var body = ""
    if method == "GET":
        if len(fields) > 0:
            url += "?" + form_encode(fields)
    else:
        h["Content-Type"] = "application/x-www-form-urlencoded"
        body = form_encode(fields)
    r = await http_request(
        method,
        url,
        headers = h,
        body = body,
        timeout = timeout,
        ca_file = z.ca_file,
    )
    return answer(r, method + " " + path)

async def post_message(z: Zulip, topic: str, content: str) -> int throws IoError:
    """Post a message on the bot's stream.

    z: the bot.
    topic: the topic.
    content: the Markdown.
    returns: the message's id.
    throws IoError: the post failed.
    """
    j = await zulip_call(
        z,
        "POST",
        "/api/v1/messages",
        [("type", "stream"), ("to", z.stream), ("topic", topic), ("content", content)],
    )
    return jobj(j, "id").as_int().unwrap_or(0)

async def own_id(z: Zulip) -> int throws IoError:
    """The bot's own user id.

    z: the bot.
    returns: it.
    throws IoError: the call failed.
    """
    j = await zulip_call(z, "GET", "/api/v1/users/me", [])
    return jobj(j, "user_id").as_int().unwrap_or(0)

async def get_user(z: Zulip, id: int) -> ZulipUser throws IoError:
    """A user by id.

    z: the bot.
    id: the user's id.
    returns: the user.
    throws IoError: the call failed.
    """
    j = await zulip_call(z, "GET", f"/api/v1/users/{id}", [])
    u = jobj(j, "user")
    return ZulipUser(id, jstr(u, "email"), jstr(u, "delivery_email"), jstr(u, "full_name"))

async def register_queue(z: Zulip) -> (str, int) throws IoError:
    """Open an event queue for the stream's messages and the reactions.

    z: the bot.
    returns: the queue's id and the last event id.
    throws IoError: the call failed.
    """
    # `stream` is the operator's older name, which newer servers still read
    narrow = "[[\"stream\", " + json_quote(z.stream) + "]]"
    j = await zulip_call(
        z,
        "POST",
        "/api/v1/register",
        [
            ("event_types", "[\"message\", \"reaction\"]"),
            ("apply_markdown", "false"),
            ("narrow", narrow),
        ],
    )
    return (jstr(j, "queue_id"), jobj(j, "last_event_id").as_int().unwrap_or(-1))

def json_quote(s: str) -> str:
    """A text as a JSON string.

    s: the text.
    returns: `"..."`, escaped.
    """
    var out = "\""
    for c in s:
        if c == '"':
            out += "\\\""
        elif c == '\\':
            out += "\\\\"
        elif int(c) < 32:
            out += " "
        else:
            out += str(c)
    return out + "\""

async def get_events(z: Zulip, queue: str, last: int) -> list[Json] throws IoError:
    """The queue's next events, long-polled.

    z: the bot.
    queue: the queue's id.
    last: the last event id handled.
    returns: the events (a heartbeat among them, when nothing happened).
    throws IoError: the call failed (`BAD_EVENT_QUEUE_ID`: register
        again).
    """
    j = await zulip_call(
        z,
        "GET",
        "/api/v1/events",
        [("queue_id", queue), ("last_event_id", str(last))],
        timeout = POLL_TIMEOUT,
    )
    return jlist(j, "events")
