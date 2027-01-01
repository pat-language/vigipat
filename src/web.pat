"""The server's HTTP side, over TLS (`tls_listen`) or plain HTTP on the
loopback. The agents push their profiles:

- `POST /api/v1/profile`, `Authorization: Bearer <token>`, the profile
  as JSON: 200 `{"host": ..., "changes": n}`; 401 without a known
  token, 400 for a body that is not a profile. Answered on every
  address.
- `POST /api/v1/events`, the same token: a batch of the agent's log
  events (attacks.pat): 200 `{"seq": n, "stored": k}`, also for a
  batch stored before (`"duplicate": true`).
- `GET /api/v1/bans`, the same token: the bans the agent applies
  (bans.pat), and whether it applies them.
- `GET /api/v1/health`: 200 `ok`.
- `GET /`: the dashboard, to the client addresses of `[dashboard] allow` only,
  behind HTTP Basic authentication (a user of `<data>/users.json`, or
  while it holds none, any name with the shared `password_hash`).
- `GET /attacks`: the attacks page (attackpage.pat); `POST
  /attacks/ban`, `/attacks/unban`, `/attacks/never`,
  `/attacks/web_allow`: its forms (permission `mitigations`).
- `GET /alerts`: the alerts waiting for an acknowledgement (pages.pat);
  `POST /alerts/ack` (`id`, repeated): acknowledges them (permission
  `acks`; who may, dashboard_refusal in alerts.pat), answered on Zulip.
- `GET /settings`, `GET /machine/NAME`: the settings' pages (pages.pat),
  with the same checks; `POST /settings/machine/NAME`,
  `/settings/mitigation`, `/settings/ack`: their forms, from the
  dashboard's own pages only (`Origin`, the form's token), for a user
  with the permission (users.pat, settings.pat).
- `GET /favicon.svg`, `/favicon.ico`, `/apple-touch-icon.png`: the
  dashboard's icons (assets/logo/favicon), to the same addresses,
  without the password.

The machine is the token's, whatever the profile says its name is. A
stored profile leaves the security events it shows (events.pat) and a
mark for the scheduler (server.pat), which re-assesses the machine.
"""

from std.json import Json, JsonInt, JsonStr, JsonObject, json_loads, json_dumps
from config import Config
from conn import Stream, stream_write, stream_write_bytes
from events import profile_events, event_json
from store import read_profile, machine_dir, now_iso
from http import (
    Caps,
    HttpError,
    Request,
    Response,
    Reader,
    read_request,
    response_text,
    text_response,
    form_encode,
    form_values,
)
from store import read_tokens, authenticate, store_profile, list_machines, valid_host
from store import append_capped, rate_ok, EVENTS_LOG_CAP, RATE_PROFILE_SECONDS, RATE_PROFILE_BURST, RATE_EVENTS_SECONDS, RATE_EVENTS_BURST
from patterns import load_specs
from users import Login, login_of, server_secret, csrf_token, csrf_ok, day_of, read_users, set_zulip
from dashlock import locked, count_failure, clear_failures, attempted_name
from alerts import load_state, save_state, AckResult, ack_from_dashboard, MAX_ACK_RANGE
from messages import ack_replies
from std.crypto import b64decode, decode_utf8
from settings import (
    effective_config,
    Settings,
    load_settings,
    save_settings,
    merged,
    mark_reassess,
    apply_machine,
    apply_mitigation,
    apply_rule,
)
from pages import alerts_page, settings_page, machine_page, message_page, listeners_of, socks_of
from attacks import (
    store_batch,
    record_dashboard,
    load_attack_state,
    ban_exclusion,
    fleet_addresses,
    load_spare,
    restore_for,
)
from jails import jails_for, jail_json, LOCAL_MAX_SECONDS
from attackpage import attacks_page
from bans import (
    Ban,
    load_bans,
    save_bans,
    put_ban,
    drop_ban,
    active_bans,
    ban_json,
    bans_answer,
    load_unbans,
    save_unbans,
    put_unban,
    drop_unban,
    unbans_json,
)
from settings import apply_never_ban, apply_web_allow
from netaddr import canon_ip, ip_family
from logs import utc_iso
from config import Machine
from std.json import JsonFloat, JsonBool, JsonArray
from osv import jstr, jobj

# the largest profile accepted (a machine with thousands of packages
# sends some 500 KB)
MAX_PROFILE = 16777216

# the version of the profile's layout the server reads
PROFILE_SCHEMA = 1

def json_response(status: int, body: Json) -> Response:
    """A JSON response.

    status: the status.
    body: the value.
    returns: the response.
    """
    return Response(status, json_dumps(body) + "\n", "application/json", {})

def error(status: int, msg: str) -> Response:
    """An error as JSON.

    status: the status.
    msg: what went wrong.
    returns: the response.
    """
    return json_response(status, JsonObject({"error": JsonStr(msg)}))

@clone
class Site:
    """What a request is answered from.

    data: the data directory.
    config: the configuration.
    """
    data: str
    config: Config

def pending_dir(data: str) -> str:
    """Where the profiles received and not yet assessed are marked, with
    their events.

    data: the data directory.
    returns: the directory.
    """
    return data + "/pending"

def mark_pending(data: str, host: str, events: list[Json]) throws IoError:
    """Mark a machine for the scheduler, with the events of its new
    profile; the events are also kept in `<data>/events.jsonl`.

    data: the data directory.
    host: the machine.
    events: the events, JSON.
    throws IoError: a file cannot be written.
    """
    d = pending_dir(data)
    makedirs(d)?
    var text = ""
    for e in events:
        text += json_dumps(e) + "\n"
    var f = open(f"{d}/{host}.jsonl", "a")?
    f.write(text)?
    f.close()
    if len(events) > 0:
        append_capped(data + "/events.jsonl", text, EVENTS_LOG_CAP)

def post_profile(site: Site, req: Request) -> Response:
    """Receive a profile.

    site: the server.
    req: the request.
    returns: the response.
    """
    data = site.data
    var host = ""
    try:
        match authenticate(read_tokens(data), req.header("authorization")):
            case Some(h):
                host = h
            case None:
                var r = error(401, "a valid agent token is required")
                r.headers["WWW-Authenticate"] = "Bearer"
                return r
    except IoError as e:
        eprint(f"vigipat server: tokens: {e.message()}")
        return error(500, "the tokens cannot be read")
    except ValueError as e:
        eprint(f"vigipat server: tokens: {e.message()}")
        return error(500, "the tokens cannot be read")
    var profile = JsonObject({})
    try:
        profile = json_loads(req.body)
    except ValueError as e:
        return error(400, "the body is not JSON: " + e.message())
    if profile.as_dict().is_none():
        return error(400, "the profile is a JSON object")
    schema = profile.get("schema").unwrap_or(JsonInt(0)).as_int().unwrap_or(0)
    if schema != PROFILE_SCHEMA:
        return error(400, f"profile schema {schema}: this server reads schema {PROFILE_SCHEMA}")
    # the rate limit counts the posts that would be stored, not the
    # bodies refused above: a malformed body must not burn the budget
    if not rate_ok(data, host, "profile", now_s(), RATE_PROFILE_SECONDS, RATE_PROFILE_BURST):
        return error(429, "a profile every minute at most: try again later")
    try:
        old = read_profile(data, host)
        changes = store_profile(data, host, profile)
        var evs: list[Json] = []
        match old:
            case Some(o):
                decl = effective_config(site.config).machine(host)
                for e in profile_events(host, o, profile, now_iso(), decl):
                    evs.append(event_json(e))
            case None:
                pass
        mark_pending(data, host, evs)
        eprint(f"vigipat server: profile from {host}: {len(changes)} changes, {len(evs)} events")
        return json_response(
            200,
            JsonObject({"host": JsonStr(host), "changes": JsonInt(len(changes))}),
        )
    except IoError as e:
        eprint(f"vigipat server: storing {host}'s profile: {e.message()}")
        return error(500, "the profile could not be stored")
    except ValueError as e:
        eprint(f"vigipat server: storing {host}'s profile: {e.message()}")
        return error(500, "the profile could not be stored")
    return error(500, "unreachable")

def agent_of(data: str, req: Request) -> (str, Response):
    """The machine a request's agent token belongs to.

    data: the data directory.
    req: the request.
    returns: the machine, and the refusal (status 0 when there is none):
        401 without a known token, 500 when the tokens cannot be read.
    """
    try:
        match authenticate(read_tokens(data), req.header("authorization")):
            case Some(h):
                return (h, Response(0))
            case None:
                var r = error(401, "a valid agent token is required")
                r.headers["WWW-Authenticate"] = "Bearer"
                return ("", r)
    except IoError as e:
        eprint(f"vigipat server: tokens: {e.message()}")
    except ValueError as e:
        eprint(f"vigipat server: tokens: {e.message()}")
    return ("", error(500, "the tokens cannot be read"))

def post_events(site: Site, req: Request) -> Response:
    """Receive a batch of log events (attacks.pat).

    site: the server.
    req: the request.
    returns: the response: 200 with the batch's number, also for one
        stored before; 400 for a body that is not a batch.
    """
    host, no = agent_of(site.data, req)
    if no.status != 0:
        return no
    var body = JsonObject({})
    try:
        body = json_loads(req.body)
    except ValueError as e:
        return error(400, "the body is not JSON: " + e.message())
    seq = body.get("seq").unwrap_or(JsonInt(0)).as_int().unwrap_or(0)
    try:
        outcome, n = store_batch(
            site.data,
            host,
            body,
            now_s(),
            site.config.attacks.retention_days,
            RATE_EVENTS_SECONDS,
            RATE_EVENTS_BURST,
        )
        if outcome == "refused":
            return error(429, "a batch every ten seconds at most: try again later")
        if n > 0:
            eprint(f"vigipat server: events from {host}: batch {seq}, {n} events")
        return json_response(
            200,
            JsonObject(
                {
                    "host": JsonStr(host),
                    "seq": JsonInt(seq),
                    "stored": JsonInt(n),
                    "duplicate": JsonBool(outcome == "duplicate"),
                },
            ),
        )
    except ValueError as e:
        return error(400, e.message())
    except IoError as e:
        eprint(f"vigipat server: storing {host}'s events: {e.message()}")
        return error(500, "the events could not be stored")
    return error(500, "unreachable")

def bans_enabled(m: Machine, profile: Option[Json]) -> bool:
    """Whether a machine's agent applies the bans.

    m: its declaration in force (`bans`).
    profile: its latest profile.
    returns: the declaration's `on` or `off`; by default, true but for
        FreeBSD (OPNsense included), whose agents apply no bans.  A
        firewall machine declares `bans = false`.
    """
    if m.bans == "on":
        return true
    if m.bans == "off":
        return false
    match profile:
        case Some(p):
            ident = jobj(p, "identity")
            os = jstr(ident, "os_id")
            if os == "freebsd" or os == "opnsense" or jstr(ident, "os_like").contains("freebsd"):
                return false
        case None:
            pass
    return true

def get_bans(site: Site, req: Request) -> Response:
    """The bans, for an agent (bans_answer): the full list with its
    version, or `{"same": true}` when the query's `have` is that
    version. The list carries the machine's jails (`jails`), the
    addresses its jails spare (`spare`: the fleet's, those that logged
    in), the local bans lifted (`unban`), and the bans fail2ban's
    imports gave the machine, to restore (`restore`, until the query's
    `restored` names its id).

    site: the server.
    req: the request.
    returns: the response.
    """
    host, no = agent_of(site.data, req)
    if no.status != 0:
        return no
    try:
        c = effective_config(site.config)
        enabled = bans_enabled(c.machine(host), read_profile(site.data, host))
        now = now_s()
        bans = active_bans(load_bans(site.data), now) if enabled else []
        have = req.query_params().get("have").unwrap_or("")
        var extra: dict[str, Json] = {}
        # the fetched patterns first, the local [[jail]] tables after:
        # a local table wins a name it shares with a fetched pattern
        var specs: list[Json] = []
        try:
            specs = load_specs(site.data)
        except IoError as e:
            eprint(f"vigipat server: patterns: {e.message()}")
        except ValueError as e:
            eprint(f"vigipat server: patterns: {e.message()}")
        for s in c.jails.clone():
            specs.append(s.clone())
        extra["jails"] = JsonArray([jail_json(j) for j in jails_for(host, specs)])
        extra["spare"] = JsonArray([JsonStr(a) for a in load_spare(site.data)])
        extra["unban"] = unbans_json(load_unbans(site.data, now))
        restore = restore_for(
            site.data,
            host,
            now,
            req.query_params().get("restored").unwrap_or(""),
        )
        if not restore.is_null():
            extra["restore"] = restore
        return json_response(200, bans_answer(enabled, c.attacks.never_ban, bans, now, have, extra))
    except IoError as e:
        eprint(f"vigipat server: bans: {e.message()}")
    except ValueError as e:
        eprint(f"vigipat server: bans: {e.message()}")
    return error(500, "the bans cannot be read")

# the files of a release an agent may fetch
RELEASE_FILES = ["manifest.json", "manifest.sig", "vigipat"]

# the characters of a platform's name (`linux-x86_64`)
PLATFORM_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789-_"

def release_path(data: str, path: str) -> Option[str]:
    """The file a release request names, when it names one.

    data: the data directory.
    path: the request's path, `/api/v1/release/<platform>/<file>`.
    returns: the file, None when the path names none.
    """
    parts = path.split("/")
    # "", "api", "v1", "release", platform, file
    if len(parts) != 6:
        return None
    platform = parts[4]
    name = parts[5]
    if not (name in RELEASE_FILES) or platform == "" or len(platform) > 40:
        return None
    for ch in platform:
        if not PLATFORM_CHARS.contains(str(ch)):
            return None
    return Some(data + "/releases/" + platform + "/" + name)

def get_release(data: str, req: Request) -> Response:
    """A release's file, for an agent with a valid token.

    data: the data directory.
    req: the request.
    returns: the response.
    """
    var host = ""
    try:
        match authenticate(read_tokens(data), req.header("authorization")):
            case Some(h):
                host = h
            case None:
                var r = error(401, "a valid agent token is required")
                r.headers["WWW-Authenticate"] = "Bearer"
                return r
    except IoError as e:
        eprint(f"vigipat server: tokens: {e.message()}")
        return error(500, "the tokens cannot be read")
    except ValueError as e:
        eprint(f"vigipat server: tokens: {e.message()}")
        return error(500, "the tokens cannot be read")
    match release_path(data, req.path):
        case Some(p):
            if not exists(p):
                return error(404, "no such release")
            try:
                if p.ends_with("/vigipat"):
                    eprint(f"vigipat server: release binary {req.path} to {host}")
                    return Response(200, "", "application/octet-stream", {}, read_bytes(p)?)
                return Response(200, read_file(p)?, "text/plain; charset=utf-8", {})
            except IoError as e:
                eprint(f"vigipat server: release: {e.message()}")
                return error(500, "the release cannot be read")
        case None:
            return error(404, "not found")
    return error(404, "not found")

def ipv4_number(a: str) -> int:
    """An IPv4 address as a number.

    a: the address.
    returns: it, -1 when it is not one.
    """
    parts = a.split(".")
    if len(parts) != 4:
        return -1
    var n = 0
    for p in parts:
        v = p.parse_int().unwrap_or(-1)
        if v < 0 or v > 255 or p.trim() != p or p == "":
            return -1
        n = n * 256 + v
    return n

def address_in(addr: str, cidrs: list[str]) -> bool:
    """Whether an address is in one of a list of blocks.

    addr: the address (IPv4; an IPv6 address matches itself only).
    cidrs: the blocks, `10.200.0.0/24` or a bare address.
    returns: true when it is.
    """
    a = ipv4_number(addr)
    for c in cidrs:
        slash = c.find("/")
        if slash < 0:
            if c == addr:
                return true
            continue
        net = ipv4_number(c.byte_slice(0, slash))
        bits = c.byte_slice(slash + 1, c.byte_len()).parse_int().unwrap_or(-1)
        if a < 0 or net < 0 or bits < 0 or bits > 32:
            if c == addr:
                return true
            continue
        if bits == 0:
            return true
        shift = 32 - bits
        if (a >> shift) == (net >> shift):
            return true
    return false

# the dashboard's icons, by path: the file and its type
ICONS: dict[str, (list[uint8], str)] = {
    "/favicon.svg": (embed_bytes("../assets/logo/favicon/favicon.svg"), "image/svg+xml"),
    "/favicon.ico": (embed_bytes("../assets/logo/favicon/favicon.ico"), "image/x-icon"),
    "/apple-touch-icon.png": (
        embed_bytes("../assets/logo/favicon/apple-touch-icon.png"),
        "image/png",
    ),
}

def icon(site: Site, path: str, peer: str) -> Response:
    """One of the dashboard's icons, to the dashboard's addresses.

    site: the server.
    path: the icon's path.
    peer: the client's address.
    returns: the icon, 404 to another address.
    """
    if not address_in(peer, site.config.dashboard.allow):
        return error(404, "not found")
    data, typ = ICONS[path].clone()
    var r = Response(200, "", typ, {})
    r.body_bytes = data
    r.headers["Cache-Control"] = "max-age=86400"
    return r

# the dashboard's pages' policy: no script, forms posted to the server only
PAGE_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; form-action 'self'"

def html_response(status: int, page: str) -> Response:
    """A page of the dashboard, with its policy.

    status: the status.
    page: the HTML.
    returns: the response.
    """
    var r = Response(status, page, "text/html; charset=utf-8", {})
    r.headers["Content-Security-Policy"] = PAGE_CSP
    r.headers["X-Frame-Options"] = "DENY"
    return r

def refused(status: int, msg: str) -> Response:
    """A refusal, as a page.

    status: 400, 403.
    msg: why.
    returns: the response.
    """
    return html_response(status, message_page("refused" if status == 403 else "not saved", msg))

def gate(site: Site, req: Request, peer: str, need: str) -> (Login, Response):
    """The checks of a dashboard request, in order: the client's address
    (`[dashboard] allow`), the lockout of a name and address after too
    many failed logins (dashlock.pat), the login (users.pat), the
    permission.

    site: the server.
    req: the request.
    peer: the client's address.
    need: the permission the request needs.
    returns: the login, and the refusal (status 0 when the request
        passes): 404 to another address, 429 when locked out, 401
        without a valid login, 403 without the permission.
    """
    nobody = Login("", [])
    d = site.config.dashboard
    if not address_in(peer, d.allow):
        return (nobody.clone(), error(404, "not found"))
    auth = req.header("authorization")
    attempted = attempted_name(auth)
    now = now_s()
    # a name and address locked out are refused before the password is
    # checked: the check is the expensive part (argon2), and a locked
    # out guess must not cost it
    if attempted != "" and locked(site.data, attempted, peer, now):
        return (nobody.clone(), error(429, "too many failed logins: try again in a few minutes"))
    var who: Option[Login] = None
    try:
        who = login_of(site.data, d.password_hash, auth)
    except IoError as e:
        eprint(f"vigipat server: users: {e.message()}")
        return (nobody.clone(), error(500, "the users cannot be read"))
    except ValueError as e:
        eprint(f"vigipat server: users: {e.message()}")
        return (nobody.clone(), error(500, "the users cannot be read"))
    match who:
        case Some(u):
            clear_failures(site.data, attempted, peer, now)
            note_login(site.data, u.name, peer)
            if not u.may(need):
                return (
                    u.clone(),
                    refused(403, f"{u.name} may not do this: it needs the permission '{need}'"),
                )
            return (u.clone(), Response(0))
        case None:
            if auth != "":
                note_failure(site.data, auth, peer)
                count_failure(site.data, attempted, peer, now)
            var r = text_response("a dashboard user and its password are required\n", 401)
            r.headers["WWW-Authenticate"] = "Basic realm=\"vigipat\", charset=\"UTF-8\""
            return (nobody.clone(), r)
    return (nobody.clone(), error(500, "unreachable"))

# a dashboard user's login from an address is recorded once in this
# many seconds (the browser sends the password with every request)
LOGIN_NOTE_EVERY = 3600.0

def note_login(data: str, user: str, peer: str):
    """Record a dashboard login as a log event, once an hour per user
    and address (`<data>/logs/_dashboard/seen.json`).

    data: the data directory.
    user: the user.
    peer: the client's address.
    """
    p = data + "/logs/_dashboard/seen.json"
    now = now_s()
    key = user + "|" + peer
    try:
        var seen: dict[str, float] = {}
        if exists(p):
            for k, v in json_loads(read_file(p)?).as_dict().unwrap_or({}).items():
                t = v.as_float().unwrap_or(0.0)
                if now - t < LOGIN_NOTE_EVERY:
                    seen[k] = t
        if key in seen:
            return
        seen[key] = now
        record_dashboard(data, "dash_login", user, peer, now)
        var o: dict[str, Json] = {}
        for k, t in seen.items():
            o[k] = JsonFloat(t)
        write_file(p + ".new", json_dumps(JsonObject(move o)) + "\n")?
        rename(p + ".new", p)?
    except IoError as e:
        eprint(f"vigipat server: dashboard login: {e.message()}")
    except ValueError as e:
        eprint(f"vigipat server: dashboard login: {e.message()}")

def note_failure(data: str, auth: str, peer: str):
    """Record a failed dashboard login as a log event.

    data: the data directory.
    auth: the `Authorization` header sent.
    peer: the client's address.
    """
    var user = ""
    if auth.starts_with("Basic "):
        try:
            raw = decode_utf8(b64decode(auth.byte_slice(6, auth.byte_len()).trim()))
            c = raw.find(":")
            if c >= 0:
                user = raw.byte_slice(0, c)
        except ValueError:
            pass
    try:
        record_dashboard(data, "dash_fail", user, peer, now_s())
    except IoError as e:
        eprint(f"vigipat server: dashboard failure: {e.message()}")
    except ValueError as e:
        eprint(f"vigipat server: dashboard failure: {e.message()}")

def origin_host(v: str) -> str:
    """The host and port of an `Origin` or `Referer` header.

    v: the header's value, `https://vigipat.example.org` or
        `https://vigipat.example.org/settings`.
    returns: `vigipat.example.org`, "" when it names none.
    """
    var rest = ""
    if v.starts_with("https://"):
        rest = v.byte_slice(8, v.byte_len())
    elif v.starts_with("http://"):
        rest = v.byte_slice(7, v.byte_len())
    else:
        return ""
    slash = rest.find("/")
    if slash >= 0:
        rest = rest.byte_slice(0, slash)
    return rest.lower()

def same_origin(req: Request) -> bool:
    """Whether a request comes from the dashboard's own pages: its
    `Origin` header, or without one its `Referer`, names the host the
    request was sent to (`Host`).

    req: the request.
    returns: true when it does.
    """
    host = req.header("host").lower()
    if host == "":
        return false
    var o = req.header("origin")
    if o == "" or o == "null":
        o = req.header("referer")
    return origin_host(o) == host

def form_token(site: Site, who: Login) -> str:
    """The token a user's forms carry, today's.

    site: the server.
    who: the user.
    returns: it, "" when the secret cannot be read (the forms are then
        refused).
    """
    try:
        return csrf_token(server_secret(site.data), who.name, day_of(now_s()))
    except IoError as e:
        eprint(f"vigipat server: {e.message()}")
    except ValueError as e:
        eprint(f"vigipat server: {e.message()}")
    return ""

def now_s() -> float:
    """The time now.

    returns: seconds since the epoch.
    """
    return float(time_ns()) / 1000000000.0

def dashboard(site: Site, req: Request, peer: str) -> Response:
    """The dashboard: to the allowed addresses only, with a login.

    site: the server.
    req: the request.
    peer: the client's address.
    returns: the page, 404 to another address, 401 without a login.
    """
    _who, no = gate(site, req, peer, "view")
    if no.status != 0:
        return no
    p = site.data + "/dashboard.html"
    var page = "<!DOCTYPE html><html><body><p>No assessment yet.</p><p><a href=\"/settings\">settings</a></p></body></html>\n"
    if exists(p):
        page = read_file(p).unwrap_or(page)
    return html_response(200, page)

def known_machines(site: Site, s: Settings) -> list[str]:
    """Every machine the settings' page lists: those that sent a
    profile, and those declared.

    site: the server.
    s: the dashboard's settings.
    returns: their names, sorted.
    """
    var names: list[str] = []
    try:
        names = list_machines(site.data)
    except IoError as e:
        eprint(f"vigipat server: machines: {e.message()}")
    for n in site.config.machines.keys():
        if not (n in names):
            names.append(n)
    for n in s.machines.keys():
        if not (n in names):
            names.append(n)
    return sorted(names)

def settings_get(site: Site, req: Request, peer: str) -> Response:
    """`GET /settings`.

    site: the server.
    req: the request.
    peer: the client's address.
    returns: the page.
    """
    who, no = gate(site, req, peer, "view")
    if no.status != 0:
        return no
    try:
        s = load_settings(site.data)
        return html_response(
            200,
            settings_page(
                site.config,
                s,
                known_machines(site, s),
                who,
                form_token(site, who),
                "",
                read_users(site.data) if who.admin() else [],
            ),
        )
    except IoError as e:
        eprint(f"vigipat server: settings: {e.message()}")
    except ValueError as e:
        eprint(f"vigipat server: settings: {e.message()}")
    return error(500, "the settings cannot be read")

def machine_name(path: str, prefix: str) -> Option[str]:
    """The machine a path names after a prefix.

    path: the request's path.
    prefix: `/machine/`.
    returns: the machine, None when the path names none.
    """
    name = path.byte_slice(prefix.byte_len(), path.byte_len())
    if not valid_host(name):
        return None
    return Some(name)

def machine_get(site: Site, req: Request, peer: str) -> Response:
    """`GET /machine/NAME`.

    site: the server.
    req: the request.
    peer: the client's address.
    returns: the page.
    """
    who, no = gate(site, req, peer, "view")
    if no.status != 0:
        return no
    match machine_name(req.path, "/machine/"):
        case Some(name):
            try:
                s = load_settings(site.data)
                profile = read_profile(site.data, name)
                return html_response(
                    200,
                    machine_page(site.config, s, name, profile, who, form_token(site, who), ""),
                )
            except IoError as e:
                eprint(f"vigipat server: {name}: {e.message()}")
            except ValueError as e:
                eprint(f"vigipat server: {name}: {e.message()}")
            return error(500, "the machine's settings cannot be read")
        case None:
            return error(404, "not found")
    return error(404, "not found")

def settings_post(site: Site, req: Request, peer: str) -> Response:
    """A settings' form: `POST /settings/machine/NAME` (permission
    `machines`), `/settings/mitigation` (`mitigations`),
    `/settings/ack` (`acks`). After the gate, the request must come
    from the dashboard's pages (same_origin) and carry the user's token
    (`csrf`). The change is saved in `<data>/settings.json`, logged on
    stderr, and the scheduler asked to re-assess; the answer sends the
    browser back to the page (303).

    site: the server.
    req: the request.
    peer: the client's address.
    returns: the response.
    """
    var need = ""
    var back = "/settings"
    var machine = ""
    if req.path == "/settings/mitigation":
        need = "mitigations"
    elif req.path == "/settings/ack":
        need = "acks"
    elif req.path == "/settings/user":
        need = "admin"
    elif req.path.starts_with("/settings/machine/"):
        match machine_name(req.path, "/settings/machine/"):
            case Some(n):
                machine = n
            case None:
                return error(404, "not found")
        need = "machines"
        back = "/machine/" + machine
    else:
        return error(404, "not found")
    who, no = gate(site, req, peer, "acks" if need == "admin" else need)
    if no.status != 0:
        return no
    if need == "admin" and not who.admin():
        return refused(403, f"{who.name} may not do this: it needs every permission (admin)")
    if not same_origin(req):
        eprint(
            f"vigipat server: settings: {who.name}: refused, the request comes from another site",
        )
        return refused(403, "the form does not come from this dashboard (Origin)")
    form = req.form()
    var good = false
    try:
        good = csrf_ok(server_secret(site.data), who.name, form.get("csrf").unwrap_or(""), now_s())
    except IoError as e:
        eprint(f"vigipat server: {e.message()}")
    except ValueError as e:
        eprint(f"vigipat server: {e.message()}")
    if not good:
        eprint(f"vigipat server: settings: {who.name}: refused, no valid form token")
        return refused(403, "the form's token is missing or out of date: load the page again")
    if need == "admin":
        return set_user_mail(site, who, form)
    var s = Settings()
    try:
        s = load_settings(site.data)
    except IoError as e:
        eprint(f"vigipat server: settings: {e.message()}")
        return error(500, "the settings cannot be read")
    except ValueError as e:
        eprint(f"vigipat server: settings: {e.message()}")
        return error(500, "the settings cannot be read")
    var change = ""
    try:
        if need == "machines":
            decl = merged(site.config, s).machine(machine)
            profile = read_profile(site.data, machine)
            change = apply_machine(
                s,
                site.config,
                machine,
                socks_of(listeners_of(machine, profile, decl)),
                form,
            )
        elif need == "mitigations":
            change = apply_mitigation(s, site.config, form)
        else:
            change = apply_rule(s, site.config, form)
    except IoError as e:
        eprint(f"vigipat server: settings: {e.message()}")
        return error(500, "the machine's profile cannot be read")
    except ValueError as e:
        return refused(400, e.message())
    try:
        save_settings(site.data, s)
        mark_reassess(site.data)
    except IoError as e:
        eprint(f"vigipat server: settings: {e.message()}")
        return error(500, "the settings cannot be written")
    eprint(f"vigipat server: settings by {who.name}: {change}")
    var r = Response(303, "", "", {})
    r.headers["Location"] = back
    return r

# ---- the alerts to acknowledge -------------------------------------------------------------

def replies_path(data: str) -> str:
    """The answers on Zulip to the dashboard's acknowledgements, until
    the scheduler posts them.

    data: the data directory.
    returns: the path.
    """
    return data + "/ack_replies.jsonl"

def queue_ack_reply(data: str, topic: str, text: str) throws IoError:
    """Keep an answer for the scheduler to post on Zulip.

    data: the data directory.
    topic: its topic.
    text: the message.
    throws IoError: the file cannot be written.
    """
    var f = open(replies_path(data), "a")?
    f.write(json_dumps(JsonObject({"topic": JsonStr(topic), "text": JsonStr(text)})) + "\n")?
    f.close()

def take_ack_replies(data: str) -> list[(str, str)]:
    """The answers waiting to be posted; the file is removed.

    data: the data directory.
    returns: each topic with its text.
    """
    p = replies_path(data)
    var out: list[(str, str)] = []
    if not exists(p):
        return out
    try:
        text = read_file(p)?
        remove(p)?
        for line in text.split("\n"):
            if line.trim() == "":
                continue
            try:
                j = json_loads(line)
                out.append((jstr(j, "topic"), jstr(j, "text")))
            except ValueError:
                pass
    except IoError as e:
        eprint(f"vigipat server: ack replies: {e.message()}")
    return out

def alerts_get(site: Site, req: Request, peer: str) -> Response:
    """`GET /alerts`: the alerts waiting for an acknowledgement.

    site: the server.
    req: the request.
    peer: the client's address.
    returns: the page.
    """
    who, no = gate(site, req, peer, "view")
    if no.status != 0:
        return no
    notice = req.query_params().get("notice").unwrap_or("")
    try:
        st = load_state(site.data)
        return html_response(
            200,
            alerts_page(effective_config(site.config), st, who, form_token(site, who), notice),
        )
    except IoError as e:
        eprint(f"vigipat server: alerts: {e.message()}")
    except ValueError as e:
        eprint(f"vigipat server: alerts: {e.message()}")
    return error(500, "the alerts cannot be read")

def alerts_post(site: Site, req: Request, peer: str) -> Response:
    """`POST /alerts/ack` (`id`, one or several), for a user with the
    permission `acks`, from the dashboard's pages with the user's
    token. Each alert goes through dashboard_refusal; those
    acknowledged are answered on Zulip (one message per machine, as for
    `ack A34-A43`), by the scheduler at its next tick.

    site: the server.
    req: the request.
    peer: the client's address.
    returns: back to the page (303), with what was refused.
    """
    if req.path != "/alerts/ack":
        return error(404, "not found")
    who, no = gate(site, req, peer, "acks")
    if no.status != 0:
        return no
    if not same_origin(req):
        eprint(f"vigipat server: alerts: {who.name}: refused, the request comes from another site")
        return refused(403, "the form does not come from this dashboard (Origin)")
    var good = false
    try:
        good = csrf_ok(
            server_secret(site.data),
            who.name,
            req.form().get("csrf").unwrap_or(""),
            now_s(),
        )
    except IoError as e:
        eprint(f"vigipat server: {e.message()}")
    except ValueError as e:
        eprint(f"vigipat server: {e.message()}")
    if not good:
        eprint(f"vigipat server: alerts: {who.name}: refused, no valid form token")
        return refused(403, "the form's token is missing or out of date: load the page again")
    ids = form_values(req.body, "id")
    if len(ids) == 0:
        return refused(400, "no alert chosen")
    c = effective_config(site.config)
    var notes: list[str] = []
    try:
        var st = load_state(site.data)
        var results: list[AckResult] = []
        now = now_s()
        for id in ids[:MAX_ACK_RANGE]:
            r, why = ack_from_dashboard(
                st,
                id,
                who.name,
                who.admin(),
                who.zulip,
                c.zulip.ack_users,
                now,
            )
            results.append(r.clone())
            if r.outcome == "refused":
                notes.append(f"{r.alert.id}: {why}")
            elif r.outcome == "acked":
                eprint(f"vigipat server: {r.alert.id} acknowledged by {who.name} (dashboard)")
        save_state(site.data, st)
        var acked: list[AckResult] = []
        for x in results:
            if x.outcome == "acked":
                acked.append(x.clone())
        for t, text in ack_replies(acked, [], who.name + " (dashboard)", "", c.alerts.language):
            queue_ack_reply(site.data, t, text)
    except IoError as e:
        eprint(f"vigipat server: alerts: {e.message()}")
        return error(500, "the alerts cannot be read or written")
    except ValueError as e:
        eprint(f"vigipat server: alerts: {e.message()}")
        return error(500, "the alerts cannot be read")
    var r2 = Response(303, "", "", {})
    r2.headers["Location"] = (
        "/alerts"
        + ("?" + form_encode([("notice", "; ".join(notes)[:1500])]) if len(notes) > 0 else "")
    )
    return r2

def set_user_mail(site: Site, who: Login, form: dict[str, str]) -> Response:
    """`POST /settings/user` (`name`, `zulip`): a user's Zulip e-mail
    set or cleared by an administrator.

    site: the server.
    who: the administrator.
    form: the form.
    returns: back to the settings (303), 400 for a bad e-mail or user.
    """
    name = form.get("name").unwrap_or("")
    mail = form.get("zulip").unwrap_or("").trim()
    try:
        if not set_zulip(site.data, name, mail):
            return refused(400, f"no user '{name}'")
    except IoError as e:
        eprint(f"vigipat server: users: {e.message()}")
        return error(500, "the users cannot be read or written")
    except ValueError as e:
        return refused(400, e.message())
    eprint(
        f"vigipat server: settings by {who.name}: {name}'s Zulip e-mail {"set to " + mail if mail != "" else "cleared"}",
    )
    var r = Response(303, "", "", {})
    r.headers["Location"] = "/settings"
    return r

def attacks_get(site: Site, req: Request, peer: str) -> Response:
    """`GET /attacks`.

    site: the server.
    req: the request.
    peer: the client's address.
    returns: the page.
    """
    who, no = gate(site, req, peer, "view")
    if no.status != 0:
        return no
    try:
        s = load_settings(site.data)
        return html_response(
            200,
            attacks_page(
                merged(site.config, s),
                s,
                site.data,
                who,
                form_token(site, who),
                now_s(),
                "",
            ),
        )
    except IoError as e:
        eprint(f"vigipat server: attacks: {e.message()}")
    except ValueError as e:
        eprint(f"vigipat server: attacks: {e.message()}")
    return error(500, "the attacks cannot be read")

def ban_by_hand(site: Site, who: Login, form: dict[str, str]) -> str throws IoError, ValueError:
    """Apply a ban's form: `addr`, `days` (the configuration's
    `ban_days` when empty), `reason`. An address the rules never ban is
    refused, with the reason.

    site: the server.
    who: the user.
    form: the fields.
    returns: the change, for the log.
    throws IoError: a file cannot be read or written.
    throws ValueError: a bad field, or an address never banned.
    """
    c = effective_config(site.config)
    addr = canon_ip(form.get("addr").unwrap_or(""))
    if addr == "":
        raise ValueError(f"'{form.get("addr").unwrap_or("")}' is not an address")
    var days = c.attacks.ban_days
    d = form.get("days").unwrap_or("").trim()
    if d != "":
        match d.parse_float():
            case Some(x):
                days = x
            case None:
                raise ValueError(f"the days are a number, not '{d}'")
    if days <= 0.0 or days > 3650.0:
        raise ValueError("the days are between 0 and 3650")
    now = now_s()
    why = ban_exclusion(
        load_attack_state(site.data),
        c.attacks,
        addr,
        fleet_addresses(site.data),
        now,
    )
    if why != "":
        raise ValueError(f"{addr} is never banned: {why}")
    var reason = form.get("reason").unwrap_or("").trim()
    if reason == "":
        reason = "banned by hand"
    var bans = load_bans(site.data)
    until = now + days * 86400.0
    put_ban(
        bans,
        Ban(addr, reason[:200], who.name, now, now, until, [], "manual"),
        c.attacks.max_bans,
        now,
    )
    save_bans(site.data, bans)
    var ub = load_unbans(site.data, now)
    if drop_unban(ub, addr):
        save_unbans(site.data, ub)
    return f"banned {addr} until {utc_iso(until)}: {reason}"

def lift_local(data: str, addr: str, why: str) throws IoError, ValueError:
    """A ban lifted by hand lifts the agents' local bans of the address,
    and spares it from their jails for `LOCAL_MAX_SECONDS` (banning it
    again by hand ends that).

    data: the data directory.
    addr: the address.
    why: why, in words.
    throws IoError: the file cannot be read or written.
    throws ValueError: it is not JSON.
    """
    now = now_s()
    var ub = load_unbans(data, now)
    put_unban(ub, addr, now + LOCAL_MAX_SECONDS, why)
    save_unbans(data, ub)

def attacks_post(site: Site, req: Request, peer: str) -> Response:
    """An attacks page's form: `POST /attacks/ban`, `/attacks/unban`
    (`addr`), `/attacks/never` (`addr`, `action` add or remove),
    `/attacks/web_allow` (`host`, `prefix`, `action` add or remove), for a
    user with the permission `mitigations`, from the dashboard's pages
    with the user's token. The change is logged with the user's name.

    site: the server.
    req: the request.
    peer: the client's address.
    returns: the response: back to the page (303).
    """
    if (
        req.path != "/attacks/ban"
        and req.path != "/attacks/unban"
        and req.path != "/attacks/never"
        and req.path != "/attacks/web_allow"
    ):
        return error(404, "not found")
    who, no = gate(site, req, peer, "mitigations")
    if no.status != 0:
        return no
    if not same_origin(req):
        eprint(f"vigipat server: attacks: {who.name}: refused, the request comes from another site")
        return refused(403, "the form does not come from this dashboard (Origin)")
    form = req.form()
    var good = false
    try:
        good = csrf_ok(server_secret(site.data), who.name, form.get("csrf").unwrap_or(""), now_s())
    except IoError as e:
        eprint(f"vigipat server: {e.message()}")
    except ValueError as e:
        eprint(f"vigipat server: {e.message()}")
    if not good:
        eprint(f"vigipat server: attacks: {who.name}: refused, no valid form token")
        return refused(403, "the form's token is missing or out of date: load the page again")
    var change = ""
    try:
        if req.path == "/attacks/ban":
            change = ban_by_hand(site, who, form)
        elif req.path == "/attacks/unban":
            var bans = load_bans(site.data)
            addr = canon_ip(form.get("addr").unwrap_or(""))
            if not drop_ban(bans, addr):
                return refused(400, f"'{form.get("addr").unwrap_or("")}' is not banned")
            save_bans(site.data, bans)
            lift_local(site.data, addr, "lifted by " + who.name)
            change = f"unbanned {addr}"
        elif req.path == "/attacks/web_allow":
            var s2 = load_settings(site.data)
            change = apply_web_allow(s2, form)
            save_settings(site.data, s2)
        else:
            var s = load_settings(site.data)
            change = apply_never_ban(s, form)
            save_settings(site.data, s)
            if (
                form.get("action").unwrap_or("") == "add"
                and not form.get("addr").unwrap_or("").contains("/")
            ):
                var bans2 = load_bans(site.data)
                if drop_ban(bans2, form.get("addr").unwrap_or("")):
                    save_bans(site.data, bans2)
                    lift_local(site.data, form.get("addr").unwrap_or(""), "never_ban")
                    change += " (and unbanned)"
    except IoError as e:
        eprint(f"vigipat server: attacks: {e.message()}")
        return error(500, "the bans or the settings cannot be read or written")
    except ValueError as e:
        return refused(400, e.message())
    eprint(f"vigipat server: attacks by {who.name}: {change}")
    var r = Response(303, "", "", {})
    r.headers["Location"] = "/attacks"
    return r

def route(site: Site, req: Request, peer: str) -> Response:
    """Answer one request.

    site: the server.
    req: the request.
    peer: the client's address.
    returns: the response.
    """
    if req.path == "/api/v1/profile":
        if req.method != "POST":
            var r = error(405, "POST a profile")
            r.headers["Allow"] = "POST"
            return r
        return post_profile(site, req)
    if req.path == "/api/v1/events":
        if req.method != "POST":
            var r2 = error(405, "POST a batch")
            r2.headers["Allow"] = "POST"
            return r2
        return post_events(site, req)
    if req.path == "/api/v1/bans":
        if req.method != "GET":
            return error(405, "GET only")
        return get_bans(site, req)
    if req.path.starts_with("/api/v1/release/"):
        if req.method != "GET":
            return error(405, "GET only")
        return get_release(site.data, req)
    if req.path == "/api/v1/health":
        if req.method != "GET" and req.method != "HEAD":
            return error(405, "GET only")
        return text_response("ok\n")
    get = req.method == "GET" or req.method == "HEAD"
    if req.path == "/" and get:
        return dashboard(site, req, peer)
    if req.path == "/settings" and get:
        return settings_get(site, req, peer)
    if req.path.starts_with("/machine/") and get:
        return machine_get(site, req, peer)
    if req.path == "/attacks" and get:
        return attacks_get(site, req, peer)
    if req.path == "/alerts" and get:
        return alerts_get(site, req, peer)
    if req.path.starts_with("/alerts/") and req.method == "POST":
        return alerts_post(site, req, peer)
    if req.path.starts_with("/attacks/") and req.method == "POST":
        return attacks_post(site, req, peer)
    if req.path.starts_with("/settings/") and req.method == "POST":
        return settings_post(site, req, peer)
    if req.path in ICONS and get:
        return icon(site, req.path, peer)
    return error(404, "not found")

def secured(res: Response) -> Response:
    """A response with the headers every answer carries.

    res: the response.
    returns: it, with `nosniff`, and `no-store` unless it says how it
        is cached.
    """
    var r = res.clone()
    r.headers["X-Content-Type-Options"] = "nosniff"
    if not r.headers.contains("Cache-Control"):
        r.headers["Cache-Control"] = "no-store"
    return r

async def serve_conn(site: Site, c: Stream) throws IoError:
    """Serve one connection: requests one after the other while the
    client keeps it open.

    site: the server.
    c: the connection.
    throws IoError: the socket failed.
    """
    var r = Reader()
    caps = Caps(16384, 64, MAX_PROFILE)
    while true:
        var req = Request("", "")
        try:
            match await read_request(c, r, caps):
                case Some(x):
                    req = x
                case None:
                    return
        except HttpError as e:
            await stream_write(c, response_text(secured(error(e.status, e.detail)), false))
            return
        keep = req.keep_alive()
        res = secured(route(site, req, c.peer))
        await stream_write(c, response_text(res, keep))
        if len(res.body_bytes) > 0 and req.method != "HEAD":
            await stream_write_bytes(c, res.body_bytes)
        if not keep:
            return
