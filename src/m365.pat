"""The Microsoft 365 connector: reads the tenant's audit log through the
Office 365 Management Activity API and turns its sensitive records into
security events (events.pat) for the acknowledgement rules
(docs/m365.md).

The app registration has the API's
`ActivityFeed.Read` permission; its tenant, client id and secret are in
an env file, mode 600 or 440 under systemd's LoadCredential
(`TENANT_ID=`, `CLIENT_ID=`, `CLIENT_SECRET=`).

Each poll, for each content type: list the content blobs made since
the last poll (`GET .../subscriptions/content`, paged by the
`NextPageUri` header), fetch each blob not seen yet (a JSON array of
records), classify each record. The cursor and the blobs seen are kept
in `<data>/m365.json`. The first poll starts at the present: the
records before it are not read.

The kinds of event (`m365_...`), from the records:

| kind | record |
|---|---|
| `m365_admin_signin` | `UserLoggedIn` of an account in `admins` |
| `m365_admin_failed` | `UserLoginFailed` of an account in `admins` |
| `m365_role_added` | `Add member to role.` |
| `m365_app_consent` | `Consent to application.`, `Add delegated permission grant.`, `Add app role assignment to service principal.` |
| `m365_app_credentials` | `Add service principal credentials.` |
| `m365_mfa_disabled` | `Disable Strong Authentication.` |
| `m365_user_added` | `Add user.` |
| `m365_domain` | `Add domain to company.`, `Set domain authentication.`, `Set federation settings on domain.` |
| `m365_mail_forward` | an inbox rule or a mailbox that forwards or redirects mail |
| `m365_mailbox_access` | `Add-MailboxPermission`, `Add-RecipientPermission` by a person (Exchange's own `NT SERVICE` accounts passed over) |
| `m365_security_alert` | `AlertTriggered` of Microsoft's alerts at Medium or High |
| `m365_dlp` | `DlpRuleMatch` |
"""

from std.json import Json, JsonNull, JsonObject, JsonStr, JsonFloat, json_loads, json_dumps
from std.http import http_request, HttpResponse
from http import form_encode
from zulip import env_file
from events import SecEvent
from osv import jstr, jlist, jobj

LOGIN_URL = "https://login.microsoftonline.com"
MANAGE_URL = "https://manage.office.com"

# the content types listed by default: SharePoint's file events yield no
# event here
DEFAULT_TYPES = ["Audit.AzureActiveDirectory", "Audit.Exchange", "Audit.General", "DLP.All"]

# a listing's window: the API serves 24 hours at most per call, and the
# last 7 days
WINDOW = 24.0 * 3600.0
RETENTION = 7.0 * 86400.0 - 3600.0

# each listing starts this much before the last one ended: a blob made
# at the edge is listed twice, and read once
OVERLAP = 900.0

# the blobs seen are remembered this long
KEEP_SEEN = 2.0 * 86400.0

@clone
class M365:
    """The tenant and the app that reads its audit log.

    tenant: the tenant id.
    client: the app's client id.
    secret: its secret.
    token: the access token, "" before the first.
    expires: when it expires (seconds since the epoch).
    """
    tenant: str
    client: str
    secret: str
    token: str = ""
    expires: float = 0.0

@clone
class M365Cursor:
    """Where the polls are.

    until: for each content type, the end of its last listing
        (seconds since the epoch).
    seen: the blobs read, by content id, with when they were made.
    """
    until: dict[str, float] = {}
    seen: dict[str, float] = {}

def load_m365(env: str) -> M365 throws IoError:
    """The app, from its env file.

    env: the file.
    returns: it.
    throws IoError: the file cannot be read or lacks a value.
    """
    e = env_file(env)
    for k in ["TENANT_ID", "CLIENT_ID", "CLIENT_SECRET"]:
        if e.get(k).unwrap_or("") == "":
            raise IoError(f"{env}: {k}= is needed")
    return M365(e["TENANT_ID"], e["CLIENT_ID"], e["CLIENT_SECRET"])

# ---- time ----------------------------------------------------------------------------------

def api_time(t: float) -> str:
    """A time as the API takes it.

    t: seconds since the epoch.
    returns: `2026-12-19T10:00:00`, UTC.
    """
    d = datetime_fromtimestamp(float(int(t)), offset = Some(0))
    return d.isoformat(sep = "T", timespec = "seconds").replace("+00:00", "")

def api_seconds(s: str) -> float:
    """A time the API gives, as seconds.

    s: `2026-12-19T10:00:00`, `2026-12-19T10:00:00.123Z`; UTC.
    returns: the seconds, 0.0 when it is not a time.
    """
    var t = s.replace("Z", "")
    dot = t.find(".")
    if dot > 0:
        t = t.byte_slice(0, dot)
    try:
        return datetime_fromisoformat(t + "+00:00").timestamp()
    except ValueError:
        return 0.0
    return 0.0

def windows(since: float, now: float) -> list[(float, float)]:
    """The listings to make from a time to now: 24 hours at most each,
    within the last 7 days.

    since: the start.
    now: the end.
    returns: the windows, in order.
    """
    var out: list[(float, float)] = []
    var a = max(since, now - RETENTION)
    while a < now:
        b = min(a + WINDOW, now)
        out.append((a, b))
        a = b
    return out

# ---- the cursor ----------------------------------------------------------------------------

def cursor_path(data: str) -> str:
    """The cursor's file.

    data: the data directory.
    returns: the path.
    """
    return data + "/m365.json"

def load_cursor(data: str) -> M365Cursor throws IoError:
    """The cursor; empty when the file is missing or not valid.

    data: the data directory.
    returns: it.
    throws IoError: the file cannot be read.
    """
    p = cursor_path(data)
    var c = M365Cursor()
    if not exists(p):
        return c
    var j = JsonNull
    try:
        j = json_loads(read_file(p)?)
    except ValueError:
        return c
    for k, v in jobj(j, "until").as_dict().unwrap_or({}).items():
        c.until[k] = v.as_float().unwrap_or(0.0)
    for k, v in jobj(j, "seen").as_dict().unwrap_or({}).items():
        c.seen[k] = v.as_float().unwrap_or(0.0)
    return c

def save_cursor(data: str, c: M365Cursor, now: float) throws IoError:
    """Write the cursor, the blobs seen long ago forgotten.

    data: the data directory.
    c: the cursor.
    now: the time.
    throws IoError: the file cannot be written.
    """
    var until: dict[str, Json] = {}
    for k, v in c.until.items():
        until[k] = JsonFloat(v)
    var seen: dict[str, Json] = {}
    for k, v in c.seen.items():
        if v > now - KEEP_SEEN:
            seen[k] = JsonFloat(v)
    p = cursor_path(data)
    write_file(
        p + ".new",
        json_dumps(JsonObject({"until": JsonObject(until), "seen": JsonObject(seen)})),
    )?
    rename(p + ".new", p)?

# ---- the API -------------------------------------------------------------------------------

async def get_token(m: var M365, now: float) throws IoError:
    """An access token for the API, kept until 5 minutes before it
    expires.

    m: the app; its token is set.
    now: the time.
    throws IoError: the call failed.
    """
    if m.token != "" and now < m.expires - 300.0:
        return
    var h: dict[str, str] = {}
    h["Content-Type"] = "application/x-www-form-urlencoded"
    body = form_encode(
        [
            ("grant_type", "client_credentials"),
            ("client_id", m.client),
            ("client_secret", m.secret),
            ("scope", MANAGE_URL + "/.default"),
        ],
    )
    r = await http_request(
        "POST",
        f"{LOGIN_URL}/{m.tenant}/oauth2/v2.0/token",
        headers = h,
        body = body,
        timeout = 60.0,
    )
    var j = JsonNull
    try:
        j = json_loads(r.text())
    except ValueError:
        raise IoError(f"m365 token: HTTP {r.status}, not JSON")
    if r.status != 200 or jstr(j, "access_token") == "":
        raise IoError(f"m365 token: HTTP {r.status} {jstr(j, "error")}")
    m.token = jstr(j, "access_token")
    m.expires = now + float(jobj(j, "expires_in").as_int().unwrap_or(3600))

def api_headers(m: M365) -> dict[str, str]:
    """The headers of an API call.

    m: the app, with its token.
    returns: them.
    """
    var h: dict[str, str] = {}
    h["Authorization"] = "Bearer " + m.token
    h["User-Agent"] = "vigipat"
    return h

def api_error(r: HttpResponse) -> str:
    """An API error in words.

    r: the response.
    returns: `HTTP 400 AF20022: No subscription found ...`.
    """
    try:
        e = jobj(json_loads(r.text()), "error")
        return f"HTTP {r.status} {jstr(e, "code")}: {jstr(e, "message")}"
    except ValueError:
        return f"HTTP {r.status}"
    return f"HTTP {r.status}"

async def start_subscription(m: M365, ct: str) throws IoError:
    """Start the subscription to a content type (a tenant's
    subscriptions are shared: one already started serves any reader).

    m: the app, with its token.
    ct: the content type.
    throws IoError: the call failed.
    """
    url = (
        f"{MANAGE_URL}/api/v1.0/{m.tenant}/activity/feed/subscriptions/start?"
        + form_encode([("contentType", ct), ("PublisherIdentifier", m.tenant)])
    )
    var h = api_headers(m)
    h["Content-Type"] = "application/json"
    r = await http_request("POST", url, headers = h, body = "{}", timeout = 60.0)
    if r.status != 200:
        raise IoError(f"m365 start {ct}: {api_error(r)}")

async def list_content(m: M365, ct: str, a: float, b: float) -> list[Json] throws IoError:
    """The content blobs of a type made in a window, every page.

    m: the app, with its token.
    ct: the content type.
    a: the window's start.
    b: its end.
    returns: the blobs (`contentId`, `contentUri`, `contentCreated`).
    throws IoError: a call failed.
    """
    var url = (
        f"{MANAGE_URL}/api/v1.0/{m.tenant}/activity/feed/subscriptions/content?"
        + form_encode([("contentType", ct), ("startTime", api_time(a)), ("endTime", api_time(b)), ("PublisherIdentifier", m.tenant)])
    )
    var out: list[Json] = []
    var started = false
    while url != "":
        r = await http_request("GET", url, headers = api_headers(m), timeout = 60.0)
        if r.status == 400 and r.text().contains("AF20022") and not started:
            # no subscription to this type yet
            await start_subscription(m, ct)
            started = true
            continue
        if r.status != 200:
            raise IoError(f"m365 list {ct}: {api_error(r)}")
        try:
            out.extend(json_loads(r.text()).as_list().unwrap_or([]))
        except ValueError:
            raise IoError(f"m365 list {ct}: not JSON")
        url = r.headers.get("nextpageuri").unwrap_or("")
    return out

async def fetch_records(m: M365, uri: str) -> list[Json] throws IoError:
    """The records of a content blob.

    m: the app, with its token.
    uri: the blob's `contentUri`.
    returns: the records.
    throws IoError: the call failed.
    """
    sep = "&" if uri.contains("?") else "?"
    r = await http_request(
        "GET",
        uri + sep + form_encode([("PublisherIdentifier", m.tenant)]),
        headers = api_headers(m),
        timeout = 120.0,
    )
    if r.status != 200:
        raise IoError(f"m365 content: {api_error(r)}")
    try:
        return json_loads(r.text()).as_list().unwrap_or([])
    except ValueError:
        raise IoError("m365 content: not JSON")
    return []

async def poll(
    m: var M365,
    types: list[str],
    cur: var M365Cursor,
    now: float,
    tenant: str,
    admins: list[str],
) -> (list[SecEvent], int, int, str) throws IoError:
    """Read the records made since the last poll and classify them; the
    cursor advances. A content type whose listing or blob fails keeps
    its place (its blobs read are remembered), the others go on.

    m: the app.
    types: the content types.
    cur: the cursor; a type never polled starts now.
    now: the time.
    tenant: the name the events carry as their machine.
    admins: the administrators' accounts, lower case.
    returns: the events, the blobs read, the records read, and the
        first failure ("" none).
    throws IoError: the token cannot be had.
    """
    await get_token(m, now)
    var evs: list[SecEvent] = []
    var n = 0
    var nrec = 0
    var failed = ""
    for ct in types:
        since = cur.until.get(ct).unwrap_or(now)
        try:
            for a, b in windows(since - OVERLAP, now):
                for blob in await list_content(m, ct, a, b):
                    id = jstr(blob, "contentId")
                    if id == "" or cur.seen.contains(id):
                        continue
                    for rec in await fetch_records(m, jstr(blob, "contentUri")):
                        nrec += 1
                        match record_event(rec, tenant, admins):
                            case Some(e):
                                evs.append(e)
                            case None:
                                pass
                    cur.seen[id] = api_seconds(jstr(blob, "contentCreated"))
                    if cur.seen[id] == 0.0:
                        cur.seen[id] = now
                    n += 1
            cur.until[ct] = now
        except IoError as e:
            if failed == "":
                failed = e.message()
    return (evs, n, nrec, failed)

# ---- the records ---------------------------------------------------------------------------

def named(xs: list[Json], name: str, field: str) -> str:
    """A value of a `[{"Name": ..., field: ...}]` list.

    xs: the list.
    name: the name.
    field: `Value`, `NewValue`.
    returns: it, "" when absent.
    """
    for x in xs:
        if jstr(x, "Name") == name:
            return jstr(x, field)
    return ""

def unquote(s: str) -> str:
    """A modified property's value without the quotes around it.

    s: `"Global Administrator"`, `["a@b"]`.
    returns: `Global Administrator`.
    """
    var t = s.trim()
    for c in ["[", "]", "\""]:
        t = t.replace(c, "")
    return t.trim()

def display_target(rec: Json) -> str:
    """The name of a record's target: its first `Target` of type 1 (a
    display name), else its `ObjectId`.

    rec: the record.
    returns: it.
    """
    for t in jlist(rec, "Target"):
        if jobj(t, "Type").as_int().unwrap_or(-1) == 1:
            return jstr(t, "ID")
    return jstr(rec, "ObjectId")

def utc(rec: Json) -> str:
    """A record's time, for a message.

    rec: the record.
    returns: `2026-12-08 04:28 UTC`.
    """
    t = jstr(rec, "CreationTime")
    if t.byte_len() < 16:
        return t
    return t.byte_slice(0, 10) + " " + t.byte_slice(11, 16) + " UTC"

def signin_detail(rec: Json, verb: str) -> str:
    """A sign-in in words.

    rec: the record.
    verb: `signed in`, `failed to sign in`.
    returns: `bob@x signed in from 1.2.3.4 (Windows10, Chrome) at ...`.
    """
    var how: list[str] = []
    for k in ["OS", "BrowserType"]:
        v = named(jlist(rec, "DeviceProperties"), k, "Value")
        if v != "":
            how.append(v)
    var s = f"{jstr(rec, "UserId")} {verb} to Microsoft 365"
    ip = jstr(rec, "ClientIP")
    if ip != "":
        s += f" from {ip}"
    if len(how) > 0:
        s += f" ({", ".join(how)})"
    err = jstr(rec, "LogonError")
    if err != "":
        s += f": {err}"
    return s + f" at {utc(rec)}"

def forwarding(rec: Json) -> str:
    """Where an Exchange command sends mail on, if it does.

    rec: the record.
    returns: the addresses, "" when it does not forward.
    """
    op = jstr(rec, "Operation")
    ps = jlist(rec, "Parameters")
    var keys: list[str] = []
    if op == "New-InboxRule" or op == "Set-InboxRule" or op == "UpdateInboxRules":
        keys = ["ForwardTo", "ForwardAsAttachmentTo", "RedirectTo"]
    elif op == "Set-Mailbox":
        keys = ["ForwardingSmtpAddress", "ForwardingAddress"]
    var to: list[str] = []
    for k in keys:
        v = named(ps, k, "Value")
        if v != "" and v != "$null":
            to.append(v)
    return ", ".join(to)

def record_event(rec: Json, tenant: str, admins: list[str]) -> Option[SecEvent]:
    """The event a record makes, if it makes one.

    rec: the record.
    tenant: the name the events carry as their machine.
    admins: the administrators' accounts, lower case.
    returns: the event, None for a record of no concern.
    """
    op = jstr(rec, "Operation")
    user = jstr(rec, "UserId")
    at = jstr(rec, "CreationTime") + "Z"
    target = jstr(rec, "ObjectId")
    var kind = ""
    var subject = ""
    var detail = ""
    if op == "UserLoggedIn" and user.lower() in admins:
        kind = "m365_admin_signin"
        subject = user
        detail = signin_detail(rec, "signed in")
    elif op == "UserLoginFailed" and user.lower() in admins:
        kind = "m365_admin_failed"
        subject = user
        detail = signin_detail(rec, "failed to sign in")
    elif op == "Add member to role.":
        role = unquote(named(jlist(rec, "ModifiedProperties"), "Role.DisplayName", "NewValue"))
        kind = "m365_role_added"
        subject = f"{target} {role}"
        detail = f"{user} made {target} {role if role != "" else "a role member"} at {utc(rec)}"
    elif (
        op == "Consent to application."
        or op == "Add delegated permission grant."
        or op == "Add app role assignment to service principal."
    ):
        app = display_target(rec)
        kind = "m365_app_consent"
        subject = f"{user} {app}"
        detail = f"{user}: {op.replace(".", "").lower()} {app} at {utc(rec)}"
    elif op == "Add service principal credentials.":
        app = display_target(rec)
        kind = "m365_app_credentials"
        subject = app
        detail = f"{user} added credentials to the application {app} at {utc(rec)}"
    elif op == "Disable Strong Authentication.":
        kind = "m365_mfa_disabled"
        subject = target
        detail = f"{user} disabled multi-factor authentication for {target} at {utc(rec)}"
    elif op == "Add user.":
        kind = "m365_user_added"
        subject = target
        detail = f"{user} created the account {target} at {utc(rec)}"
    elif (
        op == "Add domain to company."
        or op == "Set domain authentication."
        or op == "Set federation settings on domain."
    ):
        kind = "m365_domain"
        subject = f"{target} {op}"
        detail = f"{user}: {op.replace(".", "").lower()} {target} at {utc(rec)}"
    elif forwarding(rec) != "":
        to = forwarding(rec)
        kind = "m365_mail_forward"
        subject = f"{target} {to}"
        detail = f"{user}: {op} on {target} sends mail on to {to} at {utc(rec)}"
    elif (
        (op == "Add-MailboxPermission" or op == "Add-RecipientPermission")
        and not user.starts_with("NT SERVICE\\")
    ):
        ps = jlist(rec, "Parameters")
        var who = named(ps, "User", "Value")
        if who == "":
            who = named(ps, "Trustee", "Value")
        rights = named(ps, "AccessRights", "Value")
        kind = "m365_mailbox_access"
        subject = f"{target} {who}"
        detail = f"{user} gave {who} {rights} on the mailbox {target} at {utc(rec)}"
    elif op == "AlertTriggered":
        sev = jstr(rec, "Severity")
        if sev == "Medium" or sev == "High":
            name = jstr(rec, "Name")
            kind = "m365_security_alert"
            subject = f"{name} {jstr(rec, "AlertId")}"
            detail = f"Microsoft alert ({sev}): {name} at {utc(rec)}"
    elif op == "DlpRuleMatch":
        var policy = ""
        for p in jlist(rec, "PolicyDetails"):
            policy = jstr(p, "PolicyName")
            break
        kind = "m365_dlp"
        subject = f"{policy} {jstr(rec, "Id")}"
        detail = f"data loss prevention: {policy} matched for {user} at {utc(rec)}"
    if kind == "":
        return None
    return Some(SecEvent("m365", kind, tenant, subject, detail, at))
