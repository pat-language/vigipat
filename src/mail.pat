"""The escalation e-mail, sent through an SMTP account with AUTH.

The account is in an env file (`[email] env`, mode 600, or 440 under
systemd's LoadCredential):
`SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`; `FROM`, the
sender, is `SMTP_USER` when absent (Microsoft 365 refuses any other
From address: SendAsDenied); `SMTP_CA_FILE` for a server whose
certificate a private CA signs.

Microsoft 365: `smtp.office365.com`, port 587, STARTTLS, AUTH LOGIN.

- Port 465: TLS from the start (SMTPS), over `tls_connect`.
- Port 587 (any other): STARTTLS. The greeting and the first EHLO in
  clear, then `tls_upgrade` on the same socket, the server's certificate
  verified as `tls_connect` does; nothing is sent before TLS but EHLO
  and STARTTLS. A server that offers no STARTTLS is refused.
"""

from std.net import tls_connect, tls_upgrade, connect, Conn, TlsConn
from std.crypto import b64encode, encode_utf8, random_bytes, hexlify
from zulip import env_file

@clone
class Smtp:
    """An SMTP account.

    host: the server.
    port: 465 (TLS) or 587 (STARTTLS).
    user: the login.
    password: its password.
    sender: the From address.
    ca_file: a CA to trust besides the system's, "" none.
    """
    host: str
    port: int
    user: str
    password: str
    sender: str
    ca_file: str = ""

def load_smtp(env: str) -> Smtp throws IoError:
    """The account, from its env file.

    env: the file.
    returns: the account.
    throws IoError: the file cannot be read or lacks a value.
    """
    e = env_file(env)
    for k in ["SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASSWORD"]:
        if e.get(k).unwrap_or("") == "":
            raise IoError(f"{env}: {k}= is needed")
    port = e.get("SMTP_PORT").unwrap_or("").parse_int().unwrap_or(0)
    if port <= 0 or port > 65535:
        raise IoError(f"{env}: SMTP_PORT is a port")
    return Smtp(
        e.get("SMTP_HOST").unwrap_or(""),
        port,
        e.get("SMTP_USER").unwrap_or(""),
        e.get("SMTP_PASSWORD").unwrap_or(""),
        e.get("FROM").unwrap_or(e.get("SMTP_USER").unwrap_or("")),
        e.get("SMTP_CA_FILE").unwrap_or(""),
    )

DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

def mail_date(t: float) -> str:
    """A time as a mail's Date header writes it (RFC 5322), in UTC.

    t: seconds since the epoch.
    returns: `Fri, 18 Dec 2026 14:00:00 +0000`.
    """
    d = datetime_fromtimestamp(t, offset = Some(0))
    return f"{DAYS[d.weekday()]}, {d.day} {MONTHS[d.month - 1]} {d.year} {d.hour:02d}:{d.minute:02d}:{d.second:02d} +0000"

def header_word(s: str) -> str:
    """A header's text, encoded (RFC 2047) when it is not plain ASCII.

    s: the text.
    returns: it.
    """
    for b in encode_utf8(s):
        if int(b) > 126 or int(b) < 32:
            return "=?UTF-8?B?" + b64encode(encode_utf8(s)) + "?="
    return s

def plain_address(a: str) -> bool:
    """Whether an address may stand in a header and an SMTP command: no
    line break, no angle bracket, one `@`.

    a: the address.
    returns: true when it may.
    """
    if (
        a.contains("\r")
        or a.contains("\n")
        or a.contains("<")
        or a.contains(">")
        or a.contains(" ")
    ):
        return false
    return a.find("@") > 0

def message_text(sender: str, to: list[str], subject: str, body: str, now: float) -> str:
    """A mail as sent: the headers, then the body in base64 (UTF-8,
    lines of 76).

    sender: the From address.
    to: the recipients.
    subject: the subject.
    body: the text.
    now: the time.
    returns: the message, CRLF line ends.
    """
    b = b64encode(encode_utf8(body))
    var lines: list[str] = []
    var i = 0
    while i < b.byte_len():
        j = min(i + 76, b.byte_len())
        lines.append(b.byte_slice(i, j))
        i = j
    domain = sender.byte_slice(sender.find("@") + 1, sender.byte_len())
    head = [
        f"From: vigipat <{sender}>",
        f"To: {", ".join(to)}",
        f"Subject: {header_word(subject)}",
        f"Date: {mail_date(now)}",
        f"Message-ID: <{hexlify(random_bytes(12))}@{domain}>",
        "MIME-Version: 1.0",
        "Content-Type: text/plain; charset=utf-8",
        "Content-Transfer-Encoding: base64",
        "Auto-Submitted: auto-generated",
    ]
    return "\r\n".join(head) + "\r\n\r\n" + "\r\n".join(lines) + "\r\n"

class Replies:
    """An SMTP connection's unread text.

    buf: what was read and not consumed.
    text: the lines read so far of a reply that continues.
    """
    buf: str = ""
    text: str = ""

def next_reply(r: var Replies) -> Option[(int, str)] throws IoError:
    """The next whole reply in the text read, its lines joined.

    r: the unread text.
    returns: the code and the text, None when more must be read.
    throws IoError: the reply is malformed.
    """
    while true:
        nl = r.buf.find("\n")
        if nl < 0:
            if r.buf.byte_len() > 65536:
                raise IoError("smtp: reply line too long")
            return None
        line = r.buf.byte_slice(0, nl).trim_end()
        r.buf = r.buf.byte_slice(nl + 1, r.buf.byte_len())
        if line.byte_len() < 3:
            raise IoError(f"smtp: malformed reply '{line}'")
        code = line.byte_slice(0, 3).parse_int().unwrap_or(-1)
        if code < 0:
            raise IoError(f"smtp: malformed reply '{line}'")
        r.text += line.byte_slice(min(4, line.byte_len()), line.byte_len()) + " "
        # `250-` continues, `250 ` ends
        if line.byte_len() == 3 or line.byte(3) == uint8(32):
            text = r.text.trim()
            r.text = ""
            return Some((code, text))
    return None

def check_reply(line: str, want: int, code: int, text: str) -> str throws IoError:
    """A reply's text, when its code is the one expected.

    line: the command it answers ("" for the greeting).
    want: the code expected (its first digit is what counts).
    code: the reply's code.
    text: the reply's text.
    returns: the text.
    throws IoError: another code; a login is not shown.
    """
    if code / 100 != want / 100:
        shown = "AUTH ..." if line.starts_with("AUTH") or want == 235 or want == 334 else line
        raise IoError(f"smtp: '{shown}': {code} {text}")
    return text

async def command(c: TlsConn, r: var Replies, line: str, want: int) -> str throws IoError:
    """Send a command over TLS and check its reply's code.

    c: the connection.
    r: the unread text.
    line: the command, without its CRLF ("" to read the greeting).
    want: the code expected (its first digit is what counts).
    returns: the reply's text.
    throws IoError: another reply, or the connection ended.
    """
    if line != "":
        await c.write(line + "\r\n")
    while true:
        match next_reply(r):
            case Some(rep):
                code, text = rep
                return check_reply(line, want, code, text)
            case None:
                pass
        chunk = await c.read(4096)
        if chunk == "":
            raise IoError("smtp: the server closed the connection")
        r.buf += chunk
    return ""

async def command_clear(c: Conn, r: var Replies, line: str, want: int) -> str throws IoError:
    """`command` in clear, before STARTTLS.

    c: the connection.
    r: the unread text.
    line: the command, without its CRLF ("" to read the greeting).
    want: the code expected.
    returns: the reply's text.
    throws IoError: another reply, or the connection ended.
    """
    if line != "":
        await c.write(line + "\r\n")
    while true:
        match next_reply(r):
            case Some(rep):
                code, text = rep
                return check_reply(line, want, code, text)
            case None:
                pass
        chunk = await c.read(4096)
        if chunk == "":
            raise IoError("smtp: the server closed the connection")
        r.buf += chunk
    return ""

def auth_offers(ehlo: str, mech: str) -> bool:
    """Whether an EHLO reply offers an AUTH mechanism.

    ehlo: the reply's text, its lines joined by spaces.
    mech: `PLAIN`, `LOGIN`.
    returns: true when it does.
    """
    words = [w.upper() for w in ehlo.replace("=", " ").split(" ") if w != ""]
    var in_auth = false
    for w in words:
        if w == "AUTH":
            in_auth = true
        elif in_auth and w == mech:
            return true
    return false

async def session(c: var TlsConn, s: Smtp, to: list[str], message: str) throws IoError:
    """The SMTP exchange over TLS, from the EHLO on: AUTH PLAIN or, when
    the server offers no PLAIN, AUTH LOGIN; the envelope, the message,
    QUIT.

    c: the connection, its greeting read.
    s: the account.
    to: the recipients.
    message: the message, CRLF line ends.
    throws IoError: the server refused or the connection failed.
    """
    var r = Replies()
    ehlo = await command(c, r, "EHLO vigipat", 250)
    if auth_offers(ehlo, "PLAIN"):
        var cred: list[uint8] = [uint8(0)]
        cred.extend(encode_utf8(s.user))
        cred.append(uint8(0))
        cred.extend(encode_utf8(s.password))
        await command(c, r, "AUTH PLAIN " + b64encode(cred), 235)
    else:
        # Microsoft 365 offers LOGIN only
        await command(c, r, "AUTH LOGIN", 334)
        await command(c, r, b64encode(encode_utf8(s.user)), 334)
        await command(c, r, b64encode(encode_utf8(s.password)), 235)
    await command(c, r, f"MAIL FROM:<{s.sender}>", 250)
    for a in to:
        await command(c, r, f"RCPT TO:<{a}>", 250)
    await command(c, r, "DATA", 354)
    # base64 lines never start with a dot: no dot-stuffing needed
    await c.write(message + ".\r\n")
    await command(c, r, "", 250)
    try:
        await command(c, r, "QUIT", 221)
    except IoError:
        pass
    c.close()

async def smtps_send(s: Smtp, to: list[str], message: str) throws IoError:
    """Send a mail over SMTPS (TLS from the start).

    s: the account.
    to: the recipients.
    message: the message, CRLF line ends.
    throws IoError: the server refused or the connection failed.
    """
    var c = await tls_connect(s.host, s.port, s.ca_file)
    c.set_timeout(60.0)
    var r = Replies()
    await command(c, r, "", 220)
    await session(c, s, to, message)

def ehlo_offers(ehlo: str, keyword: str) -> bool:
    """Whether an EHLO reply names an extension.

    ehlo: the reply's text, its lines joined by spaces.
    keyword: `STARTTLS`.
    returns: true when it does.
    """
    for w in ehlo.split(" "):
        if w.upper() == keyword:
            return true
    return false

async def starttls_send(s: Smtp, to: list[str], message: str) throws IoError:
    """Send a mail over SMTP with STARTTLS: the greeting, EHLO and
    STARTTLS in clear, then the session over TLS on the same socket.

    s: the account.
    to: the recipients.
    message: the message, CRLF line ends.
    throws IoError: the server offers no STARTTLS, refused, or the
        connection failed.
    """
    var c = await connect(s.host, s.port)
    # the clear-text start too: without a limit a server that never
    # answers would hold the waiter for ever (pat gap 17, closed by
    # Conn.set_timeout); `tls_upgrade` keeps the limit
    c.set_timeout(60.0)
    var r = Replies()
    await command_clear(c, r, "", 220)
    ehlo = await command_clear(c, r, "EHLO vigipat", 250)
    if not ehlo_offers(ehlo, "STARTTLS"):
        raise IoError(f"smtp {s.host}:{s.port}: the server offers no STARTTLS")
    await command_clear(c, r, "STARTTLS", 220)
    # text sent before the handshake would be read as if it came over TLS
    if r.buf != "":
        raise IoError(f"smtp {s.host}:{s.port}: text after the STARTTLS reply")
    var t = await tls_upgrade(move c, s.host, s.ca_file)
    t.set_timeout(60.0)
    await session(t, s, to, message)

async def send_mail(s: Smtp, to: list[str], subject: str, body: str, now: float) throws IoError:
    """Send a mail: SMTPS on port 465, STARTTLS otherwise.

    s: the account.
    to: the recipients.
    subject: the subject.
    body: the text.
    now: the time.
    throws IoError: an address is malformed, or the sending failed.
    """
    if not plain_address(s.sender):
        raise IoError(f"smtp: bad sender address '{s.sender}'")
    for a in to:
        if not plain_address(a):
            raise IoError(f"smtp: bad recipient address '{a}'")
    m = message_text(s.sender, to, subject, body, now)
    if s.port == 465:
        await smtps_send(s, to, m)
    else:
        await starttls_send(s, to, m)
