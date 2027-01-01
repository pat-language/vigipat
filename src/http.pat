"""HTTP/1.1 for the server: a request reader with caps on the head, the
headers and the body, a response writer, and the URL and form helpers.
Taken from kemenn's `http.pat` (itself derived from patapi's), reading
bytes so that a character cut between two reads stays whole.

The server reads plain HTTP on the loopback or TLS itself
(`tls_listen`), from a `Stream`. The reader takes Content-Length
bodies only (a chunked body is refused with 411): the agents send
their profiles so.
"""

from conn import Stream, stream_read
from std.crypto import decode_utf8, decode_utf8_lossy, encode_utf8

class Caps:
    """How much a request may hold.

    head: the most bytes of the request line and headers (else 431).
    headers: the most header lines (else 431).
    body: the most bytes of the body (else 413).
    """
    head: int = 16384
    headers: int = 64
    body: int = 1048576

class HttpError:
    """A request that cannot be served: the server answers it with its
    status, then closes the connection.

    status: 400, 411, 413, 431 or 505.
    detail: what is wrong.
    """
    status: int
    detail: str

    @trait(Error)
    def message(self) -> str:
        """The error message.

        returns: the status and the detail.
        """
        return f"{self.status} {self.detail}"

@clone
class Request:
    """An HTTP request.

    method: the method (GET, ...), upper-case.
    path: the path, still percent-encoded, without the query string.
    query: the query string (without the '?'), still encoded.
    headers: the headers, names lower-cased (repeated ones joined with
        ", ").
    body: the body, UTF-8.
    version: "HTTP/1.1" or "HTTP/1.0".
    """
    method: str
    path: str
    query: str = ""
    headers: dict[str, str] = {}
    body: str = ""
    version: str = "HTTP/1.1"

    def header(self, name: str) -> str:
        """A header's value ("" when absent).

        name: the name, lower-case.
        returns: the value.
        """
        return self.headers.get(name).unwrap_or("")

    def has_header(self, name: str) -> bool:
        """Whether a header is present.

        name: the name, lower-case.
        returns: true when it is.
        """
        return name in self.headers

    def query_params(self) -> dict[str, str]:
        """The query string's parameters, decoded (the first of repeated
        names).

        returns: them.
        """
        return parse_form(self.query)

    def form(self) -> dict[str, str]:
        """The body as an `application/x-www-form-urlencoded` form.

        returns: its fields.
        """
        return parse_form(self.body)

    def cookie(self, name: str) -> str:
        """A cookie's value ("" when absent).

        name: the cookie.
        returns: the value.
        """
        for part in self.header("cookie").split(";"):
            p = part.trim()
            eq = p.find("=")
            if eq > 0 and p.byte_slice(0, eq) == name:
                return p.byte_slice(eq + 1, p.byte_len())
        return ""

    def keep_alive(self) -> bool:
        """Whether the connection stays open after the response (HTTP/1.1
        unless `Connection: close`; HTTP/1.0 only with `keep-alive`).

        returns: it.
        """
        c = self.header("connection").lower()
        if self.version == "HTTP/1.0":
            return c == "keep-alive"
        return c != "close"

@clone
class Response:
    """An HTTP response.

    status: the status code.
    body: the body.
    content_type: the Content-Type ("" for none).
    headers: further headers, names as written.
    body_bytes: a binary body, sent after `body` (a release's binary).
    """
    status: int = 200
    body: str = ""
    content_type: str = "application/json"
    headers: dict[str, str] = {}
    body_bytes: list[uint8] = []

def status_text(status: int) -> str:
    """A status code's reason phrase.

    status: the code.
    returns: the phrase.
    """
    match status:
        case 200:
            return "OK"
        case 201:
            return "Created"
        case 202:
            return "Accepted"
        case 204:
            return "No Content"
        case 302:
            return "Found"
        case 303:
            return "See Other"
        case 400:
            return "Bad Request"
        case 401:
            return "Unauthorized"
        case 403:
            return "Forbidden"
        case 404:
            return "Not Found"
        case 405:
            return "Method Not Allowed"
        case 409:
            return "Conflict"
        case 411:
            return "Length Required"
        case 413:
            return "Content Too Large"
        case 415:
            return "Unsupported Media Type"
        case 429:
            return "Too Many Requests"
        case 431:
            return "Request Header Fields Too Large"
        case 500:
            return "Internal Server Error"
        case 503:
            return "Service Unavailable"
        case 505:
            return "HTTP Version Not Supported"
        case _:
            return "Status"

class Reader:
    """A connection's unread bytes.

    buf: what was read and not consumed yet.
    """
    buf: list[uint8] = []

async def fill(conn: Stream, r: var Reader) -> bool throws IoError:
    """Read more bytes.

    conn: the connection.
    r: the buffer.
    returns: false at the end of the stream.
    throws IoError: the read failed.
    """
    chunk = await stream_read(conn, 65536)
    if len(chunk) == 0:
        return false
    r.buf.extend(chunk)
    return true

def head_end(b: list[uint8]) -> int:
    """Where the blank line ending a request's head starts.

    b: the bytes.
    returns: the offset of `\\r\\n\\r\\n`, -1 when absent.
    """
    var i = 0
    n = len(b)
    while i + 3 < n:
        if b[i] == 13 and b[i + 1] == 10 and b[i + 2] == 13 and b[i + 3] == 10:
            return i
        i += 1
    return -1

def is_digits(s: str) -> bool:
    """Whether a text is one or more ASCII digits.

    s: the text.
    returns: true when it is.
    """
    if s == "":
        return false
    for c in s:
        if c < '0' or c > '9':
            return false
    return true

def parse_head(head: str, caps: Caps) -> Request throws HttpError:
    """A request's line and headers.

    head: the head, without its blank line.
    caps: the caps.
    returns: the request, without its body.
    throws HttpError: a malformed head.
    """
    lines = head.split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) != 3 or parts[0] == "" or not parts[1].starts_with("/"):
        raise HttpError(400, "malformed request line")
    version = parts[2]
    if version != "HTTP/1.1" and version != "HTTP/1.0":
        raise HttpError(505, f"unsupported version {version}")
    if len(lines) - 1 > caps.headers:
        raise HttpError(431, f"more than {caps.headers} headers")
    var headers: dict[str, str] = {}
    for i in range(1, len(lines)):
        line = lines[i]
        colon = line.find(":")
        if colon <= 0:
            raise HttpError(400, "malformed header line")
        name = line.byte_slice(0, colon).lower()
        if name.trim() != name:
            raise HttpError(400, "whitespace in a header name")
        value = line.byte_slice(colon + 1, line.byte_len()).trim()
        match headers.get(name):
            case Some(old):
                headers[name] = old + ", " + value
            case None:
                headers[name] = value
    target = parts[1]
    var path = target
    var query = ""
    q = target.find("?")
    if q >= 0:
        path = target.byte_slice(0, q)
        query = target.byte_slice(q + 1, target.byte_len())
    return Request(parts[0], path, query, headers, "", version)

async def read_request(
    conn: Stream,
    r: var Reader,
    caps: Caps,
) -> Option[Request] throws IoError, HttpError:
    """The next request of a connection (none at a clean end).

    conn: the connection.
    r: its unread bytes.
    caps: the caps.
    returns: the request, or none when the client closed between
        requests.
    throws IoError: a read failed.
    throws HttpError: a malformed or too large request.
    """
    var end = -1
    while true:
        # a blank line before the request line is tolerated (RFC 9112)
        while len(r.buf) >= 2 and r.buf[0] == 13 and r.buf[1] == 10:
            r.buf = r.buf[2:]
        end = head_end(r.buf)
        if end >= 0:
            break
        if len(r.buf) > caps.head:
            raise HttpError(431, "the request head is too large")
        if not await fill(conn, r):
            if len(r.buf) == 0:
                return None
            raise HttpError(400, "unexpected end of the request")
    if end > caps.head:
        raise HttpError(431, "the request head is too large")
    head = decode_utf8_lossy(r.buf[0:end])
    r.buf = r.buf[end + 4:]
    var req = parse_head(head, caps)
    if req.header("transfer-encoding") != "":
        raise HttpError(411, "a body is sent with a Content-Length")
    cl = req.header("content-length")
    if cl != "":
        if not is_digits(cl) or len(cl) > 12:
            raise HttpError(400, "bad Content-Length")
        n = int(cl)
        if n > caps.body:
            raise HttpError(413, f"the body is larger than {caps.body} bytes")
        while len(r.buf) < n:
            if not await fill(conn, r):
                raise HttpError(400, "the body is shorter than its Content-Length")
        try:
            req.body = decode_utf8(r.buf[0:n])
        except ValueError:
            raise HttpError(400, "the body is not UTF-8")
        r.buf = r.buf[n:]
    return Some(req)

def header_safe(s: str) -> bool:
    """Whether a text may stand in a header's name or value: it holds no
    CR, LF or NUL.

    s: the text.
    returns: true when it may.
    """
    for b in encode_utf8(s):
        v = int(b)
        if v == 13 or v == 10 or v == 0:
            return false
    return true

def shown(s: str) -> str:
    """A text for the server's own log, its CR, LF and NUL spelled out.

    s: the text.
    returns: it.
    """
    return s.replace("\r", "\\r").replace("\n", "\\n").replace(str(char(0)), "\\0")

def response_text(res: Response, keep_alive: bool) -> str:
    """A response as sent: the status line, the headers, the body. A
    response whose header name or value holds CR, LF or NUL is sent as a
    500 instead, and the server logs it.

    res: the response.
    keep_alive: whether the connection stays open.
    returns: the text; `res.body_bytes` follow it on the wire.
    """
    var bad = "" if header_safe(res.content_type) else "Content-Type"
    for k, v in res.headers.items():
        if not header_safe(k) or not header_safe(v) or k == "" or k.contains(":"):
            bad = k
    if bad != "":
        eprint(
            f"vigipat server: a response header ({shown(bad)}) holds CR, LF or NUL: answered 500 instead",
        )
        return response_text(text_response("internal error", 500), false)
    var out = f"HTTP/1.1 {res.status} {status_text(res.status)}\r\n"
    no_body = res.status == 204
    if res.content_type != "" and not no_body:
        out += "Content-Type: " + res.content_type + "\r\n"
    if not no_body:
        out += f"Content-Length: {res.body.byte_len() + len(res.body_bytes)}\r\n"
    for k, v in res.headers.items():
        out += k + ": " + v + "\r\n"
    out += "Connection: " + ("keep-alive" if keep_alive else "close") + "\r\n\r\n"
    if no_body:
        return out
    return out + res.body

def hex_value(b: int) -> int:
    """A hex digit's value.

    b: the byte.
    returns: 0 to 15, -1 for another byte.
    """
    if b >= 48 and b <= 57:
        return b - 48
    if b >= 97 and b <= 102:
        return b - 87
    if b >= 65 and b <= 70:
        return b - 55
    return -1

def url_decode(s: str, plus_space: bool = false) -> str:
    """Decode a URL component's percent-escapes (the bytes they spell are
    UTF-8, invalid sequences become U+FFFD; a bad escape stays as
    written).

    s: the encoded text.
    plus_space: '+' means a space (a form's encoding).
    returns: the decoded text.
    """
    if s.find("%") < 0 and (not plus_space or s.find("+") < 0):
        return s
    var bs: list[uint8] = []
    n = s.byte_len()
    var i = 0
    while i < n:
        b = int(s.byte(i))
        if b == 37 and i + 2 < n:
            h = hex_value(int(s.byte(i + 1)))
            l = hex_value(int(s.byte(i + 2)))
            if h >= 0 and l >= 0:
                bs.append(uint8(h * 16 + l))
                i += 3
                continue
        if b == 43 and plus_space:
            bs.append(uint8(32))
        else:
            bs.append(uint8(b))
        i += 1
    return decode_utf8_lossy(bs)

def url_encode(s: str) -> str:
    """Encode a URL component (unreserved bytes kept, others %XX).

    s: the text.
    returns: the encoded text.
    """
    digits = "0123456789ABCDEF"
    var out = ""
    for b in encode_utf8(s):
        v = int(b)
        keep = (
            (v >= 97 and v <= 122)
            or (v >= 65 and v <= 90)
            or (v >= 48 and v <= 57)
            or v == 45
            or v == 95
            or v == 46
            or v == 126
        )
        if keep:
            out += str(char(v))
        else:
            out += "%" + str(digits[v / 16]) + str(digits[v % 16])
    return out

def parse_form(text: str) -> dict[str, str]:
    """A query string or a form body, decoded ("a=1&b=x%20y"): the first
    value of each name.

    text: the raw text.
    returns: the fields.
    """
    var out: dict[str, str] = {}
    if text == "":
        return out
    for pair in text.split("&"):
        if pair == "":
            continue
        eq = pair.find("=")
        var k = pair
        var v = ""
        if eq >= 0:
            k = pair.byte_slice(0, eq)
            v = pair.byte_slice(eq + 1, pair.byte_len())
        name = url_decode(k, true)
        if not (name in out):
            out[name] = url_decode(v, true)
    return out

def form_values(text: str, name: str) -> list[str]:
    """Every value of one name in a query string or a form body (a
    field repeated, as checkboxes of one name are).

    text: the raw text.
    name: the name.
    returns: the values, in order.
    """
    var out: list[str] = []
    for pair in text.split("&"):
        eq = pair.find("=")
        if eq < 0:
            continue
        if url_decode(pair.byte_slice(0, eq), true) == name:
            out.append(url_decode(pair.byte_slice(eq + 1, pair.byte_len()), true))
    return out

def form_encode(fields: list[(str, str)]) -> str:
    """Fields as a query string, in order.

    fields: the names and values.
    returns: the text.
    """
    return "&".join([url_encode(k) + "=" + url_encode(v) for k, v in fields])

def text_response(body: str, status: int = 200) -> Response:
    """A plain-text response.

    body: the text.
    status: the status code.
    returns: the response.
    """
    return Response(status, body, "text/plain; charset=utf-8", {})

def redirect(location: str, status: int = 303) -> Response:
    """A redirect.

    location: where to.
    status: 302 or 303.
    returns: the response.
    """
    var h: dict[str, str] = {}
    h["Location"] = location
    return Response(status, "", "", h)
