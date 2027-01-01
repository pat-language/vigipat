"""A server's connection, plain or TLS: the HTTP reader and writer take
either. The plain one serves the loopback (tests, a local nginx); the
TLS one is what `tls_listen` accepts."""

from std.net import Conn, TlsConn

class Stream:
    """One connection.

    plain: the TCP connection, when it is plain.
    tls: the TLS connection, when it is TLS.
    peer: the client's address (`10.200.0.6`), "" when unknown: the
        dashboard answers only to the configured addresses.
    """
    plain: Option[Conn] = None
    tls: Option[TlsConn] = None
    peer: str = ""

async def stream_read(st: Stream, n: int) -> list[uint8] throws IoError:
    """Up to `n` bytes of a stream, [] at its end.

    st: the stream.
    n: the most to read.
    returns: the bytes.
    throws IoError: the read failed.
    """
    match st.tls:
        case Some(t):
            return await t.read_bytes(n)
        case None:
            pass
    match st.plain:
        case Some(c):
            return await c.read_bytes(n)
        case None:
            pass
    return []

async def stream_write(st: Stream, s: str) throws IoError:
    """Write all of a text to a stream.

    st: the stream.
    s: the text.
    throws IoError: the write failed.
    """
    match st.tls:
        case Some(t):
            await t.write(s)
            return
        case None:
            pass
    match st.plain:
        case Some(c):
            await c.write(s)
        case None:
            pass

def peer_host(addr: Result[(str, int), IoError]) -> str:
    """A client's address as the allowed list is written: an IPv4
    client of a dual-stack socket (`::ffff:10.200.0.6`) as IPv4.

    addr: the connection's peer address.
    returns: the host, "" when it is unknown.
    """
    match addr:
        case Ok(a):
            h, _port = a
            if h.starts_with("::ffff:") and h.contains("."):
                return h.byte_slice(7, h.byte_len())
            return h
        case Err(_e):
            return ""
    return ""

def plain_stream(c: own Conn) -> Stream:
    """A plain connection as a stream.

    c: the connection.
    returns: the stream.
    """
    peer = peer_host(c.peer_addr())
    return Stream(Some(move c), None, peer)

def tls_stream(c: own TlsConn) -> Stream:
    """A TLS connection as a stream.

    c: the connection.
    returns: the stream.
    """
    peer = peer_host(c.peer_addr())
    return Stream(None, Some(move c), peer)

async def stream_write_bytes(st: Stream, b: list[uint8]) throws IoError:
    """Write all of some bytes to a stream.

    st: the stream.
    b: the bytes.
    throws IoError: the write failed.
    """
    match st.tls:
        case Some(t):
            await t.write_bytes(b)
            return
        case None:
            pass
    match st.plain:
        case Some(c):
            await c.write_bytes(b)
        case None:
            pass
