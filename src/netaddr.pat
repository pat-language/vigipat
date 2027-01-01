"""IP addresses: IPv4 and IPv6 read, written in their canonical form,
matched against CIDR blocks, and sorted into the kinds that are never
banned (loopback, private, link-local, CGNAT, multicast). The agents'
log rules and the server's bans share them (docs/logs.md)."""

def ipv4_num(a: str) -> int:
    """An IPv4 address as a number.

    a: the address, dotted (`192.0.2.7`).
    returns: it, -1 when it is not one.
    """
    parts = a.split(".")
    if len(parts) != 4:
        return -1
    var n = 0
    for p in parts:
        if p == "" or p.byte_len() > 3:
            return -1
        for c in p:
            if c < '0' or c > '9':
                return -1
        v = int(p)
        if v > 255:
            return -1
        n = n * 256 + v
    return n

def hex16(s: str) -> int:
    """A group of an IPv6 address.

    s: one to four hexadecimal digits.
    returns: its value, -1 when it is not one.
    """
    if s == "" or s.byte_len() > 4:
        return -1
    var n = 0
    for c in s:
        var d = -1
        if c >= '0' and c <= '9':
            d = int(c) - int('0')
        elif c >= 'a' and c <= 'f':
            d = int(c) - int('a') + 10
        elif c >= 'A' and c <= 'F':
            d = int(c) - int('A') + 10
        if d < 0:
            return -1
        n = n * 16 + d
    return n

def groups_of(part: str) -> Option[list[int]]:
    """The groups of one side of an IPv6 address's `::`, an IPv4 tail
    giving two.

    part: `2001:db8` or `ffff:192.0.2.7`, "" for none.
    returns: the groups, None when one is bad.
    """
    var out: list[int] = []
    if part == "":
        return Some(out)
    fields = part.split(":")
    for i, f in enumerate(fields):
        if i == len(fields) - 1 and f.contains("."):
            v = ipv4_num(f)
            if v < 0:
                return None
            out.append(v >> 16)
            out.append(v & 0xffff)
            continue
        g = hex16(f)
        if g < 0:
            return None
        out.append(g)
    return Some(out)

def ipv6_groups(a: str) -> Option[list[int]]:
    """The eight 16-bit groups of an IPv6 address.

    a: the address (`2001:db8::1`, `::ffff:192.0.2.7`, `fe80::1%eth0`).
    returns: the groups, None when it is not one.
    """
    var s = a
    pct = s.find("%")
    if pct >= 0:
        s = s.byte_slice(0, pct)
    if not s.contains(":"):
        return None
    dbl = s.find("::")
    if dbl >= 0:
        if s.find_from("::", dbl + 1) >= 0:
            return None
        match groups_of(s.byte_slice(0, dbl)):
            case Some(head):
                match groups_of(s.byte_slice(dbl + 2, s.byte_len())):
                    case Some(tail):
                        if len(head) + len(tail) > 7:
                            return None
                        var out = head.clone()
                        for _i in range(8 - len(head) - len(tail)):
                            out.append(0)
                        out.extend(tail)
                        return Some(out)
                    case None:
                        return None
            case None:
                return None
    match groups_of(s):
        case Some(g):
            if len(g) != 8:
                return None
            return Some(g)
        case None:
            return None
    return None

def ip_family(a: str) -> int:
    """An address's family.

    a: the address.
    returns: 4, 6, or 0 when it is not an address.
    """
    if ipv4_num(a) >= 0:
        return 4
    if ipv6_groups(a).is_some():
        return 6
    return 0

def v6_text(g: list[int]) -> str:
    """IPv6 groups in RFC 5952's text: lower case, the longest run of
    two or more zero groups (the first of equal ones) as `::`.

    g: the eight groups.
    returns: the text.
    """
    var best = -1
    var best_len = 0
    var i = 0
    while i < 8:
        if g[i] == 0:
            var j = i
            while j < 8 and g[j] == 0:
                j += 1
            if j - i > best_len and j - i >= 2:
                best = i
                best_len = j - i
            i = j
        else:
            i += 1
    var parts: list[str] = []
    var k = 0
    var out = ""
    while k < 8:
        if k == best:
            out += ":".join(parts) + "::"
            parts = []
            k += best_len
            continue
        parts.append(f"{g[k]:x}")
        k += 1
    out += ":".join(parts)
    return out

def canon_ip(a: str) -> str:
    """An address in its canonical text: IPv4 as given, IPv4-mapped IPv6
    as its IPv4 address, IPv6 as RFC 5952 writes it.

    a: the address.
    returns: the text, "" when it is not an address.
    """
    t = a.trim()
    if ipv4_num(t) >= 0:
        return t
    match ipv6_groups(t):
        case Some(g):
            if g[0] == 0 and g[1] == 0 and g[2] == 0 and g[3] == 0 and g[4] == 0 and g[5] == 0xffff:
                return f"{g[6] >> 8}.{g[6] & 255}.{g[7] >> 8}.{g[7] & 255}"
            return v6_text(g)
        case None:
            return ""
    return ""

def in_cidr(a: str, cidr: str) -> bool:
    """Whether an address is in a block.

    a: the address.
    cidr: the block (`10.200.0.0/24`, `2001:db8::/32`), or one address.
    returns: true when it is.
    """
    slash = cidr.find("/")
    var net = cidr.trim()
    var bits = -1
    if slash >= 0:
        net = cidr.byte_slice(0, slash).trim()
        bits = cidr.byte_slice(slash + 1, cidr.byte_len()).trim().parse_int().unwrap_or(-2)
        if bits < 0:
            return false
    x = ipv4_num(canon_ip(a))
    if x >= 0:
        n = ipv4_num(net)
        if n < 0:
            return false
        if bits < 0:
            bits = 32
        if bits > 32:
            return false
        if bits == 0:
            return true
        return (x >> (32 - bits)) == (n >> (32 - bits))
    match ipv6_groups(a):
        case Some(ga):
            match ipv6_groups(net):
                case Some(gn):
                    if bits < 0:
                        bits = 128
                    if bits > 128:
                        return false
                    var left = bits
                    for i in range(8):
                        if left <= 0:
                            return true
                        if left >= 16:
                            if ga[i] != gn[i]:
                                return false
                        else:
                            shift = 16 - left
                            if (ga[i] >> shift) != (gn[i] >> shift):
                                return false
                        left -= 16
                    return true
                case None:
                    return false
        case None:
            return false
    return false

def in_any(a: str, cidrs: list[str]) -> bool:
    """Whether an address is in one of several blocks.

    a: the address.
    cidrs: the blocks.
    returns: true when it is.
    """
    for c in cidrs:
        if in_cidr(a, c):
            return true
    return false

# the blocks whose addresses are never banned, by kind
SPECIAL_BLOCKS: list[(str, str)] = [
    ("0.0.0.0/8", "unspecified"),
    ("127.0.0.0/8", "loopback"),
    ("10.0.0.0/8", "private"),
    ("172.16.0.0/12", "private"),
    ("192.168.0.0/16", "private"),
    ("100.64.0.0/10", "CGNAT"),
    ("169.254.0.0/16", "link-local"),
    ("224.0.0.0/4", "multicast"),
    ("240.0.0.0/4", "reserved"),
    ("::/128", "unspecified"),
    ("::1/128", "loopback"),
    ("fc00::/7", "private"),
    ("fe80::/10", "link-local"),
    ("ff00::/8", "multicast"),
]

def special_kind(a: str) -> str:
    """The kind of an address that is never banned.

    a: the address.
    returns: `loopback`, `private`, `CGNAT`, `link-local`,
        `multicast`, `unspecified`, `reserved`, `not an address`; ""
        for a public address.
    """
    c = canon_ip(a)
    if c == "":
        return "not an address"
    for blk, kind in SPECIAL_BLOCKS:
        if in_cidr(c, blk):
            return kind
    return ""

def net_key(a: str) -> str:
    """The network an address is counted in for the logins seen: its
    /24 (IPv4) or /64 (IPv6).

    a: the address.
    returns: `192.0.2.0/24`, `2001:db8:1:2::/64`; "" when it is not an
        address.
    """
    c = canon_ip(a)
    n = ipv4_num(c)
    if n >= 0:
        return f"{n >> 24}.{(n >> 16) & 255}.{(n >> 8) & 255}.0/24"
    match ipv6_groups(c):
        case Some(g):
            return v6_text([g[0], g[1], g[2], g[3], 0, 0, 0, 0]) + "/64"
        case None:
            return ""
    return ""

def valid_cidr(c: str) -> bool:
    """Whether a text is an address or a block.

    c: the text.
    returns: true when it is.
    """
    slash = c.find("/")
    if slash < 0:
        return ip_family(c) != 0
    f = ip_family(c.byte_slice(0, slash))
    bits = c.byte_slice(slash + 1, c.byte_len()).parse_int().unwrap_or(-1)
    if f == 4:
        return bits >= 0 and bits <= 32
    if f == 6:
        return bits >= 0 and bits <= 128
    return false
