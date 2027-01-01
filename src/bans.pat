"""The bans: addresses judged brute-forcing or scanning, dropped by
every Linux agent for `ban_days` or `scan_ban_days` (docs/logs.md).
Each ban has its kind, `brute_force`, `scan` or `manual`; past
`max_bans`, the scanners' bans go first.

The server keeps `<data>/bans.json` and serves each agent its list
(`GET /api/v1/bans`). An agent applies it with nftables, in a table of
its own, `inet vigipat`, which it alone writes: two sets, `ban4` and
`ban6`, whose elements expire by themselves, and a chain on the
`prerouting` hook at priority -150, before Docker's DNAT, so the
published ports of containers are covered as well as the machine's
own. Each cycle makes the sets equal to the list with one `nft -f`
script, which applies whole or not at all. No other table is read or
written.

Where `nft` is not installed and iptables is, the agent drops the
addresses from a chain of its own, `VIGIPAT`, in the `raw` table of
iptables (IPv4) and ip6tables (IPv6), jumped to first from
`PREROUTING`. With ipset, the addresses are in its sets `vigipat4` and
`vigipat6`, their elements expiring by themselves, and the chain is
one rule that drops the set. Without, the chain is one `-s ADDR -j
DROP` rule per address, the scanners' bans left out; each cycle that
finds the chain different from the list rewrites it with one
`iptables-restore --noflush` script, and a ban ends when the server's
list drops it. No other chain is written but `PREROUTING`'s jump.
"""

from std.json import (
    Json,
    JsonNull,
    JsonInt,
    JsonFloat,
    JsonStr,
    JsonArray,
    JsonObject,
    JsonBool,
    json_loads,
    json_dumps,
)
from netaddr import canon_ip, ip_family, special_kind, in_any
from logs import jget_str, jget_float
from text import words
from std.crypto import sha256_hex, encode_utf8

# the nftables table the agent owns
NFT_TABLE = "inet vigipat"

@clone
class Ban:
    """A banned address.

    addr: the address (canonical).
    reason: why, in words.
    by: `rule brute_force`, or the user who banned it.
    first: when it was banned first.
    last: when it was last banned (the ban renewed).
    expires: when the ban ends.
    hosts: the machines it attacked.
    kind: `brute_force`, `scan` or `manual` (ban_kind); "" until
        known.
    """
    addr: str
    reason: str
    by: str
    first: float
    last: float
    expires: float
    hosts: list[str] = []
    kind: str = ""

# the kinds of ban, in the order they go when the list is full
BAN_KINDS = ["scan", "brute_force", "manual"]

def ban_kind(kind: str, by: str) -> str:
    """A ban's kind: its own, or for a ban kept before bans had one, the
    rule that made it (`by` = `rule brute_force`), else `manual`.

    kind: the kind kept, "" for none.
    by: who made the ban.
    returns: the kind.
    """
    if kind != "":
        return kind
    if by.starts_with("rule "):
        return by.byte_slice(5, by.byte_len())
    return "manual"

def kind_rank(kind: str) -> int:
    """The order a kind's bans go in when the list is full.

    kind: the kind.
    returns: 0 for `scan` (first to go), 1 for `brute_force`, 2 for
        `manual` and any other.
    """
    if kind == "scan":
        return 0
    if kind == "brute_force":
        return 1
    return 2

def ban_json(b: Ban) -> Json:
    """A ban as JSON.

    b: the ban.
    returns: the object.
    """
    return JsonObject(
        {
            "addr": JsonStr(b.addr),
            "reason": JsonStr(b.reason),
            "by": JsonStr(b.by),
            "first": JsonFloat(b.first),
            "last": JsonFloat(b.last),
            "expires": JsonFloat(b.expires),
            "hosts": JsonArray([JsonStr(h) for h in b.hosts]),
            "kind": JsonStr(ban_kind(b.kind, b.by)),
        },
    )

def ban_of_json(j: Json) -> Ban:
    """A ban from JSON.

    j: the object; one kept without its kind gets it from `by`
        (ban_kind).
    returns: the ban.
    """
    var hosts: list[str] = []
    for h in j.get("hosts").unwrap_or(JsonNull).as_list().unwrap_or([]):
        hosts.append(h.as_str().unwrap_or(""))
    by = jget_str(j, "by")
    return Ban(
        canon_ip(jget_str(j, "addr")),
        jget_str(j, "reason"),
        by,
        jget_float(j, "first", 0.0),
        jget_float(j, "last", 0.0),
        jget_float(j, "expires", 0.0),
        hosts,
        ban_kind(jget_str(j, "kind"), by),
    )

def bans_path(data: str) -> str:
    """The bans file.

    data: the data directory.
    returns: the path.
    """
    return data + "/bans.json"

def load_bans(data: str) -> list[Ban] throws IoError, ValueError:
    """The bans kept, expired ones included.

    data: the data directory.
    returns: them, none when the file does not exist.
    throws IoError: it cannot be read.
    throws ValueError: it is not JSON.
    """
    p = bans_path(data)
    var out: list[Ban] = []
    if not exists(p):
        return out
    j = json_loads(read_file(p)?)
    for b in j.get("bans").unwrap_or(JsonNull).as_list().unwrap_or([]):
        x = ban_of_json(b)
        if x.addr != "":
            out.append(x)
    return out

def save_bans(data: str, bans: list[Ban]) throws IoError:
    """Keep the bans, beside the old copy then renamed over it.

    data: the data directory.
    bans: them.
    throws IoError: the write failed.
    """
    p = bans_path(data)
    write_file(
        p + ".new",
        json_dumps(JsonObject({"bans": JsonArray([ban_json(b) for b in bans])}), indent = 1) + "\n",
    )?
    rename(p + ".new", p)?

def active_bans(bans: list[Ban], now: float) -> list[Ban]:
    """The bans in force.

    bans: the bans.
    now: the time.
    returns: those not expired, the latest to expire first.
    """
    var out: list[Ban] = []
    for b in bans:
        if b.expires > now:
            out.append(b.clone())
    return sorted(out, key = lambda b: -b.expires)

def put_ban(bans: var list[Ban], b: Ban, cap: int, now: float) -> bool:
    """Ban an address, or renew its ban (put_bans).

    bans: the bans.
    b: the new ban.
    cap: the most bans kept.
    now: the time.
    returns: true when the address was not banned already.
    """
    return put_bans(bans, [b.clone()], cap, now) == 1

def put_bans(bans: var list[Ban], news: list[Ban], cap: int, now: float) -> int:
    """Ban addresses, or renew their bans: the expiry moves later, never
    earlier; the reason, the author and the kind become the new ban's
    unless its kind goes sooner when the list is full (kind_rank): a
    brute force seen scanning stays a brute force, a ban made by hand
    stays one. Expired bans are dropped.
    Beyond `cap` bans, the scanners' go first, then the brute forces',
    then those made by hand; within a kind, those that expire first.

    bans: the bans.
    news: the new bans.
    cap: the most bans kept.
    now: the time.
    returns: how many addresses were not banned already.
    """
    var kept: list[Ban] = []
    var at: dict[str, int] = {}
    for x in bans:
        if x.expires <= now:
            continue
        at[x.addr] = len(kept)
        kept.append(x.clone())
    var fresh = 0
    for b in news:
        match at.get(b.addr):
            case Some(i):
                var y = kept[i].clone()
                y.last = b.last
                y.expires = max(y.expires, b.expires)
                if kind_rank(ban_kind(b.kind, b.by)) >= kind_rank(ban_kind(y.kind, y.by)):
                    y.reason = b.reason
                    y.by = b.by
                    y.kind = b.kind
                for h in b.hosts:
                    if not (h in y.hosts):
                        y.hosts.append(h)
                kept[i] = y
            case None:
                at[b.addr] = len(kept)
                kept.append(b.clone())
                fresh += 1
    if len(kept) > cap:
        kept = sorted(kept, key = lambda x: (-kind_rank(ban_kind(x.kind, x.by)), -x.expires))[:cap]
    bans = kept
    return fresh

def drop_ban(bans: var list[Ban], addr: str) -> bool:
    """Lift a ban.

    bans: the bans.
    addr: the address.
    returns: true when it was banned.
    """
    a = canon_ip(addr)
    var kept: list[Ban] = []
    var found = false
    for x in bans:
        if x.addr == a:
            found = true
        else:
            kept.append(x.clone())
    bans = kept
    return found

def bans_answer(
    enabled: bool,
    never: list[str],
    bans: list[Ban],
    now: float,
    have: str,
    extra: dict[str, Json] = {},
) -> Json:
    """The server's answer to `GET /api/v1/bans?have=V`.

    The list's version is the SHA-256 (16 hex digits) of the list
    without the time: whether the machine's bans are on, `never_ban`,
    each ban in force with its expiry and kind, and the extra members
    (the machine's jails, the addresses spared, the local bans lifted).
    A ban made, renewed, lifted or expired changes it, as a change of
    any of them.

    enabled: whether the machine's bans are on.
    never: the blocks never banned.
    bans: the bans in force (active_bans), none when they are off.
    now: the time.
    have: the version the agent applied last, "" for none (an agent
        before versions).
    extra: more members of the list: `jails`, `spare`, `unban`.
    returns: `{"same": true, "version", "now"}` when `have` is the
        version; else `{"enabled", "now", "never_ban", "bans": [{"addr",
        "expires", "kind"}], ..., "version"}`.
    """
    var arr: list[Json] = []
    for b in bans:
        arr.append(
            JsonObject(
                {"addr": JsonStr(b.addr), "expires": JsonFloat(b.expires), "kind": JsonStr(b.kind)},
            ),
        )
    var body = JsonObject(
        {
            "enabled": JsonBool(enabled),
            "never_ban": JsonArray([JsonStr(x) for x in never]),
            "bans": JsonArray(move arr),
        },
    )
    if len(extra) > 0:
        var all = body.as_dict().unwrap_or({})
        for k, v in extra.items():
            all[k] = v.clone()
        body = JsonObject(move all)
    version = sha256_hex(encode_utf8(json_dumps(body))).byte_slice(0, 16)
    if have != "" and have == version:
        return JsonObject(
            {"same": JsonBool(true), "version": JsonStr(version), "now": JsonFloat(now)},
        )
    var o = body.as_dict().unwrap_or({})
    o["now"] = JsonFloat(now)
    o["version"] = JsonStr(version)
    return JsonObject(move o)

def bans_doc(cached: Json, answer: Json) -> Json:
    """The list an agent applies, from the server's answer and the list
    it applied last.

    cached: the last full list (JsonNull for none).
    answer: the server's answer (bans_answer).
    returns: the answer when it is a full list; on `{"same": true}`, the
        cached list with the server's new `now` (the seconds left are
        counted from it); JsonNull when the answer is `same` and the
        cache is not that version.
    """
    if not answer.get("same").unwrap_or(JsonNull).as_bool().unwrap_or(false):
        return answer.clone()
    if (
        jget_str(cached, "version") == ""
        or jget_str(cached, "version") != jget_str(answer, "version")
    ):
        return JsonNull
    var o = cached.as_dict().unwrap_or({})
    o["now"] = JsonFloat(jget_float(answer, "now", 0.0))
    return JsonObject(move o)

# ---- the local bans lifted -------------------------------------------------------------------

@clone
class Unban:
    """An address whose local bans the agents lift: a jail banned it and
    the server does not, or a user lifted its ban by hand. Until it
    ends, the agents' jails spare it too.

    addr: the address.
    until: when it ends.
    why: why, in words.
    """
    addr: str
    until: float
    why: str

def unbans_path(data: str) -> str:
    """The local bans lifted.

    data: the data directory.
    returns: `<data>/unbans.json`.
    """
    return data + "/unbans.json"

def load_unbans(data: str, now: float) -> list[Unban] throws IoError, ValueError:
    """The local bans lifted, in force.

    data: the data directory.
    now: the time.
    returns: them, none when the file does not exist.
    throws IoError: it cannot be read.
    throws ValueError: it is not JSON.
    """
    p = unbans_path(data)
    var out: list[Unban] = []
    if not exists(p):
        return out
    for u in json_loads(read_file(p)?).get("unban").unwrap_or(JsonNull).as_list().unwrap_or([]):
        x = Unban(canon_ip(jget_str(u, "addr")), jget_float(u, "until", 0.0), jget_str(u, "why"))
        if x.addr != "" and x.until > now:
            out.append(x)
    return out

def save_unbans(data: str, xs: list[Unban]) throws IoError:
    """Keep the local bans lifted.

    data: the data directory.
    xs: them.
    throws IoError: the write failed.
    """
    p = unbans_path(data)
    var arr: list[Json] = []
    for x in xs:
        arr.append(
            JsonObject(
                {"addr": JsonStr(x.addr), "until": JsonFloat(x.until), "why": JsonStr(x.why)},
            ),
        )
    write_file(
        p + ".new",
        json_dumps(JsonObject({"unban": JsonArray(move arr)}), indent = 1) + "\n",
    )?
    rename(p + ".new", p)?

def put_unban(xs: var list[Unban], addr: str, until: float, why: str):
    """Lift an address's local bans until a time (a later one kept).

    xs: the local bans lifted.
    addr: the address; not an address, nothing is stored.
    until: until when.
    why: why.
    """
    a = canon_ip(addr)
    if a == "":
        return
    for i, x in enumerate(xs):
        if x.addr == a:
            if until > x.until:
                xs[i] = Unban(a, until, why)
            return
    xs.append(Unban(a, until, why))

def drop_unban(xs: var list[Unban], addr: str) -> bool:
    """Let the jails ban an address again (a user banned it by hand).

    xs: the local bans lifted.
    addr: the address.
    returns: true when it was lifted.
    """
    a = canon_ip(addr)
    var kept: list[Unban] = []
    var found = false
    for x in xs:
        if x.addr == a:
            found = true
        else:
            kept.append(x.clone())
    xs = kept
    return found

def unbans_json(xs: list[Unban]) -> Json:
    """The local bans lifted, as the bans' list carries them.

    xs: them.
    returns: `[{"addr", "until"}]`, sorted by address (the list's
        version does not depend on their order).
    """
    var arr: list[Json] = []
    for x in sorted(xs, key = lambda u: u.addr):
        arr.append(JsonObject({"addr": JsonStr(x.addr), "until": JsonFloat(x.until)}))
    return JsonArray(move arr)

# ---- the agent's side -----------------------------------------------------------------------

def local_exclusion(addr: str, mine: list[str], server: list[str], never: list[str]) -> str:
    """Why an agent does not apply a ban.

    addr: the address.
    mine: this machine's addresses.
    server: the server's addresses.
    never: the blocks never banned (the server's `never_ban`).
    returns: the reason, "" when it applies it.
    """
    k = special_kind(addr)
    if k != "":
        return k
    a = canon_ip(addr)
    for o in mine:
        if canon_ip(o) == a:
            return "this machine's address"
    for s in server:
        if canon_ip(s) == a:
            return "the server's address"
    if in_any(a, never):
        return "never_ban"
    return ""

@clone
class NftState:
    """What the agent's table holds now.

    ok: the table exists with its two sets and its chain's two rules.
    exists: the table exists at all.
    elems: the addresses in the sets, canonical.
    expires: each one's seconds left, by address (0 for none).
    """
    ok: bool = false
    exists: bool = false
    elems: list[str] = []
    expires: dict[str, int] = {}

def elem_of(e: Json) -> (str, int):
    """A set element of `nft -j`'s output.

    e: `"1.2.3.4"` or `{"elem": {"val": "1.2.3.4", "timeout": 259200, "expires": 259100}}`.
    returns: the address and its seconds left (0 when it has no timeout).
    """
    match e.as_str():
        case Some(s):
            return (canon_ip(s), 0)
        case None:
            pass
    inner = e.get("elem").unwrap_or(JsonNull)
    match inner.get("val"):
        case Some(v):
            return (
                canon_ip(v.as_str().unwrap_or("")),
                inner.get("expires").unwrap_or(JsonNull).as_int().unwrap_or(0),
            )
        case None:
            return ("", 0)
    return ("", 0)

def parse_nft_table(text: str) -> NftState:
    """The agent's table, from `nft -j list table inet vigipat`.

    text: the output ("" when the table does not exist).
    returns: its state.
    """
    var st = NftState()
    if text.trim() == "":
        return st
    var doc = JsonNull
    try:
        doc = json_loads(text)
    except ValueError:
        return st
    var sets = 0
    var chain = false
    var rules = 0
    for item in doc.get("nftables").unwrap_or(JsonNull).as_list().unwrap_or([]):
        match item.get("table"):
            case Some(_t):
                st.exists = true
            case None:
                pass
        match item.get("set"):
            case Some(s):
                name = jget_str(s, "name")
                if name == "ban4" or name == "ban6":
                    var timeout = false
                    for f in s.get("flags").unwrap_or(JsonNull).as_list().unwrap_or([]):
                        if f.as_str().unwrap_or("") == "timeout":
                            timeout = true
                    if s.get("flags").unwrap_or(JsonNull).as_str().unwrap_or("") == "timeout":
                        timeout = true
                    if timeout:
                        sets += 1
                    for e in s.get("elem").unwrap_or(JsonNull).as_list().unwrap_or([]):
                        a, left = elem_of(e)
                        if a != "" and not (a in st.elems):
                            st.elems.append(a)
                            st.expires[a] = left
            case None:
                pass
        match item.get("chain"):
            case Some(c):
                if jget_str(c, "name") == "prerouting" and jget_str(c, "hook") == "prerouting":
                    chain = true
            case None:
                pass
        match item.get("rule"):
            case Some(r):
                if jget_str(r, "chain") == "prerouting":
                    rules += 1
            case None:
                pass
    st.ok = st.exists and sets == 2 and chain and rules == 2
    return st

# the table, its sets and its chain, as `nft -f` creates them
NFT_TABLE_TEXT = "table inet vigipat {\n\tset ban4 {\n\t\ttype ipv4_addr\n\t\tflags timeout\n\t}\n\tset ban6 {\n\t\ttype ipv6_addr\n\t\tflags timeout\n\t}\n\tchain prerouting {\n\t\ttype filter hook prerouting priority -150; policy accept;\n\t\tip saddr @ban4 drop\n\t\tip6 saddr @ban6 drop\n\t}\n}\n"

def nft_script(want: list[(str, int)], have: NftState) -> str:
    """The `nft -f` script that makes the agent's sets equal to a list.

    want: the addresses to drop and the seconds left of each.
    have: the table as it is (parse_nft_table).
    returns: the script: the table made anew when it is missing or not
        whole, then the elements to add and to delete; "" when nothing
        is to change. An element that expires within 5 s is left to
        expire.
    """
    var out = ""
    var current: list[str] = []
    var held: set[str] = set()
    if not have.ok:
        if have.exists:
            out += "delete table inet vigipat\n"
        out += NFT_TABLE_TEXT
    else:
        current = have.elems.clone()
        held = set(current)
    var wanted: set[str] = set()
    for a, left in want:
        c = canon_ip(a)
        if c == "" or left < 1 or c in wanted:
            continue
        wanted.add(c)
        if c in held:
            continue
        sname = "ban4" if ip_family(c) == 4 else "ban6"
        out += f"add element inet vigipat {sname} {{ {c} timeout {left}s }}\n"
    for c in current:
        if c in wanted:
            continue
        left = have.expires.get(c).unwrap_or(0)
        if left > 0 and left <= 5:
            continue
        sname = "ban4" if ip_family(c) == 4 else "ban6"
        out += f"delete element inet vigipat {sname} {{ {c} }}\n"
    return out

def scan_addrs(doc: Json) -> set[str]:
    """The addresses the server's list bans as scanners (kind `scan`).

    doc: the server's answer to `GET /api/v1/bans`.
    returns: them, canonical.
    """
    var out: set[str] = set()
    for b in doc.get("bans").unwrap_or(JsonNull).as_list().unwrap_or([]):
        if jget_str(b, "kind") == "scan":
            out.add(canon_ip(jget_str(b, "addr")))
    return out

def without_scans(want: list[(str, int)], scans: set[str]) -> (list[(str, int)], int):
    """The bans an iptables chain of one rule per address applies: all
    but the scanners'.

    want: the addresses with their seconds left.
    scans: the scanners' addresses (scan_addrs).
    returns: the others, and the count of scanners left out.
    """
    var out: list[(str, int)] = []
    var n = 0
    for a, left in want:
        if a in scans:
            n += 1
        else:
            out.append((a, left))
    return (out, n)

def bans_wanted(
    doc: Json,
    now: float,
    mine: list[str],
    server: list[str],
) -> (list[(str, int)], int):
    """The bans an agent applies, from the server's answer to `GET
    /api/v1/bans`.

    doc: `{"enabled": true, "now": T, "never_ban": [...], "bans": [{"addr", "expires", "kind"}, ...]}`.
    now: the agent's time (the seconds left are counted from the
        server's `now`, so the clocks need not agree).
    mine: this machine's addresses.
    server: the server's addresses.
    returns: the addresses with their seconds left, and the count of
        those excluded here.
    """
    srv_now = jget_float(doc, "now", now)
    var never: list[str] = []
    for c in doc.get("never_ban").unwrap_or(JsonNull).as_list().unwrap_or([]):
        never.append(c.as_str().unwrap_or(""))
    var out: list[(str, int)] = []
    var skipped = 0
    for b in doc.get("bans").unwrap_or(JsonNull).as_list().unwrap_or([]):
        a = canon_ip(jget_str(b, "addr"))
        left = int(jget_float(b, "expires", 0.0) - srv_now)
        if a == "" or left < 1:
            continue
        if local_exclusion(a, mine, server, never) != "":
            skipped += 1
            continue
        out.append((a, left))
    return (out, skipped)

# ---- iptables, where nft is not installed -----------------------------------------------------

# the chain the agent owns in iptables' (and ip6tables') raw table
IPT_CHAIN = "VIGIPAT"

# the rule that sends every packet coming in through the agent's chain
IPT_JUMP = "-A PREROUTING -j VIGIPAT"

@clone
class IptState:
    """What the agent's chain holds now, in one family's raw table.

    chain: the chain `VIGIPAT` exists.
    jumps: the rules `-A PREROUTING -j VIGIPAT`.
    elems: the addresses it drops, canonical.
    sets: the ipset sets its rules `-m set --match-set NAME src -j
        DROP` drop.
    clean: every rule of the chain is `-s ADDR/32 -j DROP` (`/128` for
        IPv6), each address once, or a set's rule.
    """
    chain: bool = false
    jumps: int = 0
    elems: list[str] = []
    sets: list[str] = []
    clean: bool = true

def parse_ipt_raw(text: str) -> IptState:
    """The agent's chain, from `iptables-save` (or `ip6tables-save`):
    the `*raw` table's lines only.

    text: the output, every table ("" when there is none).
    returns: its state.
    """
    var st = IptState()
    var raw = false
    for line0 in text.split("\n"):
        line = line0.trim()
        if line.starts_with("*"):
            raw = line == "*raw"
            continue
        if not raw:
            continue
        if line.starts_with(":"):
            w = words(line[1:])
            if len(w) > 0 and w[0] == IPT_CHAIN:
                st.chain = true
        elif line == IPT_JUMP:
            st.jumps += 1
        elif line.starts_with("-A " + IPT_CHAIN + " "):
            w = words(line)
            if (
                len(w) == 9
                and w[2] == "-m"
                and w[3] == "set"
                and w[4] == "--match-set"
                and w[6] == "src"
                and w[7] == "-j"
                and w[8] == "DROP"
            ):
                if w[5] in st.sets:
                    st.clean = false
                else:
                    st.sets.append(w[5])
                continue
            var a = ""
            if len(w) == 6 and w[2] == "-s" and w[4] == "-j" and w[5] == "DROP":
                slash = w[3].find("/")
                if slash > 0:
                    c = canon_ip(w[3].byte_slice(0, slash))
                    bits = w[3].byte_slice(slash + 1, w[3].byte_len())
                    if c != "" and bits == ("32" if ip_family(c) == 4 else "128"):
                        a = c
            if a == "" or a in st.elems:
                st.clean = false
            else:
                st.elems.append(a)
    return st

def ipt_script(want: list[(str, int)], have: IptState, family: int) -> str:
    """The `iptables-restore --noflush` script (`ip6tables-restore` for
    IPv6) that makes the agent's chain drop a list's addresses.

    Under `--noflush` the chain's declaration `:VIGIPAT - [0:0]` creates
    it or empties it; the jump from `PREROUTING` is inserted first when
    it is missing. No other chain or table is written. The rules do
    not expire by themselves; a ban ends when the server's list no
    longer holds it.

    want: the addresses to drop and the seconds left of each.
    have: the chain as it is (parse_ipt_raw).
    family: 4 or 6: the addresses of the other family are left out.
    returns: the script; "" when the chain already drops exactly these
        addresses, its jump in place.
    """
    var wanted: list[str] = []
    var seen: set[str] = set()
    for a, left in want:
        c = canon_ip(a)
        if c == "" or left < 1 or c in seen or ip_family(c) != family:
            continue
        seen.add(c)
        wanted.append(c)
    var same = (
        have.chain
        and have.jumps > 0
        and have.clean
        and len(have.sets) == 0
        and len(wanted) == len(have.elems)
    )
    if same:
        held = set(have.elems)
        for c in wanted:
            if not (c in held):
                same = false
                break
    if same:
        return ""
    bits = "32" if family == 4 else "128"
    var out = "*raw\n:" + IPT_CHAIN + " - [0:0]\n"
    if have.jumps == 0:
        out += "-I PREROUTING -j " + IPT_CHAIN + "\n"
    for c in wanted:
        out += f"-A {IPT_CHAIN} -s {c}/{bits} -j DROP\n"
    return out + "COMMIT\n"

def ipt_remove_script(have: IptState) -> str:
    """The `iptables-restore --noflush` script that takes the agent's
    chain away: its jumps deleted, the chain emptied and deleted.

    have: the chain as it is (parse_ipt_raw).
    returns: the script, "" when there is no chain.
    """
    if not have.chain and have.jumps == 0:
        return ""
    var out = "*raw\n"
    for _i in range(have.jumps):
        out += "-D PREROUTING -j " + IPT_CHAIN + "\n"
    if have.chain:
        out += "-F " + IPT_CHAIN + "\n-X " + IPT_CHAIN + "\n"
    return out + "COMMIT\n"

def ipt_set_script(have: IptState, family: int) -> str:
    """The `iptables-restore --noflush` script that makes the agent's
    chain one rule dropping the ipset set of a family (`vigipat4`,
    `vigipat6`): `-A VIGIPAT -m set --match-set vigipat4 src -j DROP`.
    The jump from `PREROUTING` is inserted first when it is missing.

    have: the chain as it is (parse_ipt_raw).
    family: 4 or 6.
    returns: the script; "" when the chain is that rule already, its
        jump in place.
    """
    name = ipset_name(family)
    if (
        have.chain
        and have.jumps > 0
        and have.clean
        and len(have.elems) == 0
        and have.sets == [name]
    ):
        return ""
    var out = "*raw\n:" + IPT_CHAIN + " - [0:0]\n"
    if have.jumps == 0:
        out += "-I PREROUTING -j " + IPT_CHAIN + "\n"
    return out + f"-A {IPT_CHAIN} -m set --match-set {name} src -j DROP\nCOMMIT\n"

# ---- ipset, for iptables' bans in numbers ----------------------------------------------------

# the most elements of the agent's ipset sets
IPSET_MAXELEM = 65536

# the longest timeout ipset takes, in seconds; a longer ban is added
# again when its element expires
IPSET_MAX_TIMEOUT = 2147483

def ipset_name(family: int) -> str:
    """The agent's ipset set of a family.

    family: 4 or 6.
    returns: `vigipat4` or `vigipat6`.
    """
    return "vigipat4" if family == 4 else "vigipat6"

@clone
class IpsetState:
    """What the agent's ipset set of a family holds now.

    exists: the set exists.
    same_type: it is a `hash:ip` set of the family: its contents can be
        swapped with a set of the right form.
    ok: it has that form: `hash:ip`, the family, a timeout, room for
        `IPSET_MAXELEM` elements.
    elems: its addresses, canonical, with each one's seconds left (0 for
        none).
    """
    exists: bool = false
    same_type: bool = false
    ok: bool = false
    elems: dict[str, int] = {}

def parse_ipset_save(text: str, family: int) -> IpsetState:
    """The agent's set of a family, from `ipset save vigipat4` (`create`
    and `add` lines).

    text: the output ("" when the set does not exist).
    family: 4 or 6.
    returns: its state.
    """
    var st = IpsetState()
    name = ipset_name(family)
    for line in text.split("\n"):
        w = words(line)
        if len(w) >= 3 and w[0] == "create" and w[1] == name:
            st.exists = true
            var fam = ""
            var timeout = false
            var maxelem = 65536
            var k = 3
            while k < len(w):
                if w[k] == "family" and k + 1 < len(w):
                    fam = w[k + 1]
                elif w[k] == "timeout":
                    timeout = true
                elif w[k] == "maxelem" and k + 1 < len(w):
                    maxelem = w[k + 1].parse_int().unwrap_or(0)
                k += 1
            st.same_type = w[2] == "hash:ip" and fam == ("inet" if family == 4 else "inet6")
            st.ok = st.same_type and timeout and maxelem >= IPSET_MAXELEM
        elif len(w) >= 3 and w[0] == "add" and w[1] == name:
            a = canon_ip(w[2])
            if a == "":
                continue
            var left = 0
            if len(w) >= 5 and w[3] == "timeout":
                left = w[4].parse_int().unwrap_or(0)
            st.elems[a] = left
    return st

def ipset_create_line(name: str, family: int) -> str:
    """The `create` line of the agent's set.

    name: the set's name.
    family: 4 or 6.
    returns: the line.
    """
    fam = "inet" if family == 4 else "inet6"
    return f"create {name} hash:ip family {fam} timeout 0 maxelem {IPSET_MAXELEM}\n"

def ipset_script(want: list[(str, int)], have: IpsetState, family: int) -> str:
    """The `ipset -exist restore` script that makes the agent's set of a
    family hold a list's addresses, each with the time it has left.

    A missing set is created; in a set of the right form, the missing
    addresses are added, those whose ban was renewed (5 min or more
    beyond what the set has left) added again with their new time, and
    those gone deleted (one that expires within 5 s is left to expire).
    A `hash:ip` set of another form (no timeout, too small) is replaced
    in one step: a set `vigipat4-new` is filled, swapped with it
    (`swap`, atomic) and destroyed.

    want: the addresses to drop and the seconds left of each.
    have: the set as it is (parse_ipset_save); one of another type is
        left to the caller.
    family: 4 or 6: the addresses of the other family are left out.
    returns: the script; "" when nothing is to change.
    """
    name = ipset_name(family)
    var wanted: list[(str, int)] = []
    var seen: set[str] = set()
    for a, left0 in want:
        c = canon_ip(a)
        if c == "" or left0 < 1 or c in seen or ip_family(c) != family:
            continue
        seen.add(c)
        wanted.append((c, min(left0, IPSET_MAX_TIMEOUT)))
    if have.exists and not have.ok:
        tmp = name + "-new"
        var out = ipset_create_line(tmp, family) + f"flush {tmp}\n"
        for c, left in wanted:
            out += f"add {tmp} {c} timeout {left}\n"
        return out + f"swap {tmp} {name}\ndestroy {tmp}\n"
    var out = ""
    if not have.exists:
        out = ipset_create_line(name, family)
    for c, left in wanted:
        match have.elems.get(c):
            case Some(had):
                if had > 0 and left > had + 300:
                    out += f"add {name} {c} timeout {left}\n"
            case None:
                out += f"add {name} {c} timeout {left}\n"
    for c, had in have.elems.items():
        if c in seen or (had > 0 and had <= 5):
            continue
        out += f"del {name} {c}\n"
    return out
