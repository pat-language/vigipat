"""The firewall part of the network probe: the nftables ruleset (or
iptables-save's) in summary: the chains with their hook, policy and
rule count, and the rules that accept traffic to given ports.

The agent's own bans are left out: they change with every ban, and the
profile would change with them. They are the nftables table `inet
vigipat`, and the chain `VIGIPAT` of a `raw` table with the rules that
jump to it; a raw table that held nothing else is left out as well
(bans.pat).
"""

from std.json import (
    Json,
    JsonNull,
    JsonBool,
    JsonStr,
    JsonInt,
    JsonArray,
    JsonObject,
    json_loads,
    json_dumps,
)
from text import lines_of, words, after, before
from jx import jopt
from ctx import Ctx

@clone
class Chain:
    """A chain.

    family: `ip`, `ip6`, `inet`, ... (iptables: `ip`).
    table: its table.
    name: its name.
    hook: the hook of a base chain (`input`, `forward`, `output`, ...),
        "" for a regular chain.
    policy: the base chain's policy (`accept`, `drop`), "" for a regular
        chain.
    rules: its number of rules.
    """
    family: str
    table: str
    name: str
    hook: str
    policy: str
    rules: int

    def to_json(self) -> Json:
        """The chain as JSON.

        returns: an object with family, table, name, hook, policy and
            rules.
        """
        return JsonObject(
            {
                "family": JsonStr(self.family),
                "table": JsonStr(self.table),
                "name": JsonStr(self.name),
                "hook": jopt(self.hook),
                "policy": jopt(self.policy),
                "rules": JsonInt(self.rules),
            },
        )

@clone
class PortAccept:
    """A rule that accepts traffic to destination ports.

    family: the table's family.
    table: the table.
    chain: the chain.
    proto: `tcp`, `udp`, ...
    ports: the ports as written (`22`, `80,443`, `6000-6010`).
    source: the source addresses it is limited to, "" for any.
    iface: the input interface it is limited to, "" for any.
    """
    family: str
    table: str
    chain: str
    proto: str
    ports: str
    source: str
    iface: str

    def to_json(self) -> Json:
        """The rule as JSON.

        returns: an object with family, table, chain, proto, ports,
            source and iface.
        """
        return JsonObject(
            {
                "family": JsonStr(self.family),
                "table": JsonStr(self.table),
                "chain": JsonStr(self.chain),
                "proto": JsonStr(self.proto),
                "ports": JsonStr(self.ports),
                "source": jopt(self.source),
                "iface": jopt(self.iface),
            },
        )

class Ruleset:
    """A firewall ruleset in summary.

    tables: the tables, as `family table`.
    chains: the chains.
    accepts: the rules accepting given destination ports.
    """
    tables: list[str]
    chains: list[Chain]
    accepts: list[PortAccept]

    def total_rules(self) -> int:
        """The number of rules over every chain.

        returns: the count.
        """
        var n = 0
        for c in self.chains:
            n += c.rules
        return n

def jstr(j: Json, key: str) -> str:
    """A member's text: a string as it is, any other value as JSON.

    j: the object.
    key: the member.
    returns: the text, "" when absent.
    """
    match j.get(key):
        case Some(v):
            match v.as_str():
                case Some(s):
                    return s
                case None:
                    return json_dumps(v)
        case None:
            return ""

def nft_value(v: Json) -> str:
    """The text of a match's right side: a number, a name, a set, a
    range or a prefix.

    v: the value.
    returns: `22`, `80,443`, `1000-2000`, `10.0.0.0/8`.
    """
    match v.as_int():
        case Some(n):
            return str(n)
        case None:
            pass
    match v.as_str():
        case Some(s):
            return s
        case None:
            pass
    match v.get("set"):
        case Some(items):
            return ",".join([nft_value(x) for x in items.as_list().unwrap_or([])])
        case None:
            pass
    match v.get("range"):
        case Some(r):
            xs = r.as_list().unwrap_or([])
            if len(xs) == 2:
                return nft_value(xs[0]) + "-" + nft_value(xs[1])
        case None:
            pass
    match v.get("prefix"):
        case Some(p):
            return jstr(p, "addr") + "/" + jstr(p, "len")
        case None:
            pass
    return json_dumps(v)

def nft_accept(rule: Json, family: str, table: str, chain: str) -> Option[PortAccept]:
    """The port accept a rule makes, if it ends in `accept` and matches
    a destination port.

    rule: the rule's object.
    family: its family.
    table: its table.
    chain: its chain.
    returns: the accept, None for any other rule.
    """
    var proto = ""
    var ports = ""
    var source = ""
    var iface = ""
    var accepts = false
    for e in rule.get("expr").and_then(lambda v: v.as_list()).unwrap_or([]):
        if e.get("accept").is_some():
            accepts = true
        match e.get("match"):
            case Some(m):
                left = m.get("left").unwrap_or(JsonNull)
                right = m.get("right").unwrap_or(JsonNull)
                match left.get("payload"):
                    case Some(p):
                        field = jstr(p, "field")
                        if field == "dport":
                            proto = jstr(p, "protocol")
                            ports = nft_value(right)
                        elif field == "saddr":
                            source = nft_value(right)
                    case None:
                        pass
                match left.get("meta"):
                    case Some(meta):
                        key = jstr(meta, "key")
                        if key == "iifname" or key == "iif":
                            iface = nft_value(right)
                        elif key == "l4proto" and proto == "":
                            proto = nft_value(right)
                    case None:
                        pass
            case None:
                pass
    if accepts and ports != "":
        return Some(PortAccept(family, table, chain, proto, ports, source, iface))
    return None

# the agent's bans: its nftables table, its iptables chain (bans.pat)
OWN_TABLE = "inet vigipat"
OWN_CHAIN = "VIGIPAT"

def is_own_jump(rule: Json) -> bool:
    """Whether an nftables rule only jumps to the agent's chain (an
    iptables-nft `-j VIGIPAT`, a counter beside it).

    rule: the rule's object.
    returns: true when its statements are a jump or goto to `VIGIPAT`
        and counters.
    """
    var jumps = false
    for e in rule.get("expr").and_then(lambda v: v.as_list()).unwrap_or([]):
        if e.get("counter").is_some():
            continue
        var target = ""
        match e.get("jump"):
            case Some(j):
                target = jstr(j, "target")
            case None:
                pass
        match e.get("goto"):
            case Some(g):
                target = jstr(g, "target")
            case None:
                pass
        if target != OWN_CHAIN:
            return false
        jumps = true
    return jumps

def drop_bare_tables(tables: var list[str], chains: var list[Chain], which: list[str]):
    """Leave out the tables that held the agent's chain and hold nothing
    else: no rule, base chains that accept.

    tables: the tables, as `family table`.
    chains: the chains.
    which: the tables the agent's chain was found in.
    """
    for t in which:
        var bare = true
        for c in chains:
            if (
                c.family + " " + c.table == t
                and (c.rules > 0 or (c.policy != "" and c.policy != "accept"))
            ):
                bare = false
        if not bare:
            continue
        tables = [x for x in tables if x != t]
        chains = [c.clone() for c in chains if c.family + " " + c.table != t]

def parse_nft_json(text: str) -> Ruleset throws ValueError:
    """Read `nft -j list ruleset`.

    text: the output.
    returns: the ruleset in summary, the agent's table `inet vigipat`
        (and an iptables-nft chain `VIGIPAT` with its jumps) left out.
    throws ValueError: the text is not JSON.
    """
    doc = json_loads(text)
    var tables: list[str] = []
    var chains: list[Chain] = []
    var accepts: list[PortAccept] = []
    var own_raw: list[str] = []
    for item in doc.get("nftables").and_then(lambda v: v.as_list()).unwrap_or([]):
        match item.get("table"):
            case Some(t):
                tn = jstr(t, "family") + " " + jstr(t, "name")
                if tn != OWN_TABLE:
                    tables.append(tn)
            case None:
                pass
        match item.get("chain"):
            case Some(c):
                if jstr(c, "family") + " " + jstr(c, "table") == OWN_TABLE:
                    pass
                elif jstr(c, "name") == OWN_CHAIN:
                    own_raw.append(jstr(c, "family") + " " + jstr(c, "table"))
                else:
                    chains.append(
                        Chain(
                            jstr(c, "family"),
                            jstr(c, "table"),
                            jstr(c, "name"),
                            jstr(c, "hook"),
                            jstr(c, "policy"),
                            0,
                        ),
                    )
            case None:
                pass
        match item.get("rule"):
            case Some(r):
                fam = jstr(r, "family")
                tab = jstr(r, "table")
                ch = jstr(r, "chain")
                if fam + " " + tab == OWN_TABLE or ch == OWN_CHAIN or is_own_jump(r):
                    continue
                for i in range(len(chains)):
                    if chains[i].family == fam and chains[i].table == tab and chains[i].name == ch:
                        chains[i].rules += 1
                match nft_accept(r, fam, tab, ch):
                    case Some(a):
                        accepts.append(a)
                    case None:
                        pass
            case None:
                pass
    drop_bare_tables(tables, chains, own_raw)
    return Ruleset(move tables, move chains, move accepts)

def parse_iptables_save(text: str, family: str) -> Ruleset:
    """Read `iptables-save` (or `ip6tables-save`): `*table`, `:CHAIN
    POLICY [p:b]`, `-A CHAIN ...` and `COMMIT` lines.

    text: the output.
    family: `ip` or `ip6`.
    returns: the ruleset in summary, the agent's chain `VIGIPAT` and its
        jumps left out; a built-in chain's hook is its name in lower
        case.
    """
    var tables: list[str] = []
    var chains: list[Chain] = []
    var accepts: list[PortAccept] = []
    var own_raw: list[str] = []
    var table = ""
    for line in lines_of(text):
        if line.trim() == "-A PREROUTING -j " + OWN_CHAIN:
            continue
        if line.starts_with("*"):
            table = line[1:].trim()
            tables.append(family + " " + table)
        elif line.starts_with(":"):
            w = words(line[1:])
            if len(w) >= 2 and w[0] == OWN_CHAIN:
                own_raw.append(family + " " + table)
            elif len(w) >= 2:
                builtin = w[1] != "-"
                chains.append(
                    Chain(
                        family,
                        table,
                        w[0],
                        w[0].lower() if builtin else "",
                        w[1].lower() if builtin else "",
                        0,
                    ),
                )
        elif line.starts_with("-A "):
            w = words(line)
            ch = w[1]
            if ch == OWN_CHAIN:
                continue
            for i in range(len(chains)):
                if chains[i].table == table and chains[i].name == ch:
                    chains[i].rules += 1
            var proto = ""
            var ports = ""
            var source = ""
            var iface = ""
            var target = ""
            var k = 2
            while k + 1 < len(w):
                opt = w[k]
                val = w[k + 1]
                if opt == "-p" or opt == "--protocol":
                    proto = val
                elif opt == "--dport" or opt == "--dports" or opt == "--destination-port":
                    ports = val.replace(":", "-")
                elif opt == "-s" or opt == "--source":
                    source = val
                elif opt == "-i" or opt == "--in-interface":
                    iface = val
                elif opt == "-j" or opt == "--jump":
                    target = val
                k += 1
            if target == "ACCEPT" and ports != "":
                accepts.append(PortAccept(family, table, ch, proto, ports, source, iface))
    drop_bare_tables(tables, chains, own_raw)
    return Ruleset(move tables, move chains, move accepts)

def has_accept(xs: list[PortAccept], a: PortAccept) -> bool:
    """Whether a list holds the same accept (family, table, chain,
    protocol, ports, source, interface).

    xs: the list.
    a: the accept.
    returns: true when one is equal.
    """
    for x in xs:
        if (
            x.family == a.family
            and x.table == a.table
            and x.chain == a.chain
            and x.proto == a.proto
            and x.ports == a.ports
            and x.source == a.source
            and x.iface == a.iface
        ):
            return true
    return false

def ruleset_json(source: str, rs: Ruleset) -> Json:
    """A readable ruleset as JSON.

    source: `nftables` or `iptables`.
    rs: the ruleset.
    returns: the firewall section.
    """
    var o: dict[str, Json] = {}
    o["source"] = JsonStr(source)
    o["readable"] = JsonBool(true)
    o["reason"] = JsonNull
    o["tables"] = JsonArray([JsonStr(t) for t in rs.tables])
    o["rule_count"] = JsonInt(rs.total_rules())
    o["chains"] = JsonArray([c.to_json() for c in rs.chains])
    o["port_accepts"] = JsonArray([a.to_json() for a in rs.accepts])
    return JsonObject(move o)

def collect_firewall(ctx: var Ctx) -> Json:
    """Collect the firewall: nftables, else iptables-save; "not
    readable" with the reasons when neither can be read.

    ctx: the collection's context.
    returns: the firewall section.
    """
    var reasons: list[str] = []
    if ctx.which("nft").is_some():
        match ctx.run("network", ["nft", "-j", "list", "ruleset"]):
            case Some(t):
                try:
                    var rs = parse_nft_json(t)
                    if t.contains("\"xt\"") and ctx.which("iptables-save").is_some():
                        # rules made by iptables-nft with extensions
                        # (multiport, comment) are opaque `xt` statements
                        # in nft's JSON: their ports come from
                        # iptables-save
                        for argv, fam in [(["iptables-save"], "ip"), (["ip6tables-save"], "ip6")]:
                            match ctx.run("network", argv, quiet_missing = true):
                                case Some(tx):
                                    for acc in parse_iptables_save(tx, fam).accepts:
                                        if not has_accept(rs.accepts, acc):
                                            rs.accepts.append(acc.clone())
                                case None:
                                    pass
                    return ruleset_json("nftables", rs)
                except ValueError as e:
                    ctx.fail("network", "nft -j list ruleset", e.message())
                    reasons.append("nft: " + e.message())
            case None:
                reasons.append("nft: " + ctx.errors[-1].reason)
    else:
        reasons.append("nft is not installed")
    if ctx.which("iptables-save").is_some():
        match ctx.run("network", ["iptables-save"]):
            case Some(t4):
                var rs = parse_iptables_save(t4, "ip")
                match ctx.run("network", ["ip6tables-save"], quiet_missing = true):
                    case Some(t6):
                        rs6 = parse_iptables_save(t6, "ip6")
                        rs.tables.extend(rs6.tables.clone())
                        rs.chains.extend(rs6.chains.clone())
                        rs.accepts.extend(rs6.accepts.clone())
                    case None:
                        pass
                return ruleset_json("iptables", rs)
            case None:
                reasons.append("iptables-save: " + ctx.errors[-1].reason)
    else:
        reasons.append("iptables-save is not installed")
    var o: dict[str, Json] = {}
    o["source"] = JsonNull
    o["readable"] = JsonBool(false)
    o["reason"] = JsonStr("; ".join(reasons))
    return JsonObject(move o)
