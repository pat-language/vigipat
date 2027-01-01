"""The agent's log task: every `log_interval_seconds`, the new lines of
the sources through the rules (logread.pat), the batch sent to the
server, then the bans fetched and applied (docs/logs.md). Every
`jail_poll_seconds` in between, the new lines go through the local
jails (jails.pat), which ban an address on this machine at once; while
fail2ban runs, its bans are imported and its new decisions followed
(fail2ban.pat).

A batch is written to `<state>/logbatch.json` with the positions it
reaches before it is sent, and sent again, the same, until the server
acknowledges it: the positions advance then only. A restart neither
loses nor repeats events. An empty batch is sent every
`log_heartbeat_minutes`, so the server knows the reader is alive.

The local bans are kept in `<state>/localbans.json` and the server's
last list in `<state>/bansdoc.json`: after a restart or a reboot (which
empties the kernel's sets) both are applied again before the server
answers. Each local ban goes to the server once, as a `local_ban` event
of a batch.
"""

from std.json import Json, JsonNull, JsonInt, JsonFloat, JsonStr, JsonObject, json_loads, json_dumps
from logs import LogEvent, jget_float
from std.http import http_request
from std.process import run_process
from std.future import sleep
from logread import (
    Source,
    ReaderPos,
    ReadState,
    parse_source,
    default_sources,
    initial_pos,
    load_pos,
    save_pos,
    pos_json,
    pos_of_json,
    read_batch,
    batch_json,
    journal_path,
    jail_sources,
    read_jails,
)
from jails import (
    JailEngine,
    LocalBan,
    Exclusions,
    Hit,
    jails_of_doc,
    exclusions_of_doc,
    load_local,
    save_local,
    jails_state,
    MAX_BAN_EVENTS,
    LOCAL_MAX_SECONDS,
)
from fail2ban import (
    F2bLine,
    f2b_kind,
    f2b_fleet,
    parse_jail_list,
    parse_banned,
    parse_banip_with_time,
    parse_bantime,
)
from bans import (
    NFT_TABLE,
    parse_nft_table,
    nft_script,
    bans_wanted,
    bans_doc,
    scan_addrs,
    without_scans,
    IptState,
    parse_ipt_raw,
    ipt_script,
    ipt_set_script,
    ipt_remove_script,
    IpsetState,
    ipset_name,
    parse_ipset_save,
    ipset_script,
)
from probe.network import parse_ip_json, parse_ip_oneline
from netaddr import canon_ip, ip_family
from logs import jget_int, jget_str
from text import words
from version import VERSION

@clone
class LogConf:
    """The agent's log settings (agent.toml).

    enabled: `logs`: whether the logs are read.
    interval: `log_interval_seconds`: the time between two batches.
    heartbeat_minutes: `log_heartbeat_minutes`: the longest time
        between two batches sent, empty ones included.
    sources: `log_sources`: the sources read instead of the defaults
        (`journal`, `syslog:PATH`, `web:PATH`); empty: the defaults.
    jail_poll: `jail_poll_seconds`: the time between two reads for the
        local jails; 0: no local jails.
    """
    enabled: bool = true
    interval: float = 60.0
    heartbeat_minutes: float = 5.0
    sources: list[str] = []
    jail_poll: float = 2.0

@clone
class Endpoint:
    """Where the agent reports.

    server: the server's base URL.
    ca_file: the CA that signed its certificate, "" for the system's.
    token: the agent's token.
    state: the agent's directory.
    """
    server: str
    ca_file: str
    token: str
    state: str

def now_s() -> float:
    """The time now.

    returns: seconds since the epoch.
    """
    return float(time_ns()) / 1000000000.0

def is_bsd() -> bool:
    """Whether this machine runs FreeBSD (OPNsense included).

    returns: true when `freebsd-version` is there.
    """
    return exists("/bin/freebsd-version") or exists("/usr/bin/freebsd-version")

def sources_of(conf: LogConf) -> list[Source] throws ValueError:
    """The sources read.

    conf: the settings.
    returns: `log_sources`'s, or this machine's defaults.
    throws ValueError: a bad `log_sources` entry.
    """
    if len(conf.sources) > 0:
        return [parse_source(s) for s in conf.sources]
    return default_sources(is_bsd(), journal_path() != "")

# ---- the batch's exchange ------------------------------------------------------------------

def headers(ep: Endpoint) -> dict[str, str]:
    """The headers of the agent's requests.

    ep: the endpoint.
    returns: them.
    """
    var h: dict[str, str] = {}
    h["Authorization"] = "Bearer " + ep.token
    h["User-Agent"] = "vigipat-agent/" + VERSION
    return h

async def send_batch(ep: Endpoint, body: str) -> int throws IoError:
    """POST a batch.

    ep: the endpoint.
    body: the batch, JSON.
    returns: the server's status (200 acknowledged).
    throws IoError: the connection failed.
    """
    var h = headers(ep)
    h["Content-Type"] = "application/json"
    r = await http_request(
        "POST",
        ep.server + "/api/v1/events",
        headers = h,
        body = body,
        timeout = 60.0,
        ca_file = ep.ca_file,
    )
    if r.status != 200:
        eprint(f"vigipat agent: events: server answered {r.status}: {r.text().trim()[:200]}")
    return r.status

def pending_path(state: str) -> str:
    """The batch sent and not yet acknowledged.

    state: the agent's directory.
    returns: the path.
    """
    return state + "/logbatch.json"

def write_pending(state: str, body: Json, pos: ReaderPos) throws IoError:
    """Keep a batch and the positions it reaches, before it is sent.

    state: the agent's directory.
    body: the batch.
    pos: the positions after it.
    throws IoError: it cannot be written.
    """
    p = pending_path(state)
    write_file(
        p + ".new",
        json_dumps(JsonObject({"batch": body.clone(), "positions": pos_json(pos)})) + "\n",
    )?
    chmod(p + ".new", 0o600)?
    rename(p + ".new", p)?

def read_pending(state: str) -> Option[(Json, ReaderPos)]:
    """The batch waiting for its acknowledgement.

    state: the agent's directory.
    returns: the batch and its positions, None when there is none.
    """
    p = pending_path(state)
    if not exists(p):
        return None
    try:
        j = json_loads(read_file(p)?)
        return Some(
            (
                j.get("batch").unwrap_or(JsonNull),
                pos_of_json(j.get("positions").unwrap_or(JsonNull)),
            ),
        )
    except IoError:
        return None
    except ValueError:
        return None
    return None

def next_batch(
    sources: list[Source],
    pos: ReaderPos,
    now: float,
    heartbeat_minutes: float,
    bans: str,
    extra: list[LogEvent],
    jstate: Json,
) -> (Option[Json], ReaderPos):
    """The batch to send now, from the positions acknowledged.

    sources: the sources.
    pos: the positions.
    now: the time.
    heartbeat_minutes: the longest time without a batch.
    bans: the bans' state.
    extra: the local bans' events, after the lines' events.
    jstate: the jails' state (jails_state), JsonNull for none.
    returns: the batch (None when it would be empty and the heartbeat is
        not due) and the positions it reaches (they move with no batch
        too: lines no rule matched).
    """
    events0, after, st, more = read_batch(sources, pos, now, local_utc_offset(int(now)))
    var events = events0.clone()
    events.extend(extra.clone())
    if len(events) == 0 and not more and now - pos.last_sent < heartbeat_minutes * 60.0:
        return (None, after)
    return (Some(batch_json(pos.reader, pos.seq, now, events, st, bans, more, jstate)), after)

def acknowledged(state: str, after: ReaderPos, seq: int, now: float) throws IoError:
    """The server acknowledged a batch: its positions become the reader's.

    state: the agent's directory.
    after: the positions the batch reaches.
    seq: its number.
    now: the time.
    throws IoError: the state cannot be written.
    """
    var p = after.clone()
    p.seq = seq + 1
    p.last_sent = now
    save_pos(state, p)
    if exists(pending_path(state)):
        remove(pending_path(state))?

async def log_cycle(ep: Endpoint, conf: LogConf, bans: str) -> bool throws IoError, ValueError:
    """One batch, without local bans (log_cycle_jails).

    ep: the endpoint.
    conf: the settings.
    bans: the bans' state, for the batch.
    returns: true when the server acknowledged a batch (or none was due).
    throws IoError: the state cannot be written, or the connection failed.
    throws ValueError: a bad `log_sources` entry.
    """
    ok, _carried = await log_cycle_jails(ep, conf, bans, [], JsonNull)
    return ok

async def log_cycle_jails(
    ep: Endpoint,
    conf: LogConf,
    bans: str,
    extra: list[LogEvent],
    jstate: Json,
) -> (bool, bool) throws IoError, ValueError:
    """One batch: the one waiting sent again, else a new one read and
    sent, the local bans' events after its lines'.

    ep: the endpoint.
    conf: the settings.
    bans: the bans' state, for the batch.
    extra: the local bans' events not sent yet; they wait while a batch
        waits for its acknowledgement.
    jstate: the jails' state, JsonNull for none.
    returns: true when the server acknowledged a batch (or none was due);
        and whether `extra` went into a new batch, kept on disk until
        the server takes it.
    throws IoError: the state cannot be written, or the connection failed.
    throws ValueError: a bad `log_sources` entry.
    """
    sources = sources_of(conf)
    now = now_s()
    var pos = ReaderPos()
    match load_pos(ep.state):
        case Some(p):
            pos = p
        case None:
            # the first run starts at the end of every file
            save_pos(ep.state, initial_pos(sources, now))
            eprint(f"vigipat agent: logs: reading {len(sources)} sources from now on")
            return (true, false)
    var body = JsonNull
    var after = ReaderPos()
    var carried = false
    match read_pending(ep.state):
        case Some(x):
            b, a = x.clone()
            body = b
            after = a
        case None:
            nb, a2 = next_batch(sources, pos, now, conf.heartbeat_minutes, bans, extra, jstate)
            after = a2.clone()
            match nb:
                case Some(b2):
                    body = b2
                    write_pending(ep.state, body, after)
                    carried = len(extra) > 0
                case None:
                    # nothing to send: the lines read matched no rule
                    save_pos(ep.state, after)
                    return (true, false)
    seq = jget_int(body, "seq", pos.seq)
    var status = 0
    try:
        status = await send_batch(ep, json_dumps(body))
    except IoError as e:
        # the batch waits on disk; its local bans are in it
        eprint(f"vigipat agent: logs: {e.message()}")
        return (false, carried)
    if status == 200:
        acknowledged(ep.state, after, seq, now)
        return (true, carried)
    if status == 400 or status == 413:
        # a batch the server will never take: dropped, the reader goes on
        eprint(f"vigipat agent: events: batch {seq} refused for good: dropped")
        acknowledged(ep.state, after, seq, now)
    return (false, carried)

# ---- the bans ------------------------------------------------------------------------------

def tool_path(name: str) -> str:
    """Where a system tool is.

    name: `nft`, `iptables-save`, ...
    returns: its path, "" when it is not installed.
    """
    for d in ["/usr/sbin", "/sbin", "/usr/bin", "/bin", "/usr/local/sbin"]:
        if is_file(d + "/" + name):
            return d + "/" + name
    return ""

def nft_path() -> str:
    """Where nft is.

    returns: its path, "" when it is not installed.
    """
    return tool_path("nft")

@clone
class IptTools:
    """iptables' tools, for the bans where nft is not installed.

    save4: `iptables-save`'s path, "" when missing.
    restore4: `iptables-restore`'s.
    save6: `ip6tables-save`'s.
    restore6: `ip6tables-restore`'s.
    ipset: `ipset`'s: the bans go in its sets, the chain drops them.
    """
    save4: str = ""
    restore4: str = ""
    save6: str = ""
    restore6: str = ""
    ipset: str = ""

    def has4(self) -> bool:
        """Whether IPv4 bans can be applied.

        returns: true when iptables-save and iptables-restore are there.
        """
        return self.save4 != "" and self.restore4 != ""

    def has6(self) -> bool:
        """Whether IPv6 bans can be applied.

        returns: true when ip6tables-save and ip6tables-restore are there.
        """
        return self.save6 != "" and self.restore6 != ""

def ipt_tools() -> IptTools:
    """iptables' tools on this machine.

    returns: their paths.
    """
    return IptTools(
        tool_path("iptables-save"),
        tool_path("iptables-restore"),
        tool_path("ip6tables-save"),
        tool_path("ip6tables-restore"),
        tool_path("ipset"),
    )

def own_addresses() -> list[str]:
    """This machine's addresses.

    returns: them, canonical.
    """
    var out: list[str] = []
    # the fixed directories only: a root agent must not run a program
    # planted in a `PATH` directory (as new_ctx's search path)
    ip = tool_path("ip")
    if ip == "":
        return out
    match run_process([ip, "-j", "addr"], timeout = 30.0):
        case Ok(r):
            if r.status == 0:
                try:
                    for itf in parse_ip_json(r.out):
                        for a in itf.addrs:
                            out.append(canon_ip(a.address))
                except ValueError:
                    pass
        case Err(_):
            pass
    return out

def server_host(url: str) -> str:
    """The host of the server's URL.

    url: `https://vigipat-server.example.org:8443`.
    returns: `vigipat-server.example.org`.
    """
    var rest = url
    i = rest.find("://")
    if i >= 0:
        rest = rest.byte_slice(i + 3, rest.byte_len())
    slash = rest.find("/")
    if slash >= 0:
        rest = rest.byte_slice(0, slash)
    if rest.starts_with("["):
        e = rest.find("]")
        return rest.byte_slice(1, e) if e > 0 else rest
    colon = rest.find(":")
    if colon >= 0 and rest.find_from(":", colon + 1) < 0:
        rest = rest.byte_slice(0, colon)
    return rest

def resolve(host: str) -> list[str]:
    """A host name's addresses (pat gap 21: `getent ahosts`).

    host: the name, or an address.
    returns: the addresses, canonical; none when it does not resolve.
    """
    if ip_family(host) != 0:
        return [canon_ip(host)]
    var out: list[str] = []
    # pat gap 21: no name resolution in std.net; getent looked up in
    # the fixed directories only, as own_addresses's `ip`
    getent = tool_path("getent")
    if getent == "":
        return out
    match run_process([getent, "ahosts", host], timeout = 30.0):
        case Ok(r):
            if r.status == 0:
                for line in r.out.split("\n"):
                    w = words(line)
                    if len(w) > 0:
                        a = canon_ip(w[0])
                        if a != "" and not (a in out):
                            out.append(a)
        case Err(_):
            pass
    return out

async def get_bans(ep: Endpoint, have: str, restored: str = "") -> Json throws IoError, ValueError:
    """One `GET /api/v1/bans`.

    ep: the endpoint.
    have: the version of the list applied last, "" for none.
    restored: the id of the restore list applied last, "" for none.
    returns: the server's answer (bans_answer).
    throws IoError: the request failed.
    throws ValueError: the answer is not JSON.
    """
    var url = ep.server + "/api/v1/bans"
    var q: list[str] = []
    if have != "":
        q.append("have=" + have)
    if restored != "":
        q.append("restored=" + restored)
    if len(q) > 0:
        url += "?" + "&".join(q)
    r = await http_request("GET", url, headers = headers(ep), timeout = 60.0, ca_file = ep.ca_file)
    if r.status != 200:
        raise IoError(f"bans: server answered {r.status}")
    return json_loads(r.text())

async def fetch_bans(
    ep: Endpoint,
    cached: Json,
    restored: str = "",
) -> Json throws IoError, ValueError:
    """The server's bans for this machine: the list applied last when
    the server says it is unchanged (bans_doc), else the new one.

    ep: the endpoint.
    cached: the list applied last, JsonNull for none.
    restored: the id of the restore list applied last, "" for none.
    returns: `{"enabled", "now", "never_ban", "bans", "version"}`.
    throws IoError: the request failed.
    throws ValueError: the answer is not JSON.
    """
    doc = bans_doc(cached, await get_bans(ep, jget_str(cached, "version"), restored))
    if doc.is_null():
        return await get_bans(ep, "", restored)
    return doc

def run_nft(nft: str, script: str, state: str) -> str:
    """Run an `nft -f` script.

    nft: nft's path.
    script: the script.
    state: the agent's directory, where the script is written.
    returns: the failure in words, "" for none.
    """
    p = state + "/bans.nft"
    match write_file(p, script):
        case Ok(_):
            pass
        case Err(e):
            return e.message()
    match run_process([nft, "-f", p], timeout = 60.0):
        case Ok(r):
            if r.status != 0:
                return f"nft -f: exit {r.status}: {r.err.trim()[:200]}"
            return ""
        case Err(e2):
            return "nft: " + e2.message()
    return ""

def ipt_restore(restore: str, script: str, path: str) -> str:
    """Run an `iptables-restore --noflush` script.

    restore: iptables-restore's (or ip6tables-restore's) path.
    script: the script.
    path: where the script is written.
    returns: the failure in words, "" for none.
    """
    match write_file(path, script):
        case Ok(_):
            pass
        case Err(e):
            return e.message()
    match run_process([restore, "--noflush", path], timeout = 60.0):
        case Ok(r):
            if r.status != 0:
                return f"{restore} --noflush: exit {r.status}: {r.err.trim()[:200]}"
            return ""
        case Err(e2):
            return restore + ": " + e2.message()
    return ""

def ipt_saved(save: str) -> (IptState, str):
    """The agent's chain as iptables-save shows it.

    save: iptables-save's (or ip6tables-save's) path. Every table is
        saved, the raw one read: `-t raw` fails where the table does
        not exist yet.
    returns: the chain's state and the failure in words ("" for none).
    """
    match run_process([save], timeout = 60.0):
        case Ok(r):
            if r.status != 0:
                return (IptState(), f"{save}: exit {r.status}: {r.err.trim()[:200]}")
            return (parse_ipt_raw(r.out), "")
        case Err(e):
            return (IptState(), save + ": " + e.message())
    return (IptState(), "")

def ipset_names(ipset: str) -> (list[str], str):
    """The ipset sets that exist.

    ipset: ipset's path.
    returns: their names, and the failure in words ("" for none).
    """
    match run_process([ipset, "list", "-n"], timeout = 60.0):
        case Ok(r):
            if r.status != 0:
                return ([], f"ipset list -n: exit {r.status}: {r.err.trim()[:200]}")
            return ([x.trim() for x in r.out.split("\n") if x.trim() != ""], "")
        case Err(e):
            return ([], "ipset: " + e.message())
    return ([], "")

def ipset_saved(ipset: str, names: list[str], family: int) -> (IpsetState, str):
    """The agent's set of a family as `ipset save` shows it.

    ipset: ipset's path.
    names: the sets that exist (ipset_names).
    family: 4 or 6.
    returns: the set's state and the failure in words ("" for none).
    """
    name = ipset_name(family)
    if not (name in names):
        return (IpsetState(), "")
    match run_process([ipset, "save", name], timeout = 60.0):
        case Ok(r):
            if r.status != 0:
                return (IpsetState(), f"ipset save {name}: exit {r.status}: {r.err.trim()[:200]}")
            return (parse_ipset_save(r.out, family), "")
        case Err(e):
            return (IpsetState(), "ipset: " + e.message())
    return (IpsetState(), "")

def ipset_restore(ipset: str, script: str) -> str:
    """Run an `ipset -exist restore` script.

    ipset: ipset's path.
    script: the script, on its standard input.
    returns: the failure in words, "" for none.
    """
    match run_process([ipset, "-exist", "restore"], input = script, timeout = 120.0):
        case Ok(r):
            if r.status != 0:
                return f"ipset restore: exit {r.status}: {r.err.trim()[:200]}"
            return ""
        case Err(e):
            return "ipset: " + e.message()
    return ""

def ipset_family(
    ep: Endpoint,
    want: list[(str, int)],
    fam: int,
    save: str,
    restore: str,
    ipset: str,
    names: list[str],
) -> str:
    """One family's bans through ipset: the set made equal to the list,
    then the chain made the one rule that drops it.

    ep: the endpoint.
    want: the addresses with their seconds left.
    fam: 4 or 6.
    save: iptables-save's (or ip6tables-save's) path.
    restore: iptables-restore's (or ip6tables-restore's) path.
    ipset: ipset's path.
    names: the sets that exist.
    returns: the failure in words, "" for none.
    """
    have_set, err = ipset_saved(ipset, names, fam)
    if err != "":
        return err
    if have_set.exists and not have_set.same_type:
        return f"the ipset set {ipset_name(fam)} is not a hash:ip set of this family: remove it (ipset destroy {ipset_name(fam)})"
    script = ipset_script(want, have_set, fam)
    if script != "":
        err2 = ipset_restore(ipset, script)
        if err2 != "":
            return err2
    have, err3 = ipt_saved(save)
    if err3 != "":
        return err3
    chain = ipt_set_script(have, fam)
    if chain != "":
        return ipt_restore(restore, chain, f"{ep.state}/bans{fam}.ipt")
    return ""

def ipt_cycle(
    ep: Endpoint,
    doc: Json,
    enabled: bool,
    tools: IptTools,
    here: Here,
    local: list[(str, int)],
) -> str:
    """The bans with iptables: the chain `VIGIPAT` of the raw tables
    made equal to the server's list, or taken away when the bans are
    off. With ipset, the addresses go in its sets `vigipat4` and
    `vigipat6` and the chain is one rule per family that drops the set;
    without, the chain is one rule per address and the scanners' bans
    (kind `scan`, thousands) are left out.

    ep: the endpoint.
    doc: the server's answer to `GET /api/v1/bans`.
    enabled: whether this machine's bans are on.
    tools: iptables' tools (IPv4's are there).
    here: this machine's addresses and the server's.
    local: the local bans, with their seconds left (applied always,
        with ipset or without).
    returns: the bans' state (ipt_state), `off`, `error: ...`.
    """
    var fams: list[(int, str, str)] = [(4, tools.save4, tools.restore4)]
    if tools.has6():
        fams.append((6, tools.save6, tools.restore6))
    if not enabled:
        var names: list[str] = []
        if tools.ipset != "":
            names, _e = ipset_names(tools.ipset)
        for fam, save, restore in fams:
            have, err = ipt_saved(save)
            if err != "":
                return "error: " + err
            script = ipt_remove_script(have)
            if script != "":
                err2 = ipt_restore(restore, script, f"{ep.state}/bans{fam}.ipt")
                if err2 != "":
                    return "error: " + err2
            if ipset_name(fam) in names:
                err3 = ipset_restore(tools.ipset, f"destroy {ipset_name(fam)}\n")
                if err3 != "":
                    return "error: " + err3
        return "off"
    want0, skipped0 = bans_wanted(doc, now_s(), here.mine, here.server)
    var want = merge_bans(want0, local)
    var unsized = 0
    var names: list[str] = []
    var use_ipset = tools.ipset != ""
    var note = ""
    if use_ipset:
        ns, nerr = ipset_names(tools.ipset)
        if nerr != "":
            # ipset there, its kernel part not (a container): one rule per address
            use_ipset = false
            note = ", ipset failed: " + nerr[:120]
        names = ns
    if not use_ipset:
        # one rule per address: the scanners' thousands wait for ipset
        kept, left_out = without_scans(want0, scan_addrs(doc))
        want = merge_bans(kept, local)
        unsized = left_out
    var skipped = skipped0
    var n = 0
    for a, _left in want:
        if ip_family(a) == 6 and not tools.has6():
            # no ip6tables: an IPv6 ban is not applied here
            skipped += 1
        else:
            n += 1
    for fam, save, restore in fams:
        var fail = ""
        if use_ipset:
            fail = ipset_family(ep, want, fam, save, restore, tools.ipset, names)
        else:
            have, err = ipt_saved(save)
            fail = err
            if fail == "":
                script = ipt_script(want, have, fam)
                if script != "":
                    fail = ipt_restore(restore, script, f"{ep.state}/bans{fam}.ipt")
        if fail != "":
            if fam == 4:
                return "error: " + fail
            # IPv6 apart: a kernel without ip6tables' raw table (legacy
            # backend, module not loaded) keeps the IPv4 bans working
            for a, _left in want:
                if ip_family(a) == 6:
                    skipped += 1
                    n -= 1
            note += ", IPv6 not applied: " + fail[:120]
    return ipt_state(n, skipped, unsized, use_ipset) + note

def ipt_state(n: int, skipped: int, unsized: int, ipset: bool) -> str:
    """The bans' state with iptables.

    n: the bans applied.
    skipped: those excluded here.
    unsized: the scanners' bans not applied for want of ipset.
    ipset: whether the bans go through ipset.
    returns: `on (12) iptables`, `on (12, 3 excluded here, 2310 scan
        bans need ipset) iptables`, `on (2322) iptables+ipset`.
    """
    var parts = [str(n)]
    if skipped > 0:
        parts.append(f"{skipped} excluded here")
    if unsized > 0:
        parts.append(f"{unsized} scan bans need ipset")
    return "on (" + ", ".join(parts) + ") iptables" + ("+ipset" if ipset else "")

@clone
class Here:
    """The addresses the bans spare: this machine's and the server's,
    looked up once a batch.

    mine: this machine's addresses.
    server: the server's.
    """
    mine: list[str] = []
    server: list[str] = []

def merge_bans(a: list[(str, int)], b: list[(str, int)]) -> list[(str, int)]:
    """Two lists of bans as one: an address in both keeps its longer
    time.

    a: the addresses with their seconds left.
    b: others.
    returns: the union, `a`'s order first.
    """
    var at: dict[str, int] = {}
    var out: list[(str, int)] = []
    for x, left in a:
        at[x] = len(out)
        out.append((x, left))
    for x, left in b:
        match at.get(x):
            case Some(i):
                if left > out[i][1]:
                    out[i] = (x, left)
            case None:
                at[x] = len(out)
                out.append((x, left))
    return out

async def fetch_doc(ep: Endpoint, cached: Json, restored: str = "") -> (Json, str):
    """The server's bans for this machine (fetch_bans), or the list kept
    when the server cannot be reached.

    ep: the endpoint.
    cached: the list applied last, JsonNull for none.
    restored: the id of the restore list applied last, "" for none.
    returns: the list, and the failure in words ("" for none).
    """
    try:
        return (await fetch_bans(ep, cached, restored), "")
    except IoError as e:
        return (cached.clone(), e.message())
    except ValueError as e:
        return (cached.clone(), e.message())
    return (cached.clone(), "")

def bans_sync(ep: Endpoint, nft: str, doc: Json, here: Here, local: list[(str, int)]) -> str:
    """Make the table (or chain) equal to a list and the local bans:
    nftables' `inet vigipat`, else, where nft is not installed,
    iptables' chain `VIGIPAT` (ipt_cycle).

    ep: the endpoint.
    nft: nft's path, "" when it is not installed.
    doc: the list.
    here: this machine's addresses and the server's.
    local: the local bans with their seconds left, the excluded ones
        left out.
    returns: the bans' state: `on (N)` (nftables), `on (N) iptables`,
        `off`, `unsupported (no nft, no iptables)`, `error: ...`.
    """
    enabled = doc.get("enabled").unwrap_or(JsonNull).as_bool().unwrap_or(false)
    if nft == "":
        tools = ipt_tools()
        if not tools.has4():
            return "unsupported (no nft, no iptables)" if enabled else "off"
        return ipt_cycle(ep, doc, enabled, tools, here, local)
    var listed = ""
    match run_process([nft, "-j", "list", "table", "inet", "vigipat"], timeout = 60.0):
        case Ok(r):
            if r.status == 0:
                listed = r.out
        case Err(_):
            pass
    have = parse_nft_table(listed)
    if not enabled:
        if have.exists:
            err = run_nft(nft, "delete table inet vigipat\n", ep.state)
            if err != "":
                return "error: " + err
        return "off"
    want0, skipped = bans_wanted(doc, now_s(), here.mine, here.server)
    want = merge_bans(want0, local)
    script = nft_script(want, have)
    if script != "":
        err = run_nft(nft, script, ep.state)
        if err != "":
            return "error: " + err
    return f"on ({len(want)})" if skipped == 0 else f"on ({len(want)}, {skipped} excluded here)"

# ---- the list kept --------------------------------------------------------------------------

def doc_path(state: str) -> str:
    """The server's last list of bans, kept.

    state: the agent's directory.
    returns: `<state>/bansdoc.json`.
    """
    return state + "/bansdoc.json"

def save_doc(state: str, doc: Json, at: float) throws IoError:
    """Keep the server's list of bans: after a restart its bans, jails
    and exclusions apply before the server answers.

    state: the agent's directory.
    doc: the list.
    at: when the agent received it.
    throws IoError: it cannot be written.
    """
    makedirs(state)?
    p = doc_path(state)
    write_file(
        p + ".new",
        json_dumps(JsonObject({"doc": doc.clone(), "at": JsonFloat(at)})) + "\n",
    )?
    chmod(p + ".new", 0o600)?
    rename(p + ".new", p)?

def load_doc(state: str) -> (Json, float):
    """The server's list of bans kept.

    state: the agent's directory.
    returns: it and when the agent received it; JsonNull and 0.0 when
        there is none.
    """
    p = doc_path(state)
    if not exists(p):
        return (JsonNull, 0.0)
    try:
        j = json_loads(read_file(p)?)
        return (j.get("doc").unwrap_or(JsonNull), jget_float(j, "at", 0.0))
    except IoError:
        return (JsonNull, 0.0)
    except ValueError:
        return (JsonNull, 0.0)
    return (JsonNull, 0.0)

def aged(doc: Json, since: float) -> Json:
    """A list of bans received a while ago, its server's `now` moved on
    by that while: the seconds left of its bans and lifts are counted
    from then.

    doc: the list.
    since: the seconds since it was received.
    returns: it, JsonNull for none.
    """
    if doc.is_null():
        return JsonNull
    var o = doc.as_dict().unwrap_or({})
    o["now"] = JsonFloat(jget_float(doc, "now", 0.0) + max(since, 0.0))
    return JsonObject(move o)

def jails_on(conf: LogConf, doc: Json) -> bool:
    """Whether the local jails run: on Linux, with `jail_poll_seconds`
    above 0, where the server's list turns the bans on.

    conf: the settings.
    doc: the server's list, JsonNull before the first.
    returns: true when they do.
    """
    return (
        not is_bsd()
        and conf.jail_poll > 0.0
        and doc.get("enabled").unwrap_or(JsonNull).as_bool().unwrap_or(false)
    )

# ---- fail2ban --------------------------------------------------------------------------------

@clone
class F2b:
    """fail2ban on this machine.

    client: `fail2ban-client`'s path, "" when it is not installed.
    bantimes: each jail's `bantime`, in seconds, by jail.
    imported: its bans were imported since the agent started.
    tried: when the import was last tried (once a minute at most).
    """
    client: str = ""
    bantimes: dict[str, float] = {}
    imported: bool = false
    tried: float = 0.0

def f2b_presence(f: F2b) -> str:
    """Whether fail2ban runs: `fail2ban-client ping` answers `pong`.
    Its socket alone says nothing: the file outlives fail2ban's removal.

    f: fail2ban.
    returns: `running` (it answers), `stopped` (`fail2ban-client` is
        installed and does not answer) or `absent` (it is not
        installed).
    """
    if f.client == "" or not exists(f.client):
        return "absent"
    match run_process([f.client, "ping"], env = {"LC_ALL": "C"}, timeout = 5.0):
        case Ok(r):
            if r.status == 0 and r.out.contains("pong"):
                return "running"
        case Err(_):
            pass
    return "stopped"

def run_client(f: F2b, args: list[str]) -> (str, bool):
    """Run `fail2ban-client`.

    f: fail2ban.
    args: its arguments.
    returns: its output, and whether it succeeded.
    """
    var argv = [f.client]
    argv.extend(args.clone())
    match run_process(argv, env = {"LC_ALL": "C"}, timeout = 60.0):
        case Ok(r):
            return (r.out, r.status == 0)
        case Err(_):
            return ("", false)
    return ("", false)

def f2b_bantime(f: var F2b, jail: str) -> float:
    """A fail2ban jail's ban length, asked once.

    f: fail2ban, its lengths kept.
    jail: the jail.
    returns: the seconds; a day when fail2ban does not say, the longest
        local ban for a ban for ever.
    """
    match f.bantimes.get(jail):
        case Some(t):
            return t
        case None:
            pass
    out, ok = run_client(f, ["get", jail, "bantime"])
    var t = 86400.0
    if ok:
        b = parse_bantime(out)
        t = b if b > 0.0 else LOCAL_MAX_SECONDS
    f.bantimes[jail] = t
    return t

def f2b_import(eng: var JailEngine, f: var F2b, now: float, offset: int, ex: Exclusions) -> int:
    """Import fail2ban's bans in force: each jail's addresses with the
    time they have left (`get JAIL banip --with-time`), else the jail's
    whole `bantime` (`status JAIL`), as local bans `fail2ban:JAIL`,
    imported (silent on the server).

    eng: the jails, the bans added.
    f: fail2ban.
    now: the time.
    offset: the local clock's offset from UTC (fail2ban's times are local).
    ex: the exclusions.
    returns: the bans added (those already kept for as long, or
        excluded, are not).
    """
    # pat gap 22: no SQLite reader for fail2ban's database: its client asked
    out, ok = run_client(f, ["status"])
    if not ok:
        return 0
    var added = 0
    var listed = 0
    for jail in parse_jail_list(out):
        bt = f2b_bantime(f, jail)
        var bans: list[(str, float)] = []
        wt, ok2 = run_client(f, ["get", jail, "banip", "--with-time"])
        if ok2:
            bans = parse_banip_with_time(wt, offset)
        if len(bans) == 0:
            st, ok3 = run_client(f, ["status", jail])
            if ok3:
                for a in parse_banned(st):
                    bans.append((a, now + bt))
        for a, until in bans:
            listed += 1
            b = LocalBan(
                a,
                "fail2ban:" + jail,
                f2b_kind(jail),
                now,
                until,
                true,
                false,
                f2b_fleet(jail),
            )
            if eng.add_ban(b, now, ex):
                added += 1
    eng.f2b_imported = listed
    eng.f2b_at = now
    f.imported = true
    return added

def take_f2b(
    eng: var JailEngine,
    f: var F2b,
    lines: list[F2bLine],
    now: float,
    ex: Exclusions,
) -> int:
    """fail2ban's new decisions: a ban kept as an imported local ban for
    the jail's `bantime`. An `Unban` changes nothing: an imported ban
    ends at its own expiry, and fail2ban, stopped or removed, writes an
    `Unban` for every ban it held.

    eng: the jails.
    f: fail2ban.
    lines: its decisions, from its log.
    now: the time.
    ex: the exclusions.
    returns: the local bans added.
    """
    var n = 0
    for x in lines:
        jail = "fail2ban:" + x.jail
        if x.action == "ban":
            until = x.t + f2b_bantime(f, x.jail)
            if eng.add_ban(
                LocalBan(
                    x.addr,
                    jail,
                    f2b_kind(x.jail),
                    now,
                    until,
                    true,
                    false,
                    f2b_fleet(x.jail),
                ),
                now,
                ex,
            ):
                n += 1
    return n

def f2b_state(presence: str, eng: JailEngine) -> str:
    """fail2ban's state, as `vigipat events status` shows it.

    presence: f2b_presence's.
    eng: the jails.
    returns: `running, imported 1313` once the import is sent (`, N to
        send` while some are not), `running`, `stopped`, `absent`.
    """
    if presence != "running" or eng.f2b_at == 0.0:
        return presence
    var waiting = 0
    for _a, b in eng.bans.items():
        if b.imported and not b.reported:
            waiting += 1
    return f"running, imported {eng.f2b_imported}" + (f", {waiting} to send" if waiting > 0 else "")

# ---- the loop --------------------------------------------------------------------------------

def jail_round(
    eng: var JailEngine,
    f: var F2b,
    jpos: var ReaderPos,
    sources: list[Source],
    ex: Exclusions,
    now: float,
) -> int:
    """One read for the jails: fail2ban's bans imported the first time it
    runs, the new lines counted, fail2ban's new decisions taken.

    eng: the jails.
    f: fail2ban.
    jpos: the jails' positions.
    sources: the sources (jail_sources).
    ex: the exclusions.
    now: the time.
    returns: the local bans added or lifted.
    """
    offset = local_utc_offset(int(now))
    var n = 0
    if not f.imported and f.client != "" and now - f.tried >= 60.0 and f2b_presence(f) == "running":
        f.tried = now
        n += f2b_import(eng, f, now, offset, ex)
        if f.imported:
            eprint(f"vigipat agent: fail2ban: {eng.f2b_imported} bans in force, {n} imported")
        else:
            eprint(
                "vigipat agent: fail2ban: fail2ban-client status failed; tried again in a minute",
            )
    hits, f2bl, _errs = read_jails(sources, jpos, now, offset)
    for h in hits:
        for b in eng.feed(h, now, ex):
            n += 1
            eprint(f"vigipat agent: jail {b.jail}: banned {b.addr} for {int(b.until - b.at)} s")
    n += take_f2b(eng, f, f2bl, now, ex)
    return n

async def log_loop(ep: Endpoint, conf: LogConf):
    """The log task, for ever: the jails every `jail_poll_seconds`, the
    batch and the bans every `log_interval_seconds` (longer while the
    server does not acknowledge).

    ep: the endpoint.
    conf: the settings.
    """
    var sources: list[Source] = []
    try:
        sources = sources_of(conf)
    except ValueError as e:
        eprint(f"vigipat agent: logs: {e.message()}")
        return
    var bans = "off" if is_bsd() else "not yet applied"
    var cached, cached_at = load_doc(ep.state)
    var eng = load_local(ep.state, now_s())
    var f = F2b(tool_path("fail2ban-client"))
    var here = Here()
    var here_at = -1.0e18
    var jpos = ReaderPos()
    var jpos_set = false
    var next_at = 0.0
    var delay = conf.interval
    while true:
        now = now_s()
        if now - here_at >= conf.interval:
            here = Here(own_addresses(), resolve(server_host(ep.server)))
            here_at = now
        on = jails_on(conf, cached)
        if on:
            cur = aged(cached, now - cached_at)
            js = jails_of_doc(cur)
            if not eng.same_jails(js):
                eng.set_jails(js)
            ex = exclusions_of_doc(cur, here.mine, here.server, now)
            var changed = 0
            if not jpos_set:
                jpos = initial_pos(jail_sources(sources, f.client != ""), now)
                jpos_set = true
                # the bans kept, applied again (a reboot empties the sets)
                changed = len(eng.bans)
            changed += jail_round(eng, f, jpos, jail_sources(sources, f.client != ""), ex, now)
            if changed > 0:
                bans = bans_sync(ep, nft_path(), cur, here, eng.wanted(now, ex))
                try:
                    save_local(ep.state, eng)
                except IoError as e:
                    eprint(f"vigipat agent: jails: {e.message()}")
        if now >= next_at:
            var ok = false
            extra = eng.to_report(MAX_BAN_EVENTS) if on else []
            jstate = jails_state(eng, f2b_state(f2b_presence(f), eng), now) if on else JsonNull
            try:
                ok, carried = await log_cycle_jails(ep, conf, bans, extra, jstate)
                if carried:
                    eng.mark_reported(extra)
            except IoError as e:
                eprint(f"vigipat agent: logs: {e.message()}")
            except ValueError as e:
                eprint(f"vigipat agent: logs: {e.message()}")
                return
            if is_bsd():
                bans = "off"
            else:
                doc, err = await fetch_doc(ep, cached, eng.restore_id)
                now2 = now_s()
                if err == "":
                    if jget_str(doc, "version") != jget_str(cached, "version"):
                        try:
                            save_doc(ep.state, doc, now2)
                        except IoError as e:
                            eprint(f"vigipat agent: bans: {e.message()}")
                    cached = doc
                    cached_at = now2
                else:
                    cached = aged(doc, now2 - cached_at)
                    cached_at = now2
                ex2 = exclusions_of_doc(cached, here.mine, here.server, now2)
                lifted = eng.prune(now2, ex2)
                if lifted > 0:
                    eprint(f"vigipat agent: jails: {lifted} local bans lifted for the server")
                if jails_on(conf, cached):
                    restored = eng.take_restore(cached, now2, ex2)
                    if restored > 0:
                        eprint(
                            f"vigipat agent: jails: {restored} local bans imported from fail2ban restored",
                        )
                local = eng.wanted(now2, ex2) if jails_on(conf, cached) else []
                if cached.is_null():
                    bans = "error: " + err
                else:
                    bans = bans_sync(ep, nft_path(), cached, here, local)
                    if err != "":
                        bans = "error: " + err
                try:
                    save_local(ep.state, eng)
                except IoError as e:
                    eprint(f"vigipat agent: jails: {e.message()}")
            if ok:
                delay = conf.interval
            else:
                delay = min(delay * 2.0, 600.0)
            next_at = now + delay
            if ok and eng.unreported() > 0 and on:
                # the local bans left out of a full batch go in the next, soon
                next_at = now + max(conf.jail_poll, 1.0)
        if on:
            await sleep(conf.jail_poll)
        else:
            await sleep(max(next_at - now_s(), 0.5))
