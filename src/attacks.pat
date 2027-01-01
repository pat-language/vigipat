"""The server's side of the logs: the agents' event batches stored, the
events correlated over time and across machines into attacks, the
brute-forcing and the scanning addresses banned (docs/logs.md).

```
<data>/logs/<host>/<YYYY-MM-DD>.jsonl     the machine's events of a day (UTC)
<data>/logs/<host>/<YYYY-MM-DD>.fw.jsonl  its firewall's blocked packets of a day
<data>/logs/<host>/status.json            its reader: last batch, sequence, sources, bans
<data>/logs/_hours/<YYYY-MM-DDTHH>.json   the hour's counts, by rule and machine and by address
<data>/logs/_findings/<YYYY-MM-DD>.jsonl  the attacks found
<data>/logs/_pending/<host>.jsonl         the events not yet correlated
<data>/attacks.json                       the correlation's memory
<data>/spare.json                         the addresses the bans spare (fleet, logged in), for the agents
<data>/bans.json                          the bans (bans.pat)
<data>/unbans.json                        the agents' local bans lifted (bans.pat)
```

A batch carries its reader's id and a sequence number: a batch whose
number the server already stored from that reader is acknowledged
again and not stored twice. The scheduler takes the pending events at
each tick and correlates them (`attack_step`). An event's time later
than the server's clock by more than `MAX_AHEAD` seconds (a machine
whose clock is ahead, a syslog line without its zone) is taken as the
server's now.

A `local_ban` event is a ban an agent's jail made on its machine (or
imported from fail2ban): the server makes it a fleet ban of its kind
(a jail with `fleet = false` and fail2ban's web jails excepted), or,
when its own exclusions spare the address, lifts it on every machine
(`<data>/unbans.json`). At its start, the server drops the fleet bans
made of fail2ban's web jails (drop_imported_web_bans).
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
from config import Config, AttackConf
from logs import (
    LogEvent,
    log_event_json,
    log_event_of_json,
    FAIL_RULES,
    LOGIN_RULES,
    ACCOUNT_RULES,
    WEB_ATTACK_RULES,
    jget_str,
    jget_int,
    jget_float,
    utc_iso,
    utc_day,
    utc_hour,
)
from netaddr import canon_ip, special_kind, net_key, in_any
from bans import (
    Ban,
    Unban,
    load_bans,
    save_bans,
    put_ban,
    put_bans,
    active_bans,
    load_unbans,
    save_unbans,
    put_unban,
)
from jails import (
    ban_report,
    duration_text,
    LOCAL_MAX_SECONDS,
    LocalBan,
    local_ban_json,
    local_ban_of_json,
)
from fail2ban import f2b_fleet
from store import list_machines, read_profile, valid_host, rate_ok
from events import SecEvent
from osv import jlist, jobj, jstr
from text import words

# the most events a batch may carry
MAX_BATCH_EVENTS = 5000

# the name the dashboard's own logins are kept under
DASHBOARD_HOST = "_dashboard"

# firewall events are kept this long (they are many)
FW_RETENTION_DAYS = 14.0

# how far ahead of the server's clock an event's time may be, in seconds
MAX_AHEAD = 60.0

def logs_dir(data: str) -> str:
    """The logs' directory.

    data: the data directory.
    returns: the path.
    """
    return data + "/logs"

# ---- a machine's reader ---------------------------------------------------------------------

@clone
class LogStatus:
    """A machine's log reader, as the server last heard of it.

    reader: the reader's id.
    last_seq: the last batch stored.
    first_batch: when its first batch came.
    last_batch: when its last batch came (a repeated one included).
    batches: the batches stored.
    events: the events stored.
    sources: the sources it reads.
    missing: the kinds of source it found nowhere.
    errors: its failures.
    bans: its bans' state (`on (12)`, `off`, `unsupported (no nft, no iptables)`).
    purged: the day the old files were last removed.
    jails: its local jails in force, -1 when it reports none.
    local_bans: its local bans in force.
    fail2ban: fail2ban there (`running, imported 1313`, `stopped`,
        `absent`), "" when not reported.
    by_jail: each jail's matches since the agent started and local
        bans in force, `[hits, bans]`.
    """
    reader: str = ""
    last_seq: int = 0
    first_batch: float = 0.0
    last_batch: float = 0.0
    batches: int = 0
    events: int = 0
    sources: list[str] = []
    missing: list[str] = []
    errors: list[str] = []
    bans: str = ""
    purged: str = ""
    jails: int = -1
    local_bans: int = 0
    fail2ban: str = ""
    by_jail: dict[str, list[int]] = {}

def strs_of(j: Json, key: str) -> list[str]:
    """An array of strings member.

    j: the object.
    key: the member.
    returns: the strings.
    """
    var out: list[str] = []
    for x in j.get(key).unwrap_or(JsonNull).as_list().unwrap_or([]):
        out.append(x.as_str().unwrap_or(""))
    return out

def jstr_list(xs: list[str]) -> Json:
    """An array of strings.

    xs: the strings.
    returns: the array.
    """
    return JsonArray([JsonStr(x) for x in xs])

def status_json(s: LogStatus) -> Json:
    """A reader's status as JSON.

    s: the status.
    returns: the object.
    """
    return JsonObject(
        {
            "reader": JsonStr(s.reader),
            "last_seq": JsonInt(s.last_seq),
            "first_batch": JsonFloat(s.first_batch),
            "last_batch": JsonFloat(s.last_batch),
            "batches": JsonInt(s.batches),
            "events": JsonInt(s.events),
            "sources": jstr_list(s.sources),
            "missing": jstr_list(s.missing),
            "errors": jstr_list(s.errors),
            "bans": JsonStr(s.bans),
            "purged": JsonStr(s.purged),
            "jails": jails_status_json(s),
        },
    )

def jails_status_json(s: LogStatus) -> Json:
    """A reader's jails as its status keeps them (jails.pat's
    jails_state).

    s: the status.
    returns: `{"active", "local_bans", "fail2ban", "by_jail"}`.
    """
    var by: dict[str, Json] = {}
    for k, v in s.by_jail.items():
        by[k] = JsonArray([JsonInt(x) for x in v])
    return JsonObject(
        {
            "active": JsonInt(s.jails),
            "local_bans": JsonInt(s.local_bans),
            "fail2ban": JsonStr(s.fail2ban),
            "by_jail": JsonObject(move by),
        },
    )

def take_jails_status(s: var LogStatus, j: Json):
    """A batch's (or the kept status's) jails into a reader's status.

    s: the status.
    j: `{"active", "local_bans", "fail2ban", "by_jail"}`, JsonNull when
        the agent reports no jails.
    """
    if j.is_null():
        s.jails = -1
        s.local_bans = 0
        s.fail2ban = ""
        s.by_jail = {}
        return
    s.jails = jget_int(j, "active", -1)
    s.local_bans = jget_int(j, "local_bans", 0)
    s.fail2ban = jget_str(j, "fail2ban")[:80]
    var by: dict[str, list[int]] = {}
    for k, v in j.get("by_jail").unwrap_or(JsonNull).as_dict().unwrap_or({}).items():
        if len(by) >= 50:
            break
        xs = v.as_list().unwrap_or([])
        if len(xs) == 2:
            by[k[:60]] = [xs[0].as_int().unwrap_or(0), xs[1].as_int().unwrap_or(0)]
    s.by_jail = by

def status_of_json(j: Json) -> LogStatus:
    """A reader's status from JSON.

    j: the object.
    returns: the status.
    """
    var s = LogStatus(
        jget_str(j, "reader"),
        jget_int(j, "last_seq", 0),
        jget_float(j, "first_batch", 0.0),
        jget_float(j, "last_batch", 0.0),
        jget_int(j, "batches", 0),
        jget_int(j, "events", 0),
        strs_of(j, "sources"),
        strs_of(j, "missing"),
        strs_of(j, "errors"),
        jget_str(j, "bans"),
        jget_str(j, "purged"),
    )
    take_jails_status(s, j.get("jails").unwrap_or(JsonNull))
    return s

def load_status(data: str, host: str) -> LogStatus throws IoError, ValueError:
    """A machine's reader status.

    data: the data directory.
    host: the machine.
    returns: it, empty when the machine never sent a batch.
    throws IoError: it cannot be read.
    throws ValueError: it is not JSON.
    """
    p = f"{logs_dir(data)}/{host}/status.json"
    if not exists(p):
        return LogStatus()
    return status_of_json(json_loads(read_file(p)?))

def save_status(data: str, host: str, s: LogStatus) throws IoError:
    """Keep a machine's reader status.

    data: the data directory.
    host: the machine.
    s: the status.
    throws IoError: it cannot be written.
    """
    d = f"{logs_dir(data)}/{host}"
    makedirs(d)?
    write_file(d + "/status.json.new", json_dumps(status_json(s), indent = 1) + "\n")?
    rename(d + "/status.json.new", d + "/status.json")?

def log_machines(data: str) -> list[str] throws IoError:
    """The machines that sent a batch.

    data: the data directory.
    returns: their names, sorted.
    throws IoError: the directory cannot be read.
    """
    d = logs_dir(data)
    if not exists(d):
        return []
    var out: list[str] = []
    for name in list_dir(d)?:
        if not name.starts_with("_") and exists(f"{d}/{name}/status.json"):
            out.append(name)
    return out

# ---- storing a batch -----------------------------------------------------------------------

def append_lines(path: str, lines: list[str]) throws IoError:
    """Append lines to a file.

    path: the file.
    lines: the lines, without their newlines.
    throws IoError: it cannot be written.
    """
    if len(lines) == 0:
        return
    var f = open(path, "a")?
    for l in lines:
        f.write(l + "\n")?
    f.close()

def store_events(data: str, host: str, evs: list[LogEvent]) throws IoError, ValueError:
    """Keep events: in the machine's day files, in the hours' counts,
    and in the pending file for the scheduler.

    data: the data directory.
    host: the machine.
    evs: the events.
    throws IoError: a file cannot be written.
    throws ValueError: an hour's counts are not JSON.
    """
    d = f"{logs_dir(data)}/{host}"
    makedirs(d)?
    var by_file: dict[str, list[str]] = {}
    var pending: list[str] = []
    for e in evs:
        line = json_dumps(log_event_json(e))
        f = d + "/" + utc_day(e.t) + (".fw.jsonl" if e.rule == "fw_block" else ".jsonl")
        if not (f in by_file):
            by_file[f] = []
        by_file[f].append(line)
        if e.rule != "web_errors":
            # the 4xx answers are counted, not correlated
            pending.append(line)
    for f, lines in by_file.items():
        append_lines(f, lines)
    pd = logs_dir(data) + "/_pending"
    makedirs(pd)?
    append_lines(f"{pd}/{host}.jsonl", pending)
    count_hours(data, host, evs)

def store_batch(
    data: str,
    host: str,
    body: Json,
    now: float,
    retention_days: float,
    min_seconds: float = 0.0,
    burst: float = 0.0,
) -> (str, int) throws IoError, ValueError:
    """Receive a batch of a machine's agent; once a day, its files
    past the retention are removed.

    data: the data directory.
    host: the machine (its token's).
    body: the batch.
    now: the time.
    retention_days: how long the events are kept.
    min_seconds: the seconds per token of the rate limit's bucket, 0
        for no limit; a novel batch when the bucket is empty is
        refused, a duplicate never is (it stores nothing).
    burst: the most tokens the bucket holds, 0 for no limit.
    returns: `stored` and the events kept, `duplicate` and 0 for a
        batch stored before, `refused` and 0 for one over the limit.
    throws IoError: a file cannot be read or written.
    throws ValueError: the batch is not valid.
    """
    if jget_int(body, "schema", 0) != 1:
        raise ValueError("a batch of schema 1 is expected")
    reader = jget_str(body, "reader")
    seq = jget_int(body, "seq", 0)
    if reader == "" or reader.byte_len() > 64 or seq < 1:
        raise ValueError("a batch carries its reader and its sequence number")
    raw = body.get("events").unwrap_or(JsonNull).as_list().unwrap_or([])
    if len(raw) > MAX_BATCH_EVENTS:
        raise ValueError(f"a batch carries {MAX_BATCH_EVENTS} events at most")
    var st = load_status(data, host)
    state = body.get("state").unwrap_or(JsonNull)
    st.last_batch = now
    st.sources = strs_of(state, "sources")[:50]
    st.missing = strs_of(state, "missing")[:10]
    st.errors = [e[:300] for e in strs_of(state, "errors")[:20]]
    st.bans = jget_str(state, "bans")[:80]
    take_jails_status(st, state.get("jails").unwrap_or(JsonNull))
    if st.reader == reader and seq <= st.last_seq:
        save_status(data, host, st)
        return ("duplicate", 0)
    # a novel batch too soon after the last one stored is refused: an
    # agent sends every minute at most, and one machine's token must
    # not make the server store without bound. Duplicates are not
    # counted: they store nothing, and a lost response's re-send must
    # go through.
    if min_seconds > 0.0 and burst > 0.0 and not rate_ok(data, host, "events", now, min_seconds, burst):
        return ("refused", 0)
    var evs: list[LogEvent] = []
    for j in raw:
        e = clamp_time(log_event_of_json(j), now)
        if e.rule != "" and e.t > 0.0:
            evs.append(e)
    store_events(data, host, evs)
    st.reader = reader
    st.last_seq = seq
    if st.first_batch == 0.0:
        st.first_batch = now
    st.batches += 1
    st.events += len(evs)
    today = utc_day(now)
    if st.purged != today:
        st.purged = today
        save_status(data, host, st)
        purge_old(data, host, now, retention_days)
    else:
        save_status(data, host, st)
    return ("stored", len(evs))

def clamp_time(e: LogEvent, now: float) -> LogEvent:
    """An event whose times are ahead of the server's clock by more than
    `MAX_AHEAD` takes the server's now instead: a machine whose clock is
    ahead, or a syslog line without its zone read in another, must not
    put events in the future of the correlation's windows.

    e: the event.
    now: the server's time.
    returns: the event, its times at most `now + MAX_AHEAD`.
    """
    var x = e.clone()
    if x.last > now + MAX_AHEAD:
        x.last = now
    if x.t > now + MAX_AHEAD:
        x.t = now
    if x.t > x.last:
        x.t = x.last
    return x

def record_dashboard(
    data: str,
    rule: str,
    user: str,
    peer: str,
    now: float,
) throws IoError, ValueError:
    """Keep a dashboard login or failed login as an event of its own
    machine, `_dashboard`: the correlation counts it with the agents'.

    data: the data directory.
    rule: `dash_login` or `dash_fail`.
    user: the user's name.
    peer: the client's address.
    now: the time.
    throws IoError: a file cannot be written.
    throws ValueError: an hour's counts are not JSON.
    """
    var e = LogEvent(now, now, "auth", rule, "dashboard", canon_ip(peer), user[:64], "")
    store_events(data, DASHBOARD_HOST, [e])
    var st = load_status(data, DASHBOARD_HOST)
    if st.first_batch == 0.0:
        st.first_batch = now
    st.last_batch = now
    st.events += 1
    save_status(data, DASHBOARD_HOST, st)

def purge_old(data: str, host: str, now: float, days: float) throws IoError:
    """Remove a machine's day files past the retention (its firewall's
    past `FW_RETENTION_DAYS` when shorter), and the hours' counts and findings past
    it.

    data: the data directory.
    host: the machine.
    now: the time.
    days: the retention.
    throws IoError: a file cannot be removed.
    """
    cutoff = utc_day(now - days * 86400.0)
    fw_cutoff = utc_day(now - min(days, FW_RETENTION_DAYS) * 86400.0)
    d = f"{logs_dir(data)}/{host}"
    if exists(d):
        for name in list_dir(d)?:
            if name.ends_with(".fw.jsonl") and name.byte_slice(0, 10) < fw_cutoff:
                remove(d + "/" + name)?
            elif name.ends_with(".jsonl") and name.byte_slice(0, 10) < cutoff:
                remove(d + "/" + name)?
    for sub in ["_hours", "_findings"]:
        sd = logs_dir(data) + "/" + sub
        if exists(sd):
            for name in list_dir(sd)?:
                if name.byte_slice(0, min(10, name.byte_len())) < cutoff:
                    remove(sd + "/" + name)?

def take_log_pending(data: str) -> list[(str, LogEvent)] throws IoError:
    """The events not yet correlated; the pending files are removed.

    data: the data directory.
    returns: each event with its machine, machine by machine.
    throws IoError: a file cannot be read or removed.
    """
    d = logs_dir(data) + "/_pending"
    var out: list[(str, LogEvent)] = []
    if not exists(d):
        return out
    for name in list_dir(d)?:
        if not name.ends_with(".jsonl"):
            continue
        host = name.byte_slice(0, name.byte_len() - 6)
        p = d + "/" + name
        text = read_file(p)?
        remove(p)?
        for line in text.split("\n"):
            if line.trim() == "":
                continue
            try:
                out.append((host, log_event_of_json(json_loads(line))))
            except ValueError:
                pass
    return out

# ---- the hours' counts ------------------------------------------------------------------------

@clone
class SrcCount:
    """What one address did in an hour.

    fails: its failed authentications.
    blocks: its packets blocked.
    web: its web requests a rule matched (4xx counts aside).
    errors: its other 4xx answers.
    logins: its successful logins.
    hosts: the machines it reached.
    """
    fails: int = 0
    blocks: int = 0
    web: int = 0
    errors: int = 0
    logins: int = 0
    hosts: list[str] = []

def hour_path(data: str, hour: str) -> str:
    """An hour's counts.

    data: the data directory.
    hour: `2026-12-20T10`.
    returns: the path.
    """
    return f"{logs_dir(data)}/_hours/{hour}.json"

def count_hours(data: str, host: str, evs: list[LogEvent]) throws IoError, ValueError:
    """Add events to their hours' counts: by machine and rule, and by
    address.

    data: the data directory.
    host: the machine.
    evs: the events.
    throws IoError: a file cannot be read or written.
    throws ValueError: a file is not JSON.
    """
    var by_hour: dict[str, list[LogEvent]] = {}
    for e in evs:
        h = utc_hour(e.t)
        if not (h in by_hour):
            by_hour[h] = []
        by_hour[h].append(e.clone())
    if len(by_hour) == 0:
        return
    makedirs(logs_dir(data) + "/_hours")?
    for hour, es in by_hour.items():
        p = hour_path(data, hour)
        var rules: dict[str, int] = {}
        var srcs: dict[str, SrcCount] = {}
        if exists(p):
            rules, srcs = read_hour(json_loads(read_file(p)?))
        for e in es:
            k = host + "|" + e.rule
            rules[k] = rules.get(k).unwrap_or(0) + e.count
            if e.src == "":
                continue
            if not (e.src in srcs):
                srcs[e.src] = SrcCount()
            if e.rule in FAIL_RULES:
                srcs[e.src].fails += e.count
            elif e.rule == "fw_block":
                srcs[e.src].blocks += e.count
            elif e.rule in LOGIN_RULES:
                srcs[e.src].logins += e.count
            elif e.rule == "web_errors":
                srcs[e.src].errors += e.count
            elif e.source == "web":
                srcs[e.src].web += e.count
            if not (host in srcs[e.src].hosts):
                srcs[e.src].hosts.append(host)
        write_file(p + ".new", json_dumps(hour_json(rules, srcs)) + "\n")?
        rename(p + ".new", p)?

def hour_json(rules: dict[str, int], srcs: dict[str, SrcCount]) -> Json:
    """An hour's counts as JSON.

    rules: the counts by `host|rule`.
    srcs: the addresses' counts.
    returns: `{"rules": {...}, "src": {addr: [fails, blocks, web, errors, logins, [hosts]]}}`.
    """
    var r: dict[str, Json] = {}
    for k, n in rules.items():
        r[k] = JsonInt(n)
    var s: dict[str, Json] = {}
    for a, c in srcs.items():
        s[a] = JsonArray(
            [
                JsonInt(c.fails),
                JsonInt(c.blocks),
                JsonInt(c.web),
                JsonInt(c.errors),
                JsonInt(c.logins),
                jstr_list(c.hosts),
            ],
        )
    return JsonObject({"rules": JsonObject(move r), "src": JsonObject(move s)})

def read_hour(j: Json) -> (dict[str, int], dict[str, SrcCount]):
    """An hour's counts from JSON.

    j: the object.
    returns: the counts by `host|rule`, and the addresses' counts.
    """
    var rules: dict[str, int] = {}
    for k, v in j.get("rules").unwrap_or(JsonNull).as_dict().unwrap_or({}).items():
        rules[k] = v.as_int().unwrap_or(0)
    var srcs: dict[str, SrcCount] = {}
    for a, v in j.get("src").unwrap_or(JsonNull).as_dict().unwrap_or({}).items():
        xs = v.as_list().unwrap_or([])
        if len(xs) < 6:
            continue
        var hosts: list[str] = []
        for h in xs[5].as_list().unwrap_or([]):
            hosts.append(h.as_str().unwrap_or(""))
        srcs[a] = SrcCount(
            xs[0].as_int().unwrap_or(0),
            xs[1].as_int().unwrap_or(0),
            xs[2].as_int().unwrap_or(0),
            xs[3].as_int().unwrap_or(0),
            xs[4].as_int().unwrap_or(0),
            hosts,
        )
    return (rules, srcs)

# ---- the correlation -------------------------------------------------------------------------

@clone
class Fail:
    """Failed authentications from an address.

    t: when (the last of them).
    host: the machine.
    n: how many.
    """
    t: float
    host: str
    n: int

# how often the fleet's addresses are read again from the profiles, in seconds
FLEET_REFRESH = 3600.0

# a sweep: the machines one address is blocked on within this window
SWEEP_MINUTES = 60.0

# the destination ports kept per address and machine
SCAN_MAX_PORTS = 64

# the addresses whose blocked packets are followed; beyond, those seen
# least recently are dropped
SCAN_MAX_TRACKED = 50000

# the scanners remembered; beyond, those seen least recently are dropped
SCAN_MAX_SCANNERS = 50000

@clone
class ScanTrack:
    """An address's blocked packets, for the scan rule.

    last: when its last packet was blocked.
    hosts: the machines it was blocked on, with when last.
    ports: by machine, the destination ports blocked there with when
        last (`SCAN_MAX_PORTS` at most).
    widest: by machine, the most distinct ports one event counted
        there and when (`[count, t]`): an event names 10 ports at most.
    """
    last: float = 0.0
    hosts: dict[str, float] = {}
    ports: dict[str, dict[str, float]] = {}
    widest: dict[str, list[float]] = {}

@clone
class Scanner:
    """An address found scanning.

    first: when it was first found.
    found: when it was last found (its ban made or renewed then).
    last: when its last packet was blocked.
    ports: the most distinct ports it was blocked on, on one machine
        within `scan_minutes`.
    hosts: the machines it was blocked on (20 at most).
    why: the rule in words: `24 ports blocked on web1 within 10 min (22,
        23, ...)`, `blocked on 3 machines within 60 min: ...`.
    ban: `banned until 2026-12-23 10:00 UTC`, or `not banned: ...`.
    """
    first: float = 0.0
    found: float = 0.0
    last: float = 0.0
    ports: int = 0
    hosts: list[str] = []
    why: str = ""
    ban: str = ""

@clone
class AttackState:
    """The correlation's memory, `<data>/attacks.json`.

    fails: the recent failures, by address.
    logins: the networks each user logged in from, with when last.
    good: the addresses that logged in successfully, with when last.
    alerted: the attacks raised, by key, with when: one a day.
    catchall: the sizes of the 2xx answers a machine gives to a
        scanner's paths (a site that answers every path with its
        start page), with when last seen, by machine.
    brute_posted: when the brute-force alerts of the last hour were
        posted.
    held: the brute-force attacks not posted one by one, for the next
        summary.
    last_summary: when the last summary was posted.
    tracks: the addresses blocked recently, for the scan rule.
    scanners: the addresses found scanning in the last `scan_ban_days`.
    fleet: the fleet's addresses (fleet_addresses), never banned nor
        followed as scanners.
    fleet_at: when they were read from the profiles.
    """
    fails: dict[str, list[Fail]] = {}
    logins: dict[str, dict[str, float]] = {}
    good: dict[str, float] = {}
    alerted: dict[str, float] = {}
    catchall: dict[str, dict[str, float]] = {}
    brute_posted: list[float] = []
    held: list[str] = []
    last_summary: float = 0.0
    tracks: dict[str, ScanTrack] = {}
    scanners: dict[str, Scanner] = {}
    fleet: list[str] = []
    fleet_at: float = 0.0

def nested_json(d: dict[str, dict[str, float]]) -> Json:
    """A dictionary of dictionaries of times as JSON.

    d: the dictionary.
    returns: the object.
    """
    var o: dict[str, Json] = {}
    for k, inner in d.items():
        var i: dict[str, Json] = {}
        for k2, t in inner.items():
            i[k2] = JsonFloat(t)
        o[k] = JsonObject(move i)
    return JsonObject(move o)

def nested_of(j: Json) -> dict[str, dict[str, float]]:
    """A dictionary of dictionaries of times from JSON.

    j: the object.
    returns: the dictionary.
    """
    var out: dict[str, dict[str, float]] = {}
    for k, v in j.as_dict().unwrap_or({}).items():
        var i: dict[str, float] = {}
        for k2, t in v.as_dict().unwrap_or({}).items():
            i[k2] = t.as_float().unwrap_or(0.0)
        out[k] = i
    return out

def times_json(d: dict[str, float]) -> Json:
    """A dictionary of times as JSON.

    d: the dictionary.
    returns: the object.
    """
    var o: dict[str, Json] = {}
    for k, t in d.items():
        o[k] = JsonFloat(t)
    return JsonObject(move o)

def times_of(j: Json) -> dict[str, float]:
    """A dictionary of times from JSON.

    j: the object.
    returns: the dictionary.
    """
    var out: dict[str, float] = {}
    for k, t in j.as_dict().unwrap_or({}).items():
        out[k] = t.as_float().unwrap_or(0.0)
    return out

def track_json(x: ScanTrack) -> Json:
    """An address's blocked packets as JSON.

    x: them.
    returns: `{"last", "hosts", "ports", "widest"}`.
    """
    var w: dict[str, Json] = {}
    for h, v in x.widest.items():
        w[h] = JsonArray([JsonFloat(f) for f in v])
    return JsonObject(
        {
            "last": JsonFloat(x.last),
            "hosts": times_json(x.hosts),
            "ports": nested_json(x.ports),
            "widest": JsonObject(move w),
        },
    )

def track_of_json(j: Json) -> ScanTrack:
    """An address's blocked packets from JSON.

    j: the object.
    returns: them.
    """
    var x = ScanTrack()
    x.last = jget_float(j, "last", 0.0)
    x.hosts = times_of(j.get("hosts").unwrap_or(JsonNull))
    x.ports = nested_of(j.get("ports").unwrap_or(JsonNull))
    for h, v in j.get("widest").unwrap_or(JsonNull).as_dict().unwrap_or({}).items():
        xs = v.as_list().unwrap_or([])
        if len(xs) == 2:
            x.widest[h] = [xs[0].as_float().unwrap_or(0.0), xs[1].as_float().unwrap_or(0.0)]
    return x

def scanner_json(x: Scanner) -> Json:
    """A scanner as JSON.

    x: the scanner.
    returns: the object.
    """
    return JsonObject(
        {
            "first": JsonFloat(x.first),
            "found": JsonFloat(x.found),
            "last": JsonFloat(x.last),
            "ports": JsonInt(x.ports),
            "hosts": jstr_list(x.hosts),
            "why": JsonStr(x.why),
            "ban": JsonStr(x.ban),
        },
    )

def scanner_of_json(j: Json) -> Scanner:
    """A scanner from JSON.

    j: the object.
    returns: the scanner.
    """
    return Scanner(
        jget_float(j, "first", 0.0),
        jget_float(j, "found", 0.0),
        jget_float(j, "last", 0.0),
        jget_int(j, "ports", 0),
        strs_of(j, "hosts"),
        jget_str(j, "why"),
        jget_str(j, "ban"),
    )

def attack_state_json(st: AttackState) -> Json:
    """The correlation's memory as JSON.

    st: the memory.
    returns: the object.
    """
    var fails: dict[str, Json] = {}
    for a, fs in st.fails.items():
        fails[a] = JsonArray(
            [JsonArray([JsonFloat(f.t), JsonStr(f.host), JsonInt(f.n)]) for f in fs],
        )
    var tracks: dict[str, Json] = {}
    for a, x in st.tracks.items():
        tracks[a] = track_json(x)
    var scanners: dict[str, Json] = {}
    for a, x in st.scanners.items():
        scanners[a] = scanner_json(x)
    return JsonObject(
        {
            "fleet": jstr_list(st.fleet),
            "fleet_at": JsonFloat(st.fleet_at),
            "tracks": JsonObject(move tracks),
            "scanners": JsonObject(move scanners),
            "fails": JsonObject(move fails),
            "logins": nested_json(st.logins),
            "good": times_json(st.good),
            "alerted": times_json(st.alerted),
            "catchall": nested_json(st.catchall),
            "brute_posted": JsonArray([JsonFloat(t) for t in st.brute_posted]),
            "held": jstr_list(st.held),
            "last_summary": JsonFloat(st.last_summary),
        },
    )

def attack_state_of_json(j: Json) -> AttackState:
    """The correlation's memory from JSON.

    j: the object.
    returns: the memory.
    """
    var st = AttackState()
    for a, v in j.get("fails").unwrap_or(JsonNull).as_dict().unwrap_or({}).items():
        var fs: list[Fail] = []
        for x in v.as_list().unwrap_or([]):
            xs = x.as_list().unwrap_or([])
            if len(xs) == 3:
                fs.append(
                    Fail(
                        xs[0].as_float().unwrap_or(0.0),
                        xs[1].as_str().unwrap_or(""),
                        xs[2].as_int().unwrap_or(1),
                    ),
                )
        st.fails[a] = fs
    st.logins = nested_of(j.get("logins").unwrap_or(JsonNull))
    st.good = times_of(j.get("good").unwrap_or(JsonNull))
    st.alerted = times_of(j.get("alerted").unwrap_or(JsonNull))
    st.catchall = nested_of(j.get("catchall").unwrap_or(JsonNull))
    for t in j.get("brute_posted").unwrap_or(JsonNull).as_list().unwrap_or([]):
        st.brute_posted.append(t.as_float().unwrap_or(0.0))
    st.held = strs_of(j, "held")
    st.last_summary = jget_float(j, "last_summary", 0.0)
    st.fleet = strs_of(j, "fleet")
    st.fleet_at = jget_float(j, "fleet_at", 0.0)
    for a, v in j.get("tracks").unwrap_or(JsonNull).as_dict().unwrap_or({}).items():
        st.tracks[a] = track_of_json(v)
    for a, v in j.get("scanners").unwrap_or(JsonNull).as_dict().unwrap_or({}).items():
        st.scanners[a] = scanner_of_json(v)
    return st

def load_attack_state(data: str) -> AttackState throws IoError, ValueError:
    """The correlation's memory.

    data: the data directory.
    returns: it, empty at first.
    throws IoError: it cannot be read.
    throws ValueError: it is not JSON.
    """
    p = data + "/attacks.json"
    if not exists(p):
        return AttackState()
    return attack_state_of_json(json_loads(read_file(p)?))

def save_attack_state(data: str, st: AttackState) throws IoError:
    """Keep the correlation's memory.

    data: the data directory.
    st: the memory.
    throws IoError: it cannot be written.
    """
    p = data + "/attacks.json"
    write_file(p + ".new", json_dumps(attack_state_json(st)) + "\n")?
    rename(p + ".new", p)?

@clone
class Finding:
    """An attack the correlation found.

    kind: `login_after_failures`, `login_after_scan`,
        `new_login_address`, `root_login`, `account_change`,
        `web_attack`, `brute_force`, `scan` (banned silently, never
        raised).
    level: `CRITICAL`, `MAJOR`, `MINOR`, or `INFO` for a scan.
    host: the machine (`fleet` for an address seen on several).
    subject: the address, or the user.
    detail: the attack in words.
    addr: the attacking address, "" for none.
    t: when it happened.
    """
    kind: str
    level: str
    host: str
    subject: str
    detail: str
    addr: str
    t: float

def finding_json(f: Finding) -> Json:
    """A finding as JSON.

    f: the finding.
    returns: the object.
    """
    return JsonObject(
        {
            "kind": JsonStr(f.kind),
            "level": JsonStr(f.level),
            "host": JsonStr(f.host),
            "subject": JsonStr(f.subject),
            "detail": JsonStr(f.detail),
            "addr": JsonStr(f.addr),
            "t": JsonFloat(f.t),
        },
    )

def finding_of_json(j: Json) -> Finding:
    """A finding from JSON.

    j: the object.
    returns: the finding.
    """
    return Finding(
        jget_str(j, "kind"),
        jget_str(j, "level"),
        jget_str(j, "host"),
        jget_str(j, "subject"),
        jget_str(j, "detail"),
        jget_str(j, "addr"),
        jget_float(j, "t", 0.0),
    )

def once_a_day(st: var AttackState, key: str, now: float) -> bool:
    """Whether an attack is to be raised: not raised in the last day.

    st: the memory.
    key: the attack's key.
    now: the time.
    returns: true when it is; the time is then noted.
    """
    match st.alerted.get(key):
        case Some(t):
            if now - t < 86400.0:
                return false
        case None:
            pass
    st.alerted[key] = now
    return true

def host_label(host: str) -> str:
    """A machine's name in a finding: the dashboard's logins under
    `dashboard`.

    host: the machine.
    returns: the name.
    """
    return "dashboard" if host == DASHBOARD_HOST else host

def failures_since(st: AttackState, addr: str, since: float, host: str) -> int:
    """The failures from an address since a time.

    st: the memory.
    addr: the address.
    since: the time.
    host: the machine, "" for every one.
    returns: their count.
    """
    var n = 0
    for f in st.fails.get(addr).unwrap_or([]):
        if f.t >= since and (host == "" or f.host == host):
            n += f.n
    return n

def hosts_since(st: AttackState, addr: str, since: float) -> list[str]:
    """The machines an address failed on since a time.

    st: the memory.
    addr: the address.
    since: the time.
    returns: the machines.
    """
    var out: list[str] = []
    for f in st.fails.get(addr).unwrap_or([]):
        if f.t >= since and not (f.host in out):
            out.append(f.host)
    return out

def detail_ports(detail: str) -> list[int]:
    """The destination ports a firewall event's detail names.

    detail: `tcp on eth0 ports 22,80,443 +12`.
    returns: `[22, 80, 443]`; none when it names none.
    """
    i = detail.find(" ports ")
    if i < 0:
        return []
    var rest = detail.byte_slice(i + 7, detail.byte_len())
    sp = rest.find(" ")
    if sp >= 0:
        rest = rest.byte_slice(0, sp)
    var out: list[int] = []
    for x in rest.split(","):
        n = x.parse_int().unwrap_or(0)
        if n > 0 and n < 65536 and not (n in out):
            out.append(n)
    return out

def ports_since(x: ScanTrack, host: str, since: float) -> (int, list[int]):
    """The distinct ports an address was blocked on, on one machine,
    since a time.

    x: its blocked packets.
    host: the machine.
    since: the time.
    returns: their count (at least the most one event counted), and
        those named, sorted.
    """
    var named: list[int] = []
    for p, t in x.ports.get(host).unwrap_or({}).items():
        if t >= since:
            named.append(p.parse_int().unwrap_or(0))
    var n = len(named)
    w = x.widest.get(host).unwrap_or([])
    if len(w) == 2 and w[1] >= since:
        n = max(n, int(w[0]))
    return (n, sorted(named))

def hosts_blocked_since(x: ScanTrack, since: float) -> list[str]:
    """The machines an address was blocked on since a time.

    x: its blocked packets.
    since: the time.
    returns: the machines, sorted.
    """
    var out: list[str] = []
    for h, t in x.hosts.items():
        if t >= since:
            out.append(h)
    return sorted(out)

def track_block(
    st: var AttackState,
    c: AttackConf,
    host: str,
    e: LogEvent,
    now: float,
) -> list[Finding]:
    """Follow an outside address's blocked packets (an `fw_block` event
    from an address the bans do not spare, ban_exclusion): it is
    a scanner when it was blocked on `scan_ports` distinct ports of one
    machine within `scan_minutes` (a vertical scan), or on
    `scan_machines` machines within an hour (a sweep). A scanner is
    found again, its ban renewed, a day after it was last found.

    st: the memory, updated.
    c: the settings.
    host: the machine.
    e: the event.
    now: the time.
    returns: a `scan` finding, or none.
    """
    a = e.src
    t = e.last
    if not (a in st.tracks):
        st.tracks[a] = ScanTrack()
    if t > st.tracks[a].last:
        st.tracks[a].last = t
    if t > st.tracks[a].hosts.get(host).unwrap_or(0.0):
        st.tracks[a].hosts[host] = t
    if not (host in st.tracks[a].ports):
        st.tracks[a].ports[host] = {}
    for p in detail_ports(e.detail):
        k = str(p)
        if k in st.tracks[a].ports[host] or len(st.tracks[a].ports[host]) < SCAN_MAX_PORTS:
            st.tracks[a].ports[host][k] = t
    if e.ports > 0:
        w = st.tracks[a].widest.get(host).unwrap_or([])
        if len(w) != 2 or float(e.ports) >= w[0] or t - w[1] > c.scan_minutes * 60.0:
            st.tracks[a].widest[host] = [float(e.ports), t]
    x = st.tracks[a].clone()
    n, named = ports_since(x, host, t - c.scan_minutes * 60.0)
    hosts = hosts_blocked_since(x, t - SWEEP_MINUTES * 60.0)
    h = host_label(host)
    if a in st.scanners:
        # a scanner already: what it does next is noted
        if t > st.scanners[a].last:
            st.scanners[a].last = t
        if n > st.scanners[a].ports:
            st.scanners[a].ports = n
        for m in hosts:
            if not (m in st.scanners[a].hosts) and len(st.scanners[a].hosts) < 20:
                st.scanners[a].hosts.append(m)
    var why = ""
    if n >= c.scan_ports:
        shown = ",".join([str(p) for p in named[:20]])
        more = f" +{n - min(len(named), 20)}" if n > min(len(named), 20) else ""
        why = f"{n} ports blocked on {h} within {c.scan_minutes:g} min ({shown}{more})"
    elif len(hosts) >= c.scan_machines:
        why = (
            f"blocked on {len(hosts)} machines within {SWEEP_MINUTES:g} min: "
            + ", ".join([host_label(m) for m in hosts])
        )
    if why == "":
        return []
    if a in st.scanners and now - st.scanners[a].found < 86400.0:
        return []
    if not (a in st.scanners):
        st.scanners[a] = Scanner(t, now, t, n, hosts[:20], why, "")
    else:
        st.scanners[a].found = now
        st.scanners[a].why = why
    return [
        Finding("scan", "INFO", h if n >= c.scan_ports else "fleet", a, f"{a}: scan, " + why, a, t),
    ]

def scanned_note(st: AttackState, c: AttackConf, addr: str, t: float) -> str:
    """What makes an address's later doings worth an alert: it was found
    scanning before, within `scan_ban_days` (a day at least).

    st: the memory.
    c: the settings.
    addr: the address.
    t: the time of what it does.
    returns: `was found scanning on 2026-12-20 10:00 UTC (24 ports
        blocked on web1 ...)`, "" when it was not.
    """
    match st.scanners.get(addr):
        case Some(x):
            if x.first <= t and t - x.last <= max(c.scan_ban_days, 1.0) * 86400.0:
                return f"was found scanning on {utc_iso(x.first).byte_slice(0, 16).replace("T", " ")} UTC ({x.why})"
        case None:
            pass
    return ""

def correlate_one(
    st: var AttackState,
    c: AttackConf,
    host: str,
    e: LogEvent,
    boot: bool,
    now: float,
) -> list[Finding]:
    """The attacks one event shows, given what came before it.

    st: the memory, updated.
    c: the settings.
    host: the machine.
    e: the event.
    boot: the machine is in its first days of logs: a login from a new
        network is learned, not raised.
    now: the time.
    returns: the findings.
    """
    var out: list[Finding] = []
    h = host_label(host)
    t = e.last
    if e.rule in FAIL_RULES and e.src != "":
        if not (e.src in st.fails):
            st.fails[e.src] = []
        st.fails[e.src].append(Fail(t, host, e.count))
        if len(st.fails[e.src]) > 500:
            st.fails[e.src] = st.fails[e.src][250:]
        local = failures_since(st, e.src, t - c.brute_minutes * 60.0, host)
        spread = hosts_since(st, e.src, t - c.spread_minutes * 60.0)
        var why = ""
        if local >= c.brute_failures:
            why = f"{local} failed authentications on {h} within {c.brute_minutes:g} min (last: {e.rule}"
            why += f" {e.user})" if e.user != "" else ")"
        elif len(spread) >= c.spread_hosts:
            names = ", ".join([host_label(x) for x in spread])
            why = f"failed authentications on {len(spread)} machines within {c.spread_minutes:g} min: {names}"
        if why != "" and once_a_day(st, "brute_force|" + e.src, now):
            out.append(
                Finding(
                    "brute_force",
                    "INFO",
                    h if len(spread) < 2 else "fleet",
                    e.src,
                    f"{e.src}: brute force, " + why,
                    e.src,
                    t,
                ),
            )
    if e.rule == "fw_block" and e.src != "" and ban_exclusion(st, c, e.src, st.fleet, t) == "":
        # an address the bans spare is never a scanner: only unknown
        # outside addresses are followed
        out.extend(track_block(st, c, host, e, now))
    if e.rule in LOGIN_RULES and e.src != "":
        before = failures_since(st, e.src, e.t - c.login_minutes * 60.0, "")
        who = e.user if e.user != "" else "?"
        scanned = scanned_note(st, c, e.src, e.t)
        if before >= c.login_failures:
            # one alert for both reasons
            if once_a_day(st, f"laf|{host}|{e.user}|{e.src}", now):
                out.append(
                    Finding(
                        "login_after_failures",
                        "CRITICAL",
                        h,
                        f"{who}@{e.src}",
                        f"{who} logged in ({e.rule} {e.detail}) from {e.src}, which failed {before} times in the {c.login_minutes:g} min before" + (f"; it {scanned}" if scanned != "" else ""),
                        e.src,
                        t,
                    ),
                )
        elif scanned != "":
            if once_a_day(st, f"las|{host}|{e.user}|{e.src}", now):
                out.append(
                    Finding(
                        "login_after_scan",
                        "CRITICAL",
                        h,
                        f"{who}@{e.src}",
                        f"{who} logged in ({e.rule} {e.detail}) from {e.src}, which {scanned}",
                        e.src,
                        t,
                    ),
                )
        if e.user != "":
            net = net_key(e.src)
            if not (e.user in st.logins):
                st.logins[e.user] = {}
            last = st.logins[e.user].get(net).unwrap_or(0.0)
            if (last == 0.0 or t - last > c.new_address_days * 86400.0) and not boot:
                if once_a_day(st, f"new|{e.user}|{net}", now):
                    root = e.rule == "ssh_login" and e.user == "root"
                    out.append(
                        Finding(
                            "root_login" if root else "new_login_address",
                            "MAJOR",
                            h,
                            e.src if root else f"{e.user}@{net}",
                            f"root logged in over ssh ({e.detail}) from {e.src}, a network ({net}) not seen for root in {c.new_address_days:g} days" if root else f"{e.user} logged in ({e.rule}) from {e.src}, a network ({net}) not seen for this user in {c.new_address_days:g} days",
                            e.src,
                            t,
                        ),
                    )
            if t > last:
                st.logins[e.user][net] = t
        g = st.good.get(e.src).unwrap_or(0.0)
        if t > g:
            st.good[e.src] = t
    if e.rule in ACCOUNT_RULES:
        if once_a_day(st, f"acct|{host}|{e.rule}|{e.user}", now):
            var what = e.rule.replace("_", " ")
            if e.detail != "":
                what += ": " + e.detail
            out.append(Finding("account_change", "MAJOR", h, e.user, f"{e.user}: {what}", "", t))
    if e.rule in WEB_ATTACK_RULES and e.status >= 200 and e.status < 300:
        sizes = st.catchall.get(host).unwrap_or({})
        scanned_web = scanned_note(st, c, e.src, e.t)
        if not (str(e.size) in sizes) and not web_allowed(c, host, e.detail):
            if once_a_day(st, f"web|{host}|{e.rule}|{e.src}", now):
                out.append(
                    Finding(
                        "web_attack",
                        "MAJOR",
                        h,
                        e.src,
                        f"{e.rule.replace("web_", "")} from {e.src} answered {e.status} ({e.size} bytes) by {e.service}: {e.detail}" + (f"; after a scan: the address {scanned_web}" if scanned_web != "" else ""),
                        e.src,
                        t,
                    ),
                )
    return out

def detail_path(detail: str) -> str:
    """The path of a web event's request, its query cut: the detail is
    `METHOD TARGET [HIT]` (logs.pat's `web_event`).

    detail: the event's detail.
    returns: the path, "" when the detail has none.
    """
    ws = words(detail)
    if len(ws) < 2:
        return ""
    q = ws[1].find("?")
    return ws[1].byte_slice(0, q) if q >= 0 else ws[1]

def web_allowed(c: AttackConf, host: str, detail: str) -> bool:
    """Whether a web attack answered 2xx is one of `web_allow`'s
    exceptions: an entry for the machine (or `*`) whose prefix starts
    the request's path. A path that climbs (`..`, `%2e`) is never one:
    the server may resolve it outside the prefix.

    c: the settings (`web_allow`).
    host: the machine.
    detail: the event's detail.
    returns: true when no finding is raised for it.
    """
    path = detail_path(detail)
    if path == "" or path.contains("..") or path.lower().contains("%2e"):
        return false
    for x in c.web_allow:
        ws = words(x)
        if len(ws) == 2 and (ws[0] == "*" or ws[0] == host) and path.starts_with(ws[1]):
            return true
    return false

def learn_catchall(st: var AttackState, host: str, e: LogEvent):
    """Note the size of a 2xx answer to a scanner's path: a site that
    answers every path with the same page answers an attack with it
    too, and that answer is not an attack that worked.

    st: the memory.
    host: the machine.
    e: the event.
    """
    if e.rule == "web_scan" and e.status >= 200 and e.status < 300:
        if not (host in st.catchall):
            st.catchall[host] = {}
        st.catchall[host][str(e.size)] = e.last

def prune_state(st: var AttackState, c: AttackConf, now: float):
    """Forget what no rule looks at any more.

    st: the memory.
    c: the settings.
    now: the time.
    """
    window = max(c.brute_minutes, c.spread_minutes, c.login_minutes) * 60.0
    var fails: dict[str, list[Fail]] = {}
    for a, fs in st.fails.items():
        var kept: list[Fail] = []
        for f in fs:
            if now - f.t <= window:
                kept.append(f.clone())
        if len(kept) > 0:
            fails[a] = kept
    st.fails = fails
    var logins: dict[str, dict[str, float]] = {}
    for u, nets in st.logins.items():
        var kept2: dict[str, float] = {}
        for n, t in nets.items():
            if now - t <= c.new_address_days * 86400.0:
                kept2[n] = t
        if len(kept2) > 0:
            logins[u] = kept2
    st.logins = logins
    var good: dict[str, float] = {}
    for a, t in st.good.items():
        if now - t <= c.login_grace_days * 86400.0:
            good[a] = t
    st.good = good
    var alerted: dict[str, float] = {}
    for k, t in st.alerted.items():
        if now - t < 86400.0:
            alerted[k] = t
    st.alerted = alerted
    var catchall: dict[str, dict[str, float]] = {}
    for h, sizes in st.catchall.items():
        var kept3: dict[str, float] = {}
        for sz, t in sizes.items():
            if now - t <= 7.0 * 86400.0:
                kept3[sz] = t
        if len(kept3) > 0:
            catchall[h] = kept3
    st.catchall = catchall
    st.brute_posted = [t for t in st.brute_posted if now - t < 3600.0]
    prune_scans(st, c, now)

def prune_scans(st: var AttackState, c: AttackConf, now: float):
    """Forget the blocked packets past the scan rule's windows, and the
    scanners past `scan_ban_days` (a day at least); keep the
    `SCAN_MAX_TRACKED` and `SCAN_MAX_SCANNERS` seen last.

    st: the memory.
    c: the settings.
    now: the time.
    """
    pw = c.scan_minutes * 60.0
    hw = SWEEP_MINUTES * 60.0
    var tracks: dict[str, ScanTrack] = {}
    for a, x in st.tracks.items():
        if now - x.last > max(pw, hw):
            continue
        var y = ScanTrack()
        y.last = x.last
        for h, t in x.hosts.items():
            if now - t <= hw:
                y.hosts[h] = t
        for h, ps in x.ports.items():
            var kept: dict[str, float] = {}
            for p, t in ps.items():
                if now - t <= pw:
                    kept[p] = t
            if len(kept) > 0:
                y.ports[h] = kept
        for h, w in x.widest.items():
            if len(w) == 2 and now - w[1] <= pw:
                y.widest[h] = w.clone()
        tracks[a] = y
    if len(tracks) > SCAN_MAX_TRACKED:
        var order: list[(float, str)] = []
        for a, x in tracks.items():
            order.append((-x.last, a))
        var kept2: dict[str, ScanTrack] = {}
        for _t, a in sorted(order)[:SCAN_MAX_TRACKED]:
            kept2[a] = tracks[a].clone()
        tracks = move kept2
    st.tracks = move tracks
    keep = max(c.scan_ban_days, 1.0) * 86400.0
    var scanners: dict[str, Scanner] = {}
    for a, x in st.scanners.items():
        if now - x.last <= keep:
            scanners[a] = x.clone()
    if len(scanners) > SCAN_MAX_SCANNERS:
        var order2: list[(float, str)] = []
        for a, x in scanners.items():
            order2.append((-x.last, a))
        var kept3: dict[str, Scanner] = {}
        for _t, a in sorted(order2)[:SCAN_MAX_SCANNERS]:
            kept3[a] = scanners[a].clone()
        scanners = move kept3
    st.scanners = move scanners

def correlate(
    st: var AttackState,
    c: AttackConf,
    items: list[(str, LogEvent)],
    boot: dict[str, bool],
    now: float,
) -> list[Finding]:
    """The attacks a set of events shows, in their time order.

    st: the memory, updated.
    c: the settings.
    items: the events, each with its machine.
    boot: the machines in their first days of logs.
    now: the time.
    returns: the findings.
    """
    for h, e in items:
        learn_catchall(st, h, e)
    ordered = sorted(items, key = lambda x: x[1].t)
    var out: list[Finding] = []
    for h, e in ordered:
        out.extend(correlate_one(st, c, h, e, boot.get(h).unwrap_or(false), now))
    prune_state(st, c, now)
    return out

# ---- bans ------------------------------------------------------------------------------------

def fleet_addresses(data: str) -> list[str] throws IoError:
    """The addresses of the fleet's machines, from their profiles.

    data: the data directory.
    returns: the addresses, canonical.
    throws IoError: the machines cannot be listed.
    """
    var out: list[str] = []
    for h in list_machines(data):
        try:
            match read_profile(data, h):
                case Some(p):
                    for itf in jlist(jobj(p, "network"), "interfaces"):
                        for a in jlist(itf, "addresses"):
                            x = canon_ip(jstr(a, "address"))
                            if x != "" and not (x in out):
                                out.append(x)
                case None:
                    pass
        except ValueError:
            pass
    return out

def ban_exclusion(st: AttackState, c: AttackConf, addr: str, fleet: list[str], now: float) -> str:
    """Why an address is never banned.

    st: the memory (its successful logins).
    c: the settings (`never_ban`, `login_grace_days`).
    addr: the address.
    fleet: the fleet's addresses.
    now: the time.
    returns: the reason, "" when it may be banned.
    """
    k = special_kind(addr)
    if k != "":
        return k + " address"
    a = canon_ip(addr)
    if in_any(a, c.never_ban):
        return "in never_ban"
    if a in fleet:
        return "a fleet machine's address"
    match st.good.get(a):
        case Some(t):
            if now - t <= c.login_grace_days * 86400.0:
                return f"it logged in successfully on {utc_day(t)}"
        case None:
            pass
    return ""

def boot_hosts(data: str, c: AttackConf, now: float) -> dict[str, bool] throws IoError, ValueError:
    """The machines in their first days of logs.

    data: the data directory.
    c: the settings.
    now: the time.
    returns: true for each such machine.
    throws IoError: a status cannot be read.
    throws ValueError: a status is not JSON.
    """
    var out: dict[str, bool] = {}
    var names = log_machines(data)
    names.append(DASHBOARD_HOST)
    for h in names:
        s = load_status(data, h)
        out[h] = s.first_batch == 0.0 or now - s.first_batch < c.bootstrap_days * 86400.0
    return out

def jail_bans(
    st: var AttackState,
    c: AttackConf,
    items: list[(str, LogEvent)],
    fleet: list[str],
    now: float,
    news: var list[Ban],
    kept: var list[Finding],
    out: var list[(SecEvent, str)],
) -> list[Unban]:
    """The agents' local bans (`local_ban` events) made fleet bans: a
    brute force's for `ban_days`, raised as a brute force (once a day an
    address, `brute_alerts_per_hour` at most); a scanner's for
    `scan_ban_days`, silently. A ban imported from fail2ban is silent,
    and its fleet ban no longer than the time it has left. A ban that
    stays local (a jail with `fleet = false`, a fail2ban web jail's)
    makes no fleet ban. An address the server spares (ban_exclusion)
    is not banned: its local bans are lifted on every machine.

    st: the memory.
    c: the settings.
    items: the events, each with its machine.
    fleet: the fleet's addresses.
    now: the time.
    news: the bans made, appended to.
    kept: the findings kept, appended to.
    out: the attacks to raise, appended to.
    returns: the local bans to lift.
    """
    var lifted: list[Unban] = []
    for host, e in items:
        if e.rule != "local_ban" or e.src == "":
            continue
        r = ban_report(e)
        h = host_label(host)
        why = ban_exclusion(st, c, e.src, fleet, now)
        if why != "":
            lifted.append(Unban(e.src, now + min(r.seconds, LOCAL_MAX_SECONDS), why))
            eprint(f"vigipat server: {h}'s jail {r.jail} banned {e.src}: lifted, {why}")
            continue
        if not r.fleet:
            continue
        days = c.ban_days if r.kind == "brute_force" else c.scan_ban_days
        if days <= 0.0:
            continue
        var secs = days * 86400.0
        if r.imported:
            secs = min(secs, r.seconds)
        until = now + secs
        until_text = utc_iso(until).byte_slice(0, 16).replace("T", " ")
        what = f"banned on {h} by its jail {r.jail} for {duration_text(r.seconds)}"
        news.append(Ban(e.src, what, "jail " + r.jail, now, now, until, [host], r.kind))
        if r.kind == "scan" or r.imported or not once_a_day(st, "brute_force|" + e.src, now):
            continue
        f = Finding(
            "brute_force",
            "INFO",
            h,
            e.src,
            f"{e.src}: brute force, {what}; banned until {until_text} UTC",
            e.src,
            e.t,
        )
        kept.append(f.clone())
        if len(st.brute_posted) >= c.brute_alerts_per_hour:
            st.held.append(f.addr)
            continue
        st.brute_posted.append(now)
        out.append((SecEvent("logs", f.kind, f.host, f.subject, f.detail, utc_iso(f.t)), f.level))
    return lifted

def imported_web_ban(b: Ban) -> bool:
    """Whether a fleet ban was made of a fail2ban web jail's imported ban.

    b: the ban.
    returns: true when its author is `jail fail2ban:JAIL` and JAIL a web
        jail (fail2ban.pat's f2b_fleet false).
    """
    prefix = "jail fail2ban:"
    if not b.by.starts_with(prefix):
        return false
    return not f2b_fleet(b.by.byte_slice(prefix.byte_len(), b.by.byte_len()))

def drop_imported_web_bans(data: str) -> int throws IoError, ValueError:
    """Drop the fleet bans made of fail2ban's web jails (imported_web_ban):
    their filter counts legitimate errors with the intrusion attempts,
    so their bans stay local, on the machines that imported them. The
    agents' local bans stay: no lift is sent.

    data: the data directory.
    returns: the bans dropped.
    throws IoError: the bans cannot be read or written.
    throws ValueError: they are not JSON.
    """
    bans = load_bans(data)
    var kept: list[Ban] = []
    for b in bans:
        if not imported_web_ban(b):
            kept.append(b.clone())
    n = len(bans) - len(kept)
    if n > 0:
        save_bans(data, kept)
    return n

# ---- the imported local bans restored -------------------------------------------------------

# the file whose presence says the imported local bans were restored once
RESTORED_FLAG = "restore_local.done"

def restore_path(data: str, host: str) -> str:
    """A machine's imported local bans to restore.

    data: the data directory.
    host: the machine.
    returns: `<data>/logs/<host>/restore.json`.
    """
    return f"{logs_dir(data)}/{host}/restore.json"

def imported_local_bans(data: str, host: str, now: float) -> list[LocalBan] throws IoError:
    """The bans a machine imported from fail2ban and still in force, from
    the `local_ban` events it sent (its day files): each address once,
    with its latest end; kind and fleet as the event says (ban_report).

    data: the data directory.
    host: the machine.
    now: the time.
    returns: the bans, reported (no batch carries them again), sorted by
        address.
    throws IoError: a day file cannot be read.
    """
    d = f"{logs_dir(data)}/{host}"
    var by: dict[str, LocalBan] = {}
    if not exists(d):
        return []
    for name in sorted(list_dir(d)?):
        if not name.ends_with(".jsonl") or name.ends_with(".fw.jsonl"):
            continue
        for line in read_file(f"{d}/{name}")?.split("\n"):
            if not line.contains("local_ban"):
                continue
            try:
                e = log_event_of_json(json_loads(line))
                if e.rule != "local_ban" or e.src == "":
                    continue
                r = ban_report(e)
                a = canon_ip(e.src)
                until = e.t + r.seconds
                if not r.imported or not r.jail.starts_with("fail2ban:") or a == "" or until <= now:
                    continue
                match by.get(a):
                    case Some(old):
                        if old.until >= until:
                            continue
                    case None:
                        pass
                by[a] = LocalBan(a, r.jail, r.kind, e.t, until, true, true, r.fleet)
            except ValueError:
                pass
    var out: list[LocalBan] = []
    for a in sorted(list(by.keys())):
        out.append(by[a].clone())
    return out

def build_restore(data: str, host: str, now: float) -> int throws IoError:
    """Make a machine's restore list (imported_local_bans), which its
    agent gets once with its bans' list; no list when it has none.

    data: the data directory.
    host: the machine.
    now: the time.
    returns: the bans in it.
    throws IoError: a file failed.
    """
    bans = imported_local_bans(data, host, now)
    p = restore_path(data, host)
    if len(bans) == 0:
        if exists(p):
            remove(p)?
        return 0
    doc = JsonObject(
        {
            "id": JsonStr(f"{now:.0f}-{len(bans)}"),
            "bans": JsonArray([local_ban_json(b) for b in bans]),
        },
    )
    write_file(p + ".new", json_dumps(doc) + "\n")?
    rename(p + ".new", p)?
    return len(bans)

def restore_all(data: str, now: float) -> list[(str, int)] throws IoError:
    """Make every machine's restore list (build_restore).

    data: the data directory.
    now: the time.
    returns: each machine with the bans in its list.
    throws IoError: a file failed.
    """
    var out: list[(str, int)] = []
    for h in log_machines(data):
        out.append((h, build_restore(data, h, now)))
    return out

def restore_once(data: str, now: float) -> list[(str, int)] throws IoError:
    """Make every machine's restore list at the server's first start
    with them (RESTORED_FLAG absent), then leave the flag.

    data: the data directory.
    now: the time.
    returns: each machine with the bans in its list; none when the flag
        is there.
    throws IoError: a file failed.
    """
    flag = f"{data}/{RESTORED_FLAG}"
    if exists(flag):
        return []
    out = restore_all(data, now)
    write_file(flag, f"{now:.0f}\n")?
    return out

def restore_for(data: str, host: str, now: float, applied: str) -> Json throws IoError:
    """A machine's restore list as its bans' list carries it, until its
    agent says it applied it: the list is then dropped.

    data: the data directory.
    host: the machine.
    now: the time.
    applied: the id of the list the agent applied last, "" for none.
    returns: `{"id", "bans": [local bans]}`, the ended ones left out;
        JsonNull when there is none.
    throws IoError: the list cannot be read or removed.
    """
    p = restore_path(data, host)
    if not exists(p):
        return JsonNull
    var doc = JsonNull
    try:
        doc = json_loads(read_file(p)?)
    except ValueError:
        remove(p)?
        return JsonNull
    id = jget_str(doc, "id")
    if id == "" or id == applied:
        remove(p)?
        return JsonNull
    var arr: list[Json] = []
    for o in doc.get("bans").unwrap_or(JsonNull).as_list().unwrap_or([]):
        if local_ban_of_json(o).until > now:
            arr.append(o.clone())
    return JsonObject({"id": JsonStr(id), "bans": JsonArray(move arr)})

def spare_list(st: AttackState, c: AttackConf, now: float) -> list[str]:
    """The addresses the agents' jails spare: the fleet's, and those that
    logged in successfully within `login_grace_days`.

    st: the memory.
    c: the settings.
    now: the time.
    returns: them, sorted.
    """
    var out: set[str] = set()
    for a in st.fleet:
        out.add(a)
    for a, t in st.good.items():
        if now - t <= c.login_grace_days * 86400.0:
            out.add(a)
    return sorted(list(out))

def spare_path(data: str) -> str:
    """The addresses the bans spare, for the agents.

    data: the data directory.
    returns: `<data>/spare.json`.
    """
    return data + "/spare.json"

def save_spare(data: str, addrs: list[str]) throws IoError:
    """Keep the addresses the bans spare, when they changed.

    data: the data directory.
    addrs: them.
    throws IoError: the file cannot be written.
    """
    text = json_dumps(JsonObject({"spare": jstr_list(addrs)})) + "\n"
    p = spare_path(data)
    if exists(p) and read_file(p).unwrap_or("") == text:
        return
    write_file(p + ".new", text)?
    rename(p + ".new", p)?

def load_spare(data: str) -> list[str]:
    """The addresses the bans spare.

    data: the data directory.
    returns: them, none when the file is missing or unreadable.
    """
    p = spare_path(data)
    if not exists(p):
        return []
    try:
        return strs_of(json_loads(read_file(p)?), "spare")
    except IoError:
        return []
    except ValueError:
        return []
    return []

def attack_step(
    data: str,
    c: AttackConf,
    now: float,
) -> (list[(SecEvent, str)], str) throws IoError, ValueError:
    """Correlate the pending events: the attacks to raise, the bans
    made. A scanner is banned for `scan_ban_days`, silently: no attack
    is raised for it.

    data: the data directory.
    c: the settings.
    now: the time.
    returns: the attacks to raise, each as an event with its level, and
        a summary to post of the brute-force attacks not raised one by
        one ("" for none).
    throws IoError: a file cannot be read or written.
    throws ValueError: a file is not JSON.
    """
    items = take_log_pending(data)
    var st = load_attack_state(data)
    var found: list[Finding] = []
    if len(items) > 0 and now - st.fleet_at >= FLEET_REFRESH:
        # the profiles are read again once an hour, not at every tick
        st.fleet = fleet_addresses(data)
        st.fleet_at = now
    if len(items) > 0:
        found = correlate(st, c, items, boot_hosts(data, c, now), now)
    var out: list[(SecEvent, str)] = []
    var news: list[Ban] = []
    fleet = st.fleet.clone()
    var kept: list[Finding] = []
    var scans = 0
    var scans_banned = 0
    for f0 in found:
        var f = f0.clone()
        if f.kind == "scan":
            # banned silently: the Attacks page and `vigipat bans list` show it
            scans += 1
            why = ban_exclusion(st, c, f.addr, fleet, now)
            var state = ""
            if why == "" and c.scan_ban_days > 0.0:
                until = now + c.scan_ban_days * 86400.0
                news.append(
                    Ban(
                        f.addr,
                        f.detail,
                        "rule scan",
                        now,
                        now,
                        until,
                        st.scanners.get(f.addr).map(lambda x: x.hosts).unwrap_or([f.host]),
                        "scan",
                    ),
                )
                scans_banned += 1
                state = f"banned until {utc_iso(until).byte_slice(0, 16).replace("T", " ")} UTC"
            elif why != "":
                state = "not banned: " + why
            else:
                state = "not banned: scan_ban_days is 0"
            if f.addr in st.scanners:
                st.scanners[f.addr].ban = state
            continue
        if f.kind == "brute_force":
            why = ban_exclusion(st, c, f.addr, fleet, now)
            if why == "" and c.ban_days > 0.0:
                until = now + c.ban_days * 86400.0
                news.append(
                    Ban(
                        f.addr,
                        f.detail,
                        "rule brute_force",
                        now,
                        now,
                        until,
                        [f.host],
                        "brute_force",
                    ),
                )
                f.detail += f"; banned until {utc_iso(until).byte_slice(0, 16).replace("T", " ")} UTC"
                eprint(f"vigipat server: banned {f.addr} until {utc_iso(until)}: {f.detail}")
            elif why != "":
                f.detail += f"; not banned: {why}"
            if len(st.brute_posted) >= c.brute_alerts_per_hour:
                st.held.append(f.addr)
                kept.append(f.clone())
                continue
            st.brute_posted.append(now)
        kept.append(f.clone())
        out.append((SecEvent("logs", f.kind, f.host, f.subject, f.detail, utc_iso(f.t)), f.level))
    if len(kept) > 0:
        fd = logs_dir(data) + "/_findings"
        makedirs(fd)?
        var by_day: dict[str, list[str]] = {}
        for f in kept:
            d = utc_day(f.t)
            if not (d in by_day):
                by_day[d] = []
            by_day[d].append(json_dumps(finding_json(f)))
        for d, lines in by_day.items():
            append_lines(f"{fd}/{d}.jsonl", lines)
    lifted = jail_bans(st, c, items, fleet, now, news, kept, out)
    var summary = ""
    if len(st.held) > 0 and now - st.last_summary >= 3600.0:
        shown = ", ".join(st.held[:20])
        more = f" and {len(st.held) - 20} more" if len(st.held) > 20 else ""
        summary = f"[brute force] {len(st.held)} more addresses in the last hour, not posted one by one: {shown}{more}. The Attacks page lists them."
        st.held = []
        st.last_summary = now
    save_attack_state(data, st)
    save_spare(data, spare_list(st, c, now))
    if len(lifted) > 0:
        var ub = load_unbans(data, now)
        for u in lifted:
            put_unban(ub, u.addr, u.until, u.why)
        save_unbans(data, ub)
    if scans > 0:
        eprint(f"vigipat server: {scans} scanners found, {scans_banned} banned")
    if len(news) > 0:
        var bans = load_bans(data)
        put_bans(bans, news, c.max_bans, now)
        save_bans(data, bans)
    return (out, summary)

# ---- `vigipat events status` -------------------------------------------------------------------

def status_line(host: str, s: LogStatus, now: float) -> str:
    """A machine's line of `vigipat events status`.

    host: the machine.
    s: its reader's status.
    now: the time.
    returns: `NAME  LAST  AGE  sources=...  missing=...  errors=N
        bans=STATE  jails=N  local=N  fail2ban=STATE`; LAST `never` and
        AGE `-` for a machine that sent no batch; `jails=-` for one
        whose jails do not run.
    """
    if s.last_batch == 0.0:
        return f"{host}  never  -  sources=-  missing=-  errors=0  bans=-  jails=-"
    age = (now - s.last_batch) / 60.0
    src = ",".join([x.replace(" ", "") for x in s.sources]) if len(s.sources) > 0 else "-"
    miss = ",".join(s.missing) if len(s.missing) > 0 else "-"
    var jails = "  jails=-"
    if s.jails >= 0:
        jails = f"  jails={s.jails}  local={s.local_bans}  fail2ban={s.fail2ban if s.fail2ban != "" else "-"}"
    return (
        f"{host}  {utc_iso(s.last_batch)}  {age:.1f}  sources={src}  missing={miss}  errors={len(s.errors)}  bans={s.bans if s.bans != "" else "-"}"
        + jails
    )

def events_status(data: str, now: float) -> list[str] throws IoError, ValueError:
    """`vigipat events status`: every machine that sent a profile or a
    batch, one line each (status_line), then each reader's errors.

    data: the data directory.
    now: the time.
    returns: the lines.
    throws IoError: a file cannot be read.
    throws ValueError: a status is not JSON.
    """
    var names = log_machines(data)
    for h in list_machines(data):
        if not (h in names):
            names.append(h)
    var out: list[str] = []
    var errs: list[str] = []
    for h in sorted(names):
        s = load_status(data, h)
        out.append(status_line(h, s, now))
        for e in s.errors:
            errs.append(f"  {h}: {e}")
    if len(errs) > 0:
        out.append("errors:")
        out.extend(errs)
    return out

def read_findings(data: str, since: float) -> list[Finding] throws IoError:
    """The findings since a time, the latest first.

    data: the data directory.
    since: the time.
    returns: them.
    throws IoError: a file cannot be read.
    """
    d = logs_dir(data) + "/_findings"
    var out: list[Finding] = []
    if not exists(d):
        return out
    first = utc_day(since)
    for name in list_dir(d)?:
        if name.byte_slice(0, min(10, name.byte_len())) < first:
            continue
        for line in read_file(d + "/" + name)?.split("\n"):
            if line.trim() == "":
                continue
            try:
                f = finding_of_json(json_loads(line))
                if f.t >= since:
                    out.append(f)
            except ValueError:
                pass
    return sorted(out, key = lambda f: -f.t)

def read_hours(
    data: str,
    since: float,
    now: float,
    with_src: bool,
) -> (dict[str, int], dict[str, SrcCount]) throws IoError:
    """The counts of the hours since a time, summed.

    data: the data directory.
    since: the time.
    now: the time now.
    with_src: whether the addresses' counts are read too.
    returns: the counts by `host|rule`, and by address.
    throws IoError: a file cannot be read.
    """
    var rules: dict[str, int] = {}
    var srcs: dict[str, SrcCount] = {}
    var t = since
    while t <= now + 3600.0:
        p = hour_path(data, utc_hour(t))
        t += 3600.0
        if not exists(p):
            continue
        try:
            j = json_loads(read_file(p)?)
            if with_src:
                r, s = read_hour(j)
                for k, n in r.items():
                    rules[k] = rules.get(k).unwrap_or(0) + n
                for a, cnt in s.items():
                    if not (a in srcs):
                        srcs[a] = cnt.clone()
                    else:
                        srcs[a].fails += cnt.fails
                        srcs[a].blocks += cnt.blocks
                        srcs[a].web += cnt.web
                        srcs[a].errors += cnt.errors
                        srcs[a].logins += cnt.logins
                        for h in cnt.hosts:
                            if not (h in srcs[a].hosts):
                                srcs[a].hosts.append(h)
            else:
                for k, v in j.get("rules").unwrap_or(JsonNull).as_dict().unwrap_or({}).items():
                    rules[k] = rules.get(k).unwrap_or(0) + v.as_int().unwrap_or(0)
        except ValueError:
            pass
    return (rules, srcs)
