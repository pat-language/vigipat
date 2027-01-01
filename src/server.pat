"""`vigipat server`: the listeners, the scheduler and the Zulip reader,
on one event loop.

- **Listeners.** Each `listen` address serves the API (web.pat), over
  TLS with `[tls]`, plain HTTP on the loopback otherwise.
- **The scheduler**, every `TICK` seconds: the security events of the
  profiles received go to the acknowledgement rules; the agents' log
  events are correlated into attacks, raised as alerts, and the
  brute-forcing addresses banned (attacks.pat); the feeds are
  fetched and loaded once a day at `[alerts] feeds_at`; every machine is
  re-assessed after a load, after profiles were received and after the
  dashboard's settings changed (settings.pat, read at each tick), its alerts
  reconciled, the dashboard written; the alerts' clock runs (repeats,
  delays, escalations), and the digest is made at `digest_at`. The
  notices are then posted on Zulip, and the escalations e-mailed.
- **The Microsoft 365 connector**, every `[m365] poll_minutes`: the
  audit log's new records, their events to the acknowledgement rules.
- **The Zulip reader** long-polls the stream's messages and reactions
  and records the acknowledgements.

The heavy work (the feeds, the assessment) runs on the thread pool,
so the listeners keep answering. The alerts' state is read, changed
and written with no wait in between, so the tasks never interleave
inside a change.
"""

from std.json import Json, JsonNull, json_loads, json_dumps
from std.net import Conn, TlsConn, Listener, TlsListener, listen, tls_listen
from std.future import spawn_local, block_on, sleep, gather
from std.task import spawn_blocking
from config import Config
from conn import plain_stream, tls_stream
from web import Site, serve_conn, pending_dir, take_ack_replies
from store import append_capped, EVENTS_LOG_CAP
from patterns import fetch_patterns
from settings import effective_config, take_reassess
from report import MachineReport, assess_machines
from feeds import fetch_feeds, load_feeds
from levels import level_rank
from alerts import (
    AlertState,
    Alert,
    Notice,
    AckResult,
    load_state,
    save_state,
    group_findings,
    reconcile,
    raise_event,
    resolve_event,
    raise_attack,
    tick,
    mark_posted,
    digest_due,
    feeds_due,
    make_digest,
    ack_by_message,
    ack_by_id,
    ack_request,
    ack_groups,
    quoted_messages,
)
from events import SecEvent, event_of_json, event_json
from attacks import attack_step, drop_imported_web_bans, restore_once
from m365 import M365, load_m365, load_cursor, save_cursor, poll
from messages import notice_text, ack_replies, group_ack_text, mail_subject, mail_body
from dashboard import dashboard_page
from zulip import (
    Zulip,
    ZulipUser,
    load_zulip,
    post_message,
    own_id,
    get_user,
    register_queue,
    get_events,
)
from mail import Smtp, load_smtp, send_mail
from osv import jstr, jlist, jobj

# the scheduler's period, seconds
TICK = 15.0

# the seconds a connection may wait for its client, the TLS handshake
# included
CONN_TIMEOUT = 60.0

def now_s() -> float:
    """The time now.

    returns: seconds since the epoch.
    """
    return float(time_ns()) / 1000000000.0

def log(msg: str):
    """A line of the server's log (stderr, journald's).

    msg: the line.
    """
    eprint("vigipat server: " + msg)

# ---- the listeners -------------------------------------------------------------------------

async def serve_quietly_plain(site: Site, c: own Conn):
    """Serve a plain connection; a client that goes away ends it
    silently.

    site: the server.
    c: the connection.
    """
    try:
        await serve_conn(site, plain_stream(move c))
    except IoError:
        pass

async def serve_quietly_tls(site: Site, c: own TlsConn, name: str):
    """Serve a TLS connection, its handshake first; a failed handshake
    is logged, a client that goes away ends it silently.

    site: the server.
    c: the connection.
    name: the listener's address, for the log.
    """
    try:
        await serve_conn(site, tls_stream(move c))
    except IoError as e:
        if e.message().starts_with("tls"):
            log(f"{name}: {e.message()}")

async def accept_plain(site: Site, l: Listener) throws IoError:
    """Accept plain connections, each served in a task of its own,
    which `CONN_TIMEOUT` cuts off like the TLS ones: a client that
    stays silent holds only its own task.

    site: the server.
    l: the listener.
    throws IoError: accepting failed.
    """
    while true:
        var c = await l.accept()
        c.set_timeout(CONN_TIMEOUT)
        spawn_local(serve_quietly_plain(site, move c)).detach()

async def accept_tls(site: Site, l: TlsListener, name: str) throws IoError:
    """Accept TLS connections, each served in a task of its own, which
    runs its handshake: a client that stays silent holds only its own
    task, until `CONN_TIMEOUT` cuts it off.

    site: the server.
    l: the listener.
    name: its address, for the log.
    throws IoError: never: each failure is logged.
    """
    while true:
        try:
            var c = await l.accept()
            c.set_timeout(CONN_TIMEOUT)
            spawn_local(serve_quietly_tls(site, move c, name)).detach()
        except IoError as e:
            log(f"{name}: {e.message()}")

def is_loopback(h: str) -> bool:
    """Whether an address is the loopback.

    h: the address.
    returns: true when it is.
    """
    return h == "127.0.0.1" or h == "localhost" or h == "::1"

# ---- the scheduler -------------------------------------------------------------------------

def take_pending(data: str) -> (list[str], list[SecEvent]) throws IoError:
    """The machines whose profiles came since the last tick, and their
    events; the marks are removed.

    data: the data directory.
    returns: the machines and the events.
    throws IoError: a mark cannot be read or removed.
    """
    d = pending_dir(data)
    var hosts: list[str] = []
    var evs: list[SecEvent] = []
    if not exists(d):
        return (hosts, evs)
    for name in list_dir(d)?:
        if not name.ends_with(".jsonl"):
            continue
        p = d + "/" + name
        hosts.append(name.byte_slice(0, name.byte_len() - 6))
        for line in read_file(p)?.split("\n"):
            if line.trim() != "":
                try:
                    evs.append(event_of_json(json_loads(line)))
                except ValueError:
                    log(f"{p}: a line is not JSON")
        remove(p)?
    return (hosts, evs)

def assess_all(c: Config) -> (list[MachineReport], Json) throws IoError, ValueError:
    """Assess every machine (on the thread pool).

    c: the configuration.
    returns: the reports and the index's meta data.
    throws IoError: a file cannot be read.
    throws ValueError: a file is not valid.
    """
    rs, meta, _titles = assess_machines(c, [])
    return (rs, meta)

def run_feeds(c: Config) -> str throws IoError, ValueError:
    """Fetch and load the feeds (on the thread pool).

    c: the configuration.
    returns: what was done, in words.
    throws IoError: a download or a file failed.
    throws ValueError: a feed is not valid.
    """
    t0 = perf_counter()
    n = len(fetch_feeds(c))
    load_feeds(c)
    return f"{n} feeds fetched and loaded in {perf_counter() - t0:.0f} s"

async def scheduler_step(
    site: Site,
    z: Option[Zulip],
    smtp: Option[Smtp],
    assess: bool,
) throws IoError, ValueError:
    """One tick of the scheduler.

    site: the server.
    z: the Zulip bot, None to log the messages only.
    smtp: the e-mail account, None to log the escalations only.
    assess: re-assess every machine even with no new profile (the
        first tick).
    throws IoError: a state file cannot be read or written.
    throws ValueError: a state file is not valid.
    """
    c = effective_config(site.config)
    data = site.data
    var notices: list[Notice] = []
    hosts, evs = take_pending(data)
    now = now_s()
    offset = local_utc_offset(int(now))
    var st = load_state(data)
    if st.last_feeds == 0.0 and exists(c.index_dir() + "/meta.json"):
        # a first start on an index already loaded: the next daily time
        st.last_feeds = mtime(c.index_dir() + "/meta.json")?
    var resolved: set[str] = set()
    for e in evs:
        notices.extend(raise_event(st, e, c.rules, now))
        closes, ids = resolve_event(st, e, now)
        notices.extend(closes)
        for id in ids:
            resolved.add(id)
    if len(resolved) > 0:
        # an event opened and undone before its question was posted: no question
        notices = [n.clone() for n in notices if not (n.kind == "ack_ask" and n.alert.id in resolved)]
    var attacked = false
    try:
        attacks, summary = attack_step(data, c.attacks, now)
        for item in attacks:
            ae, level = item.clone()
            notices.extend(raise_attack(st, ae, level, c.rules, now))
            attacked = true
        if summary != "":
            var sa = Alert(
                "",
                "fleet|brute_force|summary",
                "fleet",
                "attack",
                "INFO",
                "brute_force",
                "",
            )
            sa.reasons = [summary]
            notices.append(Notice("attack", sa))
    except IoError as e:
        log("attacks: " + e.message())
    except ValueError as e:
        log("attacks: " + e.message())
    run_feeds_now = feeds_due(st, now, offset, c.alerts.feeds_at)
    if run_feeds_now:
        st.last_feeds = now
    save_state(data, st)
    var need = assess or len(hosts) > 0 or attacked
    if take_reassess(data):
        log("settings changed: every machine re-assessed")
        need = true
    if run_feeds_now:
        try:
            cc = c.clone()
            log(await spawn_blocking(run_feeds(cc)))
            need = true
        except IoError as e:
            log("feeds: " + e.message())
        except ValueError as e:
            log("feeds: " + e.message())
        if c.patterns_url != "":
            try:
                log(await spawn_blocking(fetch_patterns(c.patterns_url, data)))
            except IoError as e:
                log("patterns: " + e.message())
            except ValueError as e:
                log("patterns: " + e.message())
    if need:
        try:
            cc = c.clone()
            rs, meta = await spawn_blocking(assess_all(cc))
            t = now_s()
            var st2 = load_state(data)
            for r in rs:
                if r.note == "":
                    notices.extend(reconcile(st2, r.host, group_findings(r), t))
            save_state(data, st2)
            write_file(data + "/dashboard.html.new", dashboard_page(rs, st2, meta, t))?
            rename(data + "/dashboard.html.new", data + "/dashboard.html")?
        except IoError as e:
            log("assessment: " + e.message())
        except ValueError as e:
            log("assessment: " + e.message())
    t2 = now_s()
    var st3 = load_state(data)
    notices.extend(tick(st3, t2, c.alerts.repeat_hours, c.alerts.escalate_hours))
    if (
        c.alerts.digest_at != ""
        and digest_due(st3, t2, local_utc_offset(int(t2)), c.alerts.digest_at)
    ):
        notices.extend(make_digest(st3, t2))
    save_state(data, st3)
    await deliver(site, z, smtp, notices)

async def email_escalation(s: Smtp, to: list[str], subject: str, body: str, id: str):
    """E-mail an escalation; the outcome is logged.

    s: the account.
    to: the recipients.
    subject: the subject.
    body: the text.
    id: the alert's id.
    """
    try:
        await send_mail(s, to, subject, body, now_s())
        log(f"escalation of {id} e-mailed to {", ".join(to)}")
    except IoError as e:
        log(f"escalation of {id}: {e.message()}")

def below_zulip(a: Alert, kind: str, min_level: str) -> bool:
    """Whether a notice stays off Zulip: its alert's level is below
    `zulip_min_level`. The digest and the events to acknowledge are
    posted whatever the setting.

    a: the notice's alert.
    kind: the notice's kind.
    min_level: the lowest level posted.
    returns: true to leave it on the dashboard only.
    """
    if kind == "digest" or a.level == "ACKNOWLEDGE" or a.level == "":
        return false
    return level_rank(a.level) > level_rank(min_level)

async def deliver(
    site: Site,
    z: Option[Zulip],
    smtp: Option[Smtp],
    notices: list[Notice],
) throws IoError, ValueError:
    """Post the notices on Zulip and e-mail the escalations. A post that
    fails is logged and counts as posted: a CRITICAL alert is tried
    again at its next repetition, and escalated by e-mail meanwhile.

    site: the server.
    z: the Zulip bot, None to log the messages only.
    smtp: the e-mail account, None to log the escalations only.
    notices: the notices.
    throws IoError: the state file cannot be read or written.
    throws ValueError: the state file is not valid.
    """
    c = site.config
    for n in notices:
        a = n.alert
        if n.kind == "escalate":
            if len(c.mail.to) == 0:
                log(f"escalation of {a.id} not e-mailed: [email] to is empty")
                continue
            match smtp:
                case Some(s):
                    # the connection's reads and writes have a time limit
                    # (mail.pat, pat gap 17 closed by Conn.set_timeout),
                    # so a stalled server holds only this await
                    await email_escalation(s.clone(), c.mail.to.clone(), mail_subject(a, c.alerts.language), mail_body(a, c.alerts.language), a.id)
                case None:
                    log(
                        f"escalation of {a.id} not e-mailed (no account): {mail_subject(a, c.alerts.language)}",
                    )
            continue
        if below_zulip(a, n.kind, c.alerts.zulip_min_level):
            continue
        text = notice_text(n, c.alerts.language)
        topic = c.zulip.digest_topic if n.kind == "digest" else a.host
        var id = 0
        match z:
            case Some(bot):
                try:
                    id = await post_message(bot, topic, text)
                except IoError as e:
                    log(f"zulip: {e.message()}")
            case None:
                log(f"[{topic}] {text}")
        if n.kind != "digest":
            var st = load_state(site.data)
            mark_posted(st, a.id, id, now_s())
            save_state(site.data, st)
    # several alerts to acknowledge in a topic: one line acknowledges them all
    for topic2, ids in ack_groups(notices):
        await post_text(z, topic2, group_ack_text(ids, c.alerts.language))
    for topic3, text3 in take_ack_replies(site.data):
        await post_text(z, topic3, text3)

async def post_text(z: Option[Zulip], topic: str, text: str):
    """Post a message that carries no alert; a failure is logged.

    z: the Zulip bot, None to log the message only.
    topic: the topic.
    text: the message.
    """
    match z:
        case Some(bot):
            try:
                await post_message(bot, topic, text)
            except IoError as e:
                log(f"zulip: {e.message()}")
        case None:
            log(f"[{topic}] {text}")

async def scheduler(site: Site, z: Option[Zulip], smtp: Option[Smtp]):
    """The scheduler's loop.

    site: the server.
    z: the Zulip bot.
    smtp: the e-mail account.
    """
    var first = true
    while true:
        try:
            await scheduler_step(site, z, smtp, first)
        except IoError as e:
            log("scheduler: " + e.message())
        except ValueError as e:
            log("scheduler: " + e.message())
        first = false
        await sleep(TICK)

# ---- the Microsoft 365 connector ----------------------------------------------------------

def keep_events(data: str, evs: list[SecEvent]) throws IoError:
    """Append events to `<data>/events.jsonl`, bound to `EVENTS_LOG_CAP`
    bytes (append_capped).

    data: the data directory.
    evs: the events.
    throws IoError: the file cannot be written.
    """
    var text = ""
    for e in evs:
        text += json_dumps(event_json(e)) + "\n"
    append_capped(data + "/events.jsonl", text, EVENTS_LOG_CAP)

async def m365_step(
    site: Site,
    z: Option[Zulip],
    smtp: Option[Smtp],
    m: var M365,
) throws IoError, ValueError:
    """One poll of the audit log: its events kept, raised, delivered,
    and then the cursor advanced.

    site: the server.
    z: the Zulip bot.
    smtp: the e-mail account.
    m: the app (its token is kept).
    throws IoError: the token, or a state file, failed.
    throws ValueError: a state file is not valid.
    """
    c = effective_config(site.config)
    var cur = load_cursor(site.data)
    now = now_s()
    evs, blobs, recs, failed = await poll(
        m,
        c.m365.content_types,
        cur,
        now,
        c.m365.name,
        c.m365.admins,
    )
    if failed != "":
        log("m365: " + failed)
    if len(evs) > 0:
        log(f"m365: {blobs} blobs, {recs} records, {len(evs)} events")
        keep_events(site.data, evs)
        var st = load_state(site.data)
        var notices: list[Notice] = []
        t = now_s()
        for e in evs:
            notices.extend(raise_event(st, e, c.rules, t))
        save_state(site.data, st)
        await deliver(site, z, smtp, notices)
    save_cursor(site.data, cur, now)

async def m365_loop(site: Site, z: Option[Zulip], smtp: Option[Smtp], app: M365):
    """The connector's loop.

    site: the server.
    z: the Zulip bot.
    smtp: the e-mail account.
    app: the app.
    """
    var m = app.clone()
    while true:
        try:
            await m365_step(site, z, smtp, m)
        except IoError as e:
            log("m365: " + e.message())
        except ValueError as e:
            log("m365: " + e.message())
        await sleep(site.config.m365.poll_minutes * 60.0)

# ---- the Zulip reader ----------------------------------------------------------------------

def ack_targets(
    ev: Json,
    me: int,
    emoji: str,
) -> (int, list[int], list[str], list[str], str) throws ValueError:
    """What a Zulip event acknowledges.

    ev: the event.
    me: the bot's user id (its own messages and reactions are passed
        over).
    emoji: the reaction that acknowledges, "" for none (default-deny:
        a reaction acknowledges only when ack_emoji names it).
    returns: the user's id (0: nothing to do), the messages it
        acknowledges (a reaction, a quote), the alert ids (`ack A12`,
        `ack A34-A43`), the ranges refused (ack_request), and the topic
        to answer in ("" for the alert's).
    throws ValueError: never; the event's fields are read leniently.
    """
    t = jstr(ev, "type")
    if t == "reaction":
        user = jobj(ev, "user_id").as_int().unwrap_or(0)
        if jstr(ev, "op") != "add" or user == me:
            return (0, [], [], [], "")
        if emoji == "" or jstr(ev, "emoji_name") != emoji:
            return (0, [], [], [], "")
        return (user, [jobj(ev, "message_id").as_int().unwrap_or(0)], [], [], "")
    if t == "message":
        m = jobj(ev, "message")
        user = jobj(m, "sender_id").as_int().unwrap_or(0)
        if user == me or jstr(m, "type") != "stream":
            return (0, [], [], [], "")
        content = jstr(m, "content")
        ids, problems = ack_request(content)
        return (user, quoted_messages(content), ids, problems, jstr(m, "subject"))
    return (0, [], [], [], "")

async def handle_event(site: Site, z: Zulip, ev: Json, me: int) throws IoError, ValueError:
    """Record the acknowledgements of one Zulip event and answer them.

    site: the server.
    z: the bot.
    ev: the event.
    me: the bot's user id.
    throws IoError: a call or the state file failed.
    throws ValueError: the state file is not valid.
    """
    c = site.config
    user_id, msgs, ids, problems, topic = ack_targets(ev, me, c.zulip.ack_emoji)
    if user_id == 0 or (len(msgs) == 0 and len(ids) == 0 and len(problems) == 0):
        return
    u = await get_user(z, user_id)
    addrs = u.addresses()
    var results: list[AckResult] = []
    var st = load_state(site.data)
    now = now_s()
    lowered = [x.lower() for x in c.zulip.ack_users]
    for m in msgs:
        results.append(ack_as(st, addrs, lowered, now, m, ""))
    for id in ids:
        results.append(ack_as(st, addrs, lowered, now, 0, id))
    save_state(site.data, st)
    who = u.name if u.name != "" else (addrs[0] if len(addrs) > 0 else f"user {user_id}")
    for r in results:
        if r.outcome == "acked":
            log(f"{r.alert.id} acknowledged by {r.alert.acked_by}")
        elif r.outcome == "refused":
            log(f"{r.alert.id}: {who} may not acknowledge it")
    # one answer per topic for a whole group
    for t, text in ack_replies(results, problems, who, topic, c.alerts.language):
        await post_message(z, t, text)

def ack_as(
    st: var AlertState,
    addrs: list[str],
    ack_users: list[str],
    now: float,
    message: int,
    id: str,
) -> AckResult:
    """Acknowledge for a user known by several addresses: the first
    allowed one is recorded.

    st: the state.
    addrs: the user's addresses, lower case.
    ack_users: who may acknowledge CRITICAL vulnerability alerts.
    now: the time.
    message: the message acknowledged, 0 for none.
    id: the alert id acknowledged, "" for none.
    returns: the result.
    """
    var last = AckResult("none", Alert("", "", "", "", "", "", ""))
    for a in addrs:
        var r = AckResult("none", Alert("", "", "", "", "", "", ""))
        if message > 0:
            r = ack_by_message(st, message, a, ack_users, now)
        else:
            r = ack_by_id(st, id, a, ack_users, now)
        if r.outcome != "refused":
            return r.clone()
        last = r.clone()
    return last.clone()

async def zulip_reader(site: Site, z: Zulip):
    """Read the stream's events for ever, registering a queue again when
    one expires or the server cannot be reached.

    site: the server.
    z: the bot.
    """
    var backoff = 5.0
    while true:
        try:
            me = await own_id(z)
            queue, first = await register_queue(z)
            log(f"zulip: reading {z.stream} (queue {queue})")
            backoff = 5.0
            var last = first
            while true:
                for ev in await get_events(z, queue, last):
                    last = max(last, jobj(ev, "id").as_int().unwrap_or(last))
                    try:
                        await handle_event(site, z, ev, me)
                    except IoError as e:
                        log("zulip event: " + e.message())
                    except ValueError as e:
                        log("zulip event: " + e.message())
        except IoError as e:
            log(f"zulip: {e.message()}; again in {backoff:.0f} s")
        await sleep(backoff)
        backoff = min(backoff * 2.0, 300.0)

# ---- the server ----------------------------------------------------------------------------

async def serve(site: Site, z: Option[Zulip], smtp: Option[Smtp]) throws IoError:
    """Open the listeners and run every loop.

    site: the server.
    z: the Zulip bot.
    smtp: the e-mail account.
    throws IoError: a listener cannot be opened.
    """
    c = site.config
    for host, port in c.listens:
        if c.tls_cert != "":
            l = tls_listen(host, port, c.tls_cert, c.tls_key)?
            log(f"listening on {host}:{l.port()} (TLS), data in {site.data}")
            spawn_local(accept_tls(site, move l, host)).detach()
        else:
            l2 = listen(host, port)?
            log(f"listening on {host}:{l2.port()} (plain HTTP), data in {site.data}")
            spawn_local(accept_plain(site, move l2)).detach()
    match z:
        case Some(bot):
            spawn_local(zulip_reader(site, bot.clone())).detach()
        case None:
            log("no [zulip] site: the alerts are logged only")
    if c.m365.env != "":
        try:
            app = load_m365(c.m365.env)
            log(
                f"m365: reading {", ".join(c.m365.content_types)} every {c.m365.poll_minutes:.0f} min",
            )
            spawn_local(m365_loop(site, z, smtp, app)).detach()
        except IoError as e:
            log(f"m365: {e.message()}: the connector is off")
    await scheduler(site, z, smtp)

def run_server(c: Config) throws IoError, ValueError:
    """Serve until stopped.

    c: the configuration.
    throws IoError: a listener or a credentials file failed.
    throws ValueError: plain HTTP on an address other than the loopback.
    """
    if c.tls_cert == "":
        for host, _port in c.listens:
            if not is_loopback(host):
                raise ValueError(
                    f"plain HTTP is served on the loopback only, not on '{host}': configure [tls]",
                )
    makedirs(c.data)?
    dropped = drop_imported_web_bans(c.data)
    if dropped > 0:
        log(f"{dropped} fleet bans of fail2ban's web jails dropped: they stay local")
    for host, n in restore_once(c.data, now_s()):
        if n > 0:
            log(f"{host}: {n} local bans imported from fail2ban, to restore")
    var z: Option[Zulip] = None
    if c.zulip.site != "":
        z = Some(load_zulip(c.zulip.site, c.zulip.env, c.zulip.stream))
    var smtp: Option[Smtp] = None
    if len(c.mail.to) > 0:
        if exists(c.mail.env):
            smtp = Some(load_smtp(c.mail.env))
        else:
            log(f"{c.mail.env} is missing: the escalations are logged only")
    block_on(serve(Site(c.data, c.clone()), z, smtp))
