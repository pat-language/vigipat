"""vigipat: one binary for the agent and the server.

The agent: `vigipat collect` prints this machine's exposure profile as
one JSON document; `vigipat agent` sends it to the server, as a
service. The server: `vigipat server` receives the profiles, posts the
alerts and serves the dashboard; `vigipat token add` makes an agent's
token, `vigipat feeds` fetches and loads the vulnerability feeds,
`vigipat report` gives the threats of the moment, `vigipat user`
manages the dashboard's users, `vigipat alerts
preview` the messages the alerts would post now, `vigipat events
status` the agents' log readers, `vigipat bans` the bans; `vigipat
logs FILE` shows the events the agent's rules find in a log file. Releases:
`vigipat release keygen` makes the signing key, `vigipat release sign`
signs a binary for the agents to update themselves from.
"""

from std.json import json_dumps, json_loads
from std.crypto import argon2id_hash
from agent import run_agent
from alerts import load_state, group_findings, reconcile, tick, make_digest, Notice
from messages import notice_text, mail_subject
from collect import collect, PROBES
from version import VERSION
from config import Config, load_config
from store import add_token, store_profile, valid_host
from feeds import fetch_feeds, load_feeds
from report import assess_machines, fleet_report, machine_report
from server import run_server
from settings import effective_config
from users import add_user, remove_user, read_users, parse_can
from release import keygen, sign_release, verify_manifest, RELEASE_PUB
from patterns import build_specs, patterns_text, sign_patterns, fetch_patterns, load_specs
from logs import jget_str
from m365 import M365Cursor, OVERLAP, load_m365, poll
from std.future import block_on
from attacks import (
    events_status,
    load_attack_state,
    ban_exclusion,
    fleet_addresses,
    build_restore,
    restore_all,
)
from bans import (
    Ban,
    BAN_KINDS,
    load_bans,
    save_bans,
    put_ban,
    drop_ban,
    active_bans,
    load_unbans,
    save_unbans,
    put_unban,
    drop_unban,
)
from jails import LOCAL_MAX_SECONDS
from netaddr import canon_ip
from logs import Decoder, journal_event, log_event_json, utc_iso
from logread import Source, Batch, line_event, web_service
from std.process import getuid, run_process

# the server commands that write the data directory
WRITERS = ["server", "token", "feeds", "store", "m365", "user", "bans"]

USAGE = "usage: vigipat collect [--compact] [probe ...]\n       vigipat agent --config FILE [--once]\n       vigipat server --config FILE\n       vigipat alerts preview --config FILE\n       vigipat m365 poll [HOURS] [--env FILE] --config FILE\n       vigipat password  (asks the dashboard's password, prints its hash)\n       vigipat token add HOST --config FILE\n       vigipat user add NAME --can view,machines,mitigations,acks|admin [--zulip EMAIL] --config FILE  (asks the password; reads it on stdin without a terminal)\n       vigipat user remove NAME --config FILE\n       vigipat user list --config FILE\n       vigipat events status --config FILE\n       vigipat bans list [--kind scan|brute_force|manual] --config FILE\n       vigipat bans add ADDR [--days N] [--reason TEXT] --config FILE\n       vigipat bans remove ADDR --config FILE\n       vigipat bans restore-local [MACHINE] --config FILE\n       vigipat logs FILE [syslog|web|journal]  (the events the agent's rules find in it)\n       vigipat feeds fetch --config FILE\n       vigipat feeds load --config FILE\n       vigipat report [HOST] [--all] --config FILE\n       vigipat store HOST PROFILE.json --config FILE\n       vigipat release keygen --key FILE\n       vigipat release sign --key FILE --binary BIN --platform PLATFORM --out DIR [--version V]\n       vigipat patterns build [--dir DIR] [--out DIR] [--key FILE]\n       vigipat patterns fetch --config FILE\n       vigipat patterns list --config FILE\n       vigipat version\nprobes: identity kernel packages network ssh accounts containers"

def run_collect(args: list[str]) -> int:
    """`vigipat collect`.

    args: the arguments after the command.
    returns: the exit status.
    """
    var compact = false
    var only: list[str] = []
    for a in args:
        if a == "--compact":
            compact = true
        elif a in PROBES:
            only.append(a)
        else:
            eprint(f"vigipat: unknown probe or option '{a}'")
            eprint(USAGE)
            return 2
    doc = collect(only)
    print(json_dumps(doc, indent = -1 if compact else 2))
    return 0

def server_command(
    cmd: str,
    rest: list[str],
    path: str,
    all: bool,
) -> int throws IoError, ValueError:
    """Run a server command.

    cmd: the command.
    rest: its words after the command, options removed.
    path: the configuration file.
    all: `--all` was given.
    returns: the exit status.
    throws IoError: a file or a socket failed.
    throws ValueError: a bad configuration or argument.
    """
    c = load_config(path)
    # a file root writes stays root's, mode 600 for the tokens, and the
    # server, which runs as its own user, can no longer read it
    if cmd in WRITERS and getuid() == 0:
        eprint(
            f"vigipat: run it as the server's user, not as root: sudo -u vigipat vigipat {cmd} ... (root's files in {c.data} lock the server out)",
        )
        return 2
    if cmd == "server" and len(rest) == 0:
        run_server(c)
        return 0
    if cmd == "token" and len(rest) == 2 and rest[0] == "add":
        token = add_token(c.data, rest[1])
        eprint(
            f"vigipat: a new token for {rest[1]} (shown once; its hash is kept in {c.data}/tokens.json):",
        )
        print(token)
        return 0
    if cmd == "feeds" and len(rest) == 1 and rest[0] == "fetch":
        for r in fetch_feeds(c):
            print(f"{r.name}: {r.bytes} bytes in {r.seconds:.1f} s -> {r.path}")
        return 0
    if cmd == "feeds" and len(rest) == 1 and rest[0] == "load":
        meta = load_feeds(c)
        print(json_dumps(meta, indent = 2))
        return 0
    if cmd == "user":
        return user_command(c, rest)
    if cmd == "report" and len(rest) <= 1:
        t0 = perf_counter()
        rs, meta, titles = assess_machines(effective_config(c), rest.clone())
        if len(rest) == 1:
            print(machine_report(rs[0], meta, titles, all))
        else:
            print(fleet_report(rs, meta, titles))
        eprint(f"vigipat: matched and assessed in {perf_counter() - t0:.1f} s")
        return 0
    if cmd == "events" and len(rest) == 1 and rest[0] == "status":
        for line in events_status(c.data, float(time_ns()) / 1000000000.0):
            print(line)
        return 0
    if cmd == "bans":
        return bans_command(effective_config(c), rest)
    if cmd == "m365" and len(rest) >= 1 and rest[0] == "poll":
        return m365_poll(c, rest[1:])
    if cmd == "alerts" and len(rest) == 1 and rest[0] == "preview":
        print(alerts_preview(effective_config(c)))
        return 0
    if cmd == "store" and len(rest) == 2:
        if not valid_host(rest[0]):
            raise ValueError(f"'{rest[0]}' is not a machine name")
        changes = store_profile(c.data, rest[0], json_loads(read_file(rest[1])?))
        print(f"{rest[0]}: {len(changes)} changes")
        for ch in changes:
            print("  " + ch)
        return 0
    eprint(USAGE)
    return 2

def ban_line(b: Ban) -> str:
    """A ban's line of `vigipat bans list`.

    b: the ban.
    returns: `ADDR  until ISO  KIND  by WHO  REASON`.
    """
    return f"{b.addr}  until {utc_iso(b.expires)}  {b.kind}  by {b.by}  {b.reason}"

def bans_command(c: Config, rest: list[str]) -> int throws IoError, ValueError:
    """`vigipat bans list [--kind scan|brute_force|manual]`, `bans add ADDR [--days N] [--reason TEXT]`,
    `bans remove ADDR`, `bans restore-local [MACHINE]`: the bans the
    agents apply (bans.pat). `add` refuses an address the rules never
    ban; `remove` also lifts the agents' local bans of the address and
    spares it from their jails for 60 days, which `add` ends;
    `restore-local` gives each machine (or one) the bans it imported
    from fail2ban again (attacks.pat's build_restore).

    c: the configuration in force.
    rest: the words after `bans`.
    returns: the exit status.
    throws IoError: the bans file failed.
    throws ValueError: a bad argument.
    """
    now = float(time_ns()) / 1000000000.0
    if len(rest) >= 1 and rest[0] == "list":
        var kind = ""
        if len(rest) == 3 and rest[1] == "--kind" and rest[2] in BAN_KINDS:
            kind = rest[2]
        elif len(rest) != 1:
            eprint(USAGE)
            return 2
        var n = 0
        for b in active_bans(load_bans(c.data), now):
            if kind == "" or b.kind == kind:
                print(ban_line(b))
                n += 1
        eprint(f"vigipat: {n} {kind + " " if kind != "" else ""}bans in force")
        return 0
    if len(rest) >= 1 and len(rest) <= 2 and rest[0] == "restore-local":
        var made: list[(str, int)] = []
        if len(rest) == 2:
            if not valid_host(rest[1]):
                raise ValueError(f"'{rest[1]}' is not a machine name")
            made = [(rest[1], build_restore(c.data, rest[1], now))]
        else:
            made = restore_all(c.data, now)
        for host, n in made:
            print(f"{host}: {n} local bans imported from fail2ban, to restore")
        return 0
    if len(rest) == 2 and rest[0] == "remove":
        addr = canon_ip(rest[1])
        if addr == "":
            raise ValueError(f"'{rest[1]}' is not an address")
        var bans = load_bans(c.data)
        dropped = drop_ban(bans, addr)
        if dropped:
            save_bans(c.data, bans)
        var ub = load_unbans(c.data, now)
        put_unban(ub, addr, now + LOCAL_MAX_SECONDS, "lifted by hand (vigipat bans remove)")
        save_unbans(c.data, ub)
        if dropped:
            eprint(f"vigipat: {addr} unbanned, its local bans lifted")
        else:
            eprint(f"vigipat: {addr} is not banned by the fleet; its local bans lifted")
        return 0
    if len(rest) >= 2 and rest[0] == "add":
        addr = canon_ip(rest[1])
        if addr == "":
            raise ValueError(f"'{rest[1]}' is not an address")
        var days = c.attacks.ban_days
        var reason = "banned by hand (vigipat bans add)"
        var i = 2
        while i + 1 < len(rest):
            if rest[i] == "--days":
                days = rest[i + 1].parse_float().unwrap_or(-1.0)
            elif rest[i] == "--reason":
                reason = rest[i + 1]
            else:
                eprint(USAGE)
                return 2
            i += 2
        if i != len(rest) or days <= 0.0:
            eprint(USAGE)
            return 2
        why = ban_exclusion(
            load_attack_state(c.data),
            c.attacks,
            addr,
            fleet_addresses(c.data),
            now,
        )
        if why != "":
            eprint(f"vigipat: {addr} is never banned: {why}")
            return 1
        var bans = load_bans(c.data)
        until = now + days * 86400.0
        put_ban(
            bans,
            Ban(addr, reason, "cli", now, now, until, [], "manual"),
            c.attacks.max_bans,
            now,
        )
        save_bans(c.data, bans)
        var ub2 = load_unbans(c.data, now)
        if drop_unban(ub2, addr):
            save_unbans(c.data, ub2)
        eprint(f"vigipat: {addr} banned until {utc_iso(until)}")
        return 0
    eprint(USAGE)
    return 2

def run_logs(args: list[str]) -> int throws IoError, ValueError:
    """`vigipat logs FILE [syslog|web|journal]`: the events the agent's
    rules find in a file, one JSON line each, coalesced as in a batch.

    args: the words after `logs`.
    returns: the exit status.
    throws IoError: the file cannot be read.
    throws ValueError: a bad argument.
    """
    if len(args) == 0 or len(args) > 2:
        eprint(USAGE)
        return 2
    path = args[0]
    var kind = "syslog"
    if len(args) == 2:
        kind = args[1]
    elif path.contains("access") or path.contains("lighttpd"):
        kind = "web"
    if kind != "syslog" and kind != "web" and kind != "journal":
        eprint(USAGE)
        return 2
    now = float(time_ns()) / 1000000000.0
    offset = local_utc_offset(int(now))
    var d = Decoder()
    var b = Batch()
    src = Source(kind if kind != "journal" else "syslog", path, web_service(path))
    var n = 0
    for line in read_file(path)?.split("\n"):
        if line.trim() == "":
            continue
        n += 1
        if kind == "journal":
            e, _cursor = journal_event(d, line)
            match e:
                case Some(x):
                    b.add(x, 1000000)
                case None:
                    pass
        else:
            match line_event(src, d, line, now, offset):
                case Some(x):
                    b.add(x, 1000000)
                case None:
                    pass
    evs = b.finished()
    for e in evs:
        print(json_dumps(log_event_json(e)))
    eprint(f"vigipat logs: {n} lines, {len(evs)} events")
    return 0

def stty(args: str) -> Option[str]:
    """`stty ARGS` on the controlling terminal (`/dev/tty`), whatever
    stdin is.

    args: stty's arguments.
    returns: what stty printed, or None without a terminal.
    """
    match run_process(["sh", "-c", f"stty {args} < /dev/tty 2>/dev/null"]):
        case Ok(o):
            if o.status == 0:
                return Some(o.out.trim_end())
        case Err(_):
            pass
    return None

def tty_say(text: str):
    """Write text on the terminal, without a newline (a prompt).

    text: the text.
    """
    match open("/dev/tty", "w"):
        case Ok(f):
            var t = f
            t.write(text)
        case Err(_):
            pass

def read_password(prompt: str, twice: bool) -> str throws IoError:
    """A password: typed on the terminal after a prompt, echo off, when
    there is a terminal; the first line of stdin otherwise (a pipe, `ssh`
    without `-t`).

    prompt: the prompt's words.
    twice: on a terminal, ask again and compare.
    returns: the password ("" when the two typings differ).
    throws IoError: stdin cannot be read.
    """
    match stty("-g"):  # pat gap 19
        case None:
            return read_line()?.trim_end()
        case Some(saved):
            stty("-echo")
            tty_say(f"{prompt}: ")
            pw = read_line()
            tty_say("\n")
            var again: Result[str, IoError] = Ok("")
            if twice and pw.is_ok():
                tty_say(f"{prompt} again: ")
                again = read_line()
                tty_say("\n")
            stty(saved)
            first = pw?.trim_end()
            if twice and again?.trim_end() != first:
                eprint("vigipat: the two passwords differ")
                return ""
            return first

def user_command(c: Config, rest: list[str]) -> int throws IoError, ValueError:
    """`vigipat user add NAME --can PERMS [--zulip EMAIL]`, `user remove NAME`, `user
    list`: the dashboard's users (users.pat). `add` reads the password
    on stdin; it replaces the password and permissions of a user that
    exists.

    c: the configuration.
    rest: the words after `user`.
    returns: the exit status.
    throws IoError: stdin or the users file failed.
    throws ValueError: a bad name or permission.
    """
    if len(rest) == 1 and rest[0] == "list":
        users = read_users(c.data)
        if len(users) == 0:
            print(f"no user: the dashboard's shared password_hash logs in, with the view permission only")
        for u in users:
            print(
                f"{u.name}  {",".join(u.can)}  {u.created}" + (f"  zulip {u.zulip}" if u.zulip != "" else ""),
            )
        return 0
    if len(rest) == 2 and rest[0] == "remove":
        if remove_user(c.data, rest[1]):
            eprint(f"vigipat: {rest[1]} removed")
            if len(read_users(c.data)) == 0:
                eprint("vigipat: no user left: the dashboard's shared password_hash logs in again")
            return 0
        eprint(f"vigipat: no user {rest[1]}")
        return 1
    if (
        (len(rest) == 4 or (len(rest) == 6 and rest[4] == "--zulip"))
        and rest[0] == "add"
        and rest[2] == "--can"
    ):
        can = parse_can(rest[3])
        zulip = rest[5] if len(rest) == 6 else ""
        pw = read_password(f"password for {rest[1]}", true)
        if pw == "":
            return 2
        if pw.byte_len() < 12:
            eprint("vigipat user: use 12 characters or more")
            return 2
        first = len(read_users(c.data)) == 0
        fresh = add_user(c.data, rest[1], argon2id_hash(pw), can, zulip)
        eprint(f"vigipat: {rest[1]} {"added" if fresh else "changed"}: {",".join(can)}")
        if first:
            eprint("vigipat: the dashboard's shared password_hash no longer logs in")
        return 0
    eprint(USAGE)
    return 2

def m365_poll(c: Config, args: list[str]) -> int throws IoError, ValueError:
    """`vigipat m365 poll [HOURS] [--env FILE]`: the events of the audit
    log's last hours (1 by default, 168 at most), printed; the server's
    cursor and alerts are left as they are.

    c: the configuration.
    args: the words after `poll`.
    returns: the exit status.
    throws IoError: the env file or a call failed.
    throws ValueError: a bad argument.
    """
    var env = c.m365.env if c.m365.env != "" else "/etc/vigipat/m365.env"
    var hours = 1.0
    var i = 0
    while i < len(args):
        if args[i] == "--env" and i + 1 < len(args):
            env = args[i + 1]
            i += 2
            continue
        match args[i].parse_float():
            case Some(h):
                hours = min(h, 168.0)
            case None:
                raise ValueError(f"'{args[i]}' is not a number of hours")
        i += 1
    var m = load_m365(env)
    now = float(time_ns()) / 1000000000.0
    var cur = M365Cursor()
    for ct in c.m365.content_types:
        cur.until[ct] = now - hours * 3600.0 + OVERLAP
    evs, blobs, recs, failed = block_on(
        poll(m, c.m365.content_types, cur, now, c.m365.name, c.m365.admins),
    )
    for e in evs:
        print(f"{e.at}  {e.kind}  {e.detail}")
    eprint(f"vigipat m365: {hours:g} h, {blobs} blobs, {recs} records, {len(evs)} events")
    if failed != "":
        eprint("vigipat m365: " + failed)
        return 1
    return 0

def alerts_preview(c: Config) -> str throws IoError, ValueError:
    """The messages the alerts would post now, from the stored profiles
    and the alerts' state, which is left as it is.

    c: the configuration.
    returns: the messages, each with its topic.
    throws IoError: a file cannot be read.
    throws ValueError: a file is not valid.
    """
    rs, _meta, _titles = assess_machines(c, [])
    var st = load_state(c.data)
    now = float(time_ns()) / 1000000000.0
    var ns: list[Notice] = []
    for r in rs:
        if r.note == "":
            ns.extend(reconcile(st, r.host, group_findings(r), now))
    ns.extend(tick(st, now, c.alerts.repeat_hours, c.alerts.escalate_hours))
    ns.extend(make_digest(st, now))
    var out: list[str] = []
    for n in ns:
        if n.kind == "escalate":
            out.append(
                f"--- e-mail to {", ".join(c.mail.to)}: {mail_subject(n.alert, c.alerts.language)}",
            )
            continue
        topic = c.zulip.digest_topic if n.kind == "digest" else n.alert.host
        out.append(f"--- #{c.zulip.stream} > {topic}")
        out.append(notice_text(n, c.alerts.language))
    if len(out) == 0:
        return "nothing would be posted"
    return "\n".join(out)

def run_release(args: list[str]) -> int throws IoError, ValueError:
    """`vigipat release keygen|sign ...`.

    args: the arguments after `release`.
    returns: the exit status.
    throws IoError: a file failed.
    throws ValueError: a bad key or version.
    """
    var opts: dict[str, str] = {}
    var i = 1
    while i + 1 < len(args) and args[i].starts_with("--"):
        opts[args[i].byte_slice(2, args[i].byte_len())] = args[i + 1]
        i += 2
    if len(args) == 0 or i != len(args) or not opts.contains("key"):
        eprint(USAGE)
        return 2
    if args[0] == "keygen":
        print(keygen(opts["key"]))
        return 0
    if args[0] == "sign":
        for k in ["binary", "platform", "out"]:
            if not opts.contains(k):
                eprint(USAGE)
                return 2
        m = sign_release(
            opts["key"],
            opts["binary"],
            opts.get("version").unwrap_or(VERSION),
            opts["platform"],
            opts["out"],
        )
        print(f"signed {m.platform} {m.version}: {m.size} bytes, sha256 {m.sha256}")
        return 0
    eprint(USAGE)
    return 2

def run_patterns(args: list[str]) -> int throws IoError, ValueError:
    """`vigipat patterns build|fetch|list ...`.

    args: the arguments after `patterns`.
    returns: the exit status.
    throws IoError: a file or a download failed.
    throws ValueError: a bad argument, key or patterns.
    """
    if len(args) == 0:
        eprint(USAGE)
        return 2
    var opts: dict[str, str] = {}
    var i = 1
    while i + 1 < len(args) and args[i].starts_with("--"):
        opts[args[i].byte_slice(2, args[i].byte_len())] = args[i + 1]
        i += 2
    if i != len(args):
        eprint(USAGE)
        return 2
    if args[0] == "build":
        dir = opts.get("dir").unwrap_or("patterns")
        out = opts.get("out").unwrap_or(".")
        specs = build_specs(dir)
        n = len(specs)
        text = patterns_text(specs)
        makedirs(out)?
        write_file(out + "/patterns.json", text)?
        var signed = ""
        if opts.contains("key"):
            k = opts["key"]
            sig = sign_patterns(k, text)
            if not verify_manifest(RELEASE_PUB, text, sig):
                raise ValueError(f"{k} is not the key of keys/release.pub: not signed")
            write_file(out + "/patterns.sig", sig + "\n")?
            signed = " signed"
        print(f"patterns: {n} jails{signed} -> {out}/patterns.json")
        return 0
    if args[0] == "fetch" or args[0] == "list":
        if not opts.contains("config"):
            eprint(USAGE)
            return 2
        c = load_config(opts["config"])
        if args[0] == "fetch":
            if c.patterns_url == "":
                eprint("vigipat patterns: patterns.url is not set in the configuration")
                return 2
            print(fetch_patterns(c.patterns_url, c.data))
            return 0
        specs = load_specs(c.data)
        for s in specs:
            print(f"{jget_str(s, 'name')}: {jget_str(s, 'path')}")
        print(f"{len(specs)} fetched patterns, {len(c.jails)} local [[jail]] tables")
        return 0
    eprint(USAGE)
    return 2

def run_password() -> int throws IoError, ValueError:
    """`vigipat password`: the Argon2id hash of a password read on stdin.

    returns: the exit status.
    throws IoError: stdin cannot be read.
    throws ValueError: never (the salt is made here).
    """
    pw = read_password("password", true)
    if pw == "":
        return 2
    if pw.byte_len() < 12:
        eprint("vigipat password: use 12 characters or more")
        return 2
    print(argon2id_hash(pw))
    return 0

def main() -> int:
    """Read the command line and run the command.

    returns: the exit status.
    """
    args = argv()
    if len(args) == 0:
        eprint(USAGE)
        return 2
    cmd = args[0]
    if cmd == "version" or cmd == "--version":
        print(VERSION)
        return 0
    if cmd == "collect":
        return run_collect(args[1:])
    if cmd == "release":
        try:
            return run_release(args[1:])
        except IoError as e:
            eprint(f"vigipat release: {e.message()}")
            return 1
        except ValueError as e:
            eprint(f"vigipat release: {e.message()}")
            return 1
    if cmd == "patterns":
        try:
            return run_patterns(args[1:])
        except IoError as e:
            eprint(f"vigipat patterns: {e.message()}")
            return 1
        except ValueError as e:
            eprint(f"vigipat patterns: {e.message()}")
            return 1
    if cmd == "logs":
        try:
            return run_logs(args[1:])
        except IoError as e:
            eprint(f"vigipat logs: {e.message()}")
            return 1
        except ValueError as e:
            eprint(f"vigipat logs: {e.message()}")
            return 1
    if cmd == "password":
        try:
            return run_password()
        except IoError as e:
            eprint(f"vigipat password: {e.message()}")
            return 1
        except ValueError as e:
            eprint(f"vigipat password: {e.message()}")
            return 1
    if cmd == "agent":
        if len(args) >= 3 and args[1] == "--config":
            try:
                return run_agent(args[2], len(args) == 4 and args[3] == "--once")
            except IoError as e:
                eprint(f"vigipat agent: {e.message()}")
                return 1
            except ValueError as e:
                eprint(f"vigipat agent: {e.message()}")
                return 1
        eprint(USAGE)
        return 2
    if (
        cmd != "server"
        and cmd != "token"
        and cmd != "feeds"
        and cmd != "report"
        and cmd != "store"
        and cmd != "alerts"
        and cmd != "m365"
        and cmd != "user"
        and cmd != "events"
        and cmd != "bans"
    ):
        eprint(USAGE)
        return 2
    var path = ""
    var all = false
    var rest: list[str] = []
    var i = 1
    while i < len(args):
        a = args[i]
        if a == "--config" and i + 1 < len(args):
            path = args[i + 1]
            i += 2
            continue
        if a == "--all":
            all = true
        else:
            rest.append(a)
        i += 1
    if path == "":
        eprint(f"vigipat {cmd}: --config FILE is required")
        return 2
    try:
        return server_command(cmd, rest, path, all)
    except IoError as e:
        eprint(f"vigipat {cmd}: {e.message()}")
        return 1
    except ValueError as e:
        eprint(f"vigipat {cmd}: {e.message()}")
        return 1
    return 1
