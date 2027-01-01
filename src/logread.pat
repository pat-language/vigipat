"""The agent's log reader: the sources of this machine, read from where
the last batch the server acknowledged ended, their lines through the
rules (logs.pat), the events gathered into a batch (docs/logs.md).

- **Files** are read from a position kept per file: the file it
  resolved to (a link followed: OPNsense's `latest.log` points to the
  day's file), the fingerprint of its first bytes, and the offset
  reached. A file whose fingerprint changed or that is now shorter
  than the offset was rotated or truncated: the old file is finished
  first when it is still there (`NAME.1`, or the day's file a link
  pointed to), then the new one is read from its start. Compressed
  rotated files are left alone. A file seen for the first time is
  read from its end: the reader starts with what happens next.
- **journald** is read with `journalctl -o json` after the cursor of
  the last entry read; the first time, from now. A cursor older than a
  day gives way to the last day; one journalctl refuses (its entry
  rotated away) to the last minute.
- **The jails** read the same sources every `jail_poll_seconds`, from
  positions of their own kept in memory (read_jails): each line is
  given to them as a `Hit` (jails.pat) within seconds, and read again
  for the batch from the positions the server acknowledged. A file
  whose size is its position is not opened.
- **The batch** coalesces equal events (rule, address, user, service,
  status) into one with a count, and the firewall's blocked packets
  into one event per address with the count of distinct ports. It holds
  at most `MAX_EVENTS` events: the reader stops at the line that would
  add one more, and the next batch starts there.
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
from std.crypto import sha256_hex, random_bytes, hexlify
from std.process import run_process
from std.table import line_reader
from logs import (
    LogEvent,
    Decoder,
    SysLine,
    parse_syslog,
    web_line,
    web_event,
    web_line_event,
    journal_event,
    log_event_json,
    jget_str,
    jget_int,
    jget_float,
)
from text import hex_value
from netaddr import canon_ip
from jails import Hit
from fail2ban import F2bLine, parse_f2b_log, F2B_LOG

# the most events in a batch
MAX_EVENTS = 2000

# the most lines read from one source for one batch
MAX_LINES = 200000

# the bytes of a file's start that identify it
FP_BYTES = 256

# the most distinct ports kept per address
MAX_PORTS = 1000

@clone
class Source:
    """A log source.

    kind: `journal`, `syslog` (syslog lines: auth, VPN, firewall, mail),
        `web` (access lines), or `fail2ban` (fail2ban's log, read for the
        jails only).
    path: the file, or a glob of files; "" for journal.
    service: the web server (`nginx`, `apache`, `lighttpd`), "" for others.
    """
    kind: str
    path: str
    service: str = ""

    def name(self) -> str:
        """The source as the reader's state names it.

        returns: `journal`, `syslog:/var/log/auth.log`, `web:/var/log/nginx/*access*.log`.
        """
        if self.kind == "journal":
            return "journal"
        return self.kind + ":" + self.path

def parse_source(spec: str) -> Source throws ValueError:
    """A source as `log_sources` gives it: `journal`, `syslog:PATH`,
    `web:PATH` (PATH a file or a glob; the web server guessed from it).

    spec: the text.
    returns: the source.
    throws ValueError: another text.
    """
    s = spec.trim()
    if s == "journal":
        return Source("journal", "")
    if s.starts_with("syslog:") and s.byte_len() > 8:
        return Source("syslog", s.byte_slice(7, s.byte_len()))
    if s.starts_with("web:") and s.byte_len() > 5:
        p = s.byte_slice(4, s.byte_len())
        return Source("web", p, web_service(p))
    raise ValueError(f"'{s}' is not a log source: journal, syslog:PATH or web:PATH")

def web_service(path: str) -> str:
    """The web server a log's path names.

    path: the path.
    returns: `nginx`, `apache`, `lighttpd` or `web`.
    """
    if path.contains("nginx"):
        return "nginx"
    if path.contains("lighttpd"):
        return "lighttpd"
    if path.contains("apache") or path.contains("httpd"):
        return "apache"
    return "web"

def default_sources(bsd: bool, journal: bool) -> list[Source]:
    """The sources looked for on a machine.

    bsd: FreeBSD (OPNsense included).
    journal: `journalctl` is there (Linux): journald carries the
        authentication, the kernel's firewall and Postfix's lines, and
        the syslog files that copy them are left out.
    returns: the sources; those missing are passed over.
    """
    var out: list[Source] = []
    if bsd:
        out.append(Source("syslog", "/var/log/auth.log"))
        out.append(Source("syslog", "/var/log/audit/latest.log"))
        out.append(Source("syslog", "/var/log/system/latest.log"))
        out.append(Source("syslog", "/var/log/openvpn/latest.log"))
        out.append(Source("syslog", "/var/log/filter/latest.log"))
        out.append(Source("syslog", "/var/log/maillog"))
        out.append(Source("web", "/var/log/lighttpd/latest.log", "lighttpd"))
        out.append(Source("web", "/var/log/nginx/*access*.log", "nginx"))
        out.append(Source("web", "/var/log/httpd-access.log", "apache"))
        return out
    if journal:
        out.append(Source("journal", ""))
    else:
        out.append(Source("syslog", "/var/log/auth.log"))
        out.append(Source("syslog", "/var/log/secure"))
        out.append(Source("syslog", "/var/log/kern.log"))
        out.append(Source("syslog", "/var/log/mail.log"))
        out.append(Source("syslog", "/var/log/maillog"))
    out.append(Source("web", "/var/log/nginx/*access*.log", "nginx"))
    out.append(Source("web", "/var/log/apache2/*access*.log", "apache"))
    out.append(Source("web", "/var/log/httpd/*access_log", "apache"))
    out.append(Source("web", "/var/log/lighttpd/access.log", "lighttpd"))
    return out

def source_files(s: Source) -> list[str]:
    """The files of a source that exist.

    s: the source.
    returns: the paths (a glob's matches, compressed and numbered
        rotations left out).
    """
    if s.kind == "journal":
        return []
    var out: list[str] = []
    var paths: list[str] = []
    if s.path.contains("*") or s.path.contains("?"):
        paths = glob(s.path)
    elif exists(s.path):
        paths = [s.path]
    for p in paths:
        if p.ends_with(".gz") or p.ends_with(".bz2") or p.ends_with(".xz") or p.ends_with(".zst"):
            continue
        if is_file(p):
            out.append(p)
    return out

# ---- positions -----------------------------------------------------------------------------

@clone
class FilePos:
    """Where the reading of a file stands.

    real: the file the path resolved to.
    fp: the SHA-256 of its first `fp_len` bytes.
    fp_len: how many (fewer than FP_BYTES while the file is shorter).
    offset: the bytes read, up to the end of a line.
    """
    real: str
    fp: str
    fp_len: int
    offset: int

@clone
class ReaderPos:
    """The reader's state, kept in `<state>/logpos.json`.

    reader: this reader's random id: a new one tells the server the
        sequence starts again.
    seq: the next batch's number.
    files: each file's position, by path.
    cursor: journald's cursor after the last entry read, "" for none.
    since: with no cursor, the time journald is read from.
    last_sent: when the last batch was acknowledged.
    """
    reader: str = ""
    seq: int = 1
    files: dict[str, FilePos] = {}
    cursor: str = ""
    since: float = 0.0
    last_sent: float = 0.0

def pos_json(p: ReaderPos) -> Json:
    """The reader's state as JSON.

    p: the state.
    returns: the object.
    """
    var fs: dict[str, Json] = {}
    for path, f in p.files.items():
        fs[path] = JsonObject(
            {
                "real": JsonStr(f.real),
                "fp": JsonStr(f.fp),
                "fp_len": JsonInt(f.fp_len),
                "offset": JsonInt(f.offset),
            },
        )
    return JsonObject(
        {
            "reader": JsonStr(p.reader),
            "seq": JsonInt(p.seq),
            "files": JsonObject(move fs),
            "cursor": JsonStr(p.cursor),
            "since": JsonFloat(p.since),
            "last_sent": JsonFloat(p.last_sent),
        },
    )

def pos_of_json(j: Json) -> ReaderPos:
    """The reader's state from JSON.

    j: the object.
    returns: the state.
    """
    var p = ReaderPos()
    p.reader = jget_str(j, "reader")
    p.seq = jget_int(j, "seq", 1)
    for path, f in j.get("files").unwrap_or(JsonNull).as_dict().unwrap_or({}).items():
        p.files[path] = FilePos(
            jget_str(f, "real"),
            jget_str(f, "fp"),
            jget_int(f, "fp_len", 0),
            jget_int(f, "offset", 0),
        )
    p.cursor = jget_str(j, "cursor")
    p.since = jget_float(j, "since", 0.0)
    p.last_sent = jget_float(j, "last_sent", 0.0)
    return p

def load_pos(state: str) -> Option[ReaderPos]:
    """The reader's state kept.

    state: the agent's directory.
    returns: it, None when there is none (or it cannot be read).
    """
    p = state + "/logpos.json"
    if not exists(p):
        return None
    try:
        return Some(pos_of_json(json_loads(read_file(p)?)))
    except IoError:
        return None
    except ValueError:
        return None
    return None

def save_pos(state: str, p: ReaderPos) throws IoError:
    """Keep the reader's state.

    state: the agent's directory.
    p: the state.
    throws IoError: it cannot be written.
    """
    makedirs(state)?
    f = state + "/logpos.json"
    write_file(f + ".new", json_dumps(pos_json(p)) + "\n")?
    chmod(f + ".new", 0o600)?
    rename(f + ".new", f)?

def fingerprint(path: str, n: int) -> (str, int):
    """The fingerprint of a file's start: a file's identity, as std.fs
    gives no inode (pat gap 20).

    path: the file.
    n: the bytes to take, FP_BYTES for a new fingerprint.
    returns: the SHA-256 of its first `n` bytes (fewer when it is
        shorter) and how many; ("", 0) when it cannot be read.
    """
    # pat gap 20: no inode in std.fs's stat
    match read_head(path, n):
        case Ok(b):
            return (sha256_hex(b), len(b))
        case Err(_):
            return ("", 0)
    return ("", 0)

def same_file(path: str, f: FilePos) -> bool:
    """Whether a file is the one a position was taken in: same start.

    path: the file.
    f: the position.
    returns: true when its first `fp_len` bytes have the fingerprint.
    """
    if f.fp_len == 0:
        return true
    fp, got = fingerprint(path, f.fp_len)
    return got == f.fp_len and fp == f.fp

def new_pos(real: str, offset: int) -> FilePos:
    """A position in a file.

    real: the file.
    offset: the offset.
    returns: the position, the file's fingerprint taken.
    """
    fp, n = fingerprint(real, FP_BYTES)
    return FilePos(real, fp, n, offset)

def start_new(path: str) -> FilePos:
    """The position of a file seen for the first time: its end.

    path: the file.
    returns: the position.
    """
    real = realpath(path).unwrap_or(path)
    return new_pos(real, file_size(real).unwrap_or(0))

def initial_pos(sources: list[Source], now: float) -> ReaderPos:
    """The reader's state at its first start: every file at its end,
    journald from now.

    sources: the sources.
    now: the time.
    returns: the state, a new reader id.
    """
    var p = ReaderPos()
    p.reader = hexlify(random_bytes(8))
    p.since = now
    for s in sources:
        for path in source_files(s):
            p.files[path] = start_new(path)
    return p

# ---- the batch -----------------------------------------------------------------------------

@clone
class Batch:
    """The events gathered for one batch.

    events: the events, in the order first seen.
    index: each event's place, by its key.
    ports: the distinct ports of each `fw_block` event, by key.
    full: a line was left unread for want of room.
    jail: the lines are read for the jails: each one with an address
        is kept as a `Hit` (and fail2ban's decisions as they are), no
        event is gathered.
    hits: the lines for the jails.
    f2b: fail2ban's decisions read.
    """
    events: list[LogEvent] = []
    index: dict[str, int] = {}
    ports: dict[str, list[int]] = {}
    full: bool = false
    jail: bool = false
    hits: list[Hit] = []
    f2b: list[F2bLine] = []

    def add(var self, e: LogEvent, cap: int) -> bool:
        """Add an event: coalesced into an equal one, else appended.

        e: the event.
        cap: the most events.
        returns: false when it needs a new place and the batch is full
            (nothing added).
        """
        k = e.key()
        match self.index.get(k):
            case Some(i):
                self.events[i].count += e.count
                if e.t < self.events[i].t:
                    self.events[i].t = e.t
                if e.last > self.events[i].last:
                    self.events[i].last = e.last
                if e.rule == "fw_block" and e.port > 0:
                    if not (e.port in self.ports[k]) and len(self.ports[k]) < MAX_PORTS:
                        self.ports[k].append(e.port)
                return true
            case None:
                pass
        if len(self.events) >= cap:
            self.full = true
            return false
        self.index[k] = len(self.events)
        self.events.append(e.clone())
        if e.rule == "fw_block":
            self.ports[k] = [e.port] if e.port > 0 else []
        return true

    def finished(self) -> list[LogEvent]:
        """The events, the firewall's with their ports counted and the
        most hit named.

        returns: the events.
        """
        var out: list[LogEvent] = []
        for e in self.events:
            var x = e.clone()
            if x.rule == "fw_block":
                ps = sorted(self.ports.get(x.key()).unwrap_or([]))
                x.ports = len(ps)
                if len(ps) > 0:
                    shown = ",".join([str(p) for p in ps[:10]])
                    more = f" +{len(ps) - 10}" if len(ps) > 10 else ""
                    x.detail = (x.detail + " ports " + shown + more)[:160]
            x.port = 0
            out.append(x)
        return out

@clone
class ReadState:
    """What the reader found, for the server's status.

    sources: the sources read, with their files' count.
    missing: the kinds of source found nowhere (`web`, `auth`).
    errors: the failures, in words.
    """
    sources: list[str] = []
    missing: list[str] = []
    errors: list[str] = []

def state_json(s: ReadState, bans: str, jails: Json) -> Json:
    """The reader's state as a batch carries it.

    s: the state.
    bans: the bans' state (`on 12`, `off`, `unsupported (no nft, no iptables)`).
    jails: the local jails' state (jails.pat's jails_state), JsonNull
        for none.
    returns: the object.
    """
    var o: dict[str, Json] = {
        "sources": JsonArray([JsonStr(x) for x in s.sources]),
        "missing": JsonArray([JsonStr(x) for x in s.missing]),
        "errors": JsonArray([JsonStr(x) for x in s.errors]),
        "bans": JsonStr(bans),
    }
    if not jails.is_null():
        o["jails"] = jails.clone()
    return JsonObject(move o)

# ---- reading files -------------------------------------------------------------------------

def take_line(s: Source, d: var Decoder, b: var Batch, line: str, now: float, offset: int) -> bool:
    """A line through the rules into the batch: its event gathered; for
    the jails (`b.jail`), the line kept as a `Hit` (a web request
    always, another line when its event names an address).

    s: its source.
    d: the decoder.
    b: the batch.
    line: the line.
    now: the time.
    offset: the local clock's offset from UTC.
    returns: false when the batch is full (the line not taken).
    """
    if s.kind == "fail2ban":
        if b.jail:
            match parse_f2b_log(line, offset):
                case Some(x):
                    b.f2b.append(x)
                case None:
                    pass
        return true
    if b.jail and s.kind == "web":
        match web_line(line, now, offset):
            case Some(w):
                var tags: list[str] = []
                match web_event(w, s.service):
                    case Some(e):
                        tags.append(e.rule)
                    case None:
                        pass
                src = canon_ip(w.src)
                if src != "":
                    b.hits.append(Hit(w.t, src, tags, w.method, w.target, w.status, w.request))
            case None:
                pass
        return true
    match line_event(s, d, line, now, offset):
        case Some(e):
            if b.jail:
                if e.src != "":
                    b.hits.append(Hit(e.t, e.src, [e.rule]))
                return true
            return b.add(e, MAX_EVENTS)
        case None:
            pass
    return true

def line_event(s: Source, d: var Decoder, line: str, now: float, offset: int) -> Option[LogEvent]:
    """A line's event.

    s: its source.
    d: the decoder.
    line: the line.
    now: the time.
    offset: the local clock's offset from UTC.
    returns: the event, None when no rule matches.
    """
    if s.kind == "web":
        return web_line_event(line, s.service, now, offset)
    match parse_syslog(line, now, offset):
        case Some(l):
            return d.syslog_event(l)
        case None:
            return None
    return None

def read_from(
    s: Source,
    real: str,
    start: int,
    d: var Decoder,
    b: var Batch,
    now: float,
    offset: int,
    budget: var int,
) -> int throws IoError:
    """Read a file's whole lines from an offset into the batch.

    s: the source.
    real: the file.
    start: the offset, at a line's start.
    d: the decoder.
    b: the batch.
    now: the time.
    offset: the local clock's offset from UTC.
    budget: the lines still allowed; counted down.
    returns: the offset reached: past the last whole line read, or at
        the line that found the batch full.
    throws IoError: the file cannot be read.
    """
    size = file_size(real)?
    if start >= size:
        return start
    var r = line_reader(real, start)
    var at = start
    while budget > 0 and r.next_line():
        if r.after() <= r.start() + r.len():
            # a last line without its newline: still being written
            break
        if not take_line(s, d, b, r.text(), now, offset):
            r.close()
            return at
        at = r.after()
        budget -= 1
    r.close()
    return at

def rotated_name(path: str) -> str:
    """Where a rotated file's previous copy is (logrotate's first).

    path: the file.
    returns: `PATH.1`.
    """
    return path + ".1"

def read_file_source(
    s: Source,
    path: str,
    old: Option[FilePos],
    d: var Decoder,
    b: var Batch,
    now: float,
    offset: int,
    errors: var list[str],
) -> FilePos:
    """Read one file of a source from its position.

    s: the source.
    path: the file (a link followed).
    old: its position, None when it is new.
    d: the decoder.
    b: the batch.
    now: the time.
    offset: the local clock's offset from UTC.
    errors: the failures, appended to.
    returns: its new position.
    """
    var budget = MAX_LINES
    real = realpath(path).unwrap_or(path)
    match old:
        case None:
            return start_new(path)
        case Some(p):
            try:
                var cur = p.clone()
                if p.real != real:
                    # the link moved on (OPNsense's next day): finish the old file
                    if exists(p.real) and same_file(p.real, p):
                        reached = read_from(s, p.real, p.offset, d, b, now, offset, budget)
                        if reached < file_size(p.real).unwrap_or(reached) and b.full:
                            var keep = p.clone()
                            keep.offset = reached
                            return keep
                    cur = new_pos(real, 0)
                else:
                    size = file_size(real)?
                    if not same_file(real, p) or size < p.offset:
                        # rotated or truncated: the old copy finished first
                        r1 = rotated_name(path)
                        if (
                            exists(r1)
                            and size >= 0
                            and not (size < p.offset and same_file(real, p))
                            and same_file(r1, p)
                        ):
                            reached = read_from(s, r1, p.offset, d, b, now, offset, budget)
                            if b.full:
                                var keep = p.clone()
                                keep.offset = reached
                                keep.real = r1
                                return keep
                        cur = new_pos(real, 0)
                if cur.fp_len < FP_BYTES:
                    fp, n = fingerprint(real, FP_BYTES)
                    cur.fp = fp
                    cur.fp_len = n
                cur.offset = read_from(s, real, cur.offset, d, b, now, offset, budget)
                cur.real = real
                return cur
            except IoError as e:
                errors.append(f"{path}: {e.message()}")
                return p.clone()
    return start_new(path)

# ---- journald ------------------------------------------------------------------------------

# the journal's matches: the auth and authpriv facilities, the kernel,
# and Postfix's smtpd
JOURNAL_MATCHES = [
    "SYSLOG_FACILITY=4",
    "SYSLOG_FACILITY=10",
    "+",
    "_TRANSPORT=kernel",
    "+",
    "SYSLOG_IDENTIFIER=postfix/smtpd",
    "SYSLOG_IDENTIFIER=postfix/submission/smtpd",
    "SYSLOG_IDENTIFIER=postfix/smtps/smtpd",
]

def cursor_time(cursor: str) -> float:
    """The time of the entry a journald cursor names: its `t=` field,
    the entry's realtime in microseconds, hexadecimal.

    cursor: `s=...;i=...;b=...;m=...;t=63f2a1b2c3d4e;x=...`.
    returns: seconds since the epoch, 0.0 when the cursor has no
        readable `t=`.
    """
    for f in cursor.split(";"):
        if f.starts_with("t="):
            match hex_value(f[2:]):
                case Some(us):
                    return float(us) / 1000000.0
                case None:
                    return 0.0
    return 0.0

def journal_args(p: ReaderPos, now: float) -> list[str]:
    """`journalctl`'s arguments for the entries after the last one read.

    journalctl takes one of `--after-cursor` and `--since`: given both
    (systemd 252 to 257 at least) it exits 1, "Please specify only one
    of --since=, --cursor=, and --after-cursor=".

    p: the reader's state.
    now: the time.
    returns: the arguments: after the cursor when it names an entry of
        the last day; else since the time kept, never more than a day
        back (a cursor older than that, or whose time cannot be read,
        is left for the day's floor).
    """
    var args = ["journalctl", "-o", "json", "--no-pager", "-q"]
    floor = now - 86400.0
    if p.cursor != "" and cursor_time(p.cursor) >= floor:
        args.append("--after-cursor=" + p.cursor)
    else:
        since = p.since if p.cursor == "" else floor
        args.append(f"--since=@{int(max(since, floor))}")
    args.extend(JOURNAL_MATCHES.clone())
    return args

def cursor_refused(status: int, err: str) -> bool:
    """Whether journalctl failed on the cursor it was given: the entry
    it names was rotated away, or the text is not a cursor.

    status: journalctl's exit status.
    err: its standard error.
    returns: true for a nonzero status whose message names the cursor
        (`Failed to seek to cursor: ...`, `Failed to parse cursor`).
    """
    e = err.lower()
    return status != 0 and (e.contains("seek to cursor") or e.contains("parse cursor"))

def take_journal(out: str, p: var ReaderPos, d: var Decoder, b: var Batch) -> int:
    """The entries of journalctl's output into the batch.

    out: the output, one JSON entry a line.
    p: the reader's state: its cursor moves to the last entry taken.
    d: the decoder.
    b: the batch.
    returns: the entries taken.
    """
    var n = 0
    for line in out.split("\n"):
        if line.trim() == "":
            continue
        if n >= MAX_LINES:
            break
        e, cursor = journal_event(d, line)
        match e:
            case Some(x):
                if b.jail:
                    if x.src != "":
                        b.hits.append(Hit(x.t, x.src, [x.rule]))
                elif not b.add(x, MAX_EVENTS):
                    break
            case None:
                pass
        if cursor != "":
            p.cursor = cursor
        n += 1
    return n

def journal_path() -> str:
    """Where journalctl is.

    returns: its path, "" when it is not installed.
    """
    for d in ["/usr/bin", "/bin", "/usr/local/bin"]:
        if is_file(d + "/journalctl"):
            return d + "/journalctl"
    return ""

def read_journal(p: var ReaderPos, d: var Decoder, b: var Batch, now: float) -> str:
    """Read journald's new entries. A cursor older than a day is
    dropped for the last day; one journalctl refuses (cursor_refused)
    is dropped, and the read starts again from a minute ago.

    p: the reader's state.
    d: the decoder.
    b: the batch.
    now: the time.
    returns: the failure in words, "" for none.
    """
    if p.cursor != "" and cursor_time(p.cursor) < now - 86400.0:
        # the cursor is older than the day read at most: the day then
        p.cursor = ""
        p.since = now - 86400.0
    var tries = 0
    while tries < 2:
        tries += 1
        var args = journal_args(p, now)
        args[0] = journal_path()
        match run_process(args, env = {"LC_ALL": "C", "SYSTEMD_COLORS": "0"}, timeout = 120.0):
            case Ok(r):
                if r.status != 0 and r.out.trim() == "":
                    if p.cursor != "" and cursor_refused(r.status, r.err):
                        # the cursor's entry is gone: a minute back from now
                        p.cursor = ""
                        p.since = now - 60.0
                        continue
                    return f"journalctl: exit {r.status}: {r.err.trim()[:200]}"
                take_journal(r.out, p, d, b)
                if p.cursor == "":
                    # nothing yet: the next read starts from now
                    p.since = now - 5.0
                return ""
            case Err(e):
                return "journalctl: " + e.message()
    return ""

# ---- one batch -----------------------------------------------------------------------------

def source_kind(s: Source) -> str:
    """The kind of events a source gives, for the state's `missing`.

    s: the source.
    returns: `auth` (journal and syslog files) or `web`.
    """
    return "web" if s.kind == "web" else "auth"

def read_batch(
    sources: list[Source],
    pos: ReaderPos,
    now: float,
    offset: int,
) -> (list[LogEvent], ReaderPos, ReadState, bool):
    """Read every source from its position.

    sources: the sources.
    pos: the positions the server last acknowledged.
    now: the time.
    offset: the local clock's offset from UTC.
    returns: the events, the positions after them, what the reader
        found, and whether lines were left for the next batch.
    """
    var p = pos.clone()
    var d = Decoder()
    var b = Batch()
    var st = ReadState()
    var kinds: list[str] = []
    var seen: list[str] = []
    for s in sources:
        if s.kind == "journal":
            if journal_path() == "":
                continue
            err = read_journal(p, d, b, now)
            if err != "":
                st.errors.append(err)
            st.sources.append("journal")
            kinds.append("auth")
            continue
        files = source_files(s)
        if len(files) == 0:
            continue
        kinds.append(source_kind(s))
        st.sources.append(s.name() + (f"={len(files)}" if len(files) > 1 else ""))
        for f in files:
            seen.append(f)
            if b.full:
                continue
            p.files[f] = read_file_source(s, f, pos.files.get(f), d, b, now, offset, st.errors)
    # the positions of files gone are forgotten
    var kept: dict[str, FilePos] = {}
    for path, fp in p.files.items():
        if path in seen:
            kept[path] = fp.clone()
    p.files = kept
    for k in ["auth", "web"]:
        if not (k in kinds):
            st.missing.append(k)
    return (b.finished(), p, st, b.full)

def jail_sources(sources: list[Source], f2b: bool) -> list[Source]:
    """The sources the jails read: the batch's, and fail2ban's log while
    fail2ban is there.

    sources: the batch's sources.
    f2b: fail2ban is installed.
    returns: them.
    """
    var out = sources.clone()
    if f2b:
        out.append(Source("fail2ban", F2B_LOG))
    return out

def unchanged(path: str, p: FilePos) -> bool:
    """Whether a file has nothing new since a position: the same file
    (its path resolves to the same one) of the same size. Two system
    calls, no read.

    path: the file.
    p: its position.
    returns: true when there is nothing to read.
    """
    real = realpath(path).unwrap_or(path)
    if real != p.real:
        return false
    match file_size(real):
        case Ok(n):
            return n == p.offset
        case Err(_):
            return false
    return false

def read_jails(
    sources: list[Source],
    pos: var ReaderPos,
    now: float,
    offset: int,
) -> (list[Hit], list[F2bLine], list[str]):
    """Read what is new in every source for the jails, from positions
    kept in memory (they start at the files' ends and at journald's
    now: initial_pos).

    sources: the sources (jail_sources).
    pos: the positions, moved.
    now: the time.
    offset: the local clock's offset from UTC.
    returns: the lines for the jails, fail2ban's decisions, and the
        failures in words.
    """
    var d = Decoder()
    var b = Batch()
    b.jail = true
    var errors: list[str] = []
    var seen: list[str] = []
    for s in sources:
        if s.kind == "journal":
            if journal_path() == "":
                continue
            err = read_journal(pos, d, b, now)
            if err != "":
                errors.append(err)
            continue
        for f in source_files(s):
            seen.append(f)
            match pos.files.get(f):
                case Some(p):
                    if unchanged(f, p):
                        continue
                    pos.files[f] = read_file_source(s, f, Some(p), d, b, now, offset, errors)
                case None:
                    pos.files[f] = start_new(f)
    var kept: dict[str, FilePos] = {}
    for path, fp in pos.files.items():
        if path in seen:
            kept[path] = fp.clone()
    pos.files = kept
    return (b.hits.clone(), b.f2b.clone(), errors)

def batch_json(
    reader: str,
    seq: int,
    now: float,
    events: list[LogEvent],
    st: ReadState,
    bans: str,
    more: bool,
    jails: Json,
) -> Json:
    """A batch as the agent sends it.

    reader: the reader's id.
    seq: the batch's number.
    now: the time.
    events: the events.
    st: what the reader found.
    bans: the bans' state.
    more: lines were left for the next batch.
    jails: the local jails' state, JsonNull for none.
    returns: the body of `POST /api/v1/events`.
    """
    return JsonObject(
        {
            "schema": JsonInt(1),
            "reader": JsonStr(reader),
            "seq": JsonInt(seq),
            "sent_at": JsonFloat(now),
            "more": JsonBool(more),
            "state": state_json(st, bans, jails),
            "events": JsonArray([log_event_json(e) for e in events]),
        },
    )
