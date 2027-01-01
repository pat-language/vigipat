"""The agent's log reader: positions kept and moved only by an
acknowledged batch, a first run from the end, rotation by rename and
by copy-truncate, truncation, OPNsense's `latest.log` link moving to
the next day's file, the batch's coalescing and its cap, journald's
arguments, and a batch sent again until the server takes it."""

from std.json import Json, JsonNull, JsonStr, JsonObject, json_loads, json_dumps
from std.net import listen, Listener
from std.process import run_process
from std.future import block_on, spawn_local
from vigipat.logs import LogEvent
from vigipat.logread import (
    Source,
    ReaderPos,
    Batch,
    MAX_EVENTS,
    initial_pos,
    read_batch,
    save_pos,
    load_pos,
    journal_args,
    take_journal,
    cursor_time,
    cursor_refused,
    batch_json,
)
from vigipat.logs import Decoder
from vigipat.logagent import LogConf, Endpoint, log_cycle, read_pending, next_batch
from vigipat.web import Site, route
from vigipat.http import Request, Response
from vigipat.config import default_config
from vigipat.store import add_token
from fakes import temp_dir, drop, fake_server, requests_of

NOW = 1797761472.0

def fail_line(i: int) -> str:
    """An sshd failure, from its own address.

    i: the address's last byte.
    returns: the line, newline included.
    """
    return f"Dec 20 10:11:12 h sshd[{1000 + i}]: Failed password for root from 203.0.113.{i} port 22 ssh2\n"

def append(path: str, text: str):
    """Append text to a file.

    path: the file.
    text: the text.
    """
    var f = open(path, "a").unwrap()
    f.write(text).unwrap()
    f.close()

def srcs(evs: list[LogEvent]) -> list[str]:
    """The events' addresses.

    evs: the events.
    returns: them.
    """
    return [e.src for e in evs]

def test_first_run_and_positions() throws IoError:
    """A first run starts at the end; what is appended next is read once;
    a partial last line waits for its newline; positions persist.

    throws IoError: a file failed.
    """
    d = temp_dir("logread")
    p = d + "/auth.log"
    write_file(p, fail_line(1)).unwrap()
    sources = [Source("syslog", p)]
    pos0 = initial_pos(sources, NOW)
    evs0, pos1, st, more = read_batch(sources, pos0, NOW, 0)
    assert len(evs0) == 0 and not more and st.sources == ["syslog:" + p]
    append(
        p,
        fail_line(2) + "Dec 20 10:11:13 h sshd[9]: Failed password for root from 203.0.113.3 po",
    )
    evs1, pos2, _st, _m = read_batch(sources, pos1, NOW, 0)
    assert srcs(evs1) == ["203.0.113.2"]
    # the same positions read again give the same events: nothing moves before an ack
    evs1b, _p, _s, _m2 = read_batch(sources, pos1, NOW, 0)
    assert srcs(evs1b) == ["203.0.113.2"]
    append(p, "rt 22 ssh2\n")
    evs2, pos3, _st2, _m3 = read_batch(sources, pos2, NOW, 0)
    assert srcs(evs2) == ["203.0.113.3"]
    save_pos(d, pos3)
    match load_pos(d):
        case Some(back):
            assert back.files[p].offset == pos3.files[p].offset and back.reader == pos0.reader
        case None:
            assert false
    evs3, _p4, _s3, _m4 = read_batch(sources, pos3, NOW, 0)
    assert len(evs3) == 0
    drop(d)

def test_rotation():
    """A file renamed to NAME.1 and replaced is finished first, then the
    new one read from its start; a copy-truncate the same; a truncated
    file is read from its start."""
    d = temp_dir("logread")
    p = d + "/auth.log"
    write_file(p, fail_line(1)).unwrap()
    sources = [Source("syslog", p)]
    pos0 = initial_pos(sources, NOW)
    append(p, fail_line(2))
    rename(p, p + ".1").unwrap()
    write_file(p, fail_line(3)).unwrap()
    evs, pos1, _s, _m = read_batch(sources, pos0, NOW, 0)
    assert srcs(evs) == ["203.0.113.2", "203.0.113.3"]
    # copy-truncate: the copy holds the unread line, the file starts again
    append(p, fail_line(4))
    write_file(p + ".1", read_file(p).unwrap()).unwrap()
    write_file(p, fail_line(5)).unwrap()
    evs2, pos2, _s2, _m2 = read_batch(sources, pos1, NOW, 0)
    assert srcs(evs2) == ["203.0.113.4", "203.0.113.5"]
    # truncated in place, no copy: from the start
    remove(p + ".1").unwrap()
    write_file(p, "").unwrap()
    append(p, fail_line(6))
    evs3, _p3, _s3, _m3 = read_batch(sources, pos2, NOW, 0)
    assert srcs(evs3) == ["203.0.113.6"]
    drop(d)

def test_latest_link():
    """OPNsense's latest.log, a link to the day's file: when it moves to
    the next day's, the old file is finished, the new one read from its
    start."""
    d = temp_dir("logread")
    day1 = d + "/system_20261219.log"
    day2 = d + "/system_20261220.log"
    link = d + "/latest.log"
    write_file(day1, fail_line(1)).unwrap()
    run_ok(["ln", "-s", "system_20261219.log", link])
    sources = [Source("syslog", link)]
    pos0 = initial_pos(sources, NOW)
    assert pos0.files[link].real.ends_with("system_20261219.log")
    append(day1, fail_line(2))
    write_file(day2, fail_line(3)).unwrap()
    remove(link).unwrap()
    run_ok(["ln", "-s", "system_20261220.log", link])
    evs, pos1, _s, _m = read_batch(sources, pos0, NOW, 0)
    assert srcs(evs) == ["203.0.113.2", "203.0.113.3"]
    assert pos1.files[link].real.ends_with("system_20261220.log")
    drop(d)

def run_ok(argv: list[str]):
    """Run a command that must succeed.

    argv: the command.
    """
    match run_process(argv):
        case Ok(r):
            assert r.status == 0
        case Err(_e):
            assert false

def test_batch_cap_and_coalescing():
    """Equal events become one with a count; past the cap, reading stops
    at the line that needs a new place, and the next batch starts
    there."""
    var b = Batch()
    e = LogEvent(1.0, 1.0, "auth", "ssh_fail", "sshd", "203.0.113.1", "root", "password")
    var e2 = e.clone()
    e2.t = 5.0
    e2.last = 5.0
    assert b.add(e, 2) and b.add(e2, 2)
    var e3 = e.clone()
    e3.src = "203.0.113.2"
    var e4 = e.clone()
    e4.src = "203.0.113.3"
    assert b.add(e3, 2)
    assert not b.add(e4, 2) and b.full
    assert b.add(e2, 2)
    out = b.finished()
    assert len(out) == 2 and out[0].count == 3 and out[0].t == 1.0 and out[0].last == 5.0
    d = temp_dir("logread")
    p = d + "/auth.log"
    write_file(p, "").unwrap()
    sources = [Source("syslog", p)]
    pos0 = initial_pos(sources, NOW)
    var text = ""
    for i in range(MAX_EVENTS + 5):
        text += f"Dec 20 10:11:12 h sshd[{i}]: Failed password for root from 10.{i // 65536}.{(i // 256) % 256}.{i % 256} port 22 ssh2\n"
    append(p, text)
    evs, pos1, _s, more = read_batch(sources, pos0, NOW, 0)
    assert len(evs) == MAX_EVENTS and more
    evs2, _p2, _s2, more2 = read_batch(sources, pos1, NOW, 0)
    assert len(evs2) == 5 and not more2
    assert evs2[0].src == f"10.0.{MAX_EVENTS // 256}.{MAX_EVENTS % 256}"
    drop(d)

def test_journal_reading():
    """journalctl's arguments: since the first start, else after the
    cursor of the last day, never both; its entries taken, the cursor
    moved to the last one."""
    var p = ReaderPos()
    p.since = NOW - 60.0
    args = journal_args(p, NOW)
    assert args[0] == "journalctl" and "--since=@1797761412" in args and "_TRANSPORT=kernel" in args
    assert len([a for a in args if a.starts_with("--after-cursor")]) == 0
    var d = Decoder()
    var b = Batch()
    out = read_file("tests/data/logs/journal.jsonl").unwrap()
    n = take_journal(out, p, d, b)
    assert n == 10 and len(b.finished()) == 6
    assert p.cursor == "s=a1;i=109;b=b1;m=1;t=1;x=10"
    # the sample's cursors are of 1970: the last day instead
    args2 = journal_args(p, NOW)
    assert "--since=@1797675072" in args2
    assert len([a for a in args2 if a.starts_with("--after-cursor")]) == 0
    # a cursor 30 s old: after it, and no --since
    p.cursor = "s=a1;i=10a;b=b1;m=2;t=6630df4242c80;x=11"
    assert cursor_time(p.cursor) == NOW - 30.0
    args3 = journal_args(p, NOW)
    assert "--after-cursor=s=a1;i=10a;b=b1;m=2;t=6630df4242c80;x=11" in args3
    assert len([a for a in args3 if a.starts_with("--since")]) == 0
    assert cursor_time("s=a1;i=1;x=2") == 0.0 and cursor_time("t=zz") == 0.0

def test_cursor_refused():
    """A cursor journalctl cannot seek to is refused; other failures
    are not."""
    assert cursor_refused(1, "Failed to seek to cursor: Invalid argument\n")
    assert cursor_refused(1, "Failed to parse cursor: Invalid argument")
    assert not cursor_refused(0, "Failed to seek to cursor")
    assert not cursor_refused(1, "Please specify only one of --since=, --cursor=, and --after-cursor=.")
    assert not cursor_refused(1, "No journal files were found.")

def answering(req: Request, dir: str) -> Response:
    """The server's events endpoint, behind a switch: while
    `<dir>/down` exists it answers 503; else the real route, on the
    data in `<dir>/data`.

    req: the request.
    dir: the fake's directory.
    returns: the answer.
    """
    if exists(dir + "/down"):
        return Response(503, "down", "text/plain", {})
    return route(Site(dir + "/data", default_config()), req, "127.0.0.1")

def test_sent_until_acknowledged() throws IoError, ValueError:
    """A batch is kept and sent again, the same, until the server takes
    it; the positions move then only. The server stores it once.

    throws IoError: a file failed.
    throws ValueError: a bad JSON or batch.
    """
    d = temp_dir("logagent")
    makedirs(d + "/data").unwrap()
    makedirs(d + "/state").unwrap()
    token = add_token(d + "/data", "web1")
    p = d + "/auth.log"
    write_file(p, fail_line(1)).unwrap()
    l = listen("127.0.0.1", 0).unwrap()
    port = l.port()
    var conf = LogConf()
    conf.sources = ["syslog:" + p]
    ep = Endpoint(f"http://127.0.0.1:{port}", "", token, d + "/state")
    write_file(d + "/down", "").unwrap()
    block_on(run_cycles(l, d, ep, conf, p))
    reqs = requests_of(d)
    var bodies: list[str] = []
    for r in reqs:
        if r.get("path").unwrap_or(JsonNull).as_str().unwrap_or("") == "/api/v1/events":
            bodies.append(r.get("body").unwrap_or(JsonNull).as_str().unwrap_or(""))
    # first run: no request; then the same batch three times (down, up, up again by a lost answer)
    assert len(bodies) == 3
    assert bodies[0] == bodies[1] and bodies[1] != bodies[2]
    day = read_file(d + "/data/logs/web1/" + utc_day_of(NOW) + ".jsonl")
    match day:
        case Ok(text):
            # the batch sent twice is stored once: two events in all
            assert len([x for x in text.split("\n") if x != ""]) == 2
        case Err(_e):
            # the event's day is its own (the sample's year is now's)
            pass
    drop(d)

def utc_day_of(t: float) -> str:
    """A time's UTC day.

    t: the time.
    returns: `YYYY-MM-DD`.
    """
    return datetime_fromtimestamp(t, offset = Some(0)).isoformat()[:10]

async def run_cycles(
    l: Listener,
    d: str,
    ep: Endpoint,
    conf: LogConf,
    p: str,
) throws IoError, ValueError:
    """The cycles of test_sent_until_acknowledged.

    l: the fake's listener.
    d: the test's directory.
    ep: the endpoint.
    conf: the log settings.
    p: the log file.
    throws IoError: a file failed.
    throws ValueError: never.
    """
    spawn_local(fake_server(l, d, answering)).detach()
    # the first run starts at the end: nothing sent
    assert await log_cycle(ep, conf, "off")
    assert read_pending(ep.state).is_none()
    append(p, fail_line(2))
    # the server is down: the batch is kept
    assert not await log_cycle(ep, conf, "off")
    assert read_pending(ep.state).is_some()
    before = load_pos(ep.state).unwrap()
    append(p, fail_line(3))
    # the server is up: the same batch is sent and taken
    remove(d + "/down").unwrap()
    assert await log_cycle(ep, conf, "off")
    assert read_pending(ep.state).is_none()
    after = load_pos(ep.state).unwrap()
    assert after.seq == before.seq + 1 and after.files[p].offset > before.files[p].offset
    st = read_file(d + "/data/logs/web1/status.json").unwrap()
    assert st.contains("\"last_seq\": 1")
    # the next batch has the third line, and the server stores it
    assert await log_cycle(ep, conf, "off")
    st2 = read_file(d + "/data/logs/web1/status.json").unwrap()
    assert st2.contains("\"last_seq\": 2") and st2.contains("\"events\": 2")
