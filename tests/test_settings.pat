"""The dashboard's users and settings: the users file, the logins and
their permissions, the shared password while no user is kept; the
settings over the configuration file (an override, an addition, a
revert); a socket's declaration; and the forms' checks (address,
login, permission, Origin, token)."""

from std.json import Json, JsonNull, json_loads
from std.crypto import argon2id_hash, b64encode, encode_utf8
from std.process import run_process
from vigipat.config import Config, Machine, AckRule, default_config
from vigipat.store import store_profile
from vigipat.users import (
    PERMISSIONS,
    parse_can,
    add_user,
    remove_user,
    read_users,
    login_of,
    server_secret,
    csrf_token,
    csrf_ok,
    day_of,
    set_zulip,
)
from vigipat.settings import (
    Settings,
    Sock,
    load_settings,
    save_settings,
    merged,
    socket_decl,
    machine_from_form,
    other_entries,
    apply_machine,
    apply_mitigation,
    apply_rule,
    apply_web_allow,
    take_reassess,
)
from vigipat.exposure import exposure_of
from vigipat.web import Site, route, take_ack_replies
from vigipat.alerts import AlertState, Alert, load_state, save_state
from vigipat.attacks import AttackState, Scanner, save_attack_state
from vigipat.http import Request, form_encode
from fakes import temp_dir, drop

# a firewall that drops input but for 22; sockets on every address, on
# one address, and on the loopback
PROFILE = "{\"schema\": 1, \"collected_at\": \"2099-01-01T00:00:00Z\", \"identity\": {\"hostname\": \"edge1\"}, \"network\": {\"interfaces\": [{\"name\": \"em0\", \"addresses\": [{\"address\": \"192.0.2.20\"}]}], \"firewall\": {\"source\": \"pf\", \"readable\": true, \"tables\": [], \"chains\": [{\"hook\": \"input\", \"policy\": \"drop\"}], \"port_accepts\": [{\"family\": \"ip\", \"proto\": \"tcp\", \"ports\": \"22\", \"source\": null, \"iface\": null}]}, \"listening\": [{\"proto\": \"tcp\", \"address\": \"0.0.0.0\", \"port\": 22, \"scope\": \"any\", \"processes\": [{\"name\": \"sshd\"}]}, {\"proto\": \"tcp\", \"address\": \"192.0.2.20\", \"port\": 443, \"scope\": \"address\", \"processes\": [{\"name\": \"openvpn\"}]}, {\"proto\": \"udp\", \"address\": \"0.0.0.0\", \"port\": 1194, \"scope\": \"any\", \"processes\": [{\"name\": \"openvpn\"}]}, {\"proto\": \"tcp\", \"address\": \"127.0.0.1\", \"port\": 5432, \"scope\": \"loopback\", \"processes\": [{\"name\": \"postgres\"}]}]}}"

def parse(text: str) -> Json:
    """JSON the test knows is valid.

    text: the text.
    returns: the value.
    """
    try:
        return json_loads(text)
    except ValueError as e:
        eprint(e.message())
        assert false
    return JsonNull

def cheap(pw: str) -> str throws ValueError:
    """A password's hash, made fast for the tests.

    pw: the password.
    returns: the hash.
    throws ValueError: never (the salt is made here).
    """
    return argon2id_hash(pw, memory_kib = 8192, time_cost = 1, parallelism = 1)

def basic(user: str, pw: str) -> str:
    """A Basic `Authorization` header.

    user: the user's name.
    pw: its password.
    returns: the header's value.
    """
    return "Basic " + b64encode(encode_utf8(user + ":" + pw))

def base_config(d: str) -> Config throws ValueError:
    """A configuration declaring the machine `edge1`, a mitigation and a
    rule, with the shared password.

    d: the data directory.
    returns: it.
    throws ValueError: never.
    """
    var c = default_config()
    c.data = d
    c.path = "/etc/vigipat/server.toml"
    c.machines["edge1"] = Machine("", [8443], "", [])
    c.mitigations["CVE-2024-1086"] = "nf_tables blocked"
    c.rules = [AckRule("root-key", ["root_key_added"], [], "", ["alice@example.org"], 2.0)]
    c.dashboard.allow = ["127.0.0.1"]
    c.dashboard.password_hash = cheap("shared password")
    return c

def test_users_file() throws IoError, ValueError:
    """Users added, changed, listed and removed; the file is the
    server's user's only; the permissions read from `--can`.

    throws IoError: a file failed.
    throws ValueError: a value the test builds is not valid.
    """
    assert parse_can("admin") == PERMISSIONS
    assert parse_can("machines") == ["view", "machines"]
    assert parse_can("acks,view") == ["view", "acks"]
    var bad = false
    try:
        parse_can("root")
    except ValueError:
        bad = true
    assert bad
    d = temp_dir("users")
    assert add_user(d, "operator", cheap("first password"), PERMISSIONS)
    assert add_user(d, "viewer", cheap("viewer password"), ["view"])
    assert not add_user(d, "viewer", cheap("second password"), ["view", "acks"])
    us = read_users(d)
    assert len(us) == 2
    assert us[1].name == "viewer" and us[1].can == ["view", "acks"]
    assert not read_file(d + "/users.json")?.contains("password")
    r = run_process(["stat", "-f", "%Lp", d + "/users.json"])?
    if r.status == 0:
        assert r.out.trim() == "600"
    var refused = false
    try:
        add_user(d, "a:b", cheap("whatever password"), ["view"])
    except ValueError:
        refused = true
    assert refused
    assert remove_user(d, "viewer")
    assert not remove_user(d, "viewer")
    assert len(read_users(d)) == 1
    drop(d)

def test_logins() throws IoError, ValueError:
    """While no user is kept, the shared password logs in with the
    `view` permission only, whatever the name; once one is, only the
    users' passwords do, each with its permissions.

    throws IoError: a file failed.
    throws ValueError: a value the test builds is not valid.
    """
    d = temp_dir("logins")
    legacy = cheap("shared password")
    match login_of(d, legacy, basic("anyone", "shared password")):
        case Some(l):
            assert l.name == "anyone" and l.can == ["view"]
        case None:
            assert false
    assert login_of(d, legacy, basic("anyone", "wrong")).is_none()
    assert login_of(d, legacy, "").is_none()
    add_user(d, "viewer", cheap("viewer password"), ["view"])
    assert login_of(d, legacy, basic("anyone", "shared password")).is_none()
    assert login_of(d, legacy, basic("viewer", "shared password")).is_none()
    assert login_of(d, legacy, basic("nobody", "viewer password")).is_none()
    match login_of(d, legacy, basic("viewer", "viewer password")):
        case Some(l):
            assert l.may("view") and not l.may("machines")
        case None:
            assert false
    drop(d)

def test_csrf_tokens() throws IoError, ValueError:
    """A form's token is the user's, of today or yesterday; the secret
    is made once.

    throws IoError: a file failed.
    throws ValueError: a value the test builds is not valid.
    """
    d = temp_dir("csrf")
    k = server_secret(d)
    assert server_secret(d) == k
    now = 1766140000.0
    t = csrf_token(k, "alice", day_of(now))
    assert csrf_ok(k, "alice", t, now)
    assert csrf_ok(k, "alice", t, now + 86400.0)
    assert not csrf_ok(k, "alice", t, now + 2.0 * 86400.0)
    assert not csrf_ok(k, "bob", t, now)
    assert not csrf_ok(k, "alice", "", now)
    assert not csrf_ok(k, "alice", "zz", now)
    drop(d)

def test_socket_declarations() throws ValueError:
    """A socket on every address is declared by protocol and port, one
    on one address with its address; the form keeps the entries that
    match no socket.

    throws ValueError: a value the test builds is not valid.
    """
    assert socket_decl("tcp", "0.0.0.0", 80) == "tcp/80"
    assert socket_decl("udp", "::", 53) == "udp/53"
    assert socket_decl("tcp", "*", 22) == "tcp/22"
    assert socket_decl("tcp", "192.0.2.20", 443) == "tcp/443@192.0.2.20"
    socks = [
        Sock("tcp", "0.0.0.0", 22),
        Sock("tcp", "192.0.2.20", 443),
        Sock("udp", "0.0.0.0", 1194),
    ]
    cur = Machine("", [8443, 22], "", ["udp/53"])
    assert other_entries(cur, socks) == ["8443", "udp/53"]
    var f: dict[str, str] = {}
    f["reach"] = "vpn"
    f["other"] = "8443, udp/53"
    f["sock:tcp/443@192.0.2.20"] = "internet"
    f["sock:udp/1194"] = "internet"
    m = machine_from_form(cur, socks, f)
    # tcp/22 is not in the form: it keeps its state (declared by 22)
    assert m.reach == "vpn"
    assert m.internet_ports == [8443]
    assert m.internet_sockets == ["udp/53", "tcp/22", "tcp/443@192.0.2.20", "udp/1194"]
    assert m.source == "dashboard"
    f["sock:tcp/22"] = "firewall"
    assert (
        machine_from_form(cur, socks, f).internet_sockets
        == ["udp/53", "tcp/443@192.0.2.20", "udp/1194"]
    )
    var bad = false
    f["other"] = "tcp/99999"
    try:
        machine_from_form(cur, socks, f)
    except ValueError:
        bad = true
    assert bad

def test_settings_merge() throws IoError, ValueError:
    """The dashboard's settings override the file's entry by entry, add
    their own, and revert to the file's when removed; they survive a
    reload.

    throws IoError: a file failed.
    throws ValueError: a value the test builds is not valid.
    """
    d = temp_dir("merge")
    base = base_config(d)
    var s = Settings()
    var f: dict[str, str] = {}
    f["action"] = "save"
    f["sock:tcp/443@192.0.2.20"] = "internet"
    socks = [Sock("tcp", "192.0.2.20", 443)]
    line = apply_machine(s, base, "edge1", socks, f)
    assert line.starts_with("machines.edge1: {\"reach\": \"\", \"internet_ports\": [8443]")
    assert line.ends_with(
        "\"internet_ports\": [\"tcp/443@192.0.2.20\"], \"ecosystem\": \"\", \"bans\": \"\"}",
    )
    var m: dict[str, str] = {}
    m["action"] = "save"
    m["cve"] = "CVE-2024-1086"
    m["note"] = "kernel patched"
    apply_mitigation(s, base, m)
    m["cve"] = "CVE-2025-0001"
    m["note"] = "service off"
    apply_mitigation(s, base, m)
    var r: dict[str, str] = {}
    r["action"] = "save"
    r["name"] = "ports"
    r["events"] = "port_opened"
    r["users"] = "bob@example.org"
    apply_rule(s, base, r)
    save_settings(d, s)
    s2 = load_settings(d)
    c = merged(base, s2)
    assert c.machine("edge1").source == "dashboard"
    assert c.machine("edge1").internet_sockets == ["tcp/443@192.0.2.20"]
    assert c.mitigations["CVE-2024-1086"] == "kernel patched"
    assert c.mitigations["CVE-2025-0001"] == "service off"
    assert len(c.rules) == 2 and c.rules[1].name == "ports" and c.rules[1].delay_hours == 4.0
    # the machine's sockets: declared in the dashboard
    x = exposure_of("edge1", parse(PROFILE), c.machine("edge1"))
    for l in x.listeners:
        if l.port == 443:
            assert l.reach == "internet" and l.why == "declared in the dashboard"
    var s3 = s2.clone()
    var rv: dict[str, str] = {}
    rv["action"] = "revert"
    apply_machine(s3, base, "edge1", socks, rv)
    rv["cve"] = "CVE-2024-1086"
    apply_mitigation(s3, base, rv)
    rv["name"] = "ports"
    apply_rule(s3, base, rv)
    c3 = merged(base, s3)
    assert c3.machine("edge1").internet_ports == [8443] and c3.machine("edge1").source == ""
    assert c3.mitigations["CVE-2024-1086"] == "nf_tables blocked"
    assert len(c3.rules) == 1
    var bad = false
    r["users"] = ""
    try:
        apply_rule(s3, base, r)
    except ValueError:
        bad = true
    assert bad
    drop(d)

def test_web_allow_settings() throws IoError, ValueError:
    """The dashboard's web exceptions: added once, removed, refused when
    not `HOST PATH_PREFIX`; kept and reloaded; added to the file's.

    throws IoError: a file failed.
    throws ValueError: a value the test builds is not valid.
    """
    d = temp_dir("webAllow")
    var base = base_config(d)
    base.attacks.web_allow = ["* /static/"]
    var s = Settings()
    var f: dict[str, str] = {}
    f["action"] = "add"
    f["host"] = " mail1 "
    f["prefix"] = "/new/"
    assert apply_web_allow(s, f) == "web_allow: added mail1 /new/"
    apply_web_allow(s, f)
    f["host"] = "*"
    f["prefix"] = "/static/"
    apply_web_allow(s, f)
    f["host"] = "web1"
    f["prefix"] = "/app/"
    apply_web_allow(s, f)
    assert s.web_allow == ["mail1 /new/", "* /static/", "web1 /app/"]
    f["action"] = "remove"
    assert apply_web_allow(s, f) == "web_allow: removed web1 /app/"
    assert s.web_allow == ["mail1 /new/", "* /static/"]
    save_settings(d, s)
    var s2 = load_settings(d)
    assert s2.web_allow == ["mail1 /new/", "* /static/"]
    c = merged(base, s2)
    assert c.attacks.web_allow == ["* /static/", "mail1 /new/"]
    assert base.attacks.web_allow == ["* /static/"]
    for host, prefix, action in [
        ("mail1", "new/", "add"),
        ("", "/new/", "add"),
        ("a b", "/x", "add"),
        ("mail1", "/new/", "drop"),
    ]:
        var g: dict[str, str] = {}
        g["host"] = host
        g["prefix"] = prefix
        g["action"] = action
        var bad = false
        try:
            apply_web_allow(s2, g)
        except ValueError:
            bad = true
        assert bad
    drop(d)

def post(path: str, user: str, pw: str, fields: list[(str, str)], origin: str) -> Request:
    """A form's POST to the dashboard.

    path: the path.
    user: the user's name.
    pw: its password.
    fields: the form's fields.
    origin: the `Origin` header, "" for none.
    returns: the request.
    """
    var h: dict[str, str] = {}
    h["authorization"] = basic(user, pw)
    h["host"] = "vigipat.example.org"
    h["content-type"] = "application/x-www-form-urlencoded"
    if origin != "":
        h["origin"] = origin
    return Request("POST", path, "", h, form_encode(fields), "HTTP/1.1")

def get(path: str, user: str, pw: str) -> Request:
    """A GET of a dashboard page.

    path: the path.
    user: the user's name.
    pw: its password.
    returns: the request.
    """
    var h: dict[str, str] = {}
    h["authorization"] = basic(user, pw)
    h["host"] = "vigipat.example.org"
    return Request("GET", path, "", h, "", "HTTP/1.1")

def test_forms() throws IoError, ValueError:
    """The settings' forms over the routes: the shared password (no
    user kept) sees the pages view-only, without the forms; a view-only
    user sees the pages without the forms and is refused a POST; a POST
    from another site or without the token is refused; an admin's
    change shows on the machine's page and asks for a re-assessment;
    its revert gives the file's back.

    throws IoError: a file failed.
    throws ValueError: a value the test builds is not valid.
    """
    d = temp_dir("forms")
    base = base_config(d)
    store_profile(d, "edge1", parse(PROFILE))
    site = Site(d, base)
    # no user: the shared password, view-only: the page without the forms
    page = route(site, get("/machine/edge1", "x", "shared password"), "127.0.0.1")
    assert page.status == 200 and not page.body.contains("<form")
    assert page.body.contains("openvpn")
    add_user(d, "admin", cheap("admin password"), PERMISSIONS)
    add_user(d, "viewer", cheap("viewer password"), ["view"])
    assert route(site, get("/machine/edge1", "x", "shared password"), "127.0.0.1").status == 401
    assert route(site, get("/settings", "admin", "admin password"), "10.9.9.9").status == 404
    v = route(site, get("/machine/edge1", "viewer", "viewer password"), "127.0.0.1")
    assert v.status == 200
    assert v.body.contains("openvpn") and not v.body.contains("<form")
    assert v.headers["Content-Security-Policy"].contains("form-action 'self'")
    vs = route(site, get("/settings", "viewer", "viewer password"), "127.0.0.1")
    assert vs.status == 200 and vs.body.contains("CVE-2024-1086") and not vs.body.contains("<form")
    k = server_secret(d)
    now = float(time_ns()) / 1000000000.0
    vt = csrf_token(k, "viewer", day_of(now))
    at = csrf_token(k, "admin", day_of(now))
    o = "https://vigipat.example.org"
    fields = [
        ("csrf", at),
        ("action", "save"),
        ("reach", ""),
        ("sock:tcp/443@192.0.2.20", "internet"),
    ]
    assert (
        route(site, post("/settings/machine/edge1", "viewer", "viewer password", [("csrf", vt), ("action", "save")], o), "127.0.0.1").status
        == 403
    )
    assert (
        route(site, post("/settings/machine/edge1", "admin", "admin password", fields, "https://evil.example.com"), "127.0.0.1").status
        == 403
    )
    assert (
        route(site, post("/settings/machine/edge1", "admin", "admin password", fields, ""), "127.0.0.1").status
        == 403
    )
    assert (
        route(site, post("/settings/machine/edge1", "admin", "admin password", [("action", "save"), ("sock:tcp/443@192.0.2.20", "internet")], o), "127.0.0.1").status
        == 403
    )
    assert (
        route(site, post("/settings/machine/edge1", "admin", "admin password", [("csrf", vt), ("action", "save")], o), "127.0.0.1").status
        == 403
    )
    assert not exists(d + "/settings.json")
    ok = route(
        site,
        post("/settings/machine/edge1", "admin", "admin password", fields, o),
        "127.0.0.1",
    )
    assert ok.status == 303 and ok.headers["Location"] == "/machine/edge1"
    assert take_reassess(d)
    after = route(site, get("/machine/edge1", "viewer", "viewer password"), "127.0.0.1")
    assert after.body.contains("<b>internet</b>: declared in the dashboard")
    bad = route(
        site,
        post(
            "/settings/mitigation",
            "admin",
            "admin password",
            [("csrf", at), ("action", "save"), ("cve", "CVE-1"), ("note", "")],
            o,
        ),
        "127.0.0.1",
    )
    assert bad.status == 400
    back = route(
        site,
        post(
            "/settings/machine/edge1",
            "admin",
            "admin password",
            [("csrf", at), ("action", "revert")],
            o,
        ),
        "127.0.0.1",
    )
    assert back.status == 303
    again = route(site, get("/machine/edge1", "viewer", "viewer password"), "127.0.0.1")
    assert not again.body.contains("declared in the dashboard")
    assert again.body.contains("Declaration from server.toml")
    drop(d)

def test_attacks_page() throws IoError, ValueError:
    """The attacks page and its forms: a viewer sees the bans without
    the forms and is refused a ban; an admin bans an address, lifts the
    ban, puts a block on the never-ban list; a private address is
    refused a ban; the scanners of the last day are listed.

    throws IoError: a file failed.
    throws ValueError: a value the test builds is not valid.
    """
    d = temp_dir("attackpage")
    site = Site(d, base_config(d))
    add_user(d, "admin", cheap("admin password"), PERMISSIONS)
    add_user(d, "viewer", cheap("viewer password"), ["view"])
    k = server_secret(d)
    now = float(time_ns()) / 1000000000.0
    at = csrf_token(k, "admin", day_of(now))
    vt = csrf_token(k, "viewer", day_of(now))
    o = "https://vigipat.example.org"
    empty = route(site, get("/attacks", "viewer", "viewer password"), "127.0.0.1")
    assert empty.status == 200 and not empty.body.contains("<form")
    assert (
        route(site, post("/attacks/ban", "viewer", "viewer password", [("csrf", vt), ("addr", "203.0.113.7")], o), "127.0.0.1").status
        == 403
    )
    ban = route(
        site,
        post(
            "/attacks/ban",
            "admin",
            "admin password",
            [("csrf", at), ("addr", "203.0.113.7"), ("days", "2"), ("reason", "test")],
            o,
        ),
        "127.0.0.1",
    )
    assert ban.status == 303 and ban.headers["Location"] == "/attacks"
    page = route(site, get("/attacks", "admin", "admin password"), "127.0.0.1")
    assert page.status == 200 and page.body.contains("203.0.113.7") and page.body.contains("<form")
    refused_ban = route(
        site,
        post("/attacks/ban", "admin", "admin password", [("csrf", at), ("addr", "10.1.2.3")], o),
        "127.0.0.1",
    )
    assert refused_ban.status == 400
    unban = route(
        site,
        post(
            "/attacks/unban",
            "admin",
            "admin password",
            [("csrf", at), ("addr", "203.0.113.7")],
            o,
        ),
        "127.0.0.1",
    )
    assert unban.status == 303
    never = route(
        site,
        post(
            "/attacks/never",
            "admin",
            "admin password",
            [("csrf", at), ("action", "add"), ("addr", "198.51.100.0/24")],
            o,
        ),
        "127.0.0.1",
    )
    assert never.status == 303
    after = route(site, get("/attacks", "viewer", "viewer password"), "127.0.0.1")
    assert after.body.contains("198.51.100.0/24") and not after.body.contains("203.0.113.7")
    assert after.body.contains("Scanners, last 24 hours (0)")
    # a web exception: refused to a viewer, added by an admin, shown
    assert (
        route(site, post("/attacks/web_allow", "viewer", "viewer password", [("csrf", vt), ("action", "add"), ("host", "mail1"), ("prefix", "/new/")], o), "127.0.0.1").status
        == 403
    )
    assert not after.body.contains("Add a web exception")
    wa = route(
        site,
        post(
            "/attacks/web_allow",
            "admin",
            "admin password",
            [("csrf", at), ("action", "add"), ("host", "mail1"), ("prefix", "/new/")],
            o,
        ),
        "127.0.0.1",
    )
    assert wa.status == 303 and wa.headers["Location"] == "/attacks"
    assert load_settings(d).web_allow == ["mail1 /new/"]
    wpage = route(site, get("/attacks", "admin", "admin password"), "127.0.0.1")
    assert (
        wpage.body.contains("<td>mail1</td><td>/new/</td><td>dashboard</td>")
        and wpage.body.contains("Add a web exception")
    )
    bad_wa = route(
        site,
        post(
            "/attacks/web_allow",
            "admin",
            "admin password",
            [("csrf", at), ("action", "add"), ("host", "mail1"), ("prefix", "new")],
            o,
        ),
        "127.0.0.1",
    )
    assert bad_wa.status == 400
    # the scanners of the last day, and why one is not banned
    var st = AttackState()
    st.scanners["10.9.8.7"] = Scanner(
        now - 60.0,
        now - 60.0,
        now - 30.0,
        25,
        ["web1"],
        "25 ports blocked on web1 within 10 min (1,2,3)",
        "not banned: private address",
    )
    st.scanners["203.0.113.99"] = Scanner(
        now - 3.0 * 86400.0,
        now - 2.0 * 86400.0,
        now - 2.0 * 86400.0,
        40,
        ["web1"],
        "old",
        "",
    )
    save_attack_state(d, st)
    sc = route(site, get("/attacks", "viewer", "viewer password"), "127.0.0.1")
    assert (
        sc.body.contains("Scanners, last 24 hours (1)")
        and sc.body.contains("<b>1</b>scanners, 24 h")
    )
    assert sc.body.contains("10.9.8.7") and sc.body.contains("not banned: private address")
    assert not sc.body.contains("203.0.113.99")
    drop(d)

def test_dashboard_acks() throws IoError, ValueError:
    """The alerts page and its acknowledgements over the routes: a
    viewer sees no form and is refused; a POST from another site or
    without the token is refused; a user with `acks` acknowledges the
    alerts its Zulip e-mail may, several at once, and is told why not
    for the others; the acknowledgement is recorded from the dashboard
    and answered on Zulip at the scheduler's next tick; an
    administrator sets a user's Zulip e-mail, another user may not.

    throws IoError: a file failed.
    throws ValueError: a value the test builds is not valid.
    """
    d = temp_dir("acks")
    var c = base_config(d)
    c.zulip.ack_users = ["ops@example.org"]
    site = Site(d, c)
    add_user(d, "admin", cheap("admin password"), PERMISSIONS)
    add_user(d, "viewer", cheap("viewer password"), ["view"])
    add_user(d, "alice", cheap("alice password"), ["view", "acks"], "alice@example.org")
    assert [u.zulip for u in read_users(d)] == ["", "", "alice@example.org"]
    # a new password keeps the e-mail
    add_user(d, "alice", cheap("alice password"), ["view", "acks"])
    assert read_users(d)[2].zulip == "alice@example.org"
    var st = AlertState()
    var e1 = Alert("A1", "k1", "web1", "event", "ACKNOWLEDGE", "root_key_added", "root")
    e1.users = ["alice@example.org"]
    e1.reasons = ["new ssh key for root"]
    var e2 = e1.clone()
    e2.id = "A2"
    e2.key = "k2"
    var v3 = Alert("A3", "k3", "app1", "vuln", "CRITICAL", "upgrade", "nginx")
    var m4 = Alert("A4", "k4", "app1", "vuln", "MAJOR", "upgrade", "curl")
    st.alerts = [e1, e2, v3, m4]
    st.next_id = 5
    save_state(d, st)
    k = server_secret(d)
    now = float(time_ns()) / 1000000000.0
    vt = csrf_token(k, "viewer", day_of(now))
    at = csrf_token(k, "alice", day_of(now))
    o = "https://vigipat.example.org"
    page = route(site, get("/alerts", "viewer", "viewer password"), "127.0.0.1")
    assert page.status == 200 and page.body.contains("Alerts to acknowledge (3)")
    assert not page.body.contains("<form") and not page.body.contains("A4")
    assert (
        route(site, post("/alerts/ack", "viewer", "viewer password", [("csrf", vt), ("id", "A1")], o), "127.0.0.1").status
        == 403
    )
    assert (
        route(site, post("/alerts/ack", "alice", "alice password", [("csrf", at), ("id", "A1")], "https://evil.example.com"), "127.0.0.1").status
        == 403
    )
    assert (
        route(site, post("/alerts/ack", "alice", "alice password", [("id", "A1")], o), "127.0.0.1").status
        == 403
    )
    apage = route(site, get("/alerts", "alice", "alice password"), "127.0.0.1")
    assert apage.body.contains("acknowledge selected") and apage.body.contains("value=\"A1\"")
    assert apage.body.contains(
        "alice@example.org is not among those who may acknowledge it (ops@example.org)",
    )
    # A1 and A2 at once, A3 refused (only ops@example.org may)
    r = route(
        site,
        post(
            "/alerts/ack",
            "alice",
            "alice password",
            [("csrf", at), ("id", "A1"), ("id", "A2"), ("id", "A3")],
            o,
        ),
        "127.0.0.1",
    )
    assert r.status == 303 and r.headers["Location"].starts_with("/alerts?notice=A3")
    back = load_state(d)
    assert back.alerts[0].acked_by == "alice (dashboard)" and back.alerts[1].status == "closed"
    assert back.alerts[2].acked_by == ""
    assert take_ack_replies(d) == [("web1", "A1-A2 acquittées par alice (dashboard).")]
    assert len(take_ack_replies(d)) == 0
    # the administrator, without an e-mail, may acknowledge A3
    adt = csrf_token(k, "admin", day_of(now))
    r2 = route(
        site,
        post("/alerts/ack", "admin", "admin password", [("csrf", adt), ("id", "A3")], o),
        "127.0.0.1",
    )
    assert r2.status == 303 and r2.headers["Location"] == "/alerts"
    assert load_state(d).alerts[2].acked_by == "admin (dashboard)"
    assert take_ack_replies(d) == [("app1", "[A3] acquitté par admin (dashboard).")]
    # the Zulip e-mails: set by an administrator only
    spage = route(site, get("/settings", "admin", "admin password"), "127.0.0.1")
    assert spage.body.contains("<h2>Users</h2>") and spage.body.contains("alice@example.org")
    assert not route(site, get("/settings", "alice", "alice password"), "127.0.0.1").body.contains("<h2>Users</h2>")
    assert (
        route(site, post("/settings/user", "alice", "alice password", [("csrf", at), ("name", "alice"), ("zulip", "x@example.org")], o), "127.0.0.1").status
        == 403
    )
    r3 = route(
        site,
        post(
            "/settings/user",
            "admin",
            "admin password",
            [("csrf", adt), ("name", "viewer"), ("zulip", "v@example.org")],
            o,
        ),
        "127.0.0.1",
    )
    assert r3.status == 303 and read_users(d)[1].zulip == "v@example.org"
    assert (
        route(site, post("/settings/user", "admin", "admin password", [("csrf", adt), ("name", "viewer"), ("zulip", "not an address")], o), "127.0.0.1").status
        == 400
    )
    assert set_zulip(d, "viewer", "") and read_users(d)[1].zulip == ""
    drop(d)
