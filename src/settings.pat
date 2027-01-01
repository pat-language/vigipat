"""The settings edited in the dashboard: `<data>/settings.json`, which
the server writes (beside its old copy, then renamed over it) and
which overrides the configuration file entry by entry:

```json
{
  "machines": {"edge1": {"reach": "vpn", "internet_ports": [8443, "udp/1194@192.0.2.20"], "ecosystem": ""}},
  "mitigations": {"CVE-2024-1086": "nf_tables blocked by modprobe.d"},
  "acknowledge": [{"name": "root-keys", "events": ["root_key_added"], "hosts": [],
                   "contains": "", "users": ["alice@example.org"], "delay_hours": 4.0}],
  "never_ban": ["192.0.2.0/24"],
  "web_allow": ["mail1 /new/"]
}
```

A machine's entry replaces its `[machines.NAME]` table whole, a
mitigation its CVE's note, a rule the `[[acknowledge]]` rule of the same
name; an entry the file does not have is added; the `never_ban`
blocks are added to `[attacks] never_ban`'s, the `web_allow` exceptions
to `[attacks] web_allow`'s. Removing an entry reverts
to the file's. The scheduler reads the settings at each tick,
and re-assesses every machine after a change (`<data>/reassess`).
"""

from std.json import (
    Json,
    JsonNull,
    JsonInt,
    JsonFloat,
    JsonStr,
    JsonArray,
    JsonObject,
    json_loads,
    json_dumps,
)
from config import (
    Config,
    Machine,
    AckRule,
    parse_machine,
    parse_rule,
    parse_socket,
    web_allow_entry,
)
from store import valid_host
from netaddr import valid_cidr, canon_ip

@clone
class Settings:
    """The dashboard's overrides.

    machines: the machines' declarations, by name.
    mitigations: the mitigations' notes, by CVE.
    rules: the acknowledgement rules.
    never_ban: the addresses and blocks never banned, besides the
        configuration's.
    web_allow: the exceptions to the web attack alerts (`HOST
        PATH_PREFIX`), besides the configuration's.
    """
    machines: dict[str, Machine] = {}
    mitigations: dict[str, str] = {}
    rules: list[AckRule] = []
    never_ban: list[str] = []
    web_allow: list[str] = []

    def rule(self, name: str) -> Option[AckRule]:
        """A rule by name.

        name: the rule's name.
        returns: it, None when there is none.
        """
        for r in self.rules:
            if r.name == name:
                return Some(r.clone())
        return None

def settings_path(data: str) -> str:
    """The settings file.

    data: the data directory.
    returns: the path.
    """
    return data + "/settings.json"

def load_settings(data: str) -> Settings throws IoError, ValueError:
    """The dashboard's settings.

    data: the data directory.
    returns: them, none when the file does not exist.
    throws IoError: it cannot be read.
    throws ValueError: it is not valid.
    """
    p = settings_path(data)
    var s = Settings()
    if not exists(p):
        return s
    j = json_loads(read_file(p)?)
    for name, m in j.get("machines").unwrap_or(JsonObject({})).as_dict().unwrap_or({}).items():
        var d = parse_machine(name, m, p)
        d.source = "dashboard"
        s.machines[name] = d
    for cve, note in j.get("mitigations").unwrap_or(JsonObject({})).as_dict().unwrap_or({}).items():
        s.mitigations[cve] = note.as_str().unwrap_or("")
    for r in j.get("acknowledge").unwrap_or(JsonNull).as_list().unwrap_or([]):
        s.rules.append(parse_rule(r, p))
    for c in j.get("never_ban").unwrap_or(JsonNull).as_list().unwrap_or([]):
        x = c.as_str().unwrap_or("")
        if valid_cidr(x) and not (x in s.never_ban):
            s.never_ban.append(x)
    for c in j.get("web_allow").unwrap_or(JsonNull).as_list().unwrap_or([]):
        w = web_allow_entry(c.as_str().unwrap_or(""))
        if w != "" and not (w in s.web_allow):
            s.web_allow.append(w)
    return s

def machine_json(m: Machine) -> Json:
    """A machine's declaration as kept.

    m: the declaration.
    returns: `{"reach", "internet_ports", "ecosystem", "bans"}`.
    """
    var ports: list[Json] = [JsonInt(p) for p in m.internet_ports]
    for e in m.internet_sockets:
        ports.append(JsonStr(e))
    return JsonObject(
        {
            "reach": JsonStr(m.reach),
            "internet_ports": JsonArray(move ports),
            "ecosystem": JsonStr(m.ecosystem),
            "bans": JsonStr(m.bans),
        },
    )

def rule_json(r: AckRule) -> Json:
    """A rule as kept.

    r: the rule.
    returns: its fields, as `[[acknowledge]]` names them.
    """
    return JsonObject(
        {
            "name": JsonStr(r.name),
            "events": JsonArray([JsonStr(x) for x in r.events]),
            "hosts": JsonArray([JsonStr(x) for x in r.hosts]),
            "contains": JsonStr(r.contains),
            "users": JsonArray([JsonStr(x) for x in r.users]),
            "delay_hours": JsonFloat(r.delay_hours),
        },
    )

def settings_json(s: Settings) -> Json:
    """The settings as kept.

    s: the settings.
    returns: the JSON.
    """
    var ms: dict[str, Json] = {}
    for name in sorted(s.machines.keys()):
        ms[name] = machine_json(s.machines[name])
    var mit: dict[str, Json] = {}
    for cve in sorted(s.mitigations.keys()):
        mit[cve] = JsonStr(s.mitigations[cve])
    return JsonObject(
        {
            "machines": JsonObject(move ms),
            "mitigations": JsonObject(move mit),
            "acknowledge": JsonArray([rule_json(r) for r in s.rules]),
            "never_ban": JsonArray([JsonStr(x) for x in s.never_ban]),
            "web_allow": JsonArray([JsonStr(x) for x in s.web_allow]),
        },
    )

def save_settings(data: str, s: Settings) throws IoError:
    """Keep the settings: written beside the old copy, renamed over it.

    data: the data directory.
    s: the settings.
    throws IoError: the write failed.
    """
    p = settings_path(data)
    write_file(p + ".new", json_dumps(settings_json(s), indent = 2) + "\n")?
    rename(p + ".new", p)?

def merged(base: Config, s: Settings) -> Config:
    """The configuration with the dashboard's settings over it.

    base: the configuration file's.
    s: the settings.
    returns: the configuration in force.
    """
    var c = base.clone()
    for name, m in s.machines.items():
        c.machines[name] = m.clone()
    for cve, note in s.mitigations.items():
        c.mitigations[cve] = note
    for r in s.rules:
        var found = false
        for i in range(len(c.rules)):
            if c.rules[i].name == r.name:
                c.rules[i] = r.clone()
                found = true
        if not found:
            c.rules.append(r.clone())
    for x in s.never_ban:
        if not (x in c.attacks.never_ban):
            c.attacks.never_ban.append(x)
    for x in s.web_allow:
        if not (x in c.attacks.web_allow):
            c.attacks.web_allow.append(x)
    return c

def effective_config(base: Config) -> Config:
    """The configuration in force: the file's, with the settings over
    it; the file's alone (and a line on stderr) when the settings cannot
    be read.

    base: the configuration file's.
    returns: the configuration.
    """
    try:
        return merged(base, load_settings(base.data))
    except IoError as e:
        eprint(f"vigipat: {settings_path(base.data)}: {e.message()}: the settings are not applied")
    except ValueError as e:
        eprint(f"vigipat: {settings_path(base.data)}: {e.message()}: the settings are not applied")
    return base.clone()

# ---- the scheduler's mark --------------------------------------------------------------------

def reassess_path(data: str) -> str:
    """The mark that asks the scheduler to re-assess every machine.

    data: the data directory.
    returns: the path.
    """
    return data + "/reassess"

def mark_reassess(data: str) throws IoError:
    """Ask the scheduler to re-assess every machine at its next tick.

    data: the data directory.
    throws IoError: the mark cannot be written.
    """
    write_file(reassess_path(data), "")?

def take_reassess(data: str) -> bool throws IoError:
    """Whether a re-assessment was asked; the mark is removed.

    data: the data directory.
    returns: true when it was.
    throws IoError: the mark cannot be removed.
    """
    p = reassess_path(data)
    if not exists(p):
        return false
    remove(p)?
    return true

# ---- the sockets' declarations ---------------------------------------------------------------

def is_wildcard(address: str) -> bool:
    """Whether a socket's address is every address.

    address: the address.
    returns: true for `0.0.0.0`, `::` and `*`.
    """
    return address == "0.0.0.0" or address == "::" or address == "*"

def socket_decl(proto: str, address: str, port: int) -> str:
    """The declaration that makes one listening socket reachable from
    the internet.

    proto: `tcp` or `udp`.
    address: the socket's address.
    port: its port.
    returns: `PROTO/PORT` for a socket on every address,
        `PROTO/PORT@ADDRESS` for one on one address.
    """
    if is_wildcard(address):
        return f"{proto}/{port}"
    return f"{proto}/{port}@{address}"

def entry_matches(entry: str, proto: str, address: str, port: int) -> bool:
    """Whether a declared internet port covers a socket.

    entry: `443` or `PROTO/PORT[@ADDRESS]`.
    proto: the socket's protocol.
    address: its address.
    port: its port.
    returns: true when it does.
    """
    match entry.parse_int():
        case Some(n):
            return n == port
        case None:
            pass
    match parse_socket(entry):
        case Some(d):
            p, n, a = d
            return p == proto and n == port and (a == "" or a == address)
        case None:
            return false
    return false

@clone
class Sock:
    """A listening socket, as the machine's form shows it.

    proto: `tcp` or `udp`.
    address: its address.
    port: its port.
    """
    proto: str
    address: str
    port: int

    def decl(self) -> str:
        """Its declaration (socket_decl).

        returns: it.
        """
        return socket_decl(self.proto, self.address, self.port)

def declared_internet(m: Machine, s: Sock) -> bool:
    """Whether a machine's declaration makes a socket reachable from the
    internet, port by port (its `reach` aside).

    m: the declaration.
    s: the socket.
    returns: true when it does.
    """
    for e in m.declared():
        if entry_matches(e, s.proto, s.address, s.port):
            return true
    return false

def other_entries(m: Machine, socks: list[Sock]) -> list[str]:
    """The declared internet ports that cover none of the sockets: a
    port forwarded to another machine, a service not listening now.

    m: the declaration.
    socks: the machine's sockets beyond the loopback.
    returns: the entries, as written.
    """
    var out: list[str] = []
    for e in m.declared():
        var hit = false
        for s in socks:
            if entry_matches(e, s.proto, s.address, s.port):
                hit = true
        if not hit:
            out.append(e)
    return out

def machine_from_form(
    current: Machine,
    socks: list[Sock],
    form: dict[str, str],
) -> Machine throws ValueError:
    """A machine's new declaration from its form: `reach`, `ecosystem`,
    one `sock:DECL` field per socket (`internet` or `firewall`; a socket
    the form does not name keeps its state), and `other`, the further
    entries separated by spaces or commas.

    current: the declaration in force.
    socks: the sockets beyond the loopback, from the latest profile.
    form: the fields.
    returns: the declaration, its source `dashboard`.
    throws ValueError: a bad reach or entry.
    """
    reach = form.get("reach").unwrap_or("").trim()
    if reach != "" and reach != "internet" and reach != "vpn" and reach != "internal":
        raise ValueError(f"the reach is none, internet, vpn or internal, not '{reach}'")
    var ports: list[int] = []
    var sockets: list[str] = []
    for w in form.get("other").unwrap_or("").replace(",", " ").split(" "):
        e = w.trim()
        if e == "":
            continue
        match e.parse_int():
            case Some(n):
                if n < 1 or n > 65535:
                    raise ValueError(f"'{e}' is not a port")
                if not (n in ports):
                    ports.append(n)
                continue
            case None:
                pass
        if parse_socket(e).is_none():
            raise ValueError(f"'{e}' is a port or tcp/PORT, udp/PORT (with @ADDRESS or not)")
        if not (e in sockets):
            sockets.append(e)
    for s in socks:
        d = s.decl()
        var internet = declared_internet(current, s)
        match form.get("sock:" + d):
            case Some(v):
                if v != "internet" and v != "firewall":
                    raise ValueError(f"{d}: internet or firewall, not '{v}'")
                internet = v == "internet"
            case None:
                pass
        if internet and not (d in sockets):
            sockets.append(d)
    var m = Machine(reach, ports, form.get("ecosystem").unwrap_or("").trim(), sockets)
    m.source = "dashboard"
    bans = form.get("bans").unwrap_or(current.bans).trim()
    if bans != "" and bans != "on" and bans != "off":
        raise ValueError(f"bans is on, off or the default, not '{bans}'")
    m.bans = bans
    return m

# ---- the mitigations and the rules ----------------------------------------------------------

def valid_id(s: str, extra: str) -> bool:
    """Whether a text is an identifier: letters, digits, `-`, `_`, `.`
    and the given characters, 1 to 100 of them.

    s: the text.
    extra: the further characters allowed.
    returns: true when it is.
    """
    if s == "" or s.byte_len() > 100:
        return false
    for c in s:
        ok = (
            (c >= 'a' and c <= 'z')
            or (c >= 'A' and c <= 'Z')
            or (c >= '0' and c <= '9')
            or c == '-'
            or c == '_'
            or c == '.'
            or extra.contains(str(c))
        )
        if not ok:
            return false
    return true

def words(s: str) -> list[str]:
    """The words of a field, separated by commas or spaces.

    s: the field.
    returns: the words.
    """
    var out: list[str] = []
    for w in s.replace(",", " ").split(" "):
        t = w.trim()
        if t != "" and not (t in out):
            out.append(t)
    return out

def rule_from_form(form: dict[str, str]) -> AckRule throws ValueError:
    """An acknowledgement rule from its form: `name`, `events`, `hosts`
    and `users` (words separated by commas or spaces), `contains`,
    `delay_hours`.

    form: the fields.
    returns: the rule.
    throws ValueError: a bad name, no events or users, a bad delay.
    """
    name = form.get("name").unwrap_or("").trim()
    if not valid_id(name, ""):
        raise ValueError(f"'{name}' is not a rule name (letters, digits, '-', '_', '.')")
    events = words(form.get("events").unwrap_or(""))
    users = words(form.get("users").unwrap_or(""))
    if len(events) == 0 or len(users) == 0:
        raise ValueError(f"the rule '{name}' needs events and users")
    for e in events:
        if not valid_id(e, ""):
            raise ValueError(f"'{e}' is not an event kind")
    var delay = 4.0
    d = form.get("delay_hours").unwrap_or("").trim()
    if d != "":
        match d.parse_float():
            case Some(x):
                delay = x
            case None:
                raise ValueError(f"the delay is a number of hours, not '{d}'")
    if delay <= 0.0 or delay > 8760.0:
        raise ValueError("the delay is between 0 and 8760 hours")
    return AckRule(
        name,
        events,
        words(form.get("hosts").unwrap_or("")),
        form.get("contains").unwrap_or("").trim(),
        users,
        delay,
    )

def put_rule(s: var Settings, r: AckRule):
    """Set a rule: it replaces the one of the same name, or is added.

    s: the settings.
    r: the rule.
    """
    for i in range(len(s.rules)):
        if s.rules[i].name == r.name:
            s.rules[i] = r.clone()
            return
    s.rules.append(r.clone())

def drop_rule(s: var Settings, name: str) -> bool:
    """Remove a rule.

    s: the settings.
    name: the rule's name.
    returns: true when there was one.
    """
    var kept: list[AckRule] = []
    var found = false
    for r in s.rules:
        if r.name == name:
            found = true
        else:
            kept.append(r.clone())
    s.rules = kept
    return found

# ---- applying a form -------------------------------------------------------------------------

def described(j: Json) -> str:
    """A setting's value for the log.

    j: the value, null when there is none.
    returns: its JSON, `none` for null.
    """
    match j:
        case JsonNull:
            return "none"
        case _:
            return json_dumps(j)
    return "none"

def apply_machine(
    s: var Settings,
    base: Config,
    name: str,
    socks: list[Sock],
    form: dict[str, str],
) -> str throws ValueError:
    """Apply a machine's form: `action=save` sets its declaration,
    `action=revert` removes the dashboard's.

    s: the settings.
    base: the configuration file's.
    name: the machine.
    socks: its sockets beyond the loopback.
    form: the fields.
    returns: the change, for the log: `machines.NAME: BEFORE -> AFTER`.
    throws ValueError: a bad machine name, action or field.
    """
    if not valid_host(name):
        raise ValueError(f"'{name}' is not a machine name")
    before = machine_json(merged(base, s).machine(name))
    action = form.get("action").unwrap_or("")
    if action == "revert":
        s.machines.remove(name)
    elif action == "save":
        s.machines[name] = machine_from_form(merged(base, s).machine(name), socks, form)
    else:
        raise ValueError(f"the action is save or revert, not '{action}'")
    after = machine_json(merged(base, s).machine(name))
    return f"machines.{name}: {described(before)} -> {described(after)}"

def apply_mitigation(s: var Settings, base: Config, form: dict[str, str]) -> str throws ValueError:
    """Apply a mitigation's form: `cve` and `note`; `action=save` sets
    the note, `action=revert` removes the dashboard's.

    s: the settings.
    base: the configuration file's.
    form: the fields.
    returns: the change, for the log.
    throws ValueError: a bad CVE, action or note.
    """
    cve = form.get("cve").unwrap_or("").trim()
    if not valid_id(cve, ":"):
        raise ValueError(f"'{cve}' is not a vulnerability id")
    var before: Json = JsonNull
    match merged(base, s).mitigations.get(cve):
        case Some(n):
            before = JsonStr(n)
        case None:
            pass
    action = form.get("action").unwrap_or("")
    if action == "revert":
        s.mitigations.remove(cve)
    elif action == "save":
        note = form.get("note").unwrap_or("").trim()
        if note == "":
            raise ValueError("the note says what is in place")
        s.mitigations[cve] = note
    else:
        raise ValueError(f"the action is save or revert, not '{action}'")
    var after: Json = JsonNull
    match merged(base, s).mitigations.get(cve):
        case Some(n):
            after = JsonStr(n)
        case None:
            pass
    return f"mitigations.{cve}: {described(before)} -> {described(after)}"

def rule_in(c: Config, name: str) -> Json:
    """A configuration's rule, for the log.

    c: the configuration.
    name: the rule's name.
    returns: it, null when there is none.
    """
    for r in c.rules:
        if r.name == name:
            return rule_json(r)
    return JsonNull

def apply_rule(s: var Settings, base: Config, form: dict[str, str]) -> str throws ValueError:
    """Apply a rule's form: `action=save` sets the rule (rule_from_form),
    `action=revert` removes the dashboard's of that `name`.

    s: the settings.
    base: the configuration file's.
    form: the fields.
    returns: the change, for the log.
    throws ValueError: a bad action or field.
    """
    name = form.get("name").unwrap_or("").trim()
    before = rule_in(merged(base, s), name)
    action = form.get("action").unwrap_or("")
    if action == "revert":
        drop_rule(s, name)
    elif action == "save":
        put_rule(s, rule_from_form(form))
    else:
        raise ValueError(f"the action is save or revert, not '{action}'")
    after = rule_in(merged(base, s), name)
    return f"acknowledge.{name}: {described(before)} -> {described(after)}"

# ---- the addresses never banned ---------------------------------------------------------------

def apply_never_ban(s: var Settings, form: dict[str, str]) -> str throws ValueError:
    """Apply a never-ban form: `addr` (an address or a CIDR block);
    `action=add` adds it to the dashboard's list, `action=remove` takes
    it out.

    s: the settings.
    form: the fields.
    returns: the change, for the log.
    throws ValueError: a bad address or action.
    """
    raw = form.get("addr").unwrap_or("").trim()
    if not valid_cidr(raw):
        raise ValueError(f"'{raw}' is not an address or a CIDR block")
    var x = raw
    if not raw.contains("/"):
        x = canon_ip(raw)
    action = form.get("action").unwrap_or("")
    if action == "add":
        if not (x in s.never_ban):
            s.never_ban.append(x)
        return f"never_ban: added {x}"
    if action == "remove":
        var kept: list[str] = []
        for y in s.never_ban:
            if y != x:
                kept.append(y)
        s.never_ban = kept
        return f"never_ban: removed {x}"
    raise ValueError(f"the action is add or remove, not '{action}'")

# ---- the web attack exceptions ----------------------------------------------------------------

def apply_web_allow(s: var Settings, form: dict[str, str]) -> str throws ValueError:
    """Apply a web-exception form: `host` (a machine or `*`) and
    `prefix` (a path starting with `/`); `action=add` adds the exception
    to the dashboard's list, `action=remove` takes it out.

    s: the settings.
    form: the fields.
    returns: the change, for the log.
    throws ValueError: a bad host, prefix or action.
    """
    host = form.get("host").unwrap_or("").trim()
    prefix = form.get("prefix").unwrap_or("").trim()
    x = web_allow_entry(host + " " + prefix)
    if x == "":
        raise ValueError(
            f"'{host} {prefix}' is not a machine (or *) and a path prefix starting with /",
        )
    action = form.get("action").unwrap_or("")
    if action == "add":
        if not (x in s.web_allow):
            s.web_allow.append(x)
        return f"web_allow: added {x}"
    if action == "remove":
        var kept: list[str] = []
        for y in s.web_allow:
            if y != x:
                kept.append(y)
        s.web_allow = kept
        return f"web_allow: removed {x}"
    raise ValueError(f"the action is add or remove, not '{action}'")
