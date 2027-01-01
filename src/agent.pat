"""`vigipat agent`: the collector as a service. It collects at start,
then every `interval_minutes`, and sends the profile to the server over
HTTPS with its token, when the profile changed or `heartbeat_hours`
after the last one sent. Between two collections it looks at the
package database every minute: once the database has changed and then
stayed still for a minute (an upgrade finished), it collects at once, so
a fixed package closes its alert within about two minutes. A failed send is retried with a growing delay;
what still fails is sent at the next collection.

```toml
server = "https://vigipat-server.example.org:8443"
token_file = "/etc/vigipat/token"     # mode 600
ca_file = "/etc/vigipat/ca.pem"       # the private CA that signed the server's certificate
state = "/var/lib/vigipat-agent"
interval_minutes = 60
heartbeat_hours = 24
logs = true                           # read the logs (docs/logs.md)
log_interval_seconds = 60             # a batch of log events this often (10 at least)
log_heartbeat_minutes = 5             # an empty batch at least this often
jail_poll_seconds = 2                 # the local jails read the logs this often (0: no jails)
# log_sources = ["journal", "web:/var/log/nginx/*access*.log"]   # instead of the defaults
```

Beside the profiles, a task reads the logs, sends their events to the
server and applies the bans (logagent.pat).
"""

from std.json import Json, JsonNull, json_loads, json_dumps
from std.toml import toml_loads
from std.http import http_request
from std.future import block_on, sleep
from config import str_of, float_of
from collect import collect
from history import profile_changes
from osv import jstr
from std.crypto import sha256_hex
from std.process import run_process
from text import words
from release import (
    Manifest,
    RELEASE_PUB,
    parse_manifest,
    verify_manifest,
    version_above,
    this_platform,
)
from version import VERSION
from logagent import LogConf, Endpoint, log_loop
from std.future import spawn_local
from config import str_list

@clone
class AgentConf:
    """The agent's configuration.

    path: the file it was read from.
    server: the server's base URL.
    token_file: the file holding the agent's token.
    ca_file: the CA to verify the server with, "" for the system's.
    state: the agent's directory (the last profile sent).
    interval_minutes: the collection period.
    heartbeat_hours: the longest time between two profiles sent.
    auto_update: whether the agent installs the signed releases the
        server offers.
    logs: the log task's settings.
    """
    path: str = ""
    server: str = ""
    token_file: str = "/etc/vigipat/token"
    ca_file: str = ""
    state: str = "/var/lib/vigipat-agent"
    interval_minutes: float = 60.0
    heartbeat_hours: float = 24.0
    auto_update: bool = true
    logs: LogConf = LogConf()

def parse_agent_config(text: str, path: str) -> AgentConf throws ValueError:
    """The agent's configuration from its TOML text.

    text: the text.
    path: where it was read, for messages.
    returns: the configuration.
    throws ValueError: bad TOML or a bad value.
    """
    j = toml_loads(text)
    var a = AgentConf()
    a.path = path
    a.server = str_of(j, "server", "")
    while a.server.ends_with("/"):
        a.server = a.server.byte_slice(0, a.server.byte_len() - 1)
    if not a.server.starts_with("https://") and not a.server.starts_with("http://127.0.0.1"):
        raise ValueError(f"{path}: server is an https:// URL")
    a.token_file = str_of(j, "token_file", a.token_file)
    a.ca_file = str_of(j, "ca_file", "")
    a.state = str_of(j, "state", a.state)
    a.interval_minutes = float_of(j, "interval_minutes", a.interval_minutes)
    a.heartbeat_hours = float_of(j, "heartbeat_hours", a.heartbeat_hours)
    match j.get("auto_update"):
        case Some(v):
            match v.as_bool():
                case Some(b):
                    a.auto_update = b
                case None:
                    raise ValueError(f"{path}: auto_update is true or false")
        case None:
            pass
    if a.interval_minutes < 1.0 or a.heartbeat_hours <= 0.0:
        raise ValueError(f"{path}: interval_minutes is 1 or more, heartbeat_hours above 0")
    match j.get("logs"):
        case Some(v):
            match v.as_bool():
                case Some(b):
                    a.logs.enabled = b
                case None:
                    raise ValueError(f"{path}: logs is true or false")
        case None:
            pass
    a.logs.interval = float_of(j, "log_interval_seconds", a.logs.interval)
    a.logs.heartbeat_minutes = float_of(j, "log_heartbeat_minutes", a.logs.heartbeat_minutes)
    a.logs.sources = str_list(j, "log_sources", [])
    a.logs.jail_poll = float_of(j, "jail_poll_seconds", a.logs.jail_poll)
    if a.logs.interval < 10.0 or a.logs.heartbeat_minutes <= 0.0:
        raise ValueError(
            f"{path}: log_interval_seconds is 10 or more, log_heartbeat_minutes above 0",
        )
    if a.logs.jail_poll != 0.0 and (a.logs.jail_poll < 0.5 or a.logs.jail_poll > a.logs.interval):
        raise ValueError(
            f"{path}: jail_poll_seconds is 0 (no local jails), or from 0.5 to log_interval_seconds",
        )
    return a

def read_token(path: str) -> str throws IoError:
    """The agent's token, from a file only its owner may read.

    path: the file.
    returns: the token.
    throws IoError: it cannot be read, is empty, or others may read it.
    """
    mode = file_mode(path)?
    if mode & 0o077 != 0:
        raise IoError(
            f"{path}: mode {mode:o}: the token file is readable by its owner only (chmod 600)",
        )
    t = read_file(path)?.trim()
    if t == "":
        raise IoError(f"{path}: empty")
    return t

def now_s() -> float:
    """The time now.

    returns: seconds since the epoch.
    """
    return float(time_ns()) / 1000000000.0

def should_send(
    last: Option[Json],
    last_at: float,
    profile: Json,
    now: float,
    heartbeat_hours: float,
) -> (bool, str):
    """Whether a profile is to be sent.

    last: the last profile sent, None when none was.
    last_at: when it was sent.
    profile: the new one.
    now: the time.
    heartbeat_hours: the longest time between two profiles sent.
    returns: whether, and why in words.
    """
    match last:
        case Some(p):
            n = len(profile_changes(p, profile))
            if n > 0:
                return (true, f"{n} changes")
            if now - last_at >= heartbeat_hours * 3600.0:
                return (true, "heartbeat")
            return (false, "unchanged")
        case None:
            return (true, "first profile")

async def send_profile(a: AgentConf, token: str, profile: Json) -> str throws IoError:
    """POST a profile to the server.

    a: the configuration.
    token: the agent's token.
    profile: the profile.
    returns: the server's answer.
    throws IoError: the connection failed or the server refused it.
    """
    var h: dict[str, str] = {}
    h["Authorization"] = "Bearer " + token
    h["Content-Type"] = "application/json"
    h["User-Agent"] = "vigipat-agent"
    r = await http_request(
        "POST",
        a.server + "/api/v1/profile",
        headers = h,
        body = json_dumps(profile),
        timeout = 60.0,
        ca_file = a.ca_file,
    )
    if r.status != 200:
        raise IoError(f"server answered {r.status}: {r.text().trim()}")
    return r.text().trim()

async def send_with_retry(
    a: AgentConf,
    token: str,
    profile: Json,
    tries: int,
    first_delay: float,
) -> bool:
    """Send a profile, retrying with a delay that doubles.

    a: the configuration.
    token: the agent's token.
    profile: the profile.
    tries: the attempts.
    first_delay: the first delay, seconds.
    returns: whether it was sent.
    """
    var delay = first_delay
    for i in range(tries):
        try:
            ans = await send_profile(a, token, profile)
            eprint(f"vigipat agent: sent: {ans}")
            return true
        except IoError as e:
            eprint(f"vigipat agent: send failed ({i + 1}/{tries}): {e.message()}")
        if i + 1 < tries:
            await sleep(delay)
            delay = min(delay * 2.0, a.interval_minutes * 30.0)
    return false

def load_last(state: str) -> (Option[Json], float):
    """The last profile sent and when.

    state: the agent's directory.
    returns: the profile (None when none was sent or it cannot be read)
        and the time.
    """
    p = state + "/last-sent.json"
    if not exists(p):
        return (None, 0.0)
    try:
        j = json_loads(read_file(p)?)
        return (
            Some(j.get("profile").unwrap_or(JsonNull)),
            j.get("sent_at").unwrap_or(JsonNull).as_float().unwrap_or(0.0),
        )
    except IoError:
        return (None, 0.0)
    except ValueError:
        return (None, 0.0)
    return (None, 0.0)

def save_last(state: str, profile: Json, at: float) throws IoError:
    """Keep the last profile sent.

    state: the agent's directory.
    profile: the profile.
    at: when it was sent.
    throws IoError: it cannot be written.
    """
    makedirs(state)?
    p = state + "/last-sent.json"
    write_file(
        p + ".new",
        "{\"sent_at\": " + f"{at}" + ", \"profile\": " + json_dumps(profile) + "}\n",
    )?
    chmod(p + ".new", 0o600)?
    rename(p + ".new", p)?

async def agent_cycle(a: AgentConf, token: str, tries: int) -> bool throws IoError:
    """One collection, and its sending when due.

    a: the configuration.
    token: the agent's token.
    tries: the attempts to send.
    returns: false when a profile due was not sent.
    throws IoError: the state cannot be written.
    """
    profile = collect([])
    last, last_at = load_last(a.state)
    now = now_s()
    send, why = should_send(last, last_at, profile, now, a.heartbeat_hours)
    if not send:
        return true
    eprint(f"vigipat agent: sending the profile ({why})")
    if await send_with_retry(a, token, profile, tries, 30.0):
        save_last(a.state, profile, now)
        return true
    return false

# ---- self-update -------------------------------------------------------------------------

def self_exe() -> str:
    """The path of the running binary.

    returns: /proc/self/exe's target on Linux; on FreeBSD, which has no
        /proc, `procstat -b`'s for this process (the parent of the
        `sh` that asks: pat gap 18); "" when unknown.
    """
    if exists("/proc/self/exe"):
        return realpath("/proc/self/exe").unwrap_or("")
    match run_process(["sh", "-c", "procstat -b $PPID"]):
        case Ok(r):
            if r.status == 0:
                for line in r.out.split("\n"):
                    w = words(line)
                    if len(w) >= 4 and w[0] != "PID":
                        return realpath(w[len(w) - 1]).unwrap_or(w[len(w) - 1])
        case Err(_):
            pass
    return ""

def installed_binary(a: AgentConf) -> str:
    """Where the agent's binary lives: the unit runs it from there, and a
    new release replaces it there.

    a: the configuration.
    returns: the path.
    """
    return a.state + "/bin/vigipat"

async def fetch_text(a: AgentConf, token: str, url: str) -> str throws IoError:
    """GET a text from the server.

    a: the configuration.
    token: the agent's token.
    url: the URL.
    returns: the body.
    throws IoError: the request failed or the server refused it.
    """
    var h: dict[str, str] = {}
    h["Authorization"] = "Bearer " + token
    h["User-Agent"] = "vigipat-agent/" + VERSION
    r = await http_request("GET", url, headers = h, timeout = 60.0, ca_file = a.ca_file)
    if r.status != 200:
        raise IoError(f"{url}: server answered {r.status}")
    return r.text()

async def self_update(a: AgentConf, token: str) -> bool throws IoError:
    """Install the release the server offers when it is signed by the
    release key, for this platform, and of a version above this one.
    The binary is checked (size, SHA-256, `vigipat version`) before it
    replaces the installed one, which is kept as `vigipat.prev`.

    a: the configuration.
    token: the agent's token.
    returns: true when a new binary was installed (the agent then exits,
        and systemd starts the new one).
    throws IoError: a download, a check or a file failed.
    """
    target = installed_binary(a)
    me = self_exe()
    if me != target:
        # a unit that runs another binary would start this version again
        return false
    platform = this_platform()
    base = a.server + "/api/v1/release/" + platform
    var text = ""
    try:
        text = await fetch_text(a, token, base + "/manifest.json")
    except IoError as e:
        if e.message().contains("answered 404"):
            return false
        raise e
    sig = await fetch_text(a, token, base + "/manifest.sig")
    if not verify_manifest(RELEASE_PUB, text, sig):
        raise IoError("the release's manifest is not signed by the release key: ignored")
    var m = Manifest("", "", 0, "")
    try:
        m = parse_manifest(text)
    except ValueError as e:
        raise IoError("the release's manifest: " + e.message())
    if m.platform != platform:
        raise IoError(f"the manifest is for {m.platform}, this machine is {platform}")
    if not version_above(m.version, VERSION):
        return false
    eprint(f"vigipat agent: release {m.version} offered (this is {VERSION})")
    new = target + ".new"
    var h: dict[str, str] = {}
    h["Authorization"] = "Bearer " + token
    h["User-Agent"] = "vigipat-agent/" + VERSION
    r = await http_request(
        "GET",
        base + "/vigipat",
        headers = h,
        timeout = 120.0,
        ca_file = a.ca_file,
        to_file = new,
    )
    if r.status != 200:
        remove(new)
        raise IoError(f"the release's binary: server answered {r.status}")
    data = read_bytes(new)?
    if len(data) != m.size or sha256_hex(data) != m.sha256:
        remove(new)
        raise IoError("the release's binary does not match its manifest: removed")
    chmod(new, 0o755)?
    out = run_process([new, "version"], timeout = 30.0)?
    if out.status != 0 or out.out.trim() != m.version:
        remove(new)
        raise IoError(f"the release's binary answers '{out.out.trim()}' to `version`: removed")
    if exists(target):
        rename(target, target + ".prev")?
    rename(new, target)?
    eprint(f"vigipat agent: updated to {m.version}; restarting")
    return true

# the package databases of dpkg, rpm (old and new places) and FreeBSD's pkg
PACKAGE_DBS = [
    "/var/lib/dpkg/status",
    "/var/lib/rpm/rpmdb.sqlite",
    "/var/lib/rpm/Packages",
    "/usr/lib/sysimage/rpm/rpmdb.sqlite",
    "/var/db/pkg/local.sqlite",
]

# how often the package database is looked at, seconds
WATCH_STEP = 60.0

def packages_stamp(paths: list[str]) -> str:
    """A stamp of the package databases: their modification times.

    paths: the files to look at; the missing ones are skipped.
    returns: the stamp, equal between two calls when no database changed.
    """
    var s = ""
    for p in paths:
        if exists(p):
            try:
                s += f"{p}={mtime(p)?};"
            except IoError:
                s += f"{p}=?;"
    return s

@clone
class Watch:
    """The package-database watch between two collections.

    seen: the stamp at the last look.
    collected: the stamp at the last collection.
    """
    seen: str
    collected: str

def watch_due(w: var Watch, now_stamp: str) -> bool:
    """Whether to collect now: the database changed since the last
    collection and was still since the last look (an upgrade finished).
    Updates `w.seen`.

    w: the watch.
    now_stamp: the stamp now.
    returns: true when a collection is due.
    """
    still = now_stamp == w.seen
    w.seen = now_stamp
    return still and now_stamp != w.collected

async def agent_loop(a: AgentConf, token: str) throws IoError:
    """Collect and send for ever: every `interval_minutes`, and soon after
    the package database changed.

    a: the configuration.
    token: the agent's token.
    throws IoError: the state cannot be written.
    """
    var w = Watch(packages_stamp(PACKAGE_DBS), "")
    if a.logs.enabled:
        spawn_local(log_loop(Endpoint(a.server, a.ca_file, token, a.state), a.logs.clone())).detach()
    while true:
        w.collected = packages_stamp(PACKAGE_DBS)
        w.seen = w.collected
        await agent_cycle(a, token, 6)
        if a.auto_update:
            try:
                if await self_update(a, token):
                    return
            except IoError as e:
                eprint(f"vigipat agent: self-update: {e.message()}")
        var waited = 0.0
        while waited < a.interval_minutes * 60.0:
            await sleep(WATCH_STEP)
            waited += WATCH_STEP
            if watch_due(w, packages_stamp(PACKAGE_DBS)):
                eprint("vigipat agent: the package database changed")
                break

def run_agent(path: str, once: bool) -> int throws IoError, ValueError:
    """`vigipat agent --config FILE [--once]`.

    path: the configuration file.
    once: collect and send once (no retry), then exit.
    returns: the exit status.
    throws IoError: the configuration, the token or the state failed.
    throws ValueError: a bad configuration.
    """
    a = parse_agent_config(read_file(path)?, path)
    token = read_token(a.token_file)
    eprint(f"vigipat agent: reporting to {a.server} every {a.interval_minutes:.0f} min")
    if a.logs.enabled and not once:
        eprint(f"vigipat agent: log events every {a.logs.interval:.0f} s")
    if once:
        return 0 if block_on(agent_cycle(a, token, 1)) else 1
    block_on(agent_loop(a, token))
    return 0
