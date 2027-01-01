"""The runner: runs the probes in order and puts their sections and the
failed steps into one document."""

from std.json import Json, JsonNull, JsonStr, JsonInt, JsonArray, JsonObject
from ctx import Ctx, new_ctx
from version import VERSION
from probe.identity import collect_identity
from probe.packages import collect_packages, Package
from probe.kernel import collect_kernel
from probe.network import collect_network
from probe.ssh import collect_ssh
from probe.accounts import collect_accounts, PasswdEntry, Group
from probe.containers import collect_containers
from probe.freebsd import (
    is_freebsd,
    collect_identity_freebsd,
    collect_packages_freebsd,
    collect_kernel_freebsd,
    collect_network_freebsd,
)

# the probes, in the document's order
PROBES = ["identity", "kernel", "packages", "network", "ssh", "accounts", "containers"]

# the version of the document's layout (docs/profile.md)
SCHEMA = 1

def now_iso() -> str:
    """The time now, in UTC.

    returns: `2026-12-18T11:38:41Z`.
    """
    t = datetime_fromtimestamp(float(time_ns() / 1000000000), offset = Some(0))
    return t.isoformat(sep = "T", timespec = "seconds").replace("+00:00", "Z")

def collect(only: list[str]) -> Json:
    """Run the probes and build the profile.

    only: the probes to run, every one when empty. kernel needs the
        packages and ssh and containers the accounts: those run when
        needed, their sections left out unless asked for.
    returns: the profile.
    """
    var ctx = new_ctx()
    bsd = is_freebsd(ctx)
    var o: dict[str, Json] = {}
    o["schema"] = JsonInt(SCHEMA)
    o["collected_at"] = JsonStr(now_iso())
    want = lambda name: len(only) == 0 or name in only
    if want("identity"):
        if bsd:
            ident, _os = collect_identity_freebsd(ctx, VERSION)
            o["identity"] = move ident
        else:
            ident, _os = collect_identity(ctx, VERSION)
            o["identity"] = move ident
    var pkgs: list[Package] = []
    var pkg_json = JsonNull
    if want("packages") or want("kernel"):
        if bsd:
            pj, ps = collect_packages_freebsd(ctx)
            pkgs = move ps
            pkg_json = move pj
        else:
            pj, ps = collect_packages(ctx)
            pkgs = move ps
            pkg_json = move pj
    if want("kernel"):
        o["kernel"] = collect_kernel_freebsd(ctx) if bsd else collect_kernel(ctx, pkgs)
    if want("packages"):
        o["packages"] = move pkg_json
    if want("network"):
        o["network"] = collect_network_freebsd(ctx) if bsd else collect_network(ctx)
    var users: list[PasswdEntry] = []
    var groups: list[Group] = []
    var acc_json = JsonNull
    if want("accounts") or want("ssh") or want("containers"):
        aj, us, gs = collect_accounts(ctx)
        users = move us
        groups = move gs
        acc_json = move aj
    if want("ssh"):
        o["ssh"] = collect_ssh(ctx, users)
    if want("accounts"):
        o["accounts"] = move acc_json
    if want("containers"):
        o["containers"] = collect_containers(ctx, users, groups)
    o["errors"] = JsonArray([e.to_json() for e in ctx.errors])
    return JsonObject(move o)
