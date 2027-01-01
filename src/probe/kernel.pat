"""The kernel probe: the running release, the installed kernels and
whether a reboot is pending, the loaded modules, whether modules can be
loaded, the modules modprobe refuses, and the sysctls that gate local
privilege escalations."""

from std.json import Json, JsonNull, JsonBool, JsonStr, JsonInt, JsonArray, JsonObject
from text import lines_of, words, after, before, rfind, version_cmp
from jx import jopt, jstrs, jstr_dict
from ctx import Ctx
from probe.packages import Package

# the sysctls read, by name; one that does not exist on this kernel is
# left out. fs.protected_* are found by listing /proc/sys/fs.
SYSCTLS = [
    "kernel.unprivileged_userns_clone",
    "user.max_user_namespaces",
    "kernel.apparmor_restrict_unprivileged_userns",
    "kernel.unprivileged_bpf_disabled",
    "net.core.bpf_jit_harden",
    "kernel.yama.ptrace_scope",
    "kernel.kptr_restrict",
    "kernel.dmesg_restrict",
    "kernel.perf_event_paranoid",
    "kernel.kexec_load_disabled",
    "fs.suid_dumpable",
]

# the directories modprobe reads its *.conf files from
MODPROBE_DIRS = [
    "/etc/modprobe.d",
    "/run/modprobe.d",
    "/usr/local/lib/modprobe.d",
    "/lib/modprobe.d",
    "/usr/lib/modprobe.d",
]

@clone
class Kernel:
    """An installed kernel.

    release: its release as `uname -r` prints it.
    package: the package that holds it.
    version: the package's version.
    """
    release: str
    package: str
    version: str

    def to_json(self) -> Json:
        """The kernel as JSON.

        returns: an object with release, package and version.
        """
        return JsonObject(
            {
                "release": JsonStr(self.release),
                "package": JsonStr(self.package),
                "version": JsonStr(self.version),
            },
        )

class ModRule:
    """A modprobe.d rule that keeps a module from loading.

    module: the module.
    how: `blacklist` (no loading by alias; an explicit modprobe still
        loads it) or `install` (any load runs the command instead).
    command: the install command, "" for a blacklist.
    file: the file holding the rule.
    """
    module: str
    how: str
    command: str
    file: str

    def to_json(self) -> Json:
        """The rule as JSON.

        returns: an object with module, how, command and file.
        """
        return JsonObject(
            {
                "module": JsonStr(self.module),
                "how": JsonStr(self.how),
                "command": jopt(self.command),
                "file": JsonStr(self.file),
            },
        )

def kernel_release_of(p: Package) -> str:
    """The kernel release a package installs, from its name (dpkg:
    `linux-image-6.8.0-45-generic`) or its version (rpm: `kernel-core`).

    p: the package.
    returns: the release, "" when the package holds no kernel (a meta
        package such as `linux-image-amd64` among them).
    """
    for prefix in ["linux-image-unsigned-", "linux-image-"]:
        if p.name.starts_with(prefix):
            rest = p.name[len(prefix):]
            if len(rest) > 0 and rest[0] >= '0' and rest[0] <= '9':
                return rest
            return ""
    if (
        p.name == "kernel-core"
        or p.name == "kernel"
        or p.name == "kernel-uek-core"
        or p.name == "kernel-uek"
    ):
        var v = p.version
        if v.contains(":"):
            v = after(v, ":")
        return f"{v}.{p.arch}"
    return ""

def installed_kernels(pkgs: list[Package]) -> list[Kernel]:
    """The installed kernels, oldest first.

    pkgs: the installed packages.
    returns: one entry per release (rpm's `kernel` and `kernel-core`
        give one).
    """
    var seen: set[str] = set()
    var out: list[Kernel] = []
    for p in pkgs:
        r = kernel_release_of(p)
        if r != "" and r not in seen:
            seen.add(r)
            out.append(Kernel(r, p.name, p.version))
    var sorted_out: list[Kernel] = []
    for k in out:
        var i = 0
        while i < len(sorted_out) and version_cmp(sorted_out[i].release, k.release) <= 0:
            i += 1
        sorted_out.insert(i, k.clone())
    return sorted_out

def ubuntu_upload(text: str) -> str:
    """The upload of an Ubuntu kernel build, as `uname -v` writes it
    (`#45-Ubuntu SMP ...` gives `45`, `#45~22.04.1-Ubuntu` gives
    `45~22.04.1`).

    text: `uname -v`.
    returns: the upload, "" when the text is not an Ubuntu build.
    """
    if not text.starts_with("#") or not text.contains("-Ubuntu"):
        return ""
    return before(text[1:], "-Ubuntu")

def ubuntu_package_upload(version: str) -> str:
    """The upload of an Ubuntu kernel package version (`6.8.0-45.45`
    gives `45`, `6.8.0-45.45~22.04.1` gives `45~22.04.1`).

    version: the package version.
    returns: the upload, "" when it has no such part.
    """
    i = rfind(version, "-")
    if i < 0:
        return ""
    return after(version.byte_slice(i + 1, version.byte_len()), ".")

def debian_build(text: str) -> str:
    """The package version of a Debian kernel build, as `uname -v`
    writes it (`#1 SMP PREEMPT_DYNAMIC Debian 6.1.76-1 (2024-02-01)`
    gives `6.1.76-1`).

    text: `uname -v`.
    returns: the version, "" when the text is not a Debian build.
    """
    w = words(text)
    for i, x in enumerate(w):
        if x == "Debian" and i + 1 < len(w):
            return w[i + 1]
    return ""

def pending_reboot(
    running: str,
    build: str,
    kernels: list[Kernel],
    required: bool,
    required_pkgs: list[str],
) -> list[str]:
    """Why the machine needs a reboot to run what is installed.

    running: the running release (`uname -r`).
    build: the running build (`uname -v`).
    kernels: the installed kernels, oldest first.
    required: whether /var/run/reboot-required exists.
    required_pkgs: the packages /var/run/reboot-required.pkgs names.
    returns: the reasons, empty when no reboot is pending.
    """
    var why: list[str] = []
    if required:
        if len(required_pkgs) > 0:
            why.append("/var/run/reboot-required, for " + ", ".join(required_pkgs))
        else:
            why.append("/var/run/reboot-required")
    if running == "" or len(kernels) == 0:
        return why
    newest = kernels[-1].release
    if version_cmp(newest, running) > 0:
        why.append(f"kernel {newest} is installed, {running} runs")
    var found = false
    for k in kernels:
        if k.release == running:
            found = true
            deb = debian_build(build)
            if deb != "" and deb != k.version:
                why.append(f"kernel {running} build {k.version} is installed, build {deb} runs")
            up = ubuntu_upload(build)
            pup = ubuntu_package_upload(k.version)
            if up != "" and pup != "" and up != pup:
                why.append(f"kernel {running} upload {pup} is installed, upload {up} runs")
    if not found:
        why.append(f"the running kernel {running} is no longer installed")
    return why

def parse_proc_modules(text: str) -> list[str]:
    """The loaded modules, from /proc/modules (`name size refs deps
    state address`).

    text: the file's text.
    returns: the names, sorted.
    """
    var out: list[str] = []
    for line in lines_of(text):
        w = words(line)
        if len(w) > 0:
            out.append(w[0])
    return sorted(out)

def parse_modprobe_conf(text: str, file: str) -> list[ModRule]:
    """The rules of a modprobe.d file that keep a module from loading:
    `blacklist m`, and `install m CMD` where CMD is false or true (the
    load does nothing).

    text: the file's text.
    file: its path, recorded in each rule.
    returns: the rules, in order.
    """
    var out: list[ModRule] = []
    var joined = ""
    for raw in lines_of(text):
        if raw.ends_with("\\"):
            joined += raw[:-1] + " "
            continue
        line = (joined + raw).trim()
        joined = ""
        if line == "" or line.starts_with("#"):
            continue
        w = words(line)
        if len(w) >= 2 and w[0] == "blacklist":
            out.append(ModRule(w[1].replace("-", "_"), "blacklist", "", file))
        elif len(w) >= 3 and w[0] == "install":
            cmd = " ".join(w[2:])
            prog = w[2]
            base = prog[rfind(prog, "/") + 1:] if prog.contains("/") else prog
            if (
                base == "false"
                or base == "true"
                or cmd.contains("exit 1")
                or cmd.contains("exit 0")
            ):
                out.append(ModRule(w[1].replace("-", "_"), "install", cmd, file))
    return out

def sysctl_path(name: str) -> str:
    """The /proc/sys file of a sysctl.

    name: its dotted name.
    returns: the path.
    """
    return "/proc/sys/" + name.replace(".", "/")

def collect_kernel(ctx: var Ctx, pkgs: list[Package]) -> Json:
    """Collect the kernel's state.

    ctx: the collection's context.
    pkgs: the installed packages (the packages probe's).
    returns: the kernel section.
    """
    var running = ""
    var build = ""
    match ctx.run("kernel", ["uname", "-r"]):
        case Some(t):
            running = t.trim()
        case None:
            pass
    match ctx.run("kernel", ["uname", "-v"]):
        case Some(t):
            build = t.trim()
        case None:
            pass
    kernels = installed_kernels(pkgs)
    required = exists("/var/run/reboot-required")
    var req_pkgs: list[str] = []
    if required:
        match ctx.read("kernel", "/var/run/reboot-required.pkgs", missing_ok = true):
            case Some(t):
                for l in lines_of(t):
                    if l.trim() != "" and l.trim() not in req_pkgs:
                        req_pkgs.append(l.trim())
            case None:
                pass
    reasons = pending_reboot(running, build, kernels, required, req_pkgs)
    var modules: list[str] = []
    match ctx.read("kernel", "/proc/modules", missing_ok = true):
        case Some(t):
            modules = parse_proc_modules(t)
        case None:
            pass
    var modules_disabled = JsonNull
    match ctx.read("kernel", "/proc/sys/kernel/modules_disabled", missing_ok = true):
        case Some(t):
            modules_disabled = JsonBool(t.trim() == "1")
        case None:
            pass
    var rules: list[ModRule] = []
    var seen_dirs: set[str] = set()
    for d in MODPROBE_DIRS:
        real = realpath(d).unwrap_or("")
        if real == "" or real in seen_dirs:
            continue
        seen_dirs.add(real)
        for name in ctx.list("kernel", d):
            if not name.ends_with(".conf"):
                continue
            match ctx.read("kernel", d + "/" + name):
                case Some(t):
                    rules.extend(parse_modprobe_conf(t, d + "/" + name))
                case None:
                    pass
    var sysctls: dict[str, str] = {}
    var names = SYSCTLS.clone()
    for n in ctx.list("kernel", "/proc/sys/fs"):
        if n.starts_with("protected_"):
            names.append("fs." + n)
    for n in names:
        match ctx.read("kernel", sysctl_path(n), missing_ok = true):
            case Some(t):
                sysctls[n] = t.trim()
            case None:
                pass
    var o: dict[str, Json] = {}
    o["running"] = jopt(running)
    o["build"] = jopt(build)
    o["installed"] = JsonArray([k.to_json() for k in kernels])
    o["reboot_pending"] = JsonBool(len(reasons) > 0)
    o["reboot_reasons"] = jstrs(reasons)
    o["modules_loaded"] = jstrs(modules)
    o["modules_disabled"] = modules_disabled
    o["modules_blocked"] = JsonArray([r.to_json() for r in rules])
    o["sysctl"] = jstr_dict(sysctls)
    return JsonObject(move o)
