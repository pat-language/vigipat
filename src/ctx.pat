"""The collection's context: runs commands and reads files for the
probes, and records each step that failed with its reason. A failing
step never stops the collection: the probe gets `None` and goes on."""

from std.json import Json, JsonStr, JsonObject
from std.crypto import decode_utf8_lossy
from text import lines_of

# the directories searched for a program, besides $PATH: an agent run
# by systemd or cron has a short PATH without the sbin directories
EXTRA_PATH = [
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
    "/snap/bin",
]

# the seconds a command may run before it is killed
COMMAND_SECONDS = 60.0

class ProbeError:
    """A step of a probe that failed.

    probe: the probe (`kernel`, `ssh`, ...).
    step: what it tried (a command or a file).
    reason: why it failed.
    """
    probe: str
    step: str
    reason: str

    def to_json(self) -> Json:
        """The error as JSON.

        returns: an object with probe, step and reason.
        """
        return JsonObject(
            {
                "probe": JsonStr(self.probe),
                "step": JsonStr(self.step),
                "reason": JsonStr(self.reason),
            },
        )

def first_line(text: str) -> str:
    """The first line of a text that is not blank, trimmed and cut at 200
    characters.

    text: the text.
    returns: the line, "" when there is none.
    """
    for l in lines_of(text):
        t = l.trim()
        if t != "":
            return t[:200]
    return ""

class Ctx:
    """What the probes share during one collection.

    errors: the failed steps, in order.
    root: whether the agent runs as root.
    path_dirs: the directories searched for programs.
    """
    errors: list[ProbeError]
    root: bool
    path_dirs: list[str]

    def fail(var self, probe: str, step: str, reason: str):
        """Record a failed step.

        probe: the probe.
        step: what it tried.
        reason: why it failed.
        """
        self.errors.append(ProbeError(probe, step, reason))

    def which(self, name: str) -> Option[str]:
        """Where a program is.

        name: its name.
        returns: its path, None when no directory has it.
        """
        for d in self.path_dirs:
            p = d + "/" + name
            if is_file(p):
                return Some(p)
        return None

    def run(
        var self,
        probe: str,
        argv: list[str],
        quiet_missing: bool = false,
        record: bool = true,
    ) -> Option[str]:
        """Run a command to its end, its locale set to C, and give its
        output when it succeeds. A command still running after
        `COMMAND_SECONDS` is killed (a wedged Docker daemon hangs `docker
        ps`).

        probe: the probe asking.
        argv: the command; its first word is looked up with `which`.
        quiet_missing: true when a missing program is not an error (the
            probe records the absence itself).
        record: false for a try that has a fallback: a failure is not
            recorded.
        returns: its standard output when it exits 0, None otherwise
            (the failure recorded).
        """
        step = " ".join(argv)
        match self.which(argv[0]):
            case Some(path):
                var full = [path]
                for a in argv[1:]:
                    full.append(a)
                match run_process(full, env = {"LC_ALL": "C", "LANG": "C"}, timeout = COMMAND_SECONDS):
                    case Ok(o):
                        if o.status == 0:
                            return Some(o.out)
                        var why = first_line(o.err)
                        if why == "":
                            why = first_line(o.out)
                        if record:
                            self.fail(probe, step, f"exit {o.status}: {why}")
                        return None
                    case Err(e):
                        if record:
                            self.fail(probe, step, e.message())
                        return None
            case None:
                if not quiet_missing and record:
                    self.fail(probe, step, f"{argv[0]} is not installed")
                return None

    def read(var self, probe: str, path: str, missing_ok: bool = false) -> Option[str]:
        """A file's text, bytes that are not UTF-8 replaced.

        probe: the probe asking.
        path: the file.
        missing_ok: true when an absent file is not an error.
        returns: the text, None when it is absent or cannot be read (an
            unreadable file is recorded, an absent one too unless
            missing_ok).
        """
        if not exists(path):
            if not missing_ok:
                self.fail(probe, path, "no such file")
            return None
        match read_bytes(path):
            case Ok(b):
                return Some(decode_utf8_lossy(b))
            case Err(e):
                self.fail(probe, path, self.unreadable(e.message()))
                return None

    def unreadable(self, msg: str) -> str:
        """The reason given for a file or directory that exists but
        cannot be read.

        msg: the error's message, the system's reason in it (`read
            /etc/shadow: Permission denied (os error 13)`).
        returns: it, `(not root)` added to a permission denied when the
            agent runs without root.
        """
        if not self.root and msg.contains("Permission denied"):
            return msg + " (not root)"
        return msg

    def list(var self, probe: str, path: str, missing_ok: bool = true) -> list[str]:
        """The names in a directory.

        probe: the probe asking.
        path: the directory.
        missing_ok: true when an absent directory is not an error.
        returns: the names, sorted; empty when it is absent or unreadable
            (an unreadable one is recorded).
        """
        if not is_dir(path):
            if not missing_ok:
                self.fail(probe, path, "no such directory")
            return []
        match list_dir(path):
            case Ok(names):
                return names
            case Err(e):
                self.fail(probe, path, self.unreadable(e.message()))
                return []

def new_ctx() -> Ctx:
    """The context of a collection on this machine.

    returns: a context with no errors, its search path set. As root
        only the fixed directories are searched, never `PATH`: a
        directory of `PATH` writable by another user would let that
        user plant a program the agent would run as root (std.fs's
        `stat` gives no owner to vet a `PATH` directory with, so none
        is trusted). The fixed directories cover the systemd unit's
        short `PATH` and the standard Linux and FreeBSD layouts; a
        tool outside them is reported not installed. Without root,
        `PATH` comes first, as before.
    """
    root = getuid() == 0
    var dirs: list[str] = []
    if root:
        for d in EXTRA_PATH:
            dirs.append(d)
        return Ctx([], true, move dirs)
    for d in env_var("PATH").unwrap_or("").split(":"):
        if d != "" and d not in dirs:
            dirs.append(d)
    for d in EXTRA_PATH:
        if d not in dirs:
            dirs.append(d)
    return Ctx([], false, move dirs)
