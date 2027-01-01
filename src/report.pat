"""`vigipat report`: the threats of the moment, as text. The fleet's
report groups the findings at MAJOR and above by vulnerability, with
each machine, its level and the reasons; a machine's report lists its
own, then its MINOR ones by package. This is the first form of the
dashboard and of the alerts."""

from std.json import Json, JsonNull
from config import Config
from store import list_machines, read_profile
from index import Index, load_index
from matcher import Finding, match_profile, ecosystem_of, components, kernel_state
from exposure import Exposure, exposure_of
from levels import Assessment, assess, level_rank, LEVELS
from osv import jstr, jobj

@clone
class MachineReport:
    """A machine's assessments.

    host: the machine.
    ecosystem: the OSV release it was matched against.
    collected_at: when its profile was collected.
    exposure: its exposure.
    items: its assessments, highest level first.
    note: why it was not matched, "" when it was.
    agent_version: the version of the agent that sent the profile.
    """
    host: str
    ecosystem: str
    collected_at: str
    exposure: Exposure
    items: list[Assessment]
    note: str
    agent_version: str = ""

    def count(self, level: str) -> int:
        """The assessments at a level.

        level: the level.
        returns: their number.
        """
        var n = 0
        for a in self.items:
            if a.level == level:
                n += 1
        return n

def assess_machines(
    c: Config,
    hosts: list[str],
) -> (list[MachineReport], Json, dict[str, str]) throws IoError, ValueError:
    """Match and assess machines from their stored profiles.

    c: the configuration.
    hosts: the machines, every one that sent a profile when empty.
    returns: their reports, the index's meta data, and the titles of
        the vulnerabilities at MAJOR and above.
    throws IoError: a profile or the index cannot be read.
    throws ValueError: a profile is not JSON.
    """
    var names = hosts.clone()
    if len(names) == 0:
        names = list_machines(c.data)
    var profiles: list[(str, Json)] = []
    var ecos: list[str] = []
    var wanted: set[str] = set()
    for h in names:
        match read_profile(c.data, h):
            case Some(p):
                eco = ecosystem_of(jobj(p, "identity"), c.machine(h).ecosystem)
                if eco != "" and not (eco in ecos):
                    ecos.append(eco)
                for comp in components(p, eco):
                    wanted.add(comp.name)
                match kernel_state(p):
                    case Some(ks):
                        wanted.add(ks.name)
                    case None:
                        pass
                profiles.append((h, p))
            case None:
                raise IoError(f"no profile received from '{h}'")
    var present: list[str] = [e for e in ecos if e in c.ecosystems]
    ix = load_index(c.index_dir(), present, wanted)
    var mitigations: dict[str, str] = c.mitigations.clone()
    var out: list[MachineReport] = []
    for h, p in profiles:
        decl = c.machine(h)
        eco = ecosystem_of(jobj(p, "identity"), decl.ecosystem)
        x = exposure_of(h, p, decl)
        var items: list[Assessment] = []
        var note = ""
        if eco == "":
            note = "distribution not known to the matcher"
        elif not (eco in present):
            note = f"{eco} is not among the feeds' ecosystems"
        else:
            for f in match_profile(p, eco, ix):
                items.append(assess(f, x, ix, c, mitigations))
            # FreeBSD's kernel is a package among the others (matcher.pat)
            if eco != "FreeBSD" and kernel_state(p).is_none():
                note = "the running kernel is not among the installed ones: not matched"
        items = sorted(items, key = lambda a: (level_rank(a.level), -a.epss, a.finding.vuln))
        var mr = MachineReport(h, eco, jstr(p, "collected_at"), x, items, note)
        mr.agent_version = jstr(p.get("identity").unwrap_or(JsonNull), "agent_version")
        out.append(move mr)
    var titles: dict[str, str] = {}
    for r in out:
        for a in r.items:
            if level_rank(a.level) <= level_rank("MAJOR"):
                titles[a.finding.vuln] = ix.vuln(a.finding.vuln).title
    return (out, ix.meta.clone(), titles)

def reasons_text(a: Assessment) -> str:
    """An assessment's reasons on one line.

    a: the assessment.
    returns: the reasons, `; ` between.
    """
    return "; ".join(a.reasons)

def counts_line(rs: list[MachineReport]) -> str:
    """The counts of each level over machines.

    rs: the machines' reports.
    returns: `CRITICAL 1, MAJOR 4, MINOR 812, INFO 3020`.
    """
    var parts: list[str] = []
    for l in LEVELS:
        var n = 0
        for r in rs:
            n += r.count(l)
        parts.append(f"{l} {n}")
    return ", ".join(parts)

def header(meta: Json, rs: list[MachineReport]) -> list[str]:
    """The report's head: the index, the counts, a line per machine.

    meta: the index's meta data.
    rs: the machines' reports.
    returns: the lines.
    """
    var out: list[str] = []
    out.append(f"vigipat report: index loaded {jstr(meta, "loaded_at")}")
    out.append(f"{len(rs)} machines: {counts_line(rs)}")
    out.append("")
    out.append(
        f"{"machine":<18} {"release":<18} {"CRIT":>5} {"MAJOR":>6} {"MINOR":>6} {"INFO":>6}  profile collected",
    )
    for r in rs:
        line = f"{r.host:<18} {r.ecosystem:<18} {r.count("CRITICAL"):>5} {r.count("MAJOR"):>6} {r.count("MINOR"):>6} {r.count("INFO"):>6}  {r.collected_at}"
        out.append(line + ("  (" + r.note + ")" if r.note != "" else ""))
    return out

def fleet_report(rs: list[MachineReport], meta: Json, by_title: dict[str, str]) -> str:
    """The fleet's report: the threats at MAJOR and above, by
    vulnerability, highest first.

    rs: the machines' reports.
    meta: the index's meta data.
    by_title: the vulnerabilities' titles.
    returns: the text.
    """
    var lines = header(meta, rs)
    # vulnerability -> (best rank, best EPSS, the machines' assessments)
    var order: list[str] = []
    var by: dict[str, list[Assessment]] = {}
    var hosts: dict[str, list[str]] = {}
    for r in rs:
        for a in r.items:
            if level_rank(a.level) > level_rank("MAJOR"):
                continue
            v = a.finding.vuln
            if not (v in by):
                order.append(v)
                by[v] = []
                hosts[v] = []
            by[v].append(a.clone())
            hosts[v].append(r.host)
    def_rank = lambda v: min([level_rank(a.level) for a in by[v]])
    ranked = sorted(order, key = lambda v: (def_rank(v), -max([a.epss for a in by[v]]), v))
    lines.append("")
    if len(ranked) == 0:
        lines.append("No threat at MAJOR or above.")
        return "\n".join(lines) + "\n"
    lines.append("Threats of the moment (MAJOR and above), by vulnerability")
    for v in ranked:
        xs = by[v]
        hs = hosts[v]
        best = LEVELS[def_rank(v)]
        var comps: list[str] = []
        for a in xs:
            if not (a.finding.component in comps):
                comps.append(a.finding.component)
        title = by_title.get(v).unwrap_or("")
        lines.append("")
        lines.append(
            f"{best} {v} ({", ".join(comps)}) on {len(xs)} machine{"" if len(xs) == 1 else "s"}",
        )
        if title != "":
            lines.append(f"  {title}")
        for i, a in enumerate(xs):
            lines.append(f"  {hs[i]:<16} {a.level:<8} {reasons_text(a)}")
            lines.append(f"  {"":<16} {"":<8} -> {a.action} (installed {a.finding.installed})")
    return "\n".join(lines) + "\n"

def machine_report(r: MachineReport, meta: Json, titles: dict[str, str], all: bool) -> str:
    """One machine's report.

    r: its report.
    meta: the index's meta data.
    titles: the titles of the vulnerabilities at MAJOR and above.
    all: whether to list every MINOR and INFO finding too.
    returns: the text.
    """
    var lines = header(meta, [r.clone()])
    x = r.exposure
    lines.append("")
    lines.append("Exposure")
    lines.append(
        f"  login accounts besides administrators: {len(x.users)}; administrators: {len(x.admins)}",
    )
    lines.append(
        f"  docker group members not administrators: {len(x.docker_users)}; containers running: {x.containers} ({x.privileged_containers} privileged or with host access)",
    )
    lines.append(
        f"  unprivileged user namespaces: {"open" if x.userns_open else "closed"}; reboot pending: {x.reboot_pending}",
    )
    var open_ports: list[str] = []
    for l in x.listeners:
        if l.scope != "loopback":
            s = f"{l.proto}/{l.port} {",".join(l.processes)} [{l.reach}: {l.why}]"
            if not (s in open_ports):
                open_ports.append(s)
    lines.append("  listening beyond the loopback:")
    for s2 in open_ports:
        lines.append("    " + s2)
    lines.append("")
    var shown = 0
    for a in r.items:
        if level_rank(a.level) <= level_rank("MAJOR") or all:
            if shown == 0:
                lines.append("Findings" if all else "Threats of the moment (MAJOR and above)")
            shown += 1
            lines.append(
                f"  {a.level:<8} {a.finding.vuln} {a.finding.component} {a.finding.installed}",
            )
            t = titles.get(a.finding.vuln).unwrap_or("")
            if t != "":
                lines.append(f"           {t}")
            lines.append(f"           {reasons_text(a)}")
            lines.append(f"           -> {a.action}")
    if shown == 0:
        lines.append("No threat at MAJOR or above.")
    if not all:
        # the MINOR findings by package, most first
        var per: dict[str, int] = {}
        var porder: list[str] = []
        for a in r.items:
            if a.level == "MINOR":
                k = a.finding.component
                if not (k in per):
                    porder.append(k)
                    per[k] = 0
                per[k] += 1
        if len(porder) > 0:
            lines.append("")
            lines.append("MINOR findings by package (`--all` lists them)")
            top = sorted(porder, key = lambda k: (-per[k], k))
            for k in top[:15]:
                lines.append(f"  {per[k]:>5}  {k}")
            if len(top) > 15:
                lines.append(f"  ... and {len(top) - 15} more packages")
    return "\n".join(lines) + "\n"
