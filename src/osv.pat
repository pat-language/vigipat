"""OSV records: what the server keeps of them, and whether a version is
affected.

The server keeps, for each affected package of a watched ecosystem, one
`Affect` row: the ecosystem, the package, the vulnerability (a CVE id
where there is one), the advisory, the range events and the
distribution's priority. It keeps, for each vulnerability, one `Vuln`:
its CVSS vector and a short title.

Which records count, by ecosystem (OSV's own conventions):

- Ubuntu: `UBUNTU-CVE-*`, one per CVE, affected packages named by
  source package. The `USN-*` notices repeat them and are left out, and
  so are the `LSN-*` Livepatch notices.
- Debian: `DEBIAN-CVE-*` (the security tracker's; `CVE-*` in older
  dumps), affected packages named by source package. The `DSA-*`,
  `DLA-*` and `DTSA-*` advisories repeat them and are left out.
- AlmaLinux: `ALSA-*` (security advisories), affected packages named by
  binary package, each advisory naming its CVEs in `upstream`.
  `ALBA-*` (bug fixes) and `ALEA-*` (enhancements) are left out.
"""

from std.json import Json, JsonNull, JsonStr, JsonArray, JsonObject
from vercmp import pkg_cmp
from text import before

@clone
class Affect:
    """One affected package of one vulnerability, in one ecosystem.

    ecosystem: `Ubuntu:24.04:LTS`, `Debian:12`, `AlmaLinux:9`.
    package: the package OSV names (source for Debian and Ubuntu, binary
        for AlmaLinux).
    vuln: the vulnerability, a CVE id where there is one.
    advisory: the OSV record it comes from.
    events: the range's events, `introduced=0 fixed=1.2-3`.
    priority: the distribution's own rating (`high`, `negligible`,
        `unimportant`, `Important`), "" when none.
    """
    ecosystem: str
    package: str
    vuln: str
    advisory: str
    events: str
    priority: str

@clone
class Vuln:
    """What the server keeps of a vulnerability.

    id: the CVE id (or the advisory's id).
    vector: its CVSS vector (`CVSS:3.1/AV:N/...`), "" when unknown.
    title: a short description.
    """
    id: str
    vector: str
    title: str

def jstr(j: Json, key: str) -> str:
    """A string member of an object.

    j: the object.
    key: the member.
    returns: its text, "" when absent or not a string.
    """
    match j.get(key):
        case Some(v):
            return v.as_str().unwrap_or("")
        case None:
            return ""

def jlist(j: Json, key: str) -> list[Json]:
    """An array member of an object.

    j: the object.
    key: the member.
    returns: its elements, none when absent.
    """
    match j.get(key):
        case Some(v):
            return v.as_list().unwrap_or([])
        case None:
            return []

def jobj(j: Json, key: str) -> Json:
    """An object member of an object.

    j: the object.
    key: the member.
    returns: it, null when absent.
    """
    return j.get(key).unwrap_or(JsonNull)

def clean(s: str) -> str:
    """A text fit for one field of a tab-separated line.

    s: the text.
    returns: it with tabs, line ends and runs of blanks as one space.
    """
    var out = ""
    var blank = false
    for c in s:
        if c == '\t' or c == '\n' or c == '\r' or c == ' ':
            if not blank and out != "":
                out += " "
            blank = true
        else:
            out += c
            blank = false
    return out.trim()

def short_title(s: str, n: int = 140) -> str:
    """The first sentence of a description, cut at n characters.

    s: the description.
    n: the most characters.
    returns: the title.
    """
    var t = clean(s)
    i = t.find(". ")
    if i > 0:
        t = t.byte_slice(0, i + 1)
    if len(t) > n:
        t = t[:n - 3] + "..."
    return t

def cve_ids(rec: Json) -> list[str]:
    """The CVE ids an advisory names, from `upstream`, `aliases` and
    `related`, each once, in order.

    rec: the OSV record.
    returns: the ids.
    """
    var out: list[str] = []
    for key in ["upstream", "aliases", "related"]:
        for v in jlist(rec, key):
            s = v.as_str().unwrap_or("")
            if s.starts_with("CVE-") and not (s in out):
                out.append(s)
    return out

def record_vulns(rec: Json) -> list[str]:
    """The vulnerabilities a record stands for, by OSV's conventions;
    none for a record the server leaves out (withdrawn, a notice that
    repeats per-CVE records, a bug fix or an enhancement advisory).

    rec: the OSV record.
    returns: the CVE ids, or the advisory's id when it names no CVE.
    """
    id = jstr(rec, "id")
    if jstr(rec, "withdrawn") != "":
        return []
    if id.starts_with("CVE-"):
        return [id]
    if id.starts_with("UBUNTU-CVE-") or id.starts_with("DEBIAN-CVE-"):
        return [id.byte_slice(7, id.byte_len())]
    if id.starts_with("ALSA-"):
        var cves = cve_ids(rec)
        if len(cves) == 0:
            cves.append(id)
        return cves
    return []

def cvss_vector(rec: Json) -> str:
    """A record's CVSS vector: the first CVSS v3 one, else the first
    v4 one.

    rec: the OSV record.
    returns: the vector, "" when it has none.
    """
    var v4 = ""
    for s in jlist(rec, "severity"):
        t = jstr(s, "type")
        if t == "CVSS_V3":
            return jstr(s, "score")
        if t == "CVSS_V4" and v4 == "":
            v4 = jstr(s, "score")
    return v4

def events_text(rng: Json) -> str:
    """A range's events as one text.

    rng: the range object.
    returns: `introduced=0 fixed=1.2-3`, in the range's order.
    """
    var parts: list[str] = []
    for e in jlist(rng, "events"):
        for k in ["introduced", "fixed", "last_affected", "limit"]:
            v = jstr(e, k)
            if v != "":
                parts.append(k + "=" + v.replace(" ", ""))
    return " ".join(parts)

def priority_of(rec: Json, aff: Json) -> str:
    """The distribution's own rating of an affected package.

    rec: the OSV record.
    aff: the affected entry.
    returns: Ubuntu's priority (in the affected entry or, in newer
        records, as the record's `Ubuntu` severity), Debian's urgency, or
        the severity word
        that starts an AlmaLinux advisory's summary (`Important`).
    """
    es = jobj(aff, "ecosystem_specific")
    p = jstr(es, "ubuntu_priority")
    if p != "":
        return p
    u = jstr(es, "urgency")
    if u != "":
        return u
    for sv in jlist(rec, "severity"):
        if jstr(sv, "type") == "Ubuntu":
            return jstr(sv, "score")
    summary = jstr(rec, "summary")
    c = summary.find(":")
    if jstr(rec, "id").starts_with("ALSA-") and c > 0 and c < 12:
        return summary.byte_slice(0, c)
    return ""

def record_rows(rec: Json, ecosystems: list[str]) -> (list[Affect], list[Vuln]):
    """The rows the server keeps of one OSV record.

    rec: the record.
    ecosystems: the ecosystems watched (`Debian:12`, ...).
    returns: the affected rows and the vulnerabilities.
    """
    var rows: list[Affect] = []
    var vulns: list[Vuln] = []
    ids = record_vulns(rec)
    if len(ids) == 0:
        return (rows, vulns)
    id = jstr(rec, "id")
    for aff in jlist(rec, "affected"):
        pkg = jobj(aff, "package")
        eco = jstr(pkg, "ecosystem")
        if not (eco in ecosystems):
            continue
        name = jstr(pkg, "name")
        prio = priority_of(rec, aff)
        for rng in jlist(aff, "ranges"):
            if jstr(rng, "type") != "ECOSYSTEM":
                continue
            ev = events_text(rng)
            if ev == "":
                continue
            for v in ids:
                rows.append(Affect(eco, name, v, id, ev, clean(prio)))
    if len(rows) > 0:
        vector = cvss_vector(rec)
        # a per-CVE record's details describe the CVE; an AlmaLinux
        # advisory's summary names the package and its rating
        var title = jstr(rec, "summary")
        d = jstr(rec, "details")
        if not id.starts_with("ALSA-") and d != "":
            title = d
        for v in ids:
            vulns.append(Vuln(v, vector, short_title(title)))
    return (rows, vulns)

class Verdict:
    """Whether a version is affected by a range, and by which fix.

    affected: whether it is.
    fixed: the first fixed version above it, "" when there is none.
    """
    affected: bool
    fixed: str

def range_verdict(manager: str, version: str, events: str) -> Verdict:
    """Evaluate a range's events on a version, as OSV defines them: the
    version is affected when it is at or after an `introduced` and
    before the `fixed` (or at or before the `last_affected`) that
    follows it; `introduced=0` is the lowest version.

    manager: `dpkg`, `rpm` or `pkg`, the order of versions.
    version: the installed version.
    events: the events, as `events_text` (or vuxml.pat) writes them.
    returns: the verdict. `introduced_after` (VuXML's `<gt>`) starts a
        range above its version, not at it.
    """
    var lo = ""
    var open = false
    for part in events.split(" "):
        k = before(part, "=")
        v = part.byte_slice(k.byte_len() + 1, part.byte_len())
        if k == "introduced" or k == "introduced_after":
            lo = v
            # an `introduced_after` bound is not itself affected
            open = not (k == "introduced_after" and pkg_cmp(manager, version, v) == 0)
        elif k == "fixed" or k == "limit":
            if open and (lo == "0" or pkg_cmp(manager, version, lo) >= 0):
                if pkg_cmp(manager, version, v) < 0:
                    return Verdict(true, v if k == "fixed" else "")
            open = false
        elif k == "last_affected":
            if open and (lo == "0" or pkg_cmp(manager, version, lo) >= 0):
                if pkg_cmp(manager, version, v) <= 0:
                    return Verdict(true, "")
            open = false
    if open and (lo == "0" or pkg_cmp(manager, version, lo) >= 0):
        return Verdict(true, "")
    return Verdict(false, "")

def affect_line(a: Affect) -> str:
    """An affected row as a line of the index.

    a: the row.
    returns: the tab-separated fields, without a line end.
    """
    return "\t".join([a.ecosystem, a.package, a.vuln, a.advisory, a.events, a.priority])

def affect_of_line(line: str) -> Option[Affect]:
    """An affected row from a line of the index.

    line: the line.
    returns: the row, None for a malformed line.
    """
    f = line.split("\t")
    if len(f) != 6:
        return None
    return Some(Affect(f[0], f[1], f[2], f[3], f[4], f[5]))

def vuln_line(v: Vuln) -> str:
    """A vulnerability as a line of the index.

    v: the vulnerability.
    returns: the tab-separated fields.
    """
    return "\t".join([v.id, v.vector, clean(v.title)])

def vuln_of_line(line: str) -> Option[Vuln]:
    """A vulnerability from a line of the index.

    line: the line.
    returns: it, None for a malformed line.
    """
    f = line.split("\t")
    if len(f) != 3:
        return None
    return Some(Vuln(f[0], f[1], f[2]))
