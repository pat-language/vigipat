"""The knowledge feeds: OSV ecosystem dumps, CISA KEV, EPSS.

`vigipat feeds fetch` downloads them into `<data>/feeds`; `vigipat
feeds load` turns them into the index the matcher reads, in
`<data>/index`:

- `osv-<Ecosystem>.tsv` (`:` as `_` in the name), one affected package
  of one vulnerability per line: ecosystem, package, vulnerability,
  advisory, events, priority (osv.pat);
- `vulns.tsv`: vulnerability, CVSS vector, title;
- `kev.tsv`: CVE, date added, known ransomware use, name;
- `epss.tsv`: CVE, probability, percentile, for the CVEs of the index;
- `meta.json`: when it was loaded, from which files, the counts.

Each file is written beside its old copy and renamed over it, so a
report never reads a half-written index.
"""

from std.json import Json, JsonNull, JsonInt, JsonStr, JsonFloat, JsonObject, json_loads, json_dumps
from std.gzip import gz_open
from std.zip import zip_open
from std.http import http_request
from std.future import block_on
from config import Config, OSV_BASE
from osv import Affect, Vuln, record_rows, affect_line, vuln_line, clean, jstr, jlist
from vuxml import FREEBSD, vuxml_rows

def download(url: str, path: str) throws IoError:
    """Download a URL to a file, atomically: the body written to a
    temporary file as it arrives (OSV's Ubuntu dump is 971 MB), then
    renamed over the old copy.

    url: the URL.
    path: the file.
    throws IoError: the download failed.
    """
    tmp = path + ".part"
    r = block_on(http_request("GET", url, timeout = 120.0, to_file = tmp))
    if not r.ok():
        remove(tmp)?
        raise IoError(f"download {url}: HTTP {r.status}")
    size = r.header("content-length").unwrap_or("").parse_int().unwrap_or(-1)
    got = file_size(tmp)?
    if size >= 0 and got != size:
        remove(tmp)?
        raise IoError(f"download {url}: {got} bytes, {size} announced")
    rename(tmp, path)?

def osv_file(feeds: str, eco: str) -> str:
    """Where an OSV ecosystem's dump is kept.

    feeds: the feeds directory.
    eco: the ecosystem (`Ubuntu`).
    returns: the path.
    """
    return f"{feeds}/osv-{eco}.zip"

def index_name(eco: str) -> str:
    """The index file of a release's affected packages.

    eco: the release (`Ubuntu:24.04:LTS`).
    returns: the file name.
    """
    return "osv-" + eco.replace(":", "_") + ".tsv"

class FetchResult:
    """One downloaded feed.

    name: the feed.
    path: the file.
    bytes: its size.
    seconds: how long the download took.
    """
    name: str
    path: str
    bytes: int
    seconds: float

def fetch_feeds(c: Config) -> list[FetchResult] throws IoError:
    """Download every feed.

    c: the configuration.
    returns: what was downloaded.
    throws IoError: a download failed.
    """
    dir = c.feeds_dir()
    makedirs(dir)?
    var jobs: list[(str, str, str)] = []
    for eco in c.osv:
        jobs.append((f"osv {eco}", f"{OSV_BASE}/{eco}/all.zip", osv_file(dir, eco)))
    if FREEBSD in c.ecosystems:
        jobs.append(("vuxml", c.vuxml_url, dir + "/vuln.xml"))
    jobs.append(("kev", c.kev_url, dir + "/kev.json"))
    jobs.append(("epss", c.epss_url, dir + "/epss.csv.gz"))
    var out: list[FetchResult] = []
    for name, url, path in jobs:
        t0 = perf_counter()
        download(url, path)
        out.append(FetchResult(name, path, file_size(path)?, perf_counter() - t0))
    return out

# ---- reading the OSV dumps ------------------------------------------------------------

# the records kept, by the start of their names in the dumps (osv.pat)
KEPT_PREFIXES = ["UBUNTU-CVE-", "DEBIAN-CVE-", "CVE-", "ALSA-"]

def batch_of(name: str) -> str:
    """The batch a record is read in: its kind and year (`UBUNTU-CVE-2024-*`,
    `ALSA-2024:*`).

    name: the file name in the zip.
    returns: the pattern, "" for a record that is not kept.
    """
    var kept = false
    for p in KEPT_PREFIXES:
        if name.starts_with(p):
            kept = true
    if not kept or not name.ends_with(".json"):
        return ""
    # the year: the first run of four digits, then its separator
    n = name.byte_len()
    var i = 0
    while i + 4 < n:
        var four = true
        for k in range(4):
            b = int(name.byte(i + k))
            if b < 48 or b > 57:
                four = false
        if four:
            return name.byte_slice(0, i + 5) + "*"
        i += 1
    return name

# pat gap 7: json_loads has no way to skip a value; emptying the arrays
# first still halves the Ubuntu load
def strip_array(text: str, key: str) -> str:
    """A record's text with every array under a key emptied: `"versions":
    [...]` becomes `"versions": []`. Ubuntu's records list every
    version and every binary of each package, which are five sixths of
    their bytes and of no use here. The arrays hold version texts and
    flat objects of names and versions, never a `]`, so the first `]`
    closes them. A key's quoted name followed by a colon cannot be
    inside a JSON string, whose quotes are escaped.

    text: the record.
    key: the key, quoted (`"versions"`).
    returns: the text.
    """
    var i = text.find(key)
    if i < 0:
        return text
    var out = ""
    var start = 0
    n = text.byte_len()
    while i >= 0:
        var j = i + key.byte_len()
        while (
            j < n
            and (text.byte(j) == uint8(32) or text.byte(j) == uint8(10) or text.byte(j) == uint8(13) or text.byte(j) == uint8(9))
        ):
            j += 1
        if j < n and text.byte(j) == uint8(58):
            j += 1
            while (
                j < n
                and (text.byte(j) == uint8(32) or text.byte(j) == uint8(10) or text.byte(j) == uint8(13) or text.byte(j) == uint8(9))
            ):
                j += 1
            if j < n and text.byte(j) == uint8(91):
                close = text.find_from("]", j)
                if close < 0:
                    break
                out += text.byte_slice(start, j) + "[]"
                start = close + 1
                i = text.find_from(key, start)
                continue
        i = text.find_from(key, i + 1)
    if start == 0:
        return text
    return out + text.byte_slice(start, n)

class OsvLoad:
    """What loading the OSV dumps gave.

    files: the record files read.
    kept: the records that gave rows.
    rows: the affected rows written, by release.
    vulns: the vulnerabilities, by id.
    """
    files: int = 0
    kept: int = 0
    rows: dict[str, int] = {}
    vulns: dict[str, Vuln] = {}

class IndexWriter:
    """The open index files of the releases.

    files: the files, by release.
    """
    files: dict[str, File] = {}

def watched_in(text: str, ecosystems: list[str]) -> bool:
    """Whether a record's text names one of the watched releases.

    text: the record.
    ecosystems: the releases.
    returns: true when one is named.
    """
    for e in ecosystems:
        if text.find("\"" + e + "\"") >= 0:
            return true
    return false

def load_record(
    text: str,
    ecosystems: list[str],
    w: var IndexWriter,
    acc: var OsvLoad,
) throws IoError:
    """Parse one record and write its rows.

    text: the record's text.
    ecosystems: the releases kept.
    w: the index files.
    acc: the counts and vulnerabilities.
    throws IoError: a write failed.
    """
    acc.files += 1
    if not watched_in(text, ecosystems):
        return
    var rec = JsonNull
    try:
        rec = json_loads(strip_array(strip_array(text, "\"versions\""), "\"binaries\""))
    except ValueError as e:
        eprint(f"vigipat: an OSV record is not JSON, skipped: {e.message()}")
        return
    rows, vulns = record_rows(rec, ecosystems)
    if len(rows) == 0:
        return
    acc.kept += 1
    for r in rows:
        w.files[r.ecosystem].write(affect_line(r) + "\n")?
        acc.rows[r.ecosystem] = acc.rows.get(r.ecosystem).unwrap_or(0) + 1
    for v in vulns:
        match acc.vulns.get(v.id):
            case Some(old):
                # the first title wins (Ubuntu and Debian are read before
                # AlmaLinux); a missing vector is filled in
                if old.vector == "" and v.vector != "":
                    acc.vulns[v.id] = Vuln(v.id, v.vector, old.title)
            case None:
                acc.vulns[v.id] = v.clone()

def load_osv_zip(
    zip: str,
    ecosystems: list[str],
    w: var IndexWriter,
    acc: var OsvLoad,
) throws IoError:
    """Read one OSV dump, one record in memory at a time. The records are
    read by batch (a kind and a year), the batches in the order the dump
    first lists them and the records by name within each: the first
    title read of a vulnerability is the one kept.

    zip: the dump.
    ecosystems: the releases kept.
    w: the index files.
    acc: the counts and vulnerabilities.
    throws IoError: the dump cannot be read, or an index file written.
    """
    z = zip_open(zip)?
    var batches: list[str] = []
    var members: dict[str, list[str]] = {}
    for e in z.entries():
        if e.is_dir():
            continue
        b = batch_of(e.name)
        if b == "":
            continue
        if b not in members:
            batches.append(b)
            members[b] = []
        members[b].append(e.name)
    for b in batches:
        for name in sorted(members[b]):
            load_record(z.read_text(name)?, ecosystems, w, acc)

# ---- KEV and EPSS ------------------------------------------------------------------------

@clone
class Kev:
    """A CVE of CISA's Known Exploited Vulnerabilities catalog.

    cve: the CVE.
    added: the day it was added.
    ransomware: `Known` when used in ransomware campaigns.
    name: the catalog's name for it.
    """
    cve: str
    added: str
    ransomware: str
    name: str

def parse_kev(text: str) -> list[Kev] throws ValueError:
    """The CVEs of the KEV catalog's JSON.

    text: the catalog.
    returns: its entries.
    throws ValueError: it is not the catalog.
    """
    j = json_loads(text)
    var out: list[Kev] = []
    for v in jlist(j, "vulnerabilities"):
        cve = jstr(v, "cveID")
        if cve != "":
            out.append(
                Kev(
                    cve,
                    jstr(v, "dateAdded"),
                    jstr(v, "knownRansomwareCampaignUse"),
                    clean(jstr(v, "vulnerabilityName")),
                ),
            )
    if len(out) == 0:
        raise ValueError("the KEV catalog has no vulnerabilities")
    return out

def epss_line(line: str) -> Option[(str, str, str)]:
    """One line of the EPSS CSV.

    line: `CVE-2024-6387,0.88,0.99`.
    returns: the CVE, the probability and the percentile; None for the
        header, the comment and a malformed line.
    """
    if not line.starts_with("CVE-"):
        return None
    f = line.split(",")
    if len(f) < 3:
        return None
    return Some((f[0], f[1].trim(), f[2].trim()))

# ---- the whole load -------------------------------------------------------------------

def write_lines(path: str, lines: list[str]) throws IoError:
    """Write a file of lines atomically.

    path: the file.
    lines: the lines, without line ends.
    throws IoError: the write failed.
    """
    var f = open(path + ".new", "w")?
    for l in lines:
        f.write(l + "\n")?
    f.close()
    rename(path + ".new", path)?

def load_feeds(c: Config) -> Json throws IoError, ValueError:
    """Build the index from the downloaded feeds.

    c: the configuration.
    returns: the index's meta data, also written to meta.json: the
        counts and the time each step took.
    throws IoError: a feed is missing, or a file could not be written.
    throws ValueError: the KEV catalog is not valid.
    """
    feeds = c.feeds_dir()
    idx = c.index_dir()
    makedirs(idx)?
    var timings: dict[str, Json] = {}
    var w = IndexWriter()
    for eco in c.ecosystems:
        w.files[eco] = open(f"{idx}/{index_name(eco)}.new", "w")?
    var acc = OsvLoad()
    for eco in c.osv:
        t0 = perf_counter()
        zip = osv_file(feeds, eco)
        if not exists(zip):
            raise IoError(f"{zip} is missing: run `vigipat feeds fetch` first")
        load_osv_zip(zip, c.ecosystems, w, acc)
        timings["osv " + eco] = JsonFloat(round(perf_counter() - t0, 2))
    if FREEBSD in c.ecosystems:
        t0 = perf_counter()
        x = feeds + "/vuln.xml"
        if not exists(x):
            raise IoError(f"{x} is missing: run `vigipat feeds fetch` first")
        rows, vulns = vuxml_rows(read_file(x)?)
        for r in rows:
            w.files[FREEBSD].write(affect_line(r) + "\n")?
        acc.rows[FREEBSD] = len(rows)
        for v in vulns:
            # a CVE OSV knows keeps OSV's title and vector
            if not (v.id in acc.vulns):
                acc.vulns[v.id] = v.clone()
        timings["vuxml"] = JsonFloat(round(perf_counter() - t0, 2))
    # dropping the files closes them
    w.files.clear()
    for eco in c.ecosystems:
        rename(f"{idx}/{index_name(eco)}.new", f"{idx}/{index_name(eco)}")?
    write_lines(idx + "/vulns.tsv", [vuln_line(v) for v in acc.vulns.values()])
    t1 = perf_counter()
    kev = parse_kev(read_file(feeds + "/kev.json")?)
    write_lines(idx + "/kev.tsv", ["\t".join([k.cve, k.added, k.ransomware, k.name]) for k in kev])
    timings["kev"] = JsonFloat(round(perf_counter() - t1, 2))
    t2 = perf_counter()
    var epss: list[str] = []
    var epss_all = 0
    var g = gz_open(feeds + "/epss.csv.gz", "r")?
    for line in g:
        match epss_line(line):
            case Some(e):
                epss_all += 1
                cve, p, pct = e
                if cve in acc.vulns:
                    epss.append(f"{cve}\t{p}\t{pct}")
            case None:
                pass
    write_lines(idx + "/epss.tsv", epss)
    timings["epss"] = JsonFloat(round(perf_counter() - t2, 2))
    var rows: dict[str, Json] = {}
    for eco in c.ecosystems:
        rows[eco] = JsonInt(acc.rows.get(eco).unwrap_or(0))
    var meta: dict[str, Json] = {}
    meta["loaded_at"] = JsonStr(now_utc())
    meta["osv_files"] = JsonInt(acc.files)
    meta["osv_records"] = JsonInt(acc.kept)
    meta["rows"] = JsonObject(move rows)
    meta["vulns"] = JsonInt(len(acc.vulns))
    meta["kev"] = JsonInt(len(kev))
    meta["epss_all"] = JsonInt(epss_all)
    meta["epss_kept"] = JsonInt(len(epss))
    meta["seconds"] = JsonObject(move timings)
    doc = JsonObject(move meta)
    write_lines(idx + "/meta.json", [json_dumps(doc, indent = 2)])
    return doc

def now_utc() -> str:
    """The time now, in UTC.

    returns: `2026-12-18T11:38:41Z`.
    """
    t = datetime_fromtimestamp(float(time_ns() / 1000000000), offset = Some(0))
    return t.isoformat(sep = "T", timespec = "seconds").replace("+00:00", "Z")
