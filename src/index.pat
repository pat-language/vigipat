"""The index as the matcher reads it: the affected packages of the
releases in use, the vulnerabilities, KEV and EPSS (feeds.pat writes
it)."""

from std.json import Json, JsonNull, json_loads
from osv import Affect, Vuln, affect_of_line, vuln_of_line
from feeds import index_name, Kev

class Index:
    """The loaded index.

    rows: the affected rows, by release then package.
    vulns: the vulnerabilities, by id.
    kev: the KEV entries, by CVE.
    epss: the EPSS probabilities, by CVE.
    meta: meta.json.
    """
    rows: dict[str, dict[str, list[Affect]]] = {}
    vulns: dict[str, Vuln] = {}
    kev: dict[str, Kev] = {}
    epss: dict[str, float] = {}
    meta: Json = JsonNull

    def packages(self, eco: str, pkg: str) -> list[Affect]:
        """The rows of a package in a release.

        eco: the release.
        pkg: the package, as OSV names it.
        returns: the rows, none when it has none.
        """
        match self.rows.get(eco):
            case Some(byp):
                match byp.get(pkg):
                    case Some(xs):
                        return xs.clone()
                    case None:
                        return []
            case None:
                return []

    def vuln(self, id: str) -> Vuln:
        """A vulnerability.

        id: its id.
        returns: it, with no vector or title when unknown.
        """
        match self.vulns.get(id):
            case Some(v):
                return v.clone()
            case None:
                return Vuln(id, "", "")

def tsv_lines(path: str) -> list[str] throws IoError:
    """A file's lines, none when it does not exist.

    path: the file.
    returns: the lines.
    throws IoError: it cannot be read.
    """
    if not exists(path):
        return []
    var f = open(path)?
    return f.lines()?

def load_index(dir: str, ecosystems: list[str], wanted: set[str]) -> Index throws IoError:
    """Read the index for some releases, keeping the rows of the packages
    a matcher may ask for.

    dir: the index directory.
    ecosystems: the releases.
    wanted: the package names to keep (empty: every package).
    returns: the index.
    throws IoError: a file cannot be read, or the index is missing.
    """
    if not exists(dir + "/meta.json"):
        raise IoError(f"no index in {dir}: run `vigipat feeds fetch` and `vigipat feeds load`")
    var ix = Index()
    for eco in ecosystems:
        var byp: dict[str, list[Affect]] = {}
        var fh = open(dir + "/" + index_name(eco))?
        for line in fh:
            tab = line.find("\t")
            if tab < 0:
                continue
            tab2 = line.find_from("\t", tab + 1)
            if tab2 < 0:
                continue
            pkg = line.byte_slice(tab + 1, tab2)
            if len(wanted) > 0 and not (pkg in wanted):
                continue
            match affect_of_line(line):
                case Some(a):
                    if pkg in byp:
                        byp[pkg].append(a)
                    else:
                        byp[pkg] = [a]
                case None:
                    pass
        ix.rows[eco] = move byp
    for line in tsv_lines(dir + "/vulns.tsv"):
        match vuln_of_line(line):
            case Some(v):
                id = v.id
                ix.vulns[id] = v
            case None:
                pass
    for line in tsv_lines(dir + "/kev.tsv"):
        k = line.split("\t")
        if len(k) == 4:
            ix.kev[k[0]] = Kev(k[0], k[1], k[2], k[3])
    for line in tsv_lines(dir + "/epss.tsv"):
        e = line.split("\t")
        if len(e) == 3:
            ix.epss[e[0]] = e[1].parse_float().unwrap_or(0.0)
    try:
        ix.meta = json_loads(read_file(dir + "/meta.json")?)
    except ValueError:
        pass
    return ix
