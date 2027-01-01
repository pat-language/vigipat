"""Check vigipat's VuXML matching against `pkg audit` on one machine:
`pat run tools/vuxml_check.pat VULN.XML PKGS.TSV`, PKGS.TSV being
`pkg query "%n\t%v\t%q\t%o"`'s output; prints `name-version vid` for
each affected package, as `pkg audit` names them."""

from vigipat.vuxml import vuxml_rows
from vigipat.osv import range_verdict
from vigipat.probe.freebsd import parse_pkg_query

def main() throws IoError:
    """Print the affected packages and their vids.

    throws IoError: a file cannot be read.
    """
    args = argv()
    rows, vulns = vuxml_rows(read_file(args[0])?)
    eprint(f"{len(rows)} rows, {len(vulns)} vulnerabilities")
    var by: dict[str, list[(str, str)]] = {}
    for r in rows:
        if not (r.package in by):
            by[r.package] = []
        by[r.package].append((r.advisory, r.events))
    var out: set[str] = set()
    for p in parse_pkg_query(read_file(args[1])?):
        for vid, ev in by.get(p.name).unwrap_or([]):
            if range_verdict("pkg", p.version, ev).affected:
                out.add(f"{p.name}-{p.version} {vid}")
    for line in sorted(list(out)):
        print(line)
