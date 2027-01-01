"""FreeBSD's vulnerabilities: VuXML (https://vuxml.freebsd.org), the
document `pkg audit` reads, as rows of the index's `FreeBSD` release.

Each `<vuln vid="...">` has a topic, the affected packages (`<package>`:
one or more `<name>`, one or more `<range>`), and references, among them
the CVEs (`<cvename>`). A range bounds the affected versions below
(`<ge>`, `<gt>`) and above (`<lt>`, `<le>`), or names one (`<eq>`);
each becomes one row, its events as OSV writes them:

| range | events |
|---|---|
| `<ge>A</ge><lt>B</lt>` | `introduced=A fixed=B` |
| `<lt>B</lt>` | `introduced=0 fixed=B` |
| `<gt>A</gt><le>B</le>` | `introduced_after=A last_affected=B` |
| `<eq>A</eq>` | `introduced=A last_affected=A` |
| `<ge>A</ge>` | `introduced=A` |

`<lt>`'s version is the first fixed one. One row per package name,
range and CVE; an entry without a CVE gives its rows under its vid.
The versions compare as pkg compares them (vercmp.pat).
"""

from osv import Affect, Vuln, short_title, clean

# the index's release for FreeBSD's packages
FREEBSD = "FreeBSD"

def unescape(s: str) -> str:
    """A text without its XML entities.

    s: the text.
    returns: it, `&lt;` `&gt;` `&quot;` `&apos;` `&#39;` and `&amp;`
        replaced.
    """
    return (s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&#39;", "'").replace("&amp;", "&"))

def tag_texts(block: str, tag: str) -> list[str]:
    """The texts of every `<tag>...</tag>` in a block, in order.

    block: the block.
    tag: the tag's name.
    returns: the texts, trimmed and unescaped.
    """
    var out: list[str] = []
    open = "<" + tag + ">"
    close = "</" + tag + ">"
    var i = block.find(open)
    while i >= 0:
        a = i + open.byte_len()
        b = block.find_from(close, a)
        if b < 0:
            break
        out.append(unescape(block.byte_slice(a, b).trim()))
        i = block.find_from(open, b + close.byte_len())
    return out

def blocks(text: str, open: str, close: str) -> list[str]:
    """The blocks between an opening and a closing mark, in order.

    text: the text.
    open: the opening mark (`<package>`, `<vuln `).
    close: the closing mark.
    returns: the blocks' insides.
    """
    var out: list[str] = []
    var i = text.find(open)
    while i >= 0:
        a = i + open.byte_len()
        b = text.find_from(close, a)
        if b < 0:
            break
        out.append(text.byte_slice(a, b))
        i = text.find_from(open, b + close.byte_len())
    return out

def range_events(r: str) -> str:
    """A VuXML range as OSV's events.

    r: the range's inside (`<ge>1.2</ge><lt>1.4_1</lt>`).
    returns: the events (the module's table), "" for an empty range.
    """
    eq = tag_texts(r, "eq")
    if len(eq) > 0:
        return f"introduced={eq[0]} last_affected={eq[0]}"
    var parts: list[str] = []
    ge = tag_texts(r, "ge")
    gt = tag_texts(r, "gt")
    if len(ge) > 0:
        parts.append("introduced=" + ge[0])
    elif len(gt) > 0:
        parts.append("introduced_after=" + gt[0])
    else:
        parts.append("introduced=0")
    lt = tag_texts(r, "lt")
    le = tag_texts(r, "le")
    if len(lt) > 0:
        parts.append("fixed=" + lt[0])
    elif len(le) > 0:
        parts.append("last_affected=" + le[0])
    elif len(ge) == 0 and len(gt) == 0:
        return ""
    return " ".join([p.replace(" ", "") for p in parts])

def vuxml_rows(text: str) -> (list[Affect], list[Vuln]):
    """The rows and vulnerabilities of a VuXML document.

    text: the document.
    returns: the rows of the `FreeBSD` release, and one vulnerability per
        CVE (or vid), titled by the topic of the most specific entry
        that names it (the one with the fewest CVEs: a package's own
        advisory rather than a bundle that repeats it).
    """
    var rows: list[Affect] = []
    var vulns: list[Vuln] = []
    # per CVE: its index in vulns, and the CVE count of the entry its
    # title came from
    var at: dict[str, (int, int)] = {}
    for v in blocks(text, "<vuln vid=\"", "</vuln>"):
        q = v.find("\"")
        if q <= 0:
            continue
        vid = v.byte_slice(0, q)
        topics = tag_texts(v, "topic")
        topic = topics[0] if len(topics) > 0 else vid
        var ids = tag_texts(v, "cvename")
        if len(ids) == 0:
            ids = [vid]
        for pkg in blocks(v, "<package>", "</package>"):
            names = tag_texts(pkg, "name")
            for r in blocks(pkg, "<range>", "</range>"):
                ev = range_events(r)
                if ev == "":
                    continue
                for name in names:
                    for id in ids:
                        rows.append(Affect(FREEBSD, name, id, vid, ev, ""))
        for id in ids:
            title = short_title(clean(topic))
            match at.get(id):
                case Some(w):
                    i, n = w
                    if len(ids) < n:
                        vulns[i] = Vuln(id, "", title)
                        at[id] = (i, len(ids))
                case None:
                    at[id] = (len(vulns), len(ids))
                    vulns.append(Vuln(id, "", title))
    return (rows, vulns)
