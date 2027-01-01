"""Text helpers shared by the parsers: words, key-value lines, hex,
kernel release comparison."""

from vercmp import rpm_vercmp

def words(s: str) -> list[str]:
    """The words of a line, split at runs of blanks (spaces and tabs).

    s: the line.
    returns: the words, none empty.
    """
    var out: list[str] = []
    var cur = ""
    for c in s:
        if c == ' ' or c == '\t' or c == '\r' or c == '\n':
            if cur != "":
                out.append(cur)
                cur = ""
        else:
            cur += c
    if cur != "":
        out.append(cur)
    return out

def lines_of(text: str) -> list[str]:
    """The lines of a text, without their line ends; a final empty line
    is left out.

    text: the text.
    returns: the lines.
    """
    var out = text.split("\n")
    if len(out) > 0 and out[-1] == "":
        out.pop()
    return [l.replace("\r", "") for l in out]

def after(s: str, sep: str) -> str:
    """The text after the first occurrence of a separator.

    s: the text.
    sep: the separator.
    returns: what follows it, "" when it is absent.
    """
    i = s.find(sep)
    if i < 0:
        return ""
    return s.byte_slice(i + sep.byte_len(), s.byte_len())

def before(s: str, sep: str) -> str:
    """The text before the first occurrence of a separator.

    s: the text.
    sep: the separator.
    returns: what precedes it, all of s when it is absent.
    """
    i = s.find(sep)
    if i < 0:
        return s
    return s.byte_slice(0, i)

def rfind(s: str, sep: str) -> int:
    """The byte offset of the last occurrence of a separator.

    s: the text.
    sep: the separator.
    returns: the offset, -1 when it is absent.
    """
    var last = -1
    var i = s.find(sep)
    while i >= 0:
        last = i
        i = s.find_from(sep, i + 1)
    return last

def unquote(s: str) -> str:
    """A value without one pair of surrounding double or single quotes.

    s: the value.
    returns: the value unquoted.
    """
    if len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == '\'' and s[-1] == '\'')):
        return s[1:-1]
    return s

def hex_value(s: str) -> Option[int]:
    """The number a hexadecimal text spells (no prefix).

    s: up to 15 hexadecimal digits, either case.
    returns: the number, None for an empty or bad text.
    """
    if s == "" or len(s) > 15:
        return None
    var n = 0
    for c in s:
        var d = -1
        if c >= '0' and c <= '9':
            d = int(c) - int('0')
        elif c >= 'a' and c <= 'f':
            d = int(c) - int('a') + 10
        elif c >= 'A' and c <= 'F':
            d = int(c) - int('A') + 10
        if d < 0:
            return None
        n = n * 16 + d
    return Some(n)

def version_cmp(a: str, b: str) -> int:
    """Compare two kernel releases (`uname -r`: `6.8.0-51-generic`,
    `5.14.0-503.14.1.el9_5.x86_64`) by rpm's `rpmvercmp` (vercmp.pat):
    digit runs as numbers, a digit run above a letter run, `~` below
    anything, `^` above the end, a longer release above its prefix. A
    release is not a package version (no epoch, no revision split), and
    rpmvercmp orders the releases of both families as their package
    versions order.

    a: the first release.
    b: the second release.
    returns: -1 when a is older, 0 when equal, 1 when newer.
    """
    return rpm_vercmp(a, b)
