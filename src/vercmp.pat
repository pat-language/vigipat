"""Package version comparison exactly as dpkg and rpm order versions.

dpkg: `[epoch:]upstream[-revision]`, each part compared by dpkg's
`verrevcmp` (lib/dpkg/version.c): non-digit runs character by
character, where `~` sorts before everything, even the end of the text,
letters before the other characters; digit runs as numbers.

rpm: `[epoch:]version[-release]`, each part compared by `rpmvercmp`
(rpmio/rpmvercmp.c, rpm 4.15 and later): runs of digits and of letters,
other characters only separate; `~` sorts before everything, `^` after
the end of the text but before any further segment; a digit run is
newer than a letter run; when every segment is equal, the version with
text left over is newer.

pkg (FreeBSD): `version[_revision][,epoch]`, compared by
`pkg_version_cmp` (libpkg/pkg_version.c): the epoch, then the version
component by component (a number, a letter or stage, a patch number;
`pl` < `alpha` = a < `beta` = b < `pre` = p < `rc` = r; a component
with no number sorts as -1, so `1.0rc1` < `1.0`, while `1.0a` > `1.0`),
then the revision.
"""

def is_digit_b(b: int) -> bool:
    """Whether a byte is an ASCII digit.

    b: the byte.
    returns: true for 0 to 9.
    """
    return b >= 48 and b <= 57

def is_alpha_b(b: int) -> bool:
    """Whether a byte is an ASCII letter.

    b: the byte.
    returns: true for a to z and A to Z.
    """
    return (b >= 65 and b <= 90) or (b >= 97 and b <= 122)

def bytes_of(s: str) -> list[int]:
    """A text's bytes, as numbers, followed by a 0 that marks the end.

    s: the text.
    returns: the bytes and the end mark.
    """
    var out: list[int] = []
    n = s.byte_len()
    for i in range(n):
        out.append(int(s.byte(i)))
    out.append(0)
    return out

def sign(n: int) -> int:
    """The sign of a number.

    n: the number.
    returns: -1, 0 or 1.
    """
    if n < 0:
        return -1
    if n > 0:
        return 1
    return 0

def dpkg_order(c: int) -> int:
    """The weight dpkg gives a byte of a non-digit run.

    c: the byte, 0 for the end of the text.
    returns: 0 for the end (and a digit), the letter itself, -1 for `~`,
        the byte plus 256 for any other.
    """
    if is_digit_b(c):
        return 0
    if is_alpha_b(c):
        return c
    if c == 126:
        return -1
    if c != 0:
        return c + 256
    return 0

def dpkg_verrevcmp(a: str, b: str) -> int:
    """dpkg's comparison of an upstream version or of a revision.

    a: the first part.
    b: the second part.
    returns: -1, 0 or 1.
    """
    x = bytes_of(a)
    y = bytes_of(b)
    var i = 0
    var j = 0
    while x[i] != 0 or y[j] != 0:
        var first_diff = 0
        while (x[i] != 0 and not is_digit_b(x[i])) or (y[j] != 0 and not is_digit_b(y[j])):
            ac = dpkg_order(x[i])
            bc = dpkg_order(y[j])
            if ac != bc:
                return sign(ac - bc)
            i += 1
            j += 1
        while x[i] == 48:
            i += 1
        while y[j] == 48:
            j += 1
        while is_digit_b(x[i]) and is_digit_b(y[j]):
            if first_diff == 0:
                first_diff = x[i] - y[j]
            i += 1
            j += 1
        if is_digit_b(x[i]):
            return 1
        if is_digit_b(y[j]):
            return -1
        if first_diff != 0:
            return sign(first_diff)
    return 0

class Evr:
    """A version split into its parts.

    epoch: the epoch, 0 when absent.
    version: the upstream version (dpkg) or the version (rpm).
    release: the revision (dpkg) or the release (rpm), "" when absent.
    """
    epoch: int
    version: str
    release: str

def split_evr(v: str) -> Evr:
    """Split `[epoch:]version[-release]`: the epoch before the first `:`
    when it is all digits, the release after the last `-`.

    v: the version.
    returns: its parts.
    """
    var rest = v
    var epoch = 0
    c = v.find(":")
    if c > 0:
        e = v.byte_slice(0, c)
        var digits = true
        for ch in e:
            if ch < '0' or ch > '9':
                digits = false
        if digits and len(e) <= 18:
            epoch = int(e)
            rest = v.byte_slice(c + 1, v.byte_len())
    var last = -1
    var i = rest.find("-")
    while i >= 0:
        last = i
        i = rest.find_from("-", i + 1)
    if last < 0:
        return Evr(epoch, rest, "")
    return Evr(epoch, rest.byte_slice(0, last), rest.byte_slice(last + 1, rest.byte_len()))

def dpkg_cmp(a: str, b: str) -> int:
    """Compare two Debian package versions as `dpkg --compare-versions`.

    a: the first version.
    b: the second version.
    returns: -1 when a is older, 0 when equal, 1 when newer.
    """
    x = split_evr(a)
    y = split_evr(b)
    if x.epoch != y.epoch:
        return -1 if x.epoch < y.epoch else 1
    c = dpkg_verrevcmp(x.version, y.version)
    if c != 0:
        return c
    return dpkg_verrevcmp(x.release, y.release)

def rpm_vercmp(a: str, b: str) -> int:
    """rpm's `rpmvercmp` on a version or a release.

    a: the first part.
    b: the second part.
    returns: -1, 0 or 1.
    """
    if a == b:
        return 0
    x = bytes_of(a)
    y = bytes_of(b)
    var i = 0
    var j = 0
    while x[i] != 0 or y[j] != 0:
        while (
            x[i] != 0
            and not is_digit_b(x[i])
            and not is_alpha_b(x[i])
            and x[i] != 126
            and x[i] != 94
        ):
            i += 1
        while (
            y[j] != 0
            and not is_digit_b(y[j])
            and not is_alpha_b(y[j])
            and y[j] != 126
            and y[j] != 94
        ):
            j += 1
        # `~` sorts before everything
        if x[i] == 126 or y[j] == 126:
            if x[i] != 126:
                return 1
            if y[j] != 126:
                return -1
            i += 1
            j += 1
            continue
        # `^` sorts after the end, before anything else
        if x[i] == 94 or y[j] == 94:
            if x[i] == 0:
                return -1
            if y[j] == 0:
                return 1
            if x[i] != 94:
                return 1
            if y[j] != 94:
                return -1
            i += 1
            j += 1
            continue
        if x[i] == 0 or y[j] == 0:
            break
        var i2 = i
        var j2 = j
        isnum = is_digit_b(x[i])
        if isnum:
            while is_digit_b(x[i2]):
                i2 += 1
            while is_digit_b(y[j2]):
                j2 += 1
        else:
            while is_alpha_b(x[i2]):
                i2 += 1
            while is_alpha_b(y[j2]):
                j2 += 1
        if j2 == j:
            # segments of different kinds: a number is newer
            return 1 if isnum else -1
        var s1 = i
        var s2 = j
        if isnum:
            while s1 < i2 and x[s1] == 48:
                s1 += 1
            while s2 < j2 and y[s2] == 48:
                s2 += 1
            if i2 - s1 > j2 - s2:
                return 1
            if j2 - s2 > i2 - s1:
                return -1
        while s1 < i2 and s2 < j2:
            if x[s1] != y[s2]:
                return -1 if x[s1] < y[s2] else 1
            s1 += 1
            s2 += 1
        if s1 < i2:
            return 1
        if s2 < j2:
            return -1
        i = i2
        j = j2
    if x[i] == 0 and y[j] == 0:
        return 0
    return -1 if x[i] == 0 else 1

def rpm_cmp(a: str, b: str) -> int:
    """Compare two rpm EVRs as `rpmdev-vercmp` (rpm's `rpmVersionCompare`):
    epoch (absent is 0), then version, then release when both have one.

    a: the first `[epoch:]version[-release]`.
    b: the second.
    returns: -1 when a is older, 0 when equal, 1 when newer.
    """
    x = split_evr(a)
    y = split_evr(b)
    if x.epoch != y.epoch:
        return -1 if x.epoch < y.epoch else 1
    c = rpm_vercmp(x.version, y.version)
    if c != 0:
        return c
    if x.release == "" or y.release == "":
        return 0
    return rpm_vercmp(x.release, y.release)

# pkg's stages: the special strings, their sort values; a plain letter
# sorts as its rank in the alphabet plus PKG_ABASE
PKG_ABASE = 2
PKG_STAGES = [
    ("pl", 0),
    ("snap", 18 + 2),
    ("alpha", 0 + 2),
    ("beta", 1 + 2),
    ("pre", 15 + 2),
    ("rc", 17 + 2),
]

def lower_b(b: int) -> int:
    """A byte in lower case.

    b: the byte.
    returns: it, A to Z turned to a to z.
    """
    return b + 32 if b >= 65 and b <= 90 else b

def digits_value(s: list[int], at: int) -> (int, int):
    """The number written at a position.

    s: the bytes, ending with 0.
    at: the position of the first digit.
    returns: the number and the position after it.
    """
    var n = 0
    var i = at
    while is_digit_b(s[i]):
        n = n * 10 + (s[i] - 48)
        i += 1
    return (n, i)

def starts_ci(s: list[int], at: int, word: str) -> bool:
    """Whether a word, in any case, starts at a position and is not
    followed by a letter.

    s: the bytes, ending with 0.
    at: the position.
    word: the word, lower case.
    returns: true when it does.
    """
    n = word.byte_len()
    for k in range(n):
        if lower_b(s[at + k]) != int(word.byte(k)):
            return false
    return not is_alpha_b(s[at + n])

def pkg_component(s: list[int], at: int) -> (int, int, int, int):
    """The component at a position, as pkg's `get_component` reads it.

    s: the bytes, ending with 0.
    at: the position.
    returns: the number, the letter, the patch number, and the position
        after the component and its separators.
    """
    var pos = at
    var n = 0
    var a = 0
    var pl = 0
    var hasstage = false
    var haspl = false
    if is_digit_b(s[pos]):
        n, pos = digits_value(s, pos)
    elif s[pos] == 42:
        n = -2
        pos += 1
        while s[pos] != 0 and s[pos] != 43:
            pos += 1
    else:
        n = -1
        hasstage = true
    if is_alpha_b(s[pos]):
        var c = lower_b(s[pos])
        haspl = true
        if is_alpha_b(s[pos + 1]):
            for name, value in PKG_STAGES:
                if starts_ci(s, pos, name):
                    if hasstage:
                        a = value
                        pos += name.byte_len()
                    else:
                        # a stage right after a number starts a component
                        a = 0
                        haspl = false
                    c = 0
                    break
        if c != 0:
            a = c - 97 + PKG_ABASE
            pos += 1
            while is_alpha_b(s[pos]):
                pos += 1
    if haspl:
        if is_digit_b(s[pos]):
            pl, pos = digits_value(s, pos)
        else:
            pl = -1
    while (
        s[pos] != 0
        and not is_digit_b(s[pos])
        and not is_alpha_b(s[pos])
        and s[pos] != 43
        and s[pos] != 42
    ):
        pos += 1
    return (n, a, pl, pos)

def pkg_split(v: str) -> (str, int, int):
    """A pkg version's parts.

    v: `1.2.3_4,1`.
    returns: the version proper, the epoch and the revision.
    """
    var ver = v
    var revision = 0
    var epoch = 0
    var r = -1
    var i = ver.byte_len() - 1
    while i >= 0:
        if ver.byte(i) == uint8(95):
            r = i
            break
        i -= 1
    var tail = ver
    if r >= 0:
        tail = ver.byte_slice(r + 1, ver.byte_len())
        revision = leading_number(tail)
    var e = -1
    var j = tail.byte_len() - 1
    while j >= 0:
        if tail.byte(j) == uint8(44):
            e = j
            break
        j -= 1
    if e >= 0:
        epoch = leading_number(tail.byte_slice(e + 1, tail.byte_len()))
    if r >= 0:
        return (ver.byte_slice(0, r), epoch, revision)
    if e >= 0:
        return (ver.byte_slice(0, e), epoch, revision)
    return (ver, epoch, revision)

def leading_number(s: str) -> int:
    """The number a text starts with, as `strtoul` reads it.

    s: the text.
    returns: the number, 0 when it starts with none.
    """
    var n = 0
    for i in range(s.byte_len()):
        b = int(s.byte(i))
        if not is_digit_b(b):
            break
        n = n * 10 + (b - 48)
    return n

def pkg_version_cmp(a: str, b: str) -> int:
    """Compare two FreeBSD package versions as `pkg version -t`.

    a: the first `version[_revision][,epoch]`.
    b: the second.
    returns: -1, 0 or 1.
    """
    v1, e1, r1 = pkg_split(a)
    v2, e2, r2 = pkg_split(b)
    if e1 != e2:
        return -1 if e1 < e2 else 1
    if v1.lower() != v2.lower():
        s1 = bytes_of(v1)
        s2 = bytes_of(v2)
        end1 = len(s1) - 1
        end2 = len(s2) - 1
        var p1 = 0
        var p2 = 0
        while p1 < end1 or p2 < end2:
            var n1 = 0
            var a1 = 0
            var l1 = 0
            var n2 = 0
            var a2 = 0
            var l2 = 0
            var block1 = true
            var block2 = true
            if p1 < end1 and s1[p1] != 43:
                n1, a1, l1, p1 = pkg_component(s1, p1)
                block1 = false
            if p2 < end2 and s2[p2] != 43:
                n2, a2, l2, p2 = pkg_component(s2, p2)
                block2 = false
            if block1 and block2:
                if p1 < end1:
                    p1 += 1
                if p2 < end2:
                    p2 += 1
            elif n1 != n2:
                return -1 if n1 < n2 else 1
            elif a1 != a2:
                return -1 if a1 < a2 else 1
            elif l1 != l2:
                return -1 if l1 < l2 else 1
    if r1 != r2:
        return -1 if r1 < r2 else 1
    return 0

def pkg_cmp(manager: str, a: str, b: str) -> int:
    """Compare two package versions by the machine's package manager.

    manager: `dpkg`, `rpm` or `pkg`.
    a: the first version.
    b: the second.
    returns: -1, 0 or 1.
    """
    if manager == "rpm":
        return rpm_cmp(a, b)
    if manager == "pkg":
        return pkg_version_cmp(a, b)
    return dpkg_cmp(a, b)
