"""The agent's package-database watch: a change collects once the
database has been still for one look."""

from vigipat.agent import Watch, watch_due, packages_stamp
from fakes import temp_dir

def test_watch_waits_for_a_still_database() throws IoError:
    """A changing database waits; a still one collects once.

    throws IoError: never.
    """
    var w = Watch("a", "a")
    assert not watch_due(w, "a")
    # the upgrade is running: changed, not yet still
    assert not watch_due(w, "b")
    assert not watch_due(w, "c")
    # still for one look: collect
    assert watch_due(w, "c")
    w.collected = "c"
    assert not watch_due(w, "c")

def test_stamp_follows_mtime() throws IoError:
    """The stamp skips missing files and repeats while nothing changes.

    throws IoError: the temporary file cannot be written.
    """
    d = temp_dir("watch")
    p = d + "/status"
    assert packages_stamp([p]) == ""
    write_file(p, "x")?
    s1 = packages_stamp([p])
    assert s1 != ""
    assert packages_stamp([p]) == s1
