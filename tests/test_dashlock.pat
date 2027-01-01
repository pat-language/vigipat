"""The dashboard's lockout: the failures counted per name and address,
a lockout after too many within the window, a successful login
clearing them, old entries pruned, a state that cannot be read locking
no one."""

from vigipat.dashlock import (
    FAIL_WINDOW,
    FAIL_MAX,
    LOCK_SECONDS,
    attempted_name,
    locked,
    count_failure,
    clear_failures,
    read_failures,
)
from fakes import temp_dir, drop

def test_attempted_name():
    """The name a Basic header tries, and the headers that name none."""
    assert attempted_name("") == ""
    assert attempted_name("Bearer x") == ""
    assert attempted_name("Basic Ym9iQGV4YW1wbGUub3JnOnB3") == "bob@example.org"
    # no colon in the decoded text: no name
    assert attempted_name("Basic Ym9i") == ""

def test_count_and_lock() throws IoError:
    """FAIL_MAX failures within the window lock; the case of the name
    does not start a fresh count; another name or address is not
    locked; the lockout ends.

    throws IoError: a test file cannot be written.
    """
    d = temp_dir("dashlock")
    t0 = 1000000.0
    peer = "192.0.2.10"
    for i in range(FAIL_MAX - 1):
        count_failure(d, "Bob@Example.org", peer, t0 + float(i))
        assert not locked(d, "bob@example.org", peer, t0 + float(i))
    count_failure(d, "bob@example.org", peer, t0 + float(FAIL_MAX))
    assert locked(d, "BOB@example.org", peer, t0 + float(FAIL_MAX))
    assert not locked(d, "bob@example.org", "192.0.2.11", t0 + float(FAIL_MAX))
    assert not locked(d, "alice@example.org", peer, t0 + float(FAIL_MAX))
    assert not locked(d, "bob@example.org", peer, t0 + float(FAIL_MAX) + LOCK_SECONDS + 1.0)
    drop(d)

def test_window_and_clear() throws IoError:
    """A successful login clears the count; failures past the window do
    not add up to the earlier ones.

    throws IoError: a test file cannot be written.
    """
    d = temp_dir("dashlock2")
    t0 = 2000000.0
    peer = "192.0.2.10"
    for i in range(FAIL_MAX - 1):
        count_failure(d, "bob", peer, t0 + float(i))
    clear_failures(d, "bob", peer, t0 + 100.0)
    count_failure(d, "bob", peer, t0 + 200.0)
    assert not locked(d, "bob", peer, t0 + 200.0)
    # the first failure past the window starts a fresh count, the next
    # ones add to it, but FAIL_MAX - 1 of them do not lock
    for i in range(FAIL_MAX - 1):
        count_failure(d, "bob", peer, t0 + 200.0 + FAIL_WINDOW + 100.0 + float(i))
    assert not locked(d, "bob", peer, t0 + 200.0 + FAIL_WINDOW + 100.0 + float(FAIL_MAX - 1))
    drop(d)

def test_prune_and_bad_file() throws IoError, ValueError:
    """Old entries are pruned on a write; a state that is not JSON
    locks no one.

    throws IoError: a test file cannot be written.
    throws ValueError: the state read back is not JSON.
    """
    d = temp_dir("dashlock3")
    t0 = 3000000.0
    count_failure(d, "bob", "192.0.2.10", t0)
    count_failure(d, "alice", "192.0.2.11", t0 + FAIL_WINDOW + LOCK_SECONDS + 100.0)
    fs = read_failures(d)
    assert len(fs) == 1
    assert "alice|192.0.2.11" in fs
    write_file(d + "/logs/_dashboard/failures.json", "not json")?
    assert not locked(d, "bob", "192.0.2.10", t0)
    drop(d)
