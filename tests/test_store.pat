"""The store's bounded appends and post rate limit: an audit log past
its cap keeps its newer half, and a machine's posts too soon after the
last accepted one are refused."""

from vigipat.store import append_capped, rate_ok
from fakes import temp_dir, drop

def test_append_capped() throws IoError:
    """Under the cap everything is kept; past it the file is rewritten
    with its newer half, then the new lines appended.

    throws IoError: a test file cannot be read or written.
    """
    d = temp_dir("appendcap")
    p = d + "/log.jsonl"
    append_capped(p, "a\nb\n", 1000)
    append_capped(p, "c\n", 1000)
    assert read_file(p)? == "a\nb\nc\n"
    var big = ""
    for i in range(100):
        big += f"line{i}\n"
    append_capped(p, big, 10)
    before = read_file(p)?
    assert before.contains("line0") and before.contains("line99")
    append_capped(p, "last\n", 10)
    after = read_file(p)?
    assert len(after) < len(before)
    assert after.ends_with("last\n")
    # the newer half survived, the older one is gone
    assert after.contains("line99")
    assert not after.contains("line0\n")
    drop(d)

def test_rate_ok() throws IoError:
    """The token bucket: a burst passes, an empty bucket refuses, the
    refill lets a later post through; kinds and machines are
    independent; a state that is not JSON lets the post through.

    throws IoError: a test file cannot be written.
    """
    d = temp_dir("rateok")
    t0 = 1000000.0
    # burst 2: two posts back to back pass, the third is refused
    assert rate_ok(d, "host1", "profile", t0, 60.0, 2.0)
    assert rate_ok(d, "host1", "profile", t0 + 1.0, 60.0, 2.0)
    assert not rate_ok(d, "host1", "profile", t0 + 2.0, 60.0, 2.0)
    # the bucket refills: a minute later the post goes through
    assert rate_ok(d, "host1", "profile", t0 + 62.0, 60.0, 2.0)
    # kinds and machines are independent
    assert rate_ok(d, "host1", "events", t0 + 2.0, 10.0, 6.0)
    assert rate_ok(d, "host2", "profile", t0 + 2.0, 60.0, 2.0)
    assert exists(d + "/machines/host1/rate.json")
    # a state that is not JSON lets the post through
    write_file(d + "/machines/host1/rate.json", "not json")?
    assert rate_ok(d, "host1", "profile", t0 + 3.0, 60.0, 2.0)
    drop(d)
