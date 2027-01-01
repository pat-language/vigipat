"""OSV records: which are kept, the rows they give, the range events,
the stripping of the large arrays, and the loading of a dump."""

from std.json import Json, JsonNull, json_loads
from std.process import run_process
from std.crypto import random_bytes, hexlify
from vigipat.osv import (
    record_rows,
    record_vulns,
    range_verdict,
    events_text,
    Affect,
    affect_line,
    affect_of_line,
    short_title,
)
from vigipat.feeds import (
    strip_array,
    batch_of,
    load_osv_zip,
    OsvLoad,
    IndexWriter,
    epss_line,
    parse_kev,
    index_name,
)

ECOS = ["Ubuntu:24.04:LTS", "Debian:12", "AlmaLinux:9"]

def sample(name: str) -> Json:
    """A sample record of tests/data/osv.

    name: its file name.
    returns: the record.
    """
    return parse(read_file("tests/data/osv/" + name).unwrap())

def parse(text: str) -> Json:
    """JSON that the test knows is valid.

    text: the text.
    returns: the value.
    """
    try:
        return json_loads(text)
    except ValueError as e:
        eprint(e.message())
        assert false
    return JsonNull

def sample_text(name: str) -> str:
    """A sample record's text.

    name: its file name.
    returns: the text.
    """
    return read_file("tests/data/osv/" + name).unwrap()

def test_which_records_count():
    """Per-CVE records and security advisories are kept; notices that
    repeat them, bug fix advisories and withdrawn records are not."""
    assert record_vulns(sample("UBUNTU-CVE-2099-0001.json")) == ["CVE-2099-0001"]
    assert record_vulns(sample("DEBIAN-CVE-2099-0002.json")) == ["CVE-2099-0002"]
    assert record_vulns(sample("ALSA-2099:0003.json")) == ["CVE-2099-0003", "CVE-2099-0004"]
    assert record_vulns(sample("DSA-9999-1.json")) == []
    assert record_vulns(sample("ALBA-2099:0005.json")) == []
    assert record_vulns(sample("DEBIAN-CVE-2099-0006.json")) == []

def test_rows_of_ubuntu():
    """Only the watched releases' packages; the CVE's vector and the
    first sentence of its details; Ubuntu's priority."""
    rows, vulns = record_rows(sample("UBUNTU-CVE-2099-0001.json"), ECOS)
    assert len(rows) == 2
    assert rows[0].ecosystem == "Ubuntu:24.04:LTS"
    assert rows[0].package == "sampled"
    assert rows[0].vuln == "CVE-2099-0001"
    assert rows[0].advisory == "UBUNTU-CVE-2099-0001"
    assert rows[0].events == "introduced=0 fixed=1.2-3ubuntu0.2"
    assert rows[0].priority == "high"
    assert rows[1].package == "linux"
    assert rows[1].events == "introduced=0"
    assert len(vulns) == 1
    assert vulns[0].vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert (
        vulns[0].title
        == "A use-after-free in the sample server lets a remote attacker run code."
    )

def test_rows_of_debian_and_alma():
    """Debian's urgency; AlmaLinux's binary packages, one row per CVE of
    the advisory, the rating from the summary."""
    rows, vulns = record_rows(sample("DEBIAN-CVE-2099-0002.json"), ECOS)
    assert len(rows) == 2
    assert rows[1].priority == "unimportant"
    assert vulns[0].vector.contains("AV:L")
    arows, avulns = record_rows(sample("ALSA-2099:0003.json"), ECOS)
    # 3 AlmaLinux 9 packages (nginx twice: base and module) x 2 CVEs
    assert len(arows) == 6
    assert arows[0].priority == "Important"
    assert arows[0].advisory == "ALSA-2099:0003"
    assert len(avulns) == 2
    assert avulns[0].title == "Important: nginx security update"

def test_range_verdicts():
    """OSV's range semantics, with each package manager's order."""
    v = range_verdict("dpkg", "1.2-3ubuntu0.1", "introduced=0 fixed=1.2-3ubuntu0.2")
    assert v.affected
    assert v.fixed == "1.2-3ubuntu0.2"
    assert not range_verdict("dpkg", "1.2-3ubuntu0.2", "introduced=0 fixed=1.2-3ubuntu0.2").affected
    assert not range_verdict("dpkg", "1.2-3ubuntu0.10", "introduced=0 fixed=1.2-3ubuntu0.2").affected
    # no fix: every version from the introduction
    u = range_verdict("dpkg", "9.9", "introduced=0")
    assert u.affected
    assert u.fixed == ""
    # an introduction above the version
    assert not range_verdict("dpkg", "1.0-1", "introduced=2.0 fixed=2.5").affected
    assert range_verdict("dpkg", "2.1", "introduced=2.0 fixed=2.5").affected
    # two ranges in one event list
    ev = "introduced=1.0 fixed=1.5 introduced=2.0 fixed=2.3"
    assert range_verdict("dpkg", "1.4", ev).affected
    assert not range_verdict("dpkg", "1.7", ev).affected
    assert range_verdict("dpkg", "2.2", ev).fixed == "2.3"
    # last_affected is inclusive
    assert range_verdict("rpm", "1.0-5", "introduced=0 last_affected=1.0-5").affected
    assert not range_verdict("rpm", "1.0-6", "introduced=0 last_affected=1.0-5").affected
    # rpm epochs
    assert not range_verdict("rpm", "1:3.5.5-6.el9_8", "introduced=0 fixed=1:3.0.7-28.el9_4").affected
    assert range_verdict("rpm", "1:3.0.7-27.el9", "introduced=0 fixed=1:3.0.7-28.el9_4").affected

def test_index_lines():
    """A row goes through the index's line and back."""
    a = Affect(
        "Debian:12",
        "openssh",
        "CVE-2099-1",
        "DEBIAN-CVE-2099-1",
        "introduced=0 fixed=1:9.2p1-2+deb12u3",
        "not yet assigned",
    )
    b = affect_of_line(affect_line(a)).unwrap()
    assert b.package == "openssh"
    assert b.events == a.events
    assert b.priority == "not yet assigned"
    assert affect_of_line("too\tfew").is_none()
    assert short_title("One. Two.") == "One."
    assert index_name("Ubuntu:24.04:LTS") == "osv-Ubuntu_24.04_LTS.tsv"

def test_strip_arrays():
    """The version and binary lists are emptied, compact or indented,
    and the record still reads the same otherwise."""
    t = sample_text("UBUNTU-CVE-2099-0001.json")
    s = strip_array(strip_array(t, "\"versions\""), "\"binaries\"")
    assert not s.contains("1.2-3ubuntu0.1\"")
    assert not s.contains("libsample1")
    rows, _v = record_rows(parse(s), ECOS)
    assert len(rows) == 2
    d = strip_array(sample_text("DEBIAN-CVE-2099-0002.json"), "\"versions\"")
    assert not d.contains("6.1.100-1")
    assert d.contains("\"versions\": []")
    assert strip_array("{\"a\": 1}", "\"versions\"") == "{\"a\": 1}"
    # the key inside a string is not a key
    q = "{\"details\": \"the \\\"versions\\\": [x] list\", \"versions\": [\"1\"]}"
    assert (
        strip_array(q, "\"versions\"")
        == "{\"details\": \"the \\\"versions\\\": [x] list\", \"versions\": []}"
    )

def test_batches():
    """Records are read by kind and year; others are skipped."""
    assert batch_of("UBUNTU-CVE-2024-6387.json") == "UBUNTU-CVE-2024-*"
    assert batch_of("DEBIAN-CVE-2024-6387.json") == "DEBIAN-CVE-2024-*"
    assert batch_of("ALSA-2024:4312.json") == "ALSA-2024:*"
    assert batch_of("CVE-2004-2462.json") == "CVE-2004-*"
    assert batch_of("USN-6859-1.json") == ""
    assert batch_of("DSA-5724-1.json") == ""
    assert batch_of("ALBA-2024:1.json") == ""

def test_load_a_zip() throws IoError:
    """A dump zipped from the samples loads into the index's rows.

    throws IoError: a file or a socket failed.
    """
    dir = f"{getcwd()}/tmp/test-osv-{hexlify(random_bytes(6))}"
    makedirs(dir + "/in")?
    for name in list_dir("tests/data/osv")?:
        write_file(dir + "/in/" + name, read_file("tests/data/osv/" + name)?)?
    zip = dir + "/all.zip"
    var cmd = ["zip", "-q", "-j", zip]
    cmd.extend([dir + "/in/" + n for n in list_dir(dir + "/in")?])
    r = run_process(cmd)?
    assert r.status == 0
    var w = IndexWriter()
    for e in ECOS:
        w.files[e] = open(dir + "/" + index_name(e), "w")?
    var acc = OsvLoad()
    load_osv_zip(zip, ECOS, w, acc)
    w.files.clear()
    # the DSA and the ALBA are not even read
    assert acc.files == 4
    assert acc.kept == 3
    assert acc.rows["Ubuntu:24.04:LTS"] == 2
    assert acc.rows["Debian:12"] == 2
    assert acc.rows["AlmaLinux:9"] == 6
    assert len(acc.vulns) == 4
    lines = read_file(dir + "/" + index_name("Debian:12"))?.split("\n")
    assert lines[0].starts_with("Debian:12\tlinux\tCVE-2099-0002\t")
    remove_tree(dir)?

def test_kev_and_epss() throws ValueError:
    """The KEV catalog's entries, and EPSS lines.

    throws ValueError: a value the test builds is not valid.
    """
    k = parse_kev(
        "{\"vulnerabilities\": [{\"cveID\": \"CVE-2099-0001\", \"dateAdded\": \"2099-01-05\", \"knownRansomwareCampaignUse\": \"Known\", \"vulnerabilityName\": \"Sample\\tserver flaw\"}]}",
    )
    assert len(k) == 1
    assert k[0].added == "2099-01-05"
    assert k[0].name == "Sample server flaw"
    assert epss_line("CVE-2099-0001,0.91,0.99").unwrap() == ("CVE-2099-0001", "0.91", "0.99")
    assert epss_line("cve,epss,percentile").is_none()
    assert epss_line("#model_version:v2026").is_none()
