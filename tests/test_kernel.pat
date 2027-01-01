"""Tests of the kernel probe's parsers: installed kernels and pending
reboots on the three distributions, /proc/modules, modprobe.d."""

from vigipat.probe.kernel import (
    installed_kernels,
    pending_reboot,
    parse_proc_modules,
    parse_modprobe_conf,
    ubuntu_upload,
    debian_build,
    ubuntu_package_upload,
)
from vigipat.probe.packages import parse_dpkg, parse_rpm
from vigipat.matcher import is_kernel_source

def data(name: str) -> str:
    """A sample file of tests/data.

    name: its path under tests/data.
    returns: its text.
    """
    return read_file("tests/data/" + name).unwrap()

def test_ubuntu_kernels():
    """Two images installed, the meta package and the removed one left
    out; the older one runs, so a reboot is pending."""
    ks = installed_kernels(parse_dpkg(data("ubuntu2404/dpkg-query.txt")))
    assert len(ks) == 2
    assert ks[0].release == "6.8.0-45-generic" and ks[1].release == "6.8.0-51-generic"
    assert ks[1].version == "6.8.0-51.52"
    why = pending_reboot(
        "6.8.0-45-generic",
        "#45-Ubuntu SMP PREEMPT_DYNAMIC Fri Aug 30 12:02:04 UTC 2024",
        ks,
        false,
        [],
    )
    assert (
        len(why) == 1
        and why[0] == "kernel 6.8.0-51-generic is installed, 6.8.0-45-generic runs"
    ), why[0]
    assert (
        len(pending_reboot("6.8.0-51-generic", "#52-Ubuntu SMP PREEMPT_DYNAMIC Thu Dec  5 13:09:44 UTC 2024", ks, false, []))
        == 0
    )

def test_ubuntu_upload():
    """The upload in `uname -v` against the package's."""
    assert ubuntu_upload("#52-Ubuntu SMP PREEMPT_DYNAMIC Thu Dec  5 13:09:44 UTC 2024") == "52"
    assert ubuntu_upload("#45~22.04.1-Ubuntu SMP") == "45~22.04.1"
    assert ubuntu_package_upload("6.8.0-45.45~22.04.1") == "45~22.04.1"
    ks = installed_kernels(parse_dpkg(data("ubuntu2404/dpkg-query.txt")))
    why = pending_reboot("6.8.0-51-generic", "#51-Ubuntu SMP", ks, false, [])
    assert len(why) == 1 and why[0].contains("upload 52 is installed, upload 51 runs")

def test_reboot_required_file():
    """/var/run/reboot-required is a reason of its own."""
    why = pending_reboot(
        "6.8.0-51-generic",
        "",
        [],
        true,
        ["linux-image-6.8.0-51-generic", "libc6"],
    )
    assert why == ["/var/run/reboot-required, for linux-image-6.8.0-51-generic, libc6"]

def test_debian_build():
    """Debian rebuilds a kernel under the same release: the build in
    `uname -v` tells whether the installed one runs."""
    ks = installed_kernels(parse_dpkg(data("debian12/dpkg-query.txt")))
    assert len(ks) == 2 and ks[1].release == "6.1.0-28-amd64"
    assert debian_build("#1 SMP PREEMPT_DYNAMIC Debian 6.1.119-1 (2024-11-22)") == "6.1.119-1"
    assert (
        len(pending_reboot("6.1.0-28-amd64", "#1 SMP PREEMPT_DYNAMIC Debian 6.1.119-1 (2024-11-22)", ks, false, []))
        == 0
    )
    why = pending_reboot(
        "6.1.0-28-amd64",
        "#1 SMP PREEMPT_DYNAMIC Debian 6.1.115-1 (2024-11-01)",
        ks,
        false,
        [],
    )
    assert (
        why
        == ["kernel 6.1.0-28-amd64 build 6.1.119-1 is installed, build 6.1.115-1 runs"]
    ), why[0]

def test_alma_kernels():
    """rpm's kernel and kernel-core give one release each."""
    ks = installed_kernels(parse_rpm(data("alma9/rpm-qa.txt")))
    assert len(ks) == 2
    assert ks[0].release == "5.14.0-427.13.1.el9_4.x86_64"
    assert ks[1].release == "5.14.0-503.14.1.el9_5.x86_64"
    why = pending_reboot(
        "5.14.0-427.13.1.el9_4.x86_64",
        "#1 SMP PREEMPT_DYNAMIC Wed Apr 24 10:05:06 EDT 2024",
        ks,
        false,
        [],
    )
    assert len(why) == 1
    gone = pending_reboot("5.14.0-362.8.1.el9_3.x86_64", "", ks, false, [])
    assert (
        len(gone) == 2
        and gone[1] == "the running kernel 5.14.0-362.8.1.el9_3.x86_64 is no longer installed"
    )

def test_proc_modules():
    """The module names, sorted."""
    ms = parse_proc_modules(data("proc-modules.txt"))
    assert ms == ["af_alg", "algif_aead", "nf_tables", "nft_chain_nat", "overlay", "tls"]

def test_modprobe_blacklist():
    """Ubuntu's blacklist.conf: four blacklists."""
    rs = parse_modprobe_conf(data("ubuntu2404/blacklist.conf"), "/etc/modprobe.d/blacklist.conf")
    assert len(rs) == 4
    assert (
        rs[0].module == "evbug"
        and rs[0].how == "blacklist"
        and rs[0].file == "/etc/modprobe.d/blacklist.conf"
    )

def test_modprobe_install():
    """`install m /bin/false` and the like block a module; a line
    continued with a backslash reads as one."""
    rs = parse_modprobe_conf(data("ubuntu2404/mitigations.conf"), "m.conf")
    assert len(rs) == 5, f"{len(rs)}"
    assert rs[0].module == "algif_aead" and rs[0].how == "install" and rs[0].command == "/bin/false"
    assert rs[2].module == "rxrpc" and rs[2].command == "/usr/bin/false --quiet"
    assert rs[3].module == "dccp" and rs[3].how == "blacklist"
    assert rs[4].module == "sctp"

def test_modprobe_install_that_loads():
    """An install command that loads the module does not block it."""
    assert len(parse_modprobe_conf(data("alma9/firewalld-sysctls.conf"), "f.conf")) == 0

def test_cloud_kernel_lines():
    """The cloud kernels' sources are the kernel's: their old headers and
    modules are not matched as a package."""
    assert is_kernel_source("linux-aws-7.0")
    assert is_kernel_source("linux-aws")
    assert is_kernel_source("linux-azure-6.8")
    assert is_kernel_source("linux-gcp")
    assert not is_kernel_source("linux-firmware")
    assert not is_kernel_source("linux-base")
    assert not is_kernel_source("linux-atm")
