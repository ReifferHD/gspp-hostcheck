from conftest import base_files, run
from gspp_hostcheck.checks.kernel import SECURE_BOOT_VAR
from gspp_hostcheck.model import Status

VULN = "/sys/devices/system/cpu/vulnerabilities/"
HARD = {
    "/proc/sys/kernel/kptr_restrict": "1\n",
    "/proc/sys/kernel/dmesg_restrict": "1\n",
    "/proc/sys/kernel/yama/ptrace_scope": "1\n",
    "/proc/sys/fs/protected_symlinks": "1\n",
    "/proc/sys/fs/protected_hardlinks": "1\n",
}


def test_aslr():
    cpu = "processor\t: 0\nflags\t\t: fpu vme de pse nx lm\n"
    good = base_files(**{"/proc/sys/kernel/randomize_va_space": "2\n", "/proc/cpuinfo": cpu})
    assert run("kernel-aslr", good).status is Status.PASS
    partial = base_files(**{"/proc/sys/kernel/randomize_va_space": "1\n"})
    assert run("kernel-aslr", partial).status is Status.FAIL
    no_nx = base_files(**{"/proc/sys/kernel/randomize_va_space": "2\n", "/proc/cpuinfo": "flags\t: fpu vme lm\n"})
    assert run("kernel-aslr", no_nx).status is Status.FAIL
    assert run("kernel-aslr", base_files()).status is Status.UNKNOWN


def test_aslr_from_sysctl_files_when_proc_is_missing():
    image = base_files(**{"/usr/lib/sysctl.d/10-default.conf": "kernel.randomize_va_space = 2\n", "/etc/sysctl.d/99-local.conf": "kernel.randomize_va_space=0\n"})
    result = run("kernel-aslr", image)
    assert result.status is Status.FAIL  # /etc überschreibt /usr/lib
    assert "sysctl-Dateien" in result.evidence[0]


def test_cpu_vulnerabilities():
    good = base_files(**{VULN + "meltdown": "Mitigation: PTI\n", VULN + "spectre_v2": "Mitigation: Retpolines; IBPB: conditional\n", VULN + "srbds": "Not affected\n"})
    assert run("kernel-cpu-schwachstellen", good).status is Status.PASS
    bad = base_files(**{VULN + "meltdown": "Mitigation: PTI\n", VULN + "mds": "Vulnerable: Clear CPU buffers attempted, no microcode\n"})
    result = run("kernel-cpu-schwachstellen", bad)
    assert result.status is Status.FAIL and any(line.startswith("mds:") for line in result.evidence)
    assert run("kernel-cpu-schwachstellen", base_files()).status is Status.UNKNOWN


def test_mitigations_off_fails_even_without_sysfs():
    files = base_files(**{"/proc/cmdline": "BOOT_IMAGE=/vmlinuz root=/dev/sda1 ro mitigations=off quiet\n"})
    assert run("kernel-cpu-schwachstellen", files).status is Status.FAIL


def test_hardening_switches():
    assert run("kernel-haertung", base_files(**HARD)).status is Status.PASS
    weak = dict(HARD, **{"/proc/sys/kernel/dmesg_restrict": "0\n", "/proc/sys/kernel/yama/ptrace_scope": "0\n"})
    result = run("kernel-haertung", base_files(**weak))
    assert result.status is Status.FAIL
    assert "dmesg_restrict" in result.summary and "ptrace_scope" in result.summary
    assert run("kernel-haertung", base_files()).status is Status.UNKNOWN


def test_module_signing():
    sig = "/sys/module/module/parameters/sig_enforce"
    lockdown = "/sys/kernel/security/lockdown"
    assert run("kernel-modulsignatur", base_files(**{sig: "Y\n"})).status is Status.PASS
    assert run("kernel-modulsignatur", base_files(**{sig: "N\n", lockdown: "none [integrity] confidentiality\n"})).status is Status.PASS
    assert run("kernel-modulsignatur", base_files(**{sig: "N\n", lockdown: "[none] integrity confidentiality\n"})).status is Status.FAIL
    assert run("kernel-modulsignatur", base_files(**{sig: "N\n", "/proc/sys/kernel/modules_disabled": "1\n"})).status is Status.PASS
    assert run("kernel-modulsignatur", base_files()).status is Status.UNKNOWN


def test_secure_boot():
    on = base_files(**{SECURE_BOOT_VAR: "\x06\x00\x00\x00\x01"})
    assert run("secure-boot", on).status is Status.PASS
    off = base_files(**{SECURE_BOOT_VAR: "\x06\x00\x00\x00\x00"})
    assert run("secure-boot", off).status is Status.FAIL
    bios = run("secure-boot", base_files())
    assert bios.status is Status.FAIL and "efi" in bios.evidence[0]
    efi_unreadable = base_files(**{"/sys/firmware/efi/fw_platform_size": "64\n"})
    assert run("secure-boot", efi_unreadable).status is Status.UNKNOWN
    assert run("secure-boot", efi_unreadable, commands={"mokutil --sb-state": "SecureBoot enabled\n"}).status is Status.PASS


def test_kernel_checks_not_applicable_in_container():
    files = base_files(**HARD, **{"/.dockerenv": ""})
    for check in ("kernel-aslr", "kernel-cpu-schwachstellen", "kernel-haertung", "kernel-modulsignatur", "secure-boot"):
        assert run(check, files).status is Status.NA
