import json

from conftest import base_files, enable, run
from gspp_hostcheck.checks.basisdienste import _resolved_address
from gspp_hostcheck.model import Status

LSBLK = "lsblk --json -o NAME,TYPE,FSTYPE,MOUNTPOINT,RM,HOTPLUG"


def lsblk(devices):
    return {LSBLK: json.dumps({"blockdevices": devices})}


def disk(children, rm=False, hotplug=False, name="sda"):
    return {"name": name, "type": "disk", "fstype": None, "mountpoint": None, "rm": rm, "hotplug": hotplug, "children": children}


EFI = {"name": "sda1", "type": "part", "fstype": "vfat", "mountpoint": "/boot/efi", "rm": False, "hotplug": False}
BOOT = {"name": "sda2", "type": "part", "fstype": "ext4", "mountpoint": "/boot", "rm": False, "hotplug": False}
LUKS_LVM = {
    "name": "sda3", "type": "part", "fstype": "crypto_LUKS", "mountpoint": None,
    "children": [{
        "name": "sda3_crypt", "type": "crypt", "fstype": "LVM2_member", "mountpoint": None,
        "children": [
            {"name": "vg-root", "type": "lvm", "fstype": "ext4", "mountpoint": "/"},
            {"name": "vg-swap", "type": "lvm", "fstype": "swap", "mountpoint": "[SWAP]"},
        ],
    }],
}
PLAIN_ROOT = {"name": "sda3", "type": "part", "fstype": "ext4", "mountpoint": "/"}
PLAIN_SWAP = {"name": "sda4", "type": "part", "fstype": "swap", "mountpoint": "[SWAP]"}


def test_luks_with_lvm_passes_and_boot_is_tolerated():
    result = run("speicher-verschluesselung", base_files(), commands=lsblk([disk([EFI, BOOT, LUKS_LVM])]))
    assert result.status is Status.PASS
    assert any("Startpartition" in line for line in result.evidence)


def test_plain_root_fails():
    result = run("speicher-verschluesselung", base_files(), commands=lsblk([disk([EFI, PLAIN_ROOT])]))
    assert result.status is Status.FAIL and "sda3 (/)" in "\n".join(result.evidence)


def test_plain_swap_next_to_encrypted_root_fails():
    result = run("speicher-verschluesselung", base_files(), commands=lsblk([disk([EFI, LUKS_LVM, PLAIN_SWAP])]))
    assert result.status is Status.FAIL and "Auslagerungsspeicher" in "\n".join(result.evidence)


def test_removable_media_and_loop_devices_are_ignored():
    usb = disk([{"name": "sdb1", "type": "part", "fstype": "vfat", "mountpoint": "/media/usb"}], rm=True, name="sdb")
    loop = {"name": "loop0", "type": "loop", "fstype": "squashfs", "mountpoint": "/snap/core/1"}
    assert run("speicher-verschluesselung", base_files(), commands=lsblk([disk([EFI, LUKS_LVM]), usb, loop])).status is Status.PASS


def test_newer_lsblk_mountpoints_list_is_understood():
    root = {"name": "sda3", "type": "part", "fstype": "btrfs", "mountpoints": ["/", "/home"]}
    assert run("speicher-verschluesselung", base_files(), commands=lsblk([disk([root])])).status is Status.FAIL


def test_storage_unknown_cases():
    assert run("speicher-verschluesselung", base_files()).status is Status.UNKNOWN  # kein lsblk
    assert run("speicher-verschluesselung", base_files(), commands={LSBLK: "kein json"}).status is Status.UNKNOWN
    zfs = disk([{"name": "sda1", "type": "part", "fstype": "zfs_member", "mountpoint": "/"}])
    assert run("speicher-verschluesselung", base_files(), commands=lsblk([zfs])).status is Status.UNKNOWN
    assert run("speicher-verschluesselung", base_files(**{"/.dockerenv": ""})).status is Status.NA


# --- Zeitquellen -----------------------------------------------------------

def chrony(conf="pool ntp.example.org iburst\nserver 10.0.0.1\n# server kommentiert.example\n"):
    return enable(base_files(**{"/etc/chrony/chrony.conf": conf}), "chrony.service")


def test_time_no_service_fails():
    assert run("zeitquellen", base_files()).status is Status.FAIL


def test_time_without_allowlist_is_unknown():
    result = run("zeitquellen", chrony())
    assert result.status is Status.UNKNOWN
    assert "ntp.example.org, 10.0.0.1" in "\n".join(result.evidence)


def test_time_with_allowlist():
    params = {"erlaubte_zeitquellen": "ntp.example.org, 10.0.0.1"}
    assert run("zeitquellen", chrony(), params=params).status is Status.PASS
    result = run("zeitquellen", chrony(), params={"erlaubte_zeitquellen": "10.0.0.1"})
    assert result.status is Status.FAIL and "ntp.example.org" in result.summary


def test_timesyncd_without_explicit_servers_fails_against_allowlist():
    files = enable(base_files(), "systemd-timesyncd.service")
    assert run("zeitquellen", files, params={"erlaubte_zeitquellen": "10.0.0.1"}).status is Status.FAIL
    explicit = enable(base_files(**{"/etc/systemd/timesyncd.conf": "[Time]\nNTP=10.0.0.1\n"}), "systemd-timesyncd.service")
    assert run("zeitquellen", explicit, params={"erlaubte_zeitquellen": "10.0.0.1"}).status is Status.PASS


def test_timesyncd_dropin_overrides_main_file():
    files = enable(
        base_files(**{"/etc/systemd/timesyncd.conf": "[Time]\nNTP=pool.ntp.org\n", "/etc/systemd/timesyncd.conf.d/10-intern.conf": "[Time]\nNTP=10.0.0.1\n"}),
        "systemd-timesyncd.service",
    )
    assert run("zeitquellen", files, params={"erlaubte_zeitquellen": "10.0.0.1"}).status is Status.PASS


def test_time_container():
    assert run("zeitquellen", base_files(**{"/.dockerenv": ""})).status is Status.NA


# --- DNS -------------------------------------------------------------------

def test_resolved_address_forms():
    assert _resolved_address("9.9.9.9#dns.quad9.net") == "9.9.9.9"
    assert _resolved_address("1.1.1.1:853") == "1.1.1.1"
    assert _resolved_address("[2620:fe::fe]:853#dns.quad9.net") == "2620:fe::fe"
    assert _resolved_address("2620:fe::fe") == "2620:fe::fe"
    assert _resolved_address("fe80::1%eth0") == "fe80::1"


def test_dns_plain_resolv_conf():
    files = base_files(**{"/etc/resolv.conf": "search example.org\nnameserver 10.0.0.53\nnameserver 8.8.8.8\n"})
    assert run("dns-server", files).status is Status.UNKNOWN
    assert run("dns-server", files, params={"erlaubte_dns_server": "10.0.0.53, 8.8.8.8"}).status is Status.PASS
    result = run("dns-server", files, params={"erlaubte_dns_server": "10.0.0.53"})
    assert result.status is Status.FAIL and "8.8.8.8" in result.summary
    assert run("dns-verschluesselung", files).status is Status.FAIL


def test_dns_none_configured():
    assert run("dns-server", base_files()).status is Status.NA
    assert run("dns-verschluesselung", base_files()).status is Status.NA


def resolved(conf="", upstream="nameserver 192.168.1.1\n"):
    files = base_files(**{"/etc/resolv.conf": "nameserver 127.0.0.53\noptions edns0 trust-ad\n", "/run/systemd/resolve/resolv.conf": upstream})
    if conf:
        files["/etc/systemd/resolved.conf"] = conf
    return enable(files, "systemd-resolved.service")


def test_dns_resolved_upstream_is_evaluated_not_the_stub():
    result = run("dns-server", resolved(), params={"erlaubte_dns_server": "10.0.0.53"})
    assert result.status is Status.FAIL and "192.168.1.1" in result.summary
    assert run("dns-server", resolved(), params={"erlaubte_dns_server": "192.168.1.1"}).status is Status.PASS


def test_dns_over_tls_modes():
    assert run("dns-verschluesselung", resolved()).status is Status.FAIL
    assert run("dns-verschluesselung", resolved("[Resolve]\nDNS=9.9.9.9#dns.quad9.net\nDNSOverTLS=yes\n")).status is Status.PASS
    opportunistic = run("dns-verschluesselung", resolved("[Resolve]\nDNSOverTLS=opportunistic\n"))
    assert opportunistic.status is Status.FAIL and "opportunistisch" in opportunistic.summary


def test_dns_local_encrypting_resolver():
    files = enable(base_files(**{"/etc/resolv.conf": "nameserver 127.0.0.1\n"}), "stubby.service")
    assert run("dns-verschluesselung", files).status is Status.PASS
    unbound = enable(
        base_files(**{"/etc/resolv.conf": "nameserver ::1\n", "/etc/unbound/unbound.conf.d/dot.conf": "forward-zone:\n  name: \".\"\n  forward-tls-upstream: yes\n"}),
        "unbound.service",
    )
    assert run("dns-verschluesselung", unbound).status is Status.PASS
    unknown_local = base_files(**{"/etc/resolv.conf": "nameserver 127.0.0.1\n"})
    assert run("dns-verschluesselung", unknown_local).status is Status.UNKNOWN
    assert run("dns-server", unknown_local, params={"erlaubte_dns_server": "10.0.0.53"}).status is Status.UNKNOWN
