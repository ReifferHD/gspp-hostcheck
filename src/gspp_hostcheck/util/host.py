"""Angaben zum geprüften System."""
from __future__ import annotations

import re
from typing import Optional

from ..model import HostInfo
from ..system import System
from .conf import parse_keyvalue

CONTAINER_MARKERS = ("/.dockerenv", "/run/.containerenv", "/run/systemd/container")


def detect_host(sys: System) -> HostInfo:
    cached = getattr(sys, "_host_info", None)
    if cached is not None:
        return cached
    info = HostInfo(root_path=getattr(sys, "root_display", sys.root_path), is_root=sys.is_root())

    hostname = (sys.read("/etc/hostname") or "").strip()
    if not hostname:
        hostname = (sys.read("/proc/sys/kernel/hostname") or "").strip()
    info.hostname = hostname or "unbekannt"

    os_release = sys.read("/etc/os-release") or sys.read("/usr/lib/os-release") or ""
    fields = parse_keyvalue(os_release)
    info.os_name = fields.get("NAME", "unbekannt")
    info.os_version = fields.get("VERSION_ID", fields.get("VERSION", ""))
    info.os_id = fields.get("ID", "")
    info.os_like = fields.get("ID_LIKE", "")

    info.kernel = (sys.read("/proc/sys/kernel/osrelease") or "").strip()

    container = _container_kind(sys)
    info.is_container = container is not None
    info.virtualization = container or _vm_kind(sys) or ""
    try:
        sys._host_info = info  # type: ignore[attr-defined]
    except AttributeError:
        pass
    return info


def _container_kind(sys: System) -> Optional[str]:
    marker = (sys.read("/run/systemd/container") or "").strip()
    if marker:
        return marker
    if sys.exists("/.dockerenv"):
        return "docker"
    if sys.exists("/run/.containerenv"):
        return "podman"
    environ = sys.read("/proc/1/environ") or ""
    match = re.search(r"(?:^|\x00)container=([^\x00]+)", environ)
    if match:
        return match.group(1)
    cgroup = sys.read("/proc/1/cgroup") or ""
    if re.search(r"/(docker|lxc|kubepods|containerd)[/-]", cgroup):
        return "container"
    if sys.commands_enabled:
        res = sys.run(["systemd-detect-virt", "--container"])
        if res is not None and res.rc == 0 and res.stdout.strip() not in ("", "none"):
            return res.stdout.strip()
    return None


def _vm_kind(sys: System) -> Optional[str]:
    if sys.commands_enabled:
        res = sys.run(["systemd-detect-virt", "--vm"])
        if res is not None and res.rc == 0 and res.stdout.strip() not in ("", "none"):
            return res.stdout.strip()
    vendor = (sys.read("/sys/class/dmi/id/sys_vendor") or "").strip()
    product = (sys.read("/sys/class/dmi/id/product_name") or "").strip()
    text = f"{vendor} {product}".lower()
    for needle, name in (
        ("qemu", "kvm"),
        ("kvm", "kvm"),
        ("vmware", "vmware"),
        ("virtualbox", "oracle"),
        ("microsoft corporation virtual", "microsoft"),
        ("xen", "xen"),
        ("amazon ec2", "amazon"),
        ("google compute", "google"),
    ):
        if needle in text:
            return name
    return None


def package_manager(sys: System) -> Optional[str]:
    if sys.exists("/usr/bin/apt-get") or sys.exists("/var/lib/dpkg/status"):
        return "apt"
    if sys.exists("/usr/bin/dnf5") or sys.exists("/usr/bin/dnf") or sys.exists("/usr/bin/yum"):
        return "dnf"
    if sys.exists("/usr/bin/zypper"):
        return "zypper"
    if sys.exists("/usr/bin/pacman"):
        return "pacman"
    if sys.exists("/sbin/apk"):
        return "apk"
    return None
