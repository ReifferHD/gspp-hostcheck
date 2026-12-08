"""Lesen von /proc/sys auf dem laufenden System (Regressionstest)."""
import os

import pytest

from gspp_hostcheck.system import HostSystem


@pytest.mark.skipif(not os.path.exists("/proc/sys/kernel/osrelease"), reason="kein Linux-/proc")
def test_proc_sys_lesbar():
    # Ein einzelner read() mit 4 MiB scheitert hier mit ENOMEM; das darf nicht zu None führen.
    system = HostSystem("/")
    assert system.read("/proc/sys/kernel/osrelease")
    assert system.read_bytes("/proc/sys/kernel/osrelease")
