"""Gemeinsame Helfer: Prüfungen gegen ein System im Speicher laufen lassen."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import pytest  # noqa: E402

from gspp_hostcheck.config import Config  # noqa: E402
from gspp_hostcheck.model import Status  # noqa: E402
from gspp_hostcheck.registry import all_checks  # noqa: E402
from gspp_hostcheck.system import FakeSystem  # noqa: E402

CHECKS = {c.id: c for c in all_checks()}

OS_RELEASE = 'NAME="Debian GNU/Linux"\nVERSION_ID="12"\nID=debian\n'


def base_files(**extra):
    files = {
        "/etc/os-release": OS_RELEASE,
        "/etc/hostname": "srv1\n",
        "/proc/sys/kernel/osrelease": "6.1.0-28-amd64\n",
        "/usr/lib/systemd/system/dummy.service": "",
    }
    files.update(extra)
    return files


def enable(files, *units):
    """Markiert Units als installiert und (laut Unit-Dateien) aktiviert."""
    for unit in units:
        files[f"/usr/lib/systemd/system/{unit}"] = "[Unit]\n"
        target = "timers.target" if unit.endswith(".timer") else "multi-user.target"
        files[f"/etc/systemd/system/{target}.wants/{unit}"] = ""
    return files


def install(files, *units):
    for unit in units:
        files[f"/usr/lib/systemd/system/{unit}"] = "[Unit]\n"
    return files


def run(check_id, files=None, commands=None, params=None, root=True, **kwargs):
    system = FakeSystem(files=files if files is not None else base_files(), commands=commands, root=root, **kwargs)
    config = Config(params=dict(params or {}))
    return CHECKS[check_id].func(system, config)


@pytest.fixture
def status():
    return Status
