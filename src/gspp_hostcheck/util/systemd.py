"""Zustand von systemd-Units ermitteln, mit und ohne laufendes systemd."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, List, Optional, Tuple

from ..system import System

UNIT_DIRS = ("/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system", "/run/systemd/system")
ENABLED_STATES = {"enabled", "enabled-runtime", "alias", "generated"}


@dataclass(frozen=True)
class UnitState:
    unit: str
    installed: bool
    enabled: Optional[bool]  # None: nicht feststellbar
    active: Optional[bool]  # None: nicht feststellbar (kein laufendes systemd)

    @property
    def on(self) -> Optional[bool]:
        """Läuft die Unit oder ist sie zum Start vorgesehen?

        Bevorzugt den Laufzeitzustand; ohne laufendes systemd zählt „enabled“.
        """
        if self.active is not None:
            return self.active
        return self.enabled


def systemd_running(sys: System) -> bool:
    return sys.commands_enabled and sys.exists("/run/systemd/system") and sys.has_command("systemctl")


def _full(unit: str) -> str:
    return unit if "." in unit else unit + ".service"


def unit_state(sys: System, unit: str) -> UnitState:
    unit = _full(unit)
    installed = any(sys.exists(f"{d}/{unit}") for d in UNIT_DIRS)
    enabled: Optional[bool] = None
    active: Optional[bool] = None

    if systemd_running(sys):
        res = sys.run(["systemctl", "is-active", unit])
        if res is not None:
            active = res.stdout.strip() == "active"
        res = sys.run(["systemctl", "is-enabled", unit])
        if res is not None:
            state = res.stdout.strip().splitlines()[0] if res.stdout.strip() else ""
            if state in ENABLED_STATES:
                enabled = True
            elif state in {"disabled", "masked", "masked-runtime", "not-found", ""}:
                enabled = False
            if state and state != "not-found":
                installed = True
    if enabled is None:
        enabled = _enabled_from_files(sys, unit)
    return UnitState(unit=unit, installed=installed, enabled=enabled, active=active)


def _enabled_from_files(sys: System, unit: str) -> Optional[bool]:
    if not any(sys.exists(d) for d in UNIT_DIRS[:3]):
        return None
    # Maskiert: Verweis auf /dev/null (im Abbild als leere Datei oder Link sichtbar).
    for directory in UNIT_DIRS[:3]:
        if sys.glob(f"{directory}/*.wants/{unit}") or sys.glob(f"{directory}/*.requires/{unit}"):
            return True
    return False


def any_unit_on(sys: System, units: Iterable[str]) -> Tuple[Optional[bool], List[str]]:
    """(Ergebnis, Namen der eingeschalteten Units).

    True: mindestens eine Unit läuft bzw. ist aktiviert.
    False: alle bekannten Units sind aus.
    None: Zustand nicht feststellbar.
    """
    found: List[str] = []
    unknown = False
    for unit in units:
        state = unit_state(sys, unit)
        if state.on is True:
            found.append(state.unit)
        elif state.on is None:
            unknown = True
    if found:
        return True, found
    return (None if unknown else False), found
