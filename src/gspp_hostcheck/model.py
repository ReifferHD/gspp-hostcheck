"""Datenmodell: Status, Zuordnung, Prüfung, Ergebnis."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Dict, List, Optional, Tuple


class Status(str, Enum):
    """Ergebnis einer Prüfung.

    Eine Prüfung, die nicht hinsehen konnte (fehlende Rechte, fehlendes
    Werkzeug), meldet NICHT_FESTSTELLBAR und niemals ERFUELLT.
    """

    PASS = "erfuellt"
    FAIL = "nicht_erfuellt"
    UNKNOWN = "nicht_feststellbar"
    NA = "nicht_anwendbar"

    @property
    def label(self) -> str:
        return {
            Status.PASS: "erfüllt",
            Status.FAIL: "nicht erfüllt",
            Status.UNKNOWN: "nicht feststellbar",
            Status.NA: "nicht anwendbar",
        }[self]


# Abdeckung: Wie viel des Anforderungssatzes entscheidet die Messung?
COVERAGE_FULL = "voll"
COVERAGE_PARTIAL = "teilweise"

# Grundlage der Zuordnung.
BASIS_WORDING = "wortlaut"  # folgt aus Anforderungssatz oder Umsetzungshinweis des BSI
BASIS_INTERPRETATION = "auslegung"  # übliche Linux-Umsetzung, Auslegung dieses Projekts


@dataclass(frozen=True)
class Mapping:
    """Verknüpft eine Prüfung mit einer Anforderung des Katalogs."""

    control: str
    coverage: str
    basis: str
    rationale: str
    not_seen: str = ""

    def __post_init__(self) -> None:
        if self.coverage not in (COVERAGE_FULL, COVERAGE_PARTIAL):
            raise ValueError(f"ungültige Abdeckung: {self.coverage}")
        if self.basis not in (BASIS_WORDING, BASIS_INTERPRETATION):
            raise ValueError(f"ungültige Grundlage: {self.basis}")


@dataclass
class CheckResult:
    status: Status
    summary: str
    evidence: List[str] = field(default_factory=list)
    remediation: str = ""


@dataclass(frozen=True)
class Check:
    id: str
    title: str
    mappings: Tuple[Mapping, ...]
    func: Callable[["object", "object"], CheckResult]
    # Negativbefund beruht auf einer Liste bekannter Produkte oder Muster.
    heuristic: bool = False
    # Namen der Konfigurationswerte, die diese Prüfung auswertet.
    params: Tuple[str, ...] = ()


@dataclass
class CheckOutcome:
    """Ergebnis einer Prüfung samt dokumentierter Ausnahme."""

    check: Check
    result: CheckResult
    accepted_reason: Optional[str] = None

    @property
    def counts_as_failure(self) -> bool:
        return self.result.status is Status.FAIL and self.accepted_reason is None


@dataclass
class RequirementOutcome:
    """Zusammengefasstes Ergebnis je Anforderung."""

    control: str
    status: Status
    coverage: str
    outcomes: List[CheckOutcome]
    accepted: bool = False


SYSTEM_CONTAINERS = ("lxc", "lxc-libvirt", "systemd-nspawn", "openvz")


@dataclass
class HostInfo:
    hostname: str = "unbekannt"
    os_name: str = "unbekannt"
    os_version: str = ""
    kernel: str = ""
    virtualization: str = ""
    is_container: bool = False
    is_root: bool = False
    root_path: str = "/"
    os_id: str = ""
    os_like: str = ""

    @property
    def is_system_container(self) -> bool:
        """Container mit eigenem Init, eigenen Diensten und eigenem Netz (z. B. LXC unter Proxmox)."""
        return self.is_container and self.virtualization in SYSTEM_CONTAINERS

    @property
    def is_app_container(self) -> bool:
        return self.is_container and not self.is_system_container


@dataclass
class Run:
    host: HostInfo
    started: str
    finished: str
    outcomes: List[CheckOutcome]
    requirements: List[RequirementOutcome]
    catalog_source: Dict[str, str]
    tool_version: str
    config_path: Optional[str] = None

    def counts(self) -> Dict[Status, int]:
        result = {status: 0 for status in Status}
        for outcome in self.outcomes:
            result[outcome.result.status] += 1
        return result
