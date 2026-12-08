"""Prüfungen. Jede Prüfung liest nur und meldet genau einen Status.

Regeln für neue Prüfungen:

1. Nur lesen. Keine Kommandos, die den Zustand des Systems ändern.
2. Wer nicht hinsehen konnte, meldet ``unknown`` und nie ``passed``.
3. Jede Zuordnung nennt die Anforderung, die Abdeckung, die Grundlage und
   das, was die Messung nicht sieht.
4. Belege nennen die Quelle (Datei oder Kommando) und den gelesenen Wert.
"""
from __future__ import annotations

from typing import Iterable, List, Optional

from ..model import (
    BASIS_INTERPRETATION,
    BASIS_WORDING,
    COVERAGE_FULL,
    COVERAGE_PARTIAL,
    CheckResult,
    Mapping,
    Status,
)

FULL = COVERAGE_FULL
PARTIAL = COVERAGE_PARTIAL
WORDING = BASIS_WORDING
INTERPRETATION = BASIS_INTERPRETATION

NEEDS_ROOT = "Mit Root-Rechten erneut ausführen."


def passed(summary: str, evidence: Optional[Iterable[str]] = None) -> CheckResult:
    return CheckResult(Status.PASS, summary, list(evidence or []))


def failed(summary: str, evidence: Optional[Iterable[str]] = None, remediation: str = "") -> CheckResult:
    return CheckResult(Status.FAIL, summary, list(evidence or []), remediation)


def unknown(summary: str, evidence: Optional[Iterable[str]] = None, remediation: str = "") -> CheckResult:
    return CheckResult(Status.UNKNOWN, summary, list(evidence or []), remediation)


def not_applicable(summary: str, evidence: Optional[Iterable[str]] = None) -> CheckResult:
    return CheckResult(Status.NA, summary, list(evidence or []))


def plural(count: int, singular: str, plural_form: str) -> str:
    return f"{count} {singular if count == 1 else plural_form}"


__all__ = [
    "FULL",
    "PARTIAL",
    "WORDING",
    "INTERPRETATION",
    "NEEDS_ROOT",
    "Mapping",
    "passed",
    "failed",
    "unknown",
    "not_applicable",
    "plural",
    "List",
]
