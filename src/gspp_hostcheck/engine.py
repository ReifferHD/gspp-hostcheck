"""Führt Prüfungen aus und fasst Ergebnisse je Anforderung zusammen."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional

from . import __version__
from .catalog import Catalog, sort_key
from .config import Config, ConfigError
from .model import (
    COVERAGE_FULL,
    COVERAGE_PARTIAL,
    Check,
    CheckOutcome,
    CheckResult,
    RequirementOutcome,
    Run,
    Status,
)
from .registry import all_checks
from .system import System
from .util.host import detect_host


def select_checks(checks: List[Check], only: Iterable[str], skip: Iterable[str]) -> List[Check]:
    known = {c.id for c in checks}
    only, skip = list(only), list(skip)
    for name in [*only, *skip]:
        if name not in known:
            raise ConfigError(f"unbekannte Prüfung: {name} (siehe „gspp-hostcheck list“)")
    selected = [c for c in checks if (not only or c.id in only) and c.id not in skip]
    return selected


def _timestamp(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).replace(microsecond=0).isoformat()


def run_checks(
    sys: System,
    config: Config,
    catalog: Catalog,
    only: Iterable[str] = (),
    skip: Iterable[str] = (),
    checks: Optional[List[Check]] = None,
) -> Run:
    available = checks if checks is not None else all_checks()
    known = {c.id for c in available}
    for check_id in config.accept:
        if check_id not in known:
            raise ConfigError(f"Ausnahme für unbekannte Prüfung: {check_id} (siehe „gspp-hostcheck list“)")
    selected = select_checks(available, [*config.only, *only], [*config.skip, *skip])

    started = sys.now()
    host = detect_host(sys)
    outcomes: List[CheckOutcome] = []
    for check in selected:
        try:
            result = check.func(sys, config)
            if not isinstance(result, CheckResult):
                raise TypeError("Prüfung lieferte kein CheckResult")
        except ConfigError:
            raise
        except Exception as exc:  # Eine fehlerhafte Prüfung darf den Lauf nicht abbrechen.
            result = CheckResult(
                Status.UNKNOWN,
                f"Interner Fehler in der Prüfung: {type(exc).__name__}: {exc}",
                [],
                "Bitte als Fehler melden und die Ausgabe mit --format json beilegen.",
            )
        reason = config.accept.get(check.id)
        if reason is not None and result.status not in (Status.FAIL, Status.UNKNOWN):
            reason = None  # Ausnahme greift nur, wo es etwas zu akzeptieren gibt.
        outcomes.append(CheckOutcome(check=check, result=result, accepted_reason=reason))
    finished = sys.now()

    return Run(
        host=host,
        started=_timestamp(started),
        finished=_timestamp(max(finished, started)),
        outcomes=outcomes,
        requirements=summarize_requirements(outcomes),
        catalog_source=dict(catalog.source),
        tool_version=__version__,
        config_path=config.path,
    )


def summarize_requirements(outcomes: List[CheckOutcome]) -> List[RequirementOutcome]:
    by_control: Dict[str, List[CheckOutcome]] = {}
    for outcome in outcomes:
        for mapping in outcome.check.mappings:
            by_control.setdefault(mapping.control, []).append(outcome)

    result: List[RequirementOutcome] = []
    for control in sorted(by_control, key=sort_key):
        related = by_control[control]
        # Der Status ist immer das Messergebnis. Eine dokumentierte Ausnahme ändert
        # nicht, was gemessen wurde, sondern nur, ob es als offene Abweichung zählt.
        statuses = [o.result.status for o in related]
        if Status.FAIL in statuses:
            status = Status.FAIL
        elif Status.UNKNOWN in statuses:
            status = Status.UNKNOWN
        elif Status.PASS in statuses:
            status = Status.PASS
        else:
            status = Status.NA
        decisive = [o for o in related if o.result.status is status]
        accepted = status in (Status.FAIL, Status.UNKNOWN) and all(o.accepted_reason is not None for o in decisive)
        coverages = {
            m.coverage
            for o in related
            for m in o.check.mappings
            if m.control == control and o.result.status in (Status.PASS, Status.FAIL)
        }
        coverage = COVERAGE_FULL if coverages == {COVERAGE_FULL} else COVERAGE_PARTIAL
        result.append(
            RequirementOutcome(
                control=control,
                status=status,
                coverage=coverage,
                outcomes=related,
                accepted=accepted,
            )
        )
    return result


def exit_code(run: Run) -> int:
    return 1 if any(o.counts_as_failure for o in run.outcomes) else 0
