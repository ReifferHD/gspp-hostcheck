"""Ergebnis als JUnit-XML für CI-Systeme (GitHub Actions, GitLab, Jenkins).

Jede Prüfung ist ein Testfall. Abbildung der Status:

- erfüllt → bestanden
- nicht erfüllt → <failure>
- nicht feststellbar, nicht anwendbar → <skipped> mit Grund
- nicht erfüllt mit dokumentierter Ausnahme → bestanden, Ausnahme in <system-out>

„Nicht feststellbar“ ist bewusst kein Fehler: Die Prüfung konnte nicht hinsehen,
ein Urteil gibt es nicht. Wer das in der Pipeline sehen will, liest die Zahl der
übersprungenen Fälle.
"""
from __future__ import annotations

from typing import List
from xml.sax.saxutils import escape, quoteattr

from ..catalog import Catalog
from ..model import CheckOutcome, Run, Status
from .common import DISCLAIMER, sorted_outcomes


def _duration_free_attrs(run: Run) -> str:
    return f"timestamp={quoteattr(run.started)} hostname={quoteattr(run.host.hostname)}"


def _details(outcome: CheckOutcome) -> str:
    result = outcome.result
    lines: List[str] = [result.summary]
    if result.evidence:
        lines.append("Belege:")
        lines += [f"  - {item}" for item in result.evidence]
    if result.remediation and result.status is not Status.PASS:
        lines.append(f"Abhilfe: {result.remediation}")
    controls = ", ".join(m.control for m in outcome.check.mappings)
    lines.append(f"Anforderungen: {controls}")
    return "\n".join(lines)


def _case(outcome: CheckOutcome) -> str:
    check = outcome.check
    result = outcome.result
    controls = " ".join(m.control for m in check.mappings)
    head = (
        f"<testcase classname={quoteattr('gspp-hostcheck.' + check.id)} "
        f"name={quoteattr(check.title)}>"
    )
    body: List[str] = [
        "<properties>"
        f"<property name=\"check\" value={quoteattr(check.id)}/>"
        f"<property name=\"anforderungen\" value={quoteattr(controls)}/>"
        f"<property name=\"status\" value={quoteattr(result.status.value)}/>"
        "</properties>"
    ]
    details = escape(_details(outcome))
    if outcome.accepted_reason is not None:
        body.append(
            f"<system-out>{escape('Dokumentierte Ausnahme: ' + str(outcome.accepted_reason))}\n{details}</system-out>"
        )
    elif result.status is Status.FAIL:
        body.append(f"<failure message={quoteattr(result.summary)} type=\"nicht_erfuellt\">{details}</failure>")
    elif result.status in (Status.UNKNOWN, Status.NA):
        body.append(f"<skipped message={quoteattr(result.status.label + ': ' + result.summary)}/>")
        body.append(f"<system-out>{details}</system-out>")
    else:
        body.append(f"<system-out>{details}</system-out>")
    return head + "".join(body) + "</testcase>"


def render(run: Run, catalog: Catalog, **_: object) -> str:
    outcomes = sorted_outcomes(run)
    failures = sum(1 for o in outcomes if o.counts_as_failure)
    skipped = sum(
        1
        for o in outcomes
        if o.accepted_reason is None and o.result.status in (Status.UNKNOWN, Status.NA)
    )
    suite_name = f"gspp-hostcheck {run.host.hostname}"
    out: List[str] = ['<?xml version="1.0" encoding="UTF-8"?>']
    out.append(
        f"<testsuites name={quoteattr(suite_name)} tests=\"{len(outcomes)}\" "
        f"failures=\"{failures}\" errors=\"0\" skipped=\"{skipped}\">"
    )
    out.append(
        f"<testsuite name={quoteattr(suite_name)} tests=\"{len(outcomes)}\" failures=\"{failures}\" "
        f"errors=\"0\" skipped=\"{skipped}\" {_duration_free_attrs(run)}>"
    )
    out.append(
        "<properties>"
        f"<property name=\"werkzeug\" value={quoteattr('gspp-hostcheck ' + run.tool_version)}/>"
        f"<property name=\"katalog-commit\" value={quoteattr(str(run.catalog_source.get('commit', ''))[:12])}/>"
        f"<property name=\"hinweis\" value={quoteattr(DISCLAIMER)}/>"
        "</properties>"
    )
    out += [_case(o) for o in outcomes]
    out.append("</testsuite>")
    out.append("</testsuites>")
    return "\n".join(out) + "\n"
