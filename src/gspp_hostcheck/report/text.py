"""Ausgabe für das Terminal."""
from __future__ import annotations

import textwrap
from typing import List

from ..catalog import Catalog
from ..model import Run, Status
from .common import (
    DISCLAIMER,
    SYMBOL,
    catalog_line,
    check_counts,
    host_line,
    mapping_refs,
    REQUIREMENT_NOTE,
    requirement_counts,
    requirement_summary_line,
    run_notes,
    sorted_outcomes,
    status_label,
    summary_line,
)

COLORS = {Status.PASS: "32", Status.FAIL: "31", Status.UNKNOWN: "33", Status.NA: "90"}
WIDTH = 100


def _paint(text: str, code: str, color: bool) -> str:
    return f"\033[{code}m{text}\033[0m" if color else text


def _wrap(text: str, indent: str) -> List[str]:
    return textwrap.wrap(
        text, width=WIDTH, initial_indent=indent, subsequent_indent=indent,
        break_on_hyphens=False, break_long_words=False,
    ) or [indent]


def render(run: Run, catalog: Catalog, color: bool = False, verbose: bool = False, **_: object) -> str:
    lines: List[str] = []
    lines.append(f"gspp-hostcheck {run.tool_version} · {host_line(run)}")
    lines.append(f"Geprüft: {run.finished} · Katalog: {catalog_line(run, catalog)}")
    for note in run_notes(run):
        lines += _wrap("Hinweis: " + note, "")
    lines.append("")

    for outcome in sorted_outcomes(run):
        status = outcome.result.status
        accepted = outcome.accepted_reason is not None
        symbol = "A" if accepted else SYMBOL[status]
        code = "36" if accepted else COLORS[status]
        head = f"{symbol} {status_label(outcome):<20} {outcome.check.id}"
        if not verbose and not accepted and status in (Status.PASS, Status.NA):
            # Kurzform: Was keine Aufmerksamkeit braucht, bekommt eine Zeile.
            lines.append(_paint(head, code, color) + " · " + outcome.result.summary)
            continue
        if lines[-1] != "":
            lines.append("")
        lines.append(_paint(head, code, color))
        lines += _wrap(outcome.result.summary, "    ")
        refs = ", ".join(
            f"{control} ({modal}, {coverage})" for control, modal, coverage, _ in mapping_refs(outcome, catalog)
        )
        lines += _wrap("Anforderung: " + refs, "    ")
        if accepted:
            lines += _wrap("Ausnahme: " + str(outcome.accepted_reason), "    ")
        if outcome.check.heuristic and status is Status.FAIL:
            lines += _wrap(
                "Art: Indiz. Gesucht wurde nach bekannten Produkten; ein anderes Produkt lässt sich als "
                "Ausnahme mit Begründung eintragen.",
                "    ",
            )
        show_details = verbose or status in (Status.FAIL, Status.UNKNOWN)
        if show_details:
            for item in outcome.result.evidence:
                lines += _wrap("Beleg: " + item, "    ")
            if outcome.result.remediation and status is not Status.PASS:
                lines += _wrap("Abhilfe: " + outcome.result.remediation, "    ")
        lines.append("")

    if lines[-1] != "":
        lines.append("")
    if not verbose:
        lines.append("Mit -v erscheinen Belege und Zuordnung auch für erfüllte und nicht anwendbare Prüfungen.")
    lines.append("Prüfungen:     " + summary_line(check_counts(run)))
    lines.append("Anforderungen: " + requirement_summary_line(requirement_counts(run)))
    lines += _wrap(REQUIREMENT_NOTE, "")
    lines.append("")
    lines += _wrap(DISCLAIMER, "")
    return "\n".join(lines) + "\n"
