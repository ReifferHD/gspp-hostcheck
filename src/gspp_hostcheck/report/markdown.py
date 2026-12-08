"""Bericht als Markdown."""
from __future__ import annotations

from typing import List

from ..catalog import Catalog
from ..model import Run, Status
from .common import (
    DISCLAIMER,
    SYMBOL,
    basis_label,
    catalog_line,
    check_counts,
    host_line,
    REQUIREMENT_NOTE,
    requirement_counts,
    requirement_label,
    requirement_summary_line,
    requirement_symbol,
    run_notes,
    sorted_outcomes,
    status_label,
    summary_line,
)


def _cell(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def render(run: Run, catalog: Catalog, **_: object) -> str:
    out: List[str] = []
    out.append(f"# Grundschutz++-Prüfbericht: {run.host.hostname}")
    out.append("")
    out.append(f"- **System:** {host_line(run)}")
    out.append(f"- **Prüfzeitraum:** {run.started} bis {run.finished}")
    out.append(f"- **Werkzeug:** gspp-hostcheck {run.tool_version}")
    out.append(f"- **Katalog:** {catalog_line(run, catalog)}")
    if run.config_path:
        out.append(f"- **Konfiguration:** `{run.config_path}`")
    for note in run_notes(run):
        out.append(f"- **Hinweis:** {note}")
    out.append("")
    out.append(f"> {DISCLAIMER}")
    out.append("")

    out.append("## Zusammenfassung")
    out.append("")
    out.append(f"- **Prüfungen:** {summary_line(check_counts(run))}")
    out.append(f"- **Anforderungen:** {requirement_summary_line(requirement_counts(run))}")
    out.append("")

    out.append("## Ergebnis je Anforderung")
    out.append("")
    out.append("| Anforderung | Titel | Verbindlichkeit | Ergebnis der Messung | Abdeckung | Prüfungen |")
    out.append("|---|---|---|---|---|---|")
    for req in run.requirements:
        entry = catalog.get(req.control)
        checks = ", ".join(f"`{o.check.id}`" for o in req.outcomes)
        out.append(
            f"| {req.control} | {_cell(entry.title)} | {entry.modal} | "
            f"{requirement_symbol(req)} {requirement_label(req)} | {req.coverage} | {checks} |"
        )
    out.append("")
    out.append(REQUIREMENT_NOTE)
    out.append("")

    out.append("## Ergebnis je Prüfung")
    for outcome in sorted_outcomes(run):
        result = outcome.result
        out.append("")
        out.append(f"### {SYMBOL[result.status]} {outcome.check.title}")
        out.append("")
        out.append(f"- **Prüfung:** `{outcome.check.id}`")
        out.append(f"- **Ergebnis:** {status_label(outcome)}")
        out.append(f"- **Befund:** {result.summary}")
        if outcome.accepted_reason is not None:
            out.append(f"- **Dokumentierte Ausnahme:** {outcome.accepted_reason}")
        if outcome.check.heuristic:
            out.append("- **Art:** Suche nach bekannten Produkten oder Mustern; ein Negativbefund ist ein Indiz.")
        if result.evidence:
            out.append("- **Belege:**")
            for item in result.evidence:
                out.append(f"  - `{item.replace('`', chr(39))}`")
        if result.remediation and result.status is not Status.PASS:
            out.append(f"- **Abhilfe:** {result.remediation}")
        for mapping in outcome.check.mappings:
            entry = catalog.get(mapping.control)
            out.append(f"- **{mapping.control} {entry.title}** ({entry.modal}, Stufe {entry.level})")
            out.append(f"  - Anforderungssatz: „{entry.statement}“")
            out.append(f"  - Abdeckung: {mapping.coverage}; Grundlage: {basis_label(mapping.basis)}")
            out.append(f"  - Begründung: {mapping.rationale}")
            if mapping.not_seen:
                out.append(f"  - Nicht erfasst: {mapping.not_seen}")
    out.append("")
    out.append("---")
    out.append("")
    out.append(
        "Anforderungstexte: © Bundesamt für Sicherheit in der Informationstechnik (BSI), "
        f"[Stand-der-Technik-Bibliothek]({catalog.source_url}), Lizenz CC BY-SA 4.0. "
        "Platzhalter in geschweiften Klammern legt die Institution fest."
    )
    return "\n".join(out) + "\n"
