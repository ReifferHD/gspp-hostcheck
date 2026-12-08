"""Gemeinsame Bausteine der Berichte."""
from __future__ import annotations

from typing import Dict, List, Tuple

from ..catalog import Catalog
from ..model import BASIS_WORDING, COVERAGE_FULL, CheckOutcome, RequirementOutcome, Run, Status

DISCLAIMER = (
    "Dieser Bericht ist ein Hilfsmittel und weder Zertifikat noch Testat. Er zeigt, was sich auf dem "
    "geprüften System zum Prüfzeitpunkt messen ließ. Ob eine Anforderung des Grundschutz++ erfüllt ist, "
    "entscheidet die Institution im Rahmen ihres ISMS. Die Zuordnung von Prüfung zu Anforderung ist die "
    "Einschätzung dieses Projekts und nicht vom BSI geprüft."
)

ORDER = (Status.FAIL, Status.UNKNOWN, Status.PASS, Status.NA)

SYMBOL = {Status.PASS: "✔", Status.FAIL: "✘", Status.UNKNOWN: "?", Status.NA: "–"}
NO_DEVIATION = "keine_abweichung_gemessen"
DEVIATION = "abweichung_gemessen"


def status_label(outcome: CheckOutcome) -> str:
    label = outcome.result.status.label
    if outcome.accepted_reason is not None:
        label += " (Ausnahme dokumentiert)"
    return label


def requirement_result(req: RequirementOutcome) -> str:
    """Aussage je Anforderung.

    Die meisten Messungen decken nur einen Teil eines Anforderungssatzes ab, manche
    beruhen auf einer Auslegung. Daraus folgt weder „erfüllt“ noch „nicht erfüllt“,
    sondern nur: Im gemessenen Teil gab es eine Abweichung oder keine. Ein Urteil über
    die Anforderung selbst gibt es nur, wo die Messung den Satz vollständig entscheidet.
    """
    if req.coverage != COVERAGE_FULL:
        if req.status is Status.PASS:
            return NO_DEVIATION
        if req.status is Status.FAIL:
            return DEVIATION
    return req.status.value


RESULT_LABELS = {
    NO_DEVIATION: "keine Abweichung gemessen",
    DEVIATION: "Abweichung gemessen",
}

RESULT_SYMBOLS = {NO_DEVIATION: "(✔)", DEVIATION: "(✘)"}


def requirement_label(req: RequirementOutcome) -> str:
    label = RESULT_LABELS.get(requirement_result(req), req.status.label)
    if req.accepted:
        label += " (Ausnahme dokumentiert)"
    return label


def requirement_symbol(req: RequirementOutcome) -> str:
    return RESULT_SYMBOLS.get(requirement_result(req), SYMBOL[req.status])


def basis_label(basis: str) -> str:
    return "Wortlaut/Hinweis des BSI" if basis == BASIS_WORDING else "Auslegung des Projekts"


def sorted_outcomes(run: Run) -> List[CheckOutcome]:
    rank = {status: index for index, status in enumerate(ORDER)}
    return sorted(
        run.outcomes,
        key=lambda o: (rank[o.result.status], o.accepted_reason is not None, o.check.id),
    )


def check_counts(run: Run) -> Dict[str, int]:
    counts = {"erfuellt": 0, "nicht_erfuellt": 0, "nicht_feststellbar": 0, "nicht_anwendbar": 0, "ausnahmen": 0}
    for outcome in run.outcomes:
        if outcome.accepted_reason is not None:
            counts["ausnahmen"] += 1
        else:
            counts[outcome.result.status.value] += 1
    return counts


def requirement_counts(run: Run) -> Dict[str, int]:
    counts = {
        DEVIATION: 0,
        "nicht_erfuellt": 0,
        "nicht_feststellbar": 0,
        NO_DEVIATION: 0,
        "erfuellt": 0,
        "nicht_anwendbar": 0,
        "ausnahmen": 0,
    }
    for req in run.requirements:
        if req.accepted:
            counts["ausnahmen"] += 1
        else:
            counts[requirement_result(req)] += 1
    return counts


def requirement_summary_line(counts: Dict[str, int]) -> str:
    parts = [f"{counts[DEVIATION]} mit gemessener Abweichung"]
    if counts["nicht_erfuellt"]:
        parts.append(f"{counts['nicht_erfuellt']} nicht erfüllt")
    parts += [
        f"{counts['nicht_feststellbar']} nicht feststellbar",
        f"{counts[NO_DEVIATION]} ohne gemessene Abweichung",
    ]
    if counts["erfuellt"]:
        parts.append(f"{counts['erfuellt']} erfüllt")
    parts.append(f"{counts['nicht_anwendbar']} nicht anwendbar")
    if counts["ausnahmen"]:
        parts.append(f"{counts['ausnahmen']} mit dokumentierter Ausnahme")
    return " · ".join(parts)


REQUIREMENT_NOTE = (
    "Je Anforderung steht, ob im gemessenen Teil eine Abweichung vorlag. „Erfüllt“ oder „nicht erfüllt“ "
    "heißt es nur, wo die Messung den Anforderungssatz vollständig entscheidet. Was eine Messung nicht "
    "sieht, steht bei der Prüfung unter „Nicht erfasst“."
)


def summary_line(counts: Dict[str, int]) -> str:
    parts = [
        f"{counts['erfuellt']} erfüllt",
        f"{counts['nicht_erfuellt']} nicht erfüllt",
        f"{counts['nicht_feststellbar']} nicht feststellbar",
        f"{counts['nicht_anwendbar']} nicht anwendbar",
    ]
    if counts["ausnahmen"]:
        parts.append(f"{counts['ausnahmen']} mit dokumentierter Ausnahme")
    return " · ".join(parts)


def host_line(run: Run) -> str:
    host = run.host
    parts = [f"Host {host.hostname}", f"{host.os_name} {host.os_version}".strip()]
    if host.kernel:
        parts.append(f"Kernel {host.kernel}")
    if host.is_container:
        parts.append(f"Container ({host.virtualization})")
    elif host.virtualization:
        parts.append(f"virtuelle Maschine ({host.virtualization})")
    return " · ".join(parts)


def run_notes(run: Run) -> List[str]:
    notes = []
    if run.host.root_path != "/":
        notes.append(
            f"Geprüft wurde das Dateisystem unter {run.host.root_path} ohne Kommandos; Laufzeitzustände fehlen."
        )
    elif not run.host.is_root:
        notes.append(
            "Der Lauf hatte keine Root-Rechte. Mehrere Prüfungen melden deshalb „nicht feststellbar“."
        )
    if run.host.is_system_container:
        notes.append(
            "Das System ist ein Systemcontainer. Kernel, Datenträger und Zeitdienst gehören zum Hostsystem "
            "und sind dort zu prüfen; Dienste, Konten und Protokolle wurden hier geprüft."
        )
    elif run.host.is_container:
        notes.append(
            "Das System ist ein Container. Kernel, Firewall, Datenträger und Zeitdienst gehören zum Hostsystem "
            "und sind dort zu prüfen."
        )
    return notes


def catalog_line(run: Run, catalog: Catalog) -> str:
    source = run.catalog_source
    return (
        f"{source.get('catalog_title')} des BSI, Stand {str(source.get('catalog_version', ''))[:10]}, "
        f"Commit {str(source.get('commit', ''))[:12]} der Stand-der-Technik-Bibliothek (CC BY-SA 4.0)"
    )


def mapping_refs(outcome: CheckOutcome, catalog: Catalog) -> List[Tuple[str, str, str, str]]:
    """(Anforderung, Modalverb, Abdeckung, Grundlage) je Zuordnung."""
    refs = []
    for mapping in outcome.check.mappings:
        requirement = catalog.get(mapping.control)
        refs.append((mapping.control, requirement.modal, mapping.coverage, basis_label(mapping.basis)))
    return refs
