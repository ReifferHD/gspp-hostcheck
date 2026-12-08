#!/usr/bin/env python3
"""Erzeugt docs/zuordnungen.md aus den Prüfungen im Code.

Aufruf: python3 tools/gen_mappings.py [--check]

Mit --check wird nichts geschrieben; der Rückgabewert ist 1, wenn die Datei veraltet ist.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

from gspp_hostcheck.catalog import load_catalog, sort_key  # noqa: E402
from gspp_hostcheck.model import BASIS_WORDING  # noqa: E402
from gspp_hostcheck.registry import all_checks  # noqa: E402

TARGET = os.path.join(HERE, "..", "docs", "zuordnungen.md")


def render() -> str:
    catalog = load_catalog()
    checks = all_checks()
    by_control = {}
    for check in checks:
        for mapping in check.mappings:
            by_control.setdefault(mapping.control, []).append((check, mapping))
    source = catalog.source
    out = [
        "# Zuordnung von Prüfungen zu Anforderungen",
        "",
        "Diese Datei wird mit `python3 tools/gen_mappings.py` aus dem Code erzeugt. Bitte nicht von Hand ändern.",
        "",
        f"Katalog: {source['catalog_title']} des BSI, Version {source['catalog_version'][:10]}, "
        f"[Commit {source['commit'][:12]}]({catalog.source_url}) der Stand-der-Technik-Bibliothek. "
        "Anforderungstexte © Bundesamt für Sicherheit in der Informationstechnik, Lizenz CC BY-SA 4.0. "
        "Platzhalter in geschweiften Klammern legt die Institution fest.",
        "",
        "Die Zuordnung ist die Einschätzung dieses Projekts und nicht vom BSI geprüft. Zu jeder Zuordnung steht, "
        "worauf sie sich stützt und was die Messung nicht sieht:",
        "",
        "- **Abdeckung voll:** Die Messung entscheidet den Anforderungssatz. Nur dann lautet das Ergebnis je "
        "Anforderung „erfüllt“ oder „nicht erfüllt“.",
        "- **Abdeckung teilweise:** Die Messung entscheidet einen Teil. Das Ergebnis je Anforderung lautet "
        "„keine Abweichung gemessen“ oder „Abweichung gemessen“; ein Urteil über die Anforderung ist das nicht.",
        "- **Grundlage Wortlaut:** Der Anforderungssatz oder der Umsetzungshinweis des BSI nennt das Geprüfte.",
        "- **Grundlage Auslegung:** Das Projekt leitet die Prüfung aus dem Zweck der Anforderung ab.",
        "",
        f"Stand: {len(checks)} Prüfungen zu {len(by_control)} Anforderungen.",
        "",
        "## Übersicht",
        "",
        "| Anforderung | Titel | Verbindlichkeit | Prüfungen |",
        "|---|---|---|---|",
    ]
    for control in sorted(by_control, key=sort_key):
        entry = catalog.get(control)
        ids = ", ".join(f"`{check.id}`" for check, _ in by_control[control])
        out.append(f"| [{control}](#{control.lower().replace('.', '')}) | {entry.title} | {entry.modal} | {ids} |")
    out += ["", "## Anforderungen im Einzelnen", ""]
    for control in sorted(by_control, key=sort_key):
        entry = catalog.get(control)
        out += [
            f"### {control}",
            "",
            f"**{entry.title}** ({entry.modal}, Stufe {entry.level})",
            "",
            f"> {entry.statement}",
            "",
        ]
        for check, mapping in by_control[control]:
            basis = "Wortlaut" if mapping.basis == BASIS_WORDING else "Auslegung"
            marker = " · Indiz (Suche nach bekannten Produkten)" if check.heuristic else ""
            out += [
                f"**`{check.id}`** — {check.title}",
                "",
                f"- Abdeckung: {mapping.coverage} · Grundlage: {basis}{marker}",
                f"- Begründung: {mapping.rationale}",
            ]
            if mapping.not_seen:
                out.append(f"- Nicht erfasst: {mapping.not_seen}")
            if check.params:
                out.append("- Soll-Werte der Institution: " + ", ".join(f"`{name}`" for name in check.params))
            out.append("")
    return "\n".join(out).rstrip() + "\n"


def main() -> int:
    text = render()
    if "--check" in sys.argv[1:]:
        try:
            with open(TARGET, encoding="utf-8") as handle:
                current = handle.read()
        except OSError:
            current = ""
        if current != text:
            print("docs/zuordnungen.md ist veraltet: python3 tools/gen_mappings.py ausführen")
            return 1
        return 0
    with open(TARGET, "w", encoding="utf-8") as handle:
        handle.write(text)
    print(f"geschrieben: {os.path.relpath(TARGET)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
