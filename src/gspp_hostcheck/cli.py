"""Kommandozeile."""
from __future__ import annotations

import argparse
import os
import sys
from typing import List, Optional

from . import __version__
from .catalog import load_catalog
from .config import PARAMETERS, ConfigError, load_config
from .engine import exit_code, run_checks
from .model import BASIS_WORDING
from .registry import all_checks
from .report import EXTENSIONS, FORMATS, render
from .system import HostSystem

COMMANDS = ("run", "list", "explain", "coverage", "init-config")

EPILOG = """\
Beispiele:
  sudo gspp-hostcheck                          Prüfung mit Ausgabe im Terminal
  sudo gspp-hostcheck -c /etc/gspp-hostcheck.ini --report-dir berichte/
  gspp-hostcheck run -f oscal -o ergebnis.oscal.json
  gspp-hostcheck list                          alle Prüfungen mit ihren Anforderungen
  gspp-hostcheck explain ssh-root-login        Begründung einer Zuordnung
  gspp-hostcheck coverage                      Abdeckung des Katalogs
  gspp-hostcheck init-config > gspp-hostcheck.ini

Rückgabewerte: 0 = keine offene Abweichung, 1 = mindestens eine Prüfung „nicht erfüllt“,
2 = Aufruf- oder Konfigurationsfehler.

Das Werkzeug liest nur. Es ändert nichts am geprüften System.
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gspp-hostcheck",
        description="Misst technisch prüfbare Anforderungen des BSI Grundschutz++ auf einem Linux-System.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"gspp-hostcheck {__version__}")
    sub = parser.add_subparsers(dest="command")

    run = sub.add_parser("run", help="Prüfungen ausführen (Vorgabe)", formatter_class=argparse.RawDescriptionHelpFormatter)
    run.add_argument("-c", "--config", metavar="DATEI", help="Konfiguration mit Soll-Werten und Ausnahmen (INI)")
    run.add_argument("-f", "--format", choices=sorted(FORMATS), default="text", help="Ausgabeformat (Vorgabe: text)")
    run.add_argument("-o", "--output", metavar="DATEI", help="Ausgabe in Datei statt auf die Standardausgabe")
    run.add_argument("--report-dir", metavar="ORDNER", help="alle Formate in diesen Ordner schreiben")
    run.add_argument("--only", metavar="IDS", default="", help="nur diese Prüfungen (durch Komma getrennt)")
    run.add_argument("--skip", metavar="IDS", default="", help="diese Prüfungen auslassen (durch Komma getrennt)")
    run.add_argument("--root", metavar="ORDNER", default="/", help="eingehängtes Dateisystem statt des laufenden Systems prüfen (ohne Kommandos)")
    run.add_argument("--assessment-plan", metavar="HREF", help="Verweis auf einen OSCAL Assessment Plan für die OSCAL-Ausgabe")
    run.add_argument("-v", "--verbose", action="store_true", help="Belege auch bei erfüllten Prüfungen zeigen")
    run.add_argument("--no-color", action="store_true", help="keine Farben im Terminal")
    run.add_argument("--exit-zero", action="store_true", help="auch bei Abweichungen mit 0 enden")

    sub.add_parser("list", help="Prüfungen und zugeordnete Anforderungen auflisten")
    explain = sub.add_parser("explain", help="Zuordnung einer Prüfung oder Anforderung begründen")
    explain.add_argument("id", help="Kennung einer Prüfung (ssh-root-login) oder Anforderung (KONF.4.4)")
    sub.add_parser("coverage", help="zeigen, welche Anforderungen des Katalogs berührt werden")
    sub.add_parser("init-config", help="Vorlage für die Konfigurationsdatei ausgeben")
    return parser


def _split(value: str) -> List[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


def cmd_run(args: argparse.Namespace) -> int:
    catalog = load_catalog()
    config = load_config(args.config)
    system = HostSystem(args.root)
    if args.root != "/" and not os.path.isdir(args.root):
        raise ConfigError(f"Ordner nicht gefunden: {args.root}")
    run = run_checks(system, config, catalog, only=_split(args.only), skip=_split(args.skip))
    if not run.outcomes:
        raise ConfigError("Die Auswahl enthält keine Prüfung.")
    options = {
        "color": sys.stdout.isatty() and not args.no_color and not args.output and "NO_COLOR" not in os.environ,
        "verbose": args.verbose,
        "assessment_plan_href": args.assessment_plan,
    }
    if args.report_dir:
        os.makedirs(args.report_dir, exist_ok=True)
        base = f"gspp-hostcheck-{_safe(run.host.hostname)}"
        for fmt in sorted(FORMATS):
            path = os.path.join(args.report_dir, f"{base}.{EXTENSIONS[fmt]}")
            _write(path, render(fmt, run, catalog, **{**options, "color": False, "verbose": True}))
            print(f"geschrieben: {path}", file=sys.stderr)
    output = render(args.format, run, catalog, **options)
    if args.output:
        _write(args.output, output)
        print(f"geschrieben: {args.output}", file=sys.stderr)
    elif not args.report_dir or args.format != "text":
        sys.stdout.write(output)
    else:
        sys.stdout.write(render("text", run, catalog, **options))
    return 0 if args.exit_zero else exit_code(run)


def _safe(name: str) -> str:
    return "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in name) or "host"


def _write(path: str, content: str) -> None:
    # Berichte enthalten Systemdetails: nur für den Aufrufenden lesbar anlegen.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(content)


def cmd_list(_: argparse.Namespace) -> int:
    catalog = load_catalog()
    checks = all_checks()
    width = max(len(c.id) for c in checks)
    for item in checks:
        controls = ", ".join(m.control for m in item.mappings)
        marker = " [Heuristik]" if item.heuristic else ""
        print(f"{item.id:<{width}}  {controls:<22}  {item.title}{marker}")
    controls = {m.control for c in checks for m in c.mappings}
    print(f"\n{len(checks)} Prüfungen zu {len(controls)} Anforderungen. Katalogstand: Commit {catalog.source['commit'][:12]}.")
    return 0


def cmd_explain(args: argparse.Namespace) -> int:
    catalog = load_catalog()
    checks = all_checks()
    wanted = args.id
    selected = [c for c in checks if c.id == wanted]
    if not selected:
        selected = [c for c in checks if any(m.control == wanted for m in c.mappings)]
    if not selected:
        if wanted in catalog:
            entry = catalog.get(wanted)
            print(f"{entry.id} {entry.title} ({entry.modal})")
            print(f"„{entry.statement}“")
            print("\nZu dieser Anforderung gibt es noch keine Prüfung.")
            return 0
        raise ConfigError(f"weder Prüfung noch Anforderung gefunden: {wanted}")
    for item in selected:
        print(f"{item.id}: {item.title}")
        if item.heuristic:
            print("  Art: Suche nach bekannten Produkten oder Mustern; ein Negativbefund ist ein Indiz.")
        if item.params:
            for name in item.params:
                print(f"  Parameter {name}: {PARAMETERS[name][1]}")
        for mapping in item.mappings:
            if wanted in catalog and mapping.control != wanted:
                continue
            entry = catalog.get(mapping.control)
            basis = "Wortlaut/Hinweis des BSI" if mapping.basis == BASIS_WORDING else "Auslegung des Projekts"
            print(f"\n  {entry.id} {entry.title} ({entry.modal}, Stufe {entry.level})")
            print(f"    Anforderungssatz: „{entry.statement}“")
            print(f"    Abdeckung: {mapping.coverage} · Grundlage: {basis}")
            print(f"    Begründung: {mapping.rationale}")
            if mapping.not_seen:
                print(f"    Nicht erfasst: {mapping.not_seen}")
        print()
    return 0


def cmd_coverage(_: argparse.Namespace) -> int:
    catalog = load_catalog()
    checks = all_checks()
    covered = {m.control for c in checks for m in c.mappings}
    it_systems = [r for r in catalog.for_target("IT-Systeme")]
    covered_it = [r for r in it_systems if r.id in covered]
    print(f"Katalog: {len(catalog)} Anforderungen (Commit {catalog.source['commit'][:12]})")
    print(f"Berührt: {len(covered)} Anforderungen durch {len(checks)} Prüfungen")
    print(f"Davon an Zielobjekt „IT-Systeme“ gerichtet: {len(covered_it)} von {len(it_systems)}")
    print("\nDer überwiegende Teil des Katalogs ist organisatorisch und lässt sich auf einem Host nicht messen.")
    print("\nAn „IT-Systeme“ gerichtet und noch ohne Prüfung:")
    for entry in sorted(it_systems, key=lambda r: _sort(r.id)):
        if entry.id not in covered:
            print(f"  {entry.id:<12} {entry.modal:<7} {entry.title}")
    return 0


def _sort(control_id: str):
    head, *rest = control_id.split(".")
    return (head, [int(p) if p.isdigit() else 0 for p in rest])


def cmd_init_config(_: argparse.Namespace) -> int:
    lines = [
        "# Konfiguration für gspp-hostcheck",
        "# Soll-Werte, die der Katalog der Institution überlässt, und dokumentierte Ausnahmen.",
        "",
        "[parameter]",
    ]
    for name, (default, doc) in PARAMETERS.items():
        lines.append(f"# {doc}")
        lines.append(f"{'' if default else '# '}{name} = {default}")
        lines.append("")
    lines += [
        "[ausnahmen]",
        "# Prüfkennung = Begründung. Die Prüfung läuft weiter und erscheint im Bericht als",
        "# dokumentierte Ausnahme; sie zählt nicht mehr als offene Abweichung.",
        "# schadcode-echtzeit = EDR-Agent des Herstellers X läuft, wird vom Werkzeug nicht erkannt (Ticket 123)",
        "",
        "[pruefungen]",
        "# nur = ssh-root-login, firewall-eingehend",
        "# ohne = secure-boot",
        "",
    ]
    print("\n".join(lines))
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    # „run“ ist die Vorgabe: gspp-hostcheck -f json == gspp-hostcheck run -f json
    if not argv or (argv[0] not in COMMANDS and argv[0] not in ("-h", "--help", "--version")):
        argv = ["run", *argv]
    parser = build_parser()
    args = parser.parse_args(argv)
    handlers = {
        "run": cmd_run,
        "list": cmd_list,
        "explain": cmd_explain,
        "coverage": cmd_coverage,
        "init-config": cmd_init_config,
    }
    try:
        return handlers[args.command](args)
    except ConfigError as exc:
        print(f"gspp-hostcheck: {exc}", file=sys.stderr)
        return 2
    except BrokenPipeError:
        return 0


if __name__ == "__main__":
    sys.exit(main())
