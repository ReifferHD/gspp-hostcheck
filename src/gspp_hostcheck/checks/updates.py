"""Sicherheitsupdates des Betriebssystems."""
from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

from ..registry import check
from ..util.conf import apt_settings, parse_ini_sections
from ..util.host import detect_host, package_manager
from ..util.systemd import unit_state
from . import (
    INTERPRETATION,
    PARTIAL,
    WORDING,
    Mapping,
    failed,
    not_applicable,
    passed,
    plural,
    unknown,
)

# Simulation ohne Spuren: keine Sperrdatei, kein Planer- oder Solver-Protokoll unter
# /var/log/apt und kein neu geschriebener Paket-Cache unter /var/cache/apt.
APT_SIMULATE = [
    "apt-get",
    "-s",
    "-o", "Debug::NoLocking=true",
    "-o", "Dir::Log::Planner=/dev/null",
    "-o", "Dir::Log::Solver=/dev/null",
    "-o", "Dir::Cache::pkgcache=",
    "-o", "Dir::Cache::srcpkgcache=",
    "upgrade",
]

UNSUPPORTED = "Paketverwaltung {} wird noch nicht ausgewertet (unterstützt: apt, dnf)."
LISTS_MAX_AGE_DAYS = 7


def _apt_periodic(sys) -> Tuple[Dict[str, str], List[str]]:
    """Wirksame APT::Periodic-Werte; bevorzugt über apt-config."""
    if sys.commands_enabled:
        res = sys.run(["apt-config", "dump"])
        if res is not None and res.rc == 0:
            values = dict(re.findall(r'^(APT::Periodic::[\w-]+) "([^"]*)";', res.stdout, re.MULTILINE))
            return values, ["apt-config dump"]
    settings, files = apt_settings(sys)
    return {k: v for k, v in settings.items() if k.startswith("APT::Periodic::")}, files


def _enabled(value: Optional[str]) -> bool:
    if value is None:
        return False
    value = value.strip().lower()
    if value in ("always", "true", "yes"):
        return True
    try:
        return int(value) > 0
    except ValueError:
        return False


def _timer_line(sys, timer: str) -> Tuple[Optional[bool], str]:
    state = unit_state(sys, timer)
    if state.on is None:
        return None, f"{timer}: Zustand nicht feststellbar"
    if state.active is not None:
        return state.on, f"{timer}: {'aktiv' if state.active else 'inaktiv'}"
    return state.on, f"{timer}: {'aktiviert' if state.enabled else 'nicht aktiviert'} (laut Unit-Dateien)"


def _dnf_automatic(sys) -> Tuple[Dict[str, str], List[str], Dict[str, Optional[bool]]]:
    conf: Dict[str, str] = {}
    evidence: List[str] = []
    for path in ("/etc/dnf/automatic.conf", "/etc/dnf/dnf5-plugins/automatic.conf"):
        text = sys.read(path)
        if text is not None:
            conf = parse_ini_sections(text).get("commands", {})
            evidence.append(
                f"{path}: apply_updates = {conf.get('apply_updates', 'nicht gesetzt')}, "
                f"upgrade_type = {conf.get('upgrade_type', 'nicht gesetzt')}"
            )
            break
    timers: Dict[str, Optional[bool]] = {}
    for timer in (
        "dnf-automatic.timer",
        "dnf-automatic-install.timer",
        "dnf-automatic-notifyonly.timer",
        "dnf-automatic-download.timer",
        "dnf5-automatic.timer",
    ):
        state = unit_state(sys, timer)
        if state.installed or state.on:
            on, line = _timer_line(sys, timer)
            timers[timer] = on
            evidence.append(line)
    return conf, evidence, timers


@check(
    id="updates-automatische-suche",
    title="Das System sucht selbsttätig nach Sicherheitsupdates",
    mappings=[
        Mapping(
            "KONF.8.1",
            PARTIAL,
            WORDING,
            "Der Hinweis beschreibt die Überwachung als selbsttätige, regelmäßige Suche nach Aktualisierungen. "
            "Geprüft wird der dafür zuständige Mechanismus der Paketverwaltung.",
            "Software außerhalb der Paketverwaltung (Container-Images, manuell installierte Programme, "
            "Firmware) und ob jemand benachrichtigt wird.",
        ),
    ],
)
def updates_auto_check(sys, cfg):
    manager = package_manager(sys)
    if manager == "apt":
        values, sources = _apt_periodic(sys)
        value = values.get("APT::Periodic::Update-Package-Lists")
        evidence = [f"APT::Periodic::Update-Package-Lists = {value or 'nicht gesetzt'} (Quelle: {', '.join(sources) or 'keine Datei'})"]
        timer_on, line = _timer_line(sys, "apt-daily.timer")
        evidence.append(line)
        others = [name for name in ("apticron", "cron-apt") if sys.exists(f"/usr/sbin/{name}") or sys.exists(f"/etc/{name}")]
        if others:
            evidence.append("Zusätzlich installiert: " + ", ".join(others))
        if _enabled(value) and timer_on is not False:
            note = "" if timer_on else " Der Zustand des Timers war nicht feststellbar."
            return passed("Die Paketlisten werden regelmäßig automatisch aktualisiert." + note, evidence)
        if others:
            return passed("Ein Werkzeug zur regelmäßigen Update-Suche ist installiert: " + ", ".join(others), evidence)
        reason = "apt-daily.timer ist aus" if _enabled(value) else "APT::Periodic::Update-Package-Lists ist nicht aktiv"
        return failed(
            f"Keine automatische Suche nach Updates eingerichtet ({reason}).",
            evidence,
            "„apt install unattended-upgrades“ und „dpkg-reconfigure -plow unattended-upgrades“ ausführen "
            "oder in /etc/apt/apt.conf.d/20auto-upgrades „APT::Periodic::Update-Package-Lists \"1\";“ setzen.",
        )
    if manager == "dnf":
        conf, evidence, timers = _dnf_automatic(sys)
        if any(on for on in timers.values()):
            return passed("dnf-automatic sucht regelmäßig nach Updates.", evidence)
        if timers and all(on is None for on in timers.values()):
            return unknown("Zustand der dnf-automatic-Timer nicht feststellbar.", evidence)
        return failed(
            "Kein dnf-automatic-Timer ist aktiv.",
            evidence or ["dnf-automatic ist nicht installiert oder kein Timer vorhanden"],
            "„dnf install dnf-automatic“ und „systemctl enable --now dnf-automatic.timer“ ausführen.",
        )
    if manager is None:
        return unknown("Keine bekannte Paketverwaltung gefunden.")
    return unknown(UNSUPPORTED.format(manager))


@check(
    id="updates-automatische-installation",
    title="Sicherheitsupdates werden automatisch installiert",
    mappings=[
        Mapping(
            "KONF.8.1.1",
            PARTIAL,
            WORDING,
            "Die Anforderung verlangt die automatische Installation von Sicherheitsupdates des IT-Systems. "
            "Geprüft wird, ob die Paketverwaltung dafür eingerichtet ist.",
            "Ob die Installation tatsächlich durchläuft (siehe Prüfung „updates-ausstehend“), Software "
            "außerhalb der Paketverwaltung und Firmware.",
        ),
    ],
)
def updates_auto_install(sys, cfg):
    manager = package_manager(sys)
    if manager == "apt":
        values, sources = _apt_periodic(sys)
        value = values.get("APT::Periodic::Unattended-Upgrade")
        installed = sys.exists("/usr/bin/unattended-upgrade") or sys.exists("/usr/bin/unattended-upgrades")
        evidence = [
            f"APT::Periodic::Unattended-Upgrade = {value or 'nicht gesetzt'} (Quelle: {', '.join(sources) or 'keine Datei'})",
            f"unattended-upgrades installiert: {'ja' if installed else 'nein'}",
        ]
        timer_on, line = _timer_line(sys, "apt-daily-upgrade.timer")
        evidence.append(line)
        if installed and _enabled(value) and timer_on is not False:
            note = "" if timer_on else " Der Zustand des Timers war nicht feststellbar."
            return passed("unattended-upgrades installiert Updates automatisch." + note, evidence)
        if not installed:
            reason = "unattended-upgrades ist nicht installiert"
        elif not _enabled(value):
            reason = "APT::Periodic::Unattended-Upgrade ist nicht aktiv"
        else:
            reason = "apt-daily-upgrade.timer ist aus"
        return failed(
            f"Sicherheitsupdates werden nicht automatisch installiert ({reason}).",
            evidence,
            "„apt install unattended-upgrades“ und „dpkg-reconfigure -plow unattended-upgrades“ ausführen.",
        )
    if manager == "dnf":
        conf, evidence, timers = _dnf_automatic(sys)
        if timers.get("dnf-automatic-install.timer"):
            return passed("dnf-automatic-install.timer installiert Updates automatisch.", evidence)
        generic = timers.get("dnf-automatic.timer") or timers.get("dnf5-automatic.timer")
        apply_updates = conf.get("apply_updates", "").strip().lower() in ("yes", "true", "1")
        if generic and apply_updates:
            return passed("dnf-automatic ist aktiv und installiert Updates (apply_updates = yes).", evidence)
        if timers and all(on is None for on in timers.values()):
            return unknown("Zustand der dnf-automatic-Timer nicht feststellbar.", evidence)
        reason = "apply_updates steht nicht auf yes" if generic else "kein installierender Timer ist aktiv"
        return failed(
            f"Sicherheitsupdates werden nicht automatisch installiert ({reason}).",
            evidence or ["dnf-automatic ist nicht installiert"],
            "In /etc/dnf/automatic.conf „apply_updates = yes“ setzen und „systemctl enable --now "
            "dnf-automatic.timer“ ausführen.",
        )
    if manager is None:
        return unknown("Keine bekannte Paketverwaltung gefunden.")
    return unknown(UNSUPPORTED.format(manager))


def _lists_age_days(sys) -> Optional[float]:
    newest = 0.0
    for path in ("/var/lib/apt/periodic/update-success-stamp", "/var/lib/apt/lists/partial", "/var/cache/apt/pkgcache.bin"):
        info = sys.stat(path)
        if info is not None:
            newest = max(newest, info.mtime)
    if newest <= 0:
        return None
    return max(0.0, (sys.now() - newest) / 86400.0)


@check(
    id="updates-ausstehend",
    title="Keine Sicherheitsupdates stehen aus",
    mappings=[
        Mapping(
            "DET.5.10",
            PARTIAL,
            INTERPRETATION,
            "Die Anforderung verlangt ein zeitnahes Patchmanagement. Ausstehende Sicherheitsupdates sind das "
            "messbare Ergebnis dieses Verfahrens auf dem einzelnen System.",
            "Das Verfahren selbst (Zuständigkeit, Fristen, Tests), andere Systeme des Informationsverbunds "
            "und Software außerhalb der Paketverwaltung. Momentaufnahme zum Prüfzeitpunkt.",
        ),
    ],
)
def updates_pending(sys, cfg):
    manager = package_manager(sys)
    if not sys.commands_enabled:
        return unknown("Ausstehende Updates lassen sich nur am laufenden System ermitteln.")
    if manager == "apt":
        age = _lists_age_days(sys)
        evidence = []
        if age is not None:
            evidence.append(f"Paketlisten zuletzt aktualisiert vor {age:.1f} Tagen")
        res = sys.run(APT_SIMULATE, timeout=120)
        if res is None or res.rc != 0:
            return unknown("„apt-get -s upgrade“ ließ sich nicht ausführen.", evidence)
        installs = [line for line in res.stdout.splitlines() if line.startswith("Inst ")]
        security = [line.split()[1] for line in installs if re.search(r"[Ss]ecurity", line)]
        evidence.append(
            f"apt-get -s upgrade: {plural(len(installs), 'Paket', 'Pakete')} aktualisierbar, "
            f"davon aus Sicherheitsquellen: {len(security)}"
        )
        if security:
            evidence.append("Betroffen: " + ", ".join(sorted(security)[:15]) + (" …" if len(security) > 15 else ""))
        if age is None or age > LISTS_MAX_AGE_DAYS:
            return unknown(
                "Die Paketlisten sind veraltet oder ihr Alter ist unbekannt; das Ergebnis ist nicht belastbar.",
                evidence,
                "„apt-get update“ ausführen (oder die automatische Suche einrichten) und erneut prüfen.",
            )
        if security:
            return failed(
                f"{plural(len(security), 'Sicherheitsupdate steht', 'Sicherheitsupdates stehen')} aus.",
                evidence,
                "„apt-get upgrade“ ausführen oder automatische Installation einrichten.",
            )
        return passed("Es stehen keine Sicherheitsupdates aus.", evidence)
    if manager == "dnf":
        binary = "dnf5" if sys.has_command("dnf5") else "dnf"
        res = sys.run([binary, "-C", "-q", "check-update", "--security"], timeout=120)
        if res is None:
            return unknown(f"„{binary} check-update“ ließ sich nicht ausführen.")
        if res.rc == 0:
            return passed("Es stehen keine Sicherheitsupdates aus (laut lokalem Metadaten-Cache).", [f"{binary} -C check-update --security: rc 0"])
        if res.rc == 100:
            packages = [l.split()[0] for l in res.stdout.splitlines() if l.strip() and not l.startswith(("Last", "Obsoleting"))]
            return failed(
                f"{plural(len(packages), 'Sicherheitsupdate steht', 'Sicherheitsupdates stehen')} aus.",
                [f"{binary} -C check-update --security: rc 100", "Betroffen: " + ", ".join(packages[:15])],
                f"„{binary} upgrade --security“ ausführen oder dnf-automatic einrichten.",
            )
        return unknown(f"„{binary} check-update“ endete mit Fehler {res.rc} (Metadaten-Cache fehlt?).")
    if manager is None:
        return unknown("Keine bekannte Paketverwaltung gefunden.")
    return unknown(UNSUPPORTED.format(manager))


def _version_key(version: str):
    # (0, Zahl) und (1, Text) bleiben untereinander vergleichbar.
    return [(0, int(part), "") if part.isdigit() else (1, 0, part) for part in re.split(r"(\d+)", version) if part != ""]


@check(
    id="updates-neustart",
    title="Kein Neustart steht aus, damit Updates wirksam werden",
    mappings=[
        Mapping(
            "DET.5.10",
            PARTIAL,
            INTERPRETATION,
            "Ein Patch ist erst wirksam, wenn der neue Stand läuft. Der Hinweis zu KONF.8.1.1 hält fest, "
            "dass dafür „typischerweise ein Neustart erforderlich“ ist. Ein ausstehender Neustart zeigt, "
            "dass ein installierter Patch noch nicht wirkt.",
            "Dienste, die nach einem Bibliotheks-Update neu gestartet werden müssten, und Live-Patching, "
            "das einen Neustart ersetzt.",
        ),
    ],
)
def updates_reboot(sys, cfg):
    host = detect_host(sys)
    if host.is_container:
        return not_applicable("Container teilen den Kernel des Hostsystems; ein Neustart ist dort zu prüfen.")
    evidence: List[str] = []
    for marker in ("/run/reboot-required", "/var/run/reboot-required"):
        if sys.exists(marker):
            packages = (sys.read(marker + ".pkgs") or "").split()
            evidence.append(f"{marker} vorhanden" + (f" (wegen: {', '.join(sorted(set(packages))[:10])})" if packages else ""))
            return failed("Das System meldet einen ausstehenden Neustart.", evidence, "System zum nächsten Wartungsfenster neu starten.")
    if sys.commands_enabled and sys.has_command("needs-restarting"):
        res = sys.run(["needs-restarting", "-r"])
        if res is not None and res.rc in (0, 1):
            evidence.append(f"needs-restarting -r: rc {res.rc}")
            if res.rc == 1:
                return failed("Das System meldet einen ausstehenden Neustart.", evidence, "System zum nächsten Wartungsfenster neu starten.")
            return passed("Kein Neustart steht aus.", evidence)
    running = host.kernel
    installed = sorted(
        (p.rsplit("/vmlinuz-", 1)[1] for p in sys.glob("/boot/vmlinuz-*") if not p.endswith((".old", ".bak"))),
        key=_version_key,
    )
    if installed and not running:
        return unknown(
            "Welcher Kernel läuft, ist ohne laufendes System nicht bekannt; ein Vergleich mit /boot ist nicht möglich.",
            [f"neuester installierter Kernel: {installed[-1]}"],
        )
    if not running or not installed:
        return unknown("Weder Neustart-Markierung noch installierte Kernel unter /boot auswertbar.", evidence)
    newest = installed[-1]
    evidence.append(f"laufender Kernel: {running}; neuester installierter Kernel: {newest}")
    if running not in installed:
        return unknown("Der laufende Kernel liegt nicht unter /boot; Vergleich nicht möglich.", evidence)
    if _version_key(newest) > _version_key(running):
        return failed(
            "Ein neuerer Kernel ist installiert, läuft aber noch nicht.",
            evidence,
            "System zum nächsten Wartungsfenster neu starten.",
        )
    return passed("Der neueste installierte Kernel läuft; keine Neustart-Markierung vorhanden.", evidence)
