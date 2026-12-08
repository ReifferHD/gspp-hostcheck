"""Protokollierung: journald, syslog, auditd."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from ..registry import check
from ..system import ACCESS_DENIED
from ..util.conf import find_pam_module, pam_arg, pam_lines, systemd_conf
from ..util.host import detect_host
from ..util.sshd import load_sshd
from ..util.systemd import any_unit_on, systemd_running, unit_state
from .passwords import _parse_seconds
from . import (
    INTERPRETATION,
    NEEDS_ROOT,
    PARTIAL,
    WORDING,
    Mapping,
    failed,
    not_applicable,
    passed,
    unknown,
)

SYSLOG_UNITS = ("rsyslog.service", "syslog-ng.service")
RSYSLOG_FILES = ("/etc/rsyslog.conf",)


@dataclass
class LogView:
    journald_persistent: Optional[bool] = None  # None: nicht feststellbar
    journal_settings: Dict[str, str] = field(default_factory=dict)
    syslog_units: List[str] = field(default_factory=list)
    syslog_state_known: bool = True
    evidence: List[str] = field(default_factory=list)

    @property
    def persistent(self) -> Optional[bool]:
        if self.journald_persistent or self.syslog_units:
            return True
        if self.journald_persistent is None or not self.syslog_state_known:
            return None
        return False


def log_view(sys) -> LogView:
    view = LogView()
    conf, files = systemd_conf(sys, "journald.conf")
    journal = conf.get("Journal", {})
    view.journal_settings = journal
    storage = journal.get("Storage", "auto").strip().lower()
    has_dir = sys.exists("/var/log/journal")
    journald_present = (
        systemd_running(sys)
        or sys.exists("/run/systemd/journal")
        or bool(files)
        or unit_state(sys, "systemd-journald.service").installed
    )
    if journald_present:
        if storage == "persistent" or (storage == "auto" and has_dir):
            view.journald_persistent = True
        elif storage in ("volatile", "none") or (storage == "auto" and not has_dir):
            view.journald_persistent = False
        view.evidence.append(
            f"journald: Storage = {storage}, /var/log/journal {'vorhanden' if has_dir else 'fehlt'} "
            f"→ {'dauerhaft' if view.journald_persistent else 'nicht dauerhaft'}"
        )
    else:
        view.journald_persistent = False
        view.evidence.append("journald: nicht vorhanden")
    on, units = any_unit_on(sys, SYSLOG_UNITS)
    view.syslog_units = units
    view.syslog_state_known = on is not None
    if units:
        view.evidence.append("Syslog-Dienst aktiv: " + ", ".join(units))
    elif on is None:
        view.evidence.append("Syslog-Dienst: Zustand nicht feststellbar")
    else:
        view.evidence.append("Syslog-Dienst: keiner aktiv (rsyslog, syslog-ng)")
    return view


def _container_na(sys):
    # Systemcontainer (LXC, nspawn) führen eigene Protokolle und werden wie ein Host geprüft.
    if detect_host(sys).is_app_container:
        return not_applicable(
            "Container protokollieren üblicherweise über die Laufzeitumgebung des Hostsystems; dort prüfen."
        )
    return None


@check(
    id="protokollierung-dauerhaft",
    title="Systemereignisse werden dauerhaft protokolliert",
    params=("log_aufbewahrung_tage",),
    mappings=[
        Mapping(
            "DET.3.2",
            PARTIAL,
            WORDING,
            "Die Anforderung verlangt, sicherheitsrelevante Ereignisse mindestens für eine Frist zu "
            "protokollieren. Geprüft wird, ob Systemprotokolle einen Neustart überdauern und ob eine "
            "konfigurierte Höchstaufbewahrung die Frist der Institution unterschreitet.",
            "Welche Ereignisse als sicherheitsrelevant festgelegt sind, die tatsächlich vorhandene Historie "
            "(größenbasierte Rotation kann früher löschen) und Protokolle von Anwendungen.",
        ),
        Mapping(
            "DET.3.2.4",
            PARTIAL,
            WORDING,
            "Der Hinweis empfiehlt, das native Logging des Betriebssystems zu aktivieren, etwa über "
            "Syslog-Dienste. journald und syslog erfassen Kernel- und Dienstfehler.",
            "Fehlermeldungen von Anwendungen, die an der Systemprotokollierung vorbei in eigene Dateien schreiben.",
        ),
    ],
)
def logging_persistent(sys, cfg):
    na = _container_na(sys)
    if na:
        return na
    view = log_view(sys)
    evidence = list(view.evidence)
    if view.persistent is None:
        return unknown("Zustand der Protokollierung nicht feststellbar.", evidence)
    if not view.persistent:
        return failed(
            "Systemprotokolle werden nicht dauerhaft gespeichert und gehen beim Neustart verloren.",
            evidence,
            "„mkdir -p /var/log/journal && systemctl restart systemd-journald“ ausführen oder in "
            "/etc/systemd/journald.conf „Storage=persistent“ setzen.",
        )
    wanted_days = cfg.get_int("log_aufbewahrung_tage")
    retention = view.journal_settings.get("MaxRetentionSec", "")
    max_use = view.journal_settings.get("SystemMaxUse", "")
    if view.journald_persistent:
        evidence.append(
            f"journald: MaxRetentionSec = {retention or 'nicht gesetzt'}, SystemMaxUse = "
            f"{max_use or 'nicht gesetzt (Vorgabe: 10 % des Dateisystems, höchstens 4 GiB)'}"
        )
    if wanted_days is None:
        evidence.append("Keine Soll-Frist konfiguriert (log_aufbewahrung_tage); die Aufbewahrungsdauer wurde nicht bewertet.")
        return passed("Systemprotokolle werden dauerhaft gespeichert.", evidence)
    evidence.append(f"Soll-Frist: {wanted_days} Tage")
    seconds = _parse_retention(retention)
    if seconds is not None and seconds < wanted_days * 86400 and not view.syslog_units:
        return failed(
            f"journald löscht Einträge nach {seconds // 86400} Tagen; das Soll sind {wanted_days} Tage.",
            evidence,
            f"In /etc/systemd/journald.conf „MaxRetentionSec={wanted_days}day“ setzen und die Größenbegrenzung prüfen.",
        )
    evidence.append("Hinweis: Größenbasierte Rotation kann Einträge vor Ablauf der Frist löschen; die vorhandene Historie wurde nicht gemessen.")
    return passed("Systemprotokolle werden dauerhaft gespeichert; keine Zeitgrenze unterschreitet die Soll-Frist.", evidence)


def _parse_retention(value: str) -> Optional[int]:
    value = value.strip().lower()
    if not value or value == "0":
        return None
    extra = {"w": 604800, "week": 604800, "weeks": 604800, "month": 2629800, "months": 2629800,
             "y": 31557600, "year": 31557600, "years": 31557600}
    total = 0
    for number, unit in re.findall(r"(\d+)\s*([a-z]*)", value):
        if unit in extra:
            total += int(number) * extra[unit]
        else:
            part = _parse_seconds(f"{number}{unit}")
            if part is None:
                return None
            total += part
    return total or None


@check(
    id="protokollierung-anmeldungen",
    title="Erfolgreiche und fehlgeschlagene Anmeldungen werden protokolliert",
    mappings=[
        Mapping(
            "DET.3.2.1",
            PARTIAL,
            WORDING,
            "Die Anforderung verlangt, Authentifizierungen bei Erfolg und Fehlschlag zu protokollieren; der "
            "Hinweis nennt lokale Anmeldung und Zugriffe über das Netz. PAM und sshd melden beides an das "
            "Systemprotokoll. Geprüft wird, ob dieses dauerhaft gespeichert wird und sshd nicht stumm geschaltet ist.",
            "Anmeldungen an Anwendungen und Web-Oberflächen, physische Zutrittskontrolle sowie Dienste, "
            "deren Protokollierung abgeschaltet wurde.",
        ),
    ],
)
def logging_auth(sys, cfg):
    na = _container_na(sys)
    if na:
        return na
    view = log_view(sys)
    evidence = list(view.evidence)
    sshd = load_sshd(sys)
    quiet = False
    if sshd is not None:
        level = (sshd.get("loglevel") or "INFO").upper()
        evidence.append(f"sshd LogLevel = {level} (Quelle: {sshd.origin('loglevel')})")
        quiet = level in ("QUIET", "FATAL", "ERROR")
    if view.persistent is None:
        return unknown("Zustand der Protokollierung nicht feststellbar.", evidence)
    if not view.persistent:
        return failed(
            "Anmeldeereignisse werden nicht dauerhaft gespeichert.",
            evidence,
            "Dauerhafte Protokollierung einrichten (siehe Prüfung „protokollierung-dauerhaft“).",
        )
    if quiet:
        return failed(
            "sshd protokolliert Anmeldungen nicht (LogLevel unter INFO).",
            evidence,
            "In /etc/ssh/sshd_config „LogLevel INFO“ oder „VERBOSE“ setzen.",
        )
    if view.syslog_units and not view.journald_persistent:
        rule = _rsyslog_auth_rule(sys)
        evidence.append("rsyslog-Regel für auth/authpriv: " + (rule or "nicht gefunden"))
        if "rsyslog.service" in view.syslog_units and rule is None:
            return unknown("Es wurde keine rsyslog-Regel für Anmeldeereignisse gefunden.", evidence)
    return passed("Anmeldeereignisse von PAM und sshd landen im dauerhaften Systemprotokoll.", evidence)


def _rsyslog_auth_rule(sys) -> Optional[str]:
    for path in [*RSYSLOG_FILES, *sys.glob("/etc/rsyslog.d/*.conf")]:
        for line in sys.read_lines(path):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            if re.match(r"^(auth|authpriv)[\w,.*;=!]*\s+\S", stripped) or re.match(r"^\*\.\*[;\w.!=]*\s+\S", stripped):
                return f"{path}: {stripped}"
    return None


def _audit_execve_rules(sys):
    """(Regeln gefunden?, lesbar?, Belege)."""
    evidence: List[str] = []
    readable = True
    lines: List[str] = []
    if sys.commands_enabled and sys.is_root():
        res = sys.run(["auditctl", "-l"])
        if res is not None and res.rc == 0:
            lines = res.stdout.splitlines()
            evidence.append(f"auditctl -l: {len(lines)} Regeln geladen")
    if not lines:
        paths = ["/etc/audit/audit.rules", *sys.glob("/etc/audit/rules.d/*.rules")]
        if sys.access("/etc/audit") == ACCESS_DENIED or any(sys.access(p) == ACCESS_DENIED for p in paths):
            readable = False
        for path in paths:
            lines += [l for l in sys.read_lines(path) if not l.strip().startswith("#")]
        present = [p for p in paths if sys.exists(p)]
        if present and readable:
            evidence.append(f"{len(present)} Regeldateien unter /etc/audit gelesen")
        elif not present:
            evidence.append("keine Audit-Regeldateien unter /etc/audit vorhanden")
    found = [l.strip() for l in lines if re.search(r"-S\s+[\w,]*\bexecve\b", l)]
    if found:
        evidence.append("execve-Regel: " + found[0])
    return bool(found), readable, evidence


@check(
    id="protokollierung-befehle",
    title="Ausgeführte Kommandozeilenbefehle werden protokolliert",
    heuristic=True,
    mappings=[
        Mapping(
            "DET.3.2.2",
            PARTIAL,
            WORDING,
            "Die Anforderung verlangt, ausgeführte Kommandozeilenbefehle zu protokollieren. Geprüft werden "
            "die unter Linux üblichen Mechanismen: auditd mit execve-Regel, pam_tty_audit oder snoopy.",
            "Andere Lösungen (eBPF-Sensoren, EDR-Agenten, zentrale Sitzungsaufzeichnung) und ob die "
            "Protokolle ausgewertet werden. sudo allein erfasst nur darüber gestartete Befehle.",
        ),
    ],
)
def logging_commands(sys, cfg):
    na = _container_na(sys)
    if na:
        return na
    evidence: List[str] = []
    auditd = unit_state(sys, "auditd.service")
    found, readable, audit_evidence = _audit_execve_rules(sys)
    evidence.append(
        "auditd: " + ("aktiv" if auditd.on else "nicht aktiv" if auditd.on is False else "Zustand nicht feststellbar")
    )
    evidence += audit_evidence
    if found and auditd.on is not False:
        return passed("auditd zeichnet Programmaufrufe (execve) auf.", evidence)

    preload = sys.read("/etc/ld.so.preload") or ""
    if "snoopy" in preload:
        evidence.append("/etc/ld.so.preload lädt snoopy")
        return passed("snoopy protokolliert ausgeführte Befehle.", evidence)

    session_lines = pam_lines(sys, [p for p in ("/etc/pam.d/common-session", "/etc/pam.d/system-auth", "/etc/pam.d/sshd", "/etc/pam.d/login") if sys.exists(p)])
    for entry in find_pam_module(session_lines, "pam_tty_audit.so"):
        enabled = pam_arg(entry[4], "enable")
        if enabled:
            evidence.append(f"pam_tty_audit ({entry[0]}): enable={enabled}")
            return passed("pam_tty_audit zeichnet Terminal-Eingaben auf.", evidence)

    if sys.exists("/etc/sudoers"):
        evidence.append("sudo protokolliert nur darüber gestartete Befehle; das genügt für die Anforderung nicht.")
    if not readable and auditd.on is not False:
        return unknown("Die Audit-Regeln sind nicht lesbar.", evidence, NEEDS_ROOT)
    return failed(
        "Kein bekannter Mechanismus protokolliert ausgeführte Befehle (geprüft: auditd mit execve-Regel, "
        "pam_tty_audit, snoopy).",
        evidence,
        "auditd installieren und eine Regel ergänzen, z. B. in /etc/audit/rules.d/exec.rules: "
        "„-a always,exit -F arch=b64 -S execve -k exec“ (und entsprechend für b32).",
    )


@check(
    id="protokollierung-speicher",
    title="Der Speicher für Protokolle ist begrenzt und nicht erschöpft",
    params=("log_speicher_frei_min_prozent",),
    mappings=[
        Mapping(
            "DET.3.6",
            PARTIAL,
            WORDING,
            "Die Anforderung verlangt, den Speicherplatz für die Protokollierung zu überprüfen; der Hinweis "
            "lässt dafür eine Rotationsstrategie zu, die bei Größe oder Alter die ältesten Daten löscht. "
            "Geprüft werden Rotation und der aktuell freie Speicher.",
            "Ob jemand bei Engpässen alarmiert wird und ob die Rotation Daten vor Ablauf der Aufbewahrungsfrist löscht.",
        ),
    ],
)
def logging_storage(sys, cfg):
    na = _container_na(sys)
    if na:
        return na
    view = log_view(sys)
    evidence = list(view.evidence)
    rotation: List[str] = []
    if view.journald_persistent:
        rotation.append("journald (eingebaute Größenbegrenzung)")
    if sys.exists("/etc/logrotate.conf"):
        timer = unit_state(sys, "logrotate.timer")
        cron = sys.exists("/etc/cron.daily/logrotate")
        if timer.on or cron:
            rotation.append("logrotate (" + ("Timer" if timer.on else "cron.daily") + ")")
        elif timer.on is None and not cron:
            evidence.append("logrotate ist eingerichtet; ob es regelmäßig läuft, war nicht feststellbar.")
        else:
            evidence.append("logrotate ist eingerichtet, läuft aber weder per Timer noch per cron.daily.")
    evidence.append("Rotation: " + (", ".join(rotation) or "keine gefunden"))

    threshold = cfg.get_int("log_speicher_frei_min_prozent")
    usage = sys.disk_usage("/var/log")
    free_percent: Optional[float] = None
    if usage and usage[0] > 0:
        free_percent = 100.0 * usage[1] / usage[0]
        evidence.append(f"/var/log: {free_percent:.0f} % frei (Soll: mindestens {threshold} %)")
    elif sys.commands_enabled:
        evidence.append("/var/log: freier Speicher nicht ermittelbar")

    if free_percent is not None and threshold is not None and free_percent < threshold:
        return failed(
            f"Auf dem Dateisystem der Protokolle sind nur {free_percent:.0f} % frei.",
            evidence,
            "Speicher freigeben oder vergrößern und die Rotation enger einstellen.",
        )
    if view.syslog_units and not any(r.startswith("logrotate") for r in rotation) and not view.journald_persistent:
        return failed(
            "Syslog schreibt Dateien, für die keine Rotation läuft.",
            evidence,
            "logrotate einrichten und per Timer oder cron regelmäßig ausführen.",
        )
    if not rotation:
        if view.persistent is None:
            return unknown("Zustand der Protokollierung nicht feststellbar.", evidence)
        return failed(
            "Es ist keine Rotation für Protokolle eingerichtet.",
            evidence,
            "Dauerhaftes journald-Journal oder logrotate einrichten.",
        )
    if free_percent is None:
        return unknown("Rotation ist eingerichtet; der freie Speicher ließ sich nicht messen.", evidence)
    return passed("Protokolle werden rotiert und es ist genug Speicher frei.", evidence)


LOG_SHIPPERS = (
    "systemd-journal-upload.service",
    "filebeat.service",
    "fluent-bit.service",
    "fluentd.service",
    "td-agent.service",
    "vector.service",
    "promtail.service",
    "alloy.service",
    "grafana-agent.service",
    "wazuh-agent.service",
    "splunk.service",
    "SplunkForwarder.service",
    "nxlog.service",
    "datadog-agent.service",
    "elastic-agent.service",
    "graylog-sidecar.service",
)


def _rsyslog_forwarding(sys) -> Optional[str]:
    for path in [*RSYSLOG_FILES, *sys.glob("/etc/rsyslog.d/*.conf")]:
        for line in sys.read_lines(path):
            stripped = line.strip()
            if stripped.startswith("#") or not stripped:
                continue
            if re.search(r"\s@@?\(?[\w\[\].:-]+", stripped) and not stripped.startswith("$"):
                return f"{path}: {stripped}"
            if re.search(r'type\s*=\s*"(omfwd|omrelp|omkafka|omelasticsearch|omhttp)"', stripped):
                return f"{path}: {stripped}"
    return None


@check(
    id="protokollierung-manipulationsschutz",
    title="Protokolle sind vor nachträglicher Veränderung auf dem System geschützt",
    heuristic=True,
    mappings=[
        Mapping(
            "DET.3.7",
            PARTIAL,
            INTERPRETATION,
            "Der Hinweis nennt als Umsetzung getrennt aufbewahrte kryptografische Hashes oder einen "
            "Protokollierungsserver mit eingeschränkten Rechten. Geprüft wird, ob Protokolle das System "
            "verlassen (Weiterleitung) oder journald sie versiegelt (Forward Secure Sealing).",
            "Ob der Zielserver Änderungen revisionssicher dokumentiert, wer dort Zugriff hat und ob der "
            "Prüfschlüssel der Versiegelung getrennt aufbewahrt wird.",
        ),
    ],
)
def logging_tamper(sys, cfg):
    na = _container_na(sys)
    if na:
        return na
    evidence: List[str] = []
    measures: List[str] = []
    forwarding = _rsyslog_forwarding(sys)
    syslog_on, syslog_units = any_unit_on(sys, SYSLOG_UNITS)
    if forwarding and "rsyslog.service" in syslog_units:
        evidence.append("rsyslog-Weiterleitung: " + forwarding)
        measures.append("rsyslog-Weiterleitung")
    elif forwarding:
        evidence.append("rsyslog-Weiterleitung konfiguriert, rsyslog aber nicht aktiv: " + forwarding)
    on, shippers = any_unit_on(sys, LOG_SHIPPERS)
    if shippers:
        evidence.append("Aktiver Protokoll-Versand: " + ", ".join(sorted(set(shippers))))
        measures.append(sorted(set(shippers))[0])
    seal_keys = sys.glob("/var/log/journal/*/fss")
    conf, _ = systemd_conf(sys, "journald.conf")
    seal = conf.get("Journal", {}).get("Seal", "yes").strip().lower()
    if seal_keys and seal not in ("no", "false", "0", "off"):
        evidence.append("journald: Versiegelungsschlüssel vorhanden (Forward Secure Sealing)")
        measures.append("journald-Versiegelung")
    elif sys.access("/var/log/journal") == ACCESS_DENIED:
        evidence.append("/var/log/journal ist nicht einsehbar; Versiegelung nicht prüfbar")
    if measures:
        return passed("Schutz vor nachträglicher Veränderung vorhanden: " + ", ".join(measures), evidence)
    if on is None or syslog_on is None:
        return unknown("Der Zustand der Weiterleitungsdienste war nicht feststellbar.", evidence)
    return failed(
        "Protokolle liegen nur lokal und unversiegelt vor; wer Root-Rechte hat, kann sie unbemerkt ändern "
        "(geprüft: rsyslog-Weiterleitung, gängige Versand-Agenten, journald-Versiegelung).",
        evidence,
        "Protokolle an einen getrennten Server weiterleiten (rsyslog, systemd-journal-upload) oder mit "
        "„journalctl --setup-keys“ die Versiegelung einrichten und den Prüfschlüssel getrennt aufbewahren.",
    )
