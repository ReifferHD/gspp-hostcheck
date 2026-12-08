"""Automatische Datensicherung."""
from __future__ import annotations

import re
from typing import List

from ..registry import check
from ..util.systemd import any_unit_on
from .malware import cron_matches, timer_matches
from . import INTERPRETATION, PARTIAL, Mapping, passed, unknown

# Im Inhalt von cron-Dateien zählen nur eindeutige Werkzeugnamen. Das Wort
# „backup“ allein genügt nicht: Debian sichert z. B. täglich die dpkg-Datenbank
# nach /var/backups, was keine Datensicherung im Sinne der Anforderung ist.
BACKUP_TOOLS = re.compile(
    r"\b(restic|borg|borgmatic|duplicity|duply|rsnapshot|rdiff-backup|kopia|duplicati|bacula|bareos|"
    r"proxmox-backup-client|urbackup|timeshift|pg_dump|pg_dumpall|pg_basebackup|mysqldump|mariadb-dump|"
    r"zfs\s+send|rclone\s+(sync|copy))\b",
    re.I,
)
BACKUP_NAME = re.compile(r"(backup|sicherung)", re.I)
BACKUP_TIMER_PATTERN = re.compile(r"(backup|sicherung|restic|borg|kopia|duplic|rsnapshot|urbackup)", re.I)
# Systemeigene Aufgaben, die „backup“ im Namen tragen, aber nur Paketmetadaten kopieren.
NOT_A_BACKUP = ("dpkg", "passwd", "dpkg-db-backup.timer")
BACKUP_AGENTS = (
    "bacula-fd.service",
    "bareos-fd.service",
    "veeamservice.service",
    "urbackupclientbackend.service",
    "proxmox-backup.service",
    "duplicati.service",
)


@check(
    id="datensicherung-automatisch",
    title="Eine automatische Datensicherung ist eingerichtet",
    heuristic=True,
    mappings=[
        Mapping(
            "NOT.4.4",
            PARTIAL,
            INTERPRETATION,
            "Die Anforderung verlangt, die Datensicherung durch einen automatisierten Mechanismus "
            "auszuführen; der Hinweis nennt Skripte, Backup-Software oder systemeigene Dienste. Geprüft wird, "
            "ob auf dem Host ein geplanter Sicherungslauf oder ein Backup-Agent erkennbar ist.",
            "Sicherungen, die von außen gezogen werden (Backup-Server, Hypervisor-Snapshots, Speichersystem), "
            "sowie Erfolg, Umfang, Verschlüsselung und Wiederherstellbarkeit der Sicherung. Deshalb führt ein "
            "Negativbefund nur zu „nicht feststellbar“.",
        ),
    ],
)
def backup_automation(sys, cfg):
    evidence: List[str] = []
    cron = cron_matches(sys, BACKUP_TOOLS, BACKUP_NAME, NOT_A_BACKUP)
    if cron:
        evidence.append("Geplante Sicherung in: " + ", ".join(cron))
    timers = timer_matches(sys, BACKUP_TIMER_PATTERN, NOT_A_BACKUP)
    if timers:
        evidence.append("Aktive Timer: " + ", ".join(timers))
    _, agents = any_unit_on(sys, BACKUP_AGENTS)
    if agents:
        evidence.append("Aktive Backup-Agenten: " + ", ".join(agents))
    if cron or timers or agents:
        return passed("Ein automatischer Sicherungslauf ist auf dem Host erkennbar.", evidence)
    return unknown(
        "Auf dem Host ist kein Sicherungslauf erkennbar; eine Sicherung von außen ist von hier nicht sichtbar.",
        ["Gesucht: cron-Einträge, Timer und Agenten gängiger Backup-Werkzeuge"],
        "Falls keine Sicherung besteht: z. B. restic oder borgmatic mit Timer einrichten. Falls von außen "
        "gesichert wird: als Ausnahme mit Nachweis eintragen.",
    )
