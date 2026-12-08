"""Peripherie und Wechselmedien."""
from __future__ import annotations

import re
from typing import List

from ..registry import check
from ..util.conf import parse_keyvalue
from ..util.host import detect_host
from ..util.systemd import unit_state
from . import INTERPRETATION, PARTIAL, WORDING, Mapping, failed, not_applicable, passed, unknown


def _usb_present(sys) -> bool:
    return bool(sys.glob("/sys/bus/usb/devices/usb*"))


def _modprobe_blocks(sys, module: str) -> List[str]:
    hits = []
    alt = module.replace("-", "_")
    for path in [*sys.glob("/etc/modprobe.d/*.conf"), *sys.glob("/usr/lib/modprobe.d/*.conf"), *sys.glob("/lib/modprobe.d/*.conf")]:
        for line in sys.read_lines(path):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            if re.match(rf"^install\s+({module}|{alt})\s+/(usr/)?bin/(false|true)\b", stripped) or re.match(
                rf"^blacklist\s+({module}|{alt})\b", stripped
            ):
                hits.append(f"{path}: {stripped}")
    return hits


@check(
    id="usb-einschraenkung",
    title="Der Anschluss von USB-Geräten ist eingeschränkt",
    mappings=[
        Mapping(
            "KONF.3.7",
            PARTIAL,
            INTERPRETATION,
            "Die Anforderung verlangt, angeschlossene Peripherie einzuschränken; der Hinweis nennt USB-Sticks "
            "und nicht autorisierte Geräte. Geprüft werden die unter Linux üblichen Mittel: USBGuard, "
            "gesperrter USB-Massenspeicher-Treiber oder standardmäßig nicht autorisierte USB-Anschlüsse.",
            "Andere Schnittstellen (Bluetooth, Thunderbolt, serielle Ports), virtuelle Peripherie und "
            "physische Sperren. „blacklist“ verhindert nur das automatische Laden des Treibers.",
        ),
    ],
)
def usb_restriction(sys, cfg):
    if detect_host(sys).is_container:
        return not_applicable("Container haben keine eigenen Schnittstellen; auf dem Hostsystem prüfen.")
    if sys.commands_enabled and not _usb_present(sys):
        return not_applicable("Das System zeigt keinen USB-Anschluss (/sys/bus/usb/devices ist leer).")
    evidence: List[str] = []
    usbguard = unit_state(sys, "usbguard.service")
    if usbguard.on:
        evidence.append("usbguard.service: aktiv")
        return passed("USBGuard lässt nur freigegebene Geräte zu.", evidence)
    blocks = _modprobe_blocks(sys, "usb-storage") + _modprobe_blocks(sys, "uas")
    if any("usb" in b and "storage" in b for b in blocks):
        evidence += blocks
        return passed("Der Treiber für USB-Massenspeicher ist gesperrt.", evidence)
    defaults = [(p, (sys.read(p) or "").strip()) for p in sys.glob("/sys/bus/usb/devices/usb*/authorized_default")]
    if defaults:
        evidence.append("authorized_default: " + ", ".join(f"{p.split('/')[5]}={v}" for p, v in defaults))
        if all(value == "0" for _, value in defaults):
            return passed("Neue USB-Geräte sind standardmäßig nicht autorisiert.", evidence)
    if not sys.commands_enabled:
        # Ohne laufendes System ist nicht sichtbar, ob es überhaupt USB-Anschlüsse gibt
        # und ob der Kernel mit „usbcore.authorized_default=0“ startet.
        return unknown(
            "Im Dateisystem ist keine USB-Einschränkung konfiguriert (USBGuard, Treibersperre); ob das System "
            "USB-Anschlüsse hat, ist ohne Laufzeitzustand nicht sichtbar.",
            evidence,
            "Am laufenden System erneut prüfen.",
        )
    evidence.append("usbguard.service: " + ("nicht aktiv" if usbguard.on is False else "Zustand nicht feststellbar"))
    return failed(
        "USB-Geräte werden ohne Einschränkung angenommen.",
        evidence,
        "USBGuard einrichten oder, wenn kein USB-Speicher benötigt wird, in /etc/modprobe.d/usb-storage.conf "
        "„install usb-storage /bin/false“ eintragen.",
    )


@check(
    id="wechselmedien-automount",
    title="Wechselmedien werden nicht automatisch eingebunden",
    mappings=[
        Mapping(
            "KONF.3.8",
            PARTIAL,
            WORDING,
            "Die Anforderung verlangt, das automatische Einbinden von Wechselmedien einzuschränken; der "
            "Hinweis nennt als Mittel die Mount-Option „noexec“. Geprüft wird, ob ein Dienst läuft, der "
            "Medien selbsttätig einbindet.",
            "Einstellungen der Desktop-Umgebung je Benutzerkonto und eigene udev-Regeln.",
        ),
    ],
)
def removable_automount(sys, cfg):
    if detect_host(sys).is_container:
        return not_applicable("Container haben keine eigenen Schnittstellen; auf dem Hostsystem prüfen.")
    if sys.commands_enabled and not _usb_present(sys) and not sys.glob("/sys/block/sr*"):
        return not_applicable(
            "Das System zeigt weder USB-Anschluss noch optisches Laufwerk; die Anforderung ist ohne "
            "Anschlussmöglichkeit entbehrlich."
        )
    evidence: List[str] = []
    usbmount = sys.read("/etc/usbmount/usbmount.conf")
    if usbmount is not None:
        settings = parse_keyvalue(usbmount)
        enabled = settings.get("ENABLED", "1") == "1"
        options = settings.get("MOUNTOPTIONS", "")
        evidence.append(f"usbmount: ENABLED={settings.get('ENABLED', '1')}, MOUNTOPTIONS={options}")
        if enabled and "noexec" not in options:
            return failed(
                "usbmount bindet USB-Speicher automatisch ohne „noexec“ ein.",
                evidence,
                "usbmount entfernen oder in /etc/usbmount/usbmount.conf „noexec“ zu MOUNTOPTIONS hinzufügen.",
            )
    udisks = unit_state(sys, "udisks2.service")
    autofs = unit_state(sys, "autofs.service")
    evidence.append("udisks2.service: " + ("aktiv" if udisks.on else "nicht aktiv" if udisks.on is False else "Zustand nicht feststellbar"))
    evidence.append("autofs.service: " + ("aktiv" if autofs.on else "nicht aktiv" if autofs.on is False else "Zustand nicht feststellbar"))
    if udisks.on:
        return unknown(
            "udisks2 läuft; ob Medien automatisch eingebunden werden, entscheidet die Desktop-Umgebung je Konto.",
            evidence,
            "Auf Servern udisks2 entfernen; auf Arbeitsplätzen Automount per dconf-Richtlinie abschalten "
            "(org/gnome/desktop/media-handling: automount=false).",
        )
    if udisks.on is None or autofs.on is None:
        return unknown("Der Zustand der Automount-Dienste war nicht feststellbar.", evidence)
    return passed("Es läuft kein Dienst, der Wechselmedien automatisch einbindet.", evidence)
