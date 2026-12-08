"""Verschlüsselung der fest eingebauten Speichermedien."""
from __future__ import annotations

import json
from typing import List

from ..registry import check
from ..util.host import detect_host
from . import PARTIAL, WORDING, Mapping, failed, not_applicable, passed, unknown

# Start- und EFI-Partitionen bleiben üblicherweise unverschlüsselt, weil die
# Firmware bzw. der Bootloader sie lesen muss. Sie werden als Beleg genannt,
# aber nicht als Abweichung gewertet.
BOOT_MOUNTS = ("/boot", "/boot/efi", "/efi", "/boot/firmware")
SKIP_TYPES = {"loop", "rom", "ram"}


def _truthy(value) -> bool:
    return value is True or str(value).strip() in ("1", "true", "True")


def _walk(node: dict, ancestors: List[dict]):
    yield node, ancestors
    for child in node.get("children") or []:
        yield from _walk(child, ancestors + [node])


def _mountpoints(node: dict) -> List[str]:
    points = node.get("mountpoints")
    if isinstance(points, list):
        return [p for p in points if p]
    single = node.get("mountpoint")
    return [single] if single else []


@check(
    id="speicher-verschluesselung",
    title="Fest eingebaute Datenträger sind verschlüsselt",
    mappings=[
        Mapping(
            "KONF.3.2",
            PARTIAL,
            WORDING,
            "Die Anforderung verlangt, integrierte Festspeichermedien zu verschlüsseln; der Hinweis nennt "
            "dm-crypt für Linux. Geprüft wird, ob jedes eingehängte Dateisystem und der Auslagerungsspeicher "
            "auf einem dm-crypt-Gerät liegen.",
            "Verschlüsselung unterhalb des Betriebssystems (selbstverschlüsselnde Laufwerke, Hypervisor, "
            "Speichersystem, Cloud-Volume), ZFS-eigene Verschlüsselung, die Güte von Verfahren und Schlüssel "
            "sowie die bewusst unverschlüsselte Startpartition.",
        ),
    ],
)
def disk_encryption(sys, cfg):
    host = detect_host(sys)
    if host.is_container:
        return not_applicable("Im Container sind die Datenträger des Hostsystems nicht sichtbar; dort prüfen.")
    if not sys.commands_enabled:
        return unknown("Die Zuordnung von Dateisystemen zu Geräten lässt sich nur am laufenden System ermitteln.")
    res = sys.run(["lsblk", "--json", "-o", "NAME,TYPE,FSTYPE,MOUNTPOINT,RM,HOTPLUG"])
    if res is None or res.rc != 0:
        return unknown("„lsblk“ ist nicht verfügbar oder lieferte einen Fehler.")
    try:
        devices = json.loads(res.stdout).get("blockdevices", [])
    except (ValueError, AttributeError):
        return unknown("Die Ausgabe von „lsblk --json“ ließ sich nicht lesen.")

    encrypted: List[str] = []
    plain: List[str] = []
    boot: List[str] = []
    undecidable: List[str] = []
    for root in devices:
        if root.get("type") in SKIP_TYPES:
            continue
        if _truthy(root.get("rm")) or _truthy(root.get("hotplug")):
            continue  # Wechselmedium, nicht „integriert“
        for node, ancestors in _walk(root, []):
            chain = ancestors + [node]
            is_swap = node.get("fstype") == "swap"
            points = _mountpoints(node)
            if not points and not is_swap:
                continue
            label = f"{node.get('name')} ({', '.join(points) or 'swap'})"
            on_crypt = any(n.get("type") == "crypt" or n.get("fstype") == "crypto_LUKS" for n in chain)
            if on_crypt:
                encrypted.append(label)
            elif any(n.get("fstype") == "zfs_member" for n in chain):
                undecidable.append(label + " [ZFS]")
            elif points and all(p in BOOT_MOUNTS for p in points):
                boot.append(label)
            elif is_swap and points == [] or "[SWAP]" in points:
                plain.append(f"{node.get('name')} (Auslagerungsspeicher)")
            else:
                plain.append(label)

    evidence = []
    if encrypted:
        evidence.append("Auf dm-crypt: " + ", ".join(encrypted))
    if plain:
        evidence.append("Unverschlüsselt: " + ", ".join(plain))
    if boot:
        evidence.append("Startpartition unverschlüsselt (üblich): " + ", ".join(boot))
    if undecidable:
        evidence.append("Nicht auswertbar: " + ", ".join(undecidable))
    if host.virtualization:
        evidence.append(
            f"Virtuelle Maschine ({host.virtualization}): Verschlüsselung durch Hypervisor oder Speicher ist von "
            "innen nicht sichtbar."
        )
    if plain:
        return failed(
            "Nicht alle Dateisysteme liegen auf verschlüsselten Geräten.",
            evidence,
            "Datenträger mit LUKS/dm-crypt verschlüsseln (bei Neuinstallation im Installer wählen). Liegt die "
            "Verschlüsselung unterhalb des Betriebssystems, die Abweichung mit Nachweis als Ausnahme eintragen.",
        )
    if undecidable and not encrypted:
        return unknown("Verschlüsselungszustand nicht auswertbar (ZFS).", evidence)
    if not encrypted:
        return unknown("Keine eingehängten Dateisysteme auf fest eingebauten Datenträgern gefunden.", evidence)
    return passed("Alle eingehängten Dateisysteme und der Auslagerungsspeicher liegen auf dm-crypt.", evidence)
