"""Auf dem Netz lauschende Dienste."""
from __future__ import annotations

import ipaddress
from typing import List, Optional, Set, Tuple

from ..registry import check
from . import PARTIAL, WORDING, Mapping, failed, passed, unknown

# Klartext- und Altprotokolle, für die es seit langem sichere Nachfolger gibt.
LEGACY = {
    ("tcp", 7): "echo",
    ("tcp", 19): "chargen",
    ("tcp", 21): "FTP",
    ("tcp", 23): "Telnet",
    ("udp", 69): "TFTP",
    ("tcp", 79): "finger",
    ("tcp", 512): "rexec",
    ("tcp", 513): "rlogin",
    ("tcp", 514): "rsh",
}


# Ports, auf denen der DHCP-Client des Systems Antworten zur eigenen Adressvergabe erwartet.
# Sie bieten keinen Dienst für Dritte an und werden deshalb nicht bewertet.
DHCP_CLIENT = {("udp", 68), ("udp", 546)}


def _decode_v4(hex_addr: str) -> str:
    raw = bytes.fromhex(hex_addr)
    return str(ipaddress.IPv4Address(raw[::-1]))


def _decode_v6(hex_addr: str) -> str:
    raw = bytes.fromhex(hex_addr)
    # /proc speichert vier 32-Bit-Worte in Host-Byte-Reihenfolge (little endian).
    fixed = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
    return str(ipaddress.IPv6Address(fixed))


def parse_proc_net(text: str, proto: str, v6: bool) -> List[Tuple[str, str, int]]:
    """Lauschende TCP-Sockets bzw. gebundene UDP-Sockets aus /proc/net/{tcp,udp}[6]."""
    result = []
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 4:
            continue
        local, state = fields[1], fields[3]
        if proto == "tcp" and state != "0A":
            continue
        if proto == "udp" and fields[2].split(":")[0].strip("0"):
            continue  # verbundener Socket (eigene ausgehende Anfrage), nimmt nichts von Dritten an
        try:
            addr_hex, port_hex = local.rsplit(":", 1)
            address = _decode_v6(addr_hex) if v6 else _decode_v4(addr_hex)
            port = int(port_hex, 16)
        except (ValueError, ipaddress.AddressValueError):
            continue
        if port:
            result.append((proto, address, port))
    return result


def _is_loopback(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_loopback


def listening_sockets(sys) -> Optional[List[Tuple[str, str, int]]]:
    sockets: List[Tuple[str, str, int]] = []
    seen_any = False
    for path, proto, v6 in (
        ("/proc/net/tcp", "tcp", False),
        ("/proc/net/tcp6", "tcp", True),
        ("/proc/net/udp", "udp", False),
        ("/proc/net/udp6", "udp", True),
    ):
        text = sys.read(path)
        if text is None:
            continue
        seen_any = True
        sockets += parse_proc_net(text, proto, v6)
    return sockets if seen_any else None


def _parse_allowed(items: List[str]) -> Set[Tuple[str, int]]:
    allowed = set()
    for item in items:
        port, _, proto = item.partition("/")
        if port.strip().isdigit():
            allowed.add(((proto or "tcp").strip().lower(), int(port)))
    return allowed


@check(
    id="netzdienste",
    title="Auf dem Netz lauschen nur benötigte Dienste und keine Altprotokolle",
    params=("erlaubte_ports",),
    mappings=[
        Mapping(
            "KONF.2.4",
            PARTIAL,
            WORDING,
            "Die Anforderung verlangt, nicht benötigte Systemfunktionen zu deaktivieren; der Hinweis nennt "
            "nicht verwendete Netzprotokolle und nicht benötigte Dienste. Geprüft werden die Ports, auf denen "
            "das System Verbindungen von außen annimmt: gegen die Soll-Liste der Institution und gegen eine "
            "Liste von Klartext-Altprotokollen.",
            "Systemfunktionen ohne Netzanschluss (Bluetooth, Kernel-Module, Firmware-Funktionen), Dienste "
            "hinter einer Firewall-Freigabe und ob ein erlaubter Dienst sicher konfiguriert ist.",
        ),
    ],
)
def network_services(sys, cfg):
    sockets = listening_sockets(sys)
    if sockets is None:
        return unknown("Offene Ports lassen sich nur am laufenden System ermitteln (/proc/net fehlt).")
    bound = sorted({(proto, port) for proto, address, port in sockets if not _is_loopback(address)})
    dhcp = [entry for entry in bound if entry in DHCP_CLIENT]
    external = [entry for entry in bound if entry not in DHCP_CLIENT]
    listing = ", ".join(f"{port}/{proto}" for proto, port in external) or "keine"
    evidence = [f"Auf Netzadressen lauschende Ports (Firewall nicht berücksichtigt): {listing}"]
    if dhcp:
        evidence.append(
            "Nicht bewertet, DHCP-Client des Systems: " + ", ".join(f"{port}/{proto}" for proto, port in dhcp)
        )
    legacy = [f"{port}/{proto} ({LEGACY[(proto, port)]})" for proto, port in external if (proto, port) in LEGACY]
    if legacy:
        return failed(
            "Altprotokolle ohne Verschlüsselung sind erreichbar: " + ", ".join(legacy),
            evidence,
            "Die Dienste abschalten und durch SSH/SFTP bzw. verschlüsselte Nachfolger ersetzen.",
        )
    if not external:
        return passed("Kein Dienst lauscht auf einer Netzadresse.", evidence)
    allowed = _parse_allowed(cfg.get_list("erlaubte_ports"))
    if not allowed:
        return unknown(
            "Offene Ports ermittelt; ob sie benötigt werden, lässt sich ohne Soll-Liste nicht bewerten.",
            evidence,
            "In der Konfiguration unter [parameter] „erlaubte_ports“ setzen, z. B. „22/tcp, 443/tcp“.",
        )
    evidence.append("Soll-Liste: " + ", ".join(f"{port}/{proto}" for proto, port in sorted(allowed)))
    extra = [f"{port}/{proto}" for proto, port in external if (proto, port) not in allowed]
    if extra:
        return failed(
            "Lauschend, aber nicht auf der Soll-Liste: " + ", ".join(extra),
            evidence,
            "Die Dienste abschalten, an 127.0.0.1 binden oder in die Soll-Liste aufnehmen.",
        )
    return passed("Alle auf dem Netz lauschenden Ports stehen auf der Soll-Liste.", evidence)
