"""Vertrauenswürdige Basisdienste: Zeitquellen und DNS."""
from __future__ import annotations

import re
from typing import List, Optional, Tuple

from ..registry import check
from ..util.conf import systemd_conf
from ..util.host import detect_host
from ..util.systemd import unit_state
from . import PARTIAL, WORDING, Mapping, failed, not_applicable, passed, unknown

CHRONY_FILES = ("/etc/chrony/chrony.conf", "/etc/chrony.conf")
NTP_FILES = ("/etc/ntpsec/ntp.conf", "/etc/ntp.conf")


def _chrony_sources(sys) -> List[str]:
    sources: List[str] = []
    paths: List[str] = [p for p in CHRONY_FILES if sys.exists(p)]
    paths += sys.glob("/etc/chrony/conf.d/*.conf") + sys.glob("/etc/chrony/sources.d/*.sources")
    paths += sys.glob("/etc/chrony.d/*.conf")
    for path in paths:
        for line in sys.read_lines(path):
            match = re.match(r"^\s*(server|pool|peer)\s+(\S+)", line)
            if match:
                sources.append(match.group(2))
    return sources


def _ntp_sources(sys) -> List[str]:
    sources: List[str] = []
    for path in NTP_FILES:
        for line in sys.read_lines(path):
            match = re.match(r"^\s*(server|pool|peer)\s+(\S+)", line)
            if match and not match.group(2).startswith("127.127."):
                sources.append(match.group(2))
    return sources


def time_sources(sys) -> Tuple[Optional[str], List[str], List[str]]:
    """(aktiver Dienst oder None, konfigurierte Quellen, Belege)."""
    evidence: List[str] = []
    candidates = (
        ("chrony", ("chronyd.service", "chrony.service"), _chrony_sources),
        ("ntpd", ("ntpd.service", "ntp.service", "ntpsec.service"), _ntp_sources),
        ("systemd-timesyncd", ("systemd-timesyncd.service",), None),
    )
    undetermined = False
    for name, units, reader in candidates:
        states = [unit_state(sys, unit) for unit in units]
        if any(state.on for state in states):
            if reader is not None:
                sources = reader(sys)
            else:
                conf, _ = systemd_conf(sys, "timesyncd.conf")
                time_section = conf.get("Time", {})
                sources = time_section.get("NTP", "").split()
                if not sources:
                    fallback = time_section.get("FallbackNTP", "").split()
                    evidence.append(
                        "timesyncd.conf: NTP= nicht gesetzt; es gelten Server aus dem Netz (DHCP) oder "
                        + (f"FallbackNTP={' '.join(fallback)}" if fallback else "die einkompilierte Vorgabe der Distribution")
                    )
            evidence.insert(0, f"Zeitdienst aktiv: {name}")
            return name, sources, evidence
        if any(state.on is None and state.installed for state in states):
            undetermined = True
    if undetermined:
        evidence.append("Ein Zeitdienst ist installiert, sein Zustand war nicht feststellbar.")
        return "?", [], evidence
    return None, [], evidence


@check(
    id="zeitquellen",
    title="Das System nutzt nur autorisierte Zeitquellen",
    params=("erlaubte_zeitquellen",),
    mappings=[
        Mapping(
            "KONF.4.5",
            PARTIAL,
            WORDING,
            "Die Anforderung verlangt, Zeitquellen zu autorisieren; der Hinweis empfiehlt festzulegen, welche "
            "NTP-Server genutzt werden. Geprüft wird die Konfiguration des Zeitdienstes gegen die Soll-Liste "
            "der Institution. Ohne aktiven Zeitdienst gibt es keine festgelegte Quelle.",
            "Authentisierung der Zeitquellen (NTS, Schlüssel), Zeitabgleich durch den Hypervisor und ob die "
            "Soll-Liste selbst freigegeben wurde.",
        ),
    ],
)
def time_sync(sys, cfg):
    if detect_host(sys).is_container:
        return not_applicable("Container übernehmen die Uhr des Hostsystems; dort prüfen.")
    service, sources, evidence = time_sources(sys)
    if service == "?":
        return unknown("Zustand des Zeitdienstes nicht feststellbar.", evidence)
    if service is None:
        return failed(
            "Kein Zeitdienst ist aktiv (chrony, ntpd, systemd-timesyncd).",
            evidence or ["Keine aktive Unit gefunden: chronyd, chrony, ntpd, ntp, ntpsec, systemd-timesyncd"],
            "Einen Zeitdienst einrichten, z. B. „timedatectl set-ntp true“, und die Quellen ausdrücklich festlegen.",
        )
    evidence.append("Konfigurierte Quellen: " + (", ".join(sources) if sources else "keine ausdrücklich festgelegt"))
    allowed = [a.lower() for a in cfg.get_list("erlaubte_zeitquellen")]
    if not allowed:
        return unknown(
            "Zeitquellen ermittelt; ob sie autorisiert sind, lässt sich ohne Soll-Liste nicht bewerten.",
            evidence,
            "In der Konfiguration unter [parameter] „erlaubte_zeitquellen“ setzen.",
        )
    evidence.append("Soll-Liste: " + ", ".join(allowed))
    if not sources:
        return failed(
            "Es ist keine Zeitquelle ausdrücklich festgelegt; das System nimmt Vorgaben aus dem Netz oder der Distribution.",
            evidence,
            "Die autorisierten Server ausdrücklich eintragen (chrony: „server …“, timesyncd: „NTP=…“).",
        )
    foreign = [s for s in sources if s.lower() not in allowed]
    if foreign:
        return failed(
            "Nicht autorisierte Zeitquellen konfiguriert: " + ", ".join(foreign),
            evidence,
            "Die genannten Quellen entfernen oder in die Soll-Liste aufnehmen.",
        )
    return passed("Alle konfigurierten Zeitquellen stehen auf der Soll-Liste.", evidence)


LOOPBACK = re.compile(r"^(127\.|::1$)")


def _resolv_nameservers(sys, path: str) -> List[str]:
    servers = []
    for line in sys.read_lines(path):
        match = re.match(r"^\s*nameserver\s+(\S+)", line)
        if match:
            servers.append(match.group(1).split("%")[0])
    return servers


def _resolved_address(entry: str) -> str:
    """„9.9.9.9#dns.quad9.net“, „1.1.1.1:853“, „[2620:fe::fe]:853#name“ -> nur die Adresse."""
    entry = entry.split("#", 1)[0].split("%", 1)[0]
    if entry.startswith("["):
        return entry[1:].split("]", 1)[0]
    if entry.count(":") == 1:
        return entry.split(":", 1)[0]
    return entry


def dns_view(sys) -> Tuple[List[str], bool, List[str]]:
    """(Upstream-Server, systemd-resolved aktiv, Belege)."""
    evidence: List[str] = []
    resolved_on = bool(unit_state(sys, "systemd-resolved.service").on)
    stub = _resolv_nameservers(sys, "/etc/resolv.conf")
    evidence.append("/etc/resolv.conf: " + (", ".join(stub) if stub else "kein nameserver-Eintrag"))
    upstream = stub
    if resolved_on:
        runtime = _resolv_nameservers(sys, "/run/systemd/resolve/resolv.conf")
        conf, _ = systemd_conf(sys, "resolved.conf")
        configured = conf.get("Resolve", {}).get("DNS", "").split()
        merged: List[str] = []
        for server in runtime + [_resolved_address(c) for c in configured]:
            if server and server not in merged:
                merged.append(server)
        evidence.append("systemd-resolved aktiv; Upstream-Server: " + (", ".join(merged) if merged else "keine ermittelt"))
        upstream = merged
    return upstream, resolved_on, evidence


@check(
    id="dns-server",
    title="Das System nutzt nur autorisierte DNS-Server",
    params=("erlaubte_dns_server",),
    mappings=[
        Mapping(
            "KONF.4.2",
            PARTIAL,
            WORDING,
            "Die Anforderung verlangt, die verwendeten DNS-Server zu autorisieren. Geprüft werden die "
            "eingetragenen Resolver gegen die Soll-Liste der Institution.",
            "Anwendungen mit eigenem Resolver (z. B. Browser mit DNS over HTTPS), Upstream-Server eines "
            "lokalen Resolvers und ob die Soll-Liste selbst freigegeben wurde.",
        ),
    ],
)
def dns_servers(sys, cfg):
    if detect_host(sys).is_app_container:
        return not_applicable("Im Container stellt die Laufzeitumgebung den Resolver bereit; auf dem Hostsystem prüfen.")
    upstream, _, evidence = dns_view(sys)
    if not upstream:
        return not_applicable("Es ist kein DNS-Server eingetragen.", evidence)
    remote = [s for s in upstream if not LOOPBACK.match(s)]
    allowed = cfg.get_list("erlaubte_dns_server")
    if not remote:
        return unknown(
            "Das System fragt einen lokalen Resolver; dessen Upstream-Server wurden nicht ausgewertet.",
            evidence,
        )
    if not allowed:
        return unknown(
            "DNS-Server ermittelt; ob sie autorisiert sind, lässt sich ohne Soll-Liste nicht bewerten.",
            evidence,
            "In der Konfiguration unter [parameter] „erlaubte_dns_server“ setzen.",
        )
    evidence.append("Soll-Liste: " + ", ".join(allowed))
    foreign = [s for s in remote if s not in allowed]
    if foreign:
        return failed(
            "Nicht autorisierte DNS-Server eingetragen: " + ", ".join(foreign),
            evidence,
            "Die genannten Server entfernen oder in die Soll-Liste aufnehmen.",
        )
    return passed("Alle eingetragenen DNS-Server stehen auf der Soll-Liste.", evidence)


def _unbound_tls(sys) -> bool:
    paths = ["/etc/unbound/unbound.conf", *sys.glob("/etc/unbound/unbound.conf.d/*.conf"), *sys.glob("/etc/unbound/conf.d/*.conf")]
    for path in paths:
        for line in sys.read_lines(path):
            if re.match(r"^\s*forward-tls-upstream:\s*yes", line):
                return True
    return False


@check(
    id="dns-verschluesselung",
    title="DNS-Anfragen werden verschlüsselt übertragen",
    mappings=[
        Mapping(
            "KONF.4.2.1",
            PARTIAL,
            WORDING,
            "Die Anforderung verlangt, DNS-Verbindungen zu verschlüsseln; der Hinweis nennt DNS over TLS und "
            "DNS over HTTPS. Geprüft wird der Systemresolver. Ohne DNS-Nutzung ist die Anforderung laut "
            "Hinweis entbehrlich.",
            "Anwendungen mit eigenem Resolver, das verwendete Kryptoverfahren und ob der Upstream-Server das "
            "Zertifikat der Gegenstelle prüft.",
        ),
    ],
)
def dns_encryption(sys, cfg):
    if detect_host(sys).is_app_container:
        return not_applicable("Im Container stellt die Laufzeitumgebung den Resolver bereit; auf dem Hostsystem prüfen.")
    upstream, resolved_on, evidence = dns_view(sys)
    stub = _resolv_nameservers(sys, "/etc/resolv.conf")
    if not stub and not upstream:
        return not_applicable("Es ist kein DNS-Server eingetragen; die Anforderung ist ohne DNS-Nutzung entbehrlich.", evidence)
    if resolved_on:
        conf, files = systemd_conf(sys, "resolved.conf")
        mode = conf.get("Resolve", {}).get("DNSOverTLS", "no").strip().lower()
        evidence.append(f"resolved.conf DNSOverTLS = {mode} (Dateien: {', '.join(files) or 'Vorgabe'})")
        if mode in ("yes", "true", "1", "on"):
            return passed("systemd-resolved erzwingt DNS over TLS.", evidence)
        if mode == "opportunistic":
            return failed(
                "DNS over TLS ist nur opportunistisch aktiv und fällt auf Klartext zurück.",
                evidence,
                "In /etc/systemd/resolved.conf „DNSOverTLS=yes“ setzen und einen Resolver mit DoT eintragen.",
            )
        return failed(
            "systemd-resolved sendet DNS-Anfragen unverschlüsselt.",
            evidence,
            "In /etc/systemd/resolved.conf „DNSOverTLS=yes“ setzen und einen Resolver mit DoT eintragen "
            "(z. B. „DNS=9.9.9.9#dns.quad9.net“), dann „systemctl restart systemd-resolved“.",
        )
    if stub and all(LOOPBACK.match(s) for s in stub):
        local = []
        for unit in ("stubby.service", "dnscrypt-proxy.service", "cloudflared.service"):
            if unit_state(sys, unit).on:
                local.append(unit)
        if unit_state(sys, "unbound.service").on and _unbound_tls(sys):
            local.append("unbound.service (forward-tls-upstream: yes)")
        if local:
            evidence.append("Lokaler verschlüsselnder Resolver aktiv: " + ", ".join(local))
            return passed("Ein lokaler Resolver leitet Anfragen verschlüsselt weiter.", evidence)
        return unknown(
            "Das System fragt einen lokalen Resolver; ob dieser verschlüsselt weiterleitet, war nicht erkennbar.",
            evidence,
        )
    return failed(
        "Der Systemresolver sendet DNS-Anfragen unverschlüsselt an die eingetragenen Server.",
        evidence,
        "Einen Resolver mit DNS over TLS einrichten, z. B. systemd-resolved mit „DNSOverTLS=yes“ oder unbound "
        "mit „forward-tls-upstream: yes“.",
    )
