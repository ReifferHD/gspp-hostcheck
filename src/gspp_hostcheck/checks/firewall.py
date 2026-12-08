"""Lokale Firewall (nftables, iptables, ufw, firewalld)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from ..model import Status
from ..registry import check
from ..util.conf import parse_keyvalue
from ..util.host import detect_host
from ..util.systemd import unit_state
from . import NEEDS_ROOT, PARTIAL, WORDING, Mapping, failed, not_applicable, passed, unknown

MAPPING_NOT_SEEN = (
    "Ob die freigegebenen Verbindungen tatsächlich nur die betrieblich notwendigen sind "
    "(Allowlist-Ansatz laut Hinweis), sowie Filter auf vorgelagerten Netzkomponenten."
)


@dataclass
class NftChain:
    family: str
    table: str
    name: str
    hook: Optional[str] = None
    policy: Optional[str] = None
    rules: List[str] = field(default_factory=list)

    @property
    def default_deny(self) -> bool:
        if self.policy == "drop":
            return True
        if not self.rules:
            return False
        last = re.sub(r"\bcounter\b(\s+packets\s+\d+\s+bytes\s+\d+)?", "", self.rules[-1]).strip()
        last = re.sub(r'\s*comment\s+"[^"]*"', "", last).strip()
        last = re.sub(r'^log(\s+prefix\s+"[^"]*")?(\s+level\s+\w+)?\s*', "", last).strip()
        return bool(re.fullmatch(r"(drop|reject(\s+with\s+.+)?)", last))


def parse_nft(text: str) -> List[NftChain]:
    """Liest Basisketten aus der Ausgabe von „nft list ruleset“ oder einer nft-Datei."""
    chains: List[NftChain] = []
    family = table = ""
    current: Optional[NftChain] = None
    stack: List[str] = []  # offene Blöcke: table, chain, other
    buf: List[str] = []
    inline = 0  # Tiefe anonymer Mengen innerhalb einer Regel
    in_quote = False
    in_comment = False

    def flush() -> None:
        statement = " ".join("".join(buf).split())
        buf.clear()
        if statement and current is not None and stack and stack[-1] == "chain":
            _chain_statement(current, statement)

    for ch in text:
        if in_comment:
            if ch != "\n":
                continue
            in_comment = False
        if in_quote:
            buf.append(ch)
            in_quote = ch != '"'
            continue
        if ch == '"':
            in_quote = True
            buf.append(ch)
        elif ch == "#":
            in_comment = True
        elif inline:
            buf.append(ch)
            inline += (ch == "{") - (ch == "}")
        elif ch == "{":
            header = "".join(buf).split()
            if not stack and header[:1] == ["table"] and len(header) >= 2:
                family, table = (header[1], header[2]) if len(header) >= 3 else ("ip", header[1])
                stack.append("table")
                buf.clear()
            elif stack == ["table"] and header[:1] == ["chain"] and len(header) >= 2:
                current = NftChain(family, table, header[1])
                stack.append("chain")
                buf.clear()
            elif stack and stack[-1] == "chain":
                inline = 1
                buf.append(ch)
            else:
                stack.append("other")
                buf.clear()
        elif ch == "}":
            flush()
            if stack and stack.pop() == "chain" and current is not None:
                chains.append(current)
                current = None
        elif ch in ";\n":
            flush()
        else:
            buf.append(ch)
    return [c for c in chains if c.hook]


def _chain_statement(chain: NftChain, part: str) -> None:
    hook = re.search(r"\bhook\s+(\w+)", part)
    if part.startswith("type ") and hook:
        chain.hook = hook.group(1)
        return
    policy = re.match(r"^policy\s+(\w+)", part)
    if policy:
        chain.policy = policy.group(1)
        return
    chain.rules.append(part)


def _read_nft_files(sys, path: str, depth: int = 0) -> str:
    if depth > 5:
        return ""
    text = sys.read(path)
    if text is None:
        return ""
    parts = [text]
    for include in re.findall(r'^\s*include\s+"([^"]+)"', text, re.MULTILINE):
        targets = sys.glob(include) if any(c in include for c in "*?[") else [include]
        for target in targets:
            parts.append(_read_nft_files(sys, target, depth + 1))
    return "\n".join(parts)


def _ipv6_enabled(sys) -> bool:
    value = (sys.read("/proc/sys/net/ipv6/conf/all/disable_ipv6") or "").strip()
    return value != "1"


@dataclass
class Direction:
    restricted: Optional[bool] = None  # None: nicht feststellbar
    reasons: List[str] = field(default_factory=list)


@dataclass
class FirewallView:
    inbound: Direction = field(default_factory=Direction)
    outbound: Direction = field(default_factory=Direction)
    evidence: List[str] = field(default_factory=list)
    looked_at_runtime: bool = False
    mechanisms: List[str] = field(default_factory=list)
    accept_all_zone: bool = False


def _nft_verdict(chains: List[NftChain], hook: str, ipv6: bool) -> Tuple[bool, List[str]]:
    deny = [c for c in chains if c.hook == hook and c.default_deny]
    families = {c.family for c in deny}
    lines = [
        f"nft {c.family} {c.table} {c.name}: hook {c.hook}, policy {c.policy or 'accept'}"
        + (", schließt mit drop/reject" if c.policy != "drop" and c.default_deny else "")
        for c in chains
        if c.hook == hook
    ]
    covered_v4 = bool(families & {"inet", "ip"})
    covered_v6 = bool(families & {"inet", "ip6"}) or not ipv6
    if covered_v4 and not covered_v6:
        lines.append("IPv6 ist aktiv, wird aber von keiner sperrenden Kette erfasst.")
    return covered_v4 and covered_v6, lines


def inspect_firewall(sys) -> FirewallView:
    view = FirewallView()
    ipv6 = _ipv6_enabled(sys)
    nft_in: Optional[bool] = None
    nft_out: Optional[bool] = None
    ipt: Dict[str, Tuple[bool, bool]] = {}

    # 1. Laufzeitregeln (nur mit Root-Rechten lesbar).
    if sys.commands_enabled and sys.is_root():
        # Schon die Abfrage kann Kernel-Module nachladen (nf_tables, iptable_filter) und
        # damit das System verändern. Deshalb wird nur gefragt, wo das Modul bereits
        # geladen ist; ohne Modul gibt es auch keine Regeln.
        if sys.exists("/sys/module/nf_tables"):
            res = sys.run(["nft", "list", "ruleset"])
            if res is not None and res.rc == 0:
                view.looked_at_runtime = True
                chains = parse_nft(res.stdout)
                if chains:
                    view.mechanisms.append("nftables (Laufzeit)")
                nft_in, lines_in = _nft_verdict(chains, "input", ipv6)
                nft_out, lines_out = _nft_verdict(chains, "output", ipv6)
                view.evidence += [f"nft list ruleset: {len(chains)} Basisketten"] + lines_in + lines_out
        elif sys.exists("/proc/modules") or sys.exists("/sys/module"):
            view.looked_at_runtime = True
            view.evidence.append("nf_tables ist nicht geladen: Es gibt keine nftables-Regeln.")
        for binary, label, names_file in (
            ("iptables", "IPv4", "/proc/net/ip_tables_names"),
            ("ip6tables", "IPv6", "/proc/net/ip6_tables_names"),
        ):
            if "filter" not in (sys.read(names_file) or "").split():
                continue  # keine alten iptables-Tabellen geladen; iptables-nft zeigt sich über nft
            res = sys.run([binary, "-S"])
            if res is None or res.rc != 0:
                continue
            view.looked_at_runtime = True
            policies = dict(re.findall(r"^-P (\w+) (\w+)", res.stdout, re.MULTILINE))
            view.evidence.append(
                f"{binary} -S: INPUT {policies.get('INPUT', '?')}, OUTPUT {policies.get('OUTPUT', '?')}"
            )
            ipt[label] = (policies.get("INPUT") == "DROP", policies.get("OUTPUT") == "DROP")

    def _ipt(index: int) -> bool:
        if "IPv4" not in ipt or not ipt["IPv4"][index]:
            return False
        if not ipv6:
            return True
        return "IPv6" in ipt and ipt["IPv6"][index]

    # 2. Dauerhafte Konfiguration.
    file_in, file_out = _persistent(sys, view, ipv6)

    runtime_in = bool(nft_in) or _ipt(0)
    runtime_out = bool(nft_out) or _ipt(1)
    if view.looked_at_runtime:
        # iptables-nft und nft zeigen dieselben Regeln: Es genügt, wenn eine Sicht sperrt.
        view.inbound.restricted = _combine(view, runtime_in, file_in, "eingehend")
        view.outbound.restricted = _combine(view, runtime_out, file_out, "ausgehend")
    else:
        view.inbound.restricted = file_in
        view.outbound.restricted = file_out
        if file_in or file_out:
            view.evidence.append(
                "Die geladenen Regeln wurden nicht gelesen; das Ergebnis beruht auf der dauerhaften Konfiguration."
            )
    if view.accept_all_zone:
        # Die Kettenstruktur von firewalld sperrt zwar am Ende, die Zone nimmt aber vorher alles an.
        view.inbound.restricted = False
    return view


def _combine(view: FirewallView, runtime: bool, persistent: Optional[bool], label: str) -> Optional[bool]:
    """Laufzeit entscheidet. Widerspricht ihr die Konfiguration, bleibt das Ergebnis offen."""
    if runtime:
        return True
    if persistent is True:
        view.evidence.append(
            f"Widerspruch ({label}): Die Konfiguration sperrt, in den geladenen Regeln ist das nicht zu sehen."
        )
        return None
    return False


def _persistent(sys, view: FirewallView, ipv6: bool) -> Tuple[Optional[bool], Optional[bool]]:
    inbound: Optional[bool] = None
    outbound: Optional[bool] = None
    seen_any = False
    undetermined = False

    # ufw
    ufw_conf = sys.read("/etc/ufw/ufw.conf")
    if ufw_conf is not None:
        seen_any = True
        enabled = parse_keyvalue(ufw_conf).get("ENABLED", "no").lower() == "yes"
        defaults = parse_keyvalue(sys.read("/etc/default/ufw") or "")
        pol_in = defaults.get("DEFAULT_INPUT_POLICY", "DROP").upper()
        pol_out = defaults.get("DEFAULT_OUTPUT_POLICY", "ACCEPT").upper()
        v6 = defaults.get("IPV6", "yes").lower() == "yes"
        view.evidence.append(
            f"ufw: ENABLED={'yes' if enabled else 'no'}, eingehend {pol_in}, ausgehend {pol_out}, IPV6={'yes' if v6 else 'no'}"
        )
        if enabled:
            view.mechanisms.append("ufw")
            covers_v6 = v6 or not ipv6
            if not covers_v6:
                view.evidence.append("ufw filtert IPv6 nicht (IPV6=no), IPv6 ist aber aktiv.")
            inbound = (pol_in in ("DROP", "REJECT")) and covers_v6
            outbound = (pol_out in ("DROP", "REJECT")) and covers_v6

    # firewalld
    state = unit_state(sys, "firewalld.service")
    if state.installed or sys.exists("/etc/firewalld/firewalld.conf"):
        seen_any = True
        zone = parse_keyvalue(sys.read("/etc/firewalld/firewalld.conf") or "").get("DefaultZone", "public")
        on = state.on
        view.evidence.append(
            f"firewalld: {'aktiv' if on else 'aus' if on is False else 'Zustand unbekannt'}, Standardzone {zone}"
        )
        if on:
            view.mechanisms.append("firewalld")
            zone_file = sys.read(f"/etc/firewalld/zones/{zone}.xml") or ""
            accept_all = zone == "trusted" or 'target="ACCEPT"' in zone_file
            if accept_all:
                view.accept_all_zone = True
                view.evidence.append(f"Die Zone {zone} nimmt alle eingehenden Verbindungen an.")
            inbound = bool(inbound) or not accept_all
            has_policies = bool(sys.glob("/etc/firewalld/policies/*.xml")) or sys.exists("/etc/firewalld/direct.xml")
            if has_policies and not outbound:
                # Eigene Policies können ausgehend filtern; das wird hier nicht ausgewertet.
                view.evidence.append("firewalld-Policies oder direkte Regeln vorhanden; ausgehende Filter nicht ausgewertet.")
                outbound = None
            elif outbound is None:
                outbound = False

    # nftables als Dienst
    nft_state = unit_state(sys, "nftables.service")
    nft_text = _read_nft_files(sys, "/etc/nftables.conf") or _read_nft_files(sys, "/etc/sysconfig/nftables.conf")
    if nft_text:
        seen_any = True
        chains = parse_nft(nft_text)
        ok_in, lines_in = _nft_verdict(chains, "input", ipv6)
        ok_out, lines_out = _nft_verdict(chains, "output", ipv6)
        on = nft_state.on
        view.evidence.append(
            f"/etc/nftables.conf: {len(chains)} Basisketten; nftables.service "
            f"{'aktiv' if on else 'aus' if on is False else 'Zustand unbekannt'}"
        )
        view.evidence += lines_in + lines_out
        if on:
            view.mechanisms.append("nftables.service")
            inbound = bool(inbound) or ok_in
            outbound = bool(outbound) or ok_out
        elif on is None and (ok_in or ok_out):
            undetermined = True
            view.evidence.append("Ob die Regeln geladen werden, war nicht feststellbar.")

    # iptables dauerhaft
    for path, unit in (
        ("/etc/iptables/rules.v4", "netfilter-persistent.service"),
        ("/etc/sysconfig/iptables", "iptables.service"),
    ):
        text = sys.read(path)
        if text is None:
            continue
        seen_any = True
        policies = dict(re.findall(r"^:(\w+) (\w+)", text, re.MULTILINE))
        on = unit_state(sys, unit).on
        view.evidence.append(
            f"{path}: INPUT {policies.get('INPUT', '?')}, OUTPUT {policies.get('OUTPUT', '?')}; {unit} "
            f"{'aktiv' if on else 'aus' if on is False else 'Zustand unbekannt'}"
        )
        if on:
            view.mechanisms.append(unit)
            v6_path = path.replace("rules.v4", "rules.v6").replace("sysconfig/iptables", "sysconfig/ip6tables")
            v6_text = sys.read(v6_path) or ""
            v6_policies = dict(re.findall(r"^:(\w+) (\w+)", v6_text, re.MULTILINE))
            v6_in = v6_policies.get("INPUT") == "DROP" or not ipv6
            v6_out = v6_policies.get("OUTPUT") == "DROP" or not ipv6
            if ipv6 and not v6_in:
                view.evidence.append(f"{v6_path}: IPv6 eingehend nicht gesperrt.")
            inbound = bool(inbound) or (policies.get("INPUT") == "DROP" and v6_in)
            outbound = bool(outbound) or (policies.get("OUTPUT") == "DROP" and v6_out)

    if not seen_any:
        view.evidence.append("Keine dauerhafte Firewall-Konfiguration gefunden (ufw, firewalld, nftables, iptables).")
        return False, False
    if not view.mechanisms and not undetermined:
        inbound = False if inbound is None else inbound
        outbound = False if outbound is None else outbound
    return inbound, outbound


def _decide(sys, view: FirewallView, direction: Direction, what: str, remediation: str):
    live = sys.commands_enabled
    if direction.restricted:
        return passed(f"{what} Verbindungen sind standardmäßig gesperrt.", view.evidence)
    if direction.restricted is None:
        hint = "Geladene Regeln und Konfiguration abgleichen." if sys.is_root() and live else NEEDS_ROOT
        return unknown(f"Ob {what.lower()} Verbindungen gesperrt sind, war nicht feststellbar.", view.evidence, hint)
    if live and not view.looked_at_runtime and not view.mechanisms:
        return unknown(
            "Keine dauerhafte Firewall-Konfiguration gefunden; die geladenen Regeln sind nur mit Root-Rechten lesbar.",
            view.evidence,
            NEEDS_ROOT,
        )
    return failed(f"{what} Verbindungen sind nicht standardmäßig gesperrt.", view.evidence, remediation)


def _container_na(sys):
    if detect_host(sys).is_app_container:
        return not_applicable("Im Container verwaltet in der Regel das Hostsystem den Paketfilter; dort prüfen.")
    return None


def _system_container(sys, result):
    """Im Systemcontainer kann der Filter auch auf dem Host liegen: kein „nicht erfüllt“ ohne Wissen darüber."""
    if result.status is Status.FAIL and detect_host(sys).is_system_container:
        return unknown(
            "Im Container selbst ist kein sperrender Paketfilter eingerichtet; ein Filter auf dem Hostsystem "
            "(z. B. die Proxmox-Firewall) ist von hier nicht sichtbar.",
            result.evidence,
            "Auf dem Hostsystem prüfen und das Ergebnis als Ausnahme mit Nachweis eintragen, oder im Container "
            "einen eigenen Filter einrichten.",
        )
    return result


@check(
    id="firewall-eingehend",
    title="Lokale Firewall sperrt eingehende Verbindungen standardmäßig",
    mappings=[
        Mapping(
            "KONF.7.15",
            PARTIAL,
            WORDING,
            "Die Anforderung verlangt, ein- und ausgehende Netzverbindungen einzuschränken; der Hinweis nennt "
            "den Allowlist-Ansatz. Geprüft wird die Grundhaltung für eingehende Verbindungen: alles gesperrt, "
            "was nicht ausdrücklich erlaubt ist.",
            MAPPING_NOT_SEEN,
        ),
    ],
)
def firewall_inbound(sys, cfg):
    na = _container_na(sys)
    if na:
        return na
    view = inspect_firewall(sys)
    return _system_container(sys, _decide(
        sys,
        view,
        view.inbound,
        "Eingehende",
        "Eine Firewall mit Standard „verwerfen“ einrichten, z. B. „ufw default deny incoming“, benötigte "
        "Dienste freigeben („ufw allow 22/tcp“) und „ufw enable“. Vorher den eigenen Zugang freigeben.",
    ))


@check(
    id="firewall-ausgehend",
    title="Lokale Firewall schränkt ausgehende Verbindungen ein",
    mappings=[
        Mapping(
            "KONF.7.15",
            PARTIAL,
            WORDING,
            "Die Anforderung nennt ausdrücklich auch ausgehende Verbindungen. Geprüft wird, ob ausgehend "
            "standardmäßig gesperrt und nur Benötigtes erlaubt ist.",
            MAPPING_NOT_SEEN,
        ),
    ],
)
def firewall_outbound(sys, cfg):
    na = _container_na(sys)
    if na:
        return na
    view = inspect_firewall(sys)
    return _system_container(sys, _decide(
        sys,
        view,
        view.outbound,
        "Ausgehende",
        "Ausgehend standardmäßig sperren und benötigte Ziele freigeben (DNS, Zeitquelle, Paketquellen, "
        "Protokollserver), z. B. „ufw default deny outgoing“ mit passenden „ufw allow out“-Regeln. "
        "Erst testen, dann dauerhaft setzen.",
    ))
