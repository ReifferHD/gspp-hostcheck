"""Fernwartung über OpenSSH."""
from __future__ import annotations

import fnmatch
import re
from typing import List, Optional, Tuple

from ..registry import check
from ..util.sshd import SOURCE_EFFECTIVE, SshdConfig, load_sshd, yes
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

NO_SSHD = "Kein OpenSSH-Server konfiguriert (/etc/ssh/sshd_config fehlt)."


def _load(sys):
    """(Konfiguration, Ergebnis bei Nichtanwendbarkeit)."""
    config = load_sshd(sys)
    if config is None:
        return None, not_applicable(NO_SSHD)
    return config, None


def _setting(config: SshdConfig, key: str) -> Tuple[Optional[str], str]:
    value = config.get(key)
    return value, f"sshd {key} = {value if value is not None else 'unbekannt'} (Quelle: {config.origin(key)})"


def _unreliable(config: SshdConfig, evidence: List[str]):
    return unknown(
        "Mindestens eine eingebundene SSH-Konfigurationsdatei ist nicht lesbar; der wirksame Wert steht nicht fest.",
        evidence,
        NEEDS_ROOT,
    )


def _match_note(config: SshdConfig) -> List[str]:
    if config.has_match and config.source != SOURCE_EFFECTIVE:
        return ["Hinweis: Die Konfiguration enthält Match-Blöcke; bedingte Abweichungen wurden nicht ausgewertet."]
    if config.source == SOURCE_EFFECTIVE:
        return ["Hinweis: „sshd -T“ zeigt die Werte ohne Match-Bedingungen (Verbindungsparameter)."]
    return []


@check(
    id="ssh-leere-passwoerter",
    title="SSH lehnt Konten mit leerem Passwort ab",
    mappings=[
        Mapping(
            "KONF.4.3",
            PARTIAL,
            WORDING,
            "SSH ist laut Umsetzungshinweis eine Fernwartungsfunktion. Eine Anmeldung mit leerem Passwort "
            "wäre ein Zugang ohne Authentifizierung.",
            "Andere Fernwartungswege (RDP, VNC, Herstellerlösungen, Web-Konsolen) und die Güte der "
            "Authentifizierungsmittel.",
        ),
        Mapping(
            "KONF.5.1",
            PARTIAL,
            WORDING,
            "Der Hinweis nennt ausdrücklich den Zugriff über Fernwartungsprotokolle. Leere Passwörter "
            "heben die Authentifizierung auf.",
            "Lokale Anmeldung, Bildschirmsperre und weitere Zugangswege.",
        ),
    ],
)
def ssh_empty_passwords(sys, cfg):
    config, na = _load(sys)
    if na:
        return na
    value, line = _setting(config, "permitemptypasswords")
    evidence = [line, *_match_note(config)]
    if yes(value):
        return failed(
            "SSH erlaubt die Anmeldung mit leerem Passwort.",
            evidence,
            "In /etc/ssh/sshd_config „PermitEmptyPasswords no“ setzen und sshd neu laden.",
        )
    if not config.reliable("permitemptypasswords"):
        return _unreliable(config, evidence)
    return passed("SSH lehnt leere Passwörter ab.", evidence)


@check(
    id="ssh-nur-schluessel",
    title="SSH-Anmeldung nur mit Schlüssel, nicht mit Passwort",
    mappings=[
        Mapping(
            "KONF.4.3",
            PARTIAL,
            INTERPRETATION,
            "Der Hinweis verlangt Authentifizierung nach der Praktik Berechtigung, „insbesondere die Verwendung "
            "aktueller kryptographischer Verfahren“. Schlüsselbasierte Anmeldung ist ein kryptographisches "
            "Authentifizierungsmittel und nimmt erratbare Passwörter von der Fernwartungsschnittstelle.",
            "Ob Schlüssel geschützt aufbewahrt werden, ob ein zweiter Faktor verlangt ist (BER.5.8, BER.5.9) "
            "und PAM-Module, die zusätzlich abfragen.",
        ),
    ],
)
def ssh_key_only(sys, cfg):
    config, na = _load(sys)
    if na:
        return na
    password, line_pw = _setting(config, "passwordauthentication")
    kbd, line_kbd = _setting(config, "kbdinteractiveauthentication")
    methods = config.explicit("authenticationmethods")
    evidence = [line_pw, line_kbd]
    if methods:
        evidence.append(f"sshd authenticationmethods = {methods}")
    evidence += _match_note(config)

    if methods and methods.lower() != "any":
        # Jede zulässige Kombination muss einen Schlüssel verlangen.
        combos = [combo.split(",") for combo in methods.split()]
        if all(any(m.startswith("publickey") for m in combo) for combo in combos):
            if not config.reliable("authenticationmethods"):
                return _unreliable(config, evidence)
            return passed("Jede zugelassene Anmeldemethode verlangt einen Schlüssel.", evidence)
    if password is None or kbd is None:
        return unknown("Wirksame Anmeldeeinstellungen nicht ermittelbar.", evidence, NEEDS_ROOT)
    if yes(password) or yes(kbd):
        which = "PasswordAuthentication" if yes(password) else "KbdInteractiveAuthentication"
        if not config.reliable("passwordauthentication"):
            return _unreliable(config, evidence)
        return failed(
            f"SSH lässt Anmeldung per Passwort zu ({which} ist aktiv).",
            evidence,
            "Schlüssel verteilen, dann „PasswordAuthentication no“ und „KbdInteractiveAuthentication no“ setzen "
            "(oder „AuthenticationMethods publickey“) und sshd neu laden.",
        )
    if not config.reliable("passwordauthentication"):
        return _unreliable(config, evidence)
    return passed("SSH nimmt nur Schlüssel an; Passwort-Anmeldung ist abgeschaltet.", evidence)


@check(
    id="ssh-root-login",
    title="Kein direkter Root-Login über SSH",
    mappings=[
        Mapping(
            "KONF.4.4",
            PARTIAL,
            INTERPRETATION,
            "Die Anforderung verlangt, Fernwartungsfunktionen einzuschränken. Der direkte Zugang des "
            "Superusers ist die weitreichendste Fernwartungsfunktion eines Linux-Systems.",
            "Andere Fernwartungswege; ob nach der Anmeldung Rechte personenbezogen erweitert werden.",
        ),
        Mapping(
            "BER.3.16",
            PARTIAL,
            INTERPRETATION,
            "„root“ ist keiner natürlichen Person zugeordnet. Melden sich mehrere Administrierende direkt als "
            "root an, wird es im Regelbetrieb zum Gruppenkonto im Sinne des Hinweises.",
            "Ob root tatsächlich von mehreren Personen genutzt wird. Bei genau einer administrierenden "
            "Person kann die Abweichung begründet akzeptiert werden.",
        ),
    ],
)
def ssh_root_login(sys, cfg):
    config, na = _load(sys)
    if na:
        return na
    value, line = _setting(config, "permitrootlogin")
    evidence = [line, *_match_note(config)]
    if value is None:
        return unknown("Wirksamer Wert von PermitRootLogin nicht ermittelbar.", evidence, NEEDS_ROOT)
    normalized = value.strip().lower()
    if normalized in ("no", "forced-commands-only"):
        if not config.reliable("permitrootlogin"):
            return _unreliable(config, evidence)
        return passed("Direkter Root-Login über SSH ist abgeschaltet.", evidence)
    if not config.reliable("permitrootlogin"):
        return _unreliable(config, evidence)
    detail = (
        "mit Schlüssel" if normalized in ("prohibit-password", "without-password") else "auch mit Passwort"
    )
    return failed(
        f"Direkter Root-Login über SSH ist möglich ({detail}).",
        evidence,
        "Persönliche Konten mit sudo verwenden und „PermitRootLogin no“ setzen.",
    )


@check(
    id="ssh-agent-weiterleitung",
    title="SSH-Server leitet keinen Authentisierungsagenten weiter",
    mappings=[
        Mapping(
            "KONF.4.1.1",
            PARTIAL,
            WORDING,
            "Der Umsetzungshinweis nennt wörtlich den Verzicht auf die Weiterleitung des "
            "SSH-Authentisierungsagenten.",
            "Client-Einstellungen der Nutzenden (ForwardAgent in ~/.ssh/config), Kerberos-Delegation und "
            "andere Formen der Weitergabe von Anmeldeinformationen.",
        ),
    ],
)
def ssh_agent_forwarding(sys, cfg):
    config, na = _load(sys)
    evidence: List[str] = []
    server_ok: Optional[bool] = None
    if config is not None:
        value, line = _setting(config, "allowagentforwarding")
        evidence.append(line)
        evidence += _match_note(config)
        if value is not None and config.reliable("allowagentforwarding"):
            server_ok = not yes(value)
    # Systemweite Client-Vorgabe: gilt, wenn dieses System selbst Verbindungen aufbaut.
    client_forward = _client_forward_agent(sys)
    if client_forward is not None:
        evidence.append(f"/etc/ssh/ssh_config(.d): ForwardAgent = {client_forward}")
    if config is None and client_forward is None:
        return na
    if client_forward and client_forward.lower() == "yes":
        return failed(
            "Die systemweite SSH-Client-Konfiguration leitet den Agenten weiter (ForwardAgent yes).",
            evidence,
            "„ForwardAgent yes“ aus /etc/ssh/ssh_config entfernen; für Sprungserver „ProxyJump“ verwenden.",
        )
    if server_ok is False:
        return failed(
            "Der SSH-Server erlaubt die Weiterleitung des Authentisierungsagenten.",
            evidence,
            "„AllowAgentForwarding no“ setzen; für Sprungserver „ProxyJump“ statt Agent-Weiterleitung verwenden.",
        )
    if config is not None and server_ok is None:
        return unknown("Wirksamer Wert von AllowAgentForwarding nicht ermittelbar.", evidence, NEEDS_ROOT)
    return passed("Agent-Weiterleitung ist abgeschaltet.", evidence)


def _client_forward_agent(sys) -> Optional[str]:
    value = None
    paths = ["/etc/ssh/ssh_config", *sys.glob("/etc/ssh/ssh_config.d/*.conf")]
    for path in paths:
        text = sys.read(path)
        if text is None:
            continue
        for raw in text.splitlines():
            line = raw.strip()
            if line.lower().startswith("forwardagent"):
                parts = re.split(r"[\s=]+", line, maxsplit=1)
                if len(parts) == 2 and value is None:
                    value = parts[1].strip()
    return value


@check(
    id="ssh-weiterleitungen",
    title="SSH-Server schränkt X11- und Port-Weiterleitung ein",
    mappings=[
        Mapping(
            "KONF.4.4",
            PARTIAL,
            INTERPRETATION,
            "Der Hinweis nennt als Beispiele Eingriffe über die Fernwartung wie Zwischenablage und das "
            "Einbinden von Geräten und Laufwerken. Bei SSH sind X11- und TCP-Weiterleitung die "
            "entsprechenden Zusatzfunktionen.",
            "Ob einzelne Weiterleitungen betrieblich benötigt und über Match-Blöcke gezielt erlaubt sind.",
        ),
    ],
)
def ssh_forwarding(sys, cfg):
    config, na = _load(sys)
    if na:
        return na
    x11, line_x11 = _setting(config, "x11forwarding")
    tcp, line_tcp = _setting(config, "allowtcpforwarding")
    evidence = [line_x11, line_tcp, *_match_note(config)]
    if x11 is None or tcp is None:
        return unknown("Wirksame Weiterleitungs-Einstellungen nicht ermittelbar.", evidence, NEEDS_ROOT)
    if not config.reliable("x11forwarding"):
        return _unreliable(config, evidence)
    problems = []
    if yes(x11):
        problems.append("X11Forwarding")
    if (tcp or "").lower() in ("yes", "all"):
        problems.append("AllowTcpForwarding")
    if problems:
        return failed(
            "Uneingeschränkt aktiv: " + ", ".join(problems) + ".",
            evidence,
            "„X11Forwarding no“ und „AllowTcpForwarding no“ (oder „local“) setzen; benötigte Ausnahmen "
            "gezielt in einem Match-Block erlauben.",
        )
    return passed("X11- und TCP-Weiterleitung sind eingeschränkt.", evidence)


# Verfahren, die OpenSSH selbst seit Jahren nicht mehr in der Vorgabe führt oder
# die auf MD5, SHA-1, RC4, DES oder 64-Bit-Prüfsummen beruhen. Bewusst eine
# Negativliste: kein Konformitätsnachweis nach BSI TR-02102-4.
WEAK = {
    "kexalgorithms": ["diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1"],
    "ciphers": ["3des-cbc", "des-cbc", "arcfour*", "blowfish-cbc", "cast128-cbc", "*-cbc", "rijndael-cbc@*"],
    "macs": ["hmac-md5*", "hmac-sha1*", "hmac-ripemd160*", "umac-64*"],
    "hostkeyalgorithms": ["ssh-dss*", "ssh-rsa", "ssh-rsa-cert-v01@openssh.com"],
    "pubkeyacceptedalgorithms": ["ssh-dss*", "ssh-rsa", "ssh-rsa-cert-v01@openssh.com"],
}
OPTION_NAMES = {
    "kexalgorithms": "KexAlgorithms",
    "ciphers": "Ciphers",
    "macs": "MACs",
    "hostkeyalgorithms": "HostKeyAlgorithms",
    "pubkeyacceptedalgorithms": "PubkeyAcceptedAlgorithms",
}


def weak_algorithms(key: str, value: str) -> List[str]:
    found = []
    for algorithm in (a.strip() for a in value.split(",")):
        if algorithm and any(fnmatch.fnmatchcase(algorithm, pattern) for pattern in WEAK[key]):
            if algorithm not in found:
                found.append(algorithm)
    return found


@check(
    id="ssh-kryptoverfahren",
    title="SSH-Server bietet keine veralteten Kryptoverfahren an",
    mappings=[
        Mapping(
            "KONF.2.2",
            PARTIAL,
            INTERPRETATION,
            "Die Anforderung verlangt kryptographische Verfahren nach anerkannten Standards. Geprüft wird "
            "eine Negativliste eindeutig veralteter SSH-Verfahren (SHA-1, MD5, RC4, DES, CBC, 64-Bit-MAC).",
            "Kein Abgleich mit der Positivliste der BSI TR-02102-4; andere Dienste (TLS, IPsec, "
            "Datenträgerverschlüsselung) sind nicht erfasst.",
        ),
    ],
)
def ssh_crypto(sys, cfg):
    config, na = _load(sys)
    if na:
        return na
    if config.source != SOURCE_EFFECTIVE:
        explicit = {k: config.explicit(k) for k in WEAK if config.explicit(k)}
        evidence = [f"sshd {k} = {v} (Quelle: Konfigurationsdateien)" for k, v in explicit.items()]
        weak_explicit = {
            k: weak_algorithms(k, v) for k, v in explicit.items() if not v.startswith(("-", "+", "^"))
        }
        weak_explicit = {k: v for k, v in weak_explicit.items() if v}
        added = {
            k: weak_algorithms(k, v[1:]) for k, v in explicit.items() if v.startswith(("+", "^"))
        }
        added = {k: v for k, v in added.items() if v}
        if weak_explicit or added:
            merged = {**weak_explicit, **added}
            return failed(
                "Veraltete Verfahren sind ausdrücklich konfiguriert: "
                + "; ".join(f"{OPTION_NAMES[k]}: {', '.join(v)}" for k, v in merged.items()),
                evidence,
                "Die genannten Verfahren aus der Konfiguration entfernen.",
            )
        return unknown(
            "Die wirksame Verfahrensliste liefert nur „sshd -T“; dafür sind Root-Rechte und ein installierter "
            "sshd nötig.",
            evidence,
            NEEDS_ROOT,
        )
    evidence, findings = [], {}
    for key in WEAK:
        value = config.explicit(key)
        if value is None and key == "pubkeyacceptedalgorithms":
            value = config.explicit("pubkeyacceptedkeytypes")  # Name vor OpenSSH 8.5
        if value is None:
            continue
        weak = weak_algorithms(key, value)
        evidence.append(f"sshd -T {key}: {len(value.split(','))} Verfahren, davon veraltet: {', '.join(weak) or 'keine'}")
        if weak:
            findings[key] = weak
    if not evidence:
        return unknown("„sshd -T“ lieferte keine Verfahrenslisten.", evidence)
    if findings:
        lines = [f"{OPTION_NAMES[k]} -{','.join(v)}" for k, v in findings.items()]
        return failed(
            "Der SSH-Server bietet veraltete Verfahren an: "
            + "; ".join(f"{OPTION_NAMES[k]}: {', '.join(v)}" for k, v in findings.items()),
            evidence,
            "In /etc/ssh/sshd_config ergänzen und sshd neu laden: " + " | ".join(lines),
        )
    return passed("Der SSH-Server bietet keines der veralteten Verfahren an.", evidence)


RSA_MIN_BITS = 3000


@check(
    id="ssh-hostschluessel",
    title="SSH-Hostschlüssel haben eine ausreichende Länge",
    mappings=[
        Mapping(
            "BER.7.2",
            PARTIAL,
            INTERPRETATION,
            "Die Anforderung verlangt Schlüssellängen nach einem anerkannten Standard und verweist auf "
            "BSI TR-02102. Geprüft wird: kein DSA-Hostschlüssel, RSA mindestens 3000 Bit (entspricht dem "
            "dort angestrebten Sicherheitsniveau von 120 Bit).",
            "Schlüssel der Nutzenden, Zertifikate, TLS-Schlüssel und der Erzeugungsprozess selbst. Den "
            "Schwellwert bitte gegen die aktuelle Fassung der TR-02102 prüfen.",
        ),
    ],
)
def ssh_hostkeys(sys, cfg):
    config, na = _load(sys)
    if na:
        return na
    pubkeys = sys.glob("/etc/ssh/ssh_host_*_key.pub")
    if not pubkeys:
        return unknown("Keine öffentlichen Hostschlüssel unter /etc/ssh gefunden.")
    if not sys.has_command("ssh-keygen"):
        return unknown("ssh-keygen ist nicht verfügbar; Schlüssellängen nicht ermittelbar.", pubkeys)
    evidence, problems = [], []
    for path in pubkeys:
        res = sys.run(["ssh-keygen", "-l", "-f", path])
        if res is None or res.rc != 0:
            evidence.append(f"{path}: nicht auswertbar")
            continue
        # Format: "3072 SHA256:... kommentar (RSA)"
        match = re.match(r"^(\d+)\s+\S+\s+.*\((\w[\w-]*)\)\s*$", res.stdout.strip().splitlines()[0])
        if not match:
            evidence.append(f"{path}: Ausgabe nicht verstanden")
            continue
        bits, kind = int(match.group(1)), match.group(2).upper()
        evidence.append(f"{path}: {kind} {bits} Bit")
        if kind == "DSA":
            problems.append(f"{path}: DSA")
        elif kind == "RSA" and bits < RSA_MIN_BITS:
            problems.append(f"{path}: RSA {bits} Bit")
    if problems:
        return failed(
            "Zu kurze oder veraltete Hostschlüssel: " + "; ".join(problems),
            evidence,
            "Neue Hostschlüssel erzeugen (z. B. „ssh-keygen -t ed25519“ oder „-t rsa -b 4096“), alte entfernen "
            "und die Clients über den Schlüsselwechsel informieren.",
        )
    if not any("Bit" in line for line in evidence):
        return unknown("Kein Hostschlüssel auswertbar.", evidence)
    return passed("Alle Hostschlüssel erfüllen die Mindestlänge.", evidence)
