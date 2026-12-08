"""Zugangskonten, privilegierte Funktionen und Schutz der Authentifizierungsmittel."""
from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

from ..registry import check
from ..system import ACCESS_DENIED
from ..util.sshd import load_sshd, yes
from . import (
    INTERPRETATION,
    NEEDS_ROOT,
    PARTIAL,
    WORDING,
    Mapping,
    failed,
    not_applicable,
    passed,
    plural,
    unknown,
)


def parse_passwd(sys) -> List[Dict[str, str]]:
    entries = []
    for line in sys.read_lines("/etc/passwd"):
        parts = line.split(":")
        if len(parts) >= 7 and not line.startswith("#"):
            entries.append(
                {"name": parts[0], "pw": parts[1], "uid": parts[2], "gid": parts[3], "home": parts[5], "shell": parts[6]}
            )
    return entries


def parse_shadow(sys) -> Optional[List[List[str]]]:
    text = sys.read("/etc/shadow")
    if text is None:
        return None
    return [line.split(":") for line in text.splitlines() if line and not line.startswith("#") and ":" in line]


def _usable_hash(field: str) -> bool:
    """Hat das Konto ein Passwort, mit dem man sich anmelden kann?"""
    return bool(field) and not field.startswith(("!", "*"))


@check(
    id="konten-leeres-passwort",
    title="Kein Konto lässt sich ohne Passwort anmelden",
    mappings=[
        Mapping(
            "KONF.5.1",
            PARTIAL,
            WORDING,
            "Die Anforderung verlangt, den Zugriff auf das System zu authentifizieren. Ein Konto mit leerem "
            "Passwortfeld meldet sich ohne Authentifizierung an.",
            "Anmeldung über Verzeichnisdienste, Bildschirmsperre, Biometrie und die Güte vorhandener Passwörter.",
        ),
    ],
)
def accounts_empty_password(sys, cfg):
    passwd = parse_passwd(sys)
    if not passwd:
        return unknown("/etc/passwd ist nicht lesbar oder leer.")
    empty_passwd = [e["name"] for e in passwd if e["pw"] == ""]
    evidence = [f"/etc/passwd: {plural(len(passwd), 'Konto', 'Konten')}, davon mit leerem Passwortfeld: {len(empty_passwd)}"]
    shadow = parse_shadow(sys)
    if shadow is None:
        if empty_passwd:
            return failed(
                "Konten mit leerem Passwortfeld in /etc/passwd: " + ", ".join(empty_passwd),
                evidence,
                "Für diese Konten ein Passwort setzen oder sie sperren („passwd -l NAME“).",
            )
        return unknown("/etc/shadow ist nicht lesbar; leere Passwörter lassen sich nicht ausschließen.", evidence, NEEDS_ROOT)
    empty_shadow = [fields[0] for fields in shadow if len(fields) > 1 and fields[1] == ""]
    evidence.append(f"/etc/shadow: {plural(len(shadow), 'Eintrag', 'Einträge')}, davon mit leerem Passwort: {len(empty_shadow)}")
    names = sorted(set(empty_passwd + empty_shadow))
    if names:
        return failed(
            "Konten ohne Passwort: " + ", ".join(names),
            evidence,
            "Für diese Konten ein Passwort setzen oder sie sperren („passwd -l NAME“).",
        )
    return passed("Kein Konto hat ein leeres Passwort.", evidence)


@check(
    id="konten-uid0",
    title="Nur root hat die Benutzerkennung 0",
    mappings=[
        Mapping(
            "KONF.6.4",
            PARTIAL,
            INTERPRETATION,
            "Die Anforderung verlangt, privilegierte Funktionen einzuschränken. Jedes weitere Konto mit UID 0 "
            "hat uneingeschränkt alle privilegierten Funktionen und umgeht sudo und dessen Protokollierung.",
            "Privilegien über sudo, Capabilities, Gruppen wie docker oder setuid-Programme.",
        ),
    ],
)
def accounts_uid0(sys, cfg):
    passwd = parse_passwd(sys)
    if not passwd:
        return unknown("/etc/passwd ist nicht lesbar oder leer.")
    uid0 = [e["name"] for e in passwd if e["uid"] == "0"]
    evidence = ["/etc/passwd: Konten mit UID 0: " + (", ".join(uid0) or "keine")]
    extra = [name for name in uid0 if name != "root"]
    if extra:
        return failed(
            "Weitere Konten mit UID 0: " + ", ".join(extra),
            evidence,
            "Diesen Konten eine eigene UID geben und benötigte Rechte gezielt über sudo vergeben.",
        )
    return passed("Nur root hat die UID 0.", evidence)


SUDOERS_RULE = re.compile(r"^(?P<who>\S+)\s+\S+\s*=.*NOPASSWD\s*:\s*(?P<what>.+)$")
# „Defaults !authenticate“ schaltet die Passwortabfrage für alle Regeln im Geltungsbereich ab.
SUDOERS_NO_AUTH = re.compile(r"^Defaults\S*\s+(.*,\s*)?!authenticate\b")


@check(
    id="sudo-ohne-passwort",
    title="sudo verlangt für uneingeschränkte Rechte eine Authentifizierung",
    mappings=[
        Mapping(
            "KONF.6.4",
            PARTIAL,
            INTERPRETATION,
            "Die Anforderung verlangt, privilegierte Funktionen einzuschränken. Mit „NOPASSWD: ALL“ erhält "
            "jeder Prozess des Kontos ohne erneute Authentifizierung alle Rechte; Schadcode im Benutzerkontext "
            "ist damit sofort Systemverwalter.",
            "Gezielte NOPASSWD-Freigaben einzelner Kommandos (können ebenfalls zur Rechteausweitung taugen), "
            "Regeln aus Verzeichnisdiensten oder weiteren includedir-Ordnern, polkit-Regeln und andere Wege zu "
            "Root-Rechten.",
        ),
    ],
)
def sudo_nopasswd(sys, cfg):
    if not sys.exists("/etc/sudoers") and not sys.exists("/etc/sudoers.d"):
        return not_applicable("sudo ist nicht eingerichtet (/etc/sudoers fehlt).")
    # sudo ignoriert in sudoers.d Dateien mit Punkt im Namen oder Tilde am Ende.
    paths = ["/etc/sudoers"] + [
        p for p in sys.glob("/etc/sudoers.d/*") if not p.endswith("~") and "." not in p.rsplit("/", 1)[1]
    ]
    unreadable = [p for p in paths if sys.access(p) == ACCESS_DENIED]
    findings, evidence = [], []
    read_any = False
    for path in paths:
        text = sys.read(path)
        if text is None:
            continue
        read_any = True
        joined = text.replace("\\\n", " ")
        for raw in joined.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if SUDOERS_NO_AUTH.match(line):
                findings.append(f"{path}: {line.split()[0]} !authenticate")
                evidence.append(f"{path}: {line}")
                continue
            match = SUDOERS_RULE.match(line)
            if match and re.search(r"(^|[\s,:])ALL\s*(,|$)", match.group("what").strip()):
                findings.append(f"{path}: {match.group('who')}")
                evidence.append(f"{path}: {line}")
    if unreadable or not read_any:
        return unknown(
            "Die sudo-Konfiguration ist nicht vollständig lesbar.",
            evidence + [f"nicht lesbar: {p}" for p in unreadable],
            NEEDS_ROOT,
        )
    if findings:
        return failed(
            "Uneingeschränkte sudo-Rechte ohne Passwort: " + "; ".join(findings),
            evidence,
            "„NOPASSWD:“ entfernen oder auf die tatsächlich benötigten Kommandos beschränken.",
        )
    evidence.append(f"{plural(len(paths), 'Datei', 'Dateien')} gelesen, keine Regel mit „NOPASSWD: ALL“")
    return passed("Keine sudo-Regel gewährt alle Rechte ohne Passwort.", evidence)


def _home_owners(sys) -> Dict[str, str]:
    return {e["home"].rstrip("/"): e["uid"] for e in parse_passwd(sys) if e["home"].startswith("/")}


def _mode(mode: int) -> str:
    return f"{mode:04o}"


@check(
    id="authentifizierungsmittel-dateirechte",
    title="Dateien mit Authentifizierungsmitteln sind vor fremdem Zugriff geschützt",
    mappings=[
        Mapping(
            "BER.5.10",
            PARTIAL,
            WORDING,
            "Die Anforderung verlangt, den lesenden und schreibenden Zugriff auf Authentifizierungsmittel "
            "einzuschränken; der Hinweis nennt Passwörter, private Schlüssel, SSH-Schlüssel und Keytabs. "
            "Geprüft werden die Dateirechte der üblichen Ablageorte.",
            "API-Schlüssel und Token in Anwendungsdateien, Umgebungsvariablen, Passwortspeicher, Zertifikate "
            "außerhalb der Standardpfade und Zugriffe über ACLs oder sudo.",
        ),
    ],
)
def auth_file_permissions(sys, cfg):
    problems: List[str] = []
    checked = 0
    blocked: List[str] = []

    def inspect(path: str, forbidden: int, what: str, owner_uid: Optional[int] = 0) -> None:
        nonlocal checked
        info = sys.stat(path)
        if info is None:
            return
        checked += 1
        bad_bits = info.mode & forbidden
        if bad_bits:
            problems.append(f"{path} ({what}): Modus {_mode(info.mode)}, unzulässig: {_mode(bad_bits)}")
        if owner_uid is not None and info.uid != owner_uid:
            problems.append(f"{path} ({what}): gehört UID {info.uid}, erwartet {owner_uid}")

    for path in ("/etc/shadow", "/etc/gshadow", "/etc/shadow-", "/etc/gshadow-"):
        inspect(path, 0o027, "Passwort-Hashes")
    for path in ("/etc/passwd", "/etc/group"):
        inspect(path, 0o022, "Kontenverzeichnis")
    for path in sys.glob("/etc/ssh/ssh_host_*_key"):
        inspect(path, 0o027, "privater SSH-Hostschlüssel")
    inspect("/etc/krb5.keytab", 0o077, "Kerberos-Keytab")
    inspect("/etc/ssl/private", 0o007, "private TLS-Schlüssel")

    for home, uid in sorted(_home_owners(sys).items()):
        ssh_dir = f"{home}/.ssh"
        state = sys.access(ssh_dir)
        if state == ACCESS_DENIED:
            blocked.append(ssh_dir)
            continue
        if sys.stat(ssh_dir) is None:
            continue
        try:
            owner = int(uid)
        except ValueError:
            owner = None
        inspect(ssh_dir, 0o022, "SSH-Verzeichnis", None)
        for name in ("authorized_keys", "authorized_keys2"):
            inspect(f"{ssh_dir}/{name}", 0o022, "zugelassene SSH-Schlüssel", None)
        for key in sys.glob(f"{ssh_dir}/id_*"):
            if not key.endswith(".pub"):
                inspect(key, 0o077, "privater SSH-Schlüssel", owner)

    evidence = [f"{plural(checked, 'Datei geprüft', 'Dateien und Verzeichnisse geprüft')}"]
    if blocked:
        evidence.append("Nicht einsehbar: " + ", ".join(blocked[:10]) + (" …" if len(blocked) > 10 else ""))
    if problems:
        return failed(
            f"{plural(len(problems), 'Abweichung', 'Abweichungen')} bei den Dateirechten.",
            evidence + problems,
            "Rechte korrigieren, z. B. „chmod 640 /etc/shadow“, „chmod 600 ~/.ssh/id_*“, „chmod go-w ~/.ssh ~/.ssh/authorized_keys“.",
        )
    if checked == 0:
        return unknown("Keine der erwarteten Dateien gefunden.", evidence)
    if blocked:
        return unknown("Nicht alle Benutzerverzeichnisse waren einsehbar.", evidence, NEEDS_ROOT)
    return passed("Die geprüften Dateien sind vor fremdem Zugriff geschützt.", evidence)


KEY_TYPE = re.compile(r"^(ssh-(rsa|dss|ed25519)|ecdsa-sha2-[\w.-]+|sk-[\w.-]+@openssh\.com)(-cert-v01@openssh\.com)?$")
DEFAULT_KEY_FILES = ".ssh/authorized_keys .ssh/authorized_keys2"


def parse_authorized_keys(text: str) -> Tuple[List[Tuple[str, str, str]], int]:
    """(Liste aus (Typ, Schlüssel, Kommentar), Zahl der Einträge mit „cert-authority“)."""
    keys: List[Tuple[str, str, str]] = []
    authorities = 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        tokens = line.split()
        for index, token in enumerate(tokens[:-1]):
            if KEY_TYPE.match(token):
                if "cert-authority" in " ".join(tokens[:index]).lower():
                    authorities += 1
                else:
                    keys.append((token, tokens[index + 1], " ".join(tokens[index + 2 :])))
                break
    return keys, authorities


def _key_files(pattern: str, name: str, home: str) -> List[str]:
    paths = []
    for part in pattern.split():
        if part.lower() == "none":
            continue
        part = part.replace("%%", "\0").replace("%h", home).replace("%u", name).replace("\0", "%")
        paths.append(part if part.startswith("/") else f"{home.rstrip('/')}/{part}")
    return paths


@check(
    id="konten-gemeinsam-genutzt",
    title="Kein Konto lässt erkennbar mehrere Personen über SSH herein",
    mappings=[
        Mapping(
            "BER.3.16",
            PARTIAL,
            INTERPRETATION,
            "Ein Gruppenkonto ist laut Hinweis ein Zugangskonto, das mehrere natürliche Personen gemeinsam "
            "nutzen. Auf einem Linux-System zeigt sich das typischerweise daran, dass für ein Konto mehrere "
            "SSH-Schlüssel zugelassen sind. Geprüft wird, ob die Anmeldung über SSH nur mit Schlüssel möglich "
            "und je Konto höchstens ein Schlüssel zugelassen ist.",
            "Wem ein Schlüssel gehört: Mehrere Geräte einer Person sehen aus wie mehrere Personen, ein "
            "weitergegebener Schlüssel wie eine. Ebenso geteilte Passwörter, die lokale Anmeldung, der Wechsel "
            "in ein gemeinsames Konto mit su oder sudo und Konten in Anwendungen. Ein Fund führt deshalb nur "
            "zu „nicht feststellbar“.",
        ),
    ],
)
def accounts_shared(sys, cfg):
    sshd = load_sshd(sys)
    if sshd is None:
        return unknown(
            "Kein OpenSSH-Server konfiguriert; ob Konten gemeinsam genutzt werden, lässt sich ohne dieses Indiz nicht messen."
        )
    accounts = [e for e in parse_passwd(sys) if e["home"].startswith("/")]
    if not accounts:
        return unknown("/etc/passwd ist nicht lesbar oder leer.")
    evidence: List[str] = []
    if sshd.get("authorizedkeyscommand") not in (None, "", "none"):
        return unknown(
            "SSH bezieht die zugelassenen Schlüssel über ein Programm (AuthorizedKeysCommand); sie sind hier nicht einsehbar.",
            [f"sshd authorizedkeyscommand = {sshd.get('authorizedkeyscommand')}"],
        )
    pattern = sshd.get("authorizedkeysfile") or DEFAULT_KEY_FILES
    evidence.append(f"sshd authorizedkeysfile = {pattern}")

    counted: List[str] = []
    several: List[str] = []
    blocked: List[str] = []
    for entry in accounts:
        found: Dict[str, Tuple[str, str]] = {}
        authorities = 0
        for path in _key_files(pattern, entry["name"], entry["home"]):
            if sys.access(path) == ACCESS_DENIED or sys.access(path.rsplit("/", 1)[0]) == ACCESS_DENIED:
                blocked.append(path)
                continue
            text = sys.read(path)
            if text is None:
                continue
            keys, cas = parse_authorized_keys(text)
            authorities += cas
            for kind, blob, comment in keys:
                found.setdefault(blob, (kind, comment))
        if not found and not authorities:
            continue
        counted.append(f"{entry['name']} ({len(found)})")
        if len(found) > 1 or authorities:
            labels = [f"{kind} {comment}".strip() for kind, comment in found.values()]
            if authorities:
                labels.append(f"{authorities}× Zertifizierungsstelle (cert-authority)")
            several.append(f"{entry['name']}: " + "; ".join(labels))

    evidence.append("Konten mit zugelassenen SSH-Schlüsseln (Anzahl): " + (", ".join(counted) or "keine"))
    if several:
        return unknown(
            f"{plural(len(several), 'Konto lässt', 'Konten lassen')} mehrere SSH-Schlüssel zu; ob sie mehreren "
            "Personen gehören, ist nicht feststellbar.",
            evidence + several,
            "Je Person ein eigenes Konto anlegen. Gehören die Schlüssel einer Person (mehrere Geräte), die "
            "Prüfung als Ausnahme mit dieser Begründung eintragen.",
        )
    if blocked:
        evidence.append("Nicht einsehbar: " + ", ".join(blocked[:10]) + (" …" if len(blocked) > 10 else ""))
        return unknown("Die zugelassenen SSH-Schlüssel sind nicht für alle Konten einsehbar.", evidence, NEEDS_ROOT)
    password_login = [
        key for key in ("passwordauthentication", "kbdinteractiveauthentication") if yes(sshd.get(key)) or sshd.get(key) is None
    ]
    if password_login or not sshd.reliable("passwordauthentication"):
        evidence.append("Anmeldung mit Passwort möglich oder nicht sicher ausgeschlossen: " + (", ".join(password_login) or "Konfiguration unvollständig lesbar"))
        return unknown(
            "SSH lässt die Anmeldung mit Passwort zu; ein von mehreren Personen genutztes Passwort wäre nicht erkennbar.",
            evidence,
            "Anmeldung nur mit Schlüssel erlauben (siehe Prüfung „ssh-nur-schluessel“).",
        )
    return passed("SSH nimmt nur Schlüssel an, und kein Konto lässt mehr als einen Schlüssel zu.", evidence)
