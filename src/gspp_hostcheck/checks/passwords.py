"""Passwortregeln und Anmeldeversuche (PAM, login.defs)."""
from __future__ import annotations

import re
from typing import Dict, List, Optional

from ..registry import check
from ..util.conf import find_pam_module, pam_arg, pam_lines, parse_keyvalue, systemd_conf
from ..util.fail2ban import enabled_jails
from ..util.sshd import load_sshd
from ..util.systemd import any_unit_on
from .accounts import _usable_hash, parse_shadow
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

PASSWORD_STACKS = ("/etc/pam.d/common-password", "/etc/pam.d/system-auth", "/etc/pam.d/password-auth")
AUTH_STACKS = (
    "/etc/pam.d/common-auth",
    "/etc/pam.d/system-auth",
    "/etc/pam.d/password-auth",
    "/etc/pam.d/sshd",
    "/etc/pam.d/login",
)


def _stack(sys, files):
    present = [f for f in files if sys.exists(f)]
    return present, pam_lines(sys, present)


def _conf_with_dropins(sys, main: str, dropin_glob: str) -> Dict[str, str]:
    values: Dict[str, str] = {}
    for path in [main, *sys.glob(dropin_glob)]:
        text = sys.read(path)
        if text is not None:
            values.update(parse_keyvalue(text))
    return values


@check(
    id="passwort-trivial",
    title="Triviale Passwörter werden beim Setzen abgelehnt",
    mappings=[
        Mapping(
            "BER.6.3",
            PARTIAL,
            INTERPRETATION,
            "Die Anforderung verlangt, Trivialpasswörter zu blockieren; der Hinweis nennt Wörterbuchangriffe "
            "und einfache Folgen. Geprüft wird, ob beim Ändern lokaler Passwörter ein Qualitätsmodul mit "
            "Wörterbuchprüfung greift (pam_pwquality, pam_passwdqc).",
            "Abgleich mit Leak-Datenbanken, Passwörter in Anwendungen und Verzeichnisdiensten sowie von root "
            "gesetzte Passwörter, sofern das Modul sie nicht erzwingt.",
        ),
    ],
)
def password_quality(sys, cfg):
    files, lines = _stack(sys, PASSWORD_STACKS)
    if not files:
        return unknown("Keine PAM-Passwortkonfiguration gefunden (common-password, system-auth, password-auth).")
    evidence = ["Ausgewertet: " + ", ".join(files)]
    quality = find_pam_module(lines, "pam_pwquality.so", "password")
    if quality:
        settings = _conf_with_dropins(sys, "/etc/security/pwquality.conf", "/etc/security/pwquality.conf.d/*.conf")
        dictcheck = pam_arg(quality[0][4], "dictcheck") or settings.get("dictcheck", "1")
        minlen = pam_arg(quality[0][4], "minlen") or settings.get("minlen", "8")
        evidence.append(f"pam_pwquality aktiv ({quality[0][0]}): dictcheck = {dictcheck}, minlen = {minlen}")
        if dictcheck.strip() == "0":
            return failed(
                "pam_pwquality ist aktiv, die Wörterbuchprüfung aber abgeschaltet (dictcheck = 0).",
                evidence,
                "In /etc/security/pwquality.conf „dictcheck = 1“ setzen.",
            )
        return passed("pam_pwquality lehnt Wörterbuch- und Trivialpasswörter ab.", evidence)
    for module in ("pam_passwdqc.so", "pam_cracklib.so"):
        found = find_pam_module(lines, module, "password")
        if found:
            evidence.append(f"{module} aktiv ({found[0][0]})")
            return passed(f"{module} prüft neue Passwörter.", evidence)
    return failed(
        "Beim Setzen lokaler Passwörter greift kein Qualitätsmodul.",
        evidence,
        "„libpam-pwquality“ (Debian/Ubuntu) bzw. „libpwquality“ installieren und in den Passwort-Stack aufnehmen.",
    )


@check(
    id="passwort-wiederverwendung",
    title="Früher verwendete Passwörter werden abgelehnt",
    mappings=[
        Mapping(
            "BER.6.2",
            PARTIAL,
            WORDING,
            "Der Hinweis beschreibt das Blockieren als technische Sperre, die ein neues Passwort mit einer "
            "Anzahl früherer Passwörter vergleicht. Geprüft wird die Passwort-Historie in PAM.",
            "Gleiche Passwörter auf mehreren Systemen (im Hinweis: identische lokale Administratorpasswörter) "
            "und die Wiederverwendung über verschiedene Dienste hinweg.",
        ),
    ],
)
def password_history(sys, cfg):
    files, lines = _stack(sys, PASSWORD_STACKS)
    if not files:
        return unknown("Keine PAM-Passwortkonfiguration gefunden (common-password, system-auth, password-auth).")
    evidence = ["Ausgewertet: " + ", ".join(files)]
    history = find_pam_module(lines, "pam_pwhistory.so", "password")
    if history:
        settings = parse_keyvalue(sys.read("/etc/security/pwhistory.conf") or "")
        remember = pam_arg(history[0][4], "remember") or settings.get("remember", "10")
        evidence.append(f"pam_pwhistory aktiv ({history[0][0]}): remember = {remember}")
        try:
            if int(remember) < 1:
                return failed("pam_pwhistory ist aktiv, merkt sich aber kein Passwort (remember = 0).", evidence,
                              "„remember“ auf einen Wert ab 1 setzen.")
        except ValueError:
            pass
        return passed(f"Die letzten {remember} Passwörter werden abgelehnt.", evidence)
    for entry in find_pam_module(lines, "pam_unix.so", "password"):
        remember = pam_arg(entry[4], "remember")
        if remember and remember.isdigit() and int(remember) > 0:
            evidence.append(f"pam_unix ({entry[0]}): remember = {remember}")
            return passed(f"Die letzten {remember} Passwörter werden abgelehnt.", evidence)
    return failed(
        "Es ist keine Passwort-Historie eingerichtet.",
        evidence,
        "pam_pwhistory in den Passwort-Stack aufnehmen, z. B. „password required pam_pwhistory.so remember=10 "
        "use_authtok“ vor pam_unix.",
    )


NO_EXPIRY = 99999


@check(
    id="passwort-wechselzwang",
    title="Passwörter laufen nicht nach festem Intervall ab",
    mappings=[
        Mapping(
            "BER.6.5",
            PARTIAL,
            WORDING,
            "Die Anforderung verlangt Passwortwechsel ausschließlich anlassbezogen; der Hinweis grenzt das "
            "ausdrücklich vom periodisch erzwungenen Wechsel ab. Geprüft wird, ob das System ein Höchstalter "
            "für Passwörter erzwingt.",
            "Ob bei einem Anlass tatsächlich gewechselt wird, sowie Richtlinien in Verzeichnisdiensten. "
            "Achtung: Andere Härtungskataloge (z. B. CIS) verlangen das Gegenteil.",
        ),
    ],
)
def password_rotation(sys, cfg):
    login_defs = sys.read("/etc/login.defs")
    evidence: List[str] = []
    max_days: Optional[int] = None
    if login_defs is not None:
        for line in login_defs.splitlines():
            match = re.match(r"^\s*PASS_MAX_DAYS\s+(-?\d+)", line)
            if match:
                max_days = int(match.group(1))
        evidence.append(f"/etc/login.defs PASS_MAX_DAYS = {max_days if max_days is not None else 'nicht gesetzt'}")
    forced_default = max_days is not None and 0 < max_days < NO_EXPIRY

    shadow = parse_shadow(sys)
    forced_accounts: List[str] = []
    if shadow is not None:
        for fields in shadow:
            if len(fields) > 4 and _usable_hash(fields[1]) and fields[4].strip().isdigit():
                if 0 < int(fields[4]) < NO_EXPIRY:
                    forced_accounts.append(f"{fields[0]} ({fields[4]} Tage)")
        evidence.append(
            "/etc/shadow: Konten mit Passwort und Höchstalter: " + (", ".join(forced_accounts) or "keine")
        )
    if forced_default or forced_accounts:
        parts = []
        if forced_default:
            parts.append(f"Vorgabe für neue Konten: {max_days} Tage")
        if forced_accounts:
            parts.append("betroffene Konten: " + ", ".join(forced_accounts))
        return failed(
            "Das System erzwingt einen periodischen Passwortwechsel (" + "; ".join(parts) + ").",
            evidence,
            "In /etc/login.defs „PASS_MAX_DAYS 99999“ setzen und für bestehende Konten „chage -M 99999 NAME“ "
            "ausführen; Wechsel stattdessen bei Verdacht auf Kompromittierung anstoßen.",
        )
    if login_defs is None and shadow is None:
        return unknown("Weder /etc/login.defs noch /etc/shadow sind lesbar.", evidence, NEEDS_ROOT)
    if shadow is None:
        return unknown(
            "Die Vorgabe erzwingt keinen Wechsel; die einzelnen Konten in /etc/shadow sind nicht lesbar.",
            evidence,
            NEEDS_ROOT,
        )
    return passed("Kein Konto und keine Vorgabe erzwingt einen periodischen Passwortwechsel.", evidence)


ADDRESS_GUARDS = ("fail2ban.service", "crowdsec.service", "sshguard.service")
LOCKOUT_UNITS = ADDRESS_GUARDS  # früherer Name


def _pam_lockout(sys):
    """(wirksame PAM-Mechanismen, Belege, ausgewertete Dateien)."""
    files, lines = _stack(sys, AUTH_STACKS)
    evidence: List[str] = []
    if files:
        evidence.append("PAM ausgewertet: " + ", ".join(files))
    faillock = find_pam_module(lines, "pam_faillock.so", "auth")
    tally = find_pam_module(lines, "pam_tally2.so", "auth")
    mechanisms: List[str] = []
    if faillock:
        settings = parse_keyvalue(sys.read("/etc/security/faillock.conf") or "")
        deny = pam_arg(faillock[0][4], "deny") or settings.get("deny", "3")
        unlock = pam_arg(faillock[0][4], "unlock_time") or settings.get("unlock_time", "600")
        evidence.append(f"pam_faillock aktiv ({faillock[0][0]}): deny = {deny}, unlock_time = {unlock} s")
        if deny.strip() != "0":
            mechanisms.append("pam_faillock")
    if tally:
        deny = pam_arg(tally[0][4], "deny")
        evidence.append(f"pam_tally2 aktiv ({tally[0][0]}): deny = {deny or 'nicht gesetzt'}")
        if deny and deny != "0":
            mechanisms.append("pam_tally2")
    return mechanisms, evidence, files


@check(
    id="anmeldeversuche-begrenzt",
    title="Fehlgeschlagene Anmeldeversuche über das Netz führen zu einer vorübergehenden Sperre",
    mappings=[
        Mapping(
            "BER.3.10",
            PARTIAL,
            WORDING,
            "Die Anforderung verlangt, weitere Anmeldeversuche nach einem Schwellwert vorübergehend zu "
            "blockieren; der Hinweis nennt neben der lokalen Anmeldung den Zugriff über Fernwartungsprotokolle. "
            "Geprüft wird für Anmeldungen über das Netz, ob pam_faillock greift oder ein Dienst mit mindestens "
            "einer aktivierten Regel Angreifer-Adressen sperrt (fail2ban, CrowdSec, sshguard).",
            "Den konkreten Schwellwert der Institution, Anmeldungen an Anwendungen (BER.3.11) und welche Dienste "
            "ein Adresssperr-Dienst überwacht. Ein solcher Dienst sperrt Absender-Adressen, keine Konten: "
            "Versuche von vielen Adressen greifen weiter. Die lokale Anmeldung bewertet die Prüfung "
            "„anmeldeversuche-lokal“.",
        ),
    ],
)
def login_attempt_limit(sys, cfg):
    mechanisms, evidence, files = _pam_lockout(sys)
    on, units = any_unit_on(sys, ADDRESS_GUARDS)
    for unit in units:
        if unit != "fail2ban.service":
            mechanisms.append(unit)
            continue
        jails = enabled_jails(sys)
        if jails is None:
            evidence.append("fail2ban läuft; die aktivierten Jails waren nicht feststellbar.")
            mechanisms.append(unit)
        elif jails:
            evidence.append("fail2ban läuft, aktivierte Jails: " + ", ".join(jails))
            mechanisms.append(f"fail2ban (Jails: {', '.join(jails)})")
        else:
            evidence.append("fail2ban läuft, aber kein Jail ist aktiviert: Es wird nichts gesperrt.")
    others = [unit for unit in units if unit != "fail2ban.service"]
    if others:
        evidence.append("Aktiv: " + ", ".join(others))
    sshd = load_sshd(sys)
    if sshd is not None:
        evidence.append(
            f"sshd MaxAuthTries = {sshd.get('maxauthtries') or 'unbekannt'} (begrenzt Versuche je Verbindung, sperrt nicht)"
        )
    if mechanisms:
        return passed("Sperre nach Fehlversuchen über das Netz eingerichtet: " + ", ".join(mechanisms), evidence)
    if not files and on is None:
        return unknown("Weder PAM-Konfiguration noch Dienstzustand auswertbar.", evidence)
    if on is None:
        evidence.append("Der Zustand von fail2ban, CrowdSec und sshguard war nicht feststellbar.")
    return failed(
        "Es ist keine vorübergehende Sperre nach Fehlversuchen über das Netz eingerichtet.",
        evidence,
        "fail2ban mit einem Jail für die erreichbaren Dienste einrichten oder pam_faillock aktivieren.",
    )


@check(
    id="anmeldeversuche-lokal",
    title="Fehlgeschlagene Anmeldungen mit Passwort sperren das Konto vorübergehend",
    mappings=[
        Mapping(
            "BER.3.10",
            PARTIAL,
            WORDING,
            "Der Hinweis bezieht die Anforderung ausdrücklich auch auf die lokale Anmeldung. Ein Dienst, der "
            "Absender-Adressen sperrt, greift dort nicht. Geprüft wird, ob PAM das Konto nach Fehlversuchen "
            "vorübergehend sperrt (pam_faillock); das gilt für Konsole, su, sudo und Passwort-Anmeldungen "
            "über PAM-Dienste.",
            "Den konkreten Schwellwert der Institution, Bildschirmsperren grafischer Oberflächen mit eigener "
            "Zählung und Anmeldungen, die PAM umgehen.",
        ),
    ],
)
def login_attempt_limit_local(sys, cfg):
    mechanisms, evidence, files = _pam_lockout(sys)
    if mechanisms:
        return passed("PAM sperrt das Konto nach Fehlversuchen: " + ", ".join(mechanisms), evidence)
    if not files:
        return unknown("Die PAM-Konfiguration war nicht auswertbar.", evidence)
    shadow = parse_shadow(sys)
    if shadow is not None and not any(_usable_hash(fields[1]) for fields in shadow if len(fields) > 1):
        evidence.append("/etc/shadow: Kein Konto hat ein Passwort, mit dem man sich anmelden kann.")
        return not_applicable("Kein Konto hat ein Passwort; eine Anmeldung mit Passwort ist nicht möglich.", evidence)
    return failed(
        "Anmeldungen mit Passwort (Konsole, su, sudo) werden nach Fehlversuchen nicht gesperrt.",
        evidence,
        "pam_faillock aktivieren (RHEL: „authselect enable-feature with-faillock“; Debian/Ubuntu: pam_faillock "
        "in common-auth und common-account eintragen). Dabei eine zweite Sitzung offen halten; ein Fehler in "
        "PAM sperrt alle aus. Ist das System vor fremdem Zugang zur Konsole geschützt, kann die Abweichung "
        "als Ausnahme begründet werden.",
    )


def _parse_seconds(value: str) -> Optional[int]:
    """systemd-Zeitspanne wie „15min“, „900“, „1h 30min“ in Sekunden."""
    value = value.strip().lower()
    if not value or value in ("infinity", "0"):
        return None
    if value.isdigit():
        return int(value)
    units = {"s": 1, "sec": 1, "second": 1, "seconds": 1, "m": 60, "min": 60, "minute": 60, "minutes": 60,
             "h": 3600, "hr": 3600, "hour": 3600, "hours": 3600, "d": 86400, "day": 86400, "days": 86400}
    total = 0
    for number, unit in re.findall(r"(\d+)\s*([a-z]*)", value):
        if unit not in units and unit != "":
            return None
        total += int(number) * units.get(unit, 1)
    return total or None


@check(
    id="sitzung-inaktivitaet",
    title="Untätige Sitzungen werden nach einer Frist gesperrt oder beendet",
    params=("inaktivitaet_max_sekunden",),
    mappings=[
        Mapping(
            "BER.3.12",
            PARTIAL,
            WORDING,
            "Der Hinweis lässt Bildschirmsperre oder Abmeldung zu und nennt 5 bis 15 Minuten. Geprüft wird "
            "die automatische Abmeldung untätiger Sitzungen: Shell-Zeitlimit (TMOUT), systemd-logind "
            "(StopIdleSessionSec) oder sshd (ChannelTimeout).",
            "Bildschirmsperren grafischer Oberflächen, Sitzungen in Anwendungen (BER.3.13) und Programme, "
            "die ein Shell-Zeitlimit umgehen (z. B. tmux, laufende Editoren).",
        ),
    ],
)
def session_idle(sys, cfg):
    limit = cfg.get_int("inaktivitaet_max_sekunden") or 900
    evidence: List[str] = [f"Soll: höchstens {limit} s"]
    candidates: List[int] = []

    paths = ["/etc/profile", "/etc/bash.bashrc", "/etc/bashrc", *sys.glob("/etc/profile.d/*.sh")]
    for path in paths:
        for line in sys.read_lines(path):
            match = re.match(r"^\s*(?:readonly\s+|export\s+|declare\s+-\w+\s+)*TMOUT=(\d+)", line)
            if match:
                seconds = int(match.group(1))
                evidence.append(f"{path}: TMOUT={seconds}")
                if seconds > 0:
                    candidates.append(seconds)

    conf, files = systemd_conf(sys, "logind.conf")
    stop_idle = conf.get("Login", {}).get("StopIdleSessionSec", "")
    if stop_idle:
        seconds = _parse_seconds(stop_idle)
        evidence.append(f"logind.conf StopIdleSessionSec = {stop_idle}")
        if seconds:
            candidates.append(seconds)

    sshd = load_sshd(sys)
    if sshd is not None:
        channel = sshd.explicit("channeltimeout")
        if channel and channel.lower() != "none":
            evidence.append(f"sshd ChannelTimeout = {channel}")
            for item in channel.split():
                kind, _, span = item.partition("=")
                if kind in ("session", "session:*", "*", "session:shell") and span:
                    seconds = _parse_seconds(span)
                    if seconds:
                        candidates.append(seconds)

    if not candidates:
        return failed(
            "Es ist keine automatische Abmeldung untätiger Sitzungen eingerichtet.",
            evidence,
            f"Zum Beispiel /etc/profile.d/tmout.sh mit „readonly TMOUT={limit}; export TMOUT“ anlegen oder in "
            "/etc/systemd/logind.conf „StopIdleSessionSec=15min“ setzen.",
        )
    best = min(candidates)
    if best > limit:
        return failed(
            f"Die kürzeste eingerichtete Frist beträgt {best} s und überschreitet das Soll von {limit} s.",
            evidence,
            f"Frist auf höchstens {limit} s senken.",
        )
    return passed(f"Untätige Sitzungen enden nach {best} s.", evidence)
