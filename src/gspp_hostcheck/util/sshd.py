"""Wirksame Konfiguration des OpenSSH-Servers ermitteln."""
from __future__ import annotations

import shlex
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from ..system import ACCESS_DENIED, System

SSHD_CONFIG = "/etc/ssh/sshd_config"

# Vorgaben von OpenSSH (Upstream), soweit hier ausgewertet. Distributionen
# setzen abweichende Werte in der mitgelieferten Konfigurationsdatei; diese
# werden gelesen und haben Vorrang.
DEFAULTS: Dict[str, str] = {
    "permitrootlogin": "prohibit-password",
    "passwordauthentication": "yes",
    "kbdinteractiveauthentication": "yes",
    "permitemptypasswords": "no",
    "pubkeyauthentication": "yes",
    "x11forwarding": "no",
    "allowagentforwarding": "yes",
    "allowtcpforwarding": "yes",
    "loglevel": "INFO",
    "maxauthtries": "6",
    "usepam": "no",
}

ALIASES = {"challengeresponseauthentication": "kbdinteractiveauthentication"}

SOURCE_EFFECTIVE = "sshd -T"
SOURCE_FILES = "Konfigurationsdateien"


@dataclass
class SshdConfig:
    values: Dict[str, List[str]] = field(default_factory=dict)
    source: str = SOURCE_FILES
    has_match: bool = False
    # Mindestens eine eingebundene Datei war nicht lesbar: Werte können abweichen.
    incomplete: bool = False
    files: List[str] = field(default_factory=list)

    def explicit(self, key: str) -> Optional[str]:
        vals = self.values.get(key.lower())
        return vals[0] if vals else None

    def get(self, key: str) -> Optional[str]:
        """Wirksamer Wert oder OpenSSH-Vorgabe; None, wenn unbekannt."""
        key = key.lower()
        value = self.explicit(key)
        if value is not None:
            return value
        if self.source == SOURCE_EFFECTIVE:
            return None
        return DEFAULTS.get(key)

    def reliable(self, key: str) -> bool:
        """Kann dem Wert getraut werden?"""
        if self.source == SOURCE_EFFECTIVE:
            return True
        return not self.incomplete

    def origin(self, key: str) -> str:
        if self.source == SOURCE_EFFECTIVE:
            return SOURCE_EFFECTIVE
        if self.explicit(key) is not None:
            return SOURCE_FILES
        return "OpenSSH-Vorgabe (nicht gesetzt)"


def sshd_present(sys: System) -> bool:
    return sys.exists(SSHD_CONFIG)


def load_sshd(sys: System) -> Optional[SshdConfig]:
    """None, wenn kein OpenSSH-Server konfiguriert ist."""
    if not sshd_present(sys):
        return None
    if sys.commands_enabled and sys.is_root() and sys.has_command("sshd"):
        res = sys.run(["sshd", "-T"])
        if res is not None and res.rc == 0 and res.stdout.strip():
            return _parse_effective(res.stdout)
    config = SshdConfig()
    _parse_file(sys, SSHD_CONFIG, config, depth=0, in_match=[False])
    return config


def _parse_effective(text: str) -> SshdConfig:
    config = SshdConfig(source=SOURCE_EFFECTIVE)
    for line in text.splitlines():
        parts = line.strip().split(None, 1)
        if not parts:
            continue
        key = ALIASES.get(parts[0].lower(), parts[0].lower())
        value = parts[1].strip() if len(parts) > 1 else ""
        config.values.setdefault(key, []).append(value)
    return config


def _parse_file(sys: System, path: str, config: SshdConfig, depth: int, in_match: List[bool]) -> None:
    if depth > 8:
        return
    text = sys.read(path)
    if text is None:
        if sys.access(path) == ACCESS_DENIED:
            config.incomplete = True
        return
    config.files.append(path)
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        # "Key=Value" und "Key Value" sind beide zulässig.
        if "=" in line.split(None, 1)[0]:
            key, _, value = line.partition("=")
        else:
            key, _, value = line.partition(" ")
            if not value and "\t" in line:
                key, _, value = line.partition("\t")
        key = key.strip().lower()
        value = _strip_comment(value.strip().lstrip("=").strip())
        key = ALIASES.get(key, key)
        if key == "match":
            # Ab hier gelten Werte nur bedingt; "Match all" hebt die Bedingung auf.
            in_match[0] = value.strip().lower() != "all"
            if in_match[0]:
                config.has_match = True
            continue
        if key == "include":
            for pattern in _split_args(value):
                if not pattern.startswith("/"):
                    pattern = "/etc/ssh/" + pattern
                matches = sys.glob(pattern) if any(c in pattern for c in "*?[") else [pattern]
                for match in matches:
                    # Ein Match-Block in einer eingebundenen Datei endet mit dieser Datei.
                    outer = in_match[0]
                    _parse_file(sys, match, config, depth + 1, in_match)
                    in_match[0] = outer
            continue
        if in_match[0]:
            continue
        # sshd übernimmt je Schlüsselwort den zuerst gelesenen Wert.
        if key not in config.values:
            config.values[key] = [value.strip('"')]


def _strip_comment(value: str) -> str:
    if " #" in value:
        value = value.split(" #", 1)[0].rstrip()
    return value


def _split_args(value: str) -> List[str]:
    try:
        return shlex.split(value)
    except ValueError:
        return value.split()


def yes(value: Optional[str]) -> bool:
    return (value or "").strip().lower() == "yes"
