"""Aktivierte Jails von fail2ban aus der Konfiguration lesen."""
from __future__ import annotations

import configparser
from typing import List, Optional

from ..system import System

CONFIG_DIR = "/etc/fail2ban"
TRUE = ("true", "1", "yes", "on")


def enabled_jails(sys: System) -> Optional[List[str]]:
    """Namen der aktivierten Jails; None, wenn keine Konfiguration lesbar ist.

    Reihenfolge wie bei fail2ban: jail.conf, jail.d/*.conf, jail.local,
    jail.d/*.local. Spätere Dateien überschreiben frühere.
    """
    paths = (
        [f"{CONFIG_DIR}/jail.conf"]
        + sorted(sys.glob(f"{CONFIG_DIR}/jail.d/*.conf"))
        + [f"{CONFIG_DIR}/jail.local"]
        + sorted(sys.glob(f"{CONFIG_DIR}/jail.d/*.local"))
    )
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    read_any = False
    for path in paths:
        text = sys.read(path)
        if text is None:
            continue
        try:
            parser.read_string(text, source=path)
        except configparser.Error:
            return None
        read_any = True
    if not read_any:
        return None
    jails = []
    for section in parser.sections():
        if section.upper() == "INCLUDES":
            continue
        if parser.get(section, "enabled", fallback="false").strip().lower() in TRUE:
            jails.append(section)
    return sorted(jails)
