"""Konfiguration: Soll-Werte der Institution und dokumentierte Ausnahmen.

Viele Anforderungen des Katalogs enthalten Platzhalter wie „nach {einer
Frist}“. Diese Werte legt die Institution fest. Ohne Konfigurationsdatei
gelten die unten dokumentierten Vorgaben; wo der Katalog keinen Anhaltspunkt
gibt, bleibt der Wert leer und die Prüfung meldet „nicht feststellbar“.
"""
from __future__ import annotations

import configparser
from dataclasses import dataclass, field
from typing import Dict, List, Optional

SECTION_PARAMS = "parameter"
SECTION_ACCEPT = "ausnahmen"
SECTION_CHECKS = "pruefungen"

# name -> (Vorgabe, Erläuterung)
PARAMETERS: Dict[str, tuple] = {
    "inaktivitaet_max_sekunden": (
        "900",
        "BER.3.12 „nach {einer Frist}“: längste zulässige Inaktivität bis zur Sperre. "
        "Vorgabe 900 s; der Umsetzungshinweis nennt 5 bis 15 Minuten.",
    ),
    "log_aufbewahrung_tage": (
        "",
        "DET.3.2 „mindestens für {eine bestimmte Frist}“: Mindestaufbewahrung der Protokolle in Tagen. "
        "Leer: Die Frist wird nicht bewertet.",
    ),
    "log_speicher_frei_min_prozent": (
        "10",
        "DET.3.6: Mindestanteil freien Speichers auf dem Dateisystem der Protokolle.",
    ),
    "erlaubte_dns_server": (
        "",
        "KONF.4.2: von der Institution autorisierte DNS-Server (IP-Adressen, durch Komma getrennt). "
        "Leer: Die Prüfung listet die gefundenen Server und meldet „nicht feststellbar“.",
    ),
    "erlaubte_zeitquellen": (
        "",
        "KONF.4.5: autorisierte Zeitquellen (Namen oder Adressen, durch Komma getrennt). "
        "Leer: Die Prüfung listet die gefundenen Quellen und meldet „nicht feststellbar“.",
    ),
    "erlaubte_ports": (
        "",
        "KONF.2.4: benötigte, von außen erreichbare Dienste als Liste wie „22/tcp, 443/tcp“. "
        "Leer: Es werden nur bekannte Altprotokolle bewertet.",
    ),
}


@dataclass
class Config:
    params: Dict[str, str] = field(default_factory=dict)
    accept: Dict[str, str] = field(default_factory=dict)
    only: List[str] = field(default_factory=list)
    skip: List[str] = field(default_factory=list)
    path: Optional[str] = None

    def get(self, name: str) -> str:
        if name not in PARAMETERS:
            raise KeyError(f"unbekannter Parameter: {name}")
        value = self.params.get(name)
        return PARAMETERS[name][0] if value is None else value.strip()

    def get_int(self, name: str) -> Optional[int]:
        value = self.get(name)
        if value == "":
            return None
        try:
            return int(value)
        except ValueError as exc:
            raise ConfigError(f"Parameter {name}: ganze Zahl erwartet, gefunden „{value}“") from exc

    def get_list(self, name: str) -> List[str]:
        return _split(self.get(name))


class ConfigError(Exception):
    pass


def _split(value: str) -> List[str]:
    return [item.strip() for item in value.replace("\n", ",").split(",") if item.strip()]


def load_config(path: Optional[str]) -> Config:
    if path is None:
        return Config()
    parser = configparser.ConfigParser(interpolation=None, strict=True)
    parser.optionxform = str  # Prüfkennungen und Parameternamen unverändert lassen
    try:
        with open(path, encoding="utf-8") as handle:
            parser.read_file(handle)
    except OSError as exc:
        raise ConfigError(f"Konfigurationsdatei nicht lesbar: {exc}") from exc
    except configparser.Error as exc:
        raise ConfigError(f"Konfigurationsdatei fehlerhaft: {exc}") from exc

    known_sections = {SECTION_PARAMS, SECTION_ACCEPT, SECTION_CHECKS}
    for section in parser.sections():
        if section not in known_sections:
            raise ConfigError(f"unbekannter Abschnitt [{section}]; erlaubt: {', '.join(sorted(known_sections))}")

    config = Config(path=path)
    if parser.has_section(SECTION_PARAMS):
        for name, value in parser.items(SECTION_PARAMS):
            if name not in PARAMETERS:
                raise ConfigError(f"unbekannter Parameter „{name}“ in [{SECTION_PARAMS}]")
            config.params[name] = value
    if parser.has_section(SECTION_ACCEPT):
        for check_id, reason in parser.items(SECTION_ACCEPT):
            if not reason.strip():
                raise ConfigError(f"Ausnahme „{check_id}“ braucht eine Begründung")
            config.accept[check_id] = reason.strip()
    if parser.has_section(SECTION_CHECKS):
        for name, value in parser.items(SECTION_CHECKS):
            if name == "nur":
                config.only = _split(value)
            elif name == "ohne":
                config.skip = _split(value)
            else:
                raise ConfigError(f"unbekannter Eintrag „{name}“ in [{SECTION_CHECKS}]; erlaubt: nur, ohne")
    # Zahlen früh prüfen, damit Tippfehler nicht erst mitten im Lauf auffallen.
    for name in ("inaktivitaet_max_sekunden", "log_aufbewahrung_tage", "log_speicher_frei_min_prozent"):
        config.get_int(name)
    return config
