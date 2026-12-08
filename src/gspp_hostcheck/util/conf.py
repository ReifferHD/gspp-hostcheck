"""Kleine Parser für gängige Konfigurationsformate."""
from __future__ import annotations

import re
from typing import Dict, Iterable, List, Optional, Tuple

from ..system import System


def strip_comment(line: str, markers: str = "#") -> str:
    for marker in markers:
        if marker in line:
            line = line.split(marker, 1)[0]
    return line.strip()


def parse_keyvalue(text: str, sep: str = "=") -> Dict[str, str]:
    """KEY=VALUE je Zeile; spätere Zeilen überschreiben frühere."""
    result: Dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if sep not in line:
            continue
        key, _, value = line.partition(sep)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        else:
            value = strip_comment(value)
        result[key.strip()] = value
    return result


def parse_ini_sections(text: str) -> Dict[str, Dict[str, str]]:
    """INI im Stil von systemd: [Abschnitt] und Key=Value; späterer Wert gewinnt."""
    sections: Dict[str, Dict[str, str]] = {}
    current = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1].strip()
            sections.setdefault(current, {})
            continue
        if "=" in line:
            key, _, value = line.partition("=")
            sections.setdefault(current, {})[key.strip()] = value.strip()
    return sections


def systemd_conf(sys: System, name: str) -> Tuple[Dict[str, Dict[str, str]], List[str]]:
    """Liest z. B. journald.conf samt Drop-ins in der Reihenfolge von systemd.

    Rückgabe: (Abschnitte, gelesene Dateien).
    """
    merged: Dict[str, Dict[str, str]] = {}
    files: List[str] = []
    main_candidates = [f"/etc/systemd/{name}", f"/usr/lib/systemd/{name}", f"/lib/systemd/{name}"]
    for candidate in main_candidates:
        text = sys.read(candidate)
        if text is not None:
            _merge(merged, parse_ini_sections(text))
            files.append(candidate)
            break
    dropins: Dict[str, str] = {}
    for base in ("/usr/lib/systemd", "/lib/systemd", "/run/systemd", "/etc/systemd"):
        for path in sys.glob(f"{base}/{name}.d/*.conf"):
            dropins[path.rsplit("/", 1)[1]] = path  # spätere Basis überschreibt gleichnamige Datei
    for filename in sorted(dropins):
        text = sys.read(dropins[filename])
        if text is not None:
            _merge(merged, parse_ini_sections(text))
            files.append(dropins[filename])
    return merged, files


def _merge(target: Dict[str, Dict[str, str]], source: Dict[str, Dict[str, str]]) -> None:
    for section, values in source.items():
        target.setdefault(section, {}).update(values)


_APT_RE = re.compile(r'^\s*([A-Za-z0-9:_\-]+)\s+"([^"]*)"\s*;', re.MULTILINE)


def apt_settings(sys: System) -> Tuple[Dict[str, str], List[str]]:
    """Einfache „Schlüssel "Wert";“-Einträge aus /etc/apt/apt.conf(.d).

    Blockschreibweise (APT::Periodic { ... };) wird für die hier benötigten
    Schlüssel ebenfalls aufgelöst.
    """
    settings: Dict[str, str] = {}
    files: List[str] = []
    paths = sorted(sys.glob("/etc/apt/apt.conf.d/*"))
    if sys.exists("/etc/apt/apt.conf"):
        paths.append("/etc/apt/apt.conf")
    for path in paths:
        text = sys.read(path)
        if text is None:
            continue
        files.append(path)
        cleaned = "\n".join(_strip_apt_comment(line) for line in text.splitlines())
        for key, value in _APT_RE.findall(cleaned):
            settings[key] = value
        for block in re.finditer(r"([A-Za-z0-9:_\-]+)\s*\{(.*?)\}\s*;", cleaned, re.DOTALL):
            prefix = block.group(1)
            for key, value in _APT_RE.findall(block.group(2)):
                settings[f"{prefix}::{key}"] = value
    return settings, files


def _strip_apt_comment(line: str) -> str:
    stripped = line.strip()
    if stripped.startswith("//") or stripped.startswith("#"):
        return ""
    if "//" in line:
        # Kommentar nur außerhalb von Anführungszeichen abschneiden.
        out, in_quote = [], False
        i = 0
        while i < len(line):
            ch = line[i]
            if ch == '"':
                in_quote = not in_quote
            if not in_quote and line[i:i + 2] == "//":
                break
            out.append(ch)
            i += 1
        return "".join(out)
    return line


def pam_lines(sys: System, service_files: Iterable[str]) -> List[Tuple[str, str, str, str, str]]:
    """PAM-Zeilen als (Datei, Typ, Steuerung, Modul, Argumente); folgt @include und include/substack."""
    seen: set = set()
    result: List[Tuple[str, str, str, str, str]] = []

    def visit(path: str, depth: int) -> None:
        if path in seen or depth > 6:
            return
        seen.add(path)
        text = sys.read(path)
        if text is None:
            return
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("@include"):
                target = line.split(None, 1)[1].strip() if " " in line else ""
                if target:
                    visit(target if target.startswith("/") else f"/etc/pam.d/{target}", depth + 1)
                continue
            match = re.match(r"^(-?\w+)\s+(\[[^\]]*\]|\S+)\s+(\S+)\s*(.*)$", line)
            if not match:
                continue
            ptype, control, module, args = match.groups()
            ptype = ptype.lstrip("-")
            if control in ("include", "substack"):
                visit(module if module.startswith("/") else f"/etc/pam.d/{module}", depth + 1)
                continue
            result.append((path, ptype, control, module.rsplit("/", 1)[-1], strip_comment(args)))

    for path in service_files:
        visit(path, 0)
    return result


def find_pam_module(lines: List[Tuple[str, str, str, str, str]], module: str, ptype: Optional[str] = None):
    return [l for l in lines if l[3] == module and (ptype is None or l[1] == ptype)]


def pam_arg(args: str, name: str) -> Optional[str]:
    for token in args.split():
        if token == name:
            return ""
        if token.startswith(name + "="):
            return token.split("=", 1)[1]
    return None
