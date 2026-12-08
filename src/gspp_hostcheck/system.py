"""Zugriff auf das zu prüfende System.

Alle Prüfungen lesen ausschließlich über diese Schnittstelle. Das Werkzeug
schreibt nie auf das geprüfte System und ruft nur lesende Kommandos auf.

- ``HostSystem`` liest das laufende System (root="/") oder ein eingehängtes
  Dateisystem (root="/mnt/abbild"); Kommandos laufen nur bei root="/".
- ``FakeSystem`` hält Dateien und Kommandoausgaben im Speicher (Tests).
"""
from __future__ import annotations

import fnmatch
import glob as _glob
import os
import shutil
import stat as _stat
import subprocess
import time
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence, Tuple, Union

ACCESS_OK = "ok"
ACCESS_MISSING = "missing"
ACCESS_DENIED = "denied"

MAX_READ = 4 * 1024 * 1024


# Dateien unter /proc/sys lehnen einen einzelnen read() mit sehr großer Länge ab
# (ENOMEM, der Kernel reserviert dafür einen Puffer der angefragten Größe).
# Deshalb in kleinen Stücken bis höchstens MAX_READ lesen.
READ_CHUNK = 64 * 1024


def _read_limited(real: str) -> Optional[bytes]:
    try:
        with open(real, "rb") as handle:
            parts = []
            total = 0
            while total < MAX_READ:
                chunk = handle.read(min(READ_CHUNK, MAX_READ - total))
                if not chunk:
                    break
                parts.append(chunk)
                total += len(chunk)
    except OSError:
        return None
    return b"".join(parts)


@dataclass(frozen=True)
class FileStat:
    mode: int  # nur Berechtigungsbits (0o7777)
    uid: int
    gid: int
    is_dir: bool = False
    mtime: float = 0.0


@dataclass(frozen=True)
class CommandResult:
    rc: int
    stdout: str
    stderr: str = ""


class System:
    """Schnittstelle; siehe HostSystem und FakeSystem."""

    root_path = "/"

    def read(self, path: str) -> Optional[str]:
        raise NotImplementedError

    def access(self, path: str) -> str:
        raise NotImplementedError

    def stat(self, path: str) -> Optional[FileStat]:
        raise NotImplementedError

    def glob(self, pattern: str) -> List[str]:
        raise NotImplementedError

    def listdir(self, path: str) -> List[str]:
        raise NotImplementedError

    def run(self, argv: Sequence[str], timeout: float = 15.0) -> Optional[CommandResult]:
        raise NotImplementedError

    def is_root(self) -> bool:
        raise NotImplementedError

    def now(self) -> float:
        return time.time()

    def read_bytes(self, path: str) -> Optional[bytes]:
        raise NotImplementedError

    def disk_usage(self, path: str) -> Optional[Tuple[int, int]]:
        """(Gesamtgröße, frei für unprivilegierte Prozesse) in Byte oder None."""
        raise NotImplementedError

    @property
    def commands_enabled(self) -> bool:
        raise NotImplementedError

    # Bequeme Helfer -------------------------------------------------------
    def exists(self, path: str) -> bool:
        return self.access(path) != ACCESS_MISSING

    def read_lines(self, path: str) -> List[str]:
        text = self.read(path)
        return text.splitlines() if text is not None else []

    def read_first(self, paths: Iterable[str]) -> Tuple[Optional[str], Optional[str]]:
        for path in paths:
            text = self.read(path)
            if text is not None:
                return path, text
        return None, None

    def has_command(self, name: str) -> bool:
        raise NotImplementedError


def _resolve_in_root(root: str, path: str, max_links: int = 40) -> str:
    """Löst einen Pfad innerhalb eines eingehängten Dateisystems auf, wie chroot es täte.

    Verweise mit absolutem Ziel oder „..“ würden sonst auf Dateien des prüfenden
    Rechners zeigen: Das Ergebnis wäre falsch, und ein präpariertes Abbild könnte
    fremde Dateien in den Bericht ziehen.
    """
    pending = [part for part in path.split("/") if part and part != "."]
    resolved: List[str] = []
    links = 0
    while pending:
        part = pending.pop(0)
        if part == "..":
            if resolved:
                resolved.pop()
            continue
        candidate = os.path.join(root, *resolved, part)
        if os.path.islink(candidate):
            links += 1
            if links > max_links:
                return os.path.join(root, ".gspp-hostcheck-verweisschleife")
            target = os.readlink(candidate)
            if target.startswith("/"):
                resolved = []
            pending = [p for p in target.split("/") if p and p != "."] + pending
            continue
        resolved.append(part)
    return os.path.join(root, *resolved)


class HostSystem(System):
    def __init__(self, root: str = "/") -> None:
        self.root_path = os.path.abspath(root)
        self._live = self.root_path == "/"
        # Für Berichte: der Pfad, wie er angegeben wurde.
        self.root_display = "/" if self._live else root

    def _real(self, path: str) -> str:
        if not path.startswith("/"):
            raise ValueError(f"absoluter Pfad erwartet: {path}")
        if self._live:
            return path
        return _resolve_in_root(self.root_path, path)

    def read(self, path: str) -> Optional[str]:
        real = self._real(path)
        data = _read_limited(real)
        if data is None:
            return None
        return data.decode("utf-8", errors="replace")

    def read_bytes(self, path: str) -> Optional[bytes]:
        return _read_limited(self._real(path))

    def access(self, path: str) -> str:
        real = self._real(path)
        if not os.path.lexists(real):
            # lexists scheitert auch, wenn ein Elternverzeichnis nicht lesbar ist.
            parent = os.path.dirname(real)
            while parent and parent != "/" and not os.path.lexists(parent):
                parent = os.path.dirname(parent)
            if parent and os.path.isdir(parent) and not os.access(parent, os.X_OK):
                return ACCESS_DENIED
            return ACCESS_MISSING
        if os.path.isdir(real):
            return ACCESS_OK if os.access(real, os.R_OK | os.X_OK) else ACCESS_DENIED
        return ACCESS_OK if os.access(real, os.R_OK) else ACCESS_DENIED

    def stat(self, path: str) -> Optional[FileStat]:
        try:
            info = os.stat(self._real(path))
        except OSError:
            return None
        return FileStat(
            mode=_stat.S_IMODE(info.st_mode),
            uid=info.st_uid,
            gid=info.st_gid,
            is_dir=_stat.S_ISDIR(info.st_mode),
            mtime=info.st_mtime,
        )

    def glob(self, pattern: str) -> List[str]:
        if self._live:
            return sorted(_glob.glob(pattern))
        # Den festen Teil vor dem ersten Platzhalter im Abbild auflösen, darunter suchen
        # und die Treffer wieder unter dem angefragten Pfad melden.
        parts = pattern.split("/")
        first = next((i for i, part in enumerate(parts) if _glob.has_magic(part)), len(parts))
        prefix = "/".join(parts[:first]) or "/"
        rest = "/".join(parts[first:])
        base = self._real(prefix)
        if not rest:
            return [prefix] if os.path.lexists(base) else []
        hits = _glob.glob(os.path.join(_glob.escape(base), rest))
        return sorted(prefix.rstrip("/") + "/" + os.path.relpath(hit, base) for hit in hits)

    def disk_usage(self, path: str) -> Optional[Tuple[int, int]]:
        if not self._live:
            return None
        try:
            info = os.statvfs(path)
        except OSError:
            return None
        return info.f_blocks * info.f_frsize, info.f_bavail * info.f_frsize

    def listdir(self, path: str) -> List[str]:
        try:
            return sorted(os.listdir(self._real(path)))
        except OSError:
            return []

    @property
    def commands_enabled(self) -> bool:
        return self._live

    def has_command(self, name: str) -> bool:
        return self._live and _which(name) is not None

    def run(self, argv: Sequence[str], timeout: float = 15.0) -> Optional[CommandResult]:
        ensure_read_only(argv)
        if not self._live:
            return None
        binary = _which(argv[0])
        if binary is None:
            return None
        env = dict(os.environ, LC_ALL="C", LANG="C")
        try:
            done = subprocess.run(
                [binary, *argv[1:]],
                capture_output=True,
                text=True,
                timeout=timeout,
                env=env,
                stdin=subprocess.DEVNULL,
                errors="replace",
            )
        except (subprocess.TimeoutExpired, OSError):
            return None
        return CommandResult(done.returncode, done.stdout, done.stderr)

    def is_root(self) -> bool:
        return self._live and os.geteuid() == 0


# Das Werkzeug liest nur. Ausgeführt werden ausschließlich diese Aufrufe (Vergleich
# über den Anfang der Argumentliste); alles andere lehnt System.run ab. Wer eine
# Prüfung ergänzt, die ein weiteres Kommando braucht, muss es hier eintragen und
# begründen können, dass es nichts verändert.
READ_ONLY_COMMANDS: Tuple[Tuple[str, ...], ...] = (
    ("systemctl", "is-active"),
    ("systemctl", "is-enabled"),
    ("systemd-detect-virt", "--container"),
    ("systemd-detect-virt", "--vm"),
    ("sshd", "-T"),
    ("ssh-keygen", "-l", "-f"),
    ("apt-config", "dump"),
    ("apt-get", "-s"),  # Simulation
    ("dnf", "-C", "-q", "check-update"),  # nur lokaler Cache
    ("dnf5", "-C", "-q", "check-update"),
    ("needs-restarting", "-r"),
    ("nft", "list", "ruleset"),
    ("iptables", "-S"),
    ("ip6tables", "-S"),
    ("auditctl", "-l"),
    ("lsblk", "--json"),
    ("docker", "ps"),
    ("docker", "inspect"),
    ("mokutil", "--sb-state"),
)


class CommandNotAllowed(Exception):
    pass


def ensure_read_only(argv: Sequence[str]) -> None:
    argv = tuple(argv)
    if not any(argv[: len(prefix)] == prefix for prefix in READ_ONLY_COMMANDS):
        raise CommandNotAllowed("Kommando steht nicht auf der Liste lesender Aufrufe: " + " ".join(argv))


_SBIN = ("/usr/local/sbin", "/usr/sbin", "/sbin")


def _which(name: str) -> Optional[str]:
    path = os.environ.get("PATH", "")
    extended = os.pathsep.join([path, *(_d for _d in _SBIN if _d not in path.split(os.pathsep))])
    return shutil.which(name, path=extended)


FakeFile = Union[str, Tuple[str, int], Tuple[str, int, int, int]]


class FakeSystem(System):
    """System im Speicher für Tests.

    files: Pfad -> Inhalt | (Inhalt, Modus) | (Inhalt, Modus, uid, gid).
           Inhalt ``None`` mit Modus bedeutet: vorhanden, aber nicht lesbar.
    dirs:  zusätzliche (leere) Verzeichnisse.
    commands: "kommando arg1 arg2" -> Ausgabe | (rc, Ausgabe).
    """

    def __init__(
        self,
        files: Optional[Dict[str, object]] = None,
        commands: Optional[Dict[str, object]] = None,
        dirs: Iterable[str] = (),
        root: bool = True,
        mtimes: Optional[Dict[str, float]] = None,
        now: float = 1_800_000_000.0,
        disk: Optional[Dict[str, Tuple[int, int]]] = None,
    ) -> None:
        self._files: Dict[str, Tuple[Optional[str], int, int, int]] = {}
        for path, spec in (files or {}).items():
            if isinstance(spec, tuple):
                content = spec[0]
                mode = spec[1] if len(spec) > 1 else 0o644
                uid = spec[2] if len(spec) > 2 else 0
                gid = spec[3] if len(spec) > 3 else 0
            else:
                content, mode, uid, gid = spec, 0o644, 0, 0
            self._files[path] = (content, mode, uid, gid)
        self._dirs = set(dirs)
        for path in self._files:
            parent = os.path.dirname(path)
            while parent and parent != "/":
                self._dirs.add(parent)
                parent = os.path.dirname(parent)
        self._commands: Dict[str, Tuple[int, str]] = {}
        for key, value in (commands or {}).items():
            if isinstance(value, tuple):
                self._commands[key] = (int(value[0]), str(value[1]))
            else:
                self._commands[key] = (0, str(value))
        self._root = root
        self._mtimes = dict(mtimes or {})
        self._now = now
        self._disk = dict(disk or {})
        self.calls: List[str] = []

    def now(self) -> float:
        return self._now

    def disk_usage(self, path: str) -> Optional[Tuple[int, int]]:
        return self._disk.get(path)

    def read(self, path: str) -> Optional[str]:
        entry = self._files.get(path)
        return entry[0] if entry else None

    def read_bytes(self, path: str) -> Optional[bytes]:
        text = self.read(path)
        return text.encode("latin-1") if text is not None else None

    def access(self, path: str) -> str:
        if path in self._files:
            return ACCESS_OK if self._files[path][0] is not None else ACCESS_DENIED
        if path in self._dirs or path == "/":
            return ACCESS_OK
        return ACCESS_MISSING

    def stat(self, path: str) -> Optional[FileStat]:
        if path in self._files:
            _, mode, uid, gid = self._files[path]
            return FileStat(mode, uid, gid, False, self._mtimes.get(path, self._now))
        if path in self._dirs:
            return FileStat(0o755, 0, 0, True, self._mtimes.get(path, self._now))
        return None

    def glob(self, pattern: str) -> List[str]:
        candidates = list(self._files) + list(self._dirs)
        depth = pattern.count("/")
        return sorted(p for p in candidates if p.count("/") == depth and fnmatch.fnmatchcase(p, pattern))

    def listdir(self, path: str) -> List[str]:
        prefix = path.rstrip("/") + "/"
        names = set()
        for candidate in list(self._files) + list(self._dirs):
            if candidate.startswith(prefix):
                names.add(candidate[len(prefix):].split("/")[0])
        return sorted(names)

    @property
    def commands_enabled(self) -> bool:
        return True

    def has_command(self, name: str) -> bool:
        return any(key == name or key.startswith(name + " ") for key in self._commands)

    def run(self, argv: Sequence[str], timeout: float = 15.0) -> Optional[CommandResult]:
        ensure_read_only(argv)
        key = " ".join(argv)
        self.calls.append(key)
        if key in self._commands:
            rc, out = self._commands[key]
            return CommandResult(rc, out)
        return None

    def is_root(self) -> bool:
        return self._root
