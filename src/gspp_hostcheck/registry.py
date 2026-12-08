"""Verzeichnis aller Prüfungen."""
from __future__ import annotations

import importlib
from typing import Callable, Dict, List, Sequence, Tuple

from .model import Check, Mapping

_REGISTRY: Dict[str, Check] = {}

CHECK_MODULES = (
    "ssh",
    "updates",
    "firewall",
    "storage",
    "basisdienste",
    "accounts",
    "passwords",
    "logging_",
    "kernel",
    "malware",
    "peripherals",
    "isolation",
    "services",
    "backup",
)


def check(
    id: str,
    title: str,
    mappings: Sequence[Mapping],
    heuristic: bool = False,
    params: Tuple[str, ...] = (),
) -> Callable:
    def decorator(func: Callable) -> Callable:
        if id in _REGISTRY:
            raise ValueError(f"Prüfkennung doppelt vergeben: {id}")
        if not mappings:
            raise ValueError(f"Prüfung {id} ohne Zuordnung")
        _REGISTRY[id] = Check(
            id=id, title=title, mappings=tuple(mappings), func=func, heuristic=heuristic, params=params
        )
        return func

    return decorator


def all_checks() -> List[Check]:
    for module in CHECK_MODULES:
        importlib.import_module(f"gspp_hostcheck.checks.{module}")
    return list(_REGISTRY.values())
