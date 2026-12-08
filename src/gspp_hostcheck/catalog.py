"""Eingebetteter Index der Grundschutz++-Anforderungen (Daten des BSI, CC BY-SA 4.0)."""
from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from typing import Dict, List


@dataclass(frozen=True)
class Requirement:
    id: str
    title: str
    group: str
    modal: str
    level: str
    targets: tuple
    statement_id: str
    statement: str


class Catalog:
    def __init__(self, raw: dict) -> None:
        self.source: Dict[str, str] = dict(raw["source"])
        self._controls: Dict[str, Requirement] = {
            cid: Requirement(
                id=cid,
                title=entry["title"],
                group=entry["group"],
                modal=entry["modal"],
                level=entry["level"],
                targets=tuple(entry["targets"]),
                statement_id=entry["statement_id"],
                statement=entry["statement"],
            )
            for cid, entry in raw["controls"].items()
        }

    def __contains__(self, control_id: str) -> bool:
        return control_id in self._controls

    def __len__(self) -> int:
        return len(self._controls)

    def get(self, control_id: str) -> Requirement:
        return self._controls[control_id]

    def ids(self) -> List[str]:
        return sorted(self._controls, key=sort_key)

    def for_target(self, target: str) -> List[Requirement]:
        return [r for r in self._controls.values() if target in r.targets]

    @property
    def source_url(self) -> str:
        return "{repository}/blob/{commit}/{path}".format(**self.source).replace("+", "%2B")


def sort_key(control_id: str):
    """Sortiert KONF.2.10 hinter KONF.2.9."""
    head, *rest = control_id.split(".")
    return (head, [int(part) if part.isdigit() else 0 for part in rest])


@lru_cache(maxsize=1)
def load_catalog() -> Catalog:
    text = resources.files("gspp_hostcheck.data").joinpath("grundschutzpp-index.json").read_text(encoding="utf-8")
    return Catalog(json.loads(text))
