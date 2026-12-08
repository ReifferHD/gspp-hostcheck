"""Maschinenlesbares Ergebnis im eigenen JSON-Format."""
from __future__ import annotations

import json
from dataclasses import asdict

from ..catalog import Catalog
from ..model import Run
from .common import DISCLAIMER, check_counts, requirement_counts, requirement_result

SCHEMA_VERSION = 1


def to_dict(run: Run, catalog: Catalog) -> dict:
    return {
        "schema": SCHEMA_VERSION,
        "tool": {"name": "gspp-hostcheck", "version": run.tool_version},
        "hinweis": DISCLAIMER,
        "host": asdict(run.host),
        "started": run.started,
        "finished": run.finished,
        "config": run.config_path,
        "catalog": run.catalog_source,
        "summary": {"checks": check_counts(run), "requirements": requirement_counts(run)},
        "checks": [
            {
                "id": o.check.id,
                "title": o.check.title,
                "status": o.result.status.value,
                "summary": o.result.summary,
                "evidence": o.result.evidence,
                "remediation": o.result.remediation,
                "heuristic": o.check.heuristic,
                "accepted_reason": o.accepted_reason,
                "mappings": [
                    {
                        "control": m.control,
                        "coverage": m.coverage,
                        "basis": m.basis,
                        "rationale": m.rationale,
                        "not_seen": m.not_seen,
                    }
                    for m in o.check.mappings
                ],
            }
            for o in run.outcomes
        ],
        "requirements": [
            {
                "control": r.control,
                "title": catalog.get(r.control).title,
                "modal": catalog.get(r.control).modal,
                "level": catalog.get(r.control).level,
                "status": r.status.value,
                "result": requirement_result(r),
                "coverage": r.coverage,
                "accepted": r.accepted,
                "checks": [o.check.id for o in r.outcomes],
            }
            for r in run.requirements
        ],
    }


def render(run: Run, catalog: Catalog, **_: object) -> str:
    return json.dumps(to_dict(run, catalog), ensure_ascii=False, indent=2) + "\n"
