"""OSCAL Assessment Results (Version 1.1.3, wie der Katalog des BSI).

Aufbau:

- je Prüfung eine ``observation`` mit Befund, Belegen und den zugeordneten
  Anforderungssätzen (Eigenschaft ``statement-id`` samt Abdeckung und Grundlage),
- ein ``finding`` mit ``satisfied`` oder ``not-satisfied`` nur dort, wo die Messung
  den Anforderungssatz vollständig entscheidet (Abdeckung „voll“).

Die meisten Messungen decken einen Teil eines Anforderungssatzes ab. Aus ihnen
folgt kein Urteil über die Anforderung; sie bleiben Beobachtungen. So halten es
auch andere Scanner-Anbindungen an OSCAL.
"""
from __future__ import annotations

import json
import uuid
from typing import Dict, List, Optional

from ..catalog import Catalog
from ..model import BASIS_WORDING, COVERAGE_FULL, Run, Status
from .common import DISCLAIMER, host_line

OSCAL_VERSION = "1.1.3"
NS = "urn:gspp-hostcheck:ns:1"
_UUID_NS = uuid.UUID("6f1d3c52-8a4e-5b7c-9d21-3f0a6c2e4b11")

STATE = {Status.PASS: ("satisfied", "pass"), Status.FAIL: ("not-satisfied", "fail")}


def _uuid(run: Run, *parts: str) -> str:
    seed = "|".join([run.host.hostname, run.started, *parts])
    return str(uuid.uuid5(_UUID_NS, seed))


def _prop(name: str, value: object) -> Dict[str, str]:
    text = " ".join(str(value).split())  # einzeilig, ohne Rand-Leerzeichen
    return {"name": name, "ns": NS, "value": text or "-"}


def build(run: Run, catalog: Catalog, assessment_plan_href: Optional[str] = None) -> dict:
    if not run.outcomes:
        raise ValueError("Ohne ausgeführte Prüfung lassen sich keine Assessment Results erzeugen.")
    source = run.catalog_source
    host_uuid = _uuid(run, "host")
    catalog_resource = _uuid(run, "catalog")
    plan_resource = _uuid(run, "assessment-plan")

    observations: List[dict] = []
    observation_ids: Dict[str, str] = {}
    for outcome in run.outcomes:
        result = outcome.result
        obs_uuid = _uuid(run, "observation", outcome.check.id)
        observation_ids[outcome.check.id] = obs_uuid
        props = [
            _prop("check-id", outcome.check.id),
            _prop("status", result.status.value),
            _prop("heuristic", "true" if outcome.check.heuristic else "false"),
        ]
        if outcome.accepted_reason is not None:
            props.append(_prop("accepted-reason", outcome.accepted_reason))
        for mapping in outcome.check.mappings:
            statement = _prop("statement-id", catalog.get(mapping.control).statement_id)
            statement["remarks"] = (
                f"Abdeckung: {'full' if mapping.coverage == COVERAGE_FULL else 'partial'}; "
                f"Grundlage: {'wording' if mapping.basis == BASIS_WORDING else 'interpretation'}. "
                + (f"Nicht erfasst: {mapping.not_seen}" if mapping.not_seen else "")
            ).strip()
            props.append(statement)
        observation = {
            "uuid": obs_uuid,
            "title": outcome.check.title,
            "description": result.summary,
            "props": props,
            "methods": ["TEST"],
            "subjects": [{"subject-uuid": host_uuid, "type": "inventory-item"}],
            "collected": run.finished,
        }
        if result.status in STATE:
            observation["types"] = ["finding"]
        if result.evidence:
            observation["relevant-evidence"] = [{"description": item} for item in result.evidence]
        if result.remediation and result.status is not Status.PASS:
            observation["remarks"] = "Abhilfe: " + result.remediation
        observations.append(observation)

    findings: List[dict] = []
    reviewed: List[dict] = []
    for req in run.requirements:
        entry = catalog.get(req.control)
        looked = [o for o in req.outcomes if o.result.status is not Status.NA]
        if looked:
            reviewed.append({"control-id": req.control, "statement-ids": [entry.statement_id]})
        if req.status not in STATE:
            continue
        if req.coverage != COVERAGE_FULL:
            # Eine Teilmessung entscheidet den Anforderungssatz nicht, weder im Guten noch im
            # Schlechten. Sie bleibt Beobachtung, ohne ein Urteil über die Anforderung zu behaupten.
            continue
        state, reason = STATE[req.status]
        decisive = [o for o in req.outcomes if o.result.status in STATE]
        target_props = [_prop("coverage", "full" if req.coverage == COVERAGE_FULL else "partial")]
        not_seen = [
            m.not_seen
            for o in decisive
            for m in o.check.mappings
            if m.control == req.control and m.not_seen
        ]
        finding = {
            "uuid": _uuid(run, "finding", req.control),
            "title": f"{req.control} {entry.title}",
            "description": "; ".join(f"{o.check.id}: {o.result.summary}" for o in decisive),
            "props": [
                _prop("modal-verb", entry.modal or "-"),
                _prop("measured-by", ", ".join(o.check.id for o in decisive)),
            ],
            "target": {
                "type": "statement-id",
                "target-id": entry.statement_id,
                "props": target_props,
                "status": {"state": state, "reason": reason},
            },
            "related-observations": [{"observation-uuid": observation_ids[o.check.id]} for o in decisive],
        }
        remarks = []
        if not_seen:
            remarks.append("Hinweis zur Zuordnung: " + " | ".join(dict.fromkeys(not_seen)))
        if req.accepted:
            finding["props"].append(_prop("deviation-accepted", "true"))
            reasons = [str(o.accepted_reason) for o in decisive if o.accepted_reason]
            remarks.append("Dokumentierte Ausnahme: " + " | ".join(reasons))
        if remarks:
            finding["remarks"] = "\n\n".join(remarks)
        findings.append(finding)

    if not reviewed:
        # Nichts war anwendbar: die berührten Anforderungen trotzdem benennen.
        reviewed = [
            {"control-id": r.control, "statement-ids": [catalog.get(r.control).statement_id]}
            for r in run.requirements
        ]

    result = {
        "uuid": _uuid(run, "result"),
        "title": f"Automatisierte Prüfung von {run.host.hostname}",
        "description": (
            f"Lauf von gspp-hostcheck {run.tool_version} auf {host_line(run)}. "
            "Gemessen wurden technisch prüfbare Anforderungen des Anwenderkatalogs Grundschutz++."
        ),
        "start": run.started,
        "end": run.finished,
        "props": [
            _prop("tool", f"gspp-hostcheck {run.tool_version}"),
            _prop("catalog-commit", source.get("commit", "-")),
            _prop("privileged", "true" if run.host.is_root else "false"),
        ],
        "local-definitions": {
            "inventory-items": [
                {
                    "uuid": host_uuid,
                    "description": f"Geprüftes System: {host_line(run)}",
                    "props": [
                        _prop("hostname", run.host.hostname),
                        _prop("os-name", run.host.os_name),
                        _prop("os-version", run.host.os_version or "-"),
                        _prop("kernel", run.host.kernel or "-"),
                    ],
                }
            ]
        },
        "reviewed-controls": {
            "description": (
                "Anforderungen, zu denen mindestens eine Prüfung hinsehen konnte. Ein finding gibt es nur, wo "
                "die Messung den Anforderungssatz vollständig entscheidet; alles andere steht als observation "
                "mit der Eigenschaft statement-id."
            ),
            "control-selections": [{"include-controls": reviewed}],
        },
        "observations": observations,
    }
    if findings:
        result["findings"] = findings

    plan_href = assessment_plan_href or f"#{plan_resource}"
    resources = [
        {
            "uuid": catalog_resource,
            "title": str(source.get("catalog_title", "Anwenderkatalog Grundschutz++")),
            "description": (
                f"Katalog des BSI, Version {source.get('catalog_version')}, Commit {source.get('commit')}. "
                "Lizenz CC BY-SA 4.0."
            ),
            "rlinks": [{"href": catalog.source_url, "media-type": "application/oscal+json"}],
        }
    ]
    if assessment_plan_href is None:
        resources.append(
            {
                "uuid": plan_resource,
                "title": "Kein formaler Prüfplan",
                "description": (
                    "Für diesen Lauf lag kein OSCAL Assessment Plan vor. Umfang und Vorgehen ergeben sich aus "
                    "den Prüfungen von gspp-hostcheck. Mit --assessment-plan lässt sich ein Prüfplan verknüpfen."
                ),
            }
        )

    return {
        "assessment-results": {
            "uuid": _uuid(run, "assessment-results"),
            "metadata": {
                "title": f"Grundschutz++-Prüfergebnisse für {run.host.hostname}",
                "last-modified": run.finished,
                "version": run.finished,
                "oscal-version": OSCAL_VERSION,
                "props": [_prop("generator", f"gspp-hostcheck {run.tool_version}")],
                "links": [{"href": f"#{catalog_resource}", "rel": "reference"}],
                "remarks": DISCLAIMER,
            },
            "import-ap": {"href": plan_href},
            "results": [result],
            "back-matter": {"resources": resources},
        }
    }


def render(run: Run, catalog: Catalog, assessment_plan_href: Optional[str] = None, **_: object) -> str:
    return json.dumps(build(run, catalog, assessment_plan_href), ensure_ascii=False, indent=2) + "\n"
