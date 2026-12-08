#!/usr/bin/env python3
"""Erzeugt den eingebetteten Anforderungsindex aus dem OSCAL-Katalog des BSI.

Aufruf:
    python3 tools/build_index.py /pfad/zu/Stand-der-Technik-Bibliothek \
        src/gspp_hostcheck/data/grundschutzpp-index.json

Der Index enthält je Anforderung nur Kennung, Titel, Modalverb, Stufe,
Zielobjekte und den Anforderungssatz. Die Umsetzungshinweise bleiben im
Original-Katalog des BSI. Lizenz der Katalogdaten: CC BY-SA 4.0 (BSI).
"""
import json
import re
import subprocess
import sys
from pathlib import Path

CATALOG_REL = "control_layer/Grundschutz++/Grundschutz++-resolved_catalog.json"
REPO_URL = "https://github.com/BSI-Bund/Stand-der-Technik-Bibliothek"


def _walk(node, path=()):
    for control in node.get("controls", []):
        yield control, path
        yield from _walk(control, path)
    for group in node.get("groups", []):
        yield from _walk(group, path + (group.get("title", ""),))


def _resolve(prose, params):
    labels = {}
    for param in params or []:
        values = param.get("values") or ([param["label"]] if param.get("label") else [])
        if not values and param.get("select"):
            values = [" | ".join(param["select"].get("choice", []))]
        labels[param["id"]] = "{" + "; ".join(values) + "}"
    return re.sub(
        r"\{\{\s*insert:\s*param,\s*([^}\s]+)\s*\}\}",
        lambda m: labels.get(m.group(1), m.group(0)),
        prose or "",
    )


def _prop(props, name):
    return [p["value"] for p in props or [] if p.get("name") == name]


def main(argv):
    if len(argv) != 3:
        print(__doc__)
        return 2
    repo = Path(argv[1])
    out = Path(argv[2])
    catalog = json.loads((repo / CATALOG_REL).read_text(encoding="utf-8"))["catalog"]
    commit = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    controls = {}
    for control, path in _walk(catalog):
        statement = next((p for p in control.get("parts", []) if p.get("name") == "statement"), None)
        if statement is None:
            continue
        sprops = statement.get("props", [])
        controls[control["id"]] = {
            "title": control.get("title", ""),
            "group": " / ".join(path),
            "modal": (_prop(sprops, "modal_verb") or [""])[0],
            "level": (_prop(control.get("props"), "sec_level") or [""])[0],
            "targets": _prop(sprops, "target_object_categories"),
            "statement_id": statement["id"],
            "statement": _resolve(statement.get("prose"), control.get("params")),
        }
    index = {
        "source": {
            "repository": REPO_URL,
            "commit": commit,
            "path": CATALOG_REL,
            "catalog_title": catalog["metadata"].get("title"),
            "catalog_uuid": catalog.get("uuid"),
            "catalog_version": catalog["metadata"].get("version"),
            "oscal_version": catalog["metadata"].get("oscal-version"),
            "license": "CC BY-SA 4.0",
            "attribution": "Bundesamt für Sicherheit in der Informationstechnik (BSI), Stand-der-Technik-Bibliothek",
        },
        "controls": controls,
    }
    out.write_text(json.dumps(index, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"{len(controls)} Anforderungen -> {out} (Commit {commit[:12]})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
