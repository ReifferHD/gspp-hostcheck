#!/usr/bin/env python3
"""Prüft eine OSCAL-Datei gegen das JSON-Schema von NIST (Version 1.1.3).

Aufruf: python3 tools/validate_oscal.py ergebnis.oscal.json [schema.json]

Braucht das Paket „jsonschema“. Ohne Angabe wird das Schema aus tests/schemas genommen.
"""
import json
import os
import sys

DEFAULT_SCHEMA = os.path.join(os.path.dirname(__file__), "..", "tests", "schemas", "oscal_complete_schema-1.1.3.json")


def python_compatible(node):
    """Das Schema nutzt Unicode-Klassen (\\p{L}, \\p{N}), die Pythons „re“ nicht kennt."""
    if isinstance(node, dict):
        return {
            key: value.replace(r"\p{L}", r"[^\W\d_]").replace(r"\p{N}", r"\d")
            if key == "pattern" and isinstance(value, str)
            else python_compatible(value)
            for key, value in node.items()
        }
    if isinstance(node, list):
        return [python_compatible(item) for item in node]
    return node


def validate(document, schema):
    import jsonschema

    schema = python_compatible(schema)
    # Das Schema ist eine Auswahl (oneOf) über alle OSCAL-Modelle. Gegen den passenden
    # Zweig geprüft, benennen die Fehlermeldungen die betroffene Stelle.
    for branch in schema.get("oneOf", []):
        if isinstance(document, dict) and set(branch.get("required", [])) <= set(document):
            schema = {**{k: v for k, v in schema.items() if k != "oneOf"}, **branch}
            break
    validator = jsonschema.Draft7Validator(schema)
    return sorted(validator.iter_errors(document), key=lambda error: [str(p) for p in error.path])


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    with open(argv[1], encoding="utf-8") as handle:
        document = json.load(handle)
    with open(argv[2] if len(argv) > 2 else DEFAULT_SCHEMA, encoding="utf-8") as handle:
        schema = json.load(handle)
    errors = validate(document, schema)
    for error in errors[:20]:
        print("/".join(str(p) for p in error.path) + ": " + error.message)
    print("gültig" if not errors else f"{len(errors)} Fehler")
    return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
