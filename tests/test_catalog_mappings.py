"""Schutz vor erfundenen oder verrutschten Zuordnungen."""
import re

from gspp_hostcheck.catalog import load_catalog
from gspp_hostcheck.config import PARAMETERS
from gspp_hostcheck.model import BASIS_INTERPRETATION, BASIS_WORDING, COVERAGE_FULL, COVERAGE_PARTIAL
from gspp_hostcheck.registry import all_checks

CATALOG = load_catalog()
CHECKS = all_checks()


def test_catalog_index_is_complete_and_pinned():
    assert len(CATALOG) == 1001
    source = CATALOG.source
    assert re.fullmatch(r"[0-9a-f]{40}", source["commit"])
    assert source["license"] == "CC BY-SA 4.0"
    assert "Bundesamt für Sicherheit in der Informationstechnik" in source["attribution"]
    assert source["commit"] in CATALOG.source_url and "%2B%2B" in CATALOG.source_url


def test_every_mapped_requirement_exists_in_the_catalog():
    for check in CHECKS:
        for mapping in check.mappings:
            assert mapping.control in CATALOG, f"{check.id}: {mapping.control} steht nicht im Katalog"


def test_statement_ids_follow_the_catalog_convention():
    for control_id in CATALOG.ids():
        entry = CATALOG.get(control_id)
        assert entry.statement_id == f"{control_id}_stm"
        assert entry.statement
        assert entry.modal in ("MUSS", "SOLLTE", "KANN"), control_id


def test_mappings_are_explained():
    for check in CHECKS:
        assert check.mappings, check.id
        for mapping in check.mappings:
            assert mapping.coverage in (COVERAGE_FULL, COVERAGE_PARTIAL)
            assert mapping.basis in (BASIS_WORDING, BASIS_INTERPRETATION)
            assert len(mapping.rationale) > 40, f"{check.id}: Begründung fehlt"
            if mapping.coverage == COVERAGE_PARTIAL:
                assert len(mapping.not_seen) > 20, f"{check.id}: „nicht erfasst“ fehlt"


def test_check_ids_are_unique_and_well_formed():
    ids = [c.id for c in CHECKS]
    assert len(ids) == len(set(ids))
    for check in CHECKS:
        assert re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", check.id), check.id
        assert check.title and not check.title.endswith(".")
        for name in check.params:
            assert name in PARAMETERS, f"{check.id}: unbekannter Parameter {name}"


def test_mapped_requirements_address_technical_target_objects():
    """Zuordnungen auf rein organisatorische Zielobjekte wären ein Hinweis auf einen Irrtum."""
    organisational_only = {"Mitarbeitende", "Einkäufe", "Dienstleistungen", "Outsourcing", "Standorte", "Räume", "Serverräume"}
    known_targets = {t for cid in CATALOG.ids() for t in CATALOG.get(cid).targets}
    assert organisational_only <= known_targets  # Namen stammen aus dem Katalog
    for check in CHECKS:
        for mapping in check.mappings:
            targets = set(CATALOG.get(mapping.control).targets)
            assert not targets or not targets <= organisational_only, f"{check.id}: {mapping.control} richtet sich an {targets}"


def test_generated_mapping_document_is_current():
    """docs/zuordnungen.md entsteht aus dem Code; nach Änderungen: python3 tools/gen_mappings.py"""
    import os
    import subprocess
    import sys

    tool = os.path.join(os.path.dirname(__file__), "..", "tools", "gen_mappings.py")
    done = subprocess.run([sys.executable, tool, "--check"], capture_output=True, text=True)
    assert done.returncode == 0, done.stdout
