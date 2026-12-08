import json
import os
import re

import pytest

from gspp_hostcheck.catalog import load_catalog
from gspp_hostcheck.config import Config
from gspp_hostcheck.engine import run_checks
from gspp_hostcheck.model import Status
from gspp_hostcheck.report import EXTENSIONS, FORMATS, render
from gspp_hostcheck.report import oscal
from gspp_hostcheck.system import FakeSystem

from conftest import base_files, enable

CATALOG = load_catalog()
SCHEMA = os.path.join(os.path.dirname(__file__), "schemas", "oscal_complete_schema-1.1.3.json")
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[45][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


def sample_run(accept=None, only=()):
    files = enable(
        base_files(
            **{
                "/etc/passwd": "root:x:0:0::/root:/bin/bash\ntoor:x:0:0::/root:/bin/sh\n",
                "/etc/shadow": "root:*:19000:0:99999:7:::\n",
                "/etc/ssh/sshd_config": "PermitRootLogin yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n",
                "/proc/sys/kernel/randomize_va_space": "2\n",
                "/sys/module/module/parameters/sig_enforce": "Y\n",
                "/etc/sudoers": "root ALL=(ALL) ALL\n<b>&amp; ALL=(ALL) ALL\n",
            }
        ),
        "fail2ban.service",
    )
    return run_checks(FakeSystem(files=files), Config(accept=dict(accept or {})), CATALOG, only=only)


RUN = sample_run(accept={"konten-uid0": "Notfallkonto, Ticket <4711>"})


def test_formats_and_extensions_match():
    assert set(FORMATS) == set(EXTENSIONS) == {"text", "markdown", "html", "json", "oscal", "junit"}


@pytest.mark.parametrize("fmt", sorted(FORMATS))
def test_every_format_renders_and_names_the_host(fmt):
    output = render(fmt, RUN, CATALOG)
    assert "srv1" in output and output.endswith("\n")


@pytest.mark.parametrize("fmt", ["text", "markdown", "html"])
def test_human_reports_carry_disclaimer_and_all_four_statuses(fmt):
    output = render(fmt, RUN, CATALOG)
    assert "weder Zertifikat noch Testat" in output
    assert "nicht vom BSI geprüft" in output
    for word in ("nicht erfüllt", "nicht feststellbar", "nicht anwendbar"):
        assert word in output
    assert "BSI-konform" not in output and "zertifiziert" not in output.lower()


def test_text_report_shows_failures_first_with_remediation():
    output = render("text", RUN, CATALOG)
    assert output.index("ssh-root-login") < output.index("ssh-nur-schluessel")
    assert "Abhilfe:" in output
    assert "\x1b[" not in output
    assert "\x1b[" in render("text", RUN, CATALOG, color=True)


def test_accepted_deviation_stays_visible():
    for fmt in ("text", "markdown", "html"):
        output = render(fmt, RUN, CATALOG)
        assert "Notfallkonto" in output, fmt
        assert "Ausnahme" in output, fmt


def test_markdown_quotes_the_requirement_and_attribution():
    output = render("markdown", RUN, CATALOG)
    assert "KONF.4.4" in output and CATALOG.get("KONF.4.4").statement in output
    assert "CC BY-SA 4.0" in output and "Nicht erfasst" in output


def test_html_is_self_contained_and_escapes_content():
    output = render("html", RUN, CATALOG)
    assert output.startswith("<!DOCTYPE html>")
    assert "Ticket &lt;4711&gt;" in output and "Ticket <4711>" not in output
    assert not re.search(r"<(script|link|img)\b", output)
    assert 'src="http' not in output and "@import" not in output
    assert output.count("<details") == output.count("</details>") == 2 * len(RUN.outcomes)
    assert output.count('<details class="check"') == len(RUN.outcomes)


def test_json_report_structure():
    data = json.loads(render("json", RUN, CATALOG))
    assert data["schema"] == 1 and data["tool"]["name"] == "gspp-hostcheck"
    assert len(data["checks"]) == len(RUN.outcomes)
    counts = data["summary"]["checks"]
    assert counts["ausnahmen"] == 1  # dokumentierte Ausnahmen werden getrennt gezählt
    assert sum(counts.values()) == len(RUN.outcomes)
    uid0 = next(c for c in data["checks"] if c["id"] == "konten-uid0")
    assert uid0["status"] == "nicht_erfuellt" and uid0["accepted_reason"].startswith("Notfallkonto")
    assert data["catalog"]["commit"] == CATALOG.source["commit"]


# --- OSCAL -----------------------------------------------------------------

def load_validator():
    """Lädt tools/validate_oscal.py, damit Test und Werkzeug dieselbe Prüfung nutzen."""
    import importlib.util

    path = os.path.join(os.path.dirname(__file__), "..", "tools", "validate_oscal.py")
    spec = importlib.util.spec_from_file_location("validate_oscal", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_oscal_validates_against_nist_schema():
    pytest.importorskip("jsonschema")
    validator = load_validator()
    with open(SCHEMA, encoding="utf-8") as handle:
        schema = json.load(handle)
    runs = (
        RUN,
        sample_run(only=["kernel-modulsignatur"]),
        sample_run(only=["secure-boot", "zeitquellen"]),
        sample_run(accept={"ssh-root-login": "Wartungszugang, Ticket 12"}),
    )
    for run in runs:
        errors = validator.validate(json.loads(render("oscal", run, CATALOG)), schema)
        assert not errors, "\n".join(f"{list(e.path)}: {e.message}" for e in errors[:5])


def test_schema_validation_actually_rejects_broken_documents():
    pytest.importorskip("jsonschema")
    validator = load_validator()
    with open(SCHEMA, encoding="utf-8") as handle:
        schema = json.load(handle)
    document = json.loads(render("oscal", RUN, CATALOG))
    document["assessment-results"]["results"][0]["findings"][0]["target"]["status"]["state"] = "vielleicht"
    document["assessment-results"]["results"][0]["observations"][0]["methods"] = []
    del document["assessment-results"]["import-ap"]
    assert len(validator.validate(document, schema)) >= 2


def walk(node):
    if isinstance(node, dict):
        yield node
        for value in node.values():
            yield from walk(value)
    elif isinstance(node, list):
        for item in node:
            yield from walk(item)


def test_oscal_structure_and_references():
    document = oscal.build(RUN, CATALOG)
    root = document["assessment-results"]
    assert root["metadata"]["oscal-version"] == "1.1.3"
    result = root["results"][0]
    resources = {r["uuid"] for r in root["back-matter"]["resources"]}
    assert root["import-ap"]["href"].lstrip("#") in resources
    host = result["local-definitions"]["inventory-items"][0]["uuid"]
    observations = {o["uuid"]: o for o in result["observations"]}
    assert len(observations) == len(RUN.outcomes)
    for observation in observations.values():
        assert observation["subjects"] == [{"subject-uuid": host, "type": "inventory-item"}]
    for node in walk(document):
        if "uuid" in node:
            assert UUID.match(node["uuid"]), node["uuid"]
    assert result["findings"]
    for finding in result["findings"]:
        for ref in finding["related-observations"]:
            assert ref["observation-uuid"] in observations


def findings_of(run):
    result = oscal.build(run, CATALOG)["assessment-results"]["results"][0]
    return {f["target"]["target-id"]: f for f in result.get("findings", [])}, result


def test_oscal_findings_only_where_the_measurement_decides_the_statement():
    findings, _ = findings_of(RUN)
    fully = {r.control for r in RUN.requirements if r.coverage == "voll" and r.status in (Status.PASS, Status.FAIL)}
    partly = {r.control for r in RUN.requirements if r.coverage != "voll" and r.status in (Status.PASS, Status.FAIL)}
    assert fully and partly
    assert set(findings) == {CATALOG.get(c).statement_id for c in fully}
    assert findings["KONF.7.14_stm"]["target"]["status"]["state"] == "satisfied"
    assert findings["KONF.7.14_stm"]["target"]["type"] == "statement-id"


def test_oscal_full_coverage_deviation_becomes_not_satisfied():
    files = base_files(**{"/sys/module/module/parameters/sig_enforce": "N\n"})
    run = run_checks(FakeSystem(files=files), Config(), CATALOG, only=["kernel-modulsignatur"])
    findings, _ = findings_of(run)
    assert findings["KONF.7.14_stm"]["target"]["status"] == {"state": "not-satisfied", "reason": "fail"}


def test_oscal_partial_measurements_stay_observations_with_statement_reference():
    findings, result = findings_of(RUN)
    # KONF.4.4: Abweichung gemessen (Root-Login), KONF.4.3: keine Abweichung. Beides ist kein Urteil.
    assert "KONF.4.4_stm" not in findings and "KONF.4.3_stm" not in findings

    def observation(check_id):
        return next(o for o in result["observations"] if {"name": "check-id", "ns": oscal.NS, "value": check_id} in o["props"])

    root_login = observation("ssh-root-login")
    values = {(p["name"], p["value"]) for p in root_login["props"]}
    assert ("status", "nicht_erfuellt") in values
    assert ("statement-id", "KONF.4.4_stm") in values
    assert ("statement-id", "BER.3.16_stm") not in values
    statement = next(p for p in root_login["props"] if p["value"] == "KONF.4.4_stm")
    assert "partial" in statement["remarks"] and "interpretation" in statement["remarks"]
    assert ("status", "erfuellt") in {(p["name"], p["value"]) for p in observation("ssh-nur-schluessel")["props"]}


def test_reports_speak_of_deviations_not_of_fulfilment_for_partial_measurements():
    from gspp_hostcheck.report.common import requirement_label, requirement_result

    by_control = {r.control: r for r in RUN.requirements}
    assert requirement_label(by_control["KONF.4.3"]) == "keine Abweichung gemessen"
    assert requirement_result(by_control["KONF.4.3"]) == "keine_abweichung_gemessen"
    assert requirement_label(by_control["KONF.4.4"]) == "Abweichung gemessen"
    assert requirement_label(by_control["KONF.6.4"]) == "Abweichung gemessen (Ausnahme dokumentiert)"
    assert requirement_label(by_control["KONF.7.14"]) == "erfüllt"
    markdown = render("markdown", RUN, CATALOG)
    rows = {line.split("|")[1].strip(): line for line in markdown.splitlines() if line.startswith("| ") and "_stm" not in line}
    assert "keine Abweichung gemessen" in rows["KONF.4.3"] and "✔ erfüllt" not in rows["KONF.4.3"]
    assert "(✘) Abweichung gemessen" in rows["KONF.4.4"] and "nicht erfüllt" not in rows["KONF.4.4"]
    assert "✔ erfüllt" in rows["KONF.7.14"]
    data = json.loads(render("json", RUN, CATALOG))
    results = {r["control"]: r["result"] for r in data["requirements"]}
    assert results["KONF.4.3"] == "keine_abweichung_gemessen" and results["KONF.4.4"] == "abweichung_gemessen"
    text = render("text", RUN, CATALOG)
    assert "mit gemessener Abweichung" in text and "ohne gemessene Abweichung" in text


def test_oscal_accepted_deviation_is_recorded_on_the_observation():
    run = sample_run(accept={"konten-uid0": "Notfallkonto"}, only=["konten-uid0"])
    findings, result = findings_of(run)
    assert not findings  # Teilmessung: kein Urteil
    props = {(p["name"], p["value"]) for p in result["observations"][0]["props"]}
    assert ("status", "nicht_erfuellt") in props and ("accepted-reason", "Notfallkonto") in props


def test_oscal_is_deterministic_and_plan_href_can_be_set():
    assert render("oscal", RUN, CATALOG) == render("oscal", RUN, CATALOG)
    document = oscal.build(RUN, CATALOG, assessment_plan_href="https://example.org/plan.json")
    assert document["assessment-results"]["import-ap"]["href"] == "https://example.org/plan.json"
    assert len(document["assessment-results"]["back-matter"]["resources"]) == 1


def test_oscal_without_any_finding_is_still_valid_structure():
    run = sample_run(only=["secure-boot"])
    result = oscal.build(run, CATALOG)["assessment-results"]["results"][0]
    assert result["reviewed-controls"]["control-selections"][0]["include-controls"]


def test_junit_is_wellformed_and_maps_statuses():
    import xml.etree.ElementTree as ET

    root = ET.fromstring(render("junit", RUN, CATALOG))
    suite = root.find("testsuite")
    cases = suite.findall("testcase")
    assert len(cases) == len(RUN.outcomes) == int(suite.get("tests"))
    by_id = {c.find("properties/property[@name='check']").get("value"): c for c in cases}
    failures = [o for o in RUN.outcomes if o.counts_as_failure]
    assert failures and int(suite.get("failures")) == len(failures)
    for o in RUN.outcomes:
        case = by_id[o.check.id]
        if o.accepted_reason is not None:
            assert case.find("failure") is None and case.find("skipped") is None
            assert "Ausnahme" in case.find("system-out").text
        elif o.result.status is Status.FAIL:
            assert case.find("failure") is not None
        elif o.result.status in (Status.UNKNOWN, Status.NA):
            assert case.find("skipped") is not None
        else:
            assert case.find("failure") is None and case.find("skipped") is None
    # Sonderzeichen aus Belegen (z. B. <b>&amp;) bleiben gültiges XML
    assert "konten-uid0" in by_id
