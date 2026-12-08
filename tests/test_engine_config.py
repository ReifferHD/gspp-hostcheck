import pytest

from gspp_hostcheck.catalog import load_catalog, sort_key
from gspp_hostcheck.config import Config, ConfigError, load_config
from gspp_hostcheck.engine import exit_code, run_checks, select_checks, summarize_requirements
from gspp_hostcheck.model import COVERAGE_FULL, COVERAGE_PARTIAL, Check, CheckOutcome, CheckResult, Mapping, Status
from gspp_hostcheck.registry import all_checks
from gspp_hostcheck.system import FakeSystem

CATALOG = load_catalog()


def make(check_id, status, controls=("KONF.6.4",), coverage=COVERAGE_PARTIAL):
    def func(sys, cfg):
        if status == "boom":
            raise RuntimeError("kaputt")
        return CheckResult(status, f"{check_id}: {status}", ["beleg"], "abhilfe")

    return Check(check_id, check_id.title(), [Mapping(c, coverage, "auslegung", "weil", "rest") for c in controls], func)


def run(checks, config=None, **kwargs):
    return run_checks(FakeSystem(files={"/etc/hostname": "srv1\n"}), config or Config(), CATALOG, checks=checks, **kwargs)


def test_exception_in_a_check_becomes_unknown_and_run_continues():
    result = run([make("a", "boom"), make("b", Status.PASS)])
    assert [o.result.status for o in result.outcomes] == [Status.UNKNOWN, Status.PASS]
    assert "RuntimeError" in result.outcomes[0].result.summary
    assert exit_code(result) == 0


def test_exit_code_and_accepted_deviation():
    failing = [make("a", Status.FAIL), make("b", Status.PASS, ("KONF.5.1",))]
    assert exit_code(run(failing)) == 1
    accepted = run(failing, Config(accept={"a": "Ticket 123"}))
    assert exit_code(accepted) == 0
    outcome = accepted.outcomes[0]
    assert outcome.result.status is Status.FAIL  # Messergebnis bleibt sichtbar
    assert outcome.accepted_reason == "Ticket 123" and not outcome.counts_as_failure
    requirement = accepted.requirements[-1]
    assert requirement.control == "KONF.6.4" and requirement.status is Status.FAIL and requirement.accepted


def test_exception_does_not_stick_to_a_passing_check():
    result = run([make("a", Status.PASS)], Config(accept={"a": "nicht nötig"}))
    assert result.outcomes[0].accepted_reason is None


def test_unknown_ids_are_rejected():
    with pytest.raises(ConfigError):
        run([make("a", Status.PASS)], Config(accept={"gibt-es-nicht": "x"}))
    with pytest.raises(ConfigError):
        select_checks([make("a", Status.PASS)], ["tippfehler"], [])
    with pytest.raises(ConfigError):
        select_checks([make("a", Status.PASS)], [], ["tippfehler"])


def test_only_and_skip():
    checks = [make("a", Status.PASS), make("b", Status.PASS), make("c", Status.PASS)]
    assert [c.id for c in select_checks(checks, ["a", "c"], [])] == ["a", "c"]
    assert [c.id for c in select_checks(checks, [], ["b"])] == ["a", "c"]
    assert [o.check.id for o in run(checks, Config(skip=["a"]), only=["a", "b"]).outcomes] == ["b"]


def outcome(check_id, status, controls=("KONF.6.4",), coverage=COVERAGE_PARTIAL, accepted=None):
    check = make(check_id, status, controls, coverage)
    return CheckOutcome(check, check.func(None, None), accepted)


def test_aggregation_priority():
    def status_of(*statuses):
        return summarize_requirements([outcome(f"c{i}", s) for i, s in enumerate(statuses)])[0].status

    assert status_of(Status.PASS, Status.FAIL, Status.UNKNOWN) is Status.FAIL
    assert status_of(Status.PASS, Status.UNKNOWN, Status.NA) is Status.UNKNOWN
    assert status_of(Status.PASS, Status.NA) is Status.PASS
    assert status_of(Status.NA, Status.NA) is Status.NA


def test_requirement_only_accepted_if_every_failing_check_is():
    both = summarize_requirements([outcome("a", Status.FAIL, accepted="x"), outcome("b", Status.FAIL)])[0]
    assert not both.accepted
    all_accepted = summarize_requirements([outcome("a", Status.FAIL, accepted="x"), outcome("b", Status.PASS)])[0]
    assert all_accepted.accepted


def test_coverage_is_full_only_if_all_measuring_mappings_are_full():
    full = summarize_requirements([outcome("a", Status.PASS, coverage=COVERAGE_FULL)])[0]
    assert full.coverage == COVERAGE_FULL
    mixed = summarize_requirements([outcome("a", Status.PASS, coverage=COVERAGE_FULL), outcome("b", Status.PASS)])[0]
    assert mixed.coverage == COVERAGE_PARTIAL
    nothing_measured = summarize_requirements([outcome("a", Status.NA, coverage=COVERAGE_FULL)])[0]
    assert nothing_measured.coverage == COVERAGE_PARTIAL


def test_requirements_are_sorted_naturally():
    assert sorted(["KONF.2.10", "KONF.2.9", "BER.3.1", "KONF.2.9.1"], key=sort_key) == ["BER.3.1", "KONF.2.9", "KONF.2.9.1", "KONF.2.10"]


# --- Konfiguration ---------------------------------------------------------

def write(tmp_path, text):
    path = tmp_path / "gspp.ini"
    path.write_text(text, encoding="utf-8")
    return str(path)


def test_config_roundtrip(tmp_path):
    config = load_config(write(tmp_path, """
[parameter]
inaktivitaet_max_sekunden = 600
erlaubte_dns_server = 10.0.0.53, 10.0.0.54
erlaubte_ports = 22/tcp,
    443/tcp

[ausnahmen]
schadcode-echtzeit = EDR des Herstellers X läuft (Ticket 4711)

[pruefungen]
ohne = secure-boot, usb-einschraenkung
"""))
    assert config.get_int("inaktivitaet_max_sekunden") == 600
    assert config.get_list("erlaubte_dns_server") == ["10.0.0.53", "10.0.0.54"]
    assert config.get_list("erlaubte_ports") == ["22/tcp", "443/tcp"]
    assert config.accept == {"schadcode-echtzeit": "EDR des Herstellers X läuft (Ticket 4711)"}
    assert config.skip == ["secure-boot", "usb-einschraenkung"]


def test_config_defaults():
    config = Config()
    assert config.get_int("inaktivitaet_max_sekunden") == 900
    assert config.get_int("log_aufbewahrung_tage") is None
    assert config.get_list("erlaubte_ports") == []
    with pytest.raises(KeyError):
        config.get("gibt_es_nicht")


@pytest.mark.parametrize(
    "text",
    [
        "[parameter]\ntippfehler = 1\n",
        "[parameter]\ninaktivitaet_max_sekunden = bald\n",
        "[ausnahmen]\nssh-root-login =\n",
        "[unbekannt]\nx = 1\n",
        "[pruefungen]\nnur_diese = a\n",
        "kein ini\n",
    ],
)
def test_config_errors_are_reported(tmp_path, text):
    with pytest.raises(ConfigError):
        load_config(write(tmp_path, text))


def test_config_missing_file():
    with pytest.raises(ConfigError):
        load_config("/gibt/es/nicht.ini")


def test_full_run_on_an_empty_system_never_crashes_and_never_passes_blindly():
    result = run_checks(FakeSystem(files={}, root=False), Config(), CATALOG)
    assert len(result.outcomes) == len(all_checks())
    for item in result.outcomes:
        assert "Interner Fehler" not in item.result.summary, item.check.id
        # Auf einem System, das nichts preisgibt, darf nichts als erfüllt gelten.
        assert item.result.status is not Status.PASS, item.check.id
