"""Lauf auf dem System, auf dem die Tests laufen: darf nie abstürzen, mit oder ohne Root-Rechte."""
import json

from gspp_hostcheck.cli import main


def test_run_on_this_machine(capsys):
    assert main(["run", "--exit-zero", "-f", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert len(data["checks"]) >= 48
    crashed = [c["id"] for c in data["checks"] if "Interner Fehler" in c["summary"]]
    assert not crashed, crashed
    for check in data["checks"]:
        assert check["status"] in ("erfuellt", "nicht_erfuellt", "nicht_feststellbar", "nicht_anwendbar")
        if check["status"] == "nicht_erfuellt":
            assert check["remediation"], f"{check['id']}: Abweichung ohne Abhilfe"
