import json
import os
import stat

import pytest

from gspp_hostcheck import __version__
from gspp_hostcheck.cli import main


@pytest.fixture
def image(tmp_path):
    """Ein kleines eingehängtes Dateisystem für --root (ohne Kommandos)."""
    root = tmp_path / "image"
    files = {
        "etc/os-release": 'NAME="Debian GNU/Linux"\nVERSION_ID="12"\nID=debian\n',
        "etc/hostname": "abbild\n",
        "etc/passwd": "root:x:0:0::/root:/bin/bash\n",
        "etc/shadow": "root:*:19000:0:99999:7:::\n",
        "etc/ssh/sshd_config": "PermitRootLogin yes\n",
        "usr/lib/systemd/system/ssh.service": "[Unit]\n",
    }
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return str(root)


def test_version_and_help(capsys):
    with pytest.raises(SystemExit) as exit_info:
        main(["--version"])
    assert exit_info.value.code == 0
    assert __version__ in capsys.readouterr().out
    with pytest.raises(SystemExit):
        main(["--help"])
    assert "Das Werkzeug liest nur" in capsys.readouterr().out


def test_list_explain_coverage_init_config(capsys):
    assert main(["list"]) == 0
    listing = capsys.readouterr().out
    assert "ssh-root-login" in listing and "KONF.4.4" in listing
    assert main(["explain", "ssh-root-login"]) == 0
    assert "Anforderungssatz" in capsys.readouterr().out
    assert main(["explain", "KONF.6.4"]) == 0
    explained = capsys.readouterr().out
    assert "konten-uid0" in explained and "sudo-ohne-passwort" in explained
    assert main(["explain", "GC.1.1"]) == 0
    assert "noch keine Prüfung" in capsys.readouterr().out
    assert main(["explain", "gibt-es-nicht"]) == 2
    capsys.readouterr()
    assert main(["coverage"]) == 0
    assert "1001 Anforderungen" in capsys.readouterr().out
    assert main(["init-config"]) == 0
    assert "[parameter]" in capsys.readouterr().out


def test_generated_config_template_is_loadable(tmp_path, capsys):
    main(["init-config"])
    path = tmp_path / "vorlage.ini"
    path.write_text(capsys.readouterr().out, encoding="utf-8")
    from gspp_hostcheck.config import load_config

    config = load_config(str(path))
    assert config.get_int("inaktivitaet_max_sekunden") == 900 and not config.accept


def test_run_on_image_default_command_and_exit_codes(image, capsys):
    assert main(["--root", image, "--only", "ssh-root-login"]) == 1  # „run“ ist die Vorgabe
    output = capsys.readouterr().out
    assert "abbild" in output and "nicht erfüllt" in output
    assert main(["run", "--root", image, "--only", "ssh-root-login", "--exit-zero"]) == 0
    capsys.readouterr()
    assert main(["run", "--root", image, "--only", "konten-uid0"]) == 0
    capsys.readouterr()


def test_run_usage_errors(image, tmp_path, capsys):
    assert main(["run", "--root", image, "--only", "tippfehler"]) == 2
    assert "unbekannte Prüfung" in capsys.readouterr().err
    assert main(["run", "--root", str(tmp_path / "fehlt")]) == 2
    assert main(["run", "--root", image, "-c", str(tmp_path / "fehlt.ini")]) == 2
    capsys.readouterr()


def test_run_json_output_and_exception_from_config(image, tmp_path, capsys):
    config = tmp_path / "gspp.ini"
    config.write_text("[ausnahmen]\nssh-root-login = Wartungszugang, Ticket 12\n", encoding="utf-8")
    assert main(["run", "--root", image, "--only", "ssh-root-login", "-c", str(config), "-f", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["checks"][0]["accepted_reason"] == "Wartungszugang, Ticket 12"
    assert data["checks"][0]["status"] == "nicht_erfuellt"


def test_report_dir_writes_all_formats_with_private_permissions(image, tmp_path, capsys):
    target = tmp_path / "berichte"
    assert main(["run", "--root", image, "--report-dir", str(target), "--exit-zero"]) == 0
    capsys.readouterr()
    names = sorted(os.listdir(target))
    assert names == [f"gspp-hostcheck-abbild.{ext}" for ext in sorted(["html", "json", "junit.xml", "md", "oscal.json", "txt"])]
    for name in names:
        mode = stat.S_IMODE(os.stat(target / name).st_mode)
        assert mode == 0o600, name
    json.loads((target / "gspp-hostcheck-abbild.oscal.json").read_text(encoding="utf-8"))


def test_output_file(image, tmp_path, capsys):
    target = tmp_path / "bericht.md"
    assert main(["run", "--root", image, "-f", "markdown", "-o", str(target), "--exit-zero"]) == 0
    assert capsys.readouterr().out == ""
    assert target.read_text(encoding="utf-8").startswith("# ")


def test_image_mode_runs_no_commands(image, monkeypatch, capsys):
    import subprocess

    def forbidden(*args, **kwargs):
        raise AssertionError("im Abbild-Modus darf kein Kommando laufen")

    monkeypatch.setattr(subprocess, "run", forbidden)
    assert main(["run", "--root", image, "--exit-zero"]) == 0
    assert "Interner Fehler" not in capsys.readouterr().out
