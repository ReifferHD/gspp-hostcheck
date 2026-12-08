"""Das Werkzeug darf am geprüften System nichts verändern."""
import ast
import os

import pytest

from gspp_hostcheck.system import READ_ONLY_COMMANDS, CommandNotAllowed, FakeSystem, HostSystem, ensure_read_only

SRC = os.path.join(os.path.dirname(__file__), "..", "src", "gspp_hostcheck")


def sources():
    for folder, _, names in os.walk(SRC):
        for name in names:
            if name.endswith(".py"):
                path = os.path.join(folder, name)
                with open(path, encoding="utf-8") as handle:
                    yield os.path.relpath(path, SRC), ast.parse(handle.read())


def test_only_listed_commands_can_run():
    ensure_read_only(["systemctl", "is-active", "ssh.service"])
    from gspp_hostcheck.checks.updates import APT_SIMULATE

    ensure_read_only(APT_SIMULATE)
    assert APT_SIMULATE[:2] == ["apt-get", "-s"] and "Dir::Log::Planner=/dev/null" in APT_SIMULATE
    for argv in (["systemctl", "restart", "ssh"], ["apt-get", "upgrade"], ["rm", "-rf", "/"], ["nft", "flush", "ruleset"], ["iptables", "-F"], ["docker", "rm", "x"], ["sh", "-c", "true"]):
        with pytest.raises(CommandNotAllowed):
            ensure_read_only(argv)
        with pytest.raises(CommandNotAllowed):
            FakeSystem().run(argv)
        with pytest.raises(CommandNotAllowed):
            HostSystem("/").run(argv)


def test_every_command_in_the_source_is_on_the_list():
    found = []
    for name, tree in sources():
        if name == "system.py":
            continue  # dort steht nur die geprüfte Ausführung selbst
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "run" and node.args:
                first = node.args[0]
                if isinstance(first, ast.List):
                    literal = tuple(e.value for e in first.elts if isinstance(e, ast.Constant) and isinstance(e.value, str))
                    found.append((name, literal))
    assert len(found) >= 14
    for name, literal in found:
        # Aufrufe mit variablem Programmnamen (iptables/ip6tables, dnf/dnf5) beginnen mit den festen Argumenten.
        assert literal and any(literal[: len(p)] == p or literal[: len(p) - 1] == p[1:] for p in READ_ONLY_COMMANDS), (name, literal)


def test_no_shell_and_no_process_start_outside_system_module():
    for name, tree in sources():
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                modules = [a.name for a in node.names] + [getattr(node, "module", "") or ""]
                if "subprocess" in modules:
                    assert name == "system.py", f"{name} startet Prozesse an System.run vorbei"
            if isinstance(node, ast.keyword) and node.arg == "shell":
                raise AssertionError(f"{name}: shell= ist nicht erlaubt")
            if isinstance(node, ast.Attribute) and node.attr in ("system", "popen", "remove", "unlink", "rmdir", "rename", "chmod", "chown", "truncate", "symlink"):
                if isinstance(node.value, ast.Name) and node.value.id == "os":
                    raise AssertionError(f"{name}: os.{node.attr} verändert das System")


def test_files_are_only_written_by_the_cli_report_writer():
    for name, tree in sources():
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            target = node.func
            is_open = (isinstance(target, ast.Name) and target.id == "open") or (isinstance(target, ast.Attribute) and target.attr in ("open", "fdopen", "write_text", "write_bytes", "makedirs", "mkdir"))
            if not is_open:
                continue
            if name == "cli.py":
                continue  # schreibt Berichte dorthin, wo der Aufrufende es verlangt
            modes = [a.value for a in node.args[1:2] if isinstance(a, ast.Constant)] + [k.value.value for k in node.keywords if k.arg == "mode" and isinstance(k.value, ast.Constant)]
            assert all(isinstance(m, str) and set(m) <= set("rbt") for m in modes), f"{name}: Datei wird schreibend geöffnet"
            assert not (isinstance(target, ast.Attribute) and target.attr in ("write_text", "write_bytes", "makedirs", "mkdir", "fdopen")), name


def test_image_mode_never_runs_commands(tmp_path):
    system = HostSystem(str(tmp_path))
    assert not system.commands_enabled and not system.is_root()
    assert system.run(["systemctl", "is-active", "ssh.service"]) is None
    assert not system.has_command("systemctl")
