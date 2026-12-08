"""--root: Das eingehängte Dateisystem darf nie aus sich heraus zeigen."""
import os

from gspp_hostcheck.system import ACCESS_MISSING, ACCESS_OK, HostSystem


def build(tmp_path):
    outside = tmp_path / "aussen"
    outside.mkdir()
    (outside / "geheim").write_text("vom prüfenden Rechner\n", encoding="utf-8")
    root = tmp_path / "abbild"
    for folder in ("etc/ssh", "usr/lib/systemd/system", "usr/lib/sysctl.d", "run/systemd/resolve", "etc/systemd/system"):
        (root / folder).mkdir(parents=True)
    (root / "usr/lib/os-release").write_text("ID=test\n", encoding="utf-8")
    (root / "usr/lib/systemd/system/ssh.service").write_text("[Unit]\n", encoding="utf-8")
    (root / "run/systemd/resolve/stub-resolv.conf").write_text("nameserver 127.0.0.53\n", encoding="utf-8")
    os.symlink("../usr/lib/os-release", root / "etc/os-release")  # relativer Verweis
    os.symlink("/run/systemd/resolve/stub-resolv.conf", root / "etc/resolv.conf")  # absoluter Verweis
    os.symlink("usr/lib", root / "lib")  # Verzeichnis-Verweis wie bei „usrmerge“
    os.symlink(str(outside / "geheim"), root / "etc/shadow")  # zeigt aus dem Abbild heraus
    os.symlink("../../../../../../" + str(outside / "geheim").lstrip("/"), root / "etc/gshadow")
    os.symlink("/dev/null", root / "etc/systemd/system/maskiert.service")
    os.symlink("schleife-b", root / "etc/schleife-a")
    os.symlink("schleife-a", root / "etc/schleife-b")
    return HostSystem(str(root)), outside


def test_relative_and_absolute_links_stay_inside_the_image(tmp_path):
    system, _ = build(tmp_path)
    assert system.read("/etc/os-release") == "ID=test\n"
    assert system.read("/etc/resolv.conf") == "nameserver 127.0.0.53\n"
    assert system.read("/lib/systemd/system/ssh.service") == "[Unit]\n"
    assert system.access("/lib/systemd/system/ssh.service") == ACCESS_OK


def test_links_pointing_out_of_the_image_are_not_followed(tmp_path):
    system, outside = build(tmp_path)
    assert (outside / "geheim").exists()
    for path in ("/etc/shadow", "/etc/gshadow"):
        assert system.read(path) is None, path
        assert system.read_bytes(path) is None, path
        assert system.stat(path) is None, path
        assert system.access(path) == ACCESS_MISSING, path
    assert system.read("/../../" + str(outside / "geheim")) is None


def test_masked_unit_and_link_loops_do_not_break_anything(tmp_path):
    system, _ = build(tmp_path)
    assert system.read("/etc/systemd/system/maskiert.service") is None
    assert system.read("/etc/schleife-a") is None
    assert not system.exists("/etc/schleife-a")


def test_glob_reports_logical_paths_and_follows_directory_links_inside(tmp_path):
    system, _ = build(tmp_path)
    assert system.glob("/lib/systemd/system/*.service") == ["/lib/systemd/system/ssh.service"]
    assert system.glob("/usr/lib/systemd/system/*.service") == ["/usr/lib/systemd/system/ssh.service"]
    assert system.glob("/etc/ssh/*") == []
    assert system.glob("/gibt/es/nicht/*") == []
    assert system.listdir("/lib/systemd/system") == ["ssh.service"]


def test_live_system_paths_are_untouched():
    system = HostSystem("/")
    assert system.commands_enabled and system.root_display == "/"
    assert system.read("/proc/self/comm") is not None
    assert all(path.startswith("/etc/") for path in system.glob("/etc/*"))
