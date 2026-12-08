from conftest import base_files, run
from gspp_hostcheck.model import Status

PASSWD = "root:x:0:0:root:/root:/bin/bash\nanna:x:1000:1000::/home/anna:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n"
SHADOW = "root:*:19000:0:99999:7:::\nanna:$y$j9T$abc$def:19000:0:99999:7:::\nwww-data:*:19000:0:99999:7:::\n"


def files(**extra):
    data = base_files(**{"/etc/passwd": PASSWD, "/etc/shadow": (SHADOW, 0o640, 0, 42)})
    data.update(extra)
    return data


def test_empty_password_pass_and_fail():
    assert run("konten-leeres-passwort", files()).status is Status.PASS
    bad = files(**{"/etc/shadow": (SHADOW.replace("anna:$y$j9T$abc$def", "anna:"), 0o640)})
    result = run("konten-leeres-passwort", bad)
    assert result.status is Status.FAIL and "anna" in result.summary


def test_empty_password_field_in_passwd_fails_even_without_shadow():
    bad = base_files(**{"/etc/passwd": PASSWD.replace("anna:x:", "anna::"), "/etc/shadow": (None, 0o640)})
    assert run("konten-leeres-passwort", bad, root=False).status is Status.FAIL


def test_unreadable_shadow_is_unknown_not_pass():
    data = base_files(**{"/etc/passwd": PASSWD, "/etc/shadow": (None, 0o640)})
    assert run("konten-leeres-passwort", data, root=False).status is Status.UNKNOWN


def test_uid0():
    assert run("konten-uid0", files()).status is Status.PASS
    bad = files(**{"/etc/passwd": PASSWD + "toor:x:0:0::/root:/bin/sh\n"})
    result = run("konten-uid0", bad)
    assert result.status is Status.FAIL and "toor" in result.summary
    assert run("konten-uid0", base_files()).status is Status.UNKNOWN


def test_sudo_not_installed():
    assert run("sudo-ohne-passwort", base_files()).status is Status.NA


def test_sudo_rules():
    ok = files(**{"/etc/sudoers": "root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n"})
    assert run("sudo-ohne-passwort", ok).status is Status.PASS
    narrow = files(**{"/etc/sudoers": "deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart app\n"})
    assert run("sudo-ohne-passwort", narrow).status is Status.PASS
    for rule in ("anna ALL=(ALL) NOPASSWD: ALL", "%wheel ALL=(ALL:ALL) NOPASSWD:ALL", "anna ALL=(ALL) NOPASSWD: /bin/ls, ALL"):
        result = run("sudo-ohne-passwort", files(**{"/etc/sudoers": rule + "\n"}))
        assert result.status is Status.FAIL, rule


def test_sudo_commented_rule_and_ignored_file_names():
    data = files(
        **{
            "/etc/sudoers": "# anna ALL=(ALL) NOPASSWD: ALL\n",
            "/etc/sudoers.d/90-cloud.bak": "anna ALL=(ALL) NOPASSWD: ALL\n",
            "/etc/sudoers.d/old~": "anna ALL=(ALL) NOPASSWD: ALL\n",
        }
    )
    assert run("sudo-ohne-passwort", data).status is Status.PASS


def test_sudo_dropin_and_line_continuation():
    data = files(**{"/etc/sudoers": "root ALL=(ALL) ALL\n", "/etc/sudoers.d/90-cloud-init-users": "ubuntu ALL=(ALL) \\\n  NOPASSWD: ALL\n"})
    result = run("sudo-ohne-passwort", data)
    assert result.status is Status.FAIL and "ubuntu" in result.summary


def test_sudo_defaults_not_authenticate():
    data = files(**{"/etc/sudoers": "Defaults env_reset, !authenticate\nroot ALL=(ALL) ALL\n"})
    assert run("sudo-ohne-passwort", data).status is Status.FAIL
    scoped = files(**{"/etc/sudoers": "Defaults:anna !authenticate\n"})
    assert run("sudo-ohne-passwort", scoped).status is Status.FAIL
    harmless = files(**{"/etc/sudoers": "Defaults env_reset\nDefaults authenticate\n"})
    assert run("sudo-ohne-passwort", harmless).status is Status.PASS


def test_sudo_unreadable_is_unknown():
    data = files(**{"/etc/sudoers": (None, 0o440)})
    assert run("sudo-ohne-passwort", data, root=False).status is Status.UNKNOWN
    partly = files(**{"/etc/sudoers": "root ALL=(ALL) ALL\n", "/etc/sudoers.d/secret": (None, 0o440)})
    assert run("sudo-ohne-passwort", partly, root=False).status is Status.UNKNOWN


def test_auth_file_permissions():
    good = files(
        **{
            "/etc/passwd": (PASSWD, 0o644),
            "/etc/ssh/ssh_host_ed25519_key": ("k", 0o600),
            "/home/anna/.ssh/id_ed25519": ("k", 0o600, 1000, 1000),
            "/home/anna/.ssh/id_ed25519.pub": ("k", 0o644, 1000, 1000),
            "/home/anna/.ssh/authorized_keys": ("k", 0o600, 1000, 1000),
        }
    )
    assert run("authentifizierungsmittel-dateirechte", good).status is Status.PASS


def test_auth_file_permissions_findings():
    bad = files(
        **{
            "/etc/shadow": (SHADOW, 0o644),
            "/etc/ssh/ssh_host_rsa_key": ("k", 0o644),
            "/home/anna/.ssh/id_rsa": ("k", 0o644, 1000, 1000),
            "/home/anna/.ssh/authorized_keys": ("k", 0o666, 1000, 1000),
        }
    )
    result = run("authentifizierungsmittel-dateirechte", bad)
    assert result.status is Status.FAIL
    text = "\n".join(result.evidence)
    for path in ("/etc/shadow", "ssh_host_rsa_key", "id_rsa", "authorized_keys"):
        assert path in text


def test_private_key_owned_by_someone_else():
    bad = files(**{"/home/anna/.ssh/id_ed25519": ("k", 0o600, 1001, 1001)})
    assert run("authentifizierungsmittel-dateirechte", bad).status is Status.FAIL


def test_nothing_to_check_is_unknown():
    assert run("authentifizierungsmittel-dateirechte", base_files()).status is Status.UNKNOWN
