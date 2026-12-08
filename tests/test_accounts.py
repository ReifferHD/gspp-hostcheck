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


KEY_A = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAA anna@laptop"
KEY_B = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBBBB ben@pc"
KEY_ONLY = "PasswordAuthentication no\nKbdInteractiveAuthentication no\n"


def shared(keys, sshd=KEY_ONLY, **extra):
    data = files(**{"/etc/ssh/sshd_config": sshd, "/home/anna/.ssh/authorized_keys": keys})
    data.update(extra)
    return data


def test_parse_authorized_keys_handles_options_comments_and_authorities():
    from gspp_hostcheck.checks.accounts import parse_authorized_keys

    text = (
        "# Kommentar\n\n"
        + KEY_A
        + '\ncommand="/usr/bin/backup --all",no-pty ssh-rsa AAAAB3Nza backup job\n'
        + "cert-authority,principals=ops ssh-ed25519 AAAACA Firmen-CA\n"
        + "kaputte zeile\n"
    )
    keys, authorities = parse_authorized_keys(text)
    assert [(kind, comment) for kind, _, comment in keys] == [("ssh-ed25519", "anna@laptop"), ("ssh-rsa", "backup job")]
    assert authorities == 1


def test_shared_account_one_key_per_account_passes():
    result = run("konten-gemeinsam-genutzt", shared(KEY_A + "\n"))
    assert result.status is Status.PASS
    assert any("anna (1)" in line for line in result.evidence)


def test_shared_account_several_keys_are_an_indication_not_a_verdict():
    result = run("konten-gemeinsam-genutzt", shared(KEY_A + "\n" + KEY_B + "\n"))
    assert result.status is Status.UNKNOWN
    assert any("anna@laptop" in line and "ben@pc" in line for line in result.evidence)
    assert "Ausnahme" in result.remediation


def test_shared_account_same_key_in_both_files_counts_once():
    data = shared(KEY_A + "\n", **{"/home/anna/.ssh/authorized_keys2": KEY_A + "\n"})
    assert run("konten-gemeinsam-genutzt", data).status is Status.PASS


def test_shared_account_certificate_authority_is_flagged():
    result = run("konten-gemeinsam-genutzt", shared("cert-authority ssh-ed25519 AAAACA Firmen-CA\n"))
    assert result.status is Status.UNKNOWN and any("cert-authority" in line for line in result.evidence)


def test_shared_account_password_login_hides_sharing():
    result = run("konten-gemeinsam-genutzt", shared(KEY_A + "\n", sshd="PasswordAuthentication yes\n"))
    assert result.status is Status.UNKNOWN and "Passwort" in result.summary


def test_shared_account_custom_key_file_and_command():
    custom = files(
        **{
            "/etc/ssh/sshd_config": KEY_ONLY + "AuthorizedKeysFile /etc/ssh/keys/%u\n",
            "/etc/ssh/keys/anna": KEY_A + "\n" + KEY_B + "\n",
        }
    )
    assert run("konten-gemeinsam-genutzt", custom).status is Status.UNKNOWN
    command = shared(KEY_A + "\n", sshd=KEY_ONLY + "AuthorizedKeysCommand /usr/bin/sss_ssh_authorizedkeys\n")
    result = run("konten-gemeinsam-genutzt", command)
    assert result.status is Status.UNKNOWN and "AuthorizedKeysCommand" in result.summary


def test_shared_account_unreadable_keys_and_missing_sshd_are_unknown():
    hidden = shared((None, 0o600))
    assert run("konten-gemeinsam-genutzt", hidden, root=False).status is Status.UNKNOWN
    assert run("konten-gemeinsam-genutzt", files()).status is Status.UNKNOWN
