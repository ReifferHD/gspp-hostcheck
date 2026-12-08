from conftest import base_files, run
from gspp_hostcheck.checks.ssh import weak_algorithms
from gspp_hostcheck.model import Status
from gspp_hostcheck.util.sshd import load_sshd
from gspp_hostcheck.system import FakeSystem

SSHD = "/etc/ssh/sshd_config"


def cfg(text, **extra):
    return base_files(**{SSHD: text}, **extra)


def test_no_sshd_is_not_applicable():
    for check in ("ssh-leere-passwoerter", "ssh-nur-schluessel", "ssh-root-login", "ssh-weiterleitungen", "ssh-kryptoverfahren", "ssh-hostschluessel"):
        assert run(check).status is Status.NA, check


def test_empty_passwords():
    assert run("ssh-leere-passwoerter", cfg("PermitEmptyPasswords yes\n")).status is Status.FAIL
    assert run("ssh-leere-passwoerter", cfg("# nichts gesetzt\n")).status is Status.PASS


def test_key_only_default_is_password_login():
    result = run("ssh-nur-schluessel", cfg("# OpenSSH-Vorgaben\n"))
    assert result.status is Status.FAIL
    assert "PasswordAuthentication" in result.summary


def test_key_only_pass_and_kbd_interactive():
    assert run("ssh-nur-schluessel", cfg("PasswordAuthentication no\nKbdInteractiveAuthentication no\n")).status is Status.PASS
    # Alter Name der Option wird erkannt.
    assert run("ssh-nur-schluessel", cfg("PasswordAuthentication no\nChallengeResponseAuthentication no\n")).status is Status.PASS
    still_open = run("ssh-nur-schluessel", cfg("PasswordAuthentication no\n"))
    assert still_open.status is Status.FAIL and "KbdInteractive" in still_open.summary


def test_key_only_via_authentication_methods():
    assert run("ssh-nur-schluessel", cfg("AuthenticationMethods publickey,keyboard-interactive publickey\n")).status is Status.PASS
    assert run("ssh-nur-schluessel", cfg("AuthenticationMethods publickey password\n")).status is Status.FAIL


def test_first_value_wins_and_include_is_followed():
    files = cfg(
        "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\n",
        **{"/etc/ssh/sshd_config.d/50-hardening.conf": "PasswordAuthentication no\nKbdInteractiveAuthentication no\n"},
    )
    assert run("ssh-nur-schluessel", files).status is Status.PASS


def test_unreadable_include_means_unknown_not_pass():
    files = cfg(
        "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n",
        **{"/etc/ssh/sshd_config.d/50-cloud-init.conf": (None, 0o600)},
    )
    result = run("ssh-nur-schluessel", files, root=False)
    assert result.status is Status.UNKNOWN
    assert "Root" in result.remediation


def test_match_block_values_are_not_taken_as_global():
    files = cfg("PermitRootLogin no\nMatch Address 10.0.0.0/8\n  PermitRootLogin yes\n  PasswordAuthentication yes\n")
    config = load_sshd(FakeSystem(files=files))
    assert config.get("permitrootlogin") == "no"
    assert config.has_match
    assert run("ssh-root-login", files).status is Status.PASS


def test_match_in_included_file_ends_with_that_file():
    files = cfg(
        "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\n",
        **{"/etc/ssh/sshd_config.d/10-match.conf": "Match User backup\n  PermitRootLogin yes\n"},
    )
    assert run("ssh-root-login", files).status is Status.PASS


def test_root_login_variants():
    assert run("ssh-root-login", cfg("PermitRootLogin no\n")).status is Status.PASS
    assert run("ssh-root-login", cfg("PermitRootLogin forced-commands-only\n")).status is Status.PASS
    default = run("ssh-root-login", cfg(""))
    assert default.status is Status.FAIL and "mit Schlüssel" in default.summary
    assert "auch mit Passwort" in run("ssh-root-login", cfg("PermitRootLogin yes\n")).summary


def test_effective_config_from_sshd_t_is_preferred():
    commands = {"sshd -T": "permitrootlogin no\npasswordauthentication no\nkbdinteractiveauthentication no\npermitemptypasswords no\n"}
    files = cfg("PermitRootLogin yes\n")
    result = run("ssh-root-login", files, commands=commands)
    assert result.status is Status.PASS
    assert "sshd -T" in result.evidence[0]


def test_sshd_t_not_used_without_root():
    commands = {"sshd -T": "permitrootlogin no\n"}
    assert run("ssh-root-login", cfg("PermitRootLogin yes\n"), commands=commands, root=False).status is Status.FAIL


def test_agent_forwarding_server_and_client():
    assert run("ssh-agent-weiterleitung", cfg("")).status is Status.FAIL  # OpenSSH-Vorgabe: yes
    assert run("ssh-agent-weiterleitung", cfg("AllowAgentForwarding no\n")).status is Status.PASS
    client = cfg("AllowAgentForwarding no\n", **{"/etc/ssh/ssh_config": "Host *\n    ForwardAgent yes\n"})
    result = run("ssh-agent-weiterleitung", client)
    assert result.status is Status.FAIL and "Client" in result.summary


def test_agent_forwarding_client_only_system():
    files = base_files(**{"/etc/ssh/ssh_config": "Host *\n  ForwardAgent no\n"})
    assert run("ssh-agent-weiterleitung", files).status is Status.PASS
    assert run("ssh-agent-weiterleitung", base_files()).status is Status.NA


def test_forwarding():
    assert run("ssh-weiterleitungen", cfg("")).status is Status.FAIL  # AllowTcpForwarding yes ist Vorgabe
    assert run("ssh-weiterleitungen", cfg("AllowTcpForwarding no\nX11Forwarding no\n")).status is Status.PASS
    assert run("ssh-weiterleitungen", cfg("AllowTcpForwarding local\n")).status is Status.PASS
    x11 = run("ssh-weiterleitungen", cfg("AllowTcpForwarding no\nX11Forwarding yes\n"))
    assert x11.status is Status.FAIL and "X11Forwarding" in x11.summary


def test_weak_algorithm_list():
    assert weak_algorithms("ciphers", "aes256-gcm@openssh.com,aes128-ctr,aes128-cbc,3des-cbc") == ["aes128-cbc", "3des-cbc"]
    assert weak_algorithms("macs", "hmac-sha2-256-etm@openssh.com,hmac-sha1,umac-64@openssh.com,umac-128@openssh.com") == ["hmac-sha1", "umac-64@openssh.com"]
    assert weak_algorithms("kexalgorithms", "curve25519-sha256,diffie-hellman-group14-sha256,diffie-hellman-group14-sha1") == ["diffie-hellman-group14-sha1"]
    assert weak_algorithms("hostkeyalgorithms", "rsa-sha2-512,ssh-ed25519,ssh-rsa") == ["ssh-rsa"]


EFFECTIVE_GOOD = (
    "ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-ctr\n"
    "macs hmac-sha2-256-etm@openssh.com,hmac-sha2-512\n"
    "kexalgorithms curve25519-sha256,diffie-hellman-group16-sha512\n"
    "hostkeyalgorithms ssh-ed25519,rsa-sha2-512\n"
    "pubkeyacceptedalgorithms ssh-ed25519,rsa-sha2-256\n"
)


def test_crypto_with_effective_config():
    assert run("ssh-kryptoverfahren", cfg(""), commands={"sshd -T": EFFECTIVE_GOOD}).status is Status.PASS
    bad = EFFECTIVE_GOOD.replace("hmac-sha2-512\n", "hmac-sha2-512,hmac-sha1,umac-64@openssh.com\n")
    result = run("ssh-kryptoverfahren", cfg(""), commands={"sshd -T": bad})
    assert result.status is Status.FAIL
    assert "MACs -hmac-sha1,umac-64@openssh.com" in result.remediation


def test_crypto_without_root_is_unknown_unless_explicitly_weak():
    assert run("ssh-kryptoverfahren", cfg(""), root=False).status is Status.UNKNOWN
    explicit = run("ssh-kryptoverfahren", cfg("Ciphers aes128-cbc,aes256-ctr\n"), root=False)
    assert explicit.status is Status.FAIL and "aes128-cbc" in explicit.summary
    added = run("ssh-kryptoverfahren", cfg("KexAlgorithms +diffie-hellman-group1-sha1\n"), root=False)
    assert added.status is Status.FAIL
    removed = run("ssh-kryptoverfahren", cfg("MACs -hmac-sha1\n"), root=False)
    assert removed.status is Status.UNKNOWN


def test_hostkeys():
    files = cfg("", **{"/etc/ssh/ssh_host_rsa_key.pub": "x", "/etc/ssh/ssh_host_ed25519_key.pub": "x"})
    good = {
        "ssh-keygen -l -f /etc/ssh/ssh_host_rsa_key.pub": "3072 SHA256:abc root@srv1 (RSA)\n",
        "ssh-keygen -l -f /etc/ssh/ssh_host_ed25519_key.pub": "256 SHA256:def root@srv1 (ED25519)\n",
    }
    assert run("ssh-hostschluessel", files, commands=good).status is Status.PASS
    weak = dict(good)
    weak["ssh-keygen -l -f /etc/ssh/ssh_host_rsa_key.pub"] = "2048 SHA256:abc root@srv1 (RSA)\n"
    result = run("ssh-hostschluessel", files, commands=weak)
    assert result.status is Status.FAIL and "RSA 2048" in result.summary
    assert run("ssh-hostschluessel", files).status is Status.UNKNOWN  # kein ssh-keygen
