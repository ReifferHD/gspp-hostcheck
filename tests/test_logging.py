from conftest import base_files, enable, install, run
from gspp_hostcheck.checks.logging_ import _parse_retention, _rsyslog_forwarding
from gspp_hostcheck.model import Status
from gspp_hostcheck.system import FakeSystem

GIB = 1024 ** 3


def journald(persistent=True, conf=None, **extra):
    files = install(base_files(**extra), "systemd-journald.service")
    if persistent:
        files["/var/log/journal/abc123/system.journal"] = ""
    if conf is not None:
        files["/etc/systemd/journald.conf"] = conf
    return files


def test_persistent_journal():
    assert run("protokollierung-dauerhaft", journald()).status is Status.PASS
    volatile = run("protokollierung-dauerhaft", journald(persistent=False))
    assert volatile.status is Status.FAIL
    forced_off = journald(conf="[Journal]\nStorage=volatile\n")
    assert run("protokollierung-dauerhaft", forced_off).status is Status.FAIL
    forced_on = journald(persistent=False, conf="[Journal]\n#Storage=auto\nStorage=persistent\n")
    assert run("protokollierung-dauerhaft", forced_on).status is Status.PASS


def test_rsyslog_counts_as_persistent():
    files = enable(journald(persistent=False), "rsyslog.service")
    assert run("protokollierung-dauerhaft", files).status is Status.PASS


def test_retention_against_target():
    short = journald(conf="[Journal]\nMaxRetentionSec=1week\n")
    result = run("protokollierung-dauerhaft", short, params={"log_aufbewahrung_tage": "90"})
    assert result.status is Status.FAIL and "7 Tagen" in result.summary
    assert run("protokollierung-dauerhaft", short, params={"log_aufbewahrung_tage": "7"}).status is Status.PASS
    assert run("protokollierung-dauerhaft", journald(), params={"log_aufbewahrung_tage": "90"}).status is Status.PASS


def test_parse_retention():
    assert _parse_retention("1month") == 2629800
    assert _parse_retention("2w") == 1209600
    assert _parse_retention("90day") == 90 * 86400
    assert _parse_retention("0") is None
    assert _parse_retention("") is None


def test_auth_logging():
    assert run("protokollierung-anmeldungen", journald()).status is Status.PASS
    assert run("protokollierung-anmeldungen", journald(persistent=False)).status is Status.FAIL
    quiet = journald(**{"/etc/ssh/sshd_config": "LogLevel QUIET\n"})
    result = run("protokollierung-anmeldungen", quiet)
    assert result.status is Status.FAIL


def test_auth_logging_via_rsyslog_rule():
    with_rule = enable(journald(persistent=False, **{"/etc/rsyslog.conf": "auth,authpriv.*\t\t/var/log/auth.log\n"}), "rsyslog.service")
    assert run("protokollierung-anmeldungen", with_rule).status is Status.PASS
    without = enable(journald(persistent=False, **{"/etc/rsyslog.conf": "# auth,authpriv.* /var/log/auth.log\nmail.* /var/log/mail.log\n"}), "rsyslog.service")
    assert run("protokollierung-anmeldungen", without).status is Status.UNKNOWN


AUDIT_RULE = "-a always,exit -F arch=b64 -S execve -k exec\n"


def test_command_logging_auditd():
    files = enable(base_files(**{"/etc/audit/rules.d/exec.rules": "# Programmaufrufe\n" + AUDIT_RULE}), "auditd.service")
    assert run("protokollierung-befehle", files).status is Status.PASS
    rule_without_service = install(base_files(**{"/etc/audit/rules.d/exec.rules": AUDIT_RULE}), "auditd.service")
    assert run("protokollierung-befehle", rule_without_service).status is Status.FAIL
    other_rules = enable(base_files(**{"/etc/audit/rules.d/time.rules": "-a always,exit -F arch=b64 -S adjtimex -k time\n"}), "auditd.service")
    assert run("protokollierung-befehle", other_rules).status is Status.FAIL


def test_command_logging_loaded_rules_win():
    files = enable(base_files(), "auditd.service")
    assert run("protokollierung-befehle", files, commands={"auditctl -l": "-a always,exit -F arch=b64 -S execve,execveat -F key=exec\n"}).status is Status.PASS


def test_command_logging_alternatives_and_unreadable_rules():
    snoopy = base_files(**{"/etc/ld.so.preload": "/lib/x86_64-linux-gnu/libsnoopy.so\n"})
    assert run("protokollierung-befehle", snoopy).status is Status.PASS
    tty = base_files(**{"/etc/pam.d/sshd": "session required pam_tty_audit.so enable=*\n"})
    assert run("protokollierung-befehle", tty).status is Status.PASS
    unreadable = enable(base_files(**{"/etc/audit/rules.d/exec.rules": (None, 0o640)}), "auditd.service")
    assert run("protokollierung-befehle", unreadable, root=False).status is Status.UNKNOWN
    assert run("protokollierung-befehle", base_files()).status is Status.FAIL


def test_log_storage():
    disk = {"/var/log": (100 * GIB, 40 * GIB)}
    assert run("protokollierung-speicher", journald(), disk=disk).status is Status.PASS
    nearly_full = {"/var/log": (100 * GIB, 4 * GIB)}
    result = run("protokollierung-speicher", journald(), disk=nearly_full)
    assert result.status is Status.FAIL and "4 %" in result.summary
    assert run("protokollierung-speicher", journald(), disk=nearly_full, params={"log_speicher_frei_min_prozent": "3"}).status is Status.PASS
    assert run("protokollierung-speicher", journald()).status is Status.UNKNOWN  # Füllstand nicht messbar


def test_log_storage_rsyslog_needs_rotation():
    disk = {"/var/log": (100 * GIB, 40 * GIB)}
    no_rotation = enable(journald(persistent=False), "rsyslog.service")
    assert run("protokollierung-speicher", no_rotation, disk=disk).status is Status.FAIL
    rotated = enable(journald(persistent=False, **{"/etc/logrotate.conf": "weekly\n"}), "rsyslog.service", "logrotate.timer")
    assert run("protokollierung-speicher", rotated, disk=disk).status is Status.PASS
    cron = enable(journald(persistent=False, **{"/etc/logrotate.conf": "weekly\n", "/etc/cron.daily/logrotate": "#!/bin/sh\n"}), "rsyslog.service")
    assert run("protokollierung-speicher", cron, disk=disk).status is Status.PASS


def test_rsyslog_forwarding_patterns():
    def forwarding(text):
        return _rsyslog_forwarding(FakeSystem(files={"/etc/rsyslog.conf": text}))

    assert forwarding("*.* @@logs.example.org:6514\n")
    assert forwarding("*.* @10.0.0.5\n")
    assert forwarding('action(type="omfwd" target="logs.example.org" port="6514" protocol="tcp")\n')
    assert forwarding("# *.* @@logs.example.org\n") is None
    assert forwarding("auth.* /var/log/auth.log\n$ActionFileDefaultTemplate RSYSLOG_TraditionalFileFormat\n") is None


def test_tamper_protection():
    assert run("protokollierung-manipulationsschutz", journald()).status is Status.FAIL
    forwarded = enable(journald(**{"/etc/rsyslog.d/50-remote.conf": "*.* @@logs.example.org:6514\n"}), "rsyslog.service")
    assert run("protokollierung-manipulationsschutz", forwarded).status is Status.PASS
    configured_but_off = install(journald(**{"/etc/rsyslog.d/50-remote.conf": "*.* @@logs.example.org:6514\n"}), "rsyslog.service")
    assert run("protokollierung-manipulationsschutz", configured_but_off).status is Status.FAIL
    shipper = enable(journald(), "filebeat.service")
    assert run("protokollierung-manipulationsschutz", shipper).status is Status.PASS
    sealed = journald(**{"/var/log/journal/abc123/fss": ""})
    assert run("protokollierung-manipulationsschutz", sealed).status is Status.PASS


def test_logging_in_container_is_not_applicable():
    files = journald(**{"/.dockerenv": ""})
    for check in ("protokollierung-dauerhaft", "protokollierung-anmeldungen", "protokollierung-befehle", "protokollierung-speicher", "protokollierung-manipulationsschutz"):
        assert run(check, files).status is Status.NA


def test_system_container_is_checked_like_a_host():
    lxc = journald(**{"/run/systemd/container": "lxc\n"})
    assert run("protokollierung-dauerhaft", lxc).status is Status.PASS
    assert run("kernel-aslr", lxc).status is Status.NA  # der Kernel gehört weiter zum Host
    dns = base_files(**{"/run/systemd/container": "lxc\n", "/etc/resolv.conf": "nameserver 10.0.0.53\n"})
    assert run("dns-verschluesselung", dns).status is Status.FAIL
