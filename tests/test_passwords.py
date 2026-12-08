from conftest import base_files, enable, run
from gspp_hostcheck.checks.passwords import _parse_seconds
from gspp_hostcheck.model import Status
from gspp_hostcheck.system import FakeSystem
from gspp_hostcheck.util.conf import find_pam_module, pam_arg, pam_lines

COMMON_PASSWORD = "password\t[success=1 default=ignore]\tpam_unix.so obscure use_authtok try_first_pass yescrypt\npassword\trequisite\tpam_deny.so\n"
PWQUALITY = "password\trequisite\tpam_pwquality.so retry=3\n"


def pam(password=COMMON_PASSWORD, auth="auth [success=1 default=ignore] pam_unix.so nullok\n", **extra):
    return base_files(**{"/etc/pam.d/common-password": password, "/etc/pam.d/common-auth": auth}, **extra)


def test_pam_parser_follows_includes_and_strips_paths():
    files = {
        "/etc/pam.d/sshd": "@include common-auth\nauth       required     /usr/lib/security/pam_faillock.so preauth deny=5 # Kommentar\n-session optional pam_systemd.so\n",
        "/etc/pam.d/common-auth": "auth\t[success=1 default=ignore]\tpam_unix.so nullok\nauth substack other-stack\n",
        "/etc/pam.d/other-stack": "auth sufficient pam_sss.so\n",
    }
    lines = pam_lines(FakeSystem(files=files), ["/etc/pam.d/sshd"])
    modules = [line[3] for line in lines]
    assert modules == ["pam_unix.so", "pam_sss.so", "pam_faillock.so", "pam_systemd.so"]
    faillock = find_pam_module(lines, "pam_faillock.so", "auth")[0]
    assert pam_arg(faillock[4], "deny") == "5"
    assert pam_arg(faillock[4], "preauth") == ""
    assert pam_arg(faillock[4], "unlock_time") is None
    assert "Kommentar" not in faillock[4]


def test_quality_module():
    assert run("passwort-trivial", pam()).status is Status.FAIL
    assert run("passwort-trivial", pam(PWQUALITY + COMMON_PASSWORD)).status is Status.PASS
    assert run("passwort-trivial", base_files()).status is Status.UNKNOWN


def test_quality_module_with_dictionary_check_switched_off():
    files = pam(PWQUALITY + COMMON_PASSWORD, **{"/etc/security/pwquality.conf": "# dictcheck = 1\ndictcheck = 0\n"})
    assert run("passwort-trivial", files).status is Status.FAIL
    dropin = pam(PWQUALITY + COMMON_PASSWORD, **{"/etc/security/pwquality.conf": "minlen = 12\n", "/etc/security/pwquality.conf.d/10.conf": "dictcheck=0\n"})
    assert run("passwort-trivial", dropin).status is Status.FAIL


def test_quality_on_rhel_stack():
    files = base_files(**{"/etc/pam.d/system-auth": "password requisite pam_pwquality.so local_users_only\npassword sufficient pam_unix.so sha512 shadow use_authtok\n"})
    assert run("passwort-trivial", files).status is Status.PASS


def test_history():
    assert run("passwort-wiederverwendung", pam()).status is Status.FAIL
    with_history = pam("password required pam_pwhistory.so remember=5 use_authtok\n" + COMMON_PASSWORD)
    result = run("passwort-wiederverwendung", with_history)
    assert result.status is Status.PASS and "5" in result.summary
    unix = pam("password sufficient pam_unix.so sha512 remember=4\n")
    assert run("passwort-wiederverwendung", unix).status is Status.PASS
    zero = pam("password required pam_pwhistory.so remember=0\n" + COMMON_PASSWORD)
    assert run("passwort-wiederverwendung", zero).status is Status.FAIL


SHADOW = "root:*:19000:0:99999:7:::\nanna:$y$j9T$abc:19000:0:{max}:7:::\nsvc:!:19000:0:90:7:::\n"


def test_rotation_is_a_failure_in_grundschutz_plus_plus():
    good = base_files(**{"/etc/login.defs": "PASS_MAX_DAYS\t99999\n", "/etc/shadow": SHADOW.format(max=99999)})
    assert run("passwort-wechselzwang", good).status is Status.PASS
    default = base_files(**{"/etc/login.defs": "PASS_MAX_DAYS 90\n", "/etc/shadow": SHADOW.format(max=99999)})
    assert run("passwort-wechselzwang", default).status is Status.FAIL
    account = base_files(**{"/etc/login.defs": "PASS_MAX_DAYS 99999\n", "/etc/shadow": SHADOW.format(max=60)})
    result = run("passwort-wechselzwang", account)
    assert result.status is Status.FAIL and "anna (60 Tage)" in result.summary
    assert "svc" not in result.summary  # gesperrtes Konto zählt nicht


def test_rotation_commented_and_disabled_values():
    files = base_files(**{"/etc/login.defs": "#PASS_MAX_DAYS 30\nPASS_MAX_DAYS -1\n", "/etc/shadow": SHADOW.format(max="")})
    assert run("passwort-wechselzwang", files).status is Status.PASS


def test_rotation_without_shadow_is_unknown():
    files = base_files(**{"/etc/login.defs": "PASS_MAX_DAYS 99999\n", "/etc/shadow": (None, 0o640)})
    assert run("passwort-wechselzwang", files, root=False).status is Status.UNKNOWN
    assert run("passwort-wechselzwang", base_files(), root=False).status is Status.UNKNOWN


def test_lockout():
    assert run("anmeldeversuche-begrenzt", pam()).status is Status.FAIL
    faillock = pam(auth="auth required pam_faillock.so preauth\nauth [success=1 default=ignore] pam_unix.so\nauth [default=die] pam_faillock.so authfail\n")
    assert run("anmeldeversuche-begrenzt", faillock).status is Status.PASS
    off = pam(auth="auth required pam_faillock.so preauth deny=0\n")
    assert run("anmeldeversuche-begrenzt", off).status is Status.FAIL
    conf_off = pam(auth="auth required pam_faillock.so preauth\n", **{"/etc/security/faillock.conf": "deny = 0\n"})
    assert run("anmeldeversuche-begrenzt", conf_off).status is Status.FAIL


def test_lockout_by_fail2ban():
    files = enable(pam(), "fail2ban.service")
    result = run("anmeldeversuche-begrenzt", files)
    assert result.status is Status.PASS and "fail2ban" in result.summary
    assert any("nicht feststellbar" in line for line in result.evidence)


def test_fail2ban_counts_only_with_an_enabled_jail():
    jail_conf = "[INCLUDES]\nbefore = paths-debian.conf\n[DEFAULT]\nenabled = false\nbanaction = %(banaction_allports)s\n[sshd]\nport = ssh\n[nginx-http-auth]\nport = http,https\n"
    idle = enable(pam(**{"/etc/fail2ban/jail.conf": jail_conf}), "fail2ban.service")
    result = run("anmeldeversuche-begrenzt", idle)
    assert result.status is Status.FAIL
    assert any("kein Jail" in line for line in result.evidence)

    active = dict(idle)
    active["/etc/fail2ban/jail.local"] = "[DEFAULT]\nbantime = 1h\n[sshd]\nenabled = true\nbackend = systemd\n"
    result = run("anmeldeversuche-begrenzt", active)
    assert result.status is Status.PASS and "Jails: sshd" in result.summary

    overridden = dict(active)
    overridden["/etc/fail2ban/jail.d/zz.local"] = "[sshd]\nenabled = false\n"
    assert run("anmeldeversuche-begrenzt", overridden).status is Status.FAIL


def test_enabled_jails_order_and_broken_config():
    from gspp_hostcheck.system import FakeSystem
    from gspp_hostcheck.util.fail2ban import enabled_jails

    assert enabled_jails(FakeSystem(files={})) is None
    debian = {"/etc/fail2ban/jail.conf": "[DEFAULT]\nenabled = false\n[sshd]\n[recidive]\n", "/etc/fail2ban/jail.d/defaults-debian.conf": "[sshd]\nenabled = true\n"}
    assert enabled_jails(FakeSystem(files=debian)) == ["sshd"]
    everything = {"/etc/fail2ban/jail.local": "[DEFAULT]\nenabled = true\n[sshd]\n[recidive]\nenabled = no\n"}
    assert enabled_jails(FakeSystem(files=everything)) == ["sshd"]
    assert enabled_jails(FakeSystem(files={"/etc/fail2ban/jail.local": "enabled = true\n"})) is None


def test_local_lockout_needs_pam_and_address_bans_do_not_count():
    with_password = {"/etc/shadow": ("root:*:19000::::::\nanna:$y$j9T$abc:19000::::::\n", 0o640)}
    guarded = enable(pam(**with_password), "fail2ban.service")
    result = run("anmeldeversuche-lokal", guarded)
    assert result.status is Status.FAIL and "Ausnahme" in result.remediation
    faillock = pam(auth="auth required pam_faillock.so preauth\nauth [default=die] pam_faillock.so authfail\n", **with_password)
    assert run("anmeldeversuche-lokal", faillock).status is Status.PASS
    assert run("anmeldeversuche-lokal", base_files()).status is Status.UNKNOWN


def test_local_lockout_not_applicable_without_any_password():
    locked = pam(**{"/etc/shadow": ("root:*:19000::::::\nanna:!:19000::::::\n", 0o640)})
    assert run("anmeldeversuche-lokal", locked).status is Status.NA
    unreadable = pam(**{"/etc/shadow": (None, 0o640)})
    assert run("anmeldeversuche-lokal", unreadable, root=False).status is Status.FAIL


def test_parse_seconds():
    assert _parse_seconds("900") == 900
    assert _parse_seconds("15min") == 900
    assert _parse_seconds("1h 30min") == 5400
    assert _parse_seconds("infinity") is None
    assert _parse_seconds("0") is None
    assert _parse_seconds("abc") is None


def test_idle_timeout():
    assert run("sitzung-inaktivitaet", base_files()).status is Status.FAIL
    tmout = base_files(**{"/etc/profile.d/tmout.sh": "readonly TMOUT=600\nexport TMOUT\n"})
    assert run("sitzung-inaktivitaet", tmout).status is Status.PASS
    too_long = base_files(**{"/etc/profile.d/tmout.sh": "export TMOUT=7200\n"})
    assert run("sitzung-inaktivitaet", too_long).status is Status.FAIL
    assert run("sitzung-inaktivitaet", too_long, params={"inaktivitaet_max_sekunden": "7200"}).status is Status.PASS
    commented = base_files(**{"/etc/profile": "# TMOUT=300\nTMOUT=0\n"})
    assert run("sitzung-inaktivitaet", commented).status is Status.FAIL


def test_idle_timeout_logind_and_sshd():
    logind = base_files(**{"/etc/systemd/logind.conf": "[Login]\nStopIdleSessionSec=10min\n"})
    assert run("sitzung-inaktivitaet", logind).status is Status.PASS
    sshd = base_files(**{"/etc/ssh/sshd_config": "ChannelTimeout session=5m\n"})
    assert run("sitzung-inaktivitaet", sshd).status is Status.PASS
