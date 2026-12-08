from conftest import base_files, enable, install, run
from gspp_hostcheck.checks.updates import APT_SIMULATE, _version_key
from gspp_hostcheck.model import Status
from gspp_hostcheck.system import FakeSystem
from gspp_hostcheck.util.conf import apt_settings

DAY = 86400.0
NOW = 1_800_000_000.0
APT = {"/usr/bin/apt-get": "", "/var/lib/dpkg/status": ""}
AUTO = 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n'


def apt_files(conf=AUTO, timers=("apt-daily.timer", "apt-daily-upgrade.timer"), **extra):
    files = base_files(**APT, **extra)
    if conf is not None:
        files["/etc/apt/apt.conf.d/20auto-upgrades"] = conf
    return enable(files, *timers)


def test_apt_conf_parser_handles_comments_and_blocks():
    files = {
        "/etc/apt/apt.conf.d/10periodic": '// APT::Periodic::Update-Package-Lists "0";\nAPT::Periodic::Update-Package-Lists "1"; // täglich\n',
        "/etc/apt/apt.conf.d/50unattended-upgrades": 'Unattended-Upgrade::Automatic-Reboot "false";\nAPT::Periodic {\n  Unattended-Upgrade "1";\n};\n',
    }
    settings, read = apt_settings(FakeSystem(files=files))
    assert settings["APT::Periodic::Update-Package-Lists"] == "1"
    assert settings["APT::Periodic::Unattended-Upgrade"] == "1"
    assert len(read) == 2


def test_auto_check_apt():
    assert run("updates-automatische-suche", apt_files()).status is Status.PASS
    assert run("updates-automatische-suche", apt_files(conf=None)).status is Status.FAIL
    off = apt_files(conf='APT::Periodic::Update-Package-Lists "0";\n')
    assert run("updates-automatische-suche", off).status is Status.FAIL


def test_auto_check_apt_timer_disabled():
    files = install(apt_files(timers=()), "apt-daily.timer")
    result = run("updates-automatische-suche", files)
    assert result.status is Status.FAIL and "apt-daily.timer ist aus" in result.summary


def test_auto_check_prefers_effective_apt_config():
    commands = {"apt-config dump": 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "0";\n'}
    files = apt_files(conf='APT::Periodic::Update-Package-Lists "0";\n')
    assert run("updates-automatische-suche", files, commands=commands).status is Status.PASS


def test_auto_install_apt():
    with_tool = apt_files(**{"/usr/bin/unattended-upgrade": ""})
    assert run("updates-automatische-installation", with_tool).status is Status.PASS
    missing = run("updates-automatische-installation", apt_files())
    assert missing.status is Status.FAIL and "nicht installiert" in missing.summary
    off = apt_files(conf='APT::Periodic::Update-Package-Lists "1";\n', **{"/usr/bin/unattended-upgrade": ""})
    assert run("updates-automatische-installation", off).status is Status.FAIL


DNF = {"/usr/bin/dnf": "", "/etc/os-release": 'NAME="Rocky Linux"\nVERSION_ID="9.4"\nID=rocky\nID_LIKE="rhel centos fedora"\n'}


def test_dnf_automatic():
    none = base_files(**DNF)
    assert run("updates-automatische-suche", none).status is Status.FAIL
    assert run("updates-automatische-installation", none).status is Status.FAIL
    notify = enable(base_files(**DNF, **{"/etc/dnf/automatic.conf": "[commands]\napply_updates = no\n"}), "dnf-automatic.timer")
    assert run("updates-automatische-suche", notify).status is Status.PASS
    assert run("updates-automatische-installation", notify).status is Status.FAIL
    apply = enable(base_files(**DNF, **{"/etc/dnf/automatic.conf": "[commands]\napply_updates = yes\n"}), "dnf-automatic.timer")
    assert run("updates-automatische-installation", apply).status is Status.PASS
    install_timer = enable(base_files(**DNF), "dnf-automatic-install.timer")
    assert run("updates-automatische-installation", install_timer).status is Status.PASS


def test_unknown_package_manager():
    assert run("updates-automatische-suche", base_files()).status is Status.UNKNOWN
    assert run("updates-automatische-suche", base_files(**{"/usr/bin/zypper": ""})).status is Status.UNKNOWN


SIMULATE = " ".join(APT_SIMULATE)
STAMP = "/var/lib/apt/periodic/update-success-stamp"
PENDING = (
    "Inst openssl [3.0.13-1] (3.0.15-1~deb12u1 Debian-Security:12/stable-security [amd64])\n"
    "Inst vim [9.0-1] (9.0-2 Debian:12.8/stable [amd64])\n"
    "Conf openssl (3.0.15-1~deb12u1 Debian-Security:12/stable-security [amd64])\n"
)


def test_pending_updates_apt():
    files = apt_files(**{STAMP: ""})
    fresh = {STAMP: NOW - DAY}
    result = run("updates-ausstehend", files, commands={SIMULATE: PENDING}, mtimes=fresh)
    assert result.status is Status.FAIL and "1 Sicherheitsupdate steht" in result.summary
    only_regular = "Inst vim [9.0-1] (9.0-2 Debian:12.8/stable [amd64])\n"
    assert run("updates-ausstehend", files, commands={SIMULATE: only_regular}, mtimes=fresh).status is Status.PASS


def test_stale_package_lists_never_pass():
    files = apt_files(**{STAMP: ""})
    result = run("updates-ausstehend", files, commands={SIMULATE: ""}, mtimes={STAMP: NOW - 30 * DAY})
    assert result.status is Status.UNKNOWN
    no_stamp = run("updates-ausstehend", apt_files(), commands={SIMULATE: ""})
    assert no_stamp.status is Status.UNKNOWN


def test_pending_updates_command_fails():
    assert run("updates-ausstehend", apt_files(**{STAMP: ""}), commands={SIMULATE: (100, "E: ...")}).status is Status.UNKNOWN


def test_pending_updates_dnf():
    command = "dnf -C -q check-update --security"
    files = base_files(**DNF)
    assert run("updates-ausstehend", files, commands={command: (0, "")}).status is Status.PASS
    result = run("updates-ausstehend", files, commands={command: (100, "openssl.x86_64  1:3.0.7-28.el9_4  baseos\n")})
    assert result.status is Status.FAIL and "openssl.x86_64" in result.evidence[1]
    assert run("updates-ausstehend", files, commands={command: (1, "Error")}).status is Status.UNKNOWN


def test_version_key_orders_kernels():
    versions = ["6.1.0-9-amd64", "6.1.0-28-amd64", "6.1.0-10-amd64", "5.14.0-427.el9.x86_64"]
    assert sorted(versions, key=_version_key)[-1] == "6.1.0-28-amd64"
    assert _version_key("6.8.0-rc1") != _version_key("6.8.0-1")  # Zahl gegen Text wirft keinen Fehler
    sorted(["6.8.0-rc1", "6.8.0-1"], key=_version_key)


def test_reboot_marker():
    files = base_files(**{"/run/reboot-required": "*** System restart required ***\n", "/run/reboot-required.pkgs": "linux-image-6.1.0-28-amd64\nlibc6\n"})
    result = run("updates-neustart", files)
    assert result.status is Status.FAIL and "libc6" in result.evidence[0]


def test_reboot_by_kernel_comparison():
    running = base_files(**{"/boot/vmlinuz-6.1.0-28-amd64": "", "/boot/vmlinuz-6.1.0-9-amd64": ""})
    assert run("updates-neustart", running).status is Status.PASS
    newer = base_files(**{"/boot/vmlinuz-6.1.0-28-amd64": "", "/boot/vmlinuz-6.1.0-31-amd64": ""})
    assert run("updates-neustart", newer).status is Status.FAIL
    assert run("updates-neustart", base_files()).status is Status.UNKNOWN
    foreign = base_files(**{"/boot/vmlinuz-6.5.0-1-cloud": ""})
    assert run("updates-neustart", foreign).status is Status.UNKNOWN


def test_reboot_needs_restarting():
    files = base_files(**DNF)
    assert run("updates-neustart", files, commands={"needs-restarting -r": (1, "Reboot is required")}).status is Status.FAIL
    assert run("updates-neustart", files, commands={"needs-restarting -r": (0, "")}).status is Status.PASS


def test_reboot_not_applicable_in_container():
    assert run("updates-neustart", base_files(**{"/.dockerenv": ""})).status is Status.NA
