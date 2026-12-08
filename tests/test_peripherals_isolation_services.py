import json

from conftest import base_files, enable, install, run
from gspp_hostcheck.checks.services import parse_proc_net
from gspp_hostcheck.model import Status

USB = {"/sys/bus/usb/devices/usb1/authorized_default": "1\n"}


def test_usb_restriction():
    assert run("usb-einschraenkung", base_files(**USB)).status is Status.FAIL
    assert run("usb-einschraenkung", enable(base_files(**USB), "usbguard.service")).status is Status.PASS
    blocked = base_files(**USB, **{"/etc/modprobe.d/usb-storage.conf": "install usb-storage /bin/false\n"})
    assert run("usb-einschraenkung", blocked).status is Status.PASS
    commented = base_files(**USB, **{"/etc/modprobe.d/usb-storage.conf": "# install usb-storage /bin/false\n"})
    assert run("usb-einschraenkung", commented).status is Status.FAIL
    deauthorized = base_files(**{"/sys/bus/usb/devices/usb1/authorized_default": "0\n", "/sys/bus/usb/devices/usb2/authorized_default": "0\n"})
    assert run("usb-einschraenkung", deauthorized).status is Status.PASS


def test_usb_not_present_or_container():
    assert run("usb-einschraenkung", base_files()).status is Status.NA
    assert run("usb-einschraenkung", base_files(**USB, **{"/.dockerenv": ""})).status is Status.NA
    assert run("wechselmedien-automount", base_files()).status is Status.NA


def test_automount():
    quiet = install(base_files(**USB), "udisks2.service", "autofs.service")
    assert run("wechselmedien-automount", quiet).status is Status.PASS
    udisks = enable(base_files(**USB), "udisks2.service")
    assert run("wechselmedien-automount", udisks).status is Status.UNKNOWN
    usbmount = base_files(**USB, **{"/etc/usbmount/usbmount.conf": 'ENABLED=1\nMOUNTOPTIONS="sync,nodev,noatime"\n'})
    assert run("wechselmedien-automount", usbmount).status is Status.FAIL
    noexec = base_files(**USB, **{"/etc/usbmount/usbmount.conf": 'ENABLED=1\nMOUNTOPTIONS="sync,noexec,nodev"\n'})
    assert run("wechselmedien-automount", noexec).status is Status.PASS


def test_selinux_and_apparmor():
    assert run("anwendungsisolierung", base_files(**{"/sys/fs/selinux/enforce": "1"})).status is Status.PASS
    assert run("anwendungsisolierung", base_files(**{"/sys/fs/selinux/enforce": "0"})).status is Status.FAIL
    profiles = "/usr/sbin/cupsd (enforce)\n/usr/bin/man (enforce)\nfirefox (complain)\n"
    aa = {"/sys/module/apparmor/parameters/enabled": "Y\n"}
    assert run("anwendungsisolierung", base_files(**aa, **{"/sys/kernel/security/apparmor/profiles": profiles})).status is Status.PASS
    assert run("anwendungsisolierung", base_files(**aa, **{"/sys/kernel/security/apparmor/profiles": "x (complain)\n"})).status is Status.FAIL
    assert run("anwendungsisolierung", base_files(**aa), root=False).status is Status.UNKNOWN
    assert run("anwendungsisolierung", base_files()).status is Status.FAIL


def inspect(**host_config):
    return json.dumps([{"Id": "0123456789abcdef", "Name": "/web", "HostConfig": host_config, "Mounts": host_config.pop("_mounts", [])}])


def docker(inspect_output=None, ps="0123456789ab\n"):
    commands = {"docker ps -q": ps}
    if inspect_output is not None:
        commands["docker inspect 0123456789ab"] = inspect_output
    return commands


SOCK = {"/var/run/docker.sock": ""}


def test_docker_privileged_containers():
    assert run("docker-privilegierte-container", base_files()).status is Status.NA
    assert run("docker-privilegierte-container", base_files(**SOCK), commands=docker(ps="")).status is Status.PASS
    assert run("docker-privilegierte-container", base_files(**SOCK), commands=docker(inspect(Privileged=False))).status is Status.PASS
    for bad in (
        inspect(Privileged=True),
        inspect(PidMode="host"),
        inspect(CapAdd=["SYS_ADMIN"]),
        inspect(_mounts=[{"Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock"}]),
    ):
        assert run("docker-privilegierte-container", base_files(**SOCK), commands=docker(bad)).status is Status.FAIL
    assert run("docker-privilegierte-container", base_files(**SOCK)).status is Status.UNKNOWN  # docker ps nicht ausführbar
    harmless = inspect(CapAdd=["NET_BIND_SERVICE"], NetworkMode="host")
    result = run("docker-privilegierte-container", base_files(**SOCK), commands=docker(harmless))
    assert result.status is Status.PASS and any("Netz des Hosts" in line for line in result.evidence)


def test_docker_api():
    assert run("docker-api", base_files()).status is Status.NA
    assert run("docker-api", base_files(**SOCK)).status is Status.PASS
    exposed = base_files(**{"/etc/docker/daemon.json": '{"hosts": ["unix:///var/run/docker.sock", "tcp://0.0.0.0:2375"]}'})
    assert run("docker-api", exposed).status is Status.FAIL
    tls = base_files(**{"/etc/docker/daemon.json": '{"hosts": ["tcp://0.0.0.0:2376"], "tlsverify": true}'})
    assert run("docker-api", tls).status is Status.PASS
    local = base_files(**{"/etc/docker/daemon.json": '{"hosts": ["tcp://127.0.0.1:2375"]}'})
    assert run("docker-api", local).status is Status.PASS
    unit = base_files(**{"/etc/systemd/system/docker.service.d/override.conf": "[Service]\nExecStart=\nExecStart=/usr/bin/dockerd -H fd:// -H tcp://0.0.0.0:2375\n"})
    assert run("docker-api", unit).status is Status.FAIL
    assert run("docker-api", base_files(**{"/etc/docker/daemon.json": "{kaputt"})).status is Status.UNKNOWN


HEADER = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
TCP = HEADER + (
    "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0 100 0 0 10 0\n"
    "   1: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000   110        0 2 1 0 100 0 0 10 0\n"
    "   2: 0A00000F:D2F0 0A000001:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 3 1 0 20 4 30 10 -1\n"
)
TCP6 = HEADER + "   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 4 1 0 100 0 0 10 0\n"
TCP6_LOOP = HEADER + "   0: 00000000000000000000000001000000:0277 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 4 1 0 100 0 0 10 0\n"
UDP = HEADER + (
    "  10: 00000000:0044 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 5 2 0\n"
    "  11: 0A00000F:C350 0A000001:0035 01 00000000:00000000 00:00000000 00000000   101        0 6 2 0\n"
)


def test_proc_net_parser():
    assert parse_proc_net(TCP, "tcp", False) == [("tcp", "0.0.0.0", 22), ("tcp", "127.0.0.1", 3306)]
    assert parse_proc_net(TCP6, "tcp", True) == [("tcp", "::", 443)]
    assert parse_proc_net(TCP6_LOOP, "tcp", True) == [("tcp", "::1", 631)]
    # Der verbundene UDP-Socket (eigene DNS-Anfrage) ist kein angebotener Dienst.
    assert parse_proc_net(UDP, "udp", False) == [("udp", "0.0.0.0", 68)]


def net(tcp=TCP, tcp6=TCP6, udp=None):
    files = base_files(**{"/proc/net/tcp": tcp, "/proc/net/tcp6": tcp6})
    if udp:
        files["/proc/net/udp"] = udp
    return files


def test_services_without_allowlist_is_unknown_and_lists_ports():
    result = run("netzdienste", net())
    assert result.status is Status.UNKNOWN
    assert result.evidence[0].endswith("22/tcp, 443/tcp")  # 3306 lauscht nur lokal


def test_services_with_allowlist():
    assert run("netzdienste", net(), params={"erlaubte_ports": "22/tcp, 443"}).status is Status.PASS
    result = run("netzdienste", net(), params={"erlaubte_ports": "22/tcp"})
    assert result.status is Status.FAIL and "443/tcp" in result.summary


def test_legacy_protocols_fail_regardless_of_allowlist():
    telnet = TCP + "   3: 00000000:0017 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 7 1 0 100 0 0 10 0\n"
    result = run("netzdienste", net(tcp=telnet), params={"erlaubte_ports": "22, 23, 443"})
    assert result.status is Status.FAIL and "Telnet" in result.summary


def test_services_nothing_listening_and_no_proc():
    assert run("netzdienste", net(tcp=HEADER, tcp6=TCP6_LOOP)).status is Status.PASS
    assert run("netzdienste", base_files()).status is Status.UNKNOWN


def test_dhcp_client_ports_are_not_rated():
    # 68/udp gehört zum DHCP-Client des Systems; er bietet keinen Dienst an.
    result = run("netzdienste", net(udp=UDP), params={"erlaubte_ports": "22/tcp, 443/tcp"})
    assert result.status is Status.PASS
    assert "68/udp" not in result.evidence[0]
    assert any("DHCP-Client" in line and "68/udp" in line for line in result.evidence)


def test_evidence_states_that_firewall_is_not_considered():
    result = run("netzdienste", net())
    assert "Firewall nicht berücksichtigt" in result.evidence[0]
