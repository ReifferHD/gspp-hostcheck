"""Isolierung von Anwendungen: SELinux, AppArmor, Container."""
from __future__ import annotations

import json
import re
from typing import List

from ..registry import check
from ..util.conf import parse_keyvalue
from ..util.host import detect_host
from . import INTERPRETATION, NEEDS_ROOT, PARTIAL, WORDING, Mapping, failed, not_applicable, passed, unknown


@check(
    id="anwendungsisolierung",
    title="Ein verbindlicher Zugriffsschutz (SELinux oder AppArmor) schränkt Anwendungen ein",
    mappings=[
        Mapping(
            "KONF.6.1",
            PARTIAL,
            INTERPRETATION,
            "Die Anforderung verlangt, die Berechtigungen von Anwendungen einzuschränken; der Hinweis nennt "
            "Berechtigungsprofile und Sandboxing. SELinux und AppArmor setzen solche Profile durch. Geprüft "
            "wird, ob eines davon im erzwingenden Modus läuft.",
            "Welche Anwendungen ein Profil haben und wie eng es gefasst ist; klassische Dateirechte und "
            "systemd-Sandboxing einzelner Dienste.",
        ),
        Mapping(
            "KONF.6.1.2",
            PARTIAL,
            WORDING,
            "Die Anforderung (KANN, erhöhtes Niveau) nennt die Isolierung bestimmter Anwendungen; der Hinweis "
            "führt SELinux- und AppArmor-Profile als Mittel an.",
            "Ob die von der Institution bestimmten Anwendungen tatsächlich isoliert laufen.",
        ),
    ],
)
def application_confinement(sys, cfg):
    if detect_host(sys).is_container:
        return not_applicable("Der Zugriffsschutz des Kernels wird auf dem Hostsystem geprüft.")
    evidence: List[str] = []
    enforce = sys.read("/sys/fs/selinux/enforce")
    if enforce is not None:
        evidence.append(f"/sys/fs/selinux/enforce = {enforce.strip()}")
        if enforce.strip() == "1":
            return passed("SELinux läuft im erzwingenden Modus.", evidence)
        return failed(
            "SELinux ist geladen, erzwingt die Regeln aber nicht (permissiv).",
            evidence,
            "„setenforce 1“ ausführen und in /etc/selinux/config „SELINUX=enforcing“ setzen.",
        )
    apparmor = sys.read("/sys/module/apparmor/parameters/enabled")
    if apparmor is not None:
        evidence.append(f"/sys/module/apparmor/parameters/enabled = {apparmor.strip()}")
        if apparmor.strip() == "Y":
            profiles = sys.read("/sys/kernel/security/apparmor/profiles")
            if profiles is None:
                return unknown(
                    "AppArmor ist eingeschaltet; die geladenen Profile sind nur mit Root-Rechten lesbar.",
                    evidence,
                    NEEDS_ROOT,
                )
            enforced = len(re.findall(r"\(enforce\)", profiles))
            complain = len(re.findall(r"\(complain\)", profiles))
            evidence.append(f"AppArmor-Profile: {enforced} erzwingend, {complain} nur meldend")
            if enforced > 0:
                return passed(f"AppArmor erzwingt {enforced} Profile.", evidence)
            return failed(
                "AppArmor ist eingeschaltet, erzwingt aber kein Profil.",
                evidence,
                "Profile laden und in den erzwingenden Modus setzen („aa-enforce /etc/apparmor.d/*“).",
            )
    if not sys.commands_enabled:
        selinux = parse_keyvalue(sys.read("/etc/selinux/config") or "").get("SELINUX", "").lower()
        if selinux == "enforcing":
            return passed("SELinux ist laut /etc/selinux/config im erzwingenden Modus konfiguriert.", ["/etc/selinux/config: SELINUX=enforcing"])
        return unknown("Der Laufzeitzustand von SELinux und AppArmor ist im Abbild nicht sichtbar.", evidence)
    return failed(
        "Weder SELinux noch AppArmor ist aktiv.",
        evidence or ["/sys/fs/selinux/enforce und /sys/module/apparmor fehlen"],
        "AppArmor (Debian/Ubuntu/SUSE) oder SELinux (RHEL/Fedora) aktivieren.",
    )


def _docker_available(sys) -> bool:
    return sys.exists("/var/run/docker.sock") or sys.exists("/run/docker.sock")


DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "CAP_SYS_ADMIN", "SYS_MODULE", "CAP_SYS_MODULE", "SYS_PTRACE", "CAP_SYS_PTRACE"}


@check(
    id="docker-privilegierte-container",
    title="Kein Container läuft mit Rechten, die die Isolierung aufheben",
    mappings=[
        Mapping(
            "KONF.6.1",
            PARTIAL,
            INTERPRETATION,
            "Die Anforderung verlangt, Berechtigungen von Anwendungen einzuschränken. Ein Container mit "
            "„--privileged“, eingebundenem Docker-Socket, PID-Namensraum des Hosts oder weitreichenden "
            "Capabilities hat faktisch die Rechte des Hostsystems.",
            "Andere Container-Laufzeiten (Podman, containerd direkt, Kubernetes), eingebundene Host-Pfade "
            "im Einzelnen und Container, die als root ohne User-Namespaces laufen.",
        ),
    ],
)
def docker_privileged(sys, cfg):
    if not _docker_available(sys):
        return not_applicable("Docker ist auf diesem System nicht aktiv (kein Docker-Socket).")
    if not sys.commands_enabled:
        return unknown("Laufende Container lassen sich nur am laufenden System ermitteln.")
    res = sys.run(["docker", "ps", "-q"])
    if res is None or res.rc != 0:
        return unknown("„docker ps“ ließ sich nicht ausführen (Rechte für den Docker-Socket fehlen?).", [], NEEDS_ROOT)
    ids = res.stdout.split()
    if not ids:
        return passed("Es laufen keine Container.", ["docker ps -q: keine Ausgabe"])
    res = sys.run(["docker", "inspect", *ids], timeout=60)
    if res is None or res.rc != 0:
        return unknown("„docker inspect“ ließ sich nicht ausführen.")
    try:
        containers = json.loads(res.stdout)
    except ValueError:
        return unknown("Die Ausgabe von „docker inspect“ ließ sich nicht lesen.")
    problems: List[str] = []
    evidence = [f"{len(containers)} laufende Container untersucht"]
    for container in containers:
        name = (container.get("Name") or container.get("Id", "?")[:12]).lstrip("/")
        host_config = container.get("HostConfig") or {}
        reasons = []
        if host_config.get("Privileged"):
            reasons.append("--privileged")
        if host_config.get("PidMode") == "host":
            reasons.append("PID-Namensraum des Hosts")
        caps = {str(c).upper() for c in (host_config.get("CapAdd") or [])}
        if caps & DANGEROUS_CAPS:
            reasons.append("Capabilities " + ", ".join(sorted(caps & DANGEROUS_CAPS)))
        for mount in container.get("Mounts") or []:
            if str(mount.get("Source", "")).endswith("docker.sock"):
                reasons.append("Docker-Socket eingebunden")
        if host_config.get("NetworkMode") == "host":
            evidence.append(f"{name}: nutzt das Netz des Hosts (Hinweis, nicht gewertet)")
        if reasons:
            problems.append(f"{name}: " + ", ".join(reasons))
    if problems:
        return failed(
            f"{len(problems)} Container mit hostgleichen Rechten.",
            evidence + problems,
            "Auf „--privileged“ verzichten, nur benötigte Capabilities vergeben und den Docker-Socket nicht "
            "in Container einbinden (oder über einen einschränkenden Socket-Proxy).",
        )
    return passed("Kein laufender Container hat hostgleiche Rechte.", evidence)


@check(
    id="docker-api",
    title="Die Docker-Verwaltungsschnittstelle ist nicht ungeschützt über das Netz erreichbar",
    mappings=[
        Mapping(
            "KONF.6.4",
            PARTIAL,
            INTERPRETATION,
            "Die Anforderung verlangt, privilegierte Funktionen einzuschränken. Die Docker-API gewährt "
            "Root-Rechte auf dem Host; ohne TLS-Client-Zertifikate über TCP erreichbar, steht sie jedem im Netz offen.",
            "Mitglieder der Gruppe „docker“ (haben ebenfalls Root-gleiche Rechte, siehe Belege) und "
            "Freigaben über Reverse-Proxys.",
        ),
    ],
)
def docker_api(sys, cfg):
    daemon_json = sys.read("/etc/docker/daemon.json")
    unit_texts = [
        sys.read(p) or ""
        for p in ["/lib/systemd/system/docker.service", "/usr/lib/systemd/system/docker.service", "/etc/systemd/system/docker.service", *sys.glob("/etc/systemd/system/docker.service.d/*.conf")]
    ]
    if daemon_json is None and not any(unit_texts) and not _docker_available(sys):
        return not_applicable("Docker ist auf diesem System nicht installiert.")
    evidence: List[str] = []
    tcp_hosts: List[str] = []
    tls_verify = False
    if daemon_json is not None:
        try:
            data = json.loads(daemon_json)
        except ValueError:
            return unknown("/etc/docker/daemon.json ist kein gültiges JSON.")
        hosts = data.get("hosts") or []
        tcp_hosts += [h for h in hosts if str(h).startswith("tcp://")]
        tls_verify = bool(data.get("tlsverify"))
        evidence.append(f"/etc/docker/daemon.json: hosts = {hosts or 'nicht gesetzt'}, tlsverify = {tls_verify}")
    for text in unit_texts:
        for line in text.splitlines():
            if line.strip().startswith("ExecStart=") and "tcp://" in line:
                tcp_hosts += re.findall(r"tcp://\S+", line)
                tls_verify = tls_verify or "--tlsverify" in line
                evidence.append("docker.service: " + line.strip())
    for line in sys.read_lines("/etc/group"):
        if line.startswith("docker:"):
            members = line.strip().split(":")[-1]
            evidence.append("Gruppe docker (Root-gleiche Rechte): " + (members or "keine Mitglieder"))
    exposed = [h for h in tcp_hosts if not re.match(r"tcp://(127\.|localhost|\[::1\])", h)]
    if exposed and not tls_verify:
        return failed(
            "Die Docker-API lauscht ohne TLS-Client-Prüfung im Netz: " + ", ".join(sorted(set(exposed))),
            evidence,
            "Den TCP-Zugang entfernen (Zugriff per SSH: „docker -H ssh://…“) oder mit „tlsverify“ und "
            "Client-Zertifikaten absichern.",
        )
    if not evidence:
        evidence.append("Kein TCP-Zugang in daemon.json oder docker.service konfiguriert")
    return passed("Die Docker-API ist nicht ungeschützt über das Netz erreichbar.", evidence)
