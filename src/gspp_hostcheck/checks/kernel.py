"""Schutzfunktionen des Kernels und des Startvorgangs."""
from __future__ import annotations

import re
from typing import List, Optional

from ..registry import check
from ..util.host import detect_host
from . import FULL, INTERPRETATION, PARTIAL, WORDING, Mapping, failed, not_applicable, passed, unknown

CONTAINER_NOTE = "Container nutzen den Kernel des Hostsystems; dort prüfen."


def _container_na(sys):
    if detect_host(sys).is_container:
        return not_applicable(CONTAINER_NOTE)
    return None


def _sysctl(sys, name: str) -> Optional[str]:
    value = sys.read("/proc/sys/" + name.replace(".", "/"))
    return value.strip() if value is not None else None


def _sysctl_files(sys, name: str) -> Optional[str]:
    """Letzter in sysctl-Dateien gesetzter Wert (für Abbilder ohne /proc)."""
    paths = [*sys.glob("/usr/lib/sysctl.d/*.conf"), *sys.glob("/run/sysctl.d/*.conf"), *sys.glob("/etc/sysctl.d/*.conf"), "/etc/sysctl.conf"]
    found = None
    for path in paths:
        for line in sys.read_lines(path):
            match = re.match(rf"^\s*-?{re.escape(name)}\s*=\s*(\S+)", line)
            if match:
                found = match.group(1)
    return found


@check(
    id="kernel-aslr",
    title="Adressraum-Randomisierung und Ausführungsschutz sind aktiv",
    mappings=[
        Mapping(
            "KONF.7.16.1",
            PARTIAL,
            WORDING,
            "Der Hinweis nennt Address Space Layout Randomization (ASLR) und Data Execution Prevention (DEP) "
            "als softwarebasierten Schutz des Arbeitsspeichers. Geprüft werden die volle Randomisierung und "
            "auf x86 das NX-Merkmal des Prozessors.",
            "Ob einzelne Programme ohne PIE oder Stack-Schutz gebaut wurden, sowie hardwarebasierte "
            "Schutzfunktionen (TEE).",
        ),
    ],
)
def kernel_aslr(sys, cfg):
    na = _container_na(sys)
    if na:
        return na
    value = _sysctl(sys, "kernel.randomize_va_space")
    source = "/proc/sys/kernel/randomize_va_space"
    if value is None:
        value = _sysctl_files(sys, "kernel.randomize_va_space")
        source = "sysctl-Dateien"
        if value is None:
            return unknown("kernel.randomize_va_space ist weder zur Laufzeit noch in sysctl-Dateien lesbar.")
    evidence = [f"{source}: kernel.randomize_va_space = {value}"]
    problems = []
    if value != "2":
        problems.append(f"ASLR ist nicht vollständig aktiv (Wert {value}, erwartet 2)")
    cpuinfo = sys.read("/proc/cpuinfo") or ""
    flags = re.search(r"^flags\s*:\s*(.*)$", cpuinfo, re.MULTILINE)
    if flags:
        has_nx = " nx " in f" {flags.group(1)} "
        evidence.append(f"/proc/cpuinfo: NX-Merkmal {'vorhanden' if has_nx else 'fehlt'}")
        if not has_nx:
            problems.append("der Prozessor meldet kein NX (Ausführungsschutz)")
    if problems:
        return failed(
            "; ".join(problems).capitalize() + ".",
            evidence,
            "„sysctl -w kernel.randomize_va_space=2“ setzen und dauerhaft in /etc/sysctl.d eintragen; NX im "
            "BIOS/UEFI bzw. in der VM-Konfiguration aktivieren.",
        )
    return passed("ASLR ist vollständig aktiv" + (" und NX vorhanden." if flags else "."), evidence)


@check(
    id="kernel-cpu-schwachstellen",
    title="Bekannte Prozessor-Schwachstellen sind abgemildert",
    mappings=[
        Mapping(
            "KONF.7.16.1",
            PARTIAL,
            WORDING,
            "Der Hinweis nennt Seitenkanalangriffe wie Spectre und Meltdown. Der Kernel meldet je "
            "Schwachstelle, ob eine Abmilderung wirkt. Geprüft wird, dass keine als „Vulnerable“ gemeldet wird.",
            "Fehlende Microcode-Updates, die der Kernel nicht erkennt, und Schwachstellen ohne Eintrag unter "
            "/sys/devices/system/cpu/vulnerabilities.",
        ),
    ],
)
def kernel_cpu_vulnerabilities(sys, cfg):
    na = _container_na(sys)
    if na:
        return na
    names = sys.listdir("/sys/devices/system/cpu/vulnerabilities")
    cmdline = sys.read("/proc/cmdline") or ""
    evidence: List[str] = []
    problems: List[str] = []
    if re.search(r"\bmitigations=off\b", cmdline):
        problems.append("Kernel-Parameter mitigations=off")
        evidence.append("/proc/cmdline enthält mitigations=off")
    if not names:
        if problems:
            return failed("Abmilderungen sind abgeschaltet.", evidence, "„mitigations=off“ aus den Kernel-Parametern entfernen.")
        return unknown("Der Kernel stellt keine Angaben unter /sys/devices/system/cpu/vulnerabilities bereit.")
    vulnerable, mitigated, unaffected = [], 0, 0
    for name in names:
        status = (sys.read(f"/sys/devices/system/cpu/vulnerabilities/{name}") or "").strip()
        if status.startswith("Vulnerable"):
            vulnerable.append(f"{name}: {status}")
        elif status.startswith("Not affected"):
            unaffected += 1
        elif status:
            mitigated += 1
    evidence.append(
        f"{len(names)} Einträge: {unaffected} nicht betroffen, {mitigated} abgemildert, {len(vulnerable)} verwundbar"
    )
    evidence += vulnerable
    if vulnerable or problems:
        return failed(
            f"{len(vulnerable)} Prozessor-Schwachstellen ohne wirksame Abmilderung." if vulnerable else "Abmilderungen sind abgeschaltet.",
            evidence,
            "Kernel und Microcode aktualisieren, Abmilderungen nicht per Kernel-Parameter abschalten; in "
            "virtuellen Maschinen den Hypervisor und das CPU-Modell prüfen.",
        )
    return passed("Der Kernel meldet keine ungeschützte Prozessor-Schwachstelle.", evidence)


HARDENING = (
    ("kernel.kptr_restrict", lambda v: v.isdigit() and int(v) >= 1, ">= 1", "verbirgt Kernel-Adressen"),
    ("kernel.dmesg_restrict", lambda v: v == "1", "1", "Kernel-Meldungen nur für Privilegierte"),
    ("kernel.yama.ptrace_scope", lambda v: v.isdigit() and int(v) >= 1, ">= 1", "kein Anhängen an fremde Prozesse"),
    ("fs.protected_symlinks", lambda v: v == "1", "1", "Schutz vor Symlink-Angriffen"),
    ("fs.protected_hardlinks", lambda v: v == "1", "1", "Schutz vor Hardlink-Angriffen"),
)


@check(
    id="kernel-haertung",
    title="Schutzfunktionen des Kernels gegen Ausnutzung sind eingeschaltet",
    mappings=[
        Mapping(
            "KONF.7.16",
            PARTIAL,
            INTERPRETATION,
            "Die Anforderung verlangt, Systemfunktionen zum Schutz vor der Ausnutzung bekannter Lücken zu "
            "aktivieren, und nennt Beispiele anderer Betriebssysteme. Unter Linux entsprechen dem die "
            "geprüften sysctl-Schalter, die gängige Angriffstechniken erschweren.",
            "Weitere Schutzfunktionen (Lockdown, seccomp, SELinux/AppArmor) und ob laufende Programme mit "
            "Schutzmechanismen gebaut wurden. Die Auswahl der Schalter ist eine Auslegung dieses Projekts.",
        ),
    ],
)
def kernel_hardening(sys, cfg):
    na = _container_na(sys)
    if na:
        return na
    evidence, problems, seen = [], [], 0
    for name, ok, expected, meaning in HARDENING:
        value = _sysctl(sys, name)
        source = "Laufzeit"
        if value is None:
            value = _sysctl_files(sys, name)
            source = "sysctl-Dateien"
        if value is None:
            evidence.append(f"{name}: nicht vorhanden")
            continue
        seen += 1
        evidence.append(f"{name} = {value} (erwartet {expected}; {meaning}; Quelle: {source})")
        if not ok(value):
            problems.append(f"{name} = {value}")
    if seen == 0:
        return unknown("Keiner der sysctl-Schalter war lesbar.", evidence)
    if problems:
        return failed(
            "Nicht gesetzt wie erwartet: " + ", ".join(problems),
            evidence,
            "Die Werte in /etc/sysctl.d/90-haertung.conf eintragen und mit „sysctl --system“ laden.",
        )
    return passed("Alle geprüften Schutzschalter sind gesetzt.", evidence)


def _trust_anchor_evidence(sys) -> List[str]:
    """Belege zu dem, was die Prüfung nicht bewertet: Vertrauensanker und eBPF."""
    lines: List[str] = []
    keys = sys.read("/proc/keys")
    names: List[str] = []
    for line in (keys or "").splitlines():
        match = re.search(r"\sasymmetri\w*\s+(.+?)(?::\s+[0-9a-f]{8,})?(?::\s+X509\.|$)", line)
        if match and match.group(1).strip() not in names:
            names.append(match.group(1).strip())
    if names:
        shown = "; ".join(names[:8]) + (" …" if len(names) > 8 else "")
        lines.append(f"Dem Kernel bekannte Signaturschlüssel ({len(names)}, nicht bewertet): {shown}")
    else:
        lines.append("Signaturschlüssel des Kernels nicht einsehbar (/proc/keys); die Vertrauensanker sind nicht bewertet.")
    bpf = _sysctl(sys, "kernel.unprivileged_bpf_disabled")
    if bpf is not None:
        meaning = "eBPF nur für privilegierte Prozesse" if bpf in ("1", "2") else "eBPF auch für unprivilegierte Prozesse"
        lines.append(f"kernel.unprivileged_bpf_disabled = {bpf} ({meaning}; eBPF-Programme werden nicht signaturgeprüft)")
    return lines


@check(
    id="kernel-modulsignatur",
    title="Der Kernel lädt nur signierte Module",
    mappings=[
        Mapping(
            "KONF.7.14",
            FULL,
            WORDING,
            "Die Anforderung verlangt, die Signaturprüfung für nachladbaren Code im Kernelmodus zu "
            "aktivieren; der Hinweis nennt als Umsetzung die erzwungene Signaturprüfung von Kernelmodulen "
            "unter Linux. Geprüft wird, ob der Kernel unsignierte Module abweist.",
            "Der Anforderungssatz verlangt das Einschalten der Prüfung; das wird vollständig gemessen. Nicht "
            "bewertet wird, welche Signaturschlüssel der Kernel als vertrauenswürdig führt (laut Hinweis "
            "maßgeblich für die Schutzwirkung); der Beleg listet sie auf. eBPF-Programme sind keine "
            "Kernelmodule und werden nicht signaturgeprüft; der Beleg nennt, ob unprivilegierte Prozesse sie "
            "laden dürfen.",
        ),
    ],
)
def kernel_module_signing(sys, cfg):
    na = _container_na(sys)
    if na:
        return na
    evidence: List[str] = []
    enforce = sys.read("/sys/module/module/parameters/sig_enforce")
    lockdown = sys.read("/sys/kernel/security/lockdown")
    disabled = _sysctl(sys, "kernel.modules_disabled")
    if enforce is not None:
        evidence.append(f"/sys/module/module/parameters/sig_enforce = {enforce.strip()}")
    if lockdown is not None:
        evidence.append(f"/sys/kernel/security/lockdown = {lockdown.strip()}")
    if disabled is not None:
        evidence.append(f"kernel.modules_disabled = {disabled}")
    if enforce is None and lockdown is None and disabled is None:
        return unknown("Der Kernel stellt keine Angaben zur Modulsignatur bereit.")
    evidence += _trust_anchor_evidence(sys)
    if enforce is not None and enforce.strip() == "Y":
        return passed("Der Kernel erzwingt signierte Module (sig_enforce).", evidence)
    if lockdown is not None and re.search(r"\[(integrity|confidentiality)\]", lockdown):
        return passed("Der Kernel-Lockdown ist aktiv und weist unsignierte Module ab.", evidence)
    if disabled == "1":
        return passed("Das Nachladen von Modulen ist ganz abgeschaltet.", evidence)
    return failed(
        "Der Kernel lädt auch unsignierte Module.",
        evidence,
        "Secure Boot aktivieren (schaltet bei den meisten Distributionen Lockdown und Signaturzwang ein) oder "
        "den Kernel-Parameter „module.sig_enforce=1“ setzen.",
    )


SECURE_BOOT_VAR = "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"


@check(
    id="secure-boot",
    title="Der Startvorgang ist durch Secure Boot abgesichert",
    mappings=[
        Mapping(
            "KONF.2.9",
            PARTIAL,
            WORDING,
            "Die Anforderung (KANN, erhöhtes Niveau) nennt einen abgesicherten und authentisierten "
            "Bootprozess; der Hinweis empfiehlt bei UEFI-Systemen Secure Boot. Geprüft wird der "
            "Secure-Boot-Zustand der Firmware.",
            "Welche Schlüssel die Firmware akzeptiert, ob Kernel-Kommandozeile und initrd in die Prüfung "
            "einbezogen sind und ob ein Hardware-Vertrauensanker (TPM) gemessen startet.",
        ),
    ],
)
def secure_boot(sys, cfg):
    na = _container_na(sys)
    if na:
        return na
    if not sys.commands_enabled and not sys.exists("/sys/firmware"):
        return unknown("Der Secure-Boot-Zustand lässt sich nur am laufenden System ermitteln.")
    if not sys.exists("/sys/firmware/efi"):
        return failed(
            "Das System wurde nicht über UEFI gestartet; Secure Boot ist damit nicht aktiv.",
            ["/sys/firmware/efi fehlt (Start über BIOS/CSM oder ohne EFI-Firmware)"],
            "Auf UEFI-Start umstellen und Secure Boot in der Firmware einschalten.",
        )
    data = sys.read_bytes(SECURE_BOOT_VAR)
    if data:
        state = data[-1]
        evidence = [f"EFI-Variable SecureBoot = {state}"]
        if state == 1:
            return passed("Secure Boot ist eingeschaltet.", evidence)
        return failed("Secure Boot ist ausgeschaltet.", evidence, "Secure Boot in der UEFI-Firmware einschalten.")
    res = sys.run(["mokutil", "--sb-state"]) if sys.commands_enabled else None
    if res is not None and res.rc == 0:
        evidence = ["mokutil --sb-state: " + res.stdout.strip().splitlines()[0]]
        if "enabled" in res.stdout.lower():
            return passed("Secure Boot ist eingeschaltet.", evidence)
        return failed("Secure Boot ist ausgeschaltet.", evidence, "Secure Boot in der UEFI-Firmware einschalten.")
    return unknown("Die EFI-Variable SecureBoot ist nicht lesbar.", ["UEFI-Start erkannt (/sys/firmware/efi vorhanden)"])
