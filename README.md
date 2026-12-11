# gspp-hostcheck

*English summary: [see below](#english-summary).*

Misst auf einem Linux-System, was sich vom BSI Grundschutz++ technisch messen lässt, und sagt
dazu, was die Messung **nicht** zeigt.

Das BSI veröffentlicht den Grundschutz++ maschinenlesbar im Format OSCAL. Betrachter und Editoren
für den Katalog gibt es inzwischen einige. Was fehlt, ist der Schritt zum laufenden System: Welche
der Anforderungen hält dieser Server gerade ein? gspp-hostcheck liest dafür Konfiguration und
Zustand eines Hosts, ordnet jeden Befund einem Anforderungssatz aus dem Katalog zu und schreibt
einen Bericht für Menschen sowie OSCAL Assessment Results für Werkzeuge.

![HTML-Bericht für das Beispielsystem web01: Übersicht mit Zahlen je Status und erste Befunde](docs/bilder/bericht-light.png)

<details>
<summary>Einzelbefund mit aufgeklappter Anforderung und Begründung</summary>

![Ergebnis je Prüfung: DNS-Verschlüsselung nicht erfüllt, mit Beleg, Abhilfe, Anforderungssatz und Begründung der Zuordnung](docs/bilder/bericht-pruefungen.png)

</details>

Die Bilder zeigen den Bericht für das erfundene Beispielsystem unter [examples/](examples/).

Gekürzter Auszug aus einer Terminalausgabe:

```console
$ sudo gspp-hostcheck
gspp-hostcheck 0.2.0 · Host web01 · Debian GNU/Linux 12 · Kernel 6.1.0-28-amd64

✘ nicht erfüllt        ssh-weiterleitungen
    Uneingeschränkt aktiv: X11Forwarding, AllowTcpForwarding.
    Anforderung: KONF.4.4 (SOLLTE, teilweise)
    Beleg: sshd x11forwarding = yes (Quelle: sshd -T)
    Abhilfe: „X11Forwarding no“ und „AllowTcpForwarding no“ (oder „local“) setzen; benötigte
    Ausnahmen gezielt in einem Match-Block erlauben.

? nicht feststellbar   netzdienste
    Offene Ports ermittelt; ob sie benötigt werden, lässt sich ohne Soll-Liste nicht bewerten.
    Anforderung: KONF.2.4 (SOLLTE, teilweise)
    Beleg: Auf Netzadressen lauschende Ports (Firewall nicht berücksichtigt): 22/tcp, 443/tcp

✔ erfüllt              ssh-root-login · Direkter Root-Login über SSH ist abgeschaltet.
– nicht anwendbar      docker-api · Docker ist auf diesem System nicht installiert.
```

Stand: 50 Prüfungen zu 43 Anforderungen des Anwenderkatalogs (Katalogstand 19.11.2026). Version
0.2 ist eine frühe Fassung; siehe [Grenzen](#grenzen).

**In English:** gspp-hostcheck is a read-only command-line tool that checks a Linux host against
the technically measurable requirements of the German BSI *Grundschutz++* catalogue. Every check
is mapped to a catalogue statement, with a stated rationale and a note on what the check cannot
see. Output: terminal, Markdown, HTML, JSON and OSCAL 1.1.3 assessment results. The tool and its
reports are in German, like the catalogue.

## Was es ist und was nicht

- Es **misst**. Ob eine Anforderung erfüllt ist, entscheidet die Institution in ihrem ISMS. Der
  Bericht ist weder Zertifikat noch Testat.
- Es **liest nur**. Am geprüften System wird nichts geändert; siehe
  [Was das Werkzeug am System tut](#was-das-werkzeug-am-system-tut).
- Es **rät nicht**. Eine Prüfung, die nicht hinsehen konnte, meldet „nicht feststellbar“ und
  niemals „erfüllt“.
- Die **Zuordnung** von Prüfung zu Anforderung ist die Einschätzung dieses Projekts und nicht vom
  BSI geprüft. Sie steht vollständig in [docs/zuordnungen.md](docs/zuordnungen.md) und lässt sich
  dort Satz für Satz nachlesen und anfechten.
- Der Katalog hat 1001 Anforderungen, die meisten davon organisatorisch. Auf einem Host messbar ist
  ein kleiner Teil. Ein Lauf ohne Abweichung heißt deshalb nicht, dass der Grundschutz++ umgesetzt
  ist.

## Schnellstart

Voraussetzung ist Python 3.10 oder neuer. Weitere Pakete braucht das Werkzeug nicht.

```console
$ pipx install gspp-hostcheck        # oder: python3 -m pip install gspp-hostcheck
$ sudo "$(command -v gspp-hostcheck)"
```

Das Paket liegt auf [PyPI](https://pypi.org/project/gspp-hostcheck/). Aktuelle Debian- und
Ubuntu-Versionen lassen `pip` außerhalb einer virtuellen Umgebung nicht zu; `pipx` legt diese
Umgebung selbst an. `sudo` sucht Programme nicht im Benutzerverzeichnis, deshalb übergibt
`command -v` den vollen Pfad.

Aus dem Quelltext, etwa zum Mitentwickeln oder für das Beispielsystem:

```console
$ git clone https://github.com/ReifferHD/gspp-hostcheck.git
$ cd gspp-hostcheck
$ python3 -m pip install .          # oder: pipx install .
```

Ohne Installation geht es im geklonten Verzeichnis auch:
`sudo PYTHONPATH=src python3 -m gspp_hostcheck`.

Zum Ausprobieren ohne Root-Rechte und ohne eigenen Server liegt im Repository ein Beispielsystem:

```console
$ gspp-hostcheck run --root examples/demo-server --config examples/demo-server.ini
```

Wie das Ergebnis aussieht, zeigen die Berichte unter [examples/berichte](examples/berichte).

Ohne Root-Rechte läuft das Werkzeug ebenfalls. Was es dann nicht lesen kann (etwa `/etc/shadow`
oder die geladenen Firewall-Regeln), erscheint als „nicht feststellbar“.

## Ergebnisse lesen

Jede **Prüfung** ist eine Aussage wie „Kein direkter Root-Login über SSH“ und endet mit einem von
vier Ergebnissen:

| Ergebnis | Bedeutung |
|---|---|
| ✔ erfüllt | Die Aussage der Prüfung trifft zu. |
| ✘ nicht erfüllt | Die Aussage trifft nicht zu. Beleg und Abhilfe stehen dabei. |
| ? nicht feststellbar | Die Prüfung konnte nicht hinsehen, oder ihr fehlt ein Soll-Wert der Institution. |
| – nicht anwendbar | Der Gegenstand fehlt, zum Beispiel kein SSH-Server. |

Je **Anforderung** ist das Werkzeug vorsichtiger. Fast alle Prüfungen decken nur einen Teil eines
Anforderungssatzes ab, manche beruhen auf einer Auslegung. Daraus folgt kein Urteil über die
Anforderung. Der Bericht sagt deshalb „Abweichung gemessen“ oder „keine Abweichung gemessen“.
„Erfüllt“ oder „nicht erfüllt“ steht bei einer Anforderung nur, wo die Messung den Satz vollständig
entscheidet; das ist derzeit bei einer Anforderung so (KONF.7.14).

Zu jeder Zuordnung nennt das Werkzeug

- die **Abdeckung** (voll oder teilweise),
- die **Grundlage** (Wortlaut oder Umsetzungshinweis des BSI, oder Auslegung des Projekts),
- was die Messung **nicht erfasst**.

`gspp-hostcheck explain ssh-root-login` zeigt das für eine Prüfung, `gspp-hostcheck explain
KONF.6.4` für eine Anforderung.

Sieben Prüfungen sind als **Indiz** gekennzeichnet. Sie suchen nach bekannten Produkten, etwa
Virenscannern oder Agenten zur Angriffserkennung. Finden sie nichts, kann trotzdem ein Produkt
laufen, das die Liste nicht kennt.

## Was geprüft wird

| Bereich | Beispiele | Anforderungen |
|---|---|---|
| Fernzugang (SSH) | Root-Login, Passwort-Anmeldung, Weiterleitungen, veraltete Kryptoverfahren, Hostschlüssel | KONF.4.3, KONF.4.4, KONF.4.1.1, KONF.2.2, BER.7.2 |
| Konten und Rechte | leere Passwörter, UID 0, sudo ohne Passwort, mehrere SSH-Schlüssel je Konto, Dateirechte von Schlüsseln und Hashes | KONF.5.1, KONF.6.4, BER.3.16, BER.5.10 |
| Passwörter und Sitzungen | Trivialpasswörter, Wiederverwendung, erzwungener Wechsel, Sperre nach Fehlversuchen (über das Netz und lokal), Inaktivität | BER.6.2, BER.6.3, BER.6.5, BER.3.10, BER.3.12 |
| Updates | automatische Suche und Installation, ausstehende Sicherheitsupdates, ausstehender Neustart | KONF.8.1, KONF.8.1.1, DET.5.10 |
| Netz | lokale Firewall ein- und ausgehend, offene Ports, DNS-Server und DNS-Verschlüsselung, Zeitquellen | KONF.7.15, KONF.2.4, KONF.4.2, KONF.4.2.1, KONF.4.5 |
| Protokollierung | dauerhafte Speicherung, Anmeldungen, Befehle, Speicherplatz, Schutz vor Veränderung | DET.3.2, DET.3.2.1, DET.3.2.2, DET.3.2.4, DET.3.6, DET.3.7 |
| Kernel und Start | ASLR, CPU-Schwachstellen, Härtungsschalter, Modulsignatur, Secure Boot | KONF.7.16, KONF.7.16.1, KONF.7.14, KONF.2.9 |
| Schadcode und Erkennung | Echtzeitprüfung, regelmäßiger Scan, Signaturen, Angriffserkennung | KONF.7.1, KONF.7.2, KONF.7.3, KONF.7.6, DET.4.2 |
| Datenträger und Peripherie | Verschlüsselung, USB-Einschränkung, automatisches Einbinden | KONF.3.2, KONF.3.7, KONF.3.8 |
| Isolierung | SELinux oder AppArmor, privilegierte Container, Docker-API | KONF.6.1, KONF.6.1.2, KONF.6.4 |
| Datensicherung | automatischer Sicherungslauf erkennbar | NOT.4.4 |

`gspp-hostcheck list` zeigt alle Prüfungen, `gspp-hostcheck coverage` die Anforderungen an
IT-Systeme, zu denen es noch keine Prüfung gibt.

Eine Besonderheit gegenüber älteren Härtungsleitfäden: Der Grundschutz++ verlangt Passwortwechsel
nur aus Anlass (BER.6.5). Ein fest eingestelltes Ablaufintervall meldet das Werkzeug deshalb als
Abweichung.

## Konfiguration

An vielen Stellen überlässt der Katalog der Institution einen Wert, etwa „nach {einer Frist}“. Diese
Soll-Werte und begründete Ausnahmen stehen in einer INI-Datei:

```console
$ gspp-hostcheck init-config > /etc/gspp-hostcheck.ini
$ sudo gspp-hostcheck --config /etc/gspp-hostcheck.ini
```

```ini
[parameter]
inaktivitaet_max_sekunden = 900
erlaubte_dns_server = 192.0.2.53, 192.0.2.54
erlaubte_zeitquellen = ptbtime1.ptb.de, ptbtime2.ptb.de
erlaubte_ports = 22/tcp, 443/tcp

[ausnahmen]
schadcode-echtzeit = EDR-Agent des Herstellers X läuft, wird nicht erkannt (Ticket 123)

[pruefungen]
ohne = secure-boot
```

Fehlt eine Soll-Liste, listet die Prüfung, was sie gefunden hat, und meldet „nicht feststellbar“.

Eine **Ausnahme** braucht eine Begründung. Die Prüfung läuft weiter und steht mit Messergebnis und
Begründung im Bericht, zählt aber nicht mehr als offene Abweichung. Verschwinden kann ein Befund
auf diesem Weg nicht.

## Ausgabe

| Option | Wirkung |
|---|---|
| `-f text` | Ausgabe im Terminal (Vorgabe); `-v` zeigt auch bei unauffälligen Prüfungen Belege und Zuordnung |
| `-f markdown`, `-f html` | Bericht mit Anforderungssätzen, Begründungen und Belegen; HTML als einzelne Datei ohne externe Ressourcen |
| `-f json` | alle Ergebnisse im eigenen Format, für Skripte |
| `-f oscal` | OSCAL 1.1.3 Assessment Results, siehe [docs/oscal.md](docs/oscal.md) |
| `-f junit` | JUnit-XML für CI-Systeme (GitHub Actions, GitLab, Jenkins): jede Prüfung ein Testfall; „nicht erfüllt“ ist ein Fehlschlag, „nicht feststellbar“ und „nicht anwendbar“ sind übersprungen, dokumentierte Ausnahmen gelten als bestanden |
| `-o DATEI` | in eine Datei schreiben |
| `--report-dir ORDNER` | alle Formate auf einmal schreiben |
| `--only`, `--skip` | Prüfungen auswählen |
| `--exit-zero` | auch bei Abweichungen mit 0 enden |

Berichte enthalten Einzelheiten des Systems. Das Werkzeug legt sie nur für den Aufrufenden lesbar
an (Modus 0600).

Rückgabewerte: `0` keine offene Abweichung, `1` mindestens eine Prüfung „nicht erfüllt“ ohne
dokumentierte Ausnahme, `2` Aufruf- oder Konfigurationsfehler. Damit eignet sich das Werkzeug für
Cron, systemd-Timer und Pipelines:

```console
$ sudo gspp-hostcheck -c /etc/gspp-hostcheck.ini --report-dir /var/lib/gspp-hostcheck || echo "Abweichung"
```

## Eingehängte Dateisysteme prüfen

Mit `--root ORDNER` wertet das Werkzeug ein eingehängtes Dateisystem aus, zum Beispiel ein
Datenträgerabbild oder eine Sicherung. Es führt dann kein Kommando aus. Alles, was nur ein
laufendes System zeigt, erscheint als „nicht feststellbar“. Verweise im Abbild werden innerhalb des
Abbilds aufgelöst und führen nie auf Dateien des prüfenden Rechners.

## Was das Werkzeug am System tut

Es liest Dateien unter `/etc`, `/proc`, `/sys`, `/usr/lib` und `/var` und ruft ausschließlich die
folgenden Kommandos auf. Die Liste steht fest im Code (`READ_ONLY_COMMANDS` in `system.py`); jeder
andere Aufruf wird abgelehnt, und ein Test stellt das sicher.

`systemctl is-active` und `is-enabled`, `systemd-detect-virt`, `sshd -T`, `ssh-keygen -l -f`,
`apt-config dump`, `apt-get -s upgrade` (Simulation), `dnf -C -q check-update --security` (nur
lokaler Cache), `needs-restarting -r`, `nft list ruleset`, `iptables -S`, `ip6tables -S`,
`auditctl -l`, `lsblk --json`, `docker ps -q`, `docker inspect`, `mokutil --sb-state`.

Zwei Einschränkungen dieser Zusage:

- Firewall-Regeln fragt das Werkzeug nur ab, wenn das zugehörige Kernel-Modul schon geladen ist.
  Sonst würde bereits die Abfrage das Modul nachladen.
- `dnf` schreibt beim Aufruf als root eine Zeile in sein eigenes Protokoll.

Das Werkzeug öffnet keine Netzverbindung und überträgt nichts.

## Grenzen

- **Erprobung.** Am laufenden System geprüft wurde Ubuntu 24.04 in einem Container, dort mit
  echtem OpenSSH-Server und APT. Die Auswertung von Dateien wurde zusätzlich gegen unveränderte
  Dateisysteme von Debian 12 und AlmaLinux 9 getestet. Auf physischer Hardware lief das Werkzeug
  unter Ubuntu 26.04 (Kernel 7.0); die Funde daraus stehen im [CHANGELOG](CHANGELOG.md). In einer
  virtuellen Maschine lief es noch nicht. Die Aufrufe von `dnf`, `needs-restarting`,
  `auditctl`, `lsblk`, `nft`, `docker` und `mokutil` sind bisher nur mit nachgestellten Ausgaben
  getestet. Rückmeldungen von echten Systemen sind ausdrücklich erwünscht.
- **Paketverwaltung.** Ausgewertet werden APT und DNF. Auf anderen Systemen melden die
  Update-Prüfungen „nicht feststellbar“.
- **Kryptoverfahren.** Die SSH-Prüfung führt eine Liste eindeutig veralteter Verfahren (SHA-1, MD5,
  RC4, DES, CBC-Modus, MACs mit 64 Bit). Sie ist kein Abgleich mit der BSI TR-02102-4.
- **Container.** In Docker- und Podman-Containern entfallen Prüfungen zu Kernel, Firewall,
  Datenträgern, Zeit, DNS und Protokollierung, weil dafür der Host zuständig ist. Systemcontainer
  (LXC, systemd-nspawn) werden wie ein Host geprüft, soweit sie eigene Dienste führen. Podman-
  Container auf einem Host wertet die Container-Prüfung noch nicht aus.
- **Von außen Unsichtbares.** Eine Sicherung durch den Hypervisor oder eine Angriffserkennung im
  Netz sieht ein Host-Werkzeug nicht. Diese beiden Prüfungen melden ohne Fund „nicht feststellbar“
  statt einer Abweichung. Eine fehlende lokale Firewall gilt dagegen als Abweichung, auch wenn ein
  Filter vor dem Server steht. Beides lässt sich als Ausnahme mit Nachweis festhalten.
- **Produktlisten.** Die Indiz-Prüfungen kennen nur gängige Produkte.
- **Katalogstand.** Der Auszug des Katalogs ist auf einen Commit des BSI festgelegt. Ändert das BSI
  Kennungen oder Texte, muss der Auszug neu erzeugt und die Zuordnung durchgesehen werden
  ([docs/entwurf.md](docs/entwurf.md)).

## Verwandte Projekte

- [Stand-der-Technik-Bibliothek](https://github.com/BSI-Bund/Stand-der-Technik-Bibliothek) des BSI:
  die Kataloge im Format OSCAL und Quelle der hier verwendeten Anforderungstexte.
- [ohartwig/grundschutz-checks](https://github.com/ohartwig/grundschutz-checks): Prüfungen, die
  Anforderungen an GitLab-Projekten und TLS-Endpunkten messen, etwa Branch-Schutz, Zwei-Faktor-
  Pflicht und SBOM. Von dort stammt der Grundsatz, dass eine Prüfung, die nicht hinsehen konnte,
  nichts bestätigt, und die Gewohnheit, zu jeder Zuordnung zu sagen, was sie nicht sieht.
  gspp-hostcheck wendet beides auf den einzelnen Host an.
- [ohartwig/grundschutz-worksheets](https://github.com/ohartwig/grundschutz-worksheets): macht aus
  dem Katalog Arbeitsblätter für die Prüfung eines ISMS am laufenden System.

## Mitmachen

Am meisten helfen Läufe auf echten Systemen und Widerspruch zu einzelnen Zuordnungen. Wie eine
neue Prüfung entsteht und welche Regeln für Zuordnungen gelten, steht in
[CONTRIBUTING.md](CONTRIBUTING.md). Sicherheitslücken bitte nach [SECURITY.md](SECURITY.md) melden.

Geplant sind unter anderem ein Abgleich der SSH-Verfahren mit der TR-02102-4, Podman, zypper und
weitere Anforderungen aus `gspp-hostcheck coverage`.

## Entstehung

Der Code ist mit Unterstützung eines KI-Assistenten (Claude von Anthropic) entstanden. Was getestet
ist und was nicht, steht unter [Grenzen](#grenzen). Die Zuordnungen wurden ebenfalls mit
KI-Unterstützung erstellt und für Version 0.2.0 gegen die Umsetzungshinweise des Katalogs
durchgesehen; die Funde stehen im [CHANGELOG](CHANGELOG.md). Vom BSI geprüft sind sie nicht. Sie
stehen zur Durchsicht offen in [docs/zuordnungen.md](docs/zuordnungen.md), Widerspruch ist
willkommen.

## English summary

gspp-hostcheck measures on a Linux host what can be measured technically from the
[Grundschutz++](https://github.com/BSI-Bund/Stand-der-Technik-Bibliothek) catalogue of the German
Federal Office for Information Security (BSI), and states for every check what the measurement
does not show.

- 50 checks mapped to 43 requirements: SSH, accounts and privileges, passwords and login lockout,
  firewall and listening services, updates, logging and audit, kernel hardening, malware and
  attack detection, encryption, backups.
- Every mapping is documented with its rationale, its coverage (full or partial) and what it does
  not capture: [docs/zuordnungen.md](docs/zuordnungen.md), in German.
- Output as text, Markdown, HTML, JSON, JUnit XML and OSCAL 1.1.3 Assessment Results.
- Python 3.10 or newer, no dependencies. It only reads: files and a fixed list of read-only
  commands, no network connection. It can also check a mounted file system (`--root`).
- Requirement texts and reports are in German, as the catalogue is.

```console
$ pipx install gspp-hostcheck        # or: python3 -m pip install gspp-hostcheck
$ sudo "$(command -v gspp-hostcheck)"
```

To try it without root and without a server of your own, clone this repository and run
`gspp-hostcheck run --root examples/demo-server --config examples/demo-server.ini`

This is an aid, not a certificate. The mappings are this project's reading of the catalogue and
have not been reviewed by the BSI. Code and mappings were written with AI assistance; see
[Entstehung](#entstehung).

## Lizenz

Der Programmcode steht unter der [MIT-Lizenz](LICENSE); was sie nicht abdeckt, steht in
[NOTICE.md](NOTICE.md).

Die Anforderungstexte stammen aus dem Anwenderkatalog Grundschutz++ des Bundesamts für Sicherheit
in der Informationstechnik (BSI) und stehen unter
[CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/deed.de). Das betrifft den
eingebetteten Katalogauszug, `docs/zuordnungen.md` und die zitierten Sätze in Berichten; Näheres in
[src/gspp_hostcheck/data/NOTICE.md](src/gspp_hostcheck/data/NOTICE.md).

Dieses Projekt ist kein Angebot des BSI und wird vom BSI weder geprüft noch unterstützt.
