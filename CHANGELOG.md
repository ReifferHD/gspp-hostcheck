# Änderungen

## 0.2.1 (11.12.2026)

Nur Paketdaten und Anleitung; am Werkzeug selbst ändert sich nichts.

- Die Paketdaten nennen jetzt die Adressen des Projekts (Quelltext, Fehlermeldungen, Änderungen,
  Zuordnungen). Auf der PyPI-Seite fehlte bisher der Verweis auf das Repository.
- README: Der Schnellstart installiert das Paket von PyPI (`pipx install gspp-hostcheck`). Die
  Installation aus dem Quelltext steht als zweiter Weg darunter.

## 0.2.0 (08.12.2026)

Funde aus dem ersten Lauf auf echter Hardware (Ubuntu 26.04, Kernel 7.0).

- Dateien unter `/proc/sys` werden in Stücken gelesen. Ein einzelner Lesezugriff mit 4 MiB
  scheiterte dort mit ENOMEM; laufender Kernel, ASLR und Container-Erkennung blieben unbekannt.
- `netzdienste`: Der Beleg nennt die Ports jetzt „auf Netzadressen lauschend (Firewall nicht
  berücksichtigt)“ statt „von außen erreichbar“. Die Ports des DHCP-Clients (68/udp, 546/udp)
  werden nicht mehr bewertet, sondern getrennt aufgeführt.

Zuordnungen gegen die Umsetzungshinweise des Katalogs durchgesehen:

- BER.3.16 (Keine Gruppenkonten) hängt nicht mehr an `ssh-root-login`. Ob root von mehreren Personen
  genutzt wird, sah diese Prüfung nicht. Neu ist `konten-gemeinsam-genutzt`: Sie zählt die
  zugelassenen SSH-Schlüssel je Konto. Mehrere Schlüssel, eine Zertifizierungsstelle oder erlaubte
  Passwort-Anmeldung führen zu „nicht feststellbar“, nie zu „nicht erfüllt“.
- BER.3.10 (Anmeldeversuchsgrenze) wird getrennt gemessen. `anmeldeversuche-begrenzt` bewertet
  Anmeldungen über das Netz; fail2ban zählt nur noch mit mindestens einem aktivierten Jail. Neu ist
  `anmeldeversuche-lokal`: Die lokale Anmeldung begrenzt nur PAM (pam_faillock), ein
  Adresssperr-Dienst greift dort nicht.
- `angriffserkennung` (DET.4.2): Läuft nur fail2ban oder sshguard, sagt der Befund, dass allein
  Anmeldeversuche überwacht werden. fail2ban ohne aktiviertes Jail ist „nicht feststellbar“.
- `kernel-modulsignatur` (KONF.7.14): Der Beleg listet die dem Kernel bekannten Signaturschlüssel
  und die Einstellung für unprivilegiertes eBPF. Beides wird weiterhin nicht bewertet.

Neu:

- Mindestversion Python 3.10 (3.9 ist seit Oktober 2025 ohne Unterstützung).
- Ausgabeformat `junit` (JUnit-XML) für CI-Systeme. Jede Prüfung ist ein Testfall;
  `--report-dir` schreibt zusätzlich `*.junit.xml`.
- HTML-Bericht aufgeräumt: oben nur Host, Prüfzeitpunkt und Zahlen; Befunde vor der
  Anforderungstabelle; Anforderungssatz und Begründung je Befund aufklappbar; Katalogstand und
  vollständiger Hinweis unter „Über diesen Bericht“.

## 0.1.0

Erste Fassung.

- 48 Prüfungen zu 43 Anforderungen des Anwenderkatalogs Grundschutz++ (Katalogstand 19.11.2026,
  Commit `dc44ea4fb581` der Stand-der-Technik-Bibliothek)
- Bereiche: SSH, Konten und Rechte, Passwörter und Sitzungen, Updates, Firewall und Netzdienste,
  DNS und Zeit, Protokollierung, Kernel und Start, Schadcode und Angriffserkennung, Datenträger
  und Peripherie, Isolierung, Datensicherung
- Ausgabe als Text, Markdown, HTML, JSON und OSCAL 1.1.3 Assessment Results
- Soll-Werte der Institution und begründete Ausnahmen über eine INI-Datei
- Prüfung eingehängter Dateisysteme mit `--root`
- Paketverwaltung: APT und DNF

Bekannte Lücken stehen im Abschnitt „Grenzen“ der [README](README.md).
