# Änderungen

## Unveröffentlicht

Funde aus dem ersten Lauf auf echter Hardware (Ubuntu 26.04, Kernel 7.0).

- Dateien unter `/proc/sys` werden in Stücken gelesen. Ein einzelner Lesezugriff mit 4 MiB
  scheiterte dort mit ENOMEM; laufender Kernel, ASLR und Container-Erkennung blieben unbekannt.
- `netzdienste`: Der Beleg nennt die Ports jetzt „auf Netzadressen lauschend (Firewall nicht
  berücksichtigt)“ statt „von außen erreichbar“. Die Ports des DHCP-Clients (68/udp, 546/udp)
  werden nicht mehr bewertet, sondern getrennt aufgeführt.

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
