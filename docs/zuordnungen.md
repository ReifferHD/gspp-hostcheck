# Zuordnung von Prüfungen zu Anforderungen

Diese Datei wird mit `python3 tools/gen_mappings.py` aus dem Code erzeugt. Bitte nicht von Hand ändern.

Katalog: Anwenderkatalog Grundschutz++ des BSI, Version 2026-11-19, [Commit dc44ea4fb581](https://github.com/BSI-Bund/Stand-der-Technik-Bibliothek/blob/dc44ea4fb5815ef84b941a8b5bcc4eaf363daf35/control_layer/Grundschutz%2B%2B/Grundschutz%2B%2B-resolved_catalog.json) der Stand-der-Technik-Bibliothek. Anforderungstexte © Bundesamt für Sicherheit in der Informationstechnik, Lizenz CC BY-SA 4.0. Platzhalter in geschweiften Klammern legt die Institution fest.

Die Zuordnung ist die Einschätzung dieses Projekts und nicht vom BSI geprüft. Zu jeder Zuordnung steht, worauf sie sich stützt und was die Messung nicht sieht:

- **Abdeckung voll:** Die Messung entscheidet den Anforderungssatz. Nur dann lautet das Ergebnis je Anforderung „erfüllt“ oder „nicht erfüllt“.
- **Abdeckung teilweise:** Die Messung entscheidet einen Teil. Das Ergebnis je Anforderung lautet „keine Abweichung gemessen“ oder „Abweichung gemessen“; ein Urteil über die Anforderung ist das nicht.
- **Grundlage Wortlaut:** Der Anforderungssatz oder der Umsetzungshinweis des BSI nennt das Geprüfte.
- **Grundlage Auslegung:** Das Projekt leitet die Prüfung aus dem Zweck der Anforderung ab.

Stand: 50 Prüfungen zu 43 Anforderungen.

## Übersicht

| Anforderung | Titel | Verbindlichkeit | Prüfungen |
|---|---|---|---|
| [BER.3.10](#ber310) | Anmeldeversuchsgrenze am System | SOLLTE | `anmeldeversuche-begrenzt`, `anmeldeversuche-lokal` |
| [BER.3.12](#ber312) | Systemsperre bei Inaktivität | SOLLTE | `sitzung-inaktivitaet` |
| [BER.3.16](#ber316) | Keine Gruppenkonten | SOLLTE | `konten-gemeinsam-genutzt` |
| [BER.5.10](#ber510) | Zugriffsbeschränkung pro IT-System | SOLLTE | `authentifizierungsmittel-dateirechte` |
| [BER.6.2](#ber62) | Blockieren von Passwort Recycling | SOLLTE | `passwort-wiederverwendung` |
| [BER.6.3](#ber63) | Trivialpasswörter | SOLLTE | `passwort-trivial` |
| [BER.6.5](#ber65) | Anlassbezogene Passwortwechsel | SOLLTE | `passwort-wechselzwang` |
| [BER.7.2](#ber72) | Schlüssellänge | SOLLTE | `ssh-hostschluessel` |
| [DET.3.2](#det32) | Protokollierung in IT-Systemen | SOLLTE | `protokollierung-dauerhaft` |
| [DET.3.2.1](#det321) | Authentifizierungen | SOLLTE | `protokollierung-anmeldungen` |
| [DET.3.2.2](#det322) | Ausgeführte Kommandozeilenbefehle | SOLLTE | `protokollierung-befehle` |
| [DET.3.2.4](#det324) | Systemfehler | SOLLTE | `protokollierung-dauerhaft` |
| [DET.3.6](#det36) | Speicherkapazität | SOLLTE | `protokollierung-speicher` |
| [DET.3.7](#det37) | Revisionssicherheit | SOLLTE | `protokollierung-manipulationsschutz` |
| [DET.4.2](#det42) | Automatische Angriffserkennung | SOLLTE | `angriffserkennung` |
| [DET.5.10](#det510) | Zeitnahes Patchmanagement | SOLLTE | `updates-ausstehend`, `updates-neustart` |
| [KONF.2.2](#konf22) | Kryptographische Verfahren in IT-Systemen | SOLLTE | `ssh-kryptoverfahren` |
| [KONF.2.4](#konf24) | Deaktivierung nicht benötigter Systemfunktionen | SOLLTE | `netzdienste` |
| [KONF.2.9](#konf29) | Abgesicherter und authentisierter Bootprozess | KANN | `secure-boot` |
| [KONF.3.2](#konf32) | Speicherverschlüsselung | SOLLTE | `speicher-verschluesselung` |
| [KONF.3.7](#konf37) | Einschränkung angeschlossener Peripherie | SOLLTE | `usb-einschraenkung` |
| [KONF.3.8](#konf38) | Einschränkung von Wechselmedien | SOLLTE | `wechselmedien-automount` |
| [KONF.4.1.1](#konf411) | Weiterleitung von Anmeldeinformationen | SOLLTE | `ssh-agent-weiterleitung` |
| [KONF.4.2](#konf42) | DNS-Anbindung | SOLLTE | `dns-server` |
| [KONF.4.2.1](#konf421) | DNS-Verschlüsselung | SOLLTE | `dns-verschluesselung` |
| [KONF.4.3](#konf43) | Authentifizierung von Fernwartungsfunktionen | SOLLTE | `ssh-leere-passwoerter`, `ssh-nur-schluessel` |
| [KONF.4.4](#konf44) | Einschränkung von Fernwartungsfunktionen | SOLLTE | `ssh-root-login`, `ssh-weiterleitungen` |
| [KONF.4.5](#konf45) | Zeitquellen | SOLLTE | `zeitquellen` |
| [KONF.5.1](#konf51) | Authentifizierung am System | SOLLTE | `ssh-leere-passwoerter`, `konten-leeres-passwort` |
| [KONF.6.1](#konf61) | Minimal erforderliche Berechtigungen für Anwendungen | SOLLTE | `anwendungsisolierung`, `docker-privilegierte-container` |
| [KONF.6.1.2](#konf612) | Isolierung von Anwendungen | KANN | `anwendungsisolierung` |
| [KONF.6.4](#konf64) | Privilegierte Systemfunktionen | SOLLTE | `konten-uid0`, `sudo-ohne-passwort`, `docker-api` |
| [KONF.7.1](#konf71) | Echtzeitscanner | SOLLTE | `schadcode-echtzeit` |
| [KONF.7.2](#konf72) | Regelmäßige Scans | SOLLTE | `schadcode-scan` |
| [KONF.7.3](#konf73) | Host-basierte Angriffserkennung | KANN | `host-angriffserkennung` |
| [KONF.7.6](#konf76) | Automatische Updates | SOLLTE | `schadcode-signaturen` |
| [KONF.7.14](#konf714) | Code-Signierung im Betriebssystemkern | SOLLTE | `kernel-modulsignatur` |
| [KONF.7.15](#konf715) | Lokale Firewall | SOLLTE | `firewall-eingehend`, `firewall-ausgehend` |
| [KONF.7.16](#konf716) | Anti-Exploit | SOLLTE | `kernel-haertung` |
| [KONF.7.16.1](#konf7161) | Anti-Exploit für den Arbeitsspeicher | SOLLTE | `kernel-aslr`, `kernel-cpu-schwachstellen` |
| [KONF.8.1](#konf81) | Automatische Überprüfung | SOLLTE | `updates-automatische-suche` |
| [KONF.8.1.1](#konf811) | Automatische Sicherheitsupdates | SOLLTE | `updates-automatische-installation` |
| [NOT.4.4](#not44) | Automatische Datensicherung | SOLLTE | `datensicherung-automatisch` |

## Anforderungen im Einzelnen

### BER.3.10

**Anmeldeversuchsgrenze am System** (SOLLTE, Stufe normal-SdT)

> Berechtigung für IT-Systeme SOLLTE weitere Anmeldeversuche nach Erreichen von {einem maximalen Schwellwert an} fehlgeschlagenen Versuchen vorübergehend blockieren.

**`anmeldeversuche-begrenzt`** — Fehlgeschlagene Anmeldeversuche über das Netz führen zu einer vorübergehenden Sperre

- Abdeckung: teilweise · Grundlage: Wortlaut
- Begründung: Die Anforderung verlangt, weitere Anmeldeversuche nach einem Schwellwert vorübergehend zu blockieren; der Hinweis nennt neben der lokalen Anmeldung den Zugriff über Fernwartungsprotokolle. Geprüft wird für Anmeldungen über das Netz, ob pam_faillock greift oder ein Dienst mit mindestens einer aktivierten Regel Angreifer-Adressen sperrt (fail2ban, CrowdSec, sshguard).
- Nicht erfasst: Den konkreten Schwellwert der Institution, Anmeldungen an Anwendungen (BER.3.11) und welche Dienste ein Adresssperr-Dienst überwacht. Ein solcher Dienst sperrt Absender-Adressen, keine Konten: Versuche von vielen Adressen greifen weiter. Die lokale Anmeldung bewertet die Prüfung „anmeldeversuche-lokal“.

**`anmeldeversuche-lokal`** — Fehlgeschlagene Anmeldungen mit Passwort sperren das Konto vorübergehend

- Abdeckung: teilweise · Grundlage: Wortlaut
- Begründung: Der Hinweis bezieht die Anforderung ausdrücklich auch auf die lokale Anmeldung. Ein Dienst, der Absender-Adressen sperrt, greift dort nicht. Geprüft wird, ob PAM das Konto nach Fehlversuchen vorübergehend sperrt (pam_faillock); das gilt für Konsole, su, sudo und Passwort-Anmeldungen über PAM-Dienste.
- Nicht erfasst: Den konkreten Schwellwert der Institution, Bildschirmsperren grafischer Oberflächen mit eigener Zählung und Anmeldungen, die PAM umgehen.

### BER.3.12

**Systemsperre bei Inaktivität** (SOLLTE, Stufe normal-SdT)

> Berechtigung für IT-Systeme SOLLTE eine Sperre bei Inaktivität nach {einer Frist} aktivieren.

**`sitzung-inaktivitaet`** — Untätige Sitzungen werden nach einer Frist gesperrt oder beendet

- Abdeckung: teilweise · Grundlage: Wortlaut
- Begründung: Der Hinweis lässt Bildschirmsperre oder Abmeldung zu und nennt 5 bis 15 Minuten. Geprüft wird die automatische Abmeldung untätiger Sitzungen: Shell-Zeitlimit (TMOUT), systemd-logind (StopIdleSessionSec) oder sshd (ChannelTimeout).
- Nicht erfasst: Bildschirmsperren grafischer Oberflächen, Sitzungen in Anwendungen (BER.3.13) und Programme, die ein Shell-Zeitlimit umgehen (z. B. tmux, laufende Editoren).
- Soll-Werte der Institution: `inaktivitaet_max_sekunden`

### BER.3.16

**Keine Gruppenkonten** (SOLLTE, Stufe normal-SdT)

> Berechtigung SOLLTE Gruppenkonten im Regelbetrieb untersagen.

**`konten-gemeinsam-genutzt`** — Kein Konto lässt erkennbar mehrere Personen über SSH herein

- Abdeckung: teilweise · Grundlage: Auslegung
- Begründung: Ein Gruppenkonto ist laut Hinweis ein Zugangskonto, das mehrere natürliche Personen gemeinsam nutzen. Auf einem Linux-System zeigt sich das typischerweise daran, dass für ein Konto mehrere SSH-Schlüssel zugelassen sind. Geprüft wird, ob die Anmeldung über SSH nur mit Schlüssel möglich und je Konto höchstens ein Schlüssel zugelassen ist.
- Nicht erfasst: Wem ein Schlüssel gehört: Mehrere Geräte einer Person sehen aus wie mehrere Personen, ein weitergegebener Schlüssel wie eine. Ebenso geteilte Passwörter, die lokale Anmeldung, der Wechsel in ein gemeinsames Konto mit su oder sudo und Konten in Anwendungen. Ein Fund führt deshalb nur zu „nicht feststellbar“.

### BER.5.10

**Zugriffsbeschränkung pro IT-System** (SOLLTE, Stufe normal-SdT)

> Berechtigung für IT-Systeme SOLLTE den lesenden und schreibenden Zugriff auf Authentifizierungsmittel einschränken.

**`authentifizierungsmittel-dateirechte`** — Dateien mit Authentifizierungsmitteln sind vor fremdem Zugriff geschützt

- Abdeckung: teilweise · Grundlage: Wortlaut
- Begründung: Die Anforderung verlangt, den lesenden und schreibenden Zugriff auf Authentifizierungsmittel einzuschränken; der Hinweis nennt Passwörter, private Schlüssel, SSH-Schlüssel und Keytabs. Geprüft werden die Dateirechte der üblichen Ablageorte.
- Nicht erfasst: API-Schlüssel und Token in Anwendungsdateien, Umgebungsvariablen, Passwortspeicher, Zertifikate außerhalb der Standardpfade und Zugriffe über ACLs oder sudo.

### BER.6.2

**Blockieren von Passwort Recycling** (SOLLTE, Stufe normal-SdT)

> Berechtigung für Nutzende SOLLTE die Wiederverwendung von Passwörtern blockieren.

**`passwort-wiederverwendung`** — Früher verwendete Passwörter werden abgelehnt

- Abdeckung: teilweise · Grundlage: Wortlaut
- Begründung: Der Hinweis beschreibt das Blockieren als technische Sperre, die ein neues Passwort mit einer Anzahl früherer Passwörter vergleicht. Geprüft wird die Passwort-Historie in PAM.
- Nicht erfasst: Gleiche Passwörter auf mehreren Systemen (im Hinweis: identische lokale Administratorpasswörter) und die Wiederverwendung über verschiedene Dienste hinweg.

### BER.6.3

**Trivialpasswörter** (SOLLTE, Stufe normal-SdT)

> Berechtigung für Nutzende SOLLTE die Verwendung von Trivialpassworten blockieren.

**`passwort-trivial`** — Triviale Passwörter werden beim Setzen abgelehnt

- Abdeckung: teilweise · Grundlage: Auslegung
- Begründung: Die Anforderung verlangt, Trivialpasswörter zu blockieren; der Hinweis nennt Wörterbuchangriffe und einfache Folgen. Geprüft wird, ob beim Ändern lokaler Passwörter ein Qualitätsmodul mit Wörterbuchprüfung greift (pam_pwquality, pam_passwdqc).
- Nicht erfasst: Abgleich mit Leak-Datenbanken, Passwörter in Anwendungen und Verzeichnisdiensten sowie von root gesetzte Passwörter, sofern das Modul sie nicht erzwingt.

### BER.6.5

**Anlassbezogene Passwortwechsel** (SOLLTE, Stufe normal-SdT)

> Berechtigung SOLLTE einen Passwortwechsel ausschließlich anlassbezogen ausführen.

**`passwort-wechselzwang`** — Passwörter laufen nicht nach festem Intervall ab

- Abdeckung: teilweise · Grundlage: Wortlaut
- Begründung: Die Anforderung verlangt Passwortwechsel ausschließlich anlassbezogen; der Hinweis grenzt das ausdrücklich vom periodisch erzwungenen Wechsel ab. Geprüft wird, ob das System ein Höchstalter für Passwörter erzwingt.
- Nicht erfasst: Ob bei einem Anlass tatsächlich gewechselt wird, sowie Richtlinien in Verzeichnisdiensten. Achtung: Andere Härtungskataloge (z. B. CIS) verlangen das Gegenteil.

### BER.7.2

**Schlüssellänge** (SOLLTE, Stufe normal-SdT)

> Berechtigung SOLLTE die Schlüssellängen nach {einem anerkannten Standard} bei der Schlüsselerzeugung zuweisen.

**`ssh-hostschluessel`** — SSH-Hostschlüssel haben eine ausreichende Länge

- Abdeckung: teilweise · Grundlage: Auslegung
- Begründung: Die Anforderung verlangt Schlüssellängen nach einem anerkannten Standard und verweist auf BSI TR-02102. Geprüft wird: kein DSA-Hostschlüssel, RSA mindestens 3000 Bit (entspricht dem dort angestrebten Sicherheitsniveau von 120 Bit).
- Nicht erfasst: Schlüssel der Nutzenden, Zertifikate, TLS-Schlüssel und der Erzeugungsprozess selbst. Den Schwellwert bitte gegen die aktuelle Fassung der TR-02102 prüfen.

### DET.3.2

**Protokollierung in IT-Systemen** (SOLLTE, Stufe normal-SdT)

> Detektion für IT-Systeme SOLLTE Sicherheitsrelevante Ereignisse mindestens für {eine bestimmte Frist} protokollieren.

**`protokollierung-dauerhaft`** — Systemereignisse werden dauerhaft protokolliert

- Abdeckung: teilweise · Grundlage: Wortlaut
- Begründung: Die Anforderung verlangt, sicherheitsrelevante Ereignisse mindestens für eine Frist zu protokollieren. Geprüft wird, ob Systemprotokolle einen Neustart überdauern und ob eine konfigurierte Höchstaufbewahrung die Frist der Institution unterschreitet.
- Nicht erfasst: Welche Ereignisse als sicherheitsrelevant festgelegt sind, die tatsächlich vorhandene Historie (größenbasierte Rotation kann früher löschen) und Protokolle von Anwendungen.
- Soll-Werte der Institution: `log_aufbewahrung_tage`

### DET.3.2.1

**Authentifizierungen** (SOLLTE, Stufe normal-SdT)

> Detektion für IT-Systeme SOLLTE Authentifizierungen bei Erfolg und Fehlschlag protokollieren.

**`protokollierung-anmeldungen`** — Erfolgreiche und fehlgeschlagene Anmeldungen werden protokolliert

- Abdeckung: teilweise · Grundlage: Wortlaut
- Begründung: Die Anforderung verlangt, Authentifizierungen bei Erfolg und Fehlschlag zu protokollieren; der Hinweis nennt lokale Anmeldung und Zugriffe über das Netz. PAM und sshd melden beides an das Systemprotokoll. Geprüft wird, ob dieses dauerhaft gespeichert wird und sshd nicht stumm geschaltet ist.
- Nicht erfasst: Anmeldungen an Anwendungen und Web-Oberflächen, physische Zutrittskontrolle sowie Dienste, deren Protokollierung abgeschaltet wurde.

### DET.3.2.2

**Ausgeführte Kommandozeilenbefehle** (SOLLTE, Stufe normal-SdT)

> Detektion für IT-Systeme SOLLTE ausgeführte Kommandozeilenbefehle protokollieren.

**`protokollierung-befehle`** — Ausgeführte Kommandozeilenbefehle werden protokolliert

- Abdeckung: teilweise · Grundlage: Wortlaut · Indiz (Suche nach bekannten Produkten)
- Begründung: Die Anforderung verlangt, ausgeführte Kommandozeilenbefehle zu protokollieren. Geprüft werden die unter Linux üblichen Mechanismen: auditd mit execve-Regel, pam_tty_audit oder snoopy.
- Nicht erfasst: Andere Lösungen (eBPF-Sensoren, EDR-Agenten, zentrale Sitzungsaufzeichnung) und ob die Protokolle ausgewertet werden. sudo allein erfasst nur darüber gestartete Befehle.

### DET.3.2.4

**Systemfehler** (SOLLTE, Stufe normal-SdT)

> Detektion für IT-Systeme SOLLTE Fehlermeldungen des Systems protokollieren.

**`protokollierung-dauerhaft`** — Systemereignisse werden dauerhaft protokolliert

- Abdeckung: teilweise · Grundlage: Wortlaut
- Begründung: Der Hinweis empfiehlt, das native Logging des Betriebssystems zu aktivieren, etwa über Syslog-Dienste. journald und syslog erfassen Kernel- und Dienstfehler.
- Nicht erfasst: Fehlermeldungen von Anwendungen, die an der Systemprotokollierung vorbei in eigene Dateien schreiben.
- Soll-Werte der Institution: `log_aufbewahrung_tage`

### DET.3.6

**Speicherkapazität** (SOLLTE, Stufe normal-SdT)

> Detektion SOLLTE den für die Protokollierung zur Verfügung stehenden Speicherplatz {bei Erreichen eines bestimmten Schwellwertes oder regelmäßig} überprüfen.

**`protokollierung-speicher`** — Der Speicher für Protokolle ist begrenzt und nicht erschöpft

- Abdeckung: teilweise · Grundlage: Wortlaut
- Begründung: Die Anforderung verlangt, den Speicherplatz für die Protokollierung zu überprüfen; der Hinweis lässt dafür eine Rotationsstrategie zu, die bei Größe oder Alter die ältesten Daten löscht. Geprüft werden Rotation und der aktuell freie Speicher.
- Nicht erfasst: Ob jemand bei Engpässen alarmiert wird und ob die Rotation Daten vor Ablauf der Aufbewahrungsfrist löscht.
- Soll-Werte der Institution: `log_speicher_frei_min_prozent`

### DET.3.7

**Revisionssicherheit** (SOLLTE, Stufe normal-SdT)

> Detektion SOLLTE Änderungen am Audit Log revisionssicher dokumentieren.

**`protokollierung-manipulationsschutz`** — Protokolle sind vor nachträglicher Veränderung auf dem System geschützt

- Abdeckung: teilweise · Grundlage: Auslegung · Indiz (Suche nach bekannten Produkten)
- Begründung: Der Hinweis nennt als Umsetzung getrennt aufbewahrte kryptografische Hashes oder einen Protokollierungsserver mit eingeschränkten Rechten. Geprüft wird, ob Protokolle das System verlassen (Weiterleitung) oder journald sie versiegelt (Forward Secure Sealing).
- Nicht erfasst: Ob der Zielserver Änderungen revisionssicher dokumentiert, wer dort Zugriff hat und ob der Prüfschlüssel der Versiegelung getrennt aufbewahrt wird.

### DET.4.2

**Automatische Angriffserkennung** (SOLLTE, Stufe normal-SdT)

> Detektion für IT-Systeme SOLLTE diese auf Anzeichen für Angriffe durch {einen automatisierten Mechanismus} überwachen.

**`angriffserkennung`** — Ein automatischer Mechanismus überwacht das System auf Angriffe

- Abdeckung: teilweise · Grundlage: Wortlaut · Indiz (Suche nach bekannten Produkten)
- Begründung: Die Anforderung verlangt, IT-Systeme durch einen automatisierten Mechanismus auf Anzeichen für Angriffe zu überwachen; der Hinweis nennt netz- und hostbasierte Erkennungssysteme und lässt bereits vorhandene Mechanismen zu. Geprüft wird, ob ein bekanntes Erkennungssystem auf dem Host läuft. Dienste, die nur fehlgeschlagene Anmeldungen auswerten (fail2ban, sshguard), zählen als Mechanismus; der Befund weist ihre begrenzte Reichweite aus.
- Nicht erfasst: Netzbasierte Erkennung außerhalb des Hosts, nicht gelistete Produkte, die Güte der Regeln und ob Alarme ausgewertet werden. Läuft nur fail2ban oder sshguard, bleiben alle Angriffe ohne fehlgeschlagene Anmeldung unerkannt.

### DET.5.10

**Zeitnahes Patchmanagement** (SOLLTE, Stufe normal-SdT)

> Detektion SOLLTE ein zeitnahes Patchmanagement verankern.

**`updates-ausstehend`** — Keine Sicherheitsupdates stehen aus

- Abdeckung: teilweise · Grundlage: Auslegung
- Begründung: Die Anforderung verlangt ein zeitnahes Patchmanagement. Ausstehende Sicherheitsupdates sind das messbare Ergebnis dieses Verfahrens auf dem einzelnen System.
- Nicht erfasst: Das Verfahren selbst (Zuständigkeit, Fristen, Tests), andere Systeme des Informationsverbunds und Software außerhalb der Paketverwaltung. Momentaufnahme zum Prüfzeitpunkt.

**`updates-neustart`** — Kein Neustart steht aus, damit Updates wirksam werden

- Abdeckung: teilweise · Grundlage: Auslegung
- Begründung: Ein Patch ist erst wirksam, wenn der neue Stand läuft. Der Hinweis zu KONF.8.1.1 hält fest, dass dafür „typischerweise ein Neustart erforderlich“ ist. Ein ausstehender Neustart zeigt, dass ein installierter Patch noch nicht wirkt.
- Nicht erfasst: Dienste, die nach einem Bibliotheks-Update neu gestartet werden müssten, und Live-Patching, das einen Neustart ersetzt.

### KONF.2.2

**Kryptographische Verfahren in IT-Systemen** (SOLLTE, Stufe normal-SdT)

> Konfiguration für IT-Systeme SOLLTE kryptographische Verfahren nach {anerkannten Standards} im Einklang mit den zugehörigen Anforderungen zum Identitäts- und Berechtigungsmanagement aktivieren.

**`ssh-kryptoverfahren`** — SSH-Server bietet keine veralteten Kryptoverfahren an

- Abdeckung: teilweise · Grundlage: Auslegung
- Begründung: Die Anforderung verlangt kryptographische Verfahren nach anerkannten Standards. Geprüft wird eine Negativliste eindeutig veralteter SSH-Verfahren (SHA-1, MD5, RC4, DES, CBC, 64-Bit-MAC).
- Nicht erfasst: Kein Abgleich mit der Positivliste der BSI TR-02102-4; andere Dienste (TLS, IPsec, Datenträgerverschlüsselung) sind nicht erfasst.

### KONF.2.4

**Deaktivierung nicht benötigter Systemfunktionen** (SOLLTE, Stufe normal-SdT)

> Konfiguration für IT-Systeme SOLLTE nicht benötigte Systemfunktionen deaktivieren.

**`netzdienste`** — Auf dem Netz lauschen nur benötigte Dienste und keine Altprotokolle

- Abdeckung: teilweise · Grundlage: Wortlaut
- Begründung: Die Anforderung verlangt, nicht benötigte Systemfunktionen zu deaktivieren; der Hinweis nennt nicht verwendete Netzprotokolle und nicht benötigte Dienste. Geprüft werden die Ports, auf denen das System Verbindungen von außen annimmt: gegen die Soll-Liste der Institution und gegen eine Liste von Klartext-Altprotokollen.
- Nicht erfasst: Systemfunktionen ohne Netzanschluss (Bluetooth, Kernel-Module, Firmware-Funktionen), Dienste hinter einer Firewall-Freigabe und ob ein erlaubter Dienst sicher konfiguriert ist.
- Soll-Werte der Institution: `erlaubte_ports`

### KONF.2.9

**Abgesicherter und authentisierter Bootprozess** (KANN, Stufe erhöht)

> Konfiguration für IT-Systeme KANN einen abgesicherten und authentisierten Bootprozess aktivieren.

**`secure-boot`** — Der Startvorgang ist durch Secure Boot abgesichert

- Abdeckung: teilweise · Grundlage: Wortlaut
- Begründung: Die Anforderung (KANN, erhöhtes Niveau) nennt einen abgesicherten und authentisierten Bootprozess; der Hinweis empfiehlt bei UEFI-Systemen Secure Boot. Geprüft wird der Secure-Boot-Zustand der Firmware.
- Nicht erfasst: Welche Schlüssel die Firmware akzeptiert, ob Kernel-Kommandozeile und initrd in die Prüfung einbezogen sind und ob ein Hardware-Vertrauensanker (TPM) gemessen startet.

### KONF.3.2

**Speicherverschlüsselung** (SOLLTE, Stufe normal-SdT)

> Konfiguration für IT-Systeme SOLLTE integrierte Festspeichermedien verschlüsseln.

**`speicher-verschluesselung`** — Fest eingebaute Datenträger sind verschlüsselt

- Abdeckung: teilweise · Grundlage: Wortlaut
- Begründung: Die Anforderung verlangt, integrierte Festspeichermedien zu verschlüsseln; der Hinweis nennt dm-crypt für Linux. Geprüft wird, ob jedes eingehängte Dateisystem und der Auslagerungsspeicher auf einem dm-crypt-Gerät liegen.
- Nicht erfasst: Verschlüsselung unterhalb des Betriebssystems (selbstverschlüsselnde Laufwerke, Hypervisor, Speichersystem, Cloud-Volume), ZFS-eigene Verschlüsselung, die Güte von Verfahren und Schlüssel sowie die bewusst unverschlüsselte Startpartition.

### KONF.3.7

**Einschränkung angeschlossener Peripherie** (SOLLTE, Stufe normal-SdT)

> Konfiguration für IT-Systeme SOLLTE angeschlossene Peripherie einschränken.

**`usb-einschraenkung`** — Der Anschluss von USB-Geräten ist eingeschränkt

- Abdeckung: teilweise · Grundlage: Auslegung
- Begründung: Die Anforderung verlangt, angeschlossene Peripherie einzuschränken; der Hinweis nennt USB-Sticks und nicht autorisierte Geräte. Geprüft werden die unter Linux üblichen Mittel: USBGuard, gesperrter USB-Massenspeicher-Treiber oder standardmäßig nicht autorisierte USB-Anschlüsse.
- Nicht erfasst: Andere Schnittstellen (Bluetooth, Thunderbolt, serielle Ports), virtuelle Peripherie und physische Sperren. „blacklist“ verhindert nur das automatische Laden des Treibers.

### KONF.3.8

**Einschränkung von Wechselmedien** (SOLLTE, Stufe normal-SdT)

> Konfiguration für IT-Systeme SOLLTE das automatische Einbinden von Wechselmedien einschränken.

**`wechselmedien-automount`** — Wechselmedien werden nicht automatisch eingebunden

- Abdeckung: teilweise · Grundlage: Wortlaut
- Begründung: Die Anforderung verlangt, das automatische Einbinden von Wechselmedien einzuschränken; der Hinweis nennt als Mittel die Mount-Option „noexec“. Geprüft wird, ob ein Dienst läuft, der Medien selbsttätig einbindet.
- Nicht erfasst: Einstellungen der Desktop-Umgebung je Benutzerkonto und eigene udev-Regeln.

### KONF.4.1.1

**Weiterleitung von Anmeldeinformationen** (SOLLTE, Stufe normal-SdT)

> Konfiguration für IT-Systeme SOLLTE die Weiterleitung mehrfach verwendbarer Anmeldeinformationen deaktivieren.

**`ssh-agent-weiterleitung`** — SSH-Server leitet keinen Authentisierungsagenten weiter

- Abdeckung: teilweise · Grundlage: Wortlaut
- Begründung: Der Umsetzungshinweis nennt wörtlich den Verzicht auf die Weiterleitung des SSH-Authentisierungsagenten.
- Nicht erfasst: Client-Einstellungen der Nutzenden (ForwardAgent in ~/.ssh/config), Kerberos-Delegation und andere Formen der Weitergabe von Anmeldeinformationen.

### KONF.4.2

**DNS-Anbindung** (SOLLTE, Stufe normal-SdT)

> Konfiguration für IT-Systeme SOLLTE die vom System verwendeten DNS-Server autorisieren.

**`dns-server`** — Das System nutzt nur autorisierte DNS-Server

- Abdeckung: teilweise · Grundlage: Wortlaut
- Begründung: Die Anforderung verlangt, die verwendeten DNS-Server zu autorisieren. Geprüft werden die eingetragenen Resolver gegen die Soll-Liste der Institution.
- Nicht erfasst: Anwendungen mit eigenem Resolver (z. B. Browser mit DNS over HTTPS), Upstream-Server eines lokalen Resolvers und ob die Soll-Liste selbst freigegeben wurde.
- Soll-Werte der Institution: `erlaubte_dns_server`

### KONF.4.2.1

**DNS-Verschlüsselung** (SOLLTE, Stufe normal-SdT)

> Konfiguration für IT-Systeme SOLLTE DNS-Verbindungen durch {einen anerkannten kryptographischen Algorithmus} verschlüsseln.

**`dns-verschluesselung`** — DNS-Anfragen werden verschlüsselt übertragen

- Abdeckung: teilweise · Grundlage: Wortlaut
- Begründung: Die Anforderung verlangt, DNS-Verbindungen zu verschlüsseln; der Hinweis nennt DNS over TLS und DNS over HTTPS. Geprüft wird der Systemresolver. Ohne DNS-Nutzung ist die Anforderung laut Hinweis entbehrlich.
- Nicht erfasst: Anwendungen mit eigenem Resolver, das verwendete Kryptoverfahren und ob der Upstream-Server das Zertifikat der Gegenstelle prüft.

### KONF.4.3

**Authentifizierung von Fernwartungsfunktionen** (SOLLTE, Stufe normal-SdT)

> Konfiguration für IT-Systeme SOLLTE Fernwartungsfunktionen im Einklang mit den zugehörigen Anforderungen zum Identitäts- und Berechtigungsmanagement authentifizieren.

**`ssh-leere-passwoerter`** — SSH lehnt Konten mit leerem Passwort ab

- Abdeckung: teilweise · Grundlage: Wortlaut
- Begründung: SSH ist laut Umsetzungshinweis eine Fernwartungsfunktion. Eine Anmeldung mit leerem Passwort wäre ein Zugang ohne Authentifizierung.
- Nicht erfasst: Andere Fernwartungswege (RDP, VNC, Herstellerlösungen, Web-Konsolen) und die Güte der Authentifizierungsmittel.

**`ssh-nur-schluessel`** — SSH-Anmeldung nur mit Schlüssel, nicht mit Passwort

- Abdeckung: teilweise · Grundlage: Auslegung
- Begründung: Der Hinweis verlangt Authentifizierung nach der Praktik Berechtigung, „insbesondere die Verwendung aktueller kryptographischer Verfahren“. Schlüsselbasierte Anmeldung ist ein kryptographisches Authentifizierungsmittel und nimmt erratbare Passwörter von der Fernwartungsschnittstelle.
- Nicht erfasst: Ob Schlüssel geschützt aufbewahrt werden, ob ein zweiter Faktor verlangt ist (BER.5.8, BER.5.9) und PAM-Module, die zusätzlich abfragen.

### KONF.4.4

**Einschränkung von Fernwartungsfunktionen** (SOLLTE, Stufe normal-SdT)

> Konfiguration für IT-Systeme SOLLTE Fernwartungsfunktionen im Einklang mit den zugehörigen Anforderungen zum Identitäts- und Berechtigungsmanagement einschränken.

**`ssh-root-login`** — Kein direkter Root-Login über SSH

- Abdeckung: teilweise · Grundlage: Auslegung
- Begründung: Die Anforderung verlangt, Fernwartungsfunktionen einzuschränken. Der direkte Zugang des Superusers ist die weitreichendste Fernwartungsfunktion eines Linux-Systems.
- Nicht erfasst: Andere Fernwartungswege; ob nach der Anmeldung Rechte personenbezogen erweitert werden.

**`ssh-weiterleitungen`** — SSH-Server schränkt X11- und Port-Weiterleitung ein

- Abdeckung: teilweise · Grundlage: Auslegung
- Begründung: Der Hinweis nennt als Beispiele Eingriffe über die Fernwartung wie Zwischenablage und das Einbinden von Geräten und Laufwerken. Bei SSH sind X11- und TCP-Weiterleitung die entsprechenden Zusatzfunktionen.
- Nicht erfasst: Ob einzelne Weiterleitungen betrieblich benötigt und über Match-Blöcke gezielt erlaubt sind.

### KONF.4.5

**Zeitquellen** (SOLLTE, Stufe normal-SdT)

> Konfiguration für IT-Systeme SOLLTE Zeitquellen autorisieren.

**`zeitquellen`** — Das System nutzt nur autorisierte Zeitquellen

- Abdeckung: teilweise · Grundlage: Wortlaut
- Begründung: Die Anforderung verlangt, Zeitquellen zu autorisieren; der Hinweis empfiehlt festzulegen, welche NTP-Server genutzt werden. Geprüft wird die Konfiguration des Zeitdienstes gegen die Soll-Liste der Institution. Ohne aktiven Zeitdienst gibt es keine festgelegte Quelle.
- Nicht erfasst: Authentisierung der Zeitquellen (NTS, Schlüssel), Zeitabgleich durch den Hypervisor und ob die Soll-Liste selbst freigegeben wurde.
- Soll-Werte der Institution: `erlaubte_zeitquellen`

### KONF.5.1

**Authentifizierung am System** (SOLLTE, Stufe normal-SdT)

> Konfiguration für IT-Systeme SOLLTE den Zugriff auf das System im Einklang mit den zugehörigen Anforderungen zum Identitäts- und Berechtigungsmanagement authentifizieren.

**`ssh-leere-passwoerter`** — SSH lehnt Konten mit leerem Passwort ab

- Abdeckung: teilweise · Grundlage: Wortlaut
- Begründung: Der Hinweis nennt ausdrücklich den Zugriff über Fernwartungsprotokolle. Leere Passwörter heben die Authentifizierung auf.
- Nicht erfasst: Lokale Anmeldung, Bildschirmsperre und weitere Zugangswege.

**`konten-leeres-passwort`** — Kein Konto lässt sich ohne Passwort anmelden

- Abdeckung: teilweise · Grundlage: Wortlaut
- Begründung: Die Anforderung verlangt, den Zugriff auf das System zu authentifizieren. Ein Konto mit leerem Passwortfeld meldet sich ohne Authentifizierung an.
- Nicht erfasst: Anmeldung über Verzeichnisdienste, Bildschirmsperre, Biometrie und die Güte vorhandener Passwörter.

### KONF.6.1

**Minimal erforderliche Berechtigungen für Anwendungen** (SOLLTE, Stufe normal-SdT)

> Konfiguration für IT-Systeme SOLLTE erforderliche Berechtigungen für Anwendungen einschränken.

**`anwendungsisolierung`** — Ein verbindlicher Zugriffsschutz (SELinux oder AppArmor) schränkt Anwendungen ein

- Abdeckung: teilweise · Grundlage: Auslegung
- Begründung: Die Anforderung verlangt, die Berechtigungen von Anwendungen einzuschränken; der Hinweis nennt Berechtigungsprofile und Sandboxing. SELinux und AppArmor setzen solche Profile durch. Geprüft wird, ob eines davon im erzwingenden Modus läuft.
- Nicht erfasst: Welche Anwendungen ein Profil haben und wie eng es gefasst ist; klassische Dateirechte und systemd-Sandboxing einzelner Dienste.

**`docker-privilegierte-container`** — Kein Container läuft mit Rechten, die die Isolierung aufheben

- Abdeckung: teilweise · Grundlage: Auslegung
- Begründung: Die Anforderung verlangt, Berechtigungen von Anwendungen einzuschränken. Ein Container mit „--privileged“, eingebundenem Docker-Socket, PID-Namensraum des Hosts oder weitreichenden Capabilities hat faktisch die Rechte des Hostsystems.
- Nicht erfasst: Andere Container-Laufzeiten (Podman, containerd direkt, Kubernetes), eingebundene Host-Pfade im Einzelnen und Container, die als root ohne User-Namespaces laufen.

### KONF.6.1.2

**Isolierung von Anwendungen** (KANN, Stufe erhöht)

> Konfiguration für IT-Systeme KANN die Isolierung von {bestimmten Anwendungen} aktivieren.

**`anwendungsisolierung`** — Ein verbindlicher Zugriffsschutz (SELinux oder AppArmor) schränkt Anwendungen ein

- Abdeckung: teilweise · Grundlage: Wortlaut
- Begründung: Die Anforderung (KANN, erhöhtes Niveau) nennt die Isolierung bestimmter Anwendungen; der Hinweis führt SELinux- und AppArmor-Profile als Mittel an.
- Nicht erfasst: Ob die von der Institution bestimmten Anwendungen tatsächlich isoliert laufen.

### KONF.6.4

**Privilegierte Systemfunktionen** (SOLLTE, Stufe normal-SdT)

> Konfiguration für IT-Systeme SOLLTE privilegierte Funktionen einschränken.

**`konten-uid0`** — Nur root hat die Benutzerkennung 0

- Abdeckung: teilweise · Grundlage: Auslegung
- Begründung: Die Anforderung verlangt, privilegierte Funktionen einzuschränken. Jedes weitere Konto mit UID 0 hat uneingeschränkt alle privilegierten Funktionen und umgeht sudo und dessen Protokollierung.
- Nicht erfasst: Privilegien über sudo, Capabilities, Gruppen wie docker oder setuid-Programme.

**`sudo-ohne-passwort`** — sudo verlangt für uneingeschränkte Rechte eine Authentifizierung

- Abdeckung: teilweise · Grundlage: Auslegung
- Begründung: Die Anforderung verlangt, privilegierte Funktionen einzuschränken. Mit „NOPASSWD: ALL“ erhält jeder Prozess des Kontos ohne erneute Authentifizierung alle Rechte; Schadcode im Benutzerkontext ist damit sofort Systemverwalter.
- Nicht erfasst: Gezielte NOPASSWD-Freigaben einzelner Kommandos (können ebenfalls zur Rechteausweitung taugen), Regeln aus Verzeichnisdiensten oder weiteren includedir-Ordnern, polkit-Regeln und andere Wege zu Root-Rechten.

**`docker-api`** — Die Docker-Verwaltungsschnittstelle ist nicht ungeschützt über das Netz erreichbar

- Abdeckung: teilweise · Grundlage: Auslegung
- Begründung: Die Anforderung verlangt, privilegierte Funktionen einzuschränken. Die Docker-API gewährt Root-Rechte auf dem Host; ohne TLS-Client-Zertifikate über TCP erreichbar, steht sie jedem im Netz offen.
- Nicht erfasst: Mitglieder der Gruppe „docker“ (haben ebenfalls Root-gleiche Rechte, siehe Belege) und Freigaben über Reverse-Proxys.

### KONF.7.1

**Echtzeitscanner** (SOLLTE, Stufe normal-SdT)

> Konfiguration für IT-Systeme SOLLTE eine automatische Prüfung auf Schadcode bei Installation oder Öffnung von Dateien aktivieren.

**`schadcode-echtzeit`** — Dateien werden beim Öffnen automatisch auf Schadcode geprüft

- Abdeckung: teilweise · Grundlage: Wortlaut · Indiz (Suche nach bekannten Produkten)
- Begründung: Die Anforderung verlangt eine automatische Prüfung auf Schadcode bei Installation oder Öffnung von Dateien; der Hinweis zählt EDR- und XDR-Lösungen dazu. Geprüft wird, ob ein bekannter Agent mit Echtzeitprüfung läuft.
- Nicht erfasst: Nicht gelistete Produkte, die Aktualität und Konfiguration des Agenten und Prüfungen, die auf einem zentralen System stattfinden (laut Hinweis für Netzlaufwerke zulässig).

### KONF.7.2

**Regelmäßige Scans** (SOLLTE, Stufe normal-SdT)

> Konfiguration für IT-Systeme SOLLTE einen regelmäßigen Scan von Dateien auf dem System nach potenziellem Schadcode aktivieren.

**`schadcode-scan`** — Das Dateisystem wird regelmäßig auf Schadcode durchsucht

- Abdeckung: teilweise · Grundlage: Wortlaut · Indiz (Suche nach bekannten Produkten)
- Begründung: Die Anforderung verlangt, einen regelmäßigen Scan der Dateien auf dem System zu aktivieren. Geprüft wird, ob ein geplanter Scan (Timer oder cron mit ClamAV, maldet, rkhunter, chkrootkit) oder ein EDR-Agent eingerichtet ist.
- Nicht erfasst: Nicht gelistete Produkte, den Umfang des Scans und ob Funde jemanden erreichen (KONF.7.5).

### KONF.7.3

**Host-basierte Angriffserkennung** (KANN, Stufe erhöht)

> Konfiguration für IT-Systeme KANN Host-basierte Angriffserkennung aktivieren.

**`host-angriffserkennung`** — Hostbasierte Angriffserkennung oder Integritätsprüfung ist aktiv

- Abdeckung: teilweise · Grundlage: Wortlaut · Indiz (Suche nach bekannten Produkten)
- Begründung: Die Anforderung (KANN, erhöhtes Niveau) nennt hostbasierte Angriffserkennung; der Hinweis zählt dazu die Überwachung der Integrität von Dateisystemen und kritischen Konfigurationsdateien. Geprüft wird, ob ein bekanntes Werkzeug dafür läuft.
- Nicht erfasst: Nicht gelistete Produkte, die überwachten Pfade und ob Abweichungen jemanden erreichen.

### KONF.7.6

**Automatische Updates** (SOLLTE, Stufe normal-SdT)

> Konfiguration für IT-Systeme SOLLTE Automatische Updates der Mechanismen zur Schadcodeerkennung aktivieren.

**`schadcode-signaturen`** — Die Erkennungsmuster des Virenscanners werden automatisch aktualisiert

- Abdeckung: teilweise · Grundlage: Wortlaut
- Begründung: Die Anforderung verlangt automatische Updates der Mechanismen zur Schadcodeerkennung. Für ClamAV übernimmt das der Dienst freshclam. Geprüft wird, ob er läuft.
- Nicht erfasst: Andere Produkte (aktualisieren sich meist über ihren Agenten) und ob die Aktualisierung gelingt.

### KONF.7.14

**Code-Signierung im Betriebssystemkern** (SOLLTE, Stufe normal-SdT)

> Konfiguration für IT-Systeme SOLLTE die Signaturprüfung für nachladbaren Code im Kernelmodus aktivieren.

**`kernel-modulsignatur`** — Der Kernel lädt nur signierte Module

- Abdeckung: voll · Grundlage: Wortlaut
- Begründung: Die Anforderung verlangt, die Signaturprüfung für nachladbaren Code im Kernelmodus zu aktivieren; der Hinweis nennt als Umsetzung die erzwungene Signaturprüfung von Kernelmodulen unter Linux. Geprüft wird, ob der Kernel unsignierte Module abweist.
- Nicht erfasst: Der Anforderungssatz verlangt das Einschalten der Prüfung; das wird vollständig gemessen. Nicht bewertet wird, welche Signaturschlüssel der Kernel als vertrauenswürdig führt (laut Hinweis maßgeblich für die Schutzwirkung); der Beleg listet sie auf. eBPF-Programme sind keine Kernelmodule und werden nicht signaturgeprüft; der Beleg nennt, ob unprivilegierte Prozesse sie laden dürfen.

### KONF.7.15

**Lokale Firewall** (SOLLTE, Stufe normal-SdT)

> Konfiguration für IT-Systeme SOLLTE ein- und ausgehende Netzverbindungen einschränken.

**`firewall-eingehend`** — Lokale Firewall sperrt eingehende Verbindungen standardmäßig

- Abdeckung: teilweise · Grundlage: Wortlaut
- Begründung: Die Anforderung verlangt, ein- und ausgehende Netzverbindungen einzuschränken; der Hinweis nennt den Allowlist-Ansatz. Geprüft wird die Grundhaltung für eingehende Verbindungen: alles gesperrt, was nicht ausdrücklich erlaubt ist.
- Nicht erfasst: Ob die freigegebenen Verbindungen tatsächlich nur die betrieblich notwendigen sind (Allowlist-Ansatz laut Hinweis), sowie Filter auf vorgelagerten Netzkomponenten.

**`firewall-ausgehend`** — Lokale Firewall schränkt ausgehende Verbindungen ein

- Abdeckung: teilweise · Grundlage: Wortlaut
- Begründung: Die Anforderung nennt ausdrücklich auch ausgehende Verbindungen. Geprüft wird, ob ausgehend standardmäßig gesperrt und nur Benötigtes erlaubt ist.
- Nicht erfasst: Ob die freigegebenen Verbindungen tatsächlich nur die betrieblich notwendigen sind (Allowlist-Ansatz laut Hinweis), sowie Filter auf vorgelagerten Netzkomponenten.

### KONF.7.16

**Anti-Exploit** (SOLLTE, Stufe normal-SdT)

> Konfiguration für IT-Systeme SOLLTE Systemfunktionen zum Schutz des Systems vor der Ausnutzung bekannter Sicherheitslücken aktivieren.

**`kernel-haertung`** — Schutzfunktionen des Kernels gegen Ausnutzung sind eingeschaltet

- Abdeckung: teilweise · Grundlage: Auslegung
- Begründung: Die Anforderung verlangt, Systemfunktionen zum Schutz vor der Ausnutzung bekannter Lücken zu aktivieren, und nennt Beispiele anderer Betriebssysteme. Unter Linux entsprechen dem die geprüften sysctl-Schalter, die gängige Angriffstechniken erschweren.
- Nicht erfasst: Weitere Schutzfunktionen (Lockdown, seccomp, SELinux/AppArmor) und ob laufende Programme mit Schutzmechanismen gebaut wurden. Die Auswahl der Schalter ist eine Auslegung dieses Projekts.

### KONF.7.16.1

**Anti-Exploit für den Arbeitsspeicher** (SOLLTE, Stufe normal-SdT)

> Konfiguration für IT-Systeme SOLLTE den Schutz des Arbeitsspeichers vor der Ausnutzung bekannter Sicherheitslücken aktivieren.

**`kernel-aslr`** — Adressraum-Randomisierung und Ausführungsschutz sind aktiv

- Abdeckung: teilweise · Grundlage: Wortlaut
- Begründung: Der Hinweis nennt Address Space Layout Randomization (ASLR) und Data Execution Prevention (DEP) als softwarebasierten Schutz des Arbeitsspeichers. Geprüft werden die volle Randomisierung und auf x86 das NX-Merkmal des Prozessors.
- Nicht erfasst: Ob einzelne Programme ohne PIE oder Stack-Schutz gebaut wurden, sowie hardwarebasierte Schutzfunktionen (TEE).

**`kernel-cpu-schwachstellen`** — Bekannte Prozessor-Schwachstellen sind abgemildert

- Abdeckung: teilweise · Grundlage: Wortlaut
- Begründung: Der Hinweis nennt Seitenkanalangriffe wie Spectre und Meltdown. Der Kernel meldet je Schwachstelle, ob eine Abmilderung wirkt. Geprüft wird, dass keine als „Vulnerable“ gemeldet wird.
- Nicht erfasst: Fehlende Microcode-Updates, die der Kernel nicht erkennt, und Schwachstellen ohne Eintrag unter /sys/devices/system/cpu/vulnerabilities.

### KONF.8.1

**Automatische Überprüfung** (SOLLTE, Stufe normal-SdT)

> Konfiguration für IT-Systeme SOLLTE das Vorliegen von Sicherheitsupdates überwachen.

**`updates-automatische-suche`** — Das System sucht selbsttätig nach Sicherheitsupdates

- Abdeckung: teilweise · Grundlage: Wortlaut
- Begründung: Der Hinweis beschreibt die Überwachung als selbsttätige, regelmäßige Suche nach Aktualisierungen. Geprüft wird der dafür zuständige Mechanismus der Paketverwaltung.
- Nicht erfasst: Software außerhalb der Paketverwaltung (Container-Images, manuell installierte Programme, Firmware) und ob jemand benachrichtigt wird.

### KONF.8.1.1

**Automatische Sicherheitsupdates** (SOLLTE, Stufe normal-SdT)

> Konfiguration für IT-Systeme SOLLTE Sicherheitsupdates automatisch installieren.

**`updates-automatische-installation`** — Sicherheitsupdates werden automatisch installiert

- Abdeckung: teilweise · Grundlage: Wortlaut
- Begründung: Die Anforderung verlangt die automatische Installation von Sicherheitsupdates des IT-Systems. Geprüft wird, ob die Paketverwaltung dafür eingerichtet ist.
- Nicht erfasst: Ob die Installation tatsächlich durchläuft (siehe Prüfung „updates-ausstehend“), Software außerhalb der Paketverwaltung und Firmware.

### NOT.4.4

**Automatische Datensicherung** (SOLLTE, Stufe normal-SdT)

> Notfallplanung für Daten SOLLTE die Datensicherung durch {einen automatisierten Mechanismus} ausführen.

**`datensicherung-automatisch`** — Eine automatische Datensicherung ist eingerichtet

- Abdeckung: teilweise · Grundlage: Auslegung · Indiz (Suche nach bekannten Produkten)
- Begründung: Die Anforderung verlangt, die Datensicherung durch einen automatisierten Mechanismus auszuführen; der Hinweis nennt Skripte, Backup-Software oder systemeigene Dienste. Geprüft wird, ob auf dem Host ein geplanter Sicherungslauf oder ein Backup-Agent erkennbar ist.
- Nicht erfasst: Sicherungen, die von außen gezogen werden (Backup-Server, Hypervisor-Snapshots, Speichersystem), sowie Erfolg, Umfang, Verschlüsselung und Wiederherstellbarkeit der Sicherung. Deshalb führt ein Negativbefund nur zu „nicht feststellbar“.
