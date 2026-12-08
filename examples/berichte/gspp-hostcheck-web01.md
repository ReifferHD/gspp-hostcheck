# Grundschutz++-Prüfbericht: web01

- **System:** Host web01 · Debian GNU/Linux 12
- **Prüfzeitraum:** 2026-12-08T20:57:51+00:00 bis 2026-12-08T20:57:51+00:00
- **Werkzeug:** gspp-hostcheck 0.1.0
- **Katalog:** Anwenderkatalog Grundschutz++ des BSI, Stand 2026-11-19, Commit dc44ea4fb581 der Stand-der-Technik-Bibliothek (CC BY-SA 4.0)
- **Konfiguration:** `examples/demo-server.ini`
- **Hinweis:** Geprüft wurde das Dateisystem unter examples/demo-server ohne Kommandos; Laufzeitzustände fehlen.

> Dieser Bericht ist ein Hilfsmittel und weder Zertifikat noch Testat. Er zeigt, was sich auf dem geprüften System zum Prüfzeitpunkt messen ließ. Ob eine Anforderung des Grundschutz++ erfüllt ist, entscheidet die Institution im Rahmen ihres ISMS. Die Zuordnung von Prüfung zu Anforderung ist die Einschätzung dieses Projekts und nicht vom BSI geprüft.

## Zusammenfassung

- **Prüfungen:** 21 erfüllt · 12 nicht erfüllt · 12 nicht feststellbar · 3 nicht anwendbar · 1 mit dokumentierter Ausnahme
- **Anforderungen:** 12 mit gemessener Abweichung · 12 nicht feststellbar · 16 ohne gemessene Abweichung · 1 nicht anwendbar · 1 mit dokumentierter Ausnahme

## Ergebnis je Anforderung

| Anforderung | Titel | Verbindlichkeit | Ergebnis der Messung | Abdeckung | Prüfungen |
|---|---|---|---|---|---|
| BER.3.10 | Anmeldeversuchsgrenze am System | SOLLTE | (✘) Abweichung gemessen | teilweise | `anmeldeversuche-begrenzt`, `anmeldeversuche-lokal` |
| BER.3.12 | Systemsperre bei Inaktivität | SOLLTE | (✔) keine Abweichung gemessen | teilweise | `sitzung-inaktivitaet` |
| BER.3.16 | Keine Gruppenkonten | SOLLTE | (✔) keine Abweichung gemessen | teilweise | `konten-gemeinsam-genutzt` |
| BER.6.2 | Blockieren von Passwort Recycling | SOLLTE | (✘) Abweichung gemessen | teilweise | `passwort-wiederverwendung` |
| BER.6.3 | Trivialpasswörter | SOLLTE | (✔) keine Abweichung gemessen | teilweise | `passwort-trivial` |
| BER.6.5 | Anlassbezogene Passwortwechsel | SOLLTE | (✘) Abweichung gemessen | teilweise | `passwort-wechselzwang` |
| BER.7.2 | Schlüssellänge | SOLLTE | ? nicht feststellbar | teilweise | `ssh-hostschluessel` |
| DET.3.2 | Protokollierung in IT-Systemen | SOLLTE | (✔) keine Abweichung gemessen | teilweise | `protokollierung-dauerhaft` |
| DET.3.2.1 | Authentifizierungen | SOLLTE | (✔) keine Abweichung gemessen | teilweise | `protokollierung-anmeldungen` |
| DET.3.2.2 | Ausgeführte Kommandozeilenbefehle | SOLLTE | (✘) Abweichung gemessen | teilweise | `protokollierung-befehle` |
| DET.3.2.4 | Systemfehler | SOLLTE | (✔) keine Abweichung gemessen | teilweise | `protokollierung-dauerhaft` |
| DET.3.6 | Speicherkapazität | SOLLTE | ? nicht feststellbar | teilweise | `protokollierung-speicher` |
| DET.3.7 | Revisionssicherheit | SOLLTE | (✘) Abweichung gemessen | teilweise | `protokollierung-manipulationsschutz` |
| DET.4.2 | Automatische Angriffserkennung | SOLLTE | (✔) keine Abweichung gemessen | teilweise | `angriffserkennung` |
| DET.5.10 | Zeitnahes Patchmanagement | SOLLTE | ? nicht feststellbar | teilweise | `updates-ausstehend`, `updates-neustart` |
| KONF.2.2 | Kryptographische Verfahren in IT-Systemen | SOLLTE | ? nicht feststellbar | teilweise | `ssh-kryptoverfahren` |
| KONF.2.4 | Deaktivierung nicht benötigter Systemfunktionen | SOLLTE | ? nicht feststellbar | teilweise | `netzdienste` |
| KONF.2.9 | Abgesicherter und authentisierter Bootprozess | KANN | ? nicht feststellbar | teilweise | `secure-boot` |
| KONF.3.2 | Speicherverschlüsselung | SOLLTE | ? nicht feststellbar | teilweise | `speicher-verschluesselung` |
| KONF.3.7 | Einschränkung angeschlossener Peripherie | SOLLTE | ? nicht feststellbar | teilweise | `usb-einschraenkung` |
| KONF.3.8 | Einschränkung von Wechselmedien | SOLLTE | (✔) keine Abweichung gemessen | teilweise | `wechselmedien-automount` |
| KONF.4.1.1 | Weiterleitung von Anmeldeinformationen | SOLLTE | (✘) Abweichung gemessen | teilweise | `ssh-agent-weiterleitung` |
| KONF.4.2 | DNS-Anbindung | SOLLTE | (✔) keine Abweichung gemessen | teilweise | `dns-server` |
| KONF.4.2.1 | DNS-Verschlüsselung | SOLLTE | (✘) Abweichung gemessen | teilweise | `dns-verschluesselung` |
| KONF.4.3 | Authentifizierung von Fernwartungsfunktionen | SOLLTE | (✔) keine Abweichung gemessen | teilweise | `ssh-leere-passwoerter`, `ssh-nur-schluessel` |
| KONF.4.4 | Einschränkung von Fernwartungsfunktionen | SOLLTE | (✘) Abweichung gemessen | teilweise | `ssh-root-login`, `ssh-weiterleitungen` |
| KONF.4.5 | Zeitquellen | SOLLTE | (✔) keine Abweichung gemessen | teilweise | `zeitquellen` |
| KONF.5.1 | Authentifizierung am System | SOLLTE | (✔) keine Abweichung gemessen | teilweise | `ssh-leere-passwoerter`, `konten-leeres-passwort` |
| KONF.6.1 | Minimal erforderliche Berechtigungen für Anwendungen | SOLLTE | ? nicht feststellbar | teilweise | `anwendungsisolierung`, `docker-privilegierte-container` |
| KONF.6.1.2 | Isolierung von Anwendungen | KANN | ? nicht feststellbar | teilweise | `anwendungsisolierung` |
| KONF.6.4 | Privilegierte Systemfunktionen | SOLLTE | (✘) Abweichung gemessen | teilweise | `konten-uid0`, `sudo-ohne-passwort`, `docker-api` |
| KONF.7.1 | Echtzeitscanner | SOLLTE | (✘) Abweichung gemessen (Ausnahme dokumentiert) | teilweise | `schadcode-echtzeit` |
| KONF.7.2 | Regelmäßige Scans | SOLLTE | (✘) Abweichung gemessen | teilweise | `schadcode-scan` |
| KONF.7.3 | Host-basierte Angriffserkennung | KANN | (✘) Abweichung gemessen | teilweise | `host-angriffserkennung` |
| KONF.7.6 | Automatische Updates | SOLLTE | – nicht anwendbar | teilweise | `schadcode-signaturen` |
| KONF.7.14 | Code-Signierung im Betriebssystemkern | SOLLTE | ? nicht feststellbar | teilweise | `kernel-modulsignatur` |
| KONF.7.15 | Lokale Firewall | SOLLTE | (✘) Abweichung gemessen | teilweise | `firewall-eingehend`, `firewall-ausgehend` |
| KONF.7.16 | Anti-Exploit | SOLLTE | (✔) keine Abweichung gemessen | teilweise | `kernel-haertung` |
| KONF.7.16.1 | Anti-Exploit für den Arbeitsspeicher | SOLLTE | ? nicht feststellbar | teilweise | `kernel-aslr`, `kernel-cpu-schwachstellen` |
| KONF.8.1 | Automatische Überprüfung | SOLLTE | (✔) keine Abweichung gemessen | teilweise | `updates-automatische-suche` |
| KONF.8.1.1 | Automatische Sicherheitsupdates | SOLLTE | (✔) keine Abweichung gemessen | teilweise | `updates-automatische-installation` |
| NOT.4.4 | Automatische Datensicherung | SOLLTE | (✔) keine Abweichung gemessen | teilweise | `datensicherung-automatisch` |

Je Anforderung steht, ob im gemessenen Teil eine Abweichung vorlag. „Erfüllt“ oder „nicht erfüllt“ heißt es nur, wo die Messung den Anforderungssatz vollständig entscheidet. Was eine Messung nicht sieht, steht bei der Prüfung unter „Nicht erfasst“.

## Ergebnis je Prüfung

### ✘ Fehlgeschlagene Anmeldungen mit Passwort sperren das Konto vorübergehend

- **Prüfung:** `anmeldeversuche-lokal`
- **Ergebnis:** nicht erfüllt
- **Befund:** Anmeldungen mit Passwort (Konsole, su, sudo) werden nach Fehlversuchen nicht gesperrt.
- **Belege:**
  - `PAM ausgewertet: /etc/pam.d/common-auth, /etc/pam.d/sshd, /etc/pam.d/login`
- **Abhilfe:** pam_faillock aktivieren (RHEL: „authselect enable-feature with-faillock“; Debian/Ubuntu: pam_faillock in common-auth und common-account eintragen). Dabei eine zweite Sitzung offen halten; ein Fehler in PAM sperrt alle aus. Ist das System vor fremdem Zugang zur Konsole geschützt, kann die Abweichung als Ausnahme begründet werden.
- **BER.3.10 Anmeldeversuchsgrenze am System** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Berechtigung für IT-Systeme SOLLTE weitere Anmeldeversuche nach Erreichen von {einem maximalen Schwellwert an} fehlgeschlagenen Versuchen vorübergehend blockieren.“
  - Abdeckung: teilweise; Grundlage: Wortlaut/Hinweis des BSI
  - Begründung: Der Hinweis bezieht die Anforderung ausdrücklich auch auf die lokale Anmeldung. Ein Dienst, der Absender-Adressen sperrt, greift dort nicht. Geprüft wird, ob PAM das Konto nach Fehlversuchen vorübergehend sperrt (pam_faillock); das gilt für Konsole, su, sudo und Passwort-Anmeldungen über PAM-Dienste.
  - Nicht erfasst: Den konkreten Schwellwert der Institution, Bildschirmsperren grafischer Oberflächen mit eigener Zählung und Anmeldungen, die PAM umgehen.

### ✘ DNS-Anfragen werden verschlüsselt übertragen

- **Prüfung:** `dns-verschluesselung`
- **Ergebnis:** nicht erfüllt
- **Befund:** Der Systemresolver sendet DNS-Anfragen unverschlüsselt an die eingetragenen Server.
- **Belege:**
  - `/etc/resolv.conf: 192.0.2.53, 192.0.2.54`
- **Abhilfe:** Einen Resolver mit DNS over TLS einrichten, z. B. systemd-resolved mit „DNSOverTLS=yes“ oder unbound mit „forward-tls-upstream: yes“.
- **KONF.4.2.1 DNS-Verschlüsselung** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Konfiguration für IT-Systeme SOLLTE DNS-Verbindungen durch {einen anerkannten kryptographischen Algorithmus} verschlüsseln.“
  - Abdeckung: teilweise; Grundlage: Wortlaut/Hinweis des BSI
  - Begründung: Die Anforderung verlangt, DNS-Verbindungen zu verschlüsseln; der Hinweis nennt DNS over TLS und DNS over HTTPS. Geprüft wird der Systemresolver. Ohne DNS-Nutzung ist die Anforderung laut Hinweis entbehrlich.
  - Nicht erfasst: Anwendungen mit eigenem Resolver, das verwendete Kryptoverfahren und ob der Upstream-Server das Zertifikat der Gegenstelle prüft.

### ✘ Lokale Firewall schränkt ausgehende Verbindungen ein

- **Prüfung:** `firewall-ausgehend`
- **Ergebnis:** nicht erfüllt
- **Befund:** Ausgehende Verbindungen sind nicht standardmäßig gesperrt.
- **Belege:**
  - `ufw: ENABLED=yes, eingehend DROP, ausgehend ACCEPT, IPV6=yes`
  - `Die geladenen Regeln wurden nicht gelesen; das Ergebnis beruht auf der dauerhaften Konfiguration.`
- **Abhilfe:** Ausgehend standardmäßig sperren und benötigte Ziele freigeben (DNS, Zeitquelle, Paketquellen, Protokollserver), z. B. „ufw default deny outgoing“ mit passenden „ufw allow out“-Regeln. Erst testen, dann dauerhaft setzen.
- **KONF.7.15 Lokale Firewall** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Konfiguration für IT-Systeme SOLLTE ein- und ausgehende Netzverbindungen einschränken.“
  - Abdeckung: teilweise; Grundlage: Wortlaut/Hinweis des BSI
  - Begründung: Die Anforderung nennt ausdrücklich auch ausgehende Verbindungen. Geprüft wird, ob ausgehend standardmäßig gesperrt und nur Benötigtes erlaubt ist.
  - Nicht erfasst: Ob die freigegebenen Verbindungen tatsächlich nur die betrieblich notwendigen sind (Allowlist-Ansatz laut Hinweis), sowie Filter auf vorgelagerten Netzkomponenten.

### ✘ Hostbasierte Angriffserkennung oder Integritätsprüfung ist aktiv

- **Prüfung:** `host-angriffserkennung`
- **Ergebnis:** nicht erfüllt
- **Befund:** Keine bekannte hostbasierte Angriffserkennung oder Integritätsprüfung gefunden.
- **Art:** Suche nach bekannten Produkten oder Mustern; ein Negativbefund ist ein Indiz.
- **Belege:**
  - `Gesucht: aide, aidecheck, dailyaidecheck, falco, falco-bpf, falco-kmod, falco-modern-bpf, osqueryd, ossec, ossec-hids, samhain, tripwire, wazuh-agent, cron-Einträge für aide/tripwire/samhain sowie EDR-Agenten`
- **Abhilfe:** Zum Beispiel AIDE einrichten („aideinit“, täglicher Timer) oder einen Wazuh-Agenten installieren.
- **KONF.7.3 Host-basierte Angriffserkennung** (KANN, Stufe erhöht)
  - Anforderungssatz: „Konfiguration für IT-Systeme KANN Host-basierte Angriffserkennung aktivieren.“
  - Abdeckung: teilweise; Grundlage: Wortlaut/Hinweis des BSI
  - Begründung: Die Anforderung (KANN, erhöhtes Niveau) nennt hostbasierte Angriffserkennung; der Hinweis zählt dazu die Überwachung der Integrität von Dateisystemen und kritischen Konfigurationsdateien. Geprüft wird, ob ein bekanntes Werkzeug dafür läuft.
  - Nicht erfasst: Nicht gelistete Produkte, die überwachten Pfade und ob Abweichungen jemanden erreichen.

### ✘ Passwörter laufen nicht nach festem Intervall ab

- **Prüfung:** `passwort-wechselzwang`
- **Ergebnis:** nicht erfüllt
- **Befund:** Das System erzwingt einen periodischen Passwortwechsel (betroffene Konten: deploy (90 Tage)).
- **Belege:**
  - `/etc/login.defs PASS_MAX_DAYS = 99999`
  - `/etc/shadow: Konten mit Passwort und Höchstalter: deploy (90 Tage)`
- **Abhilfe:** In /etc/login.defs „PASS_MAX_DAYS 99999“ setzen und für bestehende Konten „chage -M 99999 NAME“ ausführen; Wechsel stattdessen bei Verdacht auf Kompromittierung anstoßen.
- **BER.6.5 Anlassbezogene Passwortwechsel** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Berechtigung SOLLTE einen Passwortwechsel ausschließlich anlassbezogen ausführen.“
  - Abdeckung: teilweise; Grundlage: Wortlaut/Hinweis des BSI
  - Begründung: Die Anforderung verlangt Passwortwechsel ausschließlich anlassbezogen; der Hinweis grenzt das ausdrücklich vom periodisch erzwungenen Wechsel ab. Geprüft wird, ob das System ein Höchstalter für Passwörter erzwingt.
  - Nicht erfasst: Ob bei einem Anlass tatsächlich gewechselt wird, sowie Richtlinien in Verzeichnisdiensten. Achtung: Andere Härtungskataloge (z. B. CIS) verlangen das Gegenteil.

### ✘ Früher verwendete Passwörter werden abgelehnt

- **Prüfung:** `passwort-wiederverwendung`
- **Ergebnis:** nicht erfüllt
- **Befund:** Es ist keine Passwort-Historie eingerichtet.
- **Belege:**
  - `Ausgewertet: /etc/pam.d/common-password`
- **Abhilfe:** pam_pwhistory in den Passwort-Stack aufnehmen, z. B. „password required pam_pwhistory.so remember=10 use_authtok“ vor pam_unix.
- **BER.6.2 Blockieren von Passwort Recycling** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Berechtigung für Nutzende SOLLTE die Wiederverwendung von Passwörtern blockieren.“
  - Abdeckung: teilweise; Grundlage: Wortlaut/Hinweis des BSI
  - Begründung: Der Hinweis beschreibt das Blockieren als technische Sperre, die ein neues Passwort mit einer Anzahl früherer Passwörter vergleicht. Geprüft wird die Passwort-Historie in PAM.
  - Nicht erfasst: Gleiche Passwörter auf mehreren Systemen (im Hinweis: identische lokale Administratorpasswörter) und die Wiederverwendung über verschiedene Dienste hinweg.

### ✘ Ausgeführte Kommandozeilenbefehle werden protokolliert

- **Prüfung:** `protokollierung-befehle`
- **Ergebnis:** nicht erfüllt
- **Befund:** Kein bekannter Mechanismus protokolliert ausgeführte Befehle (geprüft: auditd mit execve-Regel, pam_tty_audit, snoopy).
- **Art:** Suche nach bekannten Produkten oder Mustern; ein Negativbefund ist ein Indiz.
- **Belege:**
  - `auditd: nicht aktiv`
  - `keine Audit-Regeldateien unter /etc/audit vorhanden`
  - `sudo protokolliert nur darüber gestartete Befehle; das genügt für die Anforderung nicht.`
- **Abhilfe:** auditd installieren und eine Regel ergänzen, z. B. in /etc/audit/rules.d/exec.rules: „-a always,exit -F arch=b64 -S execve -k exec“ (und entsprechend für b32).
- **DET.3.2.2 Ausgeführte Kommandozeilenbefehle** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Detektion für IT-Systeme SOLLTE ausgeführte Kommandozeilenbefehle protokollieren.“
  - Abdeckung: teilweise; Grundlage: Wortlaut/Hinweis des BSI
  - Begründung: Die Anforderung verlangt, ausgeführte Kommandozeilenbefehle zu protokollieren. Geprüft werden die unter Linux üblichen Mechanismen: auditd mit execve-Regel, pam_tty_audit oder snoopy.
  - Nicht erfasst: Andere Lösungen (eBPF-Sensoren, EDR-Agenten, zentrale Sitzungsaufzeichnung) und ob die Protokolle ausgewertet werden. sudo allein erfasst nur darüber gestartete Befehle.

### ✘ Protokolle sind vor nachträglicher Veränderung auf dem System geschützt

- **Prüfung:** `protokollierung-manipulationsschutz`
- **Ergebnis:** nicht erfüllt
- **Befund:** Protokolle liegen nur lokal und unversiegelt vor; wer Root-Rechte hat, kann sie unbemerkt ändern (geprüft: rsyslog-Weiterleitung, gängige Versand-Agenten, journald-Versiegelung).
- **Art:** Suche nach bekannten Produkten oder Mustern; ein Negativbefund ist ein Indiz.
- **Abhilfe:** Protokolle an einen getrennten Server weiterleiten (rsyslog, systemd-journal-upload) oder mit „journalctl --setup-keys“ die Versiegelung einrichten und den Prüfschlüssel getrennt aufbewahren.
- **DET.3.7 Revisionssicherheit** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Detektion SOLLTE Änderungen am Audit Log revisionssicher dokumentieren.“
  - Abdeckung: teilweise; Grundlage: Auslegung des Projekts
  - Begründung: Der Hinweis nennt als Umsetzung getrennt aufbewahrte kryptografische Hashes oder einen Protokollierungsserver mit eingeschränkten Rechten. Geprüft wird, ob Protokolle das System verlassen (Weiterleitung) oder journald sie versiegelt (Forward Secure Sealing).
  - Nicht erfasst: Ob der Zielserver Änderungen revisionssicher dokumentiert, wer dort Zugriff hat und ob der Prüfschlüssel der Versiegelung getrennt aufbewahrt wird.

### ✘ Das Dateisystem wird regelmäßig auf Schadcode durchsucht

- **Prüfung:** `schadcode-scan`
- **Ergebnis:** nicht erfüllt
- **Befund:** Kein regelmäßiger Scan auf Schadcode gefunden.
- **Art:** Suche nach bekannten Produkten oder Mustern; ein Negativbefund ist ein Indiz.
- **Belege:**
  - `Gesucht: cron-Einträge und Timer für clamscan, clamdscan, maldet, rkhunter, chkrootkit; EDR-Agenten`
- **Abhilfe:** Einen geplanten Scan einrichten, z. B. täglich „clamscan -ri /home /srv“ per Timer, und Funde melden lassen.
- **KONF.7.2 Regelmäßige Scans** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Konfiguration für IT-Systeme SOLLTE einen regelmäßigen Scan von Dateien auf dem System nach potenziellem Schadcode aktivieren.“
  - Abdeckung: teilweise; Grundlage: Wortlaut/Hinweis des BSI
  - Begründung: Die Anforderung verlangt, einen regelmäßigen Scan der Dateien auf dem System zu aktivieren. Geprüft wird, ob ein geplanter Scan (Timer oder cron mit ClamAV, maldet, rkhunter, chkrootkit) oder ein EDR-Agent eingerichtet ist.
  - Nicht erfasst: Nicht gelistete Produkte, den Umfang des Scans und ob Funde jemanden erreichen (KONF.7.5).

### ✘ SSH-Server leitet keinen Authentisierungsagenten weiter

- **Prüfung:** `ssh-agent-weiterleitung`
- **Ergebnis:** nicht erfüllt
- **Befund:** Der SSH-Server erlaubt die Weiterleitung des Authentisierungsagenten.
- **Belege:**
  - `sshd allowagentforwarding = yes (Quelle: OpenSSH-Vorgabe (nicht gesetzt))`
- **Abhilfe:** „AllowAgentForwarding no“ setzen; für Sprungserver „ProxyJump“ statt Agent-Weiterleitung verwenden.
- **KONF.4.1.1 Weiterleitung von Anmeldeinformationen** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Konfiguration für IT-Systeme SOLLTE die Weiterleitung mehrfach verwendbarer Anmeldeinformationen deaktivieren.“
  - Abdeckung: teilweise; Grundlage: Wortlaut/Hinweis des BSI
  - Begründung: Der Umsetzungshinweis nennt wörtlich den Verzicht auf die Weiterleitung des SSH-Authentisierungsagenten.
  - Nicht erfasst: Client-Einstellungen der Nutzenden (ForwardAgent in ~/.ssh/config), Kerberos-Delegation und andere Formen der Weitergabe von Anmeldeinformationen.

### ✘ SSH-Server schränkt X11- und Port-Weiterleitung ein

- **Prüfung:** `ssh-weiterleitungen`
- **Ergebnis:** nicht erfüllt
- **Befund:** Uneingeschränkt aktiv: X11Forwarding, AllowTcpForwarding.
- **Belege:**
  - `sshd x11forwarding = yes (Quelle: Konfigurationsdateien)`
  - `sshd allowtcpforwarding = yes (Quelle: OpenSSH-Vorgabe (nicht gesetzt))`
- **Abhilfe:** „X11Forwarding no“ und „AllowTcpForwarding no“ (oder „local“) setzen; benötigte Ausnahmen gezielt in einem Match-Block erlauben.
- **KONF.4.4 Einschränkung von Fernwartungsfunktionen** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Konfiguration für IT-Systeme SOLLTE Fernwartungsfunktionen im Einklang mit den zugehörigen Anforderungen zum Identitäts- und Berechtigungsmanagement einschränken.“
  - Abdeckung: teilweise; Grundlage: Auslegung des Projekts
  - Begründung: Der Hinweis nennt als Beispiele Eingriffe über die Fernwartung wie Zwischenablage und das Einbinden von Geräten und Laufwerken. Bei SSH sind X11- und TCP-Weiterleitung die entsprechenden Zusatzfunktionen.
  - Nicht erfasst: Ob einzelne Weiterleitungen betrieblich benötigt und über Match-Blöcke gezielt erlaubt sind.

### ✘ sudo verlangt für uneingeschränkte Rechte eine Authentifizierung

- **Prüfung:** `sudo-ohne-passwort`
- **Ergebnis:** nicht erfüllt
- **Befund:** Uneingeschränkte sudo-Rechte ohne Passwort: /etc/sudoers.d/90-deploy: deploy
- **Belege:**
  - `/etc/sudoers.d/90-deploy: deploy ALL=(ALL) NOPASSWD: ALL`
- **Abhilfe:** „NOPASSWD:“ entfernen oder auf die tatsächlich benötigten Kommandos beschränken.
- **KONF.6.4 Privilegierte Systemfunktionen** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Konfiguration für IT-Systeme SOLLTE privilegierte Funktionen einschränken.“
  - Abdeckung: teilweise; Grundlage: Auslegung des Projekts
  - Begründung: Die Anforderung verlangt, privilegierte Funktionen einzuschränken. Mit „NOPASSWD: ALL“ erhält jeder Prozess des Kontos ohne erneute Authentifizierung alle Rechte; Schadcode im Benutzerkontext ist damit sofort Systemverwalter.
  - Nicht erfasst: Gezielte NOPASSWD-Freigaben einzelner Kommandos (können ebenfalls zur Rechteausweitung taugen), Regeln aus Verzeichnisdiensten oder weiteren includedir-Ordnern, polkit-Regeln und andere Wege zu Root-Rechten.

### ✘ Dateien werden beim Öffnen automatisch auf Schadcode geprüft

- **Prüfung:** `schadcode-echtzeit`
- **Ergebnis:** nicht erfüllt (Ausnahme dokumentiert)
- **Befund:** Kein bekannter Agent mit Echtzeitprüfung gefunden.
- **Dokumentierte Ausnahme:** Reiner Webserver ohne Datei-Uploads; Risiko am 12.11.2026 vom ISB akzeptiert (Beispiel)
- **Art:** Suche nach bekannten Produkten oder Mustern; ein Negativbefund ist ein Indiz.
- **Belege:**
  - `Gesucht: ElasticEndpoint, cbagentd, clamav-clamonacc, clamonacc, drweb-configd, ds_agent, eea, efs, elastic-endpoint, esets, falcon-sensor, kesl, mdatp, mfetpd, sav-protect, sentinelone, sophos-spl`
- **Abhilfe:** Einen Echtzeit-Scanner einrichten (z. B. ClamAV mit clamonacc oder eine EDR-Lösung). Läuft ein anderes Produkt, dieses als Ausnahme mit Begründung eintragen.
- **KONF.7.1 Echtzeitscanner** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Konfiguration für IT-Systeme SOLLTE eine automatische Prüfung auf Schadcode bei Installation oder Öffnung von Dateien aktivieren.“
  - Abdeckung: teilweise; Grundlage: Wortlaut/Hinweis des BSI
  - Begründung: Die Anforderung verlangt eine automatische Prüfung auf Schadcode bei Installation oder Öffnung von Dateien; der Hinweis zählt EDR- und XDR-Lösungen dazu. Geprüft wird, ob ein bekannter Agent mit Echtzeitprüfung läuft.
  - Nicht erfasst: Nicht gelistete Produkte, die Aktualität und Konfiguration des Agenten und Prüfungen, die auf einem zentralen System stattfinden (laut Hinweis für Netzlaufwerke zulässig).

### ? Ein verbindlicher Zugriffsschutz (SELinux oder AppArmor) schränkt Anwendungen ein

- **Prüfung:** `anwendungsisolierung`
- **Ergebnis:** nicht feststellbar
- **Befund:** Der Laufzeitzustand von SELinux und AppArmor ist im Abbild nicht sichtbar.
- **KONF.6.1 Minimal erforderliche Berechtigungen für Anwendungen** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Konfiguration für IT-Systeme SOLLTE erforderliche Berechtigungen für Anwendungen einschränken.“
  - Abdeckung: teilweise; Grundlage: Auslegung des Projekts
  - Begründung: Die Anforderung verlangt, die Berechtigungen von Anwendungen einzuschränken; der Hinweis nennt Berechtigungsprofile und Sandboxing. SELinux und AppArmor setzen solche Profile durch. Geprüft wird, ob eines davon im erzwingenden Modus läuft.
  - Nicht erfasst: Welche Anwendungen ein Profil haben und wie eng es gefasst ist; klassische Dateirechte und systemd-Sandboxing einzelner Dienste.
- **KONF.6.1.2 Isolierung von Anwendungen** (KANN, Stufe erhöht)
  - Anforderungssatz: „Konfiguration für IT-Systeme KANN die Isolierung von {bestimmten Anwendungen} aktivieren.“
  - Abdeckung: teilweise; Grundlage: Wortlaut/Hinweis des BSI
  - Begründung: Die Anforderung (KANN, erhöhtes Niveau) nennt die Isolierung bestimmter Anwendungen; der Hinweis führt SELinux- und AppArmor-Profile als Mittel an.
  - Nicht erfasst: Ob die von der Institution bestimmten Anwendungen tatsächlich isoliert laufen.

### ? Bekannte Prozessor-Schwachstellen sind abgemildert

- **Prüfung:** `kernel-cpu-schwachstellen`
- **Ergebnis:** nicht feststellbar
- **Befund:** Der Kernel stellt keine Angaben unter /sys/devices/system/cpu/vulnerabilities bereit.
- **KONF.7.16.1 Anti-Exploit für den Arbeitsspeicher** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Konfiguration für IT-Systeme SOLLTE den Schutz des Arbeitsspeichers vor der Ausnutzung bekannter Sicherheitslücken aktivieren.“
  - Abdeckung: teilweise; Grundlage: Wortlaut/Hinweis des BSI
  - Begründung: Der Hinweis nennt Seitenkanalangriffe wie Spectre und Meltdown. Der Kernel meldet je Schwachstelle, ob eine Abmilderung wirkt. Geprüft wird, dass keine als „Vulnerable“ gemeldet wird.
  - Nicht erfasst: Fehlende Microcode-Updates, die der Kernel nicht erkennt, und Schwachstellen ohne Eintrag unter /sys/devices/system/cpu/vulnerabilities.

### ? Der Kernel lädt nur signierte Module

- **Prüfung:** `kernel-modulsignatur`
- **Ergebnis:** nicht feststellbar
- **Befund:** Der Kernel stellt keine Angaben zur Modulsignatur bereit.
- **KONF.7.14 Code-Signierung im Betriebssystemkern** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Konfiguration für IT-Systeme SOLLTE die Signaturprüfung für nachladbaren Code im Kernelmodus aktivieren.“
  - Abdeckung: voll; Grundlage: Wortlaut/Hinweis des BSI
  - Begründung: Die Anforderung verlangt, die Signaturprüfung für nachladbaren Code im Kernelmodus zu aktivieren; der Hinweis nennt als Umsetzung die erzwungene Signaturprüfung von Kernelmodulen unter Linux. Geprüft wird, ob der Kernel unsignierte Module abweist.
  - Nicht erfasst: Der Anforderungssatz verlangt das Einschalten der Prüfung; das wird vollständig gemessen. Nicht bewertet wird, welche Signaturschlüssel der Kernel als vertrauenswürdig führt (laut Hinweis maßgeblich für die Schutzwirkung); der Beleg listet sie auf. eBPF-Programme sind keine Kernelmodule und werden nicht signaturgeprüft; der Beleg nennt, ob unprivilegierte Prozesse sie laden dürfen.

### ? Auf dem Netz lauschen nur benötigte Dienste und keine Altprotokolle

- **Prüfung:** `netzdienste`
- **Ergebnis:** nicht feststellbar
- **Befund:** Offene Ports lassen sich nur am laufenden System ermitteln (/proc/net fehlt).
- **KONF.2.4 Deaktivierung nicht benötigter Systemfunktionen** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Konfiguration für IT-Systeme SOLLTE nicht benötigte Systemfunktionen deaktivieren.“
  - Abdeckung: teilweise; Grundlage: Wortlaut/Hinweis des BSI
  - Begründung: Die Anforderung verlangt, nicht benötigte Systemfunktionen zu deaktivieren; der Hinweis nennt nicht verwendete Netzprotokolle und nicht benötigte Dienste. Geprüft werden die Ports, auf denen das System Verbindungen von außen annimmt: gegen die Soll-Liste der Institution und gegen eine Liste von Klartext-Altprotokollen.
  - Nicht erfasst: Systemfunktionen ohne Netzanschluss (Bluetooth, Kernel-Module, Firmware-Funktionen), Dienste hinter einer Firewall-Freigabe und ob ein erlaubter Dienst sicher konfiguriert ist.

### ? Der Speicher für Protokolle ist begrenzt und nicht erschöpft

- **Prüfung:** `protokollierung-speicher`
- **Ergebnis:** nicht feststellbar
- **Befund:** Rotation ist eingerichtet; der freie Speicher ließ sich nicht messen.
- **Belege:**
  - `journald: Storage = auto, /var/log/journal vorhanden → dauerhaft`
  - `Syslog-Dienst: keiner aktiv (rsyslog, syslog-ng)`
  - `Rotation: journald (eingebaute Größenbegrenzung), logrotate (Timer)`
- **DET.3.6 Speicherkapazität** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Detektion SOLLTE den für die Protokollierung zur Verfügung stehenden Speicherplatz {bei Erreichen eines bestimmten Schwellwertes oder regelmäßig} überprüfen.“
  - Abdeckung: teilweise; Grundlage: Wortlaut/Hinweis des BSI
  - Begründung: Die Anforderung verlangt, den Speicherplatz für die Protokollierung zu überprüfen; der Hinweis lässt dafür eine Rotationsstrategie zu, die bei Größe oder Alter die ältesten Daten löscht. Geprüft werden Rotation und der aktuell freie Speicher.
  - Nicht erfasst: Ob jemand bei Engpässen alarmiert wird und ob die Rotation Daten vor Ablauf der Aufbewahrungsfrist löscht.

### ? Der Startvorgang ist durch Secure Boot abgesichert

- **Prüfung:** `secure-boot`
- **Ergebnis:** nicht feststellbar
- **Befund:** Der Secure-Boot-Zustand lässt sich nur am laufenden System ermitteln.
- **KONF.2.9 Abgesicherter und authentisierter Bootprozess** (KANN, Stufe erhöht)
  - Anforderungssatz: „Konfiguration für IT-Systeme KANN einen abgesicherten und authentisierten Bootprozess aktivieren.“
  - Abdeckung: teilweise; Grundlage: Wortlaut/Hinweis des BSI
  - Begründung: Die Anforderung (KANN, erhöhtes Niveau) nennt einen abgesicherten und authentisierten Bootprozess; der Hinweis empfiehlt bei UEFI-Systemen Secure Boot. Geprüft wird der Secure-Boot-Zustand der Firmware.
  - Nicht erfasst: Welche Schlüssel die Firmware akzeptiert, ob Kernel-Kommandozeile und initrd in die Prüfung einbezogen sind und ob ein Hardware-Vertrauensanker (TPM) gemessen startet.

### ? Fest eingebaute Datenträger sind verschlüsselt

- **Prüfung:** `speicher-verschluesselung`
- **Ergebnis:** nicht feststellbar
- **Befund:** Die Zuordnung von Dateisystemen zu Geräten lässt sich nur am laufenden System ermitteln.
- **KONF.3.2 Speicherverschlüsselung** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Konfiguration für IT-Systeme SOLLTE integrierte Festspeichermedien verschlüsseln.“
  - Abdeckung: teilweise; Grundlage: Wortlaut/Hinweis des BSI
  - Begründung: Die Anforderung verlangt, integrierte Festspeichermedien zu verschlüsseln; der Hinweis nennt dm-crypt für Linux. Geprüft wird, ob jedes eingehängte Dateisystem und der Auslagerungsspeicher auf einem dm-crypt-Gerät liegen.
  - Nicht erfasst: Verschlüsselung unterhalb des Betriebssystems (selbstverschlüsselnde Laufwerke, Hypervisor, Speichersystem, Cloud-Volume), ZFS-eigene Verschlüsselung, die Güte von Verfahren und Schlüssel sowie die bewusst unverschlüsselte Startpartition.

### ? SSH-Hostschlüssel haben eine ausreichende Länge

- **Prüfung:** `ssh-hostschluessel`
- **Ergebnis:** nicht feststellbar
- **Befund:** Keine öffentlichen Hostschlüssel unter /etc/ssh gefunden.
- **BER.7.2 Schlüssellänge** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Berechtigung SOLLTE die Schlüssellängen nach {einem anerkannten Standard} bei der Schlüsselerzeugung zuweisen.“
  - Abdeckung: teilweise; Grundlage: Auslegung des Projekts
  - Begründung: Die Anforderung verlangt Schlüssellängen nach einem anerkannten Standard und verweist auf BSI TR-02102. Geprüft wird: kein DSA-Hostschlüssel, RSA mindestens 3000 Bit (entspricht dem dort angestrebten Sicherheitsniveau von 120 Bit).
  - Nicht erfasst: Schlüssel der Nutzenden, Zertifikate, TLS-Schlüssel und der Erzeugungsprozess selbst. Den Schwellwert bitte gegen die aktuelle Fassung der TR-02102 prüfen.

### ? SSH-Server bietet keine veralteten Kryptoverfahren an

- **Prüfung:** `ssh-kryptoverfahren`
- **Ergebnis:** nicht feststellbar
- **Befund:** Die wirksame Verfahrensliste liefert nur „sshd -T“; dafür sind Root-Rechte und ein installierter sshd nötig.
- **Abhilfe:** Mit Root-Rechten erneut ausführen.
- **KONF.2.2 Kryptographische Verfahren in IT-Systemen** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Konfiguration für IT-Systeme SOLLTE kryptographische Verfahren nach {anerkannten Standards} im Einklang mit den zugehörigen Anforderungen zum Identitäts- und Berechtigungsmanagement aktivieren.“
  - Abdeckung: teilweise; Grundlage: Auslegung des Projekts
  - Begründung: Die Anforderung verlangt kryptographische Verfahren nach anerkannten Standards. Geprüft wird eine Negativliste eindeutig veralteter SSH-Verfahren (SHA-1, MD5, RC4, DES, CBC, 64-Bit-MAC).
  - Nicht erfasst: Kein Abgleich mit der Positivliste der BSI TR-02102-4; andere Dienste (TLS, IPsec, Datenträgerverschlüsselung) sind nicht erfasst.

### ? Keine Sicherheitsupdates stehen aus

- **Prüfung:** `updates-ausstehend`
- **Ergebnis:** nicht feststellbar
- **Befund:** Ausstehende Updates lassen sich nur am laufenden System ermitteln.
- **DET.5.10 Zeitnahes Patchmanagement** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Detektion SOLLTE ein zeitnahes Patchmanagement verankern.“
  - Abdeckung: teilweise; Grundlage: Auslegung des Projekts
  - Begründung: Die Anforderung verlangt ein zeitnahes Patchmanagement. Ausstehende Sicherheitsupdates sind das messbare Ergebnis dieses Verfahrens auf dem einzelnen System.
  - Nicht erfasst: Das Verfahren selbst (Zuständigkeit, Fristen, Tests), andere Systeme des Informationsverbunds und Software außerhalb der Paketverwaltung. Momentaufnahme zum Prüfzeitpunkt.

### ? Kein Neustart steht aus, damit Updates wirksam werden

- **Prüfung:** `updates-neustart`
- **Ergebnis:** nicht feststellbar
- **Befund:** Welcher Kernel läuft, ist ohne laufendes System nicht bekannt; ein Vergleich mit /boot ist nicht möglich.
- **Belege:**
  - `neuester installierter Kernel: 6.1.0-28-amd64`
- **DET.5.10 Zeitnahes Patchmanagement** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Detektion SOLLTE ein zeitnahes Patchmanagement verankern.“
  - Abdeckung: teilweise; Grundlage: Auslegung des Projekts
  - Begründung: Ein Patch ist erst wirksam, wenn der neue Stand läuft. Der Hinweis zu KONF.8.1.1 hält fest, dass dafür „typischerweise ein Neustart erforderlich“ ist. Ein ausstehender Neustart zeigt, dass ein installierter Patch noch nicht wirkt.
  - Nicht erfasst: Dienste, die nach einem Bibliotheks-Update neu gestartet werden müssten, und Live-Patching, das einen Neustart ersetzt.

### ? Der Anschluss von USB-Geräten ist eingeschränkt

- **Prüfung:** `usb-einschraenkung`
- **Ergebnis:** nicht feststellbar
- **Befund:** Im Dateisystem ist keine USB-Einschränkung konfiguriert (USBGuard, Treibersperre); ob das System USB-Anschlüsse hat, ist ohne Laufzeitzustand nicht sichtbar.
- **Abhilfe:** Am laufenden System erneut prüfen.
- **KONF.3.7 Einschränkung angeschlossener Peripherie** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Konfiguration für IT-Systeme SOLLTE angeschlossene Peripherie einschränken.“
  - Abdeckung: teilweise; Grundlage: Auslegung des Projekts
  - Begründung: Die Anforderung verlangt, angeschlossene Peripherie einzuschränken; der Hinweis nennt USB-Sticks und nicht autorisierte Geräte. Geprüft werden die unter Linux üblichen Mittel: USBGuard, gesperrter USB-Massenspeicher-Treiber oder standardmäßig nicht autorisierte USB-Anschlüsse.
  - Nicht erfasst: Andere Schnittstellen (Bluetooth, Thunderbolt, serielle Ports), virtuelle Peripherie und physische Sperren. „blacklist“ verhindert nur das automatische Laden des Treibers.

### ✔ Ein automatischer Mechanismus überwacht das System auf Angriffe

- **Prüfung:** `angriffserkennung`
- **Ergebnis:** erfüllt
- **Befund:** Überwacht werden nur Anmeldeversuche (fail2ban); andere Angriffe erkennt dieser Dienst nicht.
- **Art:** Suche nach bekannten Produkten oder Mustern; ein Negativbefund ist ein Indiz.
- **Belege:**
  - `Aktive Units: fail2ban.service`
  - `fail2ban, aktivierte Jails: sshd`
  - `Reichweite: nur fehlgeschlagene Anmeldungen an den überwachten Diensten.`
- **DET.4.2 Automatische Angriffserkennung** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Detektion für IT-Systeme SOLLTE diese auf Anzeichen für Angriffe durch {einen automatisierten Mechanismus} überwachen.“
  - Abdeckung: teilweise; Grundlage: Wortlaut/Hinweis des BSI
  - Begründung: Die Anforderung verlangt, IT-Systeme durch einen automatisierten Mechanismus auf Anzeichen für Angriffe zu überwachen; der Hinweis nennt netz- und hostbasierte Erkennungssysteme und lässt bereits vorhandene Mechanismen zu. Geprüft wird, ob ein bekanntes Erkennungssystem auf dem Host läuft. Dienste, die nur fehlgeschlagene Anmeldungen auswerten (fail2ban, sshguard), zählen als Mechanismus; der Befund weist ihre begrenzte Reichweite aus.
  - Nicht erfasst: Netzbasierte Erkennung außerhalb des Hosts, nicht gelistete Produkte, die Güte der Regeln und ob Alarme ausgewertet werden. Läuft nur fail2ban oder sshguard, bleiben alle Angriffe ohne fehlgeschlagene Anmeldung unerkannt.

### ✔ Fehlgeschlagene Anmeldeversuche über das Netz führen zu einer vorübergehenden Sperre

- **Prüfung:** `anmeldeversuche-begrenzt`
- **Ergebnis:** erfüllt
- **Befund:** Sperre nach Fehlversuchen über das Netz eingerichtet: fail2ban (Jails: sshd)
- **Belege:**
  - `PAM ausgewertet: /etc/pam.d/common-auth, /etc/pam.d/sshd, /etc/pam.d/login`
  - `fail2ban läuft, aktivierte Jails: sshd`
  - `sshd MaxAuthTries = 6 (begrenzt Versuche je Verbindung, sperrt nicht)`
- **BER.3.10 Anmeldeversuchsgrenze am System** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Berechtigung für IT-Systeme SOLLTE weitere Anmeldeversuche nach Erreichen von {einem maximalen Schwellwert an} fehlgeschlagenen Versuchen vorübergehend blockieren.“
  - Abdeckung: teilweise; Grundlage: Wortlaut/Hinweis des BSI
  - Begründung: Die Anforderung verlangt, weitere Anmeldeversuche nach einem Schwellwert vorübergehend zu blockieren; der Hinweis nennt neben der lokalen Anmeldung den Zugriff über Fernwartungsprotokolle. Geprüft wird für Anmeldungen über das Netz, ob pam_faillock greift oder ein Dienst mit mindestens einer aktivierten Regel Angreifer-Adressen sperrt (fail2ban, CrowdSec, sshguard).
  - Nicht erfasst: Den konkreten Schwellwert der Institution, Anmeldungen an Anwendungen (BER.3.11) und welche Dienste ein Adresssperr-Dienst überwacht. Ein solcher Dienst sperrt Absender-Adressen, keine Konten: Versuche von vielen Adressen greifen weiter. Die lokale Anmeldung bewertet die Prüfung „anmeldeversuche-lokal“.

### ✔ Eine automatische Datensicherung ist eingerichtet

- **Prüfung:** `datensicherung-automatisch`
- **Ergebnis:** erfüllt
- **Befund:** Ein automatischer Sicherungslauf ist auf dem Host erkennbar.
- **Art:** Suche nach bekannten Produkten oder Mustern; ein Negativbefund ist ein Indiz.
- **Belege:**
  - `Geplante Sicherung in: /etc/cron.d/restic-backup`
- **NOT.4.4 Automatische Datensicherung** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Notfallplanung für Daten SOLLTE die Datensicherung durch {einen automatisierten Mechanismus} ausführen.“
  - Abdeckung: teilweise; Grundlage: Auslegung des Projekts
  - Begründung: Die Anforderung verlangt, die Datensicherung durch einen automatisierten Mechanismus auszuführen; der Hinweis nennt Skripte, Backup-Software oder systemeigene Dienste. Geprüft wird, ob auf dem Host ein geplanter Sicherungslauf oder ein Backup-Agent erkennbar ist.
  - Nicht erfasst: Sicherungen, die von außen gezogen werden (Backup-Server, Hypervisor-Snapshots, Speichersystem), sowie Erfolg, Umfang, Verschlüsselung und Wiederherstellbarkeit der Sicherung. Deshalb führt ein Negativbefund nur zu „nicht feststellbar“.

### ✔ Das System nutzt nur autorisierte DNS-Server

- **Prüfung:** `dns-server`
- **Ergebnis:** erfüllt
- **Befund:** Alle eingetragenen DNS-Server stehen auf der Soll-Liste.
- **Belege:**
  - `/etc/resolv.conf: 192.0.2.53, 192.0.2.54`
  - `Soll-Liste: 192.0.2.53, 192.0.2.54`
- **KONF.4.2 DNS-Anbindung** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Konfiguration für IT-Systeme SOLLTE die vom System verwendeten DNS-Server autorisieren.“
  - Abdeckung: teilweise; Grundlage: Wortlaut/Hinweis des BSI
  - Begründung: Die Anforderung verlangt, die verwendeten DNS-Server zu autorisieren. Geprüft werden die eingetragenen Resolver gegen die Soll-Liste der Institution.
  - Nicht erfasst: Anwendungen mit eigenem Resolver (z. B. Browser mit DNS over HTTPS), Upstream-Server eines lokalen Resolvers und ob die Soll-Liste selbst freigegeben wurde.

### ✔ Lokale Firewall sperrt eingehende Verbindungen standardmäßig

- **Prüfung:** `firewall-eingehend`
- **Ergebnis:** erfüllt
- **Befund:** Eingehende Verbindungen sind standardmäßig gesperrt.
- **Belege:**
  - `ufw: ENABLED=yes, eingehend DROP, ausgehend ACCEPT, IPV6=yes`
  - `Die geladenen Regeln wurden nicht gelesen; das Ergebnis beruht auf der dauerhaften Konfiguration.`
- **KONF.7.15 Lokale Firewall** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Konfiguration für IT-Systeme SOLLTE ein- und ausgehende Netzverbindungen einschränken.“
  - Abdeckung: teilweise; Grundlage: Wortlaut/Hinweis des BSI
  - Begründung: Die Anforderung verlangt, ein- und ausgehende Netzverbindungen einzuschränken; der Hinweis nennt den Allowlist-Ansatz. Geprüft wird die Grundhaltung für eingehende Verbindungen: alles gesperrt, was nicht ausdrücklich erlaubt ist.
  - Nicht erfasst: Ob die freigegebenen Verbindungen tatsächlich nur die betrieblich notwendigen sind (Allowlist-Ansatz laut Hinweis), sowie Filter auf vorgelagerten Netzkomponenten.

### ✔ Adressraum-Randomisierung und Ausführungsschutz sind aktiv

- **Prüfung:** `kernel-aslr`
- **Ergebnis:** erfüllt
- **Befund:** ASLR ist vollständig aktiv.
- **Belege:**
  - `sysctl-Dateien: kernel.randomize_va_space = 2`
- **KONF.7.16.1 Anti-Exploit für den Arbeitsspeicher** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Konfiguration für IT-Systeme SOLLTE den Schutz des Arbeitsspeichers vor der Ausnutzung bekannter Sicherheitslücken aktivieren.“
  - Abdeckung: teilweise; Grundlage: Wortlaut/Hinweis des BSI
  - Begründung: Der Hinweis nennt Address Space Layout Randomization (ASLR) und Data Execution Prevention (DEP) als softwarebasierten Schutz des Arbeitsspeichers. Geprüft werden die volle Randomisierung und auf x86 das NX-Merkmal des Prozessors.
  - Nicht erfasst: Ob einzelne Programme ohne PIE oder Stack-Schutz gebaut wurden, sowie hardwarebasierte Schutzfunktionen (TEE).

### ✔ Schutzfunktionen des Kernels gegen Ausnutzung sind eingeschaltet

- **Prüfung:** `kernel-haertung`
- **Ergebnis:** erfüllt
- **Befund:** Alle geprüften Schutzschalter sind gesetzt.
- **Belege:**
  - `kernel.kptr_restrict = 2 (erwartet >= 1; verbirgt Kernel-Adressen; Quelle: sysctl-Dateien)`
  - `kernel.dmesg_restrict = 1 (erwartet 1; Kernel-Meldungen nur für Privilegierte; Quelle: sysctl-Dateien)`
  - `kernel.yama.ptrace_scope = 1 (erwartet >= 1; kein Anhängen an fremde Prozesse; Quelle: sysctl-Dateien)`
  - `fs.protected_symlinks = 1 (erwartet 1; Schutz vor Symlink-Angriffen; Quelle: sysctl-Dateien)`
  - `fs.protected_hardlinks = 1 (erwartet 1; Schutz vor Hardlink-Angriffen; Quelle: sysctl-Dateien)`
- **KONF.7.16 Anti-Exploit** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Konfiguration für IT-Systeme SOLLTE Systemfunktionen zum Schutz des Systems vor der Ausnutzung bekannter Sicherheitslücken aktivieren.“
  - Abdeckung: teilweise; Grundlage: Auslegung des Projekts
  - Begründung: Die Anforderung verlangt, Systemfunktionen zum Schutz vor der Ausnutzung bekannter Lücken zu aktivieren, und nennt Beispiele anderer Betriebssysteme. Unter Linux entsprechen dem die geprüften sysctl-Schalter, die gängige Angriffstechniken erschweren.
  - Nicht erfasst: Weitere Schutzfunktionen (Lockdown, seccomp, SELinux/AppArmor) und ob laufende Programme mit Schutzmechanismen gebaut wurden. Die Auswahl der Schalter ist eine Auslegung dieses Projekts.

### ✔ Kein Konto lässt erkennbar mehrere Personen über SSH herein

- **Prüfung:** `konten-gemeinsam-genutzt`
- **Ergebnis:** erfüllt
- **Befund:** SSH nimmt nur Schlüssel an, und kein Konto lässt mehr als einen Schlüssel zu.
- **Belege:**
  - `sshd authorizedkeysfile = .ssh/authorized_keys .ssh/authorized_keys2`
  - `Konten mit zugelassenen SSH-Schlüsseln (Anzahl): keine`
- **BER.3.16 Keine Gruppenkonten** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Berechtigung SOLLTE Gruppenkonten im Regelbetrieb untersagen.“
  - Abdeckung: teilweise; Grundlage: Auslegung des Projekts
  - Begründung: Ein Gruppenkonto ist laut Hinweis ein Zugangskonto, das mehrere natürliche Personen gemeinsam nutzen. Auf einem Linux-System zeigt sich das typischerweise daran, dass für ein Konto mehrere SSH-Schlüssel zugelassen sind. Geprüft wird, ob die Anmeldung über SSH nur mit Schlüssel möglich und je Konto höchstens ein Schlüssel zugelassen ist.
  - Nicht erfasst: Wem ein Schlüssel gehört: Mehrere Geräte einer Person sehen aus wie mehrere Personen, ein weitergegebener Schlüssel wie eine. Ebenso geteilte Passwörter, die lokale Anmeldung, der Wechsel in ein gemeinsames Konto mit su oder sudo und Konten in Anwendungen. Ein Fund führt deshalb nur zu „nicht feststellbar“.

### ✔ Kein Konto lässt sich ohne Passwort anmelden

- **Prüfung:** `konten-leeres-passwort`
- **Ergebnis:** erfüllt
- **Befund:** Kein Konto hat ein leeres Passwort.
- **Belege:**
  - `/etc/passwd: 5 Konten, davon mit leerem Passwortfeld: 0`
  - `/etc/shadow: 5 Einträge, davon mit leerem Passwort: 0`
- **KONF.5.1 Authentifizierung am System** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Konfiguration für IT-Systeme SOLLTE den Zugriff auf das System im Einklang mit den zugehörigen Anforderungen zum Identitäts- und Berechtigungsmanagement authentifizieren.“
  - Abdeckung: teilweise; Grundlage: Wortlaut/Hinweis des BSI
  - Begründung: Die Anforderung verlangt, den Zugriff auf das System zu authentifizieren. Ein Konto mit leerem Passwortfeld meldet sich ohne Authentifizierung an.
  - Nicht erfasst: Anmeldung über Verzeichnisdienste, Bildschirmsperre, Biometrie und die Güte vorhandener Passwörter.

### ✔ Nur root hat die Benutzerkennung 0

- **Prüfung:** `konten-uid0`
- **Ergebnis:** erfüllt
- **Befund:** Nur root hat die UID 0.
- **Belege:**
  - `/etc/passwd: Konten mit UID 0: root`
- **KONF.6.4 Privilegierte Systemfunktionen** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Konfiguration für IT-Systeme SOLLTE privilegierte Funktionen einschränken.“
  - Abdeckung: teilweise; Grundlage: Auslegung des Projekts
  - Begründung: Die Anforderung verlangt, privilegierte Funktionen einzuschränken. Jedes weitere Konto mit UID 0 hat uneingeschränkt alle privilegierten Funktionen und umgeht sudo und dessen Protokollierung.
  - Nicht erfasst: Privilegien über sudo, Capabilities, Gruppen wie docker oder setuid-Programme.

### ✔ Triviale Passwörter werden beim Setzen abgelehnt

- **Prüfung:** `passwort-trivial`
- **Ergebnis:** erfüllt
- **Befund:** pam_pwquality lehnt Wörterbuch- und Trivialpasswörter ab.
- **Belege:**
  - `Ausgewertet: /etc/pam.d/common-password`
  - `pam_pwquality aktiv (/etc/pam.d/common-password): dictcheck = 1, minlen = 8`
- **BER.6.3 Trivialpasswörter** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Berechtigung für Nutzende SOLLTE die Verwendung von Trivialpassworten blockieren.“
  - Abdeckung: teilweise; Grundlage: Auslegung des Projekts
  - Begründung: Die Anforderung verlangt, Trivialpasswörter zu blockieren; der Hinweis nennt Wörterbuchangriffe und einfache Folgen. Geprüft wird, ob beim Ändern lokaler Passwörter ein Qualitätsmodul mit Wörterbuchprüfung greift (pam_pwquality, pam_passwdqc).
  - Nicht erfasst: Abgleich mit Leak-Datenbanken, Passwörter in Anwendungen und Verzeichnisdiensten sowie von root gesetzte Passwörter, sofern das Modul sie nicht erzwingt.

### ✔ Erfolgreiche und fehlgeschlagene Anmeldungen werden protokolliert

- **Prüfung:** `protokollierung-anmeldungen`
- **Ergebnis:** erfüllt
- **Befund:** Anmeldeereignisse von PAM und sshd landen im dauerhaften Systemprotokoll.
- **Belege:**
  - `journald: Storage = auto, /var/log/journal vorhanden → dauerhaft`
  - `Syslog-Dienst: keiner aktiv (rsyslog, syslog-ng)`
  - `sshd LogLevel = INFO (Quelle: OpenSSH-Vorgabe (nicht gesetzt))`
- **DET.3.2.1 Authentifizierungen** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Detektion für IT-Systeme SOLLTE Authentifizierungen bei Erfolg und Fehlschlag protokollieren.“
  - Abdeckung: teilweise; Grundlage: Wortlaut/Hinweis des BSI
  - Begründung: Die Anforderung verlangt, Authentifizierungen bei Erfolg und Fehlschlag zu protokollieren; der Hinweis nennt lokale Anmeldung und Zugriffe über das Netz. PAM und sshd melden beides an das Systemprotokoll. Geprüft wird, ob dieses dauerhaft gespeichert wird und sshd nicht stumm geschaltet ist.
  - Nicht erfasst: Anmeldungen an Anwendungen und Web-Oberflächen, physische Zutrittskontrolle sowie Dienste, deren Protokollierung abgeschaltet wurde.

### ✔ Systemereignisse werden dauerhaft protokolliert

- **Prüfung:** `protokollierung-dauerhaft`
- **Ergebnis:** erfüllt
- **Befund:** Systemprotokolle werden dauerhaft gespeichert; keine Zeitgrenze unterschreitet die Soll-Frist.
- **Belege:**
  - `journald: Storage = auto, /var/log/journal vorhanden → dauerhaft`
  - `Syslog-Dienst: keiner aktiv (rsyslog, syslog-ng)`
  - `journald: MaxRetentionSec = 1month, SystemMaxUse = 2G`
  - `Soll-Frist: 30 Tage`
  - `Hinweis: Größenbasierte Rotation kann Einträge vor Ablauf der Frist löschen; die vorhandene Historie wurde nicht gemessen.`
- **DET.3.2 Protokollierung in IT-Systemen** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Detektion für IT-Systeme SOLLTE Sicherheitsrelevante Ereignisse mindestens für {eine bestimmte Frist} protokollieren.“
  - Abdeckung: teilweise; Grundlage: Wortlaut/Hinweis des BSI
  - Begründung: Die Anforderung verlangt, sicherheitsrelevante Ereignisse mindestens für eine Frist zu protokollieren. Geprüft wird, ob Systemprotokolle einen Neustart überdauern und ob eine konfigurierte Höchstaufbewahrung die Frist der Institution unterschreitet.
  - Nicht erfasst: Welche Ereignisse als sicherheitsrelevant festgelegt sind, die tatsächlich vorhandene Historie (größenbasierte Rotation kann früher löschen) und Protokolle von Anwendungen.
- **DET.3.2.4 Systemfehler** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Detektion für IT-Systeme SOLLTE Fehlermeldungen des Systems protokollieren.“
  - Abdeckung: teilweise; Grundlage: Wortlaut/Hinweis des BSI
  - Begründung: Der Hinweis empfiehlt, das native Logging des Betriebssystems zu aktivieren, etwa über Syslog-Dienste. journald und syslog erfassen Kernel- und Dienstfehler.
  - Nicht erfasst: Fehlermeldungen von Anwendungen, die an der Systemprotokollierung vorbei in eigene Dateien schreiben.

### ✔ Untätige Sitzungen werden nach einer Frist gesperrt oder beendet

- **Prüfung:** `sitzung-inaktivitaet`
- **Ergebnis:** erfüllt
- **Befund:** Untätige Sitzungen enden nach 600 s.
- **Belege:**
  - `Soll: höchstens 900 s`
  - `/etc/profile.d/tmout.sh: TMOUT=600`
- **BER.3.12 Systemsperre bei Inaktivität** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Berechtigung für IT-Systeme SOLLTE eine Sperre bei Inaktivität nach {einer Frist} aktivieren.“
  - Abdeckung: teilweise; Grundlage: Wortlaut/Hinweis des BSI
  - Begründung: Der Hinweis lässt Bildschirmsperre oder Abmeldung zu und nennt 5 bis 15 Minuten. Geprüft wird die automatische Abmeldung untätiger Sitzungen: Shell-Zeitlimit (TMOUT), systemd-logind (StopIdleSessionSec) oder sshd (ChannelTimeout).
  - Nicht erfasst: Bildschirmsperren grafischer Oberflächen, Sitzungen in Anwendungen (BER.3.13) und Programme, die ein Shell-Zeitlimit umgehen (z. B. tmux, laufende Editoren).

### ✔ SSH lehnt Konten mit leerem Passwort ab

- **Prüfung:** `ssh-leere-passwoerter`
- **Ergebnis:** erfüllt
- **Befund:** SSH lehnt leere Passwörter ab.
- **Belege:**
  - `sshd permitemptypasswords = no (Quelle: OpenSSH-Vorgabe (nicht gesetzt))`
- **KONF.4.3 Authentifizierung von Fernwartungsfunktionen** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Konfiguration für IT-Systeme SOLLTE Fernwartungsfunktionen im Einklang mit den zugehörigen Anforderungen zum Identitäts- und Berechtigungsmanagement authentifizieren.“
  - Abdeckung: teilweise; Grundlage: Wortlaut/Hinweis des BSI
  - Begründung: SSH ist laut Umsetzungshinweis eine Fernwartungsfunktion. Eine Anmeldung mit leerem Passwort wäre ein Zugang ohne Authentifizierung.
  - Nicht erfasst: Andere Fernwartungswege (RDP, VNC, Herstellerlösungen, Web-Konsolen) und die Güte der Authentifizierungsmittel.
- **KONF.5.1 Authentifizierung am System** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Konfiguration für IT-Systeme SOLLTE den Zugriff auf das System im Einklang mit den zugehörigen Anforderungen zum Identitäts- und Berechtigungsmanagement authentifizieren.“
  - Abdeckung: teilweise; Grundlage: Wortlaut/Hinweis des BSI
  - Begründung: Der Hinweis nennt ausdrücklich den Zugriff über Fernwartungsprotokolle. Leere Passwörter heben die Authentifizierung auf.
  - Nicht erfasst: Lokale Anmeldung, Bildschirmsperre und weitere Zugangswege.

### ✔ SSH-Anmeldung nur mit Schlüssel, nicht mit Passwort

- **Prüfung:** `ssh-nur-schluessel`
- **Ergebnis:** erfüllt
- **Befund:** SSH nimmt nur Schlüssel an; Passwort-Anmeldung ist abgeschaltet.
- **Belege:**
  - `sshd passwordauthentication = no (Quelle: Konfigurationsdateien)`
  - `sshd kbdinteractiveauthentication = no (Quelle: Konfigurationsdateien)`
- **KONF.4.3 Authentifizierung von Fernwartungsfunktionen** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Konfiguration für IT-Systeme SOLLTE Fernwartungsfunktionen im Einklang mit den zugehörigen Anforderungen zum Identitäts- und Berechtigungsmanagement authentifizieren.“
  - Abdeckung: teilweise; Grundlage: Auslegung des Projekts
  - Begründung: Der Hinweis verlangt Authentifizierung nach der Praktik Berechtigung, „insbesondere die Verwendung aktueller kryptographischer Verfahren“. Schlüsselbasierte Anmeldung ist ein kryptographisches Authentifizierungsmittel und nimmt erratbare Passwörter von der Fernwartungsschnittstelle.
  - Nicht erfasst: Ob Schlüssel geschützt aufbewahrt werden, ob ein zweiter Faktor verlangt ist (BER.5.8, BER.5.9) und PAM-Module, die zusätzlich abfragen.

### ✔ Kein direkter Root-Login über SSH

- **Prüfung:** `ssh-root-login`
- **Ergebnis:** erfüllt
- **Befund:** Direkter Root-Login über SSH ist abgeschaltet.
- **Belege:**
  - `sshd permitrootlogin = no (Quelle: Konfigurationsdateien)`
- **KONF.4.4 Einschränkung von Fernwartungsfunktionen** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Konfiguration für IT-Systeme SOLLTE Fernwartungsfunktionen im Einklang mit den zugehörigen Anforderungen zum Identitäts- und Berechtigungsmanagement einschränken.“
  - Abdeckung: teilweise; Grundlage: Auslegung des Projekts
  - Begründung: Die Anforderung verlangt, Fernwartungsfunktionen einzuschränken. Der direkte Zugang des Superusers ist die weitreichendste Fernwartungsfunktion eines Linux-Systems.
  - Nicht erfasst: Andere Fernwartungswege; ob nach der Anmeldung Rechte personenbezogen erweitert werden.

### ✔ Sicherheitsupdates werden automatisch installiert

- **Prüfung:** `updates-automatische-installation`
- **Ergebnis:** erfüllt
- **Befund:** unattended-upgrades installiert Updates automatisch.
- **Belege:**
  - `APT::Periodic::Unattended-Upgrade = 1 (Quelle: /etc/apt/apt.conf.d/20auto-upgrades, /etc/apt/apt.conf.d/50unattended-upgrades)`
  - `unattended-upgrades installiert: ja`
  - `apt-daily-upgrade.timer: aktiviert (laut Unit-Dateien)`
- **KONF.8.1.1 Automatische Sicherheitsupdates** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Konfiguration für IT-Systeme SOLLTE Sicherheitsupdates automatisch installieren.“
  - Abdeckung: teilweise; Grundlage: Wortlaut/Hinweis des BSI
  - Begründung: Die Anforderung verlangt die automatische Installation von Sicherheitsupdates des IT-Systems. Geprüft wird, ob die Paketverwaltung dafür eingerichtet ist.
  - Nicht erfasst: Ob die Installation tatsächlich durchläuft (siehe Prüfung „updates-ausstehend“), Software außerhalb der Paketverwaltung und Firmware.

### ✔ Das System sucht selbsttätig nach Sicherheitsupdates

- **Prüfung:** `updates-automatische-suche`
- **Ergebnis:** erfüllt
- **Befund:** Die Paketlisten werden regelmäßig automatisch aktualisiert.
- **Belege:**
  - `APT::Periodic::Update-Package-Lists = 1 (Quelle: /etc/apt/apt.conf.d/20auto-upgrades, /etc/apt/apt.conf.d/50unattended-upgrades)`
  - `apt-daily.timer: aktiviert (laut Unit-Dateien)`
- **KONF.8.1 Automatische Überprüfung** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Konfiguration für IT-Systeme SOLLTE das Vorliegen von Sicherheitsupdates überwachen.“
  - Abdeckung: teilweise; Grundlage: Wortlaut/Hinweis des BSI
  - Begründung: Der Hinweis beschreibt die Überwachung als selbsttätige, regelmäßige Suche nach Aktualisierungen. Geprüft wird der dafür zuständige Mechanismus der Paketverwaltung.
  - Nicht erfasst: Software außerhalb der Paketverwaltung (Container-Images, manuell installierte Programme, Firmware) und ob jemand benachrichtigt wird.

### ✔ Wechselmedien werden nicht automatisch eingebunden

- **Prüfung:** `wechselmedien-automount`
- **Ergebnis:** erfüllt
- **Befund:** Es läuft kein Dienst, der Wechselmedien automatisch einbindet.
- **Belege:**
  - `udisks2.service: nicht aktiv`
  - `autofs.service: nicht aktiv`
- **KONF.3.8 Einschränkung von Wechselmedien** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Konfiguration für IT-Systeme SOLLTE das automatische Einbinden von Wechselmedien einschränken.“
  - Abdeckung: teilweise; Grundlage: Wortlaut/Hinweis des BSI
  - Begründung: Die Anforderung verlangt, das automatische Einbinden von Wechselmedien einzuschränken; der Hinweis nennt als Mittel die Mount-Option „noexec“. Geprüft wird, ob ein Dienst läuft, der Medien selbsttätig einbindet.
  - Nicht erfasst: Einstellungen der Desktop-Umgebung je Benutzerkonto und eigene udev-Regeln.

### ✔ Das System nutzt nur autorisierte Zeitquellen

- **Prüfung:** `zeitquellen`
- **Ergebnis:** erfüllt
- **Befund:** Alle konfigurierten Zeitquellen stehen auf der Soll-Liste.
- **Belege:**
  - `Zeitdienst aktiv: chrony`
  - `Konfigurierte Quellen: ptbtime1.ptb.de, ptbtime2.ptb.de`
  - `Soll-Liste: ptbtime1.ptb.de, ptbtime2.ptb.de`
- **KONF.4.5 Zeitquellen** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Konfiguration für IT-Systeme SOLLTE Zeitquellen autorisieren.“
  - Abdeckung: teilweise; Grundlage: Wortlaut/Hinweis des BSI
  - Begründung: Die Anforderung verlangt, Zeitquellen zu autorisieren; der Hinweis empfiehlt festzulegen, welche NTP-Server genutzt werden. Geprüft wird die Konfiguration des Zeitdienstes gegen die Soll-Liste der Institution. Ohne aktiven Zeitdienst gibt es keine festgelegte Quelle.
  - Nicht erfasst: Authentisierung der Zeitquellen (NTS, Schlüssel), Zeitabgleich durch den Hypervisor und ob die Soll-Liste selbst freigegeben wurde.

### – Die Docker-Verwaltungsschnittstelle ist nicht ungeschützt über das Netz erreichbar

- **Prüfung:** `docker-api`
- **Ergebnis:** nicht anwendbar
- **Befund:** Docker ist auf diesem System nicht installiert.
- **KONF.6.4 Privilegierte Systemfunktionen** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Konfiguration für IT-Systeme SOLLTE privilegierte Funktionen einschränken.“
  - Abdeckung: teilweise; Grundlage: Auslegung des Projekts
  - Begründung: Die Anforderung verlangt, privilegierte Funktionen einzuschränken. Die Docker-API gewährt Root-Rechte auf dem Host; ohne TLS-Client-Zertifikate über TCP erreichbar, steht sie jedem im Netz offen.
  - Nicht erfasst: Mitglieder der Gruppe „docker“ (haben ebenfalls Root-gleiche Rechte, siehe Belege) und Freigaben über Reverse-Proxys.

### – Kein Container läuft mit Rechten, die die Isolierung aufheben

- **Prüfung:** `docker-privilegierte-container`
- **Ergebnis:** nicht anwendbar
- **Befund:** Docker ist auf diesem System nicht aktiv (kein Docker-Socket).
- **KONF.6.1 Minimal erforderliche Berechtigungen für Anwendungen** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Konfiguration für IT-Systeme SOLLTE erforderliche Berechtigungen für Anwendungen einschränken.“
  - Abdeckung: teilweise; Grundlage: Auslegung des Projekts
  - Begründung: Die Anforderung verlangt, Berechtigungen von Anwendungen einzuschränken. Ein Container mit „--privileged“, eingebundenem Docker-Socket, PID-Namensraum des Hosts oder weitreichenden Capabilities hat faktisch die Rechte des Hostsystems.
  - Nicht erfasst: Andere Container-Laufzeiten (Podman, containerd direkt, Kubernetes), eingebundene Host-Pfade im Einzelnen und Container, die als root ohne User-Namespaces laufen.

### – Die Erkennungsmuster des Virenscanners werden automatisch aktualisiert

- **Prüfung:** `schadcode-signaturen`
- **Ergebnis:** nicht anwendbar
- **Befund:** ClamAV ist nicht installiert; andere Produkte aktualisieren sich über ihren Agenten.
- **KONF.7.6 Automatische Updates** (SOLLTE, Stufe normal-SdT)
  - Anforderungssatz: „Konfiguration für IT-Systeme SOLLTE Automatische Updates der Mechanismen zur Schadcodeerkennung aktivieren.“
  - Abdeckung: teilweise; Grundlage: Wortlaut/Hinweis des BSI
  - Begründung: Die Anforderung verlangt automatische Updates der Mechanismen zur Schadcodeerkennung. Für ClamAV übernimmt das der Dienst freshclam. Geprüft wird, ob er läuft.
  - Nicht erfasst: Andere Produkte (aktualisieren sich meist über ihren Agenten) und ob die Aktualisierung gelingt.

---

Anforderungstexte: © Bundesamt für Sicherheit in der Informationstechnik (BSI), [Stand-der-Technik-Bibliothek](https://github.com/BSI-Bund/Stand-der-Technik-Bibliothek/blob/dc44ea4fb5815ef84b941a8b5bcc4eaf363daf35/control_layer/Grundschutz%2B%2B/Grundschutz%2B%2B-resolved_catalog.json), Lizenz CC BY-SA 4.0. Platzhalter in geschweiften Klammern legt die Institution fest.
