# Entwurf

Dieses Dokument erklärt, wie gspp-hostcheck aufgebaut ist und welche Regeln hinter den
Ergebnissen stehen.

## Grundsätze

1. **Nur lesen.** Das Werkzeug ändert am geprüften System nichts. Kommandos laufen ausschließlich
   über `System.run`; erlaubt sind nur die Aufrufe aus `READ_ONLY_COMMANDS` in `system.py`. Auch
   eine Abfrage kann etwas verändern, etwa ein Kernel-Modul nachladen. Solche Abfragen laufen nur,
   wenn der Zustand schon besteht.
2. **Nicht hinsehen können ist kein Bestehen.** Fehlen Rechte, fehlt ein Kommando oder ist eine
   Datei nicht lesbar, lautet das Ergebnis „nicht feststellbar“. Ein Test lässt alle Prüfungen
   gegen ein leeres System laufen und verlangt, dass keine „erfüllt“ meldet.
3. **Messen, nicht urteilen.** Eine Prüfung bewertet ihre eigene, eng gefasste Aussage. Ein Urteil
   über eine Anforderung gibt es nur, wo die Messung den Anforderungssatz vollständig entscheidet.
4. **Jede Zuordnung ist begründet.** Zu jeder Verbindung von Prüfung und Anforderung stehen im Code
   Abdeckung, Grundlage, Begründung und was nicht erfasst wird. `docs/zuordnungen.md` entsteht
   daraus.
5. **Keine erfundenen Kennungen.** Ein Test verlangt, dass jede zugeordnete Kennung im
   eingebetteten Katalogauszug vorkommt.
6. **Was nur von außen sichtbar ist, wird nicht unterstellt.** Findet eine Prüfung keine
   Datensicherung oder keine Angriffserkennung auf dem Host, kann es sie außerhalb geben. Das
   Ergebnis ist dann „nicht feststellbar“.

## Aufbau

```
src/gspp_hostcheck/
  system.py      Zugriff auf Dateien und Kommandos; HostSystem (echt), FakeSystem (Tests)
  model.py       Status, Zuordnung, Ergebnis, Lauf
  catalog.py     eingebetteter Katalogauszug
  config.py      Soll-Werte, Ausnahmen, Auswahl
  registry.py    Anmeldung der Prüfungen
  engine.py      Lauf, Ausnahmen, Zusammenfassung je Anforderung, Rückgabewert
  checks/        die Prüfungen, nach Themen
  util/          Parser und Helfer (sshd, PAM, systemd, APT)
  report/        Text, Markdown, HTML, JSON, OSCAL
  cli.py         Kommandozeile
```

Eine Prüfung ist eine Funktion `(sys, cfg) -> CheckResult`. Sie sieht das System nur über die
Schnittstelle `System`. Dadurch laufen dieselben Prüfungen gegen das echte System, gegen ein
eingehängtes Dateisystem (`--root`) und in Tests gegen ein System im Speicher.

## Ergebnisse je Anforderung

Zu einer Anforderung können mehrere Prüfungen gehören. Zusammengefasst wird so:

| Ergebnisse der Prüfungen | Messung | Wortlaut im Bericht bei Teilabdeckung | bei voller Abdeckung |
|---|---|---|---|
| mindestens eine „nicht erfüllt“ | Abweichung | Abweichung gemessen | nicht erfüllt |
| sonst mindestens eine „nicht feststellbar“ | offen | nicht feststellbar | nicht feststellbar |
| sonst mindestens eine „erfüllt“ | keine Abweichung | keine Abweichung gemessen | erfüllt |
| alle „nicht anwendbar“ | entfällt | nicht anwendbar | nicht anwendbar |

Die Abdeckung einer Anforderung gilt nur dann als voll, wenn alle Zuordnungen, die ein Messergebnis
geliefert haben, die Abdeckung „voll“ tragen.

## Ausnahmen

Eine dokumentierte Ausnahme ändert das Messergebnis nicht. Sie entscheidet nur, ob die Abweichung
als offen zählt, also in den Rückgabewert eingeht. Eine Anforderung gilt als „mit dokumentierter
Ausnahme“, wenn für jede ihrer abweichenden Prüfungen eine Begründung hinterlegt ist. Ausnahmen für
Prüfungen, die bestehen, werden nicht vermerkt.

## Systemzustand und Konfiguration

Wo beides lesbar ist, entscheidet der Zustand des laufenden Systems. Beispiele:

- SSH: `sshd -T` liefert die wirksamen Werte. Ohne Root-Rechte wertet das Werkzeug die
  Konfigurationsdateien aus, mit `Include` und der Regel, dass der erste Wert gilt. Ist eine
  eingebundene Datei nicht lesbar, sind die Werte nicht belastbar.
- Firewall: Die geladenen Regeln entscheiden. Sperrt die Konfiguration, die geladenen Regeln aber
  nicht, bleibt das Ergebnis offen und der Widerspruch steht im Bericht.
- Dienste: Mit laufendem systemd zählt `is-active`, sonst die Einträge unter `*.wants/`.

## Container

Anwendungscontainer (Docker, Podman, Kubernetes) haben weder eigenen Kernel noch eigene Firewall,
Uhr oder Datenträger. Die betreffenden Prüfungen melden „nicht anwendbar“ und verweisen auf den
Host. Systemcontainer (LXC, systemd-nspawn, OpenVZ) führen eigene Dienste, Konten und Protokolle
und werden insoweit wie ein Host geprüft.

## Katalogauszug erneuern

Der Auszug in `src/gspp_hostcheck/data/grundschutzpp-index.json` ist auf einen Commit der
Stand-der-Technik-Bibliothek festgelegt.

```console
$ git clone https://github.com/BSI-Bund/Stand-der-Technik-Bibliothek.git /tmp/sdt
$ python3 tools/build_index.py /tmp/sdt src/gspp_hostcheck/data/grundschutzpp-index.json
$ python3 -m pytest tests/test_catalog_mappings.py
$ python3 tools/gen_mappings.py
$ git diff docs/zuordnungen.md
```

Schlägt der Test fehl, hat das BSI eine Kennung entfernt oder umbenannt. Zeigt der Vergleich
geänderte Anforderungssätze, ist jede betroffene Zuordnung neu zu lesen: Trägt die Begründung
noch? Stimmt die Abdeckung? Danach den Commit in `src/gspp_hostcheck/data/NOTICE.md` nachziehen.

## Was bewusst fehlt

- **Automatische Behebung.** Das Werkzeug nennt eine Abhilfe, führt sie aber nicht aus.
- **Punktzahl.** Eine Prozentzahl über 43 von 1001 Anforderungen würde eine Sicherheit vortäuschen,
  die die Messung nicht hergibt.
- **Netzzugriff.** Das Werkzeug lädt nichts nach und meldet nichts nach außen.
