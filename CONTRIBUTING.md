# Mitmachen

Danke für das Interesse. Am meisten helfen dem Projekt drei Dinge:

1. **Läufe auf echten Systemen.** Meldet eine Prüfung etwas Falsches, bitte ein Issue mit
   Distribution, Version und dem betroffenen Abschnitt aus `gspp-hostcheck run -f json`. Die Ausgabe
   enthält Einzelheiten des Systems; vor dem Einfügen bitte durchsehen und kürzen.
2. **Widerspruch zu Zuordnungen.** Wer eine Zuordnung in [docs/zuordnungen.md](docs/zuordnungen.md)
   für falsch oder zu weit gefasst hält, schreibt ein Issue mit der Kennung der Prüfung und der
   Stelle im Anforderungssatz oder Umsetzungshinweis, auf die sich der Einwand stützt.
3. **Neue Prüfungen** für Anforderungen aus `gspp-hostcheck coverage`.

## Entwicklungsumgebung

```console
$ python3 -m venv .venv && . .venv/bin/activate
$ python3 -m pip install -e ".[dev]" pyflakes
$ python3 -m pytest
$ python3 -m pyflakes src tests tools
```

Das Werkzeug selbst hat keine Abhängigkeiten außerhalb der Standardbibliothek. Das soll so bleiben:
Es läuft mit Root-Rechten auf Servern, und jede Abhängigkeit müsste dort mitgeprüft werden.

## Regeln für Prüfungen

Eine Prüfung ist eine Funktion in `src/gspp_hostcheck/checks/`, angemeldet mit `@check`:

```python
@check(
    id="ssh-root-login",
    title="Kein direkter Root-Login über SSH",
    mappings=[
        Mapping(
            "KONF.4.4",
            PARTIAL,
            INTERPRETATION,
            "Begründung: Warum belegt diese Messung etwas über diesen Anforderungssatz?",
            "Nicht erfasst: Was sieht die Messung nicht?",
        ),
    ],
)
def ssh_root_login(sys, cfg):
    config = load_sshd(sys)
    if config is None:
        return not_applicable("Kein OpenSSH-Server konfiguriert.")
    value = config.get("permitrootlogin")
    evidence = [f"sshd permitrootlogin = {value} (Quelle: {config.origin('permitrootlogin')})"]
    if not config.reliable("permitrootlogin"):
        return unknown("Die SSH-Konfiguration ist nicht vollständig lesbar.", evidence, NEEDS_ROOT)
    if value == "no":
        return passed("Direkter Root-Login über SSH ist abgeschaltet.", evidence)
    return failed("Direkter Root-Login über SSH ist möglich.", evidence, "„PermitRootLogin no“ setzen.")
```

1. **Nur lesen.** Zugriff auf das System ausschließlich über `sys` (`read`, `stat`, `glob`, `run`).
   Braucht eine Prüfung ein neues Kommando, gehört es in `READ_ONLY_COMMANDS` in `system.py`, mit
   einer Begründung im Pull Request, warum der Aufruf nichts verändert. Das schließt Nebenwirkungen
   ein, etwa das Nachladen von Kernel-Modulen.
2. **Im Zweifel „nicht feststellbar“.** Fehlende Rechte, fehlende Kommandos und unlesbare Dateien
   führen nie zu „erfüllt“. „Nicht anwendbar“ gilt nur, wenn der Gegenstand der Prüfung
   nachweislich fehlt.
3. **Der Titel ist eine Aussage, die zutrifft oder nicht.** Also „Kein direkter Root-Login über
   SSH“ und nicht „SSH-Konfiguration“.
4. **Die Kennung der Anforderung steht im Katalog.** Vor der Zuordnung Anforderungssatz und
   Umsetzungshinweis im Katalog des BSI lesen. `gspp-hostcheck explain KENNUNG` zeigt den Satz.
5. **Grundlage ehrlich angeben.** `WORDING` nur, wenn der Satz oder der Hinweis des BSI das
   Geprüfte nennt. Sonst `INTERPRETATION`.
6. **Abdeckung ehrlich angeben.** `FULL` nur, wenn die Messung den Anforderungssatz entscheidet.
   Das ist selten. Bei `PARTIAL` ist „Nicht erfasst“ Pflicht.
7. **Indiz kennzeichnen.** Sucht die Prüfung nach bekannten Produkten oder Mustern, bekommt sie
   `heuristic=True`.
8. **Soll-Werte gehören der Institution.** Wo der Katalog einen Platzhalter in geschweiften
   Klammern hat, kommt der Wert aus der Konfiguration (`PARAMETERS` in `config.py`). Ohne Wert ist
   das Ergebnis „nicht feststellbar“, es sei denn, der Umsetzungshinweis nennt eine Vorgabe.
9. **Belege nennen die Quelle.** Datei, Kommando oder Vorgabe, aus der ein Wert stammt.
10. **Tests.** Mindestens je ein Fall für erfüllt, nicht erfüllt, nicht anwendbar und nicht lesbar,
    gegen `FakeSystem` (Beispiele in `tests/`).

Nach Änderungen an Zuordnungen: `python3 tools/gen_mappings.py` ausführen und die geänderte
`docs/zuordnungen.md` mit einreichen.

## Sprache

Ausgaben, Berichte und Dokumentation sind deutsch, weil der Katalog es ist. Bezeichner im Code sind
englisch, Kommentare deutsch.

## Lizenz der Beiträge

Beiträge zum Code stehen unter der MIT-Lizenz dieses Projekts.
