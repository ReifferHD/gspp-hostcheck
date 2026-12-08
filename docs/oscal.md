# OSCAL-Ausgabe

`gspp-hostcheck run -f oscal -o ergebnis.oscal.json` schreibt ein Dokument vom Typ
*assessment-results* in OSCAL 1.1.3. Das ist die Version, in der das BSI den Katalog
veröffentlicht.

## Aufbau

| Element | Inhalt |
|---|---|
| `metadata` | Titel, Zeitpunkt, Hinweis zur Aussagekraft, Verweis auf den Katalog |
| `import-ap` | Verweis auf einen Prüfplan, siehe unten |
| `results[0].local-definitions.inventory-items` | das geprüfte System (Name, Betriebssystem, Kernel) |
| `results[0].reviewed-controls` | Anforderungen, zu denen mindestens eine Prüfung hinsehen konnte |
| `results[0].observations` | je Prüfung eine Beobachtung mit Befund und Belegen |
| `results[0].findings` | Urteile, nur wo die Messung den Anforderungssatz vollständig entscheidet |
| `back-matter.resources` | der Katalog mit Version und Commit; ggf. der Platzhalter für den Prüfplan |

Eigene Eigenschaften tragen den Namensraum `urn:gspp-hostcheck:ns:1`.

## Beobachtungen

Jede Prüfung wird zu einer `observation`:

- `methods`: `TEST`
- `subjects`: das geprüfte System als `inventory-item`
- `relevant-evidence`: die Belege aus dem Bericht
- `props`:
  - `check-id`: Kennung der Prüfung
  - `status`: `erfuellt`, `nicht_erfuellt`, `nicht_feststellbar` oder `nicht_anwendbar`
  - `heuristic`: `true` bei Prüfungen, die nach bekannten Produkten suchen
  - `accepted-reason`: Begründung einer dokumentierten Ausnahme
  - `statement-id`: je zugeordnetem Anforderungssatz ein Eintrag, zum Beispiel `KONF.4.4_stm`;
    in `remarks` stehen Abdeckung, Grundlage und was die Messung nicht erfasst
- `remarks`: die vorgeschlagene Abhilfe, wenn die Prüfung nicht bestanden ist

## Warum es kaum `findings` gibt

Ein `finding` erklärt einen Anforderungssatz für `satisfied` oder `not-satisfied`. Fast alle
Prüfungen decken nur einen Teil eines Satzes ab, manche beruhen auf einer Auslegung. Aus einer
bestandenen Teilmessung folgt nicht, dass die Anforderung erfüllt ist. Aus einer Abweichung in
einem Teil folgt nicht sicher das Gegenteil, etwa wenn eine Maßnahme an anderer Stelle greift.

gspp-hostcheck schreibt deshalb ein `finding` nur für Anforderungen, deren Zuordnung die Abdeckung
„voll“ hat. Alles andere bleibt Beobachtung und trägt den Bezug zum Anforderungssatz als
Eigenschaft. Das Urteil über die Anforderung fällt, wer das ISMS verantwortet, und kann die
Beobachtungen dafür als Nachweis heranziehen.

Wer je Anforderungssatz eine Liste der Messungen braucht, filtert die Beobachtungen nach der
Eigenschaft `statement-id`:

```console
$ jq -r '."assessment-results".results[0].observations[]
    | . as $o | .props[] | select(.name == "statement-id")
    | [.value, ($o.props[] | select(.name == "status") | .value), $o.title] | @tsv' ergebnis.oscal.json
```

## Prüfplan

OSCAL verlangt in Assessment Results einen Verweis auf einen Assessment Plan. Liegt keiner vor,
verweist `import-ap` auf einen Eintrag im `back-matter`, der genau das sagt. Mit
`--assessment-plan HREF` lässt sich ein vorhandener Prüfplan angeben.

## Kennungen

Die UUIDs entstehen aus Hostname, Startzeit und Kennung der Prüfung (UUID Version 5). Zwei Läufe
ergeben verschiedene Dokumente; derselbe Lauf, mehrfach ausgegeben, dasselbe.

## Gültigkeit prüfen

```console
$ python3 -m pip install jsonschema
$ python3 tools/validate_oscal.py ergebnis.oscal.json
gültig
```

Das Schema von NIST liegt unter `tests/schemas`. Es verwendet Unicode-Klassen, die Pythons
`re`-Modul nicht kennt; `tools/validate_oscal.py` ersetzt sie vor der Prüfung durch gleichwertige
Muster. Geprüft ist damit die Form des Dokuments. Die zusätzlichen Regeln, die OSCAL außerhalb des
JSON-Schemas definiert (Metaschema-Constraints), prüft dieses Werkzeug nicht.

Der Bereich `assessment_layer` der Stand-der-Technik-Bibliothek enthielt zum Katalogstand dieses
Projekts nur eine Beschreibung und noch keine Artefakte. Sobald das BSI dort Vorgaben für
Prüfergebnisse veröffentlicht, ist die Ausgabe daran anzupassen.
