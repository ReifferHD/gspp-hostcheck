# Beispiele

| Datei | Inhalt |
|---|---|
| `gspp-hostcheck.ini` | Vorlage für die Konfiguration, erzeugt mit `gspp-hostcheck init-config` |
| `demo-server/` | nachgestelltes Dateisystem eines kleinen Debian-12-Webservers; kein echtes System |
| `demo-server.ini` | Konfiguration für das Beispielsystem mit Soll-Werten und einer Ausnahme |
| `berichte/` | die Berichte, die das Werkzeug für das Beispielsystem schreibt, in allen Formaten |

Die Berichte entstehen so:

```console
$ gspp-hostcheck run --root examples/demo-server --config examples/demo-server.ini --report-dir examples/berichte
```

Weil das Beispielsystem nur aus Dateien besteht, stehen viele Prüfungen auf „nicht feststellbar“.
Auf einem laufenden System mit Root-Rechten ist dieser Anteil deutlich kleiner.
