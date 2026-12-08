# Beispielsystem „web01“

Dieses Verzeichnis ist **kein echtes System**, sondern ein von Hand zusammengestelltes Dateisystem
mit typischen Einstellungen eines kleinen Debian-12-Webservers. Es dient dazu, gspp-hostcheck ohne
Root-Rechte und ohne eigenen Server auszuprobieren:

    gspp-hostcheck run --root examples/demo-server --config examples/demo-server.ini

Im Modus `--root` führt das Werkzeug keine Kommandos aus. Alles, was nur ein laufendes System
zeigt (geladene Firewall-Regeln, offene Ports, ausstehende Updates, Datenträger), erscheint deshalb
als „nicht feststellbar“. Units gelten als eingeschaltet, wenn sie unter
`etc/systemd/system/*.wants/` eingetragen sind.

Adressen aus 192.0.2.0/24 und Namen unter example.org sind Dokumentationswerte. Die Einträge in
`etc/shadow` sind keine Passwort-Hashes.
