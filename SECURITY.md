# Sicherheitslücken melden

gspp-hostcheck läuft häufig mit Root-Rechten. Fehler, durch die das Werkzeug

- etwas am geprüften System verändert,
- Kommandos ausführt, die nicht in `READ_ONLY_COMMANDS` stehen,
- im Modus `--root` Dateien außerhalb des angegebenen Ordners liest,
- durch präparierte Dateien des geprüften Systems zu Code-Ausführung gebracht wird oder
- „erfüllt“ meldet, obwohl es nicht hinsehen konnte,

sind Sicherheitslücken.

Bitte nicht als öffentliches Issue melden, sondern vertraulich über die Funktion
**„Report a vulnerability“** im Reiter *Security* dieses Repositorys. Hilfreich sind Version,
Distribution und eine möglichst kleine Nachstellung.

Eine Antwort gibt es in der Regel binnen einer Woche. Behobene Lücken werden im
[CHANGELOG](CHANGELOG.md) genannt.

Unterstützt wird jeweils die neueste veröffentlichte Version.
