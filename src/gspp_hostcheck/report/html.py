"""Bericht als eine eigenständige HTML-Datei (ohne externe Ressourcen)."""
from __future__ import annotations

from datetime import datetime, timedelta
from html import escape as e
from typing import List

from ..catalog import Catalog
from ..model import Run, Status
from .common import (
    DISCLAIMER,
    SYMBOL,
    basis_label,
    catalog_line,
    check_counts,
    host_line,
    REQUIREMENT_NOTE,
    requirement_counts,
    requirement_label,
    requirement_summary_line,
    requirement_symbol,
    run_notes,
    sorted_outcomes,
    status_label,
)

CSS = """
:root{--bg:#fbfaf7;--fg:#1d1c1a;--muted:#6b6862;--line:#dedad2;--card:#fff;
--pass:#1f7a4d;--fail:#b3261e;--unknown:#8a6100;--na:#6b6862;--accept:#1e5f8a}
@media (prefers-color-scheme:dark){:root{--bg:#161614;--fg:#eceae4;--muted:#a09c94;--line:#34322e;--card:#1f1e1b;
--pass:#5cc38d;--fail:#ff8a80;--unknown:#e2b340;--na:#a09c94;--accept:#7fbde6}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:62rem;margin:0 auto;padding:2rem 1.25rem 4rem}
h1{font-size:1.7rem;line-height:1.2;margin:0 0 .4rem;text-wrap:balance}
h2{font-size:1.2rem;margin:2.4rem 0 .8rem;padding-bottom:.3rem;border-bottom:1px solid var(--line)}
p,li{max-width:70ch}
.meta{color:var(--muted);font-size:.92rem;margin:.15rem 0}
.note{border-left:3px solid var(--unknown);padding:.5rem .9rem;margin:1rem 0;background:var(--card)}
.disclaimer{border:1px solid var(--line);border-radius:.5rem;padding:.8rem 1rem;margin:1.2rem 0;background:var(--card);
font-size:.92rem;color:var(--muted)}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(9.5rem,1fr));gap:.7rem;margin:1rem 0}
.tile{background:var(--card);border:1px solid var(--line);border-radius:.5rem;padding:.7rem .9rem}
.tile b{display:block;font-size:1.7rem;line-height:1.1;font-variant-numeric:tabular-nums}
.tile span{font-size:.85rem;color:var(--muted)}
.s-erfuellt{color:var(--pass)}.s-nicht_erfuellt{color:var(--fail)}.s-nicht_feststellbar{color:var(--unknown)}
.s-nicht_anwendbar{color:var(--na)}.s-ausnahme{color:var(--accept)}
.scroll{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:.92rem;background:var(--card)}
th,td{text-align:left;padding:.45rem .6rem;border-bottom:1px solid var(--line);vertical-align:top}
th{font-weight:600;color:var(--muted);white-space:nowrap}
td.id{white-space:nowrap;font-variant-numeric:tabular-nums}
code{font:0.86em ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;overflow-wrap:anywhere}
details{background:var(--card);border:1px solid var(--line);border-radius:.5rem;margin:.55rem 0}
summary{cursor:pointer;padding:.6rem .9rem;display:flex;gap:.6rem;align-items:baseline;flex-wrap:wrap}
summary .state{font-weight:600;white-space:nowrap}
summary .cid{color:var(--muted);font-size:.85rem;margin-left:auto}
.body{padding:0 .9rem .8rem;border-top:1px solid var(--line)}
.body h3{font-size:.95rem;margin:1rem 0 .3rem}
.body ul{margin:.3rem 0;padding-left:1.2rem}
.stmt{font-style:italic}
footer{margin-top:3rem;color:var(--muted);font-size:.85rem}
.why{border:0;background:none;margin:.6rem 0 0}
.why>summary{padding:.2rem 0;color:var(--muted);font-size:.9rem;display:block}
.why>summary::before{content:"▸ "}.why[open]>summary::before{content:"▾ "}
.why .body{border:0;padding:0}
.lead{color:var(--muted);margin:.2rem 0 0}
a{color:inherit}
@media print{details{break-inside:avoid}body{background:#fff}}
"""


SHORT_DISCLAIMER = "Hilfsmittel, kein Zertifikat. Die Zuordnung zu Anforderungen ist nicht vom BSI geprüft."


def _lead(run: Run) -> str:
    host = run.host
    parts = [f"{host.os_name} {host.os_version}".strip()]
    try:
        when = datetime.fromisoformat(run.started)
        stamp = when.strftime("%d.%m.%Y, %H:%M")
        if when.utcoffset() == timedelta(0):
            stamp += " UTC"
        parts.append(f"geprüft am {stamp}")
    except ValueError:
        parts.append(f"geprüft {run.started}")
    return " · ".join(parts)


def _tile(count: int, label: str, css: str) -> str:
    return f'<div class="tile"><b class="{css}">{count}</b><span>{e(label)}</span></div>'


def render(run: Run, catalog: Catalog, **_: object) -> str:
    counts = check_counts(run)
    req_counts = requirement_counts(run)
    out: List[str] = []
    out.append("<!DOCTYPE html>")
    out.append('<html lang="de"><head><meta charset="utf-8">')
    out.append('<meta name="viewport" content="width=device-width, initial-scale=1">')
    out.append(f"<title>Grundschutz++-Prüfbericht: {e(run.host.hostname)}</title>")
    out.append(f"<style>{CSS}</style></head><body><main>")
    out.append(f"<h1>Prüfbericht {e(run.host.hostname)}</h1>")
    out.append(f'<p class="lead">{e(_lead(run))}</p>')
    for note in run_notes(run):
        out.append(f'<p class="note">{e(note)}</p>')

    out.append('<div class="tiles">')
    out.append(_tile(counts["nicht_erfuellt"], "nicht erfüllt", "s-nicht_erfuellt"))
    out.append(_tile(counts["nicht_feststellbar"], "nicht feststellbar", "s-nicht_feststellbar"))
    out.append(_tile(counts["erfuellt"], "erfüllt", "s-erfuellt"))
    out.append(_tile(counts["nicht_anwendbar"], "nicht anwendbar", "s-nicht_anwendbar"))
    if counts["ausnahmen"]:
        out.append(_tile(counts["ausnahmen"], "mit dokumentierter Ausnahme", "s-ausnahme"))
    out.append("</div>")
    out.append(f'<p class="meta">{e(SHORT_DISCLAIMER)} <a href="#hinweis">Mehr dazu</a></p>')

    out.append("<h2>Befunde</h2>")
    for outcome in sorted_outcomes(run):
        result = outcome.result
        accepted = outcome.accepted_reason is not None
        css = "s-ausnahme" if accepted else f"s-{result.status.value}"
        is_open = " open" if result.status is Status.FAIL and not accepted else ""
        out.append(f'<details class="check" id="{e(outcome.check.id)}"{is_open}><summary>')
        out.append(f'<span class="state {css}">{SYMBOL[result.status]} {e(status_label(outcome))}</span>')
        out.append(f"<span>{e(outcome.check.title)}</span>")
        out.append(f'<span class="cid"><code>{e(outcome.check.id)}</code></span></summary><div class="body">')
        out.append(f"<p><strong>Befund:</strong> {e(result.summary)}</p>")
        if accepted:
            out.append(f"<p><strong>Dokumentierte Ausnahme:</strong> {e(str(outcome.accepted_reason))}</p>")
        if outcome.check.heuristic:
            out.append("<p>Art: Suche nach bekannten Produkten oder Mustern; ein Negativbefund ist ein Indiz.</p>")
        if result.evidence:
            out.append("<h3>Belege</h3><ul>")
            out += [f"<li><code>{e(item)}</code></li>" for item in result.evidence]
            out.append("</ul>")
        if result.remediation and result.status is not Status.PASS:
            out.append(f"<h3>Abhilfe</h3><p>{e(result.remediation)}</p>")
        controls = ", ".join(m.control for m in outcome.check.mappings)
        out.append(f'<details class="why"><summary>Zugeordnete Anforderung: {e(controls)}</summary><div class="body"><ul>')
        for mapping in outcome.check.mappings:
            entry = catalog.get(mapping.control)
            out.append(
                f"<li><strong>{e(mapping.control)} {e(entry.title)}</strong> ({e(entry.modal)}, Stufe {e(entry.level)})"
                f'<br><span class="stmt">„{e(entry.statement)}“</span>'
                f"<br>Abdeckung: {e(mapping.coverage)} · Grundlage: {e(basis_label(mapping.basis))}"
                f"<br>Begründung: {e(mapping.rationale)}"
                + (f"<br>Nicht erfasst: {e(mapping.not_seen)}" if mapping.not_seen else "")
                + "</li>"
            )
        out.append("</ul></div></details></div></details>")

    out.append("<h2>Ergebnis je Anforderung</h2>")
    out.append(
        f'<p class="meta">Berührte Anforderungen: {len(run.requirements)} · '
        f"{e(requirement_summary_line(req_counts))}</p>"
    )
    out.append('<div class="scroll"><table><thead><tr><th>Anforderung</th><th>Titel</th><th>Verbindlichkeit</th>'
               "<th>Ergebnis der Messung</th><th>Abdeckung</th><th>Prüfungen</th></tr></thead><tbody>")
    for req in run.requirements:
        entry = catalog.get(req.control)
        css = "s-ausnahme" if req.accepted else f"s-{req.status.value}"
        checks = ", ".join(f'<a href="#{e(o.check.id)}"><code>{e(o.check.id)}</code></a>' for o in req.outcomes)
        out.append(
            f'<tr><td class="id">{e(req.control)}</td><td>{e(entry.title)}</td><td>{e(entry.modal)}</td>'
            f'<td class="{css}">{requirement_symbol(req)} {e(requirement_label(req))}</td>'
            f"<td>{e(req.coverage)}</td><td>{checks}</td></tr>"
        )
    out.append("</tbody></table></div>")
    out.append(
        f'<p class="meta">{e(REQUIREMENT_NOTE)}</p>'
    )

    out.append(f'<h2 id="hinweis">Über diesen Bericht</h2>')
    out.append(f'<p class="meta">{e(host_line(run))}</p>')
    out.append(f'<p class="meta">Prüfzeitraum {e(run.started)} bis {e(run.finished)} · gspp-hostcheck {e(run.tool_version)}</p>')
    out.append(f'<p class="meta">Katalog: {e(catalog_line(run, catalog))}</p>')
    out.append(f'<p class="disclaimer">{e(DISCLAIMER)}</p>')
    out.append(
        "<footer><p>Anforderungstexte: © Bundesamt für Sicherheit in der Informationstechnik (BSI), "
        f'<a href="{e(catalog.source_url)}">Stand-der-Technik-Bibliothek</a>, Lizenz CC BY-SA 4.0. '
        "Platzhalter in geschweiften Klammern legt die Institution fest.</p></footer>"
    )
    out.append("</main></body></html>")
    return "\n".join(out) + "\n"
