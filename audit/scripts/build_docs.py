#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Génère les versions HTML et PDF des livrables Markdown du projet d'audit.

Prérequis : Python 3, `markdown` et `weasyprint`.
Usage : depuis la racine du package, `python3 audit/scripts/build_docs.py`.
Les tableaux larges (journal, index, grille, plan) sont générés en A4 paysage.
"""
import html
import re
from pathlib import Path

import markdown
from weasyprint import HTML

# Racine du package : audit/scripts/build_docs.py -> parents[2]
BASE = Path(__file__).resolve().parents[2]

CSS = r"""
@page {
  size: A4;
  margin: 20mm 17mm 18mm 17mm;
  @top-left {
    content: string(doc-title);
    font-family: "Adwaita Sans", "Nimbus Sans", sans-serif;
    font-size: 7.5pt;
    color: #6b7a8c;
  }
  @top-right {
    content: "Audit Juice Shop v20.5.0 — v1.1";
    font-family: "Adwaita Sans", "Nimbus Sans", sans-serif;
    font-size: 7.5pt;
    color: #6b7a8c;
  }
  @bottom-center {
    content: counter(page) " / " counter(pages);
    font-family: "Adwaita Sans", "Nimbus Sans", sans-serif;
    font-size: 8pt;
    color: #6b7a8c;
  }
}
@page :first {
  @top-left { content: none; }
  @top-right { content: none; }
}
html { font-size: 10.2pt; }
body {
  font-family: "Adwaita Sans", "Nimbus Sans", sans-serif;
  color: #1d2733;
  line-height: 1.5;
  text-align: left;
  hyphens: auto;
}
h1, h2, h3, h4 {
  font-family: "Adwaita Sans", "Nimbus Sans", sans-serif;
  color: #0f2a44;
  line-height: 1.22;
  page-break-after: avoid;
}
h1 {
  font-size: 20pt;
  margin: 0 0 8mm 0;
  padding-bottom: 2.5mm;
  border-bottom: 2.2pt solid #0f2a44;
  string-set: doc-title content();
  page-break-before: always;
}
h1:first-of-type { page-break-before: avoid; }
h2 {
  font-size: 14pt;
  margin: 8mm 0 3mm 0;
  padding-bottom: 1.2mm;
  border-bottom: 0.6pt solid #c7d2de;
}
h3 { font-size: 11.6pt; margin: 5.5mm 0 2mm 0; }
h4 { font-size: 10.4pt; margin: 4mm 0 1.5mm 0; }
p { margin: 0 0 2.6mm 0; orphans: 2; widows: 2; }
ul, ol { margin: 0 0 2.8mm 0; padding-left: 5.5mm; }
li { margin-bottom: 0.8mm; }
strong { color: #0c2237; }
a { color: #165a92; text-decoration: none; }
hr { border: none; border-top: 0.6pt solid #d5dde6; margin: 5mm 0; }
blockquote {
  margin: 3mm 0;
  padding: 2.4mm 4mm;
  border-left: 3pt solid #c8963e;
  background: #fbf7ee;
  color: #3c4652;
}
blockquote p:last-child { margin-bottom: 0; }
code {
  font-family: "Adwaita Mono", "Nimbus Mono PS", monospace;
  font-size: 8.6pt;
  background: #eef2f6;
  padding: 0.2mm 1mm;
  border-radius: 1.2mm;
  word-wrap: break-word;
}
pre {
  background: #f4f6f9;
  border: 0.5pt solid #d8e0e8;
  border-radius: 1.5mm;
  padding: 2.6mm 3mm;
  margin: 2.5mm 0 3.5mm 0;
  white-space: pre-wrap;
  word-wrap: break-word;
  page-break-inside: avoid;
}
pre code { background: none; padding: 0; font-size: 8.2pt; line-height: 1.35; }
table {
  width: 100%;
  border-collapse: collapse;
  margin: 2.5mm 0 4mm 0;
  font-size: 8.1pt;
  line-height: 1.35;
}
thead { display: table-header-group; }
th {
  background: #0f2a44;
  color: #ffffff;
  font-weight: bold;
  text-align: left;
  padding: 1.6mm 1.6mm;
  border: 0.4pt solid #0f2a44;
  vertical-align: bottom;
}
td {
  padding: 1.3mm 1.6mm;
  border: 0.4pt solid #c9d3de;
  vertical-align: top;
}
tbody tr:nth-child(even) td { background: #f5f8fb; }
tr { page-break-inside: avoid; }
td, th { hyphens: manual; }
td:nth-child(11), th:nth-child(11) { min-width: 18mm; }
img { max-width: 100%; }
.page-break { page-break-before: always; }
.cover {
  page-break-after: always;
  padding-top: 30mm;
}
.cover .kicker {
  font-size: 10pt;
  letter-spacing: 1.6pt;
  text-transform: uppercase;
  color: #b07a1e;
  margin-bottom: 4mm;
}
.cover h1 {
  page-break-before: avoid;
  font-size: 30pt;
  border-bottom: 3pt solid #0f2a44;
  margin-bottom: 6mm;
  string-set: doc-title content();
}
.cover .subtitle { font-size: 15pt; color: #41556b; margin-bottom: 18mm; }
.cover .meta { font-size: 10.5pt; color: #253548; }
.cover .meta td { border: none; padding: 1.2mm 0; background: none !important; }
.cover .meta td:first-child { width: 42mm; color: #6b7a8c; }
.toc { page-break-after: always; }
.toc ul { list-style: none; padding-left: 0; }
.toc ul ul { padding-left: 6mm; }
.toc a { color: #1d2733; }
.toc li { margin: 1mm 0; }
.small { font-size: 8.5pt; color: #5a6978; }
"""

TEMPLATE = """<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>{css}</style>
</head>
<body>
{body}
</body>
</html>
"""


def strip_leading_title(text: str) -> str:
    """Supprime le bloc de titre Markdown quand une couverture HTML est générée."""
    lines = text.splitlines()
    for i, line in enumerate(lines[:12]):
        if line.strip() == "---":
            return "## Fiche documentaire\n\n" + "\n".join(lines[i + 1:]).lstrip("\n")
    return text


def md_to_html(text: str) -> str:
    return markdown.markdown(
        text,
        extensions=["tables", "fenced_code", "sane_lists", "attr_list", "md_in_html", "toc"],
        output_format="html5",
    )


def build(md_path: Path, title: str, cover: dict | None = None, landscape: bool = False) -> None:
    text = md_path.read_text(encoding="utf-8")
    if cover:
        text = strip_leading_title(text)
    body = md_to_html(text)
    css = CSS
    if landscape:
        css = css.replace("size: A4;", "size: A4 landscape;").replace(
            "margin: 20mm 17mm 18mm 17mm;", "margin: 16mm 14mm 15mm 14mm;"
        )
    if cover:
        meta_rows = "".join(
            f"<tr><td>{html.escape(k)}</td><td>{html.escape(v)}</td></tr>" for k, v in cover["meta"].items()
        )
        body = (
            f'<section class="cover">'
            f'<div class="kicker">{html.escape(cover["kicker"])}</div>'
            f'<h1>{html.escape(cover["title"])}</h1>'
            f'<div class="subtitle">{html.escape(cover["subtitle"])}</div>'
            f'<table class="meta">{meta_rows}</table>'
            f"</section>" + body
        )
    doc = TEMPLATE.format(title=html.escape(title), css=css, body=body)
    html_path = md_path.with_suffix(".html")
    pdf_path = md_path.with_suffix(".pdf")
    html_path.write_text(doc, encoding="utf-8")
    HTML(string=doc, base_url=str(md_path.parent)).write_pdf(str(pdf_path))
    print(f"OK  {pdf_path.relative_to(BASE)}  ({pdf_path.stat().st_size // 1024} Ko)")


def format_finding_metadata(text: str) -> str:
    """Transforme l'en-tête de fiche en liste Markdown pour une lecture nette."""
    lines = text.splitlines()
    out = []
    in_header = True
    for line in lines:
        if in_header and line.startswith("## "):
            in_header = False
        if in_header and line.startswith("**") and not line.startswith("###"):
            line = "- " + line
        out.append(line)
    return "\n".join(out)


def build_compiled() -> None:
    """Compile les 20 fiches en un seul PDF."""
    findings = sorted((BASE / "audit/findings").glob("F[0-9][0-9]_*.md"))
    parts = [
        "# Constats d'audit — fiches F01 à F20\n\n"
        "**OWASP Juice Shop v20.5.0 — `http://127.0.0.1:3000`**  \n"
        "Version 1.1 — 10 décembre 2026  \n"
        "16 constats confirmés, 2 partiels (F02, F11), 1 hypothèse (F19), 1 contrôle négatif (F20).\n"
    ]
    for f in findings:
        parts.append('<div class="page-break"></div>\n\n' + format_finding_metadata(f.read_text(encoding="utf-8")))
    tmp = BASE / "audit/findings/_compiled.md"
    tmp.write_text("\n\n".join(parts), encoding="utf-8")
    try:
        build_compiled_pdf(tmp)
    finally:
        tmp.unlink(missing_ok=True)


def build_compiled_pdf(md_path: Path) -> None:
    text = md_path.read_text(encoding="utf-8")
    body = md_to_html(text)
    doc = TEMPLATE.format(title="Constats d'audit — fiches F01 à F20", css=CSS, body=body)
    html_path = BASE / "audit/findings/constats_compiles.html"
    pdf_path = BASE / "audit/findings/constats_compiles.pdf"
    html_path.write_text(doc, encoding="utf-8")
    HTML(string=doc, base_url=str(md_path.parent)).write_pdf(str(pdf_path))
    print(f"OK  {pdf_path.relative_to(BASE)}  ({pdf_path.stat().st_size // 1024} Ko)")


if __name__ == "__main__":
    date = "10 décembre 2026"
    build(
        BASE / "rapport/rapport_audit.md",
        "Rapport d'audit — OWASP Juice Shop v20.5.0",
        {
            "kicker": "Module Cybersécurité et audit de sécurité — Sujet I.1",
            "title": "Rapport d'audit de sécurité applicative",
            "subtitle": "OWASP Juice Shop v20.5.0 — audit web et API avec Caido et Burp Suite",
            "meta": {
                "Cible": "http://127.0.0.1:3000 (laboratoire local)",
                "Version": "1.1 — " + date,
                "Auditeur": "[Nom Prénom]",
                "Établissement": "[Établissement / filière]",
                "Confidentialité": "Usage pédagogique — données synthétiques",
            },
        },
    )
    build(
        BASE / "theorique/dossier_theorique.md",
        "Dossier théorique — audit web et API",
        {
            "kicker": "Module Cybersécurité et audit de sécurité — Sujet I.1",
            "title": "Dossier théorique",
            "subtitle": "Audit de sécurité des applications web et API avec Caido et Burp Suite",
            "meta": {
                "Auteur": "[Nom Prénom]",
                "Établissement": "[Établissement / filière]",
                "Version": "1.0 — " + date,
                "Cible d'application": "OWASP Juice Shop v20.5.0",
            },
        },
    )
    build(
        BASE / "soutenance/support_soutenance.md",
        "Support de soutenance — audit Juice Shop",
        {
            "kicker": "Module Cybersécurité et audit de sécurité — Sujet I.1",
            "title": "Support de soutenance",
            "subtitle": "Audit de OWASP Juice Shop v20.5.0 avec Caido et Burp Suite",
            "meta": {
                "Présentateur": "[Nom Prénom]",
                "Établissement": "[Établissement / filière]",
                "Durée": "12 min + 3 min de démonstration + 5 min de questions",
                "Version": "1.1 — " + date,
            },
        },
    )
    build(BASE / "audit/journal_tests.md", "Journal de test — OWASP Juice Shop v20.5.0", landscape=True)
    build(BASE / "audit/findings/index.md", "Index des constats — OWASP Juice Shop v20.5.0", landscape=True)
    build(BASE / "audit/grille_conformite.md", "Grille de conformité — OWASP Juice Shop v20.5.0", landscape=True)
    build(BASE / "audit/plan_remediation.md", "Plan de remédiation — OWASP Juice Shop v20.5.0", landscape=True)
    build(BASE / "README.md", "Projet d'audit — index des livrables")
    build(BASE / "RESTE_A_FAIRE.md", "Ce qui reste à faire")
    build_compiled()
    print("Terminé.")
