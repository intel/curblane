# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
"""
Renders a Markdown document (docs/nemo-comparison.md, docs/entity-models.md, ...) to a PDF with headless Chrome or Edge, for
people who read documents rather than repositories. PDFs are not kept in the repository: build one when you need it.

  pip install markdown-it-py
  python scripts/md_to_pdf.py docs/nemo-comparison.md                  # writes nemo-comparison.pdf here
  python scripts/md_to_pdf.py docs/entity-models.md --out models.pdf --note "generated from measurements"

Links to other files in the repository would be dead in a PDF, so they are flattened to their text; links within the document
(the table of contents) keep working. The commit the document was last changed in is stamped on the first page, with `--note`
after it.
"""
import argparse
import base64
import html
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

try:
    from markdown_it import MarkdownIt
except ImportError:
    sys.exit("md_to_pdf needs markdown-it-py: pip install markdown-it-py")

CSS = """
@page { size: A4; margin: 16mm 14mm 18mm 14mm;
        @bottom-center { content: counter(page) " / " counter(pages); font: 8pt sans-serif; color: #666; } }
* { box-sizing: border-box; }
body { font: 9.5pt/1.45 "Segoe UI", Arial, sans-serif; color: #1a1a1a; }
h1 { font-size: 20pt; margin: 0 0 4pt; border-bottom: 2px solid #0068b5; padding-bottom: 4pt; }
h2 { font-size: 14pt; margin: 18pt 0 6pt; color: #0068b5; border-bottom: 1px solid #ccd; padding-bottom: 2pt; break-after: avoid; }
h3 { font-size: 11.5pt; margin: 14pt 0 4pt; break-after: avoid; }
p { margin: 5pt 0; } li { margin: 2pt 0; }
code { font: 8.5pt Consolas, monospace; background: #f1f3f5; padding: 0 2pt; border-radius: 2pt; word-break: break-all; }
pre { background: #f1f3f5; padding: 6pt; font: 8pt Consolas, monospace; white-space: pre-wrap; border-radius: 3pt; }
pre code { background: none; padding: 0; }
table { border-collapse: collapse; width: 100%; margin: 6pt 0 9pt; font-size: 7.8pt; break-inside: avoid; }
th, td { border: 1px solid #c9ced6; padding: 2.5pt 4pt; vertical-align: top; text-align: left; overflow-wrap: break-word; }
th { background: #e8eef6; }
tr:nth-child(even) td { background: #fafbfc; }
img { display: block; max-width: 100%; margin: 8pt 0; break-inside: avoid; }
/* a section named like a tile of docs/img/guardrail-areas.svg takes that tile's colour */
h2#prompt-injection { color: #0068B5; border-bottom: 2px solid #0068B5; }
h2#shell-protection { color: #00928F; border-bottom: 2px solid #00928F; }
h2#intent-alignment { color: #6B4FBB; border-bottom: 2px solid #6B4FBB; }
h2#action-gating { color: #D96F00; border-bottom: 2px solid #D96F00; }
h2#pii-and-secrets { color: #C72F68; border-bottom: 2px solid #C72F68; }
h2#output-safety, h2#output-safety-warnings { color: #1E8F4E; border-bottom: 2px solid #1E8F4E; }
h2#approval-and-audit { color: #00285A; border-bottom: 2px solid #00285A; }
a { color: #0068b5; text-decoration: none; }
.stamp { font-size: 8pt; color: #666; margin-bottom: 10pt; }
"""


def slug(text: str) -> str:
    text = re.sub(r"<[^>]+>|[`*_]", "", text).strip().lower()
    return re.sub(r"[^\w\s-]", "", text).replace(" ", "-")


def _embed_image(m, base: Path) -> str:
    """A relative image path becomes a data URI, so the PDF does not depend on where the HTML was written."""
    ref = m.group(1)
    if re.match(r"^(https?:|data:)", ref):
        return m.group(0)
    path = (base / ref).resolve()
    kinds = {".svg": "image/svg+xml", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg"}
    if path.suffix.lower() not in kinds or not path.is_file():
        sys.exit(f"md_to_pdf: image not found or not a supported type: {ref}")
    data = base64.b64encode(path.read_bytes()).decode("ascii")
    return f'<img src="data:{kinds[path.suffix.lower()]};base64,{data}"'


def find_browser() -> str:
    for p in (r"C:\Program Files\Google\Chrome\Application\chrome.exe",
              r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
              r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
              "/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser"):
        if Path(p).exists():
            return p
    found = shutil.which("chrome") or shutil.which("google-chrome") or shutil.which("msedge") or shutil.which("chromium")
    if not found:
        sys.exit("no Chrome, Edge or Chromium found")
    return found


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("inp", help="the Markdown file")
    ap.add_argument("--out", help="the PDF (default: the document's name, .pdf, in the current directory)")
    ap.add_argument("--note", default="", help="a line after the source stamp on the first page")
    args = ap.parse_args()
    src = Path(args.inp)
    args.out = args.out or src.stem + ".pdf"
    text = src.read_text(encoding="utf8")
    # links to files: keep the text, drop the link (a PDF cannot follow a repository path)
    # (an image `![alt](path)` is not a link: it is kept, and embedded below)
    text = re.sub(r"(?<!!)\[([^\]]+)\]\((?!#|https?://)[^)]*\)", r"\1", text)
    md = MarkdownIt("commonmark").enable("table")
    tokens = md.parse(text)
    for i, t in enumerate(tokens):
        if t.type == "heading_open":
            t.attrSet("id", slug(tokens[i + 1].content))
    body = md.renderer.render(tokens, md.options, {})
    body = re.sub(r'<img src="([^"]+)"', lambda m: _embed_image(m, src.parent), body)
    try:
        commit = subprocess.run(["git", "-C", str(src.parent), "log", "-1", "--format=%h %cs", "--", src.name],
                                capture_output=True, text=True).stdout.strip()
    except OSError:
        commit = ""
    stamp = f'<div class="stamp">Source: {html.escape(src.name)}' + (f" at commit {html.escape(commit)}" if commit else "") + \
            (f" &middot; {html.escape(args.note)}" if args.note else "") + "</div>"
    body = body.replace("</h1>", "</h1>" + stamp, 1)
    page = f'<!doctype html><html><head><meta charset="utf-8"><title>{html.escape(src.stem)}</title><style>{CSS}</style></head><body>{body}</body></html>'
    with tempfile.TemporaryDirectory() as d:
        h = Path(d) / "report.html"
        h.write_text(page, encoding="utf8")
        out = Path(args.out).resolve()
        subprocess.run([find_browser(), "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
                        f"--print-to-pdf={out}", h.as_uri()], check=True, capture_output=True, timeout=120)
    print("wrote", out, out.stat().st_size, "bytes")


if __name__ == "__main__":
    main()
