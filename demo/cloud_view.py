#!/usr/bin/env python3
"""Cloud view: one HTML page that shows what left the machine and what stayed.

    python3 demo/cloud_view.py --project ~/shield-test --open

Reads the state Matrix Shield keeps for a project (shadow copy, vault, sent.log; see shield_run.py)
and writes <state>/cloud_view.html:
  - left: the line as it is on your machine, sensitive values highlighted
  - right: the same line as the model received it, placeholders highlighted
  - below: the conversation exactly as it was sent and answered
The page is a local file. It contains the real values, so it is for your screen, not for sharing.
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import re
import webbrowser
from pathlib import Path

PLACEHOLDER = re.compile(r"<SECRET_(\d+)>")
SKIP = {".git", "node_modules", ".venv", "venv", "__pycache__", ".idea"}

CSS = """
:root{--bg:#f6f5f1;--card:#fff;--ink:#1c1b19;--mute:#6b6862;--line:#e3e0d8;--real:#ffe1dc;--realink:#a3180a;
--ph:#dcefe2;--phink:#0d6b32;--accent:#6b3fd4}
@media(prefers-color-scheme:dark){:root:not([data-theme=light]){--bg:#17171a;--card:#202024;--ink:#ececec;--mute:#9a98a0;
--line:#34343b;--real:#4a1f1b;--realink:#ffb4aa;--ph:#17382a;--phink:#8fe0ae;--accent:#b79bff}}
:root[data-theme=dark]{--bg:#17171a;--card:#202024;--ink:#ececec;--mute:#9a98a0;--line:#34343b;--real:#4a1f1b;
--realink:#ffb4aa;--ph:#17382a;--phink:#8fe0ae;--accent:#b79bff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 -apple-system,Segoe UI,Inter,sans-serif}
main{max-width:1180px;margin:0 auto;padding:28px 16px 60px}h1{font-size:26px;margin:0 0 4px}
h2{font-size:17px;margin:34px 0 10px}.sub{color:var(--mute);margin:0 0 22px}
.stats{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:8px}
.stat{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 16px;min-width:150px}
.stat b{display:block;font-size:24px;color:var(--accent)}.stat span{color:var(--mute);font-size:13px}
.file{background:var(--card);border:1px solid var(--line);border-radius:10px;margin:0 0 14px;overflow:hidden}
.file h3{margin:0;padding:9px 14px;font:600 13px ui-monospace,Menlo,monospace;border-bottom:1px solid var(--line)}
.cols{display:grid;grid-template-columns:1fr 1fr}.cols>div{min-width:0}
.head{padding:6px 14px;font-size:12px;color:var(--mute);border-bottom:1px solid var(--line);text-transform:uppercase;letter-spacing:.04em}
.cols>div+div{border-left:1px solid var(--line)}
pre{margin:0;padding:10px 14px;font:12.5px/1.65 ui-monospace,Menlo,monospace;white-space:pre-wrap;word-break:break-all}
.n{color:var(--mute);user-select:none;display:inline-block;width:2.6em}
.real{background:var(--real);color:var(--realink);border-radius:3px;padding:0 2px}
.ph{background:var(--ph);color:var(--phink);border-radius:3px;padding:0 2px;font-weight:600}
.log{background:var(--card);border:1px solid var(--line);border-radius:10px}
.note{color:var(--mute);font-size:13px;margin-top:6px}
@media(max-width:760px){.cols{grid-template-columns:1fr}.cols>div+div{border-left:0;border-top:1px solid var(--line)}}
"""


def state_dir(project: Path, state: Path | None) -> Path:
    if state:
        return state
    ident = hashlib.sha256(str(project).encode()).hexdigest()[:8]
    return Path.home() / ".shield" / f"{re.sub(r'[^A-Za-z0-9_.-]', '_', project.name)}-{ident}"


def mark(text: str, mapping: dict, real: bool) -> str:
    """Escape one sanitized line and highlight placeholders (or the real values that stand behind them)."""
    out, last = [], 0
    for m in PLACEHOLDER.finditer(text):
        ph = m.group(0)
        if ph not in mapping:
            continue
        out.append(html.escape(text[last:m.start()]))
        out.append(f'<span class="real">{html.escape(mapping[ph])}</span>' if real else f'<span class="ph">{html.escape(ph)}</span>')
        last = m.end()
    out.append(html.escape(text[last:]))
    return "".join(out)


def build(project: Path, state: Path) -> str:
    shadow = state / "shadow"
    mapping = json.loads((state / "mapping.json").read_text(encoding="utf-8"))
    files, used = [], set()
    for p in sorted(shadow.rglob("*")):
        if not p.is_file() or any(part in SKIP for part in p.parts):
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        rows = [(i, line) for i, line in enumerate(text.split("\n"), 1)
                if any(m.group(0) in mapping for m in PLACEHOLDER.finditer(line))]
        if rows:
            files.append((p.relative_to(shadow), rows))
            used.update(m.group(0) for _, line in rows for m in PLACEHOLDER.finditer(line) if m.group(0) in mapping)

    sent = "".join(p.read_text(encoding="utf-8", errors="replace") for p in shadow.rglob("*")
                   if p.is_file() and not any(part in SKIP for part in p.parts))
    if (state / "sent.log").exists():
        sent += (state / "sent.log").read_text(encoding="utf-8", errors="replace")
    leaked = sum(1 for v in set(mapping.values()) if len(v) >= 6 and v in sent)

    parts = [f"<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
             f"<title>Matrix Shield cloud view</title><style>{CSS}</style></head><body><main>",
             "<h1>Matrix Shield: cloud view</h1>",
             f"<p class='sub'>Project <b>{html.escape(project.name)}</b>. Left is your machine, right is everything the model could read.</p>",
             "<div class='stats'>",
             f"<div class='stat'><b>{len(used)}</b><span>values masked</span></div>",
             f"<div class='stat'><b>{len(files)}</b><span>files with masked values</span></div>",
             f"<div class='stat'><b>{leaked}</b><span>vault values found in what was sent</span></div>", "</div>"]
    parts.append("<h2>Files</h2>")
    for rel, rows in files:
        left = "\n".join(f"<span class='n'>{i}</span>{mark(line, mapping, True)}" for i, line in rows)
        right = "\n".join(f"<span class='n'>{i}</span>{mark(line, mapping, False)}" for i, line in rows)
        parts.append(f"<div class='file'><h3>{html.escape(str(rel))}</h3><div class='cols'>"
                     f"<div><div class='head'>On your machine</div><pre>{left}</pre></div>"
                     f"<div><div class='head'>Sent to the model</div><pre>{right}</pre></div></div></div>")
    if not files:
        parts.append("<p class='note'>No masked values in the shadow copy.</p>")
    log = state / "sent.log"
    if log.exists():
        text = log.read_text(encoding="utf-8", errors="replace").strip()
        parts.append("<h2>Conversation as sent and answered</h2>"
                     f"<div class='log'><pre>{mark(text[-12000:], mapping, False)}</pre></div>"
                     "<p class='note'>Placeholders in the model's answer are replaced by the real values only on your machine.</p>")
    parts.append("<p class='note'>Only lines with masked values are shown. This page holds real values: keep it local.</p></main></body></html>")
    return "".join(parts)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--project", required=True, type=Path)
    ap.add_argument("--state", type=Path)
    ap.add_argument("--open", action="store_true", help="open the page in the browser")
    args = ap.parse_args()
    project = args.project.expanduser().resolve()
    state = state_dir(project, args.state)
    if not (state / "mapping.json").exists():
        raise SystemExit(f"No Matrix Shield state for {project} in {state}. Run the agent or demo/shield_run.py first.")
    out = state / "cloud_view.html"
    out.write_text(build(project, state), encoding="utf-8")
    print(out)
    if args.open:
        webbrowser.open(out.as_uri())


if __name__ == "__main__":
    main()
