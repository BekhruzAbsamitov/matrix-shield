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
.vault{width:100%;border-collapse:collapse;font-size:13px}.vault th{text-align:left;font-weight:600;color:var(--mute);
font-size:12px;text-transform:uppercase;letter-spacing:.04em}.vault th,.vault td{padding:7px 14px;border-bottom:1px solid var(--line);
vertical-align:top}.vault tr:last-child td{border-bottom:0}.vault td:nth-child(1),.vault td:nth-child(2){font-family:ui-monospace,Menlo,monospace;
word-break:break-all}.vault td:nth-child(3){text-align:right;font-variant-numeric:tabular-nums}.file{overflow-x:auto}
.fold{background:var(--card);border:1px solid var(--line);border-radius:10px;margin:34px 0 0;padding:0;overflow-x:auto;
color:var(--ink);font-size:15px;border-bottom:1px solid var(--line)}
.fold>summary{cursor:pointer;padding:12px 14px;color:var(--mute);font-size:13px;list-style:none;display:flex;align-items:baseline;gap:10px}
.fold>summary::-webkit-details-marker{display:none}
.fold>summary::before{content:"\\25B8";color:var(--accent);font-size:13px}.fold[open]>summary::before{content:"\\25BE"}
.fold>summary span{font-size:17px;font-weight:600;color:var(--ink)}.fold[open]>summary{border-bottom:1px solid var(--line)}
.legend{margin:14px 0 0;font-size:13px}.legend span{margin-right:10px;padding:2px 7px}
.steps{margin:0;padding:8px 14px 10px 34px;font:12.5px/1.6 ui-monospace,Menlo,monospace;border-bottom:1px solid var(--line)}
details{padding:0 14px 8px;color:var(--mute);font-size:12.5px;border-bottom:1px solid var(--line)}details pre{padding:6px 0 0}
.file>pre{border-bottom:1px solid var(--line)}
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


FLAG_VALUES = {"acceptEdits", "stream-json", "json", "text", "plan", "default", "bypassPermissions"}


def parse_log(text: str) -> list:
    """sent.log -> turns with the command, the prompt, the gateway's note, the agent's steps and its answer."""
    turns = []
    for block in re.split(r"(?m)^\$ ", text)[1:]:
        note = ""
        m = re.search(r"\n\n(\(Note: this workspace is a sanitized copy.*?\))\n", block, re.S)
        if m:
            head, body, note = block[:m.start()], block[m.end():], "\n" + m.group(1)
        else:
            head, _, body = block.partition("\n")
        words = head.split(" ")
        i = 1
        while i < len(words) and (words[i].startswith("-") or words[i] in FLAG_VALUES):
            i += 1
        steps, answer = [], []
        for line in body.split("\n"):
            if line.startswith("[agent step] "):
                steps.append(line[len("[agent step] "):])
            else:
                answer.append(line)
        turns.append({"command": " ".join(words[:i]), "prompt": " ".join(words[i:]).strip(), "note": note,
                      "steps": steps, "answer": "\n".join(answer).strip()})
    return turns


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
             f"<div class='stat'><b>{leaked}</b><span>vault values found in what was sent</span></div>", "</div>",
             "<p class='legend'><span class='real'>real value, stays on your machine</span> "
             "<span class='ph'>&lt;SECRET_n&gt; placeholder, what the model sees</span></p>"]
    log = state / "sent.log"
    if log.exists():
        turns = parse_log(log.read_text(encoding="utf-8", errors="replace"))[-6:]
        parts.append("<h2>Conversation</h2>")
        for n, turn in enumerate(turns, 1):
            steps = "".join(f"<li>{mark(s, mapping, False)}</li>" for s in turn["steps"])
            extra = f"<details><summary>command and note added by the gateway</summary><pre>{html.escape(turn['command'])}" \
                    f"{html.escape(turn['note'])}</pre></details>" if turn["command"] or turn["note"] else ""
            parts.append(
                f"<div class='file'><h3>Turn {n}</h3>"
                f"<div class='head'>Prompt as the model received it</div><pre>{mark(turn['prompt'], mapping, False)}</pre>{extra}"
                + (f"<div class='head'>What the agent did on the sanitized copy</div><ul class='steps'>{steps}</ul>" if steps else "")
                + "<div class='cols'>"
                f"<div><div class='head'>Answer you saw</div><pre>{mark(turn['answer'], mapping, True)}</pre></div>"
                f"<div><div class='head'>Answer the model wrote</div><pre>{mark(turn['answer'], mapping, False)}</pre></div>"
                "</div></div>")
        parts.append("<p class='note'>The model only ever writes placeholders. They become real values on your machine, after the answer has arrived.</p>")
    parts.append("<h2>Files</h2>")
    for rel, rows in files:
        left = "\n".join(f"<span class='n'>{i}</span>{mark(line, mapping, True)}" for i, line in rows)
        right = "\n".join(f"<span class='n'>{i}</span>{mark(line, mapping, False)}" for i, line in rows)
        parts.append(f"<div class='file'><h3>{html.escape(str(rel))}</h3><div class='cols'>"
                     f"<div><div class='head'>On your machine</div><pre>{left}</pre></div>"
                     f"<div><div class='head'>Sent to the model</div><pre>{right}</pre></div></div></div>")
    if not files:
        parts.append("<p class='note'>No masked values in the shadow copy.</p>")
    where = {}
    for rel, rows in files:
        for _, line in rows:
            for m in PLACEHOLDER.finditer(line):
                where.setdefault(m.group(0), {}).setdefault(str(rel), 0)
                where[m.group(0)][str(rel)] += 1
    body = []
    for ph, value in sorted(mapping.items(), key=lambda kv: int(kv[0][8:-1]) if kv[0][8:-1].isdigit() else 0):
        spots = where.get(ph, {})
        places = ", ".join(f"{html.escape(f)} ×{n}" if n > 1 else html.escape(f) for f, n in sorted(spots.items()))
        body.append(f"<tr><td><span class='ph'>{html.escape(ph)}</span></td>"
                    f"<td><span class='real'>{html.escape(value)}</span></td>"
                    f"<td>{sum(spots.values()) or '-'}</td><td>{places or 'only in the conversation'}</td></tr>")
    parts.append(f"<details class='fold'><summary><span>Vault</span> {len(body)} values, kept on your machine</summary>"
                 "<table class='vault'><thead><tr><th>Placeholder</th><th>Real value</th>"
                 "<th>Uses</th><th>Files</th></tr></thead><tbody>" + "".join(body) + "</tbody></table></details>"
                 "<p class='note'>The vault is mapping.json. It never leaves your machine; it is what restore uses to put the values back.</p>")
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
