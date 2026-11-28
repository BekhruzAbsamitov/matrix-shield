#!/usr/bin/env python3
"""Run any command-line coding agent on a sanitized copy of a project.

    python3 demo/shield_run.py --project ~/code/app -- claude -p "fix the retry in db.py"
    python3 demo/shield_run.py --project ~/code/app                 # only build the shadow copy
    python3 demo/shield_run.py --project ~/code/app --back          # only bring edits back

What happens:
  1. the project is copied without .git, dependencies and build output, and sanitized into a
     shadow folder; the real values stay in a local vault (mapping.json) outside that folder
  2. the agent runs with the shadow folder as its working directory; secrets in the command line
     (a pasted password in the prompt) are replaced by their placeholders first
  3. the agent's output is shown with the real values put back
  4. files the agent changed or created are restored and written into the real project;
     files it deleted are only reported

Everything the agent could see is in <state>/shadow and <state>/sent.log ("cloud view").
State lives in ~/.shield/<project name>-<id>/ (override with --state).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "gateway"))
if os.environ.get("MELLUM_KEY"):
    os.environ.setdefault("GW_ASK_CONFIG", "1")
else:
    os.environ.setdefault("GW_STRICT", "1")
import gateway  # noqa: E402

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env", "__pycache__", ".idea", ".vscode",
             "dist", "build", "target", ".gradle", ".next", ".cache", ".mypy_cache", ".pytest_cache", ".tox"}
MAX_FILE = 5_000_000


def project_files(project: Path):
    for dirpath, dirnames, filenames in os.walk(project):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            p = Path(dirpath) / name
            if p.is_file() and not p.is_symlink() and p.stat().st_size <= MAX_FILE:
                yield p


def digest(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def snapshot(folder: Path) -> dict:
    return {str(p.relative_to(folder)): digest(p) for p in project_files(folder)}


def prepare(project: Path, state: Path, detector: str) -> dict:
    staging, shadow, vault = state / "staging", state / "shadow", state / "mapping.json"
    for d in (staging, shadow):
        shutil.rmtree(d, ignore_errors=True)
    for p in project_files(project):
        dst = staging / p.relative_to(project)
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(p, dst)
    gateway.detectors.T0 = time.monotonic()
    gateway.sanitize(staging, shadow, vault, detector)
    shutil.rmtree(staging, ignore_errors=True)
    mapping = json.loads(vault.read_text(encoding="utf-8"))
    (state / "manifest.json").write_text(json.dumps(snapshot(shadow)))
    masked_files = sum(1 for p in project_files(shadow) if b"<SECRET_" in p.read_bytes())
    print(f"shield: {len(mapping)} values masked in {masked_files} files -> {shadow}", file=sys.stderr)
    return mapping


def mask_text(text: str, mapping: dict) -> str:
    """Replace real values the user typed (in the prompt) by their placeholders."""
    for ph, value in sorted(mapping.items(), key=lambda kv: -len(kv[1])):
        if len(value) >= 6 and value in text:
            text = text.replace(value, ph)
    return text


def unmask_text(text: str, mapping: dict) -> str:
    return gateway.PLACEHOLDER.sub(lambda m: mapping.get(m.group(0), m.group(0)), text)


def run_agent(cmd: list, shadow: Path, mapping: dict, log: Path) -> int:
    cmd = [mask_text(a, mapping) for a in cmd]
    with open(log, "a", encoding="utf-8") as f:
        f.write("\n$ " + " ".join(cmd) + "\n")
        proc = subprocess.Popen(cmd, cwd=shadow, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                errors="replace")
        for line in proc.stdout:
            f.write(line)
            sys.stdout.write(unmask_text(line, mapping))
            sys.stdout.flush()
        return proc.wait()


def bring_back(project: Path, state: Path, mapping: dict):
    shadow = state / "shadow"
    before = json.loads((state / "manifest.json").read_text())
    after = snapshot(shadow)
    changed = [rel for rel, h in after.items() if before.get(rel) != h]
    deleted = [rel for rel in before if rel not in after]
    unknown = set()
    for rel in changed:
        text = gateway.read(shadow / rel)
        unknown.update(m.group(0) for m in gateway.PLACEHOLDER.finditer(text) if m.group(0) not in mapping)
        gateway.write(project / rel, unmask_text(text, mapping))
        print(f"shield: {'updated' if rel in before else 'created'} {rel}", file=sys.stderr)
    for rel in deleted:
        print(f"shield: the agent deleted {rel} (left untouched in the real project)", file=sys.stderr)
    if unknown:
        print(f"shield: placeholders the vault does not know were left as text: {sorted(unknown)}", file=sys.stderr)
    if not changed and not deleted:
        print("shield: the agent changed no files", file=sys.stderr)
    (state / "manifest.json").write_text(json.dumps(after))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--project", required=True, type=Path)
    ap.add_argument("--state", type=Path, help="where shadow copy, vault and log live")
    ap.add_argument("--detector", default=gateway.DEFAULT_DETECTOR)
    ap.add_argument("--back", action="store_true", help="only write the agent's edits back from an existing shadow copy")
    ap.add_argument("--keep", action="store_true", help="reuse the existing shadow copy instead of sanitizing again")
    ap.add_argument("agent", nargs=argparse.REMAINDER, help="-- agent command, run inside the shadow copy")
    args = ap.parse_args()

    project = args.project.expanduser().resolve()
    if not project.is_dir():
        ap.error(f"{project} is not a directory")
    ident = hashlib.sha256(str(project).encode()).hexdigest()[:8]
    state = (args.state or Path.home() / ".shield" / f"{re.sub(r'[^A-Za-z0-9_.-]', '_', project.name)}-{ident}").resolve()
    if project == state or project in state.parents:
        ap.error("the state folder must be outside the project")
    state.mkdir(parents=True, exist_ok=True)
    cmd = args.agent[1:] if args.agent[:1] == ["--"] else args.agent

    if args.back or (args.keep and (state / "mapping.json").exists()):
        mapping = json.loads((state / "mapping.json").read_text(encoding="utf-8"))
    else:
        mapping = prepare(project, state, args.detector)
    code = 0
    if cmd and not args.back:
        code = run_agent(cmd, state / "shadow", mapping, state / "sent.log")
    if cmd or args.back:
        bring_back(project, state, mapping)
    print(f"shield: what the agent could see: {state / 'shadow'}   log: {state / 'sent.log'}", file=sys.stderr)
    sys.exit(code)


if __name__ == "__main__":
    main()
