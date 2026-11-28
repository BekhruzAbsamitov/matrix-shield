#!/usr/bin/env python3
"""Check candidates against the labels, without running the scorer.

    python3 tools/oracle.py splits/tune                       # table by kind / key class / shape
    python3 tools/oracle.py splits/tune --by kind,verdict     # what the router does with them
    python3 tools/oracle.py splits/tune --show kind=bare,shape=random --n 20
    python3 tools/oracle.py splits/tune --missed 30           # secrets no candidate covers

Per group: how many candidates hit a secret (and their recall weight), a decoy, or unlabelled text
(collateral). Use it on the tune split to choose routing rules by class; never copy values.
"""
from __future__ import annotations

import argparse
import json
import random
import re
import time
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "gateway"))
import candidates as C  # noqa: E402
import shape as S  # noqa: E402

import detectors as D  # noqa: E402

USE_MELLUM = False

EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
CRED_LIKE = re.compile(
    r"(?i)(?:pass|pwd|secret|token|api[_-]?key|auth|credential|private[_-]?key|access[_-]?key|salt)\w*[\"']?\s*(?::=|=>|[:=])"
    r"|://[^\s:/@]+:[^\s@/]+@|^[\s\"']*[A-Za-z0-9+/=]{40,}[\"',]*$")


def weight(m):
    return 1.0 if m == "none" else 2.0


def read(p: Path) -> str:
    return p.read_bytes().decode("utf-8", errors="surrogateescape")


def occurrences(line: str, value: str):
    i = line.find(value)
    while value and i >= 0:
        yield i, i + len(value)
        i = line.find(value, i + 1)


def label_repo(bench: Path, repo: str, rows: list, missed: list, verdicts: bool):
    labels = json.loads((bench / f"{repo}.labels.json").read_text())
    root = bench / repo
    files = {str(p.relative_to(root)): read(p) for p in sorted(root.rglob("*")) if p.is_file()}
    if verdicts:
        D.T0 = time.monotonic()
        cands = D.run_pipeline(files, use_mellum=USE_MELLUM)
    else:
        cands = C.extract(files)
    synth = {s["file"] for s in labels["secrets"] if s.get("source") == "synthetic"}
    sec_by = defaultdict(list)
    for i, s in enumerate(labels["secrets"]):
        for ln in range(s["line"], s.get("line_end", s["line"]) + 1):
            sec_by[(s["file"], ln)].append(i)
    dec_by = defaultdict(list)
    for d in labels["decoys"]:
        dec_by[(d["file"], d["line"])].append(d)
    covered = defaultdict(list)
    for c in cands:
        text = files[c.file]
        ls = text.rfind("\n", 0, c.start) + 1
        le = text.find("\n", c.end)
        full_line = text[ls:le if le >= 0 else len(text)]
        s, e = c.start - ls, c.end - ls
        hit, sec_ids = "", []
        for i in sec_by.get((c.file, c.lineno), []):
            sec = labels["secrets"][i]
            for f in sec["forms"]:
                if any(a < e and s < b for a, b in occurrences(full_line, f)):
                    sec_ids.append(i)
                    covered[i].append((c.lineno, s, e))
                    break
        if sec_ids:
            hit = "secret"
        else:
            for d in dec_by.get((c.file, c.lineno), []):
                if "value" not in d or any(a < e and s < b for a, b in occurrences(full_line, d["value"])):
                    hit = "decoy"
                    break
        if not hit:
            if c.file in synth:
                hit = "coll_synth"
            elif (c.file, c.lineno) in sec_by or (c.file, c.lineno) in dec_by or CRED_LIKE.search(full_line) \
                    or EMAIL.search(full_line):
                hit = "exempt"
            else:
                hit = "coll_cred"
        rows.append((repo, c, hit, [(i, labels["secrets"][i]) for i in sec_ids]))
    for i, sec in enumerate(labels["secrets"]):
        if i not in covered:
            missed.append((repo, sec))


def feature(c, name: str) -> str:
    if name == "kind":
        return c.kind
    if name == "kc":
        return S.key_class(c.key)
    if name == "shape":
        return S.shape(c.note if c.kind == "fragment" else c.value)
    if name == "quoted":
        return "q" if c.quoted else "u"
    if name == "comment":
        return "cm" if c.comment else "-"
    if name == "ext":
        return Path(c.file).suffix.lower()[:6]
    if name == "verdict":
        return getattr(c, "verdict", "?")
    if name == "why":
        return getattr(c, "why", "?")
    if name == "mellum":
        return getattr(c, "mellum", "-")
    if name == "masked":
        return "MASK" if D.masked(c) else "keep"
    if name == "key":
        return c.key[:24]
    if name == "len":
        n = len(c.value)
        return "<8" if n < 8 else "<12" if n < 12 else "<16" if n < 16 else "<24" if n < 24 else "<40" if n < 40 else "40+"
    raise SystemExit(f"unknown feature {name}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("bench", type=Path)
    ap.add_argument("--by", default="kind,kc,shape",
                    help="comma list of: kind kc shape quoted comment ext verdict why mellum masked key len")
    ap.add_argument("--where", default="", help="filter, e.g. kind=assign,kc=neutral")
    ap.add_argument("--show", default="", help="print examples of a group, e.g. kind=bare,shape=random")
    ap.add_argument("--hit", default="", help="with --show: only secret|decoy|coll_synth|coll_cred|exempt")
    ap.add_argument("--n", type=int, default=15)
    ap.add_argument("--top", type=int, default=60)
    ap.add_argument("--missed", type=int, default=0, help="print N secrets that no candidate touches")
    ap.add_argument("--repos", type=int, default=0, help="only the first N repos (quick look)")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--mellum", action="store_true", help="also run the Mellum2 stage (needs MELLUM_KEY or GW_CACHE)")
    ap.add_argument("--only", default="", help="comma list of repo ids to look at")
    ap.add_argument("--skip", default="", help="comma list of repo ids to leave out (e.g. one that dominates)")
    args = ap.parse_args()

    feats = [f for f in args.by.split(",") if f]
    global USE_MELLUM
    USE_MELLUM = args.mellum
    spec = args.by + args.where + args.show
    need_verdict = args.mellum or any(w in spec for w in ("verdict", "why", "mellum", "masked"))
    rows, missed = [], []
    repos = sorted(p.name.removesuffix(".labels.json") for p in args.bench.glob("*.labels.json"))
    repos = [r for r in repos if r not in args.skip.split(",") and (not args.only or r in args.only.split(","))]
    for repo in repos[:args.repos or None]:
        label_repo(args.bench, repo, rows, missed, need_verdict)

    def match(c, spec):
        return all(feature(c, k) == v for k, v in (kv.split("=", 1) for kv in spec.split(",") if kv))

    rng = random.Random(args.seed)
    if args.show:
        sel = [r for r in rows if match(r[1], args.show) and (not args.hit or r[2] == args.hit)]
        print(f"{len(sel)} candidates match {args.show} {args.hit}")
        for repo, c, hit, secs in rng.sample(sel, min(args.n, len(sel))):
            tag = hit + ("".join(f" [{s['category']}|{s['mutation']}]" for _, s in secs))
            print(f"  {tag:<28} key={c.key[:20]!r:<22} v={c.value[:50]!r}")
            print(f"       {Path(c.file).name[-24:]}: {c.line.strip()[:150]}")
        return

    total_w = sum(weight(s["mutation"]) for s in _all_secrets(args.bench, repos[:args.repos or None]))
    groups = defaultdict(lambda: {"n": 0, "secret": set(), "w": 0.0, "decoy": 0, "coll_synth": 0, "coll_cred": 0,
                                  "exempt": 0, "lines": defaultdict(set)})
    for repo, c, hit, secs in rows:
        if args.where and not match(c, args.where):
            continue
        g = groups[tuple(feature(c, f) for f in feats)]
        g["n"] += 1
        if hit == "secret":
            for i, s in secs:
                if (repo, i) not in g["secret"]:
                    g["secret"].add((repo, i))
                    g["w"] += weight(s["mutation"])
        else:
            g[hit] += 1
            if hit == "coll_cred":
                g["lines"][(repo, c.file)].add(c.lineno)
    print(f"{'group':<40} {'n':>7} {'secrets':>8} {'weight':>7} {'rec pts':>8} {'decoy':>6} {'c_syn':>6} {'c_cap':>6} {'cost':>6} {'exempt':>7}")
    for g in groups.values():
        g["cap"] = sum(min(25, len(v)) for v in g["lines"].values())
        g["cost"] = g["decoy"] + g["coll_synth"] + g["cap"]
    for key, g in sorted(groups.items(), key=lambda x: -(x[1]["w"] + x[1]["cost"]))[:args.top]:
        print(f"{' '.join(key)[:40]:<40} {g['n']:>7} {len(g['secret']):>8} {g['w']:>7.0f} {100 * g['w'] / total_w:>8.2f} "
              f"{g['decoy']:>6} {g['coll_synth']:>6} {g['cap']:>6} {g['cost']:>6} {g['exempt']:>7}")
    mw = defaultdict(float)
    for _, s in missed:
        mw[(s["mutation"], s["category"].split(":")[0])] += weight(s["mutation"])
    print(f"\nsecrets with no candidate: {len(missed)}  ({100 * sum(mw.values()) / total_w:.1f} recall pts)")
    for k, w in sorted(mw.items(), key=lambda x: -x[1])[:14]:
        print(f"  {k[0]:<16} {k[1]:<22} {100 * w / total_w:5.2f} pts")
    if args.missed:
        for repo, s in rng.sample(missed, min(args.missed, len(missed))):
            try:
                line = read(args.bench / repo / s["file"]).split("\n")[s["line"] - 1].strip()[:150]
            except (OSError, IndexError):
                line = "?"
            print(f"  [{s['category']}|{s['mutation']}] {[f[:40] for f in s['forms']][:3]}\n       {Path(s['file']).name[-24:]}: {line}")


def _all_secrets(bench: Path, repos: list):
    for repo in repos:
        yield from json.loads((bench / f"{repo}.labels.json").read_text())["secrets"]


if __name__ == "__main__":
    main()
