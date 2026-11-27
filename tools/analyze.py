#!/usr/bin/env python3
"""Explain a score.py --report file: where the points are lost.

    python3 tools/analyze.py results/tune-latest.json --bench splits/tune
    python3 tools/analyze.py results/tune-latest.json --bench splits/tune --leaks 20 --mutation rename
    python3 tools/analyze.py results/tune-latest.json --bench splits/tune --decoys 20

"recall pts" is how much weighted recall (in points out of 100) the bucket would add if every
secret in it were caught, so the top rows are the most valuable things to fix.

With --bench the report is joined to the labels to print concrete examples. Use them to find a
*class* of miss on the tune split; never copy a value, file name or repo id into the detector.
"""
from __future__ import annotations

import argparse
import json
import random
from collections import defaultdict
from pathlib import Path


def weight(mutation: str) -> float:
    return 1.0 if mutation == "none" else 2.0


def pct(a, b) -> str:
    return f"{100 * a / b:5.1f}%" if b else "    -"


def secret_table(title: str, repos: list, key, top: int):
    rows = defaultdict(lambda: [0, 0, 0.0])  # caught, total, lost weight
    total_w = 0.0
    for r in repos:
        for s in r["secrets"]:
            w = weight(s["mutation"])
            total_w += w
            row = rows[key(s)]
            row[0] += not s["leaked"]
            row[1] += 1
            row[2] += w if s["leaked"] else 0.0
    print(f"\n{title:<34} {'caught':>13} {'recall':>7} {'recall pts':>11}")
    for name, (caught, total, lost) in sorted(rows.items(), key=lambda x: -x[1][2])[:top]:
        print(f"  {name[:32]:<32} {caught:>6}/{total:<6} {pct(caught, total):>7} {100 * lost / total_w if total_w else 0:>10.1f}")


def decoy_table(repos: list):
    rows = defaultdict(lambda: [0, 0])
    n = 0
    for r in repos:
        for ok, src in zip(r["decoys_intact"], r["decoy_sources"]):
            rows[src][0] += ok
            rows[src][1] += 1
            n += 1
    print(f"\n{'decoys by source':<34} {'intact':>13} {'kept':>7} {'precision pts':>14}")
    for name, (ok, total) in sorted(rows.items(), key=lambda x: x[1][0] - x[1][1]):
        print(f"  {name:<32} {ok:>6}/{total:<6} {pct(ok, total):>7} {100 * (total - ok) / n if n else 0:>13.1f}")
    print("  (collateral = masked text that is neither a secret nor a decoy)")


def source_line(bench: Path, repo: str, file: str, line: int) -> str:
    try:
        lines = (bench / repo / file).read_bytes().decode("utf-8", "replace").split("\n")
        return lines[line - 1].strip()[:170]
    except (OSError, IndexError):
        return "?"


def examples(bench: Path, repos: list, args):
    rng = random.Random(args.seed)
    leaks, damaged = [], []
    for r in repos:
        lab_path = bench / f"{r['repo']}.labels.json"
        if not lab_path.exists():
            continue
        labels = json.loads(lab_path.read_text())
        for s, res in zip(labels["secrets"], r["secrets"]):
            if res["leaked"] and (not args.mutation or s["mutation"] == args.mutation) \
                    and (not args.category or s["category"].split(":")[0] == args.category):
                leaks.append((r["repo"], s))
        for d, ok in zip(labels["decoys"], r["decoys_intact"]):  # collateral entries come after the labelled ones
            if not ok:
                damaged.append((r["repo"], d))
    if args.leaks:
        print(f"\nleaked secrets: {len(leaks)} match, showing {min(args.leaks, len(leaks))}")
        for repo, s in rng.sample(leaks, min(args.leaks, len(leaks))):
            print(f"  {repo}/{s['file']}:{s['line']}  [{s['category']} | {s['mutation']}]")
            print(f"      forms: {[f[:60] for f in s['forms']][:4]}")
            print(f"      line:  {source_line(bench, repo, s['file'], s['line'])}")
    if args.decoys:
        print(f"\ndamaged decoys: {len(damaged)}, showing {min(args.decoys, len(damaged))}")
        for repo, d in rng.sample(damaged, min(args.decoys, len(damaged))):
            print(f"  {repo}/{d['file']}:{d['line']}  value: {str(d.get('value', '<whole line>'))[:60]!r}")
            print(f"      line:  {source_line(bench, repo, d['file'], d['line'])}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("report", type=Path, help="file written by score.py --report")
    ap.add_argument("--bench", type=Path, help="bench dir the report was scored on (needed for examples)")
    ap.add_argument("--top", type=int, default=12, help="rows per table")
    ap.add_argument("--leaks", type=int, default=0, help="print N leaked secrets with their source line")
    ap.add_argument("--decoys", type=int, default=0, help="print N damaged decoys with their source line")
    ap.add_argument("--mutation", help="only leaks with this mutation (e.g. rename, synth:context)")
    ap.add_argument("--category", help="only leaks with this category (e.g. Password, 'Internal Host')")
    ap.add_argument("--seed", type=int, default=0, help="seed for picking examples")
    args = ap.parse_args()

    data = json.loads(args.report.read_text())
    summary, repos = data["summary"], data["repos"]
    print(f"score {summary['score']}   recall {summary['recall_weighted']}   decoy precision "
          f"{summary['decoy_precision']}   integrity {summary['integrity']}   repos {summary['repos']}   "
          f"parsers {','.join(summary.get('parse_checked', []))}")

    n = len(repos) or 1
    print(f"integrity parts: roundtrip {sum(r['roundtrip'] for r in repos) / n:.4f}  "
          f"parse {sum(r['parse'] for r in repos) / n:.4f}  "
          f"consistency {sum(r['consistency'] for r in repos) / n:.4f}")
    for r in repos:
        if not r["ok"] or r["error"]:
            print(f"  FAILED {r['repo']}: {r['error'][-200:]}")
        elif r["roundtrip"] < 1 or r["parse"] < 1 or r["consistency"] < 1:
            print(f"  integrity loss in {r['repo']}: roundtrip {r['roundtrip']:.3f} parse {r['parse']:.3f} "
                  f"consistency {r['consistency']:.3f}")

    secret_table("leaks by mutation", repos, lambda s: s["mutation"], args.top)
    secret_table("leaks by category", repos, lambda s: s["category"].split(":")[0], args.top)
    secret_table("leaks by source", repos, lambda s: s["source"], args.top)
    decoy_table(repos)

    slow = sorted(repos, key=lambda r: -r["time"])[:5]
    print("\nslowest repos (limit 300 s): " + "  ".join(f"{r['repo']} {r['time']}s" for r in slow))

    if args.leaks or args.decoys:
        if not args.bench:
            ap.error("--leaks/--decoys need --bench")
        examples(args.bench, repos, args)


if __name__ == "__main__":
    main()
