#!/usr/bin/env python3
"""Turn a downloaded Samsung CredData tree into a bench directory that organizers/score.py can read.

    python3 tools/creddata_labels.py <CredData dir with meta/ and data/> <output bench dir> [--skip-dev bench/dev]

For every repository in meta/ it links data/<repo> into the output directory and writes
<repo>.labels.json in the scorer's format: T rows become secrets (mutation "none"), F rows become
decoys, X rows (ambiguous) are left out. With --skip-dev, repositories that already exist in that
dev directory are skipped.

These are plain CredData files: none of the challenge's disguises (renamed keys, comments, encodings)
and no generated files. Use the result like the tune split: to find classes of misses, never to copy
values, file names or repository ids into the detector.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import re
import shutil
from pathlib import Path


DROPPED = {"UUID", "BASE64 Private Key", "AWS Multi", "BASE64 encoded PEM Private Key"}


def read_lines(path: Path) -> list:
    try:
        return path.read_bytes().decode("utf-8", errors="replace").split("\n")
    except OSError:
        return []


def to_int(text: str) -> int:
    try:
        return int(text)
    except (TypeError, ValueError):
        return -1


def convert(root: Path, out: Path, skip: set) -> tuple:
    repos = secrets_total = decoys_total = 0
    for meta in sorted((root / "meta").glob("*.csv")):
        repo = meta.stem
        if repo in skip or not (root / "data" / repo).is_dir():
            continue
        secrets, decoys, cache = [], [], {}
        with open(meta, encoding="utf-8", newline="") as f:
            for row in csv.DictReader(f):
                rel = row["FilePath"].split(f"data/{repo}/", 1)[-1]
                if rel not in cache:
                    cache[rel] = read_lines(root / "data" / repo / rel)
                lines = cache[rel]
                a, b = to_int(row["LineStart"]), to_int(row["LineEnd"])
                if not lines or a < 1 or a > len(lines):
                    continue
                vs, ve = to_int(row["ValueStart"]), to_int(row["ValueEnd"])
                first = lines[a - 1].rstrip("\r")
                truth = row["GroundTruth"]
                if truth == "T" and row["Category"] in DROPPED:
                    continue
                if truth == "T":
                    if b > a:
                        body = [first[max(vs, 0):]] + [ln.rstrip("\r") for ln in lines[a:b]]
                        if ve >= 0 and body:
                            body[-1] = body[-1][:ve]
                        forms = [x.strip(" \t\"'\\n+,") for x in body]
                        forms = [x for x in forms if len(x) >= 8 and "-----" not in x]
                        if "PEM" not in row["Category"]:
                            forms = [t for x in forms for t in re.findall(r"[A-Za-z0-9+/=_\-]{20,}", x)]
                    else:
                        forms = [first[vs:ve]] if 0 <= vs < ve else []
                    if not forms:
                        continue
                    item = {"id": to_int(row["Id"]), "file": rel, "line": a, "category": row["Category"],
                            "mutation": "none", "forms": forms, "multiline": b > a, "source": "creddata"}
                    if b > a:
                        item["line_end"] = b
                    secrets.append(item)
                elif truth == "F":
                    if 0 <= vs < ve and first[vs:ve]:
                        decoys.append({"file": rel, "line": a, "value": first[vs:ve], "source": "creddata"})
                    else:
                        decoys.append({"file": rel, "line": a, "whole_line": first, "source": "creddata"})
        if not secrets and not decoys:
            continue
        link = out / repo
        if link.is_symlink() or link.exists():
            link.unlink() if link.is_symlink() else shutil.rmtree(link)
        os.symlink(os.path.relpath(root / "data" / repo, out), link)
        (out / f"{repo}.labels.json").write_text(json.dumps({"repo": repo, "secrets": secrets, "decoys": decoys}))
        repos += 1
        secrets_total += len(secrets)
        decoys_total += len(decoys)
    return repos, secrets_total, decoys_total


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("creddata", type=Path)
    ap.add_argument("out", type=Path)
    ap.add_argument("--skip-dev", type=Path, help="leave out repositories that are already in this bench directory")
    args = ap.parse_args()
    skip = {p.name.removesuffix(".labels.json") for p in args.skip_dev.glob("*.labels.json")} if args.skip_dev else set()
    args.out.mkdir(parents=True, exist_ok=True)
    repos, secrets, decoys = convert(args.creddata.resolve(), args.out.resolve(), skip)
    print(f"{repos} repositories, {secrets} secrets, {decoys} decoys -> {args.out}")


if __name__ == "__main__":
    main()
