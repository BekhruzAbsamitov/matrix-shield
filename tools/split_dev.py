#!/usr/bin/env python3
"""Split bench/dev into a tune set and a held-out set.

    python3 tools/split_dev.py            # builds splits/tune and splits/holdout (symlinks, git-ignored)

A repo is held out when sha1(repo id) % 4 == 0, so every teammate gets the same split without a
shared list file, and repos added to bench/dev later fall into a split on their own.

Rule for the team: look at leaks and tune rules on `tune` only. Run `holdout` to check that an
improvement generalizes, never to find what to fix.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEV = ROOT / "bench" / "dev"
SPLITS = ROOT / "splits"
HOLDOUT_ONE_IN = 4


def is_holdout(repo_id: str) -> bool:
    return int(hashlib.sha1(repo_id.encode()).hexdigest(), 16) % HOLDOUT_ONE_IN == 0


def main():
    stats = {"tune": [0, 0, 0], "holdout": [0, 0, 0]}
    for name in stats:
        shutil.rmtree(SPLITS / name, ignore_errors=True)
        (SPLITS / name).mkdir(parents=True)
    for lab in sorted(DEV.glob("*.labels.json")):
        repo_id = lab.name.removesuffix(".labels.json")
        name = "holdout" if is_holdout(repo_id) else "tune"
        for entry in (repo_id, lab.name):
            os.symlink(os.path.relpath(DEV / entry, SPLITS / name), SPLITS / name / entry)
        labels = json.loads(lab.read_text())
        stats[name][0] += 1
        stats[name][1] += len(labels["secrets"])
        stats[name][2] += len(labels["decoys"])
    for name, (repos, secrets, decoys) in stats.items():
        print(f"{name:8} {repos:4} repos  {secrets:6} secrets  {decoys:6} decoys  -> splits/{name}")


if __name__ == "__main__":
    main()
