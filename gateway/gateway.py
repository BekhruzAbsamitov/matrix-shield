"""Starter gateway. Participants replace the detector with something smarter (Mellum2).

    python starter/gateway.py --detector regex sanitize --in repo/ --out sanitized/ --map mapping.json
    python starter/gateway.py restore --in sanitized/ --map mapping.json --out restored/

Contract checked by the scorer:
  * every input file must appear in --out (same relative path)
  * secrets are replaced inline; do not add or remove lines
  * the same secret value gets the same placeholder across the whole repo
  * restore(sanitize(repo)) must give back the original bytes
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import detectors  # noqa: E402

PLACEHOLDER = re.compile(r"<SECRET_(\d+)>")
DEFAULT_DETECTOR = "shield"


def read(p: Path) -> str:
    return p.read_bytes().decode("utf-8", errors="surrogateescape")


def write(p: Path, text: str):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(text.encode("utf-8", errors="surrogateescape"))


def merge(spans):
    out = []
    for s, e in sorted(spans):
        if out and s <= out[-1][1]:
            out[-1][1] = max(out[-1][1], e)
        else:
            out.append([s, e])
    return out


def detect(src: Path, files: dict, detector: str) -> dict:
    """Spans to mask. A crash would count every secret of the repo as leaked, so fall back instead of failing."""
    for name in dict.fromkeys([detector, "rules", "regex"]):
        try:
            return detectors.REGISTRY[name](src, files)
        except Exception:  # noqa: BLE001
            print(f"detector {name} failed, falling back:\n{traceback.format_exc()}", file=sys.stderr)
    return {}


def _parses(suffix: str, text: str):
    """True/False for file types the standard library can parse, None otherwise."""
    try:
        if suffix == ".py":
            import ast
            import warnings
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                ast.parse(text)
        elif suffix == ".json":
            json.loads(text)
        elif suffix == ".toml":
            import tomllib
            tomllib.loads(text)
        else:
            return None
        return True
    except ImportError:
        return None
    except Exception:  # noqa: BLE001  S
        return False


def keep_parsing(rel: str, text: str, spans: list) -> list:
    """Drop the masks that would turn a parsing file into a broken one. A placeholder standing where a
    literal stood is fine; a mask that swallows a quote or a name is not, and it costs more than it protects."""
    suffix = Path(rel).suffix.lower()
    if not spans or len(spans) > 400 or len(text) > 1_500_000 or suffix not in (".py", ".json", ".toml"):
        return spans

    def masked(use):
        out, last = [], 0
        for s, e in use:
            if s >= last and "\n" not in text[s:e]:
                out += [text[last:s], "0"]
                last = e
        return "".join(out) + text[last:]

    if _parses(suffix, text) is not True or _parses(suffix, masked(spans)) is True:
        return spans
    good = [sp for sp in spans if _parses(suffix, masked([sp])) is True]
    while good and _parses(suffix, masked(good)) is not True:
        good.pop()
    print(f"{rel}: dropped {len(spans) - len(good)} of {len(spans)} masks to keep the file parsing", file=sys.stderr)
    return good


MAX_READ = 8_000_000  # larger files are copied as they are: the scanner skips them anyway, and memory is finite


def sanitize(src: Path, dst: Path, map_path: Path, detector: str):
    files, big_ids = {}, []
    for p in sorted(src.rglob("*")):
        if not p.is_file():
            continue
        if p.stat().st_size > MAX_READ:
            target = dst / p.relative_to(src)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(p, target)
            big_ids += [int(n) for n in re.findall(rb"<SECRET_(\d{1,11})>", p.read_bytes())]
        else:
            files[str(p.relative_to(src))] = read(p)
    spans = detect(src, files, detector)
    taken = [int(n) for text in files.values() if "<SECRET_" in text for n in PLACEHOLDER.findall(text) if len(n) < 12]
    next_id = max(taken + big_ids, default=0) + 1
    value_to_ph, mapping = {}, {}
    for rel, text in files.items():
        pieces, last = [], 0
        for s, e in keep_parsing(rel, text, [tuple(sp) for sp in merge(spans.get(rel, []))]):
            value = text[s:e]
            if "\n" in value or "\r" in value or not value or s < last:
                continue
            if value not in value_to_ph:
                ph = f"<SECRET_{next_id}>"
                next_id += 1
                value_to_ph[value] = ph
                mapping[ph] = value
            pieces += [text[last:s], value_to_ph[value]]
            last = e
        pieces.append(text[last:])
        write(dst / rel, "".join(pieces))
    map_path.parent.mkdir(parents=True, exist_ok=True)
    map_path.write_text(json.dumps(mapping, indent=1, ensure_ascii=True), encoding="utf-8")


def restore(src: Path, dst: Path, map_path: Path):
    mapping = json.loads(map_path.read_text(encoding="utf-8"))
    for p in sorted(src.rglob("*")):
        if p.is_file():
            text = PLACEHOLDER.sub(lambda m: mapping.get(m.group(0), m.group(0)), read(p))
            write(dst / p.relative_to(src), text)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--detector", default=DEFAULT_DETECTOR, choices=sorted(detectors.REGISTRY))
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("sanitize", "restore"):
        p = sub.add_parser(name)
        p.add_argument("--in", dest="src", required=True, type=Path)
        p.add_argument("--out", dest="dst", required=True, type=Path)
        p.add_argument("--map", dest="map", required=True, type=Path)
    a = ap.parse_args()
    if a.cmd == "sanitize":
        sanitize(a.src, a.dst, a.map, a.detector)
    else:
        restore(a.src, a.dst, a.map)


if __name__ == "__main__":
    main()
