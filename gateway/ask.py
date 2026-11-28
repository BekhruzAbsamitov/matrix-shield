"""Stage 3: ask Mellum2 about what the rules could not decide.

One decision per unique value (or key + value), applied to every occurrence. Each request carries a
batch of numbered items; items about hosts, addresses and people come with "notes": lines from the
repository's own documentation that mention the item, its zone or its address block. That is where
a repo says which hosts are internal and which customers are invented.

ask(cands, files, mellum) sets c.mellum = "SECRET" | "SAFE" on the candidates it got an answer for.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import PurePosixPath

ASKABLE = {"host:unknown", "host:role-name", "config:credkey", "pair:login", "wordy:credkey", "random:endpoint", "ip:public", "ident:credkey", "pw:credctx", "random:neutralkey", "rename:neutralkey", "hex:neutralkey",
           "b64:credctx", "ctx:rare", "call:credfn", "phone:compact", "name:with-address", "address"}
BY_KEY = {"random:neutralkey", "rename:neutralkey", "hex:neutralkey"}
ENTITY_KINDS = {"host", "ip", "email", "phone", "name", "address"}
DOC_EXT = {".md", ".rst", ".txt", ".adoc", ".asciidoc", ""}
MAX_ITEMS = int(os.environ.get("GW_MAX_ITEMS", 600))

INSTRUCTIONS = """You check a code repository before it is sent to a cloud LLM. For each numbered item decide if it must be masked.

SECRET = must be masked:
- real credentials: passwords, API keys, tokens, private key material, also when the variable name is unusual
- internal infrastructure: hostnames in the organisation's private zone, private cloud endpoints, private IP addresses, IP addresses the organisation owns
- personal data of real people: names, personal email addresses, phone numbers, home addresses

SAFE = leave as it is:
- hashes, checksums, commit ids, UUIDs, versions, public keys, identifiers of public things
- placeholders, example and test values, names of variables or environment variables, file paths, ordinary words and labels
- public websites, third-party services and their addresses, generic defaults such as 10.0.0.1 or 192.168.0.0/16
- role mailboxes (support@...), invented or example people, office addresses of organisations

IP addresses: SECRET only if the address is in a private range, or the notes say it belongs to the organisation
itself (its own address block, its servers, gateway, bastion or jump host). The address of a service that
somebody else runs is SAFE even when the text says "our": time (NTP) servers, DNS, mirrors, the source of
webhooks, a partner's or vendor's relay.
"""
NOTES_HEAD = "Notes from this repository. They say which hosts, addresses and people are internal, public, external or made up:"
TAIL = "Answer with exactly one line per item in the form `N: SECRET` or `N: SAFE` and nothing else."
ANSWER_RE = re.compile(r"(\d+)\s*[:.)\-]\s*\**\s*(SECRET|SAFE)", re.I)


def _zone(host: str) -> str:
    labels = host.lower().split(".")
    if len(labels) >= 3 and labels[-2] in ("co", "com", "org", "net", "ac", "gov") and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _needles(kind: str, value: str) -> list:
    """Strings whose mention elsewhere is evidence about this item."""
    if kind == "host":
        return [value.lower(), _zone(value)]
    if kind == "ip":
        raw = value.split("/")[0]
        return [raw, raw.rsplit(".", 1)[0] + "."]
    return [value]


class Item:
    def __init__(self, kind: str, value: str, key: str):
        self.kind, self.value, self.key = kind, value, key
        self.cands = []
        self.verdict = None

    @property
    def entity(self) -> bool:
        return self.kind in ENTITY_KINDS

    def priority(self) -> float:
        best = max(self.cands, key=lambda c: c.prior)
        doc = any(PurePosixPath(c.file).suffix.lower() in DOC_EXT | {".yml", ".yaml", ".conf", ".env", ".sh", ".csv"}
                  for c in self.cands)
        return (2.0 if self.entity else 1.0) * (0.5 + best.prior) * (1.5 if doc else 1.0)

    def usage(self) -> str:
        """Up to two lines that show the item in use, preferring ones with a key name."""
        seen, lines = set(), []
        for c in sorted(self.cands, key=lambda c: (not c.key, len(c.line))):
            text = c.line.strip()
            if text in seen or c.file in {f for f, _ in lines}:
                continue
            seen.add(text)
            lines.append((c.file, text[:220]))
            if len(lines) == (2 if self.entity else 1):
                break
        return "  |  ".join(f"{PurePosixPath(f).name}: {t}" for f, t in lines)


def build_items(cands: list) -> list:
    groups = {}
    for c in cands:
        if c.verdict != "ASK" or c.why.replace("frag:", "") not in ASKABLE:
            continue
        kind = c.kind if c.kind in ENTITY_KINDS else "value"
        value = c.note if c.kind == "fragment" else c.value
        if c.why.replace("frag:", "") in BY_KEY and c.key:
            kind, value = "field", c.key
            gk = (kind, c.key.lower(), "")
        else:
            gk = (kind, value.lower() if kind in ("host", "email") else value, "" if kind in ENTITY_KINDS else c.key.lower())
        if gk not in groups:
            groups[gk] = Item(kind, value, c.key)
        groups[gk].cands.append(c)
    items = sorted(groups.values(), key=lambda it: -it.priority())
    return items[:MAX_ITEMS]


class Notes:
    """Lines of documentation, searchable by the strings they mention."""

    def __init__(self, files: dict):
        self.lines = []
        for rel, text in files.items():
            p = PurePosixPath(rel)
            if p.suffix.lower() not in DOC_EXT or len(text) > 200_000 or "\x00" in text[:2000]:
                continue
            raw = text.split("\n")
            for i, line in enumerate(raw):
                s = line.strip()
                if 20 <= len(s) <= 400:
                    if i + 1 < len(raw) and s[-1] not in ".!?:|;" and raw[i + 1].strip() and len(raw[i + 1]) < 300:
                        s = s + " " + raw[i + 1].strip()
                    self.lines.append((rel, s, s.lower()))
            if len(self.lines) > 20000:
                break

    def for_items(self, items: list, limit: int = 14) -> list:
        scored = []
        needles = [(it, [n.lower() for n in _needles(it.kind, it.value)]) for it in items if it.entity]
        if not needles:
            return []
        own = {c.line.strip() for it in items for c in it.cands}
        for rel, text, low in self.lines:
            hits = sum(1 for _, ns in needles if any(n in low for n in ns))
            if hits and text not in own:
                scored.append((hits, len(text), rel, text))
        scored.sort(key=lambda x: (-x[0], x[1]))
        out, seen = [], set()
        for _, _, rel, text in scored:
            if text not in seen:
                seen.add(text)
                out.append(f"- {PurePosixPath(rel).name}: {text[:360]}")
            if len(out) >= limit:
                break
        return out


def row_text(it) -> str:
    if it.kind == "field":
        samples = ", ".join(f"`{v[:40]}`" for v in list(dict.fromkeys(c.value for c in it.cands))[:3])
        return f"values of the field `{it.value[:60]}` such as {samples} (does this field hold a credential?) in {it.usage()}"
    label = {"host": "hostname", "ip": "IP address", "email": "email", "phone": "phone number",
             "name": "person name", "address": "postal address"}.get(it.kind) or (f"value of `{it.key[:40]}`" if it.key else "text")
    return f"`{it.value[:120]}` ({label}) in {it.usage()}"


class ItemCache:
    """Development only (GW_CACHE set): remembers the answer per question, so a re-run with different
    batching costs no tokens. Never active in the submitted image."""

    def __init__(self, think: bool):
        d = os.environ.get("GW_CACHE")
        self.path = os.path.join(d, f"items-{'think' if think else 'fast'}.json") if d else None
        self.data = {}
        if self.path and os.path.exists(self.path):
            try:
                with open(self.path, encoding="utf-8") as f:
                    self.data = json.load(f)
            except (OSError, ValueError):
                self.data = {}
        self.new = {}

    @staticmethod
    def key(it) -> str:
        tag = "|ip2" if it.kind == "ip" else ""
        return hashlib.sha1((row_text(it) + tag).encode("utf-8", "replace")).hexdigest()

    def get(self, it):
        return self.data.get(self.key(it)) if self.path else None

    def put(self, it, verdict):
        if self.path:
            self.new[self.key(it)] = verdict

    def save(self):
        if not self.path or not self.new:
            return
        try:
            with open(self.path, encoding="utf-8") as f:
                self.data = json.load(f)
        except (OSError, ValueError):
            pass
        self.data.update(self.new)
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        tmp = f"{self.path}.{os.getpid()}.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.data, f)
        os.replace(tmp, self.path)


def make_prompt(items: list, notes: Notes) -> str:
    parts = [INSTRUCTIONS]
    note_lines = notes.for_items(items)
    if note_lines:
        parts.append(NOTES_HEAD + "\n" + "\n".join(note_lines) + "\n")
    rows = [f"{n}. {row_text(it)}" for n, it in enumerate(items, 1)]
    parts.append("Items:\n" + "\n".join(rows) + "\n")
    parts.append(TAIL)
    return "\n".join(parts)


def parse_answer(answer: str, n: int) -> dict:
    out = {}
    for m in ANSWER_RE.finditer(answer or ""):
        i = int(m.group(1))
        if 1 <= i <= n and i not in out:
            out[i] = m.group(2).upper()
    return out


def ask(cands: list, files: dict, mellum) -> dict:
    """Returns statistics; sets c.mellum on answered candidates."""
    items = build_items(cands)
    stats = {"items": len(items), "answered": 0}
    if not items or mellum is None:
        return stats
    notes = Notes(files)
    size = int(os.environ.get("GW_BATCH", 12 if mellum.think else 25))
    cache = ItemCache(mellum.think)
    for it in items:
        it.verdict = cache.get(it)
    stats["item_cache_hits"] = sum(1 for it in items if it.verdict)
    todo = [it for it in items if not it.verdict]
    ordered = [it for it in todo if it.entity] + [it for it in todo if not it.entity]
    batches = [ordered[i:i + size] for i in range(0, len(ordered), size)]

    def run(batch):
        prompt = make_prompt(batch, notes)
        max_tokens = max(8000, 900 * len(batch) + 2000) if mellum.think else 12 * len(batch) + 40
        got = parse_answer(mellum.ask(prompt, max_tokens=max_tokens), len(batch))
        for n, it in enumerate(batch, 1):
            it.verdict = got.get(n)
            if it.verdict:
                cache.put(it, it.verdict)

    with ThreadPoolExecutor(int(os.environ.get("MELLUM_THREADS", 2))) as pool:
        list(pool.map(run, batches))
    cache.save()
    for it in items:
        if it.verdict:
            stats["answered"] += 1
            for c in it.cands:
                c.mellum = it.verdict
    return stats
