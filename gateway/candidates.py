"""Stage 1: propose candidates. Cheap and generous; the router decides what is actually masked.

extract(files) -> list[Candidate]. Offsets are character offsets into the file text; a candidate
never spans a newline.
"""
from __future__ import annotations

import os
import re
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from pathlib import PurePosixPath

CODE_EXT = {".py", ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".java", ".go", ".rb", ".php", ".cs", ".kt", ".scala",
            ".swift", ".rs", ".c", ".cc", ".cpp", ".h", ".hpp", ".m", ".json", ".ndjson", ".groovy", ".pl", ".lua",
            ".dart", ".ex", ".exs", ".vue", ".ps1", ".pyi", ".tf", ".gradle", ".bundle"}
PARALLEL_FROM = 6_000_000
MAX_LINE = 4000
MAX_FILE = 8_000_000


@dataclass
class Candidate:
    file: str
    start: int
    end: int
    value: str
    kind: str
    key: str = ""
    line: str = ""
    lineno: int = 0
    quoted: bool = False
    comment: bool = False
    sep: str = ""
    note: str = ""
    extra: dict = field(default_factory=dict)


KNOWN = [
    r"(?:AKIA|ASIA|AROA|AIDA|AGPA|ANPA|ANVA|AIPA)[0-9A-Z]{16,17}(?![0-9A-Z])",
    r"gh[pousr]_[A-Za-z0-9]{30,}", r"github_pat_[A-Za-z0-9_]{30,}",
    r"xox[abeoprs]-[A-Za-z0-9-]{10,}", r"xapp-[A-Za-z0-9-]{10,}",
    r"sk_(?:live|test)_[A-Za-z0-9]{10,}", r"rk_(?:live|test)_[A-Za-z0-9]{10,}",
    r"sk-(?:proj-|ant-)?[A-Za-z0-9_\-]{20,}",
    r"AIza[0-9A-Za-z_\-]{30,}", r"ya29\.[0-9A-Za-z_\-]{20,}",
    r"glpat-[A-Za-z0-9_\-]{20,}", r"npm_[A-Za-z0-9]{30,}", r"pypi-[A-Za-z0-9_\-]{30,}",
    r"dop_v1_[a-f0-9]{40,}", r"SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}", r"shp(?:at|ss|ca|pa)_[a-fA-F0-9]{20,}",
    r"hv[sb]\.[A-Za-z0-9_\-]{20,}", r"dckr_pat_[A-Za-z0-9_\-]{20,}", r"sq0[a-z]{3}-[A-Za-z0-9_\-]{20,}",
    r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}",
    r"(?<=hooks\.slack\.com/services/)T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{16,}",
    r"(?<=/api/webhooks/)\d+/[A-Za-z0-9_\-]{30,}",
]
KNOWN_RE = re.compile("|".join(f"(?:{k})" for k in KNOWN))

ASSIGN_RE = re.compile(r"""
    (?P<key>[A-Za-z_][\w.\-/]{0,79})
    ["'`\]]{0,2}[ \t]{0,40}
    (?P<sep>:=|=>|===?|!==?|=|:(?![:/]))[ \t]{0,3}
    (?:[brufBRUF@]{0,2}(?P<q>["'`])(?P<qv>(?:\\.|(?!(?P=q))[^\\\n])*)(?P=q)
      |(?P<uv>[^\s"'`=:]\S*))
""", re.X)
NESTED_RE = re.compile(r"""
    (?P<key>[A-Za-z_][\w.\-/]{0,79})
    [ ]?["'`\]]{0,2}[ \t]{0,3}
    (?P<sep>:=|=>|=|:(?![:/]))[ \t]{0,3}
    (?:(?P<q>["'`])(?P<qv>(?:(?!(?P=q))[^\n])*)(?P=q)
      |(?P<uv>[^\s"'`=:&;,\\][^\s&;,\\"'`]*))
""", re.X)
ARRAY_RE = re.compile(r"""(?P<key>[A-Za-z_][\w.\-/]{0,79})["'`\]]{0,2}[ \t]{0,3}(?::=|=>|=|:)[ \t]{0,3}\[(?P<body>[^\[\]\n]{4,4000})\]""")
QUOTED_RE = re.compile(r"""(?P<q>["'`])(?P<v>(?:\\.|(?!(?P=q))[^\\\n]){4,300})(?P=q)""")
BARE_RE = re.compile(r"[^\s\"'`()\[\]{}<>,;|]{8,300}")
URLCRED_RE = re.compile(r"[a-zA-Z][a-zA-Z0-9+.\-]*://(?P<user>[^\s:/@\"'`]*):(?P<pw>[^\s\"'`]{2,}?)@(?=(?P<host>[\w\[%{$][\w.\-\]%{}$]*)(?:[:/?\s\"'`,)]|$))")
PCT_PAIR_RE = re.compile(r"(?:(?<=%26)|(?<=%3F)|(?<![A-Za-z0-9_%]))([A-Za-z_][\w.\-]{2,40})%3D([^%&\s\"'`]{6,80})")
SQL_PW_RE = re.compile(r"(?i)\b(?:identified\s+by|with\s+password|password)\s+(?:values\s+)?['\"]([^\s'\";,)]{4,})|\bidentified\s+by\s+([^\s'\";,)]{4,})")
CLI_PW_RE = re.compile(r"(?i)(?<![\w-])--?(?:password|passwd|pass|pwd|secret|token|api[-_]?key|auth[-_]?token)\s+['\"]?([^\s'\"-][^\s'\"]{3,})")
PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]*-----")
PEM_BODY_RE = re.compile(r"[A-Za-z0-9+/=]{16,}")
PEM_LINE_RE = re.compile(r"^[\s\"'+>|#/*\\n-]{0,12}([A-Za-z0-9+/]{4,}={0,2})(?:\\n|\\r)*[\s\"',;+\\]{0,6}$")
COMMENT_RE = re.compile(r"(?:^|\s)(?:#|//|/\*|\*|--|;|<!--|REM\b)")
EMAIL_RE = re.compile(r"(?<![\w.+-])[A-Za-z0-9][\w.+-]*@[A-Za-z0-9][\w-]*(?:\.[\w-]+)*\.[A-Za-z]{2,24}(?![\w-])")
EMAIL_OBF_RE = re.compile(r"(?<![\w.+-])[A-Za-z0-9][\w.+-]*\s?[\[({]\s?at\s?[\])}]\s?[\w-]+(?:\s?[\[({]\s?dot\s?[\])}]\s?[\w-]+)+", re.I)
IP_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\w]|\.\d)")
TLDS = ("com|net|org|io|de|cloud|systems|dev|app|internal|local|localdomain|lan|corp|intra|zone|co|uk|eu|us|ch|at|fr|nl|"
        "es|it|pl|se|no|fi|dk|cz|ru|cn|jp|in|br|au|ca|info|biz|tech|ai|xyz|online|site|services|network|digital|"
        "solutions|company|group|team|tools|host|run|sh|me|tv|cc|gov|edu|mil|int|test|example|invalid|home|private|"
        "ops|prod|svc|cluster|consul|k8s")
HOST_RE = re.compile(r"(?:(?<=://)|(?<![\w./\-$%{]))(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:" + TLDS + r")(?![\w-]|\.[a-z])")
PHONE_RE = re.compile(r"(?<![\w+])\+\d{1,3}(?:[ \-.]?\(?\d{1,5}\)?){2,5}(?![\w])")
IBAN_RE = re.compile(r"(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?(?![A-Za-z0-9])")
IBAN_COUNTRIES = {"DE", "GB", "FR", "NL", "ES", "IT", "CH", "AT", "BE", "PL", "PT", "SE", "NO", "DK", "FI", "IE", "LU",
                  "CZ", "HU", "RO", "BG", "GR", "TR", "LT", "LV", "EE", "SK", "SI", "HR"}
CODE_HEADS = {"this", "self", "options", "opts", "config", "conf", "cfg", "process", "window", "document", "module",
              "exports", "require", "console", "os", "sys", "app", "req", "res", "ctx", "props", "state", "env",
              "args", "params", "data", "obj", "item", "node", "user", "client", "server", "logger", "log", "fmt",
              "util", "utils", "path", "math", "json", "http", "https", "net", "io", "db", "error", "err", "e", "t",
              "s", "r", "w", "x", "it", "that", "super", "base", "std", "java", "javax", "org", "com", "android"}
NAME_RE = re.compile(r"(?<![\w@.\-])[A-ZÄÖÜ][a-zäöüß]{1,20}(?: [A-ZÄÖÜ]\.)?(?: (?:von |van |de |der )?[A-ZÄÖÜ][a-zäöüß]{1,24}(?:-[A-ZÄÖÜ][a-zäöüß]+)?){1,2}(?![\w@])")
NAME_STOP = {"The", "This", "That", "On", "Call", "Ask", "Our", "Your", "For", "From", "With", "And", "Or", "If", "In",
             "At", "To", "Team", "Security", "Press", "Office", "Reception", "Support", "Sales", "Payments",
             "Backup", "Vendor", "Example", "Corp", "Inc", "Ltd", "Gmb", "Company", "Hardware", "Refunds", "Topic",
             "Who", "How", "Comms", "Prod", "Production", "Staging", "Test", "Tests", "Copyright", "License",
             "Licensed", "Apache", "Software", "Foundation", "Version", "Author", "Authors", "Contact", "Email",
             "Phone", "Name", "Address", "Street", "City", "Signed", "Reviewed", "Reported", "Co", "Thanks",
             "Please", "Note", "See", "Send", "Dear", "Hi", "Hello", "Mr", "Mrs", "Ms", "Dr", "Prof", "Google",
             "Microsoft", "Amazon", "Red", "Hat", "Open", "Source", "Project", "Group", "Systems", "Technologies"}
ADDRESS_RE = re.compile(r"(?<![\w])[A-ZÄÖÜ][\wäöüß.\-]*(?: [a-zäöüßA-ZÄÖÜ][\wäöüß.\-]*){0,3} \d{1,4}[a-z]?, \d{4,5} [A-ZÄÖÜ][\wäöüß\-]+(?: [a-z]{2,3} [A-ZÄÖÜ][\wäöüß\-]+)?")
CHARCODES_RE = re.compile(r"(?<![\w.])\d{2,3}(?:\s*,\s*\d{2,3}){5,}(?![\w.])")
CONCAT_RE = re.compile(r"""(?P<q>["'])(?P<a>(?:\\.|(?!(?P=q))[^\\\n]){1,200})(?P=q)(?:\s*(?:\+|\.|\.\.|<>|~|,)?\s*(?P=q)(?:(?:\\.|(?!(?P=q))[^\\\n]){1,200})(?P=q))+""")
CONCAT_PART_RE = re.compile(r"""(["'])((?:\\.|(?!\1)[^\\\n]){1,200})\1""")
JOIN_SEP_RE = re.compile(r"""^\s*(?:\+|\.|\.\.|<>|~)\s*$""")


def iban_ok(value: str) -> bool:
    v = value.replace(" ", "")
    if not 15 <= len(v) <= 34:
        return False
    rearranged = v[4:] + v[:4]
    try:
        return int("".join(str(int(ch, 36)) for ch in rearranged)) % 97 == 1
    except ValueError:
        return False


def _trim_unquoted(v: str) -> str:
    v = v.rstrip(",;`\"'")
    while v and v[-1] in ")]}>" and v.count(v[-1]) > v.count({")": "(", "]": "[", "}": "{", ">": "<"}[v[-1]]):
        v = v[:-1]
    return v.rstrip(",;")


def scan_line(rel: str, line: str, off: int, lineno: int, code: bool, out: list):
    """All candidates of one line. `off` is the offset of the line in the file."""
    cm = COMMENT_RE.search(line)
    cpos = cm.start() if cm else len(line) + 1

    def add(kind, s, e, **kw):
        if e > s:
            out.append(Candidate(rel, off + s, off + e, line[s:e], kind, line=line, lineno=lineno,
                                 comment=s >= cpos, **kw))

    taken = []
    cred_line = cm is not None and CRED_WORD_RE.search(line, cm.start()) is not None

    for m in KNOWN_RE.finditer(line):
        add("known", m.start(), m.end())
        taken.append(m.span())
    for m in URLCRED_RE.finditer(line):
        add("urlcred", m.start("pw"), m.end("pw"), key=m.group("user"), extra={"host": m.group("host") or ""})
        taken.append(m.span("pw"))
    for rx, name in ((SQL_PW_RE, "identified_by_password"), (CLI_PW_RE, "password")):
        for m in rx.finditer(line):
            g = 1 if m.group(1) else 2
            add("assign", m.start(g), m.end(g), key=name, sep=" ")
            taken.append(m.span(g))

    for m in AUTHSCHEME_RE.finditer(line):
        add("scheme", m.start(1), m.end(1), key=m.group(0).split()[0])
        taken.append(m.span(1))

    def assigns(text: str, base: int, depth: int, parent: str = ""):
        for m in ARRAY_RE.finditer(text):
            for p in CONCAT_PART_RE.finditer(m.group("body")):
                s = base + m.start("body") + p.start(2)
                e = base + m.start("body") + p.end(2)
                if e - s >= 4 and not any(a <= s < b and a < e <= b and (b - a) == (e - s) for a, b in taken):
                    add("assign", s, e, key=m.group("key"), quoted=True, sep=":",
                        extra={"parent": parent} if parent else {})
                    taken.append((s, e))
        for m in (NESTED_RE if depth else ASSIGN_RE).finditer(text):
            key, sep = m.group("key"), m.group("sep")
            extra = {"parent": parent} if parent else {}
            if m.group("q"):
                s, e = m.span("qv")
                while depth and e > s and text[e - 1] in " \\":
                    e -= 1
                while depth and e > s and text[s] in " \\":
                    s += 1
                if e - s >= 1:
                    add("assign", base + s, base + e, key=key, quoted=True, sep=sep, extra=extra)
                    taken.append((base + s, base + e))
                    inner = m.group("qv")
                    if depth == 0 and len(inner) > 12 and re.search(r"[=:]", inner) and re.search(r"[\"'{&;,]", inner):
                        assigns(inner.replace('\\"', ' "').replace("\\'", " '"), base + s, 1, key)
            elif not code or depth:
                v = _trim_unquoted(m.group("uv"))
                if depth:
                    v = re.split(r"[&;,\\]", v, 1)[0]
                s = m.start("uv")
                if v and not depth and re.search(r"[\"'`(]", v):
                    continue
                if v:
                    add("assign", base + s, base + s + len(v), key=key, sep=sep, extra=extra)
                    taken.append((base + s, base + s + len(v)))
                    if depth == 0 and len(v) > 8 and re.search(r"[A-Za-z_][\w.\-]*[=:][^=:/]", v):
                        assigns(v, base + s, 1, key)

    assigns(line, 0, 0)

    for m in CHARCODES_RE.finditer(line):
        nums = [int(x) for x in re.findall(r"\d+", m.group(0))]
        if all(32 <= x < 127 for x in nums):
            add("charcodes", m.start(), m.end(), note="".join(map(chr, nums)),
                key=_key_before(line, m.start()))
            taken.append(m.span())

    for m in CONCAT_RE.finditer(line):
        parts = list(CONCAT_PART_RE.finditer(m.group(0)))
        seps = [m.group(0)[a.end():b.start()] for a, b in zip(parts, parts[1:])]
        if len(parts) < 2 or not all(JOIN_SEP_RE.match(s) for s in seps):
            continue
        joined = "".join(p.group(2) for p in parts)
        key = _key_before(line, m.start())
        for p in parts:
            s, e = m.start() + p.start(2), m.start() + p.end(2)
            add("fragment", s, e, key=key, quoted=True, note=joined)
            taken.append((s, e))

    def free(s, e):
        return not any(a < e and s < b for a, b in taken)

    for m in QUOTED_RE.finditer(line):
        s, e = m.span("v")
        if free(s, e):
            outer = _key_before(line, m.start()) or _enclosing_call(line, m.start())
            call = _enclosing_call(line, m.start())
            km = KEY_BEFORE_RE.search(line[max(0, m.start() - 120):m.start()])
            assigned = bool(km) and not km.group(0)[len(km.group(1)):].lstrip("\"'`] \t").startswith("(")
            setter = bool(call) and bool(SETTER_RE.match(call.split(".")[-1]))
            if setter:
                outer = call.split(".")[-1]
            add("literal", s, e, quoted=True, key=outer,
                extra={"assigned": True} if (assigned or setter) and outer else {})
            taken.append((s, e))
            inner = m.group("v")
            if len(inner) > 12 and re.search(r"[=:]", inner) and not re.search(r"[();]|\|\||&&|=>|function\b", inner):
                assigns(inner.replace('\\"', ' "').replace("\\'", " '"), s, 1, outer)
    for m in PCT_PAIR_RE.finditer(line):
        add("assign", m.start(2), m.end(2), key=m.group(1), sep="=")
    for m in QUERY_RE.finditer(line):
        add("assign", m.start(2), m.end(2), key=m.group(1), sep="=", quoted=True)
    for m in NKEY_RE.finditer(line):
        add("known", m.start(), m.end())

    if (not code or cm) and len(line) <= 400:
        for m in PAIR_RE.finditer(line):
            s, e = m.span(1)
            while e > s and line[e - 1] in ".,;:)":
                e -= 1
            if e - s >= 5 and free(s, e):
                add("bare", s, e, note="pair")
                taken.append((s, e))

    for m in EMAIL_OBF_RE.finditer(line):
        add("email", m.start(), m.end())
    cred_urls = [m.span() for m in URLCRED_RE.finditer(line)]
    for m in EMAIL_RE.finditer(line):
        if any(a <= m.start() < b for a, b in cred_urls):
            continue
        add("email", m.start(), m.end())
    for m in IP_RE.finditer(line):
        if all(int(x) <= 255 for x in re.findall(r"\d+", m.group(0).split("/")[0])):
            add("ip", m.start(), m.end(), key=_key_before(line, m.start()))
    email_spans = [m.span() for m in EMAIL_RE.finditer(line)]
    for m in HOST_RE.finditer(line):
        s = m.start()
        after_cred = any(b == s for _, b in cred_urls)
        if (any(a <= s < b for a, b in email_spans) and not after_cred) or re.match(r"\s?=(?!=)", line[m.end():m.end() + 2]):
            continue
        if code and not (s and line[s - 1] in "\"'`/@") or line[m.end():m.end() + 1] == "(" \
                or m.group(0).split(".")[0] in CODE_HEADS:
            continue
        add("host", s, m.end(), key=_key_before(line, s), extra={"url": line[max(0, s - 3):s] == "://"})
    if len(line) <= 400:
        addr = list(ADDRESS_RE.finditer(line))
        for m in addr:
            add("address", m.start(), m.end())
        if addr or EMAIL_RE.search(line) or EMAIL_OBF_RE.search(line) or PHONE_RE.search(line):
            for m in NAME_RE.finditer(line):
                if not any(w in NAME_STOP for w in m.group(0).split()) and not any(a.start() <= m.start() < a.end() for a in addr):
                    add("name", m.start(), m.end())
    for m in PHONE_RE.finditer(line):
        if sum(ch.isdigit() for ch in m.group(0)) >= 8:
            add("phone", m.start(), m.end())
    for m in IBAN_RE.finditer(line):
        raw = m.group(0).replace(" ", "")
        if iban_ok(m.group(0)):
            add("iban", m.start(), m.end())
        elif raw[:2] in IBAN_COUNTRIES and len(raw) >= 16 and sum(ch.isdigit() for ch in raw) >= 14:
            add("iban", m.start(), m.end(), note="unchecked")

    for m in BARE_RE.finditer(line):
        s, e = m.span()
        v = m.group(0)
        while e > s and line[e - 1] in ".:!?":
            e -= 1
        if not free(s, e) or "://" in v:
            continue
        if code and s < cpos and IDENT_ONLY_RE.match(line[s:e]):
            continue
        if e - s >= 8 and BARE_KEEP_RE.search(line[s:e]):
            add("bare", s, e, key=_key_before(line, s))
        elif e - s >= 6 and s >= cpos and cred_line:
            add("bare", s, e, note="ctx")


CRED_WORD_RE = re.compile(r"(?i)pass(?:word|wd|phrase)?\b|pwd|secret|token|credential|api.?key|log.?in\b|auth|bearer|"
                          r"private.?key|access.?key|unlock|vault")
IDENT_ONLY_RE = re.compile(r"^[A-Za-z_$][\w$]*$")
BARE_KEEP_RE = re.compile(r"\d|[+/]|=$|^[A-Za-z]{14,}$")
SETTER_RE = re.compile(r"(?i)^(?:set|with|add|use)?_?(?:password|passwd|pwd|secret|token|api_?key|key|auth_?token|credentials?)$")
QUERY_RE = re.compile(r"[?&]([A-Za-z_][\w.\-]{0,40})=([^&#\s\"'`<>)\\]{6,200})")
NKEY_RE = re.compile(r"(?<![A-Z0-9])S[A-Z][A-Z2-9]{54,58}(?![A-Z0-9a-z])")
AUTHSCHEME_RE = re.compile(r"\b(?:[Bb]asic|BASIC|[Bb]earer|BEARER|NTLM|Negotiate)\s+([A-Za-z0-9+/=_\-.~%]{8,})")
PAIR_RE = re.compile(r"(?<![\w/])[\w.@\-]{2,40}[`'\"]?\s+/\s+([^\s`'\"/]{5,64})")


def _enclosing_call(line: str, pos: int) -> str:
    """Name of the function whose argument list contains `pos`: f(a, "b", <pos>) -> f."""
    depth = 0
    for i in range(pos - 1, max(-1, pos - 300), -1):
        ch = line[i]
        if ch == ")":
            depth += 1
        elif ch == "(":
            if depth == 0:
                m = re.search(r"([A-Za-z_][\w.]{0,60})\s*$", line[max(0, i - 64):i])
                return m.group(1) if m else ""
            depth -= 1
    return ""


KEY_BEFORE_RE = re.compile(r"([A-Za-z_][\w.\-]{0,60})[\"'`\]]{0,2}\s*(?::=|=>|=|:|\()\s*[\w.\[({\s\"'`@+,]{0,40}$")


def _key_before(line: str, pos: int) -> str:
    """Nearest name left of `pos` that is assigned to / called with what stands at pos."""
    m = KEY_BEFORE_RE.search(line[max(0, pos - 120):pos])
    return m.group(1) if m else ""


def is_binary(text: str) -> bool:
    return "\x00" in text[:4096]


PRIORITY_EXT = {".env", ".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".conf", ".properties", ".md", ".txt",
                ".sh", ".csv", ".http", ".log", ".pem", ".key", ""}


def scan_order(files: dict) -> list:
    """Configuration and documentation first, then code, large files last: if time runs out on a huge
    repository, the files most likely to hold secrets have been read."""
    def rank(rel):
        suffix = PurePosixPath(rel).suffix.lower()
        return (0 if suffix in PRIORITY_EXT else 1, len(files[rel]) > 400_000, len(files[rel]))
    return sorted(files, key=rank)


def _extract_chunk(args):
    chunk, deadline = args
    return extract(chunk, deadline, parallel=False)


def extract(files: dict, deadline: float = None, parallel: bool = True) -> list:
    """Candidates of all files. Stops starting new files at `deadline` (a time.monotonic() value)."""
    order = scan_order(files)
    total = sum(len(files[r]) for r in order)
    workers = min(4, os.cpu_count() or 1)
    if parallel and workers > 1 and total > PARALLEL_FROM and os.environ.get("GW_PARALLEL", "1") == "1":
        try:
            chunks = [{} for _ in range(workers * 4)]
            for i, rel in enumerate(order):
                chunks[i % len(chunks)][rel] = files[rel]
            with ProcessPoolExecutor(workers) as pool:
                parts = list(pool.map(_extract_chunk, [(c, deadline) for c in chunks if c]))
            return [c for part in parts for c in part]
        except Exception as e:
            print(f"parallel scan failed ({type(e).__name__}), scanning in one process", file=sys.stderr)
    out, skipped = [], 0
    for rel in order:
        text = files[rel]
        if len(text) > MAX_FILE or is_binary(text):
            continue
        if deadline is not None and time.monotonic() > deadline:
            skipped += 1
            continue
        code = PurePosixPath(rel).suffix.lower() in CODE_EXT
        off = 0
        in_pem, pem_misses = False, 0
        for lineno, line in enumerate(text.split("\n"), 1):
            if in_pem:
                body = PEM_LINE_RE.match(line)
                if PEM_END_RE.search(line):
                    in_pem = False
                elif body:
                    out.append(Candidate(rel, off + body.start(1), off + body.end(1), body.group(1), "pem",
                                         line=line[:200], lineno=lineno))
                    pem_misses = 0
                else:
                    pem_misses += 1
                    if pem_misses > 3 or len(line) > 120:
                        in_pem = False
                if in_pem or body or PEM_END_RE.search(line):
                    off += len(line) + 1
                    continue
            mb = PEM_BEGIN_RE.search(line)
            if mb:
                rest = line[mb.end():]
                if PEM_END_RE.search(rest) or "\\n" in rest:
                    for m in PEM_BODY_RE.finditer(rest):
                        if not m.group(0).startswith("END"):
                            s, body = mb.end() + m.start(), m.group(0)
                            if s and line[s - 1] == "\\":
                                s, body = s + 1, body[1:]
                            if len(body) >= 12:
                                out.append(Candidate(rel, off + s, off + s + len(body), body, "pem1",
                                                     line=line[:200], lineno=lineno))
                else:
                    in_pem, pem_misses = True, 0
            elif len(line) > MAX_LINE:
                for m in KNOWN_RE.finditer(line):
                    out.append(Candidate(rel, off + m.start(), off + m.end(), m.group(0), "known", line=line[:200],
                                         lineno=lineno))
            elif len(line) >= 6:
                scan_line(rel, line, off, lineno, code, out)
            off += len(line) + 1
    if skipped:
        print(f"time budget for scanning reached: {skipped} files left unscanned", file=sys.stderr)
    return out
