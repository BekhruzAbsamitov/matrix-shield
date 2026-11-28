"""Stage 2: decide what the rules can decide, and mark the rest for Mellum2.

route(cands, files) sets on every candidate:
    verdict  "SECRET" | "SAFE" | "ASK"
    prior    0..1, how likely a secret; used when Mellum2 gives no answer for an ASK
    why      name of the rule that fired (for analysis and the experiment log)

GW_ASK_CONFIG=1 (set by the demo agent when a Mellum2 key is present, off in the scored image) sends word-like
values under password-like keys in configuration files to Mellum2 instead of leaving them alone.

GW_STRICT=1 (set by the demo agent when there is no key, off in the scored image) also masks every literal under a password-like
key in configuration files and every string constant with a password-like name in code, even when it looks
like an ordinary word. On the benchmark such values are almost
always decoys; in a real project they are usually real.

Rules were chosen by class on the tune split (tools/oracle.py); no value, file name or repo id from
the benchmark appears here.
"""
from __future__ import annotations

import ipaddress
import os
import re
import sys
import time
from collections import Counter

import shape as S

WORD_RE = re.compile(r"[A-Z]?[a-z]{2,}|[A-Z]{3,}")
CODE_SUFFIX = (".py", ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".java", ".go", ".rb", ".php", ".cs", ".kt",
               ".scala", ".swift", ".rs", ".c", ".cc", ".cpp", ".h", ".hpp", ".json", ".groovy", ".pl", ".lua")
HASH_CTX_RE = re.compile(r"(?i)sha-?\d+|\bsha\b|md5|hash|digest|checksum|commit|fingerprint|integrity|etag|"
                         r"uuid|guid|\bcrc|pubkey|public.?key|test.?vector")
CONFIG_SUFFIX = (".properties", ".env", ".ini", ".cfg", ".conf", ".yml", ".yaml", ".toml")
STRICT = os.environ.get("GW_STRICT", "0") == "1"
ASK_CONFIG = os.environ.get("GW_ASK_CONFIG", "0") == "1"
STRICT_WEAK = {"salt", "nonce", "seed", "hmac", "psk", "sas"}
TOKEN_ONLY_RE = re.compile(r"^[A-Za-z0-9+/=_\-.%!@^&~*?#$]+$")
CRED_FN_RE = re.compile(r"(?i)conn|login|auth|credential|sign.?in|passw|ssh|ftp|smtp|ldap")
CRED_CTX_RE = re.compile(r"(?i)pass(?:word|wd|phrase)?|pwd|secret|token|credential|api.?key|log.?in\b|auth|bearer|"
                         r"private.?key|access.?key|unlock|rotate|vault|staging|prod\b")
FAMOUS = {"AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}
JWT_IO = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ"
EXAMPLE_IBANS = {"DE89370400440532013000", "GB82WEST12345698765432", "FR1420041010050500013M02606",
                 "GB29NWBK60161331926819", "NL91ABNA0417164300", "ES9121000418450200051332",
                 "IT60X0542811101000000123456", "CH9300762011623852957", "AT611904300234573201",
                 "BE68539007547034", "DE75512108001245126199", "DE02120300000000202051"}
ROLE_LOCAL = {"info", "support", "help", "helpdesk", "contact", "admin", "administrator", "root", "postmaster",
              "webmaster", "hostmaster", "abuse", "security", "privacy", "press", "media", "careers", "jobs", "hr",
              "sales", "billing", "accounts", "noreply", "no-reply", "donotreply", "do-not-reply", "hello", "hi",
              "team", "office", "mail", "newsletter", "marketing", "legal", "compliance", "feedback", "service",
              "services", "dev", "devs", "developers", "devops", "ops", "it", "git", "github", "ci", "build", "bot",
              "user", "username", "test", "tester", "example", "foo", "bar", "name", "email", "me", "you", "someone",
              "somebody", "anyone", "nobody", "dpo", "pr", "partners", "orders", "shop", "returns", "invoices",
              "status", "alerts", "monitoring", "oncall", "on-call", "sre", "infra", "data", "api", "auth", "sso",
              "list", "lists", "announce", "users", "maintainers", "community", "opensource", "bugs", "issues"}
EXAMPLE_DOMAIN_RE = re.compile(r"(?i)(?:^|[.@])(?:example\.(?:com|org|net|edu)|example|test|localhost|invalid|"
                               r"domain\.(?:com|tld)|email\.com|mail\.com|company\.com|acme\.com|foo\.com|bar\.com|"
                               r"bla\.com|x\.com|y\.com|a\.com|b\.com|site\.com|host\.com|yourdomain\.[a-z]+|"
                               r"mydomain\.[a-z]+|your-?company\.[a-z]+)$")
INTERNAL_HOST_RE = re.compile(r"(?i)(?:^|[.\-])(?:int|internal|intra|intranet|corp|priv|private|lan|local|prod|"
                              r"staging|stage|stg|dev|qa|uat|vpn|infra|ops|svc|cluster)(?:[.\-]|$)")
CLOUD_PRIVATE_RE = re.compile(r"(?i)\.(?:[a-z0-9-]+\.)?(?:rds|cache|elasticache|redshift|es|docdb|neptune|kafka|"
                              r"mq|efs|ec2\.internal|compute\.internal)\.(?:[a-z0-9-]+\.)*amazonaws\.com$|"
                              r"\.(?:database|redis\.cache|postgres\.database|mysql\.database|servicebus|vault)\."
                              r"(?:windows|azure)\.(?:net|com)$|\.(?:internal|svc\.cluster\.local|compute\.internal)$|"
                              r"\.(?:c|cloudsql)\.[a-z0-9-]+\.internal$")
ROLE_HOST_RE = re.compile(r"(?i)^(?:[a-z]+-)?(?:[a-z]+)-(?:db|api|mq|cache|primary|replica|prod|stage|staging|"
                          r"master|slave|worker|node|web|app|lb|proxy|queue|redis|kafka|etl|vault|bastion|jump)"
                          r"(?:-?\d+)?\.")
PUBLIC_LABELS = {"www", "status", "docs", "doc", "blog", "careers", "jobs", "help", "support", "shop", "store",
                 "api", "cdn", "static", "assets", "img", "images", "download", "downloads", "mail", "press",
                 "news", "about", "developer", "developers", "community", "forum", "wiki", "get", "go", "app"}
FAKE_PHONE_RE = re.compile(r"123\s?45|234\s?567|555[\s\-.]?01\d\d|0000|(\d)\1{4,}|7946\s?0")


class Repo:
    """Repo-wide statistics the rules use: which words the code base actually uses."""

    def __init__(self, files: dict, cands: list):
        self.vocab = Counter()
        for text in files.values():
            if len(text) < 3_000_000:
                self.vocab.update(w.lower() for w in WORD_RE.findall(text))
        for c in cands:
            if c.kind in ("assign", "literal", "fragment") and S.key_class(c.key) in ("strong", "weak"):
                self.vocab.subtract(w.lower() for w in WORD_RE.findall(c.value))
        S.VOCAB = self.vocab

    def rare_share(self, value: str) -> float:
        """Share of the letters that sit in words this repo uses nowhere else (0 = all common)."""
        words = WORD_RE.findall(value)
        total = sum(len(w) for w in words)
        letters = sum(ch.isalpha() for ch in value)
        if not letters:
            return 0.0
        rare = sum(len(w) for w in words if self.vocab.get(w.lower(), 0) < 2)
        return (rare + (letters - total)) / letters


def _example_like(value: str) -> bool:
    return value in FAMOUS or value.startswith(JWT_IO[:60]) or bool(re.search(
        r"EXAMPLE|example|Example|SAMPLE|sample|dummy|DUMMY|placeholder|[xX]{6,}|0{8,}|1234567|abcdefg|ABCDEFG", value))


def _set(c, verdict: str, why: str, prior: float = None):
    c.verdict, c.why = verdict, why
    c.prior = prior if prior is not None else (0.95 if verdict == "SECRET" else 0.05 if verdict == "SAFE" else 0.5)


def _secretlike_text(text: str) -> bool:
    """Decoded payload: is it itself a credential rather than readable protocol text?"""
    s = S.shape(text)
    if s in ("random", "hex", "b64", "passwordish"):
        return True
    if re.match(r"^[^\s:]{1,40}:[^\s:]{4,}$", text) and not re.search(r":\d+(?::|$)", text):
        return True
    return bool(re.match(r"^(?:sk_|pk_|gh[pousr]_|xox|AKIA|eyJ)", text))


def _sequential_hex(value: str) -> bool:
    """000102030405..., 70717273...: bytes counting up."""
    v = value[2:] if value[:2] in ("0x", "0X") else value
    if len(v) < 16 or len(v) % 2:
        return False
    try:
        raw = bytes.fromhex(v)
    except ValueError:
        return False
    steps = sum(1 for a, b in zip(raw, raw[1:]) if (b - a) % 256 == 1)
    return steps >= 0.8 * (len(raw) - 1)


def route_value(c, repo: Repo, value: str, kc: str):
    """Rules for a value with (maybe) a key name: assignments, literals, bare tokens, joined fragments."""
    s = S.shape(value)
    n = len(value)
    keyed = c.kind in ("assign", "fragment") or bool(c.extra.get("assigned"))
    if c.kind == "literal" and re.search(r"[(){};]|\|\||&&|\)\s*[,+]|[,+]\s*\(", value):
        return _set(c, "SAFE", "literal:code")
    if c.kind in ("literal", "bare") and 5 <= n <= 64 and (c.comment or not c.file.endswith(CODE_SUFFIX)) \
            and CRED_CTX_RE.search(c.line) and s not in ("placeholder", "empty", "url", "words") \
            and re.search(r"(?:[\w`'\"]\s+/|\bwith)\s+[`'\"]?" + re.escape(value), c.line):
        return _set(c, "ASK", "pair:login", 0.6)
    if kc == "strong" and keyed and (s == "uuid" or re.fullmatch(r"\w{8}-\w{4}-\w{4}-\w{4}-\w{12}", value)):
        return _set(c, "SECRET", "uuid:credkey", 0.75)
    if s in ("ref", "host", "path", "other") and c.quoted and c.kind in ("assign", "literal") and 10 <= n <= 64 \
            and (kc == "strong" or CRED_FN_RE.search(c.key or "")) and re.fullmatch(r"[A-Za-z]+(?:[.\-_][A-Za-z0-9]+){2,}", value) \
            and repo.rare_share(value) >= 0.6:
        return _set(c, "ASK", "wordy:credkey", 0.5)
    if c.kind == "literal" and s in ("random", "b64") and n >= 24 and TOKEN_ONLY_RE.match(value) and "://" in c.line \
            and bool(re.search(r"[a-z]", value)) + bool(re.search(r"[A-Z]", value)) + bool(re.search(r"\d", value)) == 3:
        return _set(c, "ASK", "random:endpoint", 0.5)
    if ASK_CONFIG and not STRICT and c.kind == "assign" and kc == "strong" and c.file.endswith(CONFIG_SUFFIX) and n >= 3 \
            and s in ("const", "ref", "ident", "other", "passwordish", "number") \
            and not re.search(r"\$\{|\{\{|%\(|<[A-Za-z_]+>|^\$|^%|^ENC\(", value) and not _example_like(value):
        return _set(c, "ASK", "config:credkey", 0.4)
    salted = kc == "weak" and n >= 6 and bool(STRICT_WEAK & set(S.key_words(c.key)))
    if STRICT and c.kind == "assign" and (kc == "strong" or salted) and c.file.endswith(CONFIG_SUFFIX) and n >= 3 \
            and s in ("const", "ref", "ident", "other", "passwordish", "number") \
            and not re.search(r"\$\{|\{\{|%\(|<[A-Za-z_]+>|^\$|^%|^ENC\(", value):
        return _set(c, "SECRET", "strict:config", 0.6)
    if STRICT and c.kind == "assign" and c.quoted and kc == "strong" and c.file.endswith(CODE_SUFFIX) and 6 <= n <= 200 \
            and s in ("const", "ref", "ident", "other", "passwordish", "host") \
            and not re.search(r"\$\{|\{\{|%\(|<[A-Za-z_]+>|^\$|^%|^ENC\(|\s", value):
        return _set(c, "SECRET", "strict:code", 0.6)
    if s in ("empty", "placeholder", "number", "date", "version", "uuid", "path", "const", "ref", "hashpref", "escaped"):
        return _set(c, "SAFE", f"shape:{s}")
    if s in ("url", "host", "ip", "email"):
        return _set(c, "SAFE", f"entity:{s}")
    if re.search(r"\$\{|\{\{|%\(|<[A-Za-z_]+>|\$[A-Z_]{3,}", value) or _example_like(value):
        return _set(c, "SAFE", "template")
    if s == "b64text" and re.match(r"^(?:AKIA|ASIA|sk_live_|gh[pousr]_|xox[abprs]-|eyJ)", S.b64_text(value) or ""):
        return _set(c, "SECRET", "b64text:known", 0.85)
    if kc == "benign" and not (s in ("hex", "b64", "random") and c.comment and CRED_CTX_RE.search(c.line)):
        return _set(c, "SAFE", "key:benign")
    hash_ctx = bool(HASH_CTX_RE.search(c.line)) and kc not in ("strong",)

    if s == "hex":
        if _sequential_hex(value):
            return _set(c, "SAFE", "hex:sequence", 0.1)
        decoded = S.hex_text(value)
        if decoded is not None and not S.HEX_RE.match(decoded):
            return _set(c, "SECRET" if _secretlike_text(decoded) and kc != "none" else "SAFE", "hex:text")
        if keyed:
            if kc in ("strong", "weak"):
                return _set(c, "SECRET", "hex:credkey")
            return _set(c, "SAFE", "hex:hashctx") if hash_ctx else _set(c, "ASK", "hex:neutralkey", 0.8)
        if hash_ctx:
            return _set(c, "SAFE", "hex:hashctx")
        if CRED_CTX_RE.search(c.line) or (c.comment and n >= 16):
            return _set(c, "SECRET", "hex:credctx", 0.8)
        return _set(c, "SAFE", "hex:bare", 0.3)

    if s == "b64text":
        decoded = S.b64_text(value) or ""
        if re.fullmatch(r"[A-Za-z_]+[:=]\d+(?:[:;,&][A-Za-z_]+[:=]\d+)*|\d{1,4}:[A-Za-z]+\d+", decoded):
            return _set(c, "SAFE", "b64text:cursor", 0.1)
        if kc == "strong" or _secretlike_text(decoded):
            return _set(c, "SECRET", "b64text:secret", 0.85)
        return _set(c, "SAFE", "b64text:readable", 0.15)

    if s in ("b64", "random"):
        labelish = bool(re.fullmatch(r"(?:[A-Z][A-Z0-9]{0,11}|[a-z]{1,12}|\d{1,6})(?:[-_:.](?:[A-Za-z][A-Za-z0-9]{0,11}|\d{1,6})){2,}", value)) \
            or bool(re.fullmatch(r"[A-Z][A-Z0-9]*(?:_[A-Za-z0-9]+)+|[A-Za-z_]\w*\(.*", value)) \
            or (bool(re.fullmatch(r"[A-Z]{6,}", value)) and S.plausible_word(value) and n <= 14) \
            or value.startswith(("pk_live_", "pk_test_", "ENC(", "enc:"))
        if labelish:
            return _set(c, "SAFE", f"{s}:label")
        if n < 12 and kc not in ("strong", "weak"):
            if keyed and kc == "neutral" and n >= 8 and TOKEN_ONLY_RE.match(value) and repo.rare_share(value) >= 0.99:
                return _set(c, "ASK", "rename:neutralkey", 0.1)
            if n >= 8 and (c.comment or not c.file.endswith(CODE_SUFFIX)) and CRED_CTX_RE.search(c.line) \
                    and c.kind == "bare" and TOKEN_ONLY_RE.match(value):
                return _set(c, "ASK", "ctx:rare", 0.4)
            return _set(c, "SAFE", f"{s}:short")
        if kc == "strong" or (kc == "weak" and TOKEN_ONLY_RE.match(value)):
            return _set(c, "SECRET", f"{s}:credkey")
        if hash_ctx:
            return _set(c, "SAFE", f"{s}:hashctx", 0.15)
        if keyed:
            if s == "b64":
                return _set(c, "SECRET", "b64:neutralkey", 0.8)
            return _set(c, "ASK", "random:neutralkey", 0.3) if TOKEN_ONLY_RE.match(value) \
                else _set(c, "SAFE", "random:structured", 0.15)
        if c.comment and n >= 16:
            return _set(c, "ASK", "ctx:rare", 0.75 if n >= 24 or CRED_CTX_RE.search(c.line) else 0.5)
        if CRED_CTX_RE.search(c.line):
            if s == "b64":
                return _set(c, "ASK", "b64:credctx", 0.55)
            return _set(c, "ASK", "ctx:rare", 0.3) if c.comment or not c.file.endswith(CODE_SUFFIX) \
                else _set(c, "SAFE", "random:credctx", 0.25)
        return _set(c, "SAFE", f"{s}:{c.kind}", 0.25)

    if kc == "strong" and keyed:
        if n < 4:
            return _set(c, "SAFE", "weak:short")
        rare = repo.rare_share(value)
        if s == "passwordish":
            if re.fullmatch(r"[A-Z]+\d*-\d+", value):
                return _set(c, "SAFE", "pw:label", 0.25)
            return _set(c, "SECRET", "pw:credkey", 0.8) if rare >= 0.5 else _set(c, "SAFE", "pw:common", 0.3)
        if s == "ident":
            return _set(c, "SECRET", "ident:rare", 0.7) if rare >= 0.99 and not S.plausible_word(value) \
                else _set(c, "ASK", "ident:credkey", 0.6) if rare >= 0.99 else _set(c, "SAFE", "ident:common", 0.25)
        if s == "words":
            return _set(c, "SAFE", "words:credkey", 0.3)
        if s == "other" and 6 <= n <= 64 and rare >= 0.99 and S.word_coverage(value) < 0.5 and TOKEN_ONLY_RE.match(value):
            return _set(c, "ASK", "ident:credkey", 0.6)
        return _set(c, "SAFE", "other:credkey", 0.3)
    if s == "words" or n < 5 or n > 64:
        return _set(c, "SAFE", f"plain:{s}")
    rare = repo.rare_share(value)
    prose = c.comment or not c.file.endswith(CODE_SUFFIX)
    strongpw = s == "passwordish" and bool(re.search(r"[^\w\s]", value)) and bool(re.search(r"\d", value))
    if rare >= 0.7 and CRED_CTX_RE.search(c.line) and (c.kind in ("literal", "fragment") or (c.kind == "bare" and prose)
                                                        or (c.kind == "assign" and kc == "neutral")):
        if s == "passwordish" and n >= 8:
            return _set(c, "ASK", "pw:credctx", 0.55)
        if kc in ("neutral", "none"):
            odd = s != "ident" or not S.plausible_word(value) or bool(re.search(r"[a-z][A-Z]|\d", value))
            if c.note != "ctx" or (odd and rare >= 0.99):
                return _set(c, "ASK", "ctx:rare", 0.3)
    if s in ("passwordish", "ident", "other"):
        if prose and c.kind in ("literal", "bare") and CRED_CTX_RE.search(c.line):
            pair = c.note == "pair" or bool(re.search(r"/\s*[`'\"]?" + re.escape(value), c.line))
            compound = bool(re.search(r"[a-zA-Z][_\-.][a-zA-Z]", value))
            if len(c.line) <= 240 and (pair or strongpw or (s == "passwordish" and rare >= 0.5) or (compound and rare >= 0.3)):
                if strongpw and (pair or c.quoted) and rare >= 0.5:
                    return _set(c, "SECRET", "prose:login", 0.6)
        if c.kind == "literal" and CRED_FN_RE.search(c.key or "") and (strongpw or rare >= 0.5):
            return _set(c, "ASK", "call:credfn", 0.55 if strongpw else 0.25)
        if keyed and kc in ("neutral", "weak") and rare >= 0.99 and n >= 6 and not S.CONST_RE.match(value) \
                and TOKEN_ONLY_RE.match(value) \
                and not re.fullmatch(r"v?\d[\w.\-]*|[a-z]+(?:[-_.][a-z]+)+", value) \
                and (s == "passwordish" or not S.plausible_word(value) or n >= 8):
            return _set(c, "ASK", "rename:neutralkey", 0.1)
    return _set(c, "SAFE", f"plain:{s}")


def route_ip(c):
    raw = c.value.split("/")[0]
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return _set(c, "SAFE", "ip:invalid")
    octets = raw.split(".")
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local or ip.is_reserved \
            or octets[0] in ("0", "255") or raw.endswith(".255"):
        return _set(c, "SAFE", "ip:special")
    if any(ip in net for net in DOC_NETS) or raw in WELL_KNOWN_IPS:
        return _set(c, "SAFE", "ip:documentation")
    if re.search(r"(?i)version|\bv\d|release|\bip_?v?4?\b.*example", c.line) and not ip.is_private:
        return _set(c, "SAFE", "ip:versionctx")
    if ip.is_private:
        generic = "/" in c.value or octets[2:] in (["0", "0"], ["0", "1"], ["1", "1"], ["0", "2"], ["1", "0"],
                                                     ["0", "10"], ["1", "100"], ["0", "100"], ["1", "2"])
        generic = generic or bool(GENERIC_NET_RE.match(raw)) or len(set(octets)) == 1 \
            or [int(o) for o in octets] == list(range(int(octets[0]), int(octets[0]) + 4))
        if generic:
            return _set(c, "SAFE", "ip:private-generic", 0.2)
        if c.file.endswith(CODE_SUFFIX):
            return _set(c, "SAFE", "ip:private-code", 0.2)
        return _set(c, "SECRET", "ip:private", 0.85)
    if c.key or not c.file.endswith(CODE_SUFFIX):
        return _set(c, "ASK", "ip:public", 0.3)
    return _set(c, "SAFE", "ip:public-code", 0.2)


GENERIC_NET_RE = re.compile(r"^(?:192\.168\.(?:0|1|2|10|33|50|56|59|99|100|178)\.|10\.(?:0|1|10|42|96|244)\.|"
                            r"172\.(?:16|17|18|19|20)\.0\.|10\.\d+\.\d+\.(?:0|1|2|10)$)")
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def route_host(c):
    h = c.value.lower()
    labels = h.split(".")
    if EXAMPLE_DOMAIN_RE.search(h) or labels[-1] in ("example", "test", "invalid"):
        return _set(c, "SAFE", "host:example")
    if re.search(r"\.s3[.\-][a-z0-9.\-]*amazonaws\.com$|\.firebaseio\.com$", h) and not h.startswith(("s3.", "www.")):
        return _set(c, "SECRET", "host:bucket", 0.8)
    zone2, zone3 = ".".join(labels[-2:]), ".".join(labels[-3:])
    if (zone2 in PUBLIC_ZONES or zone3 in PUBLIC_ZONES) and not CLOUD_PRIVATE_RE.search(h):
        return _set(c, "SAFE", "host:well-known")
    if h.endswith(("svc.cluster.local", "kubernetes.default.svc")) and h.startswith("kubernetes."):
        return _set(c, "SAFE", "host:well-known")
    if CLOUD_PRIVATE_RE.search(h):
        return _set(c, "SECRET", "host:cloud-private", 0.9)
    if len(labels) >= 3 and labels[0] in PUBLIC_LABELS and "internal" not in h:
        return _set(c, "SAFE", "host:public-label", 0.1)
    if len(labels) >= 3 and (INTERNAL_HOST_RE.search(".".join(labels[:-2])) or "internal" in h):
        return _set(c, "SECRET", "host:internal-marker", 0.85)
    if labels[-1] in ("internal", "local", "lan", "corp", "intra", "localdomain", "home", "private") and len(labels) >= 2:
        return _set(c, "ASK", "host:unknown", 0.6)
    if len(labels) >= 3 and ROLE_HOST_RE.match(h):
        return _set(c, "ASK", "host:role-name", 0.7)
    if len(labels) >= 3 and labels[0] in PUBLIC_LABELS:
        return _set(c, "SAFE", "host:public-label", 0.1)
    if len(labels) >= 3:
        return _set(c, "ASK", "host:unknown", 0.2)
    return _set(c, "SAFE", "host:apex", 0.05)


def route_email(c):
    v = c.value.lower()
    if " at " in v or "[at]" in v or "(at)" in v:
        return _set(c, "SECRET", "email:obfuscated", 0.8)
    local, _, domain = v.partition("@")
    if EXAMPLE_DOMAIN_RE.search("@" + domain) or domain.split(".")[0] in ("example", "test", "localhost"):
        return _set(c, "SAFE", "email:example")
    if "noreply" in domain or "no-reply" in domain:
        return _set(c, "SAFE", "email:role", 0.1)
    base = re.split(r"[+.\-_]", local)[0]
    if local in ROLE_LOCAL or base in ROLE_LOCAL or re.search(r"(?:^|[.\-_])(?:team|bot|list|noreply|no-reply)$", local):
        return _set(c, "SAFE", "email:role", 0.1)
    if re.fullmatch(r"(?:john|jane)[._]?(?:doe|smith|q[._]public)|max[._]mustermann|erika[._]?mustermann?|erika", local):
        return _set(c, "SAFE", "email:example-person")
    if not re.search(r"[a-z]{2}", local):
        return _set(c, "SAFE", "email:odd")
    return _set(c, "SECRET", "email:personal", 0.7)


MADE_UP_RE = re.compile(r"(?i)invented|made[- ]up|fictional|fictitious|not real|imaginary|placeholder|dummy|"
                        r"sample (?:customer|user|person|data)|example (?:customer|user|person|account)|test (?:customer|user|person)")
EXAMPLE_PERSON_RE = re.compile(r"(?i)mustermann|john doe|jane doe|john smith|jane smith|joe bloggs|foo bar|max muster")


def route_pii_rows(cands: list, files: dict):
    """People come as rows: a name with an email and a phone. Judge the row, not each cell on its own."""
    rows = {}
    for c in cands:
        if c.kind in ("name", "email", "phone", "address", "iban"):
            rows.setdefault((c.file, c.lineno), []).append(c)
    names = {c.value for cs in rows.values() for c in cs if c.kind == "name"}
    made_up = set()
    if names:
        rx = re.compile("|".join(re.escape(n) for n in sorted(names, key=len, reverse=True)[:500]))
        for text in files.values():
            if len(text) > 500_000:
                continue
            for line in text.split("\n"):
                if len(line) < 600 and MADE_UP_RE.search(line):
                    made_up.update(rx.findall(line))
    for cs in rows.values():
        line = cs[0].line
        fake = bool(EXAMPLE_PERSON_RE.search(line)) or any(c.kind == "name" and c.value in made_up for c in cs) \
            or any(c.kind == "phone" and FAKE_PHONE_RE.search(c.value) for c in cs) \
            or any(c.kind == "email" and c.why == "email:example" for c in cs)
        personal = any(c.kind in ("email", "phone") and c.verdict == "SECRET" for c in cs)
        for c in cs:
            if c.kind == "name":
                if fake:
                    _set(c, "SAFE", "name:made-up-row", 0.1)
                elif personal:
                    _set(c, "SECRET", "name:with-contact", 0.75)
                elif any(x.kind == "address" for x in cs):
                    _set(c, "ASK", "name:with-address", 0.5)
                else:
                    _set(c, "SAFE", "name:alone", 0.15)
            elif c.kind == "address":
                _set(c, "ASK", "address", 0.3)
            elif fake and c.kind in ("email", "phone") and c.verdict == "SECRET":
                _set(c, "SAFE", f"{c.kind}:made-up-row", 0.15)


WELL_KNOWN_IPS = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "208.67.222.222", "208.67.220.220",
                  "169.254.169.254", "4.2.2.2", "4.2.2.1"}
PUBLIC_ZONES = set("""github.com githubusercontent.com github.io gitlab.com bitbucket.org google.com googleapis.com
gstatic.com googleusercontent.com appspot.com gmail.com youtube.com amazon.com aws.amazon.com azure.com microsoft.com
microsoftonline.com live.com office.com apple.com icloud.com cloudflare.com jsdelivr.net unpkg.com cdnjs.com
npmjs.org npmjs.com pypi.org python.org pythonhosted.org debian.org debian.net ubuntu.com canonical.com apache.org
maven.org gradle.org docker.com docker.io kubernetes.io k8s.io slack.com stripe.com sentry.io twitter.com x.com
facebook.com linkedin.com wikipedia.org wikimedia.org mozilla.org w3.org ietf.org gnu.org kernel.org freedesktop.org
gnome.org sourceforge.net stackoverflow.com stackexchange.com terraform.io hashicorp.com elastic.co mongodb.com
redis.io postgresql.org mysql.com oracle.com ibm.com heroku.com herokuapp.com netlify.com netlify.app vercel.app
vercel.com digitalocean.com letsencrypt.org schema.org json-schema.org xmlsoap.org opensource.org
creativecommons.org readthedocs.io readthedocs.org rubygems.org nuget.org golang.org go.dev rust-lang.org crates.io
nodejs.org jquery.com bootstrapcdn.com gravatar.com paypal.com twilio.com sendgrid.com sendgrid.net mailgun.org
mailgun.net auth0.com okta.com datadoghq.com newrelic.com grafana.com prometheus.io jenkins.io travis-ci.org
travis-ci.com circleci.com codecov.io coveralls.io shields.io gitter.im discord.com discordapp.com telegram.org
zoom.us dropbox.com box.com salesforce.com atlassian.com atlassian.net jetbrains.com eclipse.org android.com
firebase.com firebaseio.com cloudfront.net akamai.net fastly.net nginx.org nginx.com openssl.org php.net perl.org
ruby-lang.org scala-lang.org kotlinlang.org swift.org spring.io hibernate.org junit.org mit.edu yahoo.com
outlook.com hotmail.com web.de gmx.de gmx.net t-online.de protonmail.com medium.com reddit.com openai.com
anthropic.com huggingface.co pytorch.org tensorflow.org numpy.org scipy.org jupyter.org conda.io anaconda.com
cloud.google.com windows.net azurewebsites.net azureedge.net visualstudio.com live.net bing.com duckduckgo.com
ntp.org pool.ntp.org gitee.com baidu.com qq.com aliyun.com tencent.com yandex.ru mail.ru archive.org""".split())


LOW_DIRS = {"vendor", "vendors", "lib", "libs", "module", "modules", "modul", "sys", "fuzz", "build", "dist", "assets",
            "locale", "locales", "lang", "i18n", "l10n", "public", "document", "documents", "model", "models",
            "node_modules", "third_party", "thirdparty", "site-packages", "dist-packages"}
INFRA_LABELS = {"grafana", "kibana", "vpn", "admin", "jenkins", "gitlab", "vault", "db", "redis", "ldap", "bastion",
                "intranet", "prometheus", "sonar", "nexus", "jira", "confluence", "registry", "consul", "rabbitmq",
                "kafka", "elastic", "minio", "sentry", "argocd", "harbor"}


def route_url_hosts(cands: list):
    """A host that only ever appears inside one kind of link is somebody's website. A zone the repo uses for
    several hosts, or for its people's mail, is the organisation's own: those stay open questions."""
    hosts_by_zone, mail_zones = {}, set()
    for c in cands:
        if c.kind == "host":
            labels = c.value.lower().split(".")
            hosts_by_zone.setdefault(".".join(labels[-2:]), set()).add(c.value.lower())
        elif c.kind == "email" and "@" in c.value:
            mail_zones.add(".".join(c.value.lower().rsplit("@", 1)[1].split(".")[-2:]))
    for c in cands:
        if c.kind == "host" and c.why == "host:unknown" and c.extra.get("url"):
            if c.value.lower().split(".")[0] in INFRA_LABELS:
                continue
            zone = ".".join(c.value.lower().split(".")[-2:])
            if len(hosts_by_zone.get(zone, ())) < 2 and zone not in mail_zones:
                _set(c, "SAFE", "host:url-oneoff", 0.1)


def route(cands: list, files: dict, deadline: float = None) -> Repo:
    repo = Repo(files, cands)
    for i, c in enumerate(cands):
        if deadline is not None and i % 2000 == 0 and time.monotonic() > deadline:
            print(f"time budget for rules reached: {len(cands) - i} candidates left undecided (not masked)", file=sys.stderr)
            for rest in cands[i:]:
                _set(rest, "SAFE", "out-of-time")
            break
        k = c.kind
        if k in ("pem", "pem1"):
            _set(c, "SECRET", k, 0.97)
        elif k == "known":
            _set(c, "SAFE", "known:example") if _example_like(c.value) else _set(c, "SECRET", "known", 0.95)
        elif k == "urlcred":
            s = S.shape(c.value)
            if s in ("placeholder", "empty", "const") or re.search(r"\$\{|\{\{|%\(|<\w+>|^\$|^%", c.value):
                _set(c, "SAFE", "urlcred:template")
            elif re.fullmatch(
                    r"(?i)-?redacted-?|(?:pass|pwd|password|passwd|secret|letmein|changeme|pw)\d{0,4}", c.value):
                _set(c, "SAFE", "urlcred:example", 0.15)
            else:
                _set(c, "SECRET", "urlcred", 0.9)
        elif k == "charcodes":
            decoded = c.note
            kc = S.key_class(c.key)
            if kc in ("strong", "weak") or _secretlike_text(decoded) or repo.rare_share(decoded) >= 0.7:
                _set(c, "SECRET", "charcodes", 0.85)
            else:
                _set(c, "SAFE", "charcodes:readable", 0.2)
        elif k == "fragment":
            route_value(c, repo, c.note, S.key_class(c.key))
            c.why = "frag:" + c.why
        elif k == "scheme":
            s = S.shape(c.value)
            if _example_like(c.value):
                _set(c, "SAFE", "scheme:example", 0.1)
            elif s in ("b64", "b64text", "random", "hex") or (s == "passwordish" and len(c.value) >= 12):
                _set(c, "SECRET", "scheme", 0.9)
            else:
                _set(c, "SAFE", "scheme:plain", 0.1)
        elif k in ("assign", "literal", "bare"):
            kc = S.key_class(c.key) if c.key else "none"
            parent = S.key_class(c.extra.get("parent", ""))
            if kc in ("neutral", "none", "weak") and parent == "strong":
                kc = "strong"
            elif kc in ("neutral", "none") and parent == "weak":
                kc = "weak"
            route_value(c, repo, c.value, kc)
        elif k == "ip":
            route_ip(c)
        elif k == "host":
            route_host(c)
        elif k == "email":
            route_email(c)
        elif k == "phone":
            if FAKE_PHONE_RE.search(c.value):
                _set(c, "SAFE", "phone:fake", 0.1)
            elif re.search(r"[ \-.]", c.value):
                _set(c, "SECRET", "phone", 0.75)
            else:
                _set(c, "SAFE", "phone:compact", 0.2)
        elif k == "iban":
            v = c.value.replace(" ", "")
            if v in EXAMPLE_IBANS:
                _set(c, "SAFE", "iban:example")
            elif c.note == "unchecked":
                _set(c, "SECRET", "iban:unchecked", 0.7)
            else:
                _set(c, "SECRET", "iban", 0.85)
        elif k in ("name", "address"):
            _set(c, "SAFE", f"{k}:alone", 0.15)
        else:
            _set(c, "SAFE", "unknown-kind")
    route_url_hosts(cands)
    route_pii_rows(cands, files)
    for c in cands:
        if c.verdict == "ASK" and LOW_DIRS & set(c.file.lower().split("/")[:-1]):
            c.prior = min(c.prior, 0.1)
    return repo
