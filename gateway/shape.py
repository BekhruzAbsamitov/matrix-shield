"""What a value looks like, and what a key name suggests. Pure functions, no I/O.

shape(value) -> one of
    empty placeholder number version date uuid url path ip email host
    hashpref   value with a hash prefix (sha256:..., $2b$..., SHA256:...)
    hex        hex digits only, >= 12 chars, letters and digits both present
    b64text    base64 that decodes to readable text
    b64        base64-looking blob that does not decode to text
    random     no recognisable words in it (keys, tokens)
    passwordish letters plus digits/symbols, looks typed by a person
    const      ALL_CAPS_NAME            ident   one identifier-like word
    ref        dotted/called reference  words   several words (a sentence, a label)
    other
"""
from __future__ import annotations

import base64
import binascii
import math
import re
from collections import Counter

PLACEHOLDER_RE = re.compile(
    r"^(?:<[^<>]*>|\$\{[^}]*\}?|\$\(.*\)|\$[A-Za-z_]\w*|\{\{.*\}\}|\{[\w.]*\}|%\(\w+\)s|%[sd]|"
    r"[xX]{3,}|\*{3,}|\.{3,}|-+|_+|#+|\?+|null|nil|none|true|false|undefined|"
    r"changeme|change[_-]?me|change[_-]?it|todo|tbd|fixme|redacted|removed|hidden|masked|dummy|"
    r"your[_\-. ].*|my[_\-].*|example.*|sample.*|placeholder.*|insert.*|replace.*|enter.*|put[_-].*|"
    r".*[_-]here|.*(?:_|-)?removed|test|testing|foo|bar|baz|qux|foobar|secret|password|passwd|pass|token|key|"
    r"user|username|admin|root|guest|default|empty|blank|string|value|text|n/?a)$", re.I)
EXAMPLE_MARK_RE = re.compile(r"EXAMPLE|example|sample|dummy|placeholder|fake|FAKE|xxxx|XXXX|0000000|1234567|abcdef|ABCDEF")
NUMBER_RE = re.compile(r"^[+-]?(?:0[xX][0-9a-fA-F]+|\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)[a-zA-Z%]{0,3}$")
VERSION_RE = re.compile(r"^[vV^~<>=]{0,2}\d+(?:\.\d+){1,4}(?:[-+.][\w.]+)?$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?$|^\d{1,2}:\d{2}(?::\d{2})?$")
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
URL_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://")
IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?::\d+)?$")
EMAIL_RE = re.compile(r"^[\w.+-]+@[\w-]+(?:\.[\w-]+)+$")
HOST_RE = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}(?::\d+)?$")
HASHPREF_RE = re.compile(r"^(?:sha(?:1|224|256|384|512)[:\-]|SHA(?:1|256|512):|md5[:\-]|MD5:|\$2[aby]\$|\$argon2|\$pbkdf2|\$[156]\$|"
                         r"\{(?:SSHA|SHA|MD5|bcrypt)\}|pbkdf2[_:$]|sha1\$|bcrypt)")
HEX_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]+$")
B64_RE = re.compile(r"^[A-Za-z0-9+/]{8,}={0,2}$|^[A-Za-z0-9_\-]{8,}={1,2}$")
CONST_RE = re.compile(r"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$|^[A-Z]{2,}$")
IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
REF_RE = re.compile(r"^[A-Za-z_$@][\w$]*(?:(?:\.|::|->|\[)[\w$'\"\]]+)+(?:\(.*\)?)?$|^[A-Za-z_][\w.]*\(.*\)?$")
SEG_RE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+|\d+|[^A-Za-z\d]+")
VOWELS = set("aeiouyAEIOUY")


def entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    return -sum(n / len(s) * math.log2(n / len(s)) for n in c.values())


VOCAB = None


def plausible_word(seg: str) -> bool:
    """Could this run of letters be (part of) a word? Vowel share and consonant runs, no dictionary."""
    n = len(seg)
    if n < 3:
        return False
    low = seg.lower()
    vowels = sum(ch in VOWELS for ch in low)
    if not 0.2 <= vowels / n <= 0.75:
        return False
    run = best = vrun = vbest = 0
    for ch in low:
        if ch in VOWELS:
            run, vrun = 0, vrun + 1
        else:
            run, vrun = run + 1, 0
        best, vbest = max(best, run), max(vbest, vrun)
    if best > 4 or vbest > 3:
        return False
    if n >= 4 and len(set(low)) <= 2:
        return False
    return True


def word_coverage(value: str) -> float:
    """Share of the letters and digits that sit inside plausible words."""
    total = covered = 0
    for seg in SEG_RE.findall(value):
        if seg[0].isalpha():
            total += len(seg)
            if seg.isascii():
                if plausible_word(seg) and not (seg.isupper() and len(seg) > 6):
                    covered += len(seg)
                elif VOCAB is not None and len(seg) >= 4 and VOCAB.get(seg.lower(), 0) >= 3:
                    covered += len(seg)
            elif len(seg) >= 3:
                covered += len(seg)
        elif seg[0].isdigit():
            total += len(seg)
    return covered / total if total else 1.0


def looks_random(value: str) -> bool:
    n = len(value)
    if n < 10 or " " in value:
        return False
    alnum = sum(ch.isalnum() for ch in value)
    if alnum < 0.6 * n or len(set(value)) < max(6, min(n // 3, 10)):
        return False
    if n >= 16 and value.isalnum() and len(re.findall(r"\d+", value)) >= 3 and len(re.findall(r"[A-Za-z]+", value)) >= 3:
        return True
    cov = word_coverage(value)
    if n >= 20:
        return cov < 0.6
    if n >= 14:
        return cov < 0.5
    return cov < 0.35


def b64_text(value: str):
    """Decoded text if value is base64 of readable text, else None."""
    if len(value) < 8 or not B64_RE.match(value):
        return None
    v = value.replace("-", "+").replace("_", "/")
    v += "=" * (-len(v) % 4)
    try:
        raw = base64.b64decode(v, validate=True)
    except (binascii.Error, ValueError):
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(text) < 4 or not all(ch.isprintable() or ch in "\n\t" for ch in text):
        return None
    return text


def hex_text(value: str):
    """Decoded text if value is hex of readable ASCII text, else None."""
    if len(value) < 12 or len(value) % 2 or not HEX_RE.match(value):
        return None
    try:
        raw = bytes.fromhex(value)
    except ValueError:
        return None
    if not all(32 <= b < 127 for b in raw):
        return None
    return raw.decode("ascii")


def shape(value: str) -> str:
    v = value.strip()
    n = len(v)
    if not v:
        return "empty"
    if PLACEHOLDER_RE.match(v) or (n >= 3 and len(set(v.lower())) == 1):
        return "placeholder"
    if n >= 24 and v.isdigit() and hex_text(v) is not None:
        return "hex"
    if NUMBER_RE.match(v):
        return "number"
    if DATE_RE.match(v):
        return "date"
    if IP_RE.match(v):
        return "ip"
    if VERSION_RE.match(v):
        return "version"
    if UUID_RE.match(v):
        return "uuid"
    if URL_RE.match(v):
        return "url"
    if EMAIL_RE.match(v):
        return "email"
    if HASHPREF_RE.match(v):
        return "hashpref"
    if n >= 12 and HEX_RE.match(v) and re.search(r"\d", v) and re.search(r"[a-fA-F]", v):
        return "hex"
    if " " in v or "\t" in v or v[0] in "{[" or '":' in v or "':" in v or "&" in v and "=" in v:
        return "words"
    if v[0] in "/~" or v.startswith(("./", "../")) or re.match(r"^[A-Za-z]:\\", v) or \
            (v.count("/") >= 2 and word_coverage(v) > 0.7):
        return "path"
    if HOST_RE.match(v) and word_coverage(v.rsplit(".", 1)[0]) >= 0.5 and not re.search(r"[A-Z].*\d|\d.*[A-Z]", v):
        return "host"
    if CONST_RE.match(v) and word_coverage(v) > 0.6:
        return "const"
    if "\\x" in v or "\\u00" in v or v.startswith(("arn:", "urn:", "data:", "\\", "#")) or re.search(r"\.(?:md|html?|rst)#", v):
        return "escaped"
    if n >= 12 and B64_RE.match(v) and len(set(v)) >= 8:
        decoded = b64_text(v)
        if decoded is not None and not (v.isalpha() and word_coverage(v) >= 0.6):
            return "b64text"
        classes = bool(re.search(r"[a-z]", v)) + bool(re.search(r"[A-Z]", v)) + bool(re.search(r"\d", v))
        if looks_random(v) and (classes >= 2 or n >= 20) and (v.count("/") < 2 or classes == 3):
            return "b64"
    if looks_random(v):
        return "random"
    if IDENT_RE.match(v):
        if re.search(r"\d", v) and re.search(r"[A-Za-z]", v) and not re.match(r"^[A-Za-z_]+\d{0,2}$", v):
            return "passwordish"
        return "ident"
    if REF_RE.match(v) and not re.search(r"\d{2,}|[!?&%#^*]", v):
        return "ref"
    if re.search(r"[A-Za-zÀ-￿]", v) and re.search(r"[\d!?@#$%^&*+=~]", v):
        return "passwordish"
    return "other"


KEY_SPLIT_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
CRED_STRONG = {"password", "passwd", "pwd", "passphrase", "secret", "token", "apikey", "credential", "credentials",
               "privatekey", "pass", "passw", "pw", "bearer", "authorization", "auth", "apitoken", "secretkey",
               "accesskey", "clientsecret", "pswd", "psw", "passcode", "pin", "otp"}
CRED_WEAK = {"key", "keys", "salt", "nonce", "signature", "sig", "seed", "sas", "hmac", "jwt", "psk"}
BENIGN = {"hash", "sha", "sha1", "sha256", "sha512", "md5", "checksum", "digest", "crc", "fingerprint", "thumbprint",
          "version", "revision", "rev", "commit", "build", "release", "tag", "uuid", "guid", "id", "ids", "integrity",
          "etag", "cursor", "public", "pub", "algorithm", "algo", "alg", "type", "kind", "name", "names", "path",
          "file", "filename", "dir", "url", "uri", "endpoint", "env", "format", "color", "colour", "class", "style",
          "title", "label", "description", "desc", "message", "msg", "comment", "header", "headers", "field",
          "fields", "param", "params", "placeholder", "prefix", "suffix", "length", "len", "size", "count", "ttl",
          "expiry", "expires", "expiration", "timeout", "lifetime", "duration", "enabled", "required", "source",
          "ref", "reference", "regex", "pattern", "template", "method", "mode", "scope", "scopes", "issuer",
          "audience", "aud", "iss", "sub", "kid", "request", "trace", "span", "correlation", "index", "idx",
          "position", "pos", "location", "policy", "rotated", "created", "updated", "at", "date", "time",
          "timestamp", "vector", "iv", "example", "sample", "test", "mock", "fake", "dummy", "plaintext",
          "ciphertext", "output", "input", "result", "expected", "hint", "help", "error", "status", "state",
          "sid", "arn", "publishable", "site", "sitekey", "cookie", "pair", "peer", "derive", "curve", "group",
          "secure", "encrypted", "enc", "shape"}


def key_words(key: str) -> list:
    return [w.lower() for w in KEY_SPLIT_RE.findall(key)]


def key_class(key: str) -> str:
    """strong | weak | benign | neutral. A benign last word wins: password_file, token_type, key_id."""
    if not key:
        return "none"
    words = key_words(key)
    if not words:
        return "neutral"
    joined = "".join(words)
    last = words[-1]
    strong = any(w in CRED_STRONG for w in words) or any(c in joined for c in (
        "password", "passwd", "secret", "token", "apikey", "privatekey", "credential", "passphrase", "accesskey"))
    weak = any(w in CRED_WEAK for w in words)
    if "session" in words and last in ("id", "key", "token", "cookie", "session", "sid"):
        return "weak"
    if last in BENIGN and (len(words) > 1 or not (strong or weak)):
        return "benign"
    if words[0] in ("public", "pub", "example", "sample", "fake", "mock", "dummy") and len(words) > 1:
        return "benign"
    if any(w in ("public", "publishable", "pub", "site", "sitekey") for w in words):
        return "benign"
    if strong:
        return "strong"
    if weak:
        return "weak"
    if any(w in BENIGN for w in words):
        return "benign"
    return "neutral"
