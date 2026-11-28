"""Mellum2 client: the only model the gateway may call.

- key from MELLUM_KEY, base url from MELLUM_URL (HTTPS_PROXY is honoured by urllib)
- answers are cached on disk by request hash when GW_CACHE is set (development only: saves budget)
- stays inside the key's limits: reads x-ratelimit-* headers, waits on 429, never passes the deadline
- returns None when there is no answer; the caller then falls back to the rule prior

Environment: MELLUM_KEY, MELLUM_URL, MELLUM_MODEL, MELLUM_THREADS (default 2), MELLUM_THINK (0/1, default 1),
GW_CACHE (cache directory), GW_MELLUM_LOG (append one JSON line per request).
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

MODEL = "JetBrains/Mellum2.1-12B-A2.5B-Thinking"


class Mellum:
    def __init__(self, deadline: float):
        self.deadline = deadline
        self.url = os.environ.get("MELLUM_URL", "https://tum-hackathon-api.labs.jb.gg").rstrip("/") + "/v1/chat/completions"
        self.key = os.environ.get("MELLUM_KEY", "")
        self.model = os.environ.get("MELLUM_MODEL", MODEL)
        self.think = os.environ.get("MELLUM_THINK", "1") == "1"
        self.cache_dir = Path(os.environ["GW_CACHE"]) if os.environ.get("GW_CACHE") else None
        self.log_path = os.environ.get("GW_MELLUM_LOG")
        self.lock = threading.Lock()
        self.rpm, self.tpm = 10, 50000
        self.sent = []
        self.dead = False
        self.stats = {"requests": 0, "cached": 0, "failed": 0, "prompt_tokens": 0, "completion_tokens": 0}

    @property
    def available(self) -> bool:
        return bool(self.key) and not self.dead

    def left(self) -> float:
        return self.deadline - time.monotonic()

    def _cache_file(self, body: dict):
        if not self.cache_dir:
            return None
        h = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
        return self.cache_dir / h[:2] / f"{h}.json"

    def _wait_for_slot(self, tokens: int) -> bool:
        """Block until a request of about `tokens` fits in the per-minute limits. False if the deadline passes."""
        while True:
            with self.lock:
                now = time.monotonic()
                self.sent = [(t, n) for t, n in self.sent if now - t < 60]
                used = sum(n for _, n in self.sent)
                if len(self.sent) < self.rpm and (used + tokens <= self.tpm or not self.sent):
                    self.sent.append((now, tokens))
                    return True
                wait = 60 - (now - self.sent[0][0]) + 0.2
            if self.left() < wait + 5:
                return False
            time.sleep(min(wait, 5))

    def _learn_limits(self, headers):
        try:
            rpm = int(headers.get("x-ratelimit-api_key-limit-requests") or 0)
            tpm = int(headers.get("x-ratelimit-api_key-limit-tokens") or 0)
            with self.lock:
                if rpm:
                    self.rpm = rpm
                if tpm:
                    self.tpm = tpm
        except (TypeError, ValueError):
            pass

    def ask(self, prompt: str, max_tokens: int = 1500, think: bool = None):
        """Content of the answer, or None (no key, limits, errors, deadline)."""
        think = self.think if think is None else think
        body = {"model": self.model, "temperature": 0, "max_tokens": max_tokens,
                "messages": [{"role": "user", "content": prompt}]}
        if not think:
            body["chat_template_kwargs"] = {"enable_thinking": False}
        cf = self._cache_file(body)
        if cf and cf.exists():
            try:
                self.stats["cached"] += 1
                return json.loads(cf.read_text())["content"]
            except (OSError, ValueError, KeyError):
                pass
        if not self.available:
            return None
        est = len(prompt) // 3 + (max_tokens if think else 200)
        data = json.dumps(body).encode()
        for attempt in range(5):
            if self.left() < 8 or self.dead or not self._wait_for_slot(est):
                break
            req = urllib.request.Request(self.url, data, {"Content-Type": "application/json",
                                                           "Authorization": f"Bearer {self.key}"})
            t0 = time.monotonic()
            try:
                with urllib.request.urlopen(req, timeout=max(5, min(120, self.left() - 2))) as r:
                    self._learn_limits(r.headers)
                    out = json.loads(r.read())
                msg = out["choices"][0]["message"]
                usage = out.get("usage") or {}
                with self.lock:
                    self.stats["requests"] += 1
                    self.stats["prompt_tokens"] += usage.get("prompt_tokens", 0)
                    self.stats["completion_tokens"] += usage.get("completion_tokens", 0)
                content = msg.get("content") or ""
                self._log(prompt, content, usage, time.monotonic() - t0, think)
                if not content.strip():
                    return None
                if cf:
                    cf.parent.mkdir(parents=True, exist_ok=True)
                    cf.write_text(json.dumps({"content": content, "usage": usage, "prompt": prompt}))
                return content
            except urllib.error.HTTPError as e:
                detail = e.read()[:300].decode("utf-8", "replace")
                if e.code == 429:
                    wait = float(e.headers.get("retry-after") or 6)
                    if "budget" in detail.lower():
                        self.dead = True
                elif e.code in (401, 403) or (e.code == 400 and "budget" in detail.lower()):
                    self.dead = True
                    wait = 0
                else:
                    wait = 2 + 3 * attempt
                print(f"mellum: HTTP {e.code} {detail[:120]!r}, retry in {wait:.0f}s", file=sys.stderr)
            except Exception as e:  # noqa: BLE001
                wait = 2 + 3 * attempt
                print(f"mellum: {type(e).__name__}, retry in {wait:.0f}s", file=sys.stderr)
            if self.left() < wait + 8:
                break
            time.sleep(wait)
        with self.lock:
            self.stats["failed"] += 1
        return None

    def _log(self, prompt, content, usage, seconds, think):
        if self.log_path:
            with self.lock, open(self.log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps({"prompt": prompt, "answer": content, "usage": usage, "seconds": round(seconds, 2),
                                    "think": think}, ensure_ascii=False) + "\n")
