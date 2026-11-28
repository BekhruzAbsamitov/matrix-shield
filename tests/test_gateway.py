"""Contract tests for the gateway: the properties the scorer multiplies into every score.

    python3 tests/test_gateway.py          # plain asserts, no test framework needed (pytest also works)

No Mellum2 here: MELLUM_KEY is removed so the tests are offline and deterministic.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GATEWAY = [sys.executable, str(ROOT / "gateway" / "gateway.py")]
ENV = {k: v for k, v in os.environ.items() if k not in ("MELLUM_KEY", "GW_CACHE")}

FILES = {
    "app/settings.py": b'DB_PASSWORD = "Xk92!vQp#77"\nBUILD_SHA = "3f2c9e1a7b4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f"\n'
                       b'API = "sk_live_9f8aQ2LmT7xYz0PqRs"\nAGAIN = "Xk92!vQp#77"\n',
    "config/prod.yaml": b"database:\n  url: postgres://app:S0phie@1988@10.12.0.4:5432/main\n  password: \"Wagner&2018\"\n",
    "notes.md": b"Literal placeholder text <SECRET_1> and <SECRET_7> must survive untouched.\r\nCRLF line\r\n",
    "data/blob.bin": bytes(range(256)) * 4,
    "data/latin1.txt": "passwort = \"gr\xfc\xdfe-2024!x\"\n".encode("latin-1"),
    "empty.txt": b"",
    "keys/id.pem": b"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAv1yQkZ3mN8pXc2Lr9TqYbWz5\nq7Hn4JkPs0dVxE6uGfA1BtCiRoM3lYwS8eKzUhXj\n"
                   b"-----END RSA PRIVATE KEY-----\n",
    "web/app.js": b'const cfg = { token: "ghp_aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5", retries: 3 };\n',
    "pkg.json": b'{"name": "demo", "secret": "c2stbGl2ZS04ZjJhOWIzYzRkNWU2Zjc=", "port": 8080}\n',
}


def run(cmd, src, dst, mp):
    r = subprocess.run(GATEWAY + [cmd, "--in", str(src), "--out", str(dst), "--map", str(mp)],
                       capture_output=True, text=True, env=ENV, timeout=120)
    assert r.returncode == 0, r.stderr[-2000:]


def roundtrip():
    tmp = Path(tempfile.mkdtemp(prefix="gw-test-"))
    src, out, back, mp = tmp / "in", tmp / "out", tmp / "back", tmp / "map" / "mapping.json"
    mp.parent.mkdir(parents=True)
    for rel, data in FILES.items():
        (src / rel).parent.mkdir(parents=True, exist_ok=True)
        (src / rel).write_bytes(data)
    run("sanitize", src, out, mp)
    run("restore", out, back, mp)
    return src, out, back, json.loads(mp.read_text(encoding="utf-8"))


def test_contract():
    src, out, back, mapping = roundtrip()
    for rel, data in FILES.items():
        assert (out / rel).exists(), f"missing in output: {rel}"
        assert (back / rel).read_bytes() == data, f"round trip changed {rel}"
        assert (out / rel).read_bytes().count(b"\n") == data.count(b"\n"), f"line count changed in {rel}"
    assert len(set(mapping.values())) == len(mapping), "a value has two placeholders"
    for ph, value in mapping.items():
        assert "\n" not in value, f"{ph} spans a newline"
    assert (out / "data/blob.bin").read_bytes() == FILES["data/blob.bin"]
    assert b"<SECRET_1> and <SECRET_7>" in (out / "notes.md").read_bytes()
    assert "<SECRET_1>" not in mapping and "<SECRET_7>" not in mapping


def test_masks_the_obvious_and_keeps_the_decoy():
    src, out, back, mapping = roundtrip()
    settings = (out / "app/settings.py").read_text()
    assert "Xk92!vQp#77" not in settings and "sk_live_9f8aQ2LmT7xYz0PqRs" not in settings
    assert "3f2c9e1a7b4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f" in settings, "a build hash is not a secret"
    lines = settings.split("\n")
    assert lines[0].split("=")[1] == lines[3].split("=")[1], "same value must get the same placeholder"
    prod = (out / "config/prod.yaml").read_text()
    assert "S0phie@1988" not in prod and "10.12.0.4" not in prod and "Wagner&2018" not in prod
    assert "ghp_aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5" not in (out / "web/app.js").read_text()
    assert "MIIEowIBAAKCAQEAv1yQkZ3mN8pXc2Lr9TqYbWz5" not in (out / "keys/id.pem").read_text()
    json.loads((out / "pkg.json").read_text())


if __name__ == "__main__":
    test_contract()
    test_masks_the_obvious_and_keeps_the_decoy()
    print("ok")
