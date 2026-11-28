#!/usr/bin/env python3
"""Register Matrix Shield as a custom ACP agent for JetBrains Air.

    python3 demo/install_air_agent.py

Writes (or updates) ~/.jetbrains/acp.json, keeping any agents already listed there. The Mellum2 key
is taken from MELLUM_KEY or from the repository's .env; it is stored only in that local file.
Restart the IDE afterwards and pick "Matrix Shield" in Air's agent selector.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET = Path.home() / ".jetbrains" / "acp.json"


def mellum_key() -> str:
    if os.environ.get("MELLUM_KEY"):
        return os.environ["MELLUM_KEY"]
    env = ROOT / ".env"
    if env.exists():
        for line in env.read_text().splitlines():
            if line.strip().startswith("MELLUM_KEY="):
                return line.split("=", 1)[1].strip().strip("\"'")
    return ""


def main():
    key = mellum_key()
    if not key or key == "sk-your-team-key":
        sys.exit("No Mellum2 key found: set MELLUM_KEY or put it into .env first.")
    config = {}
    if TARGET.exists():
        try:
            config = json.loads(TARGET.read_text() or "{}")
        except ValueError:
            sys.exit(f"{TARGET} is not valid JSON; fix or remove it first.")
        shutil.copy2(TARGET, TARGET.with_suffix(".json.bak"))
    dirs = [str(Path(p).parent) for p in (shutil.which("claude"), shutil.which("node")) if p]
    path = ":".join(dict.fromkeys(dirs + ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"]))
    config.setdefault("agent_servers", {})["Matrix Shield"] = {
        "command": sys.executable,
        "args": [str(ROOT / "demo" / "acp_agent.py")],
        "env": {"MELLUM_KEY": key, "PATH": path},
    }
    TARGET.parent.mkdir(parents=True, exist_ok=True)
    TARGET.write_text(json.dumps(config, indent=2) + "\n")
    TARGET.chmod(0o600)
    print(f"Matrix Shield registered in {TARGET} (python: {sys.executable}).")
    if not shutil.which("claude"):
        print("Note: `claude` was not found on PATH; set SHIELD_AGENT_CMD in that file to your agent.")
    print("Restart the IDE, then select Matrix Shield in Air's agent selector.")


if __name__ == "__main__":
    main()
