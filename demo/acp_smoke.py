#!/usr/bin/env python3
"""Drive demo/acp_agent.py the way an ACP client (JetBrains Air) does, and print what comes back.

    python3 demo/acp_smoke.py --project demo/sample_project "raise MAX_RETRIES to 3"

Sends initialize, session/new and session/prompt over the agent's stdin and prints every message
the agent writes. Use SHIELD_AGENT_CMD to swap the downstream agent (see acp_agent.py).
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--project", required=True, type=Path)
    ap.add_argument("prompt")
    args = ap.parse_args()
    proc = subprocess.Popen([sys.executable, str(HERE / "acp_agent.py")], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            text=True)

    def call(mid, method, params):
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": mid, "method": method, "params": params}) + "\n")
        proc.stdin.flush()
        while True:
            line = proc.stdout.readline()
            if not line:
                raise SystemExit("agent closed its output")
            msg = json.loads(line)
            assert msg.get("jsonrpc") == "2.0", msg
            if msg.get("id") == mid:
                return msg
            show(msg)

    def show(msg):
        u = msg.get("params", {}).get("update", {})
        kind = u.get("sessionUpdate")
        if kind == "agent_message_chunk":
            print("  agent>", u["content"]["text"].rstrip())
        elif kind in ("tool_call", "tool_call_update"):
            print(f"  [{kind}] {u.get('title', u.get('toolCallId'))} status={u.get('status')}")
            for c in u.get("content") or []:
                if c["type"] == "content":
                    print("      " + c["content"]["text"].replace("\n", "\n      "))
                elif c["type"] == "diff":
                    print(f"      diff for {c['path']} ({len(c.get('oldText') or '')} -> {len(c['newText'])} chars)")
        else:
            print("  ?", msg)

    r = call(1, "initialize", {"protocolVersion": 1, "clientCapabilities": {},
                               "clientInfo": {"name": "acp-smoke", "version": "0"}})
    print("initialize ->", json.dumps(r["result"]))
    r = call(2, "session/new", {"cwd": str(args.project.resolve()), "mcpServers": []})
    sid = r["result"]["sessionId"]
    print("session/new ->", sid)
    r = call(3, "session/prompt", {"sessionId": sid, "prompt": [{"type": "text", "text": args.prompt}]})
    print("session/prompt ->", json.dumps(r.get("result") or r.get("error")))
    r = call(4, "session/unknown", {})
    print("unknown method ->", r["error"]["code"])
    proc.stdin.close()
    proc.wait(timeout=30)


if __name__ == "__main__":
    main()
