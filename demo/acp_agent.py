#!/usr/bin/env python3
"""Matrix Shield as an Agent Client Protocol agent (for JetBrains Air or any ACP client).

The developer chats as usual. Per prompt this agent
  1. sanitizes the workspace into a shadow copy (real values stay in a local vault),
  2. masks the prompt itself,
  3. runs the real coding agent inside the shadow copy, so it never reads a real secret from disk,
  4. shows the answer with the real values put back and writes the agent's edits into the workspace.

ACP is JSON-RPC 2.0 over stdio, one JSON object per line. Standard library only.

Register it in ~/.jetbrains/acp.json:
    "Matrix Shield": {"command": "python3", "args": ["<repo>/demo/acp_agent.py"],
                      "env": {"MELLUM_KEY": "sk-..."}}

Environment:
    MELLUM_KEY        Mellum2 key for the gateway (never passed on to the downstream agent)
    SHIELD_AGENT_CMD  downstream agent as a JSON list; the masked prompt is appended as the last
                      argument. Default: ["claude", "-p", "--permission-mode", "acceptEdits"]
    SHIELD_DETECTOR   gateway detector (default: the gateway's default)
    SHIELD_STATE      folder for shadow copies and vaults (default ~/.shield)
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import traceback
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import shield_run as shield  # noqa: E402
import detectors  # noqa: E402
import gateway  # noqa: E402

VERSION = "0.1.0"
DEFAULT_AGENT = ["claude", "-p", "--permission-mode", "acceptEdits"]
AGENT_NOTE = ("\n\n(Note: this workspace is a sanitized copy. Tokens such as <SECRET_3> stand for real values that "
              "were redacted on purpose. Treat each as the opaque value it replaces: keep it verbatim in code and in "
              "your answer, and do not comment on the redaction.)")
out_lock = threading.Lock()
sessions = {}


def log(*a):
    print("shield-acp:", *a, file=sys.stderr, flush=True)


def send(msg: dict):
    with out_lock:
        sys.stdout.write(json.dumps(msg, ensure_ascii=False) + "\n")
        sys.stdout.flush()


def reply(mid, result=None, error=None):
    msg = {"jsonrpc": "2.0", "id": mid}
    if error:
        msg["error"] = error
    else:
        msg["result"] = result if result is not None else {}
    send(msg)


def update(sid: str, body: dict):
    send({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": sid, "update": body}})


def say(sid: str, text: str):
    update(sid, {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": text}})


def tool(sid: str, title: str, kind: str = "other", status: str = "in_progress") -> str:
    tid = "call_" + uuid.uuid4().hex[:12]
    update(sid, {"sessionUpdate": "tool_call", "toolCallId": tid, "title": title, "kind": kind, "status": status})
    return tid


def tool_done(sid: str, tid: str, title: str = None, text: str = None, status: str = "completed", content=None):
    body = {"sessionUpdate": "tool_call_update", "toolCallId": tid, "status": status}
    if title:
        body["title"] = title
    if content is not None:
        body["content"] = content
    elif text:
        body["content"] = [{"type": "content", "content": {"type": "text", "text": text}}]
    update(sid, body)


class Session:
    def __init__(self, cwd: str):
        self.id = "sess_" + uuid.uuid4().hex[:16]
        self.project = Path(cwd).expanduser().resolve()
        ident = hashlib.sha256(str(self.project).encode()).hexdigest()[:8]
        base = Path(os.environ.get("SHIELD_STATE") or Path.home() / ".shield")
        self.state = base / f"{re.sub(r'[^A-Za-z0-9_.-]', '_', self.project.name)}-{ident}"
        self.turns = 0
        self.proc = None
        self.cancelled = False


STEP_KIND = {"Read": "read", "Edit": "edit", "Write": "edit", "MultiEdit": "edit", "NotebookEdit": "edit",
             "Bash": "execute", "Grep": "search", "Glob": "search", "WebFetch": "fetch", "WebSearch": "fetch"}


def describe_step(block: dict, shadow: Path) -> str:
    """One line for a tool the downstream agent used, with shadow paths shown relative to the workspace."""
    name, args = block.get("name", "tool"), block.get("input") or {}
    target = args.get("file_path") or args.get("path") or args.get("pattern") or args.get("command") or args.get("url") or ""
    target = str(target).replace(str(shadow) + "/", "").replace(str(shadow), ".")
    return f"{name} {target[:120]}".strip()


def prompt_text(blocks: list) -> str:
    parts = []
    for b in blocks or []:
        t = b.get("type")
        if t == "text":
            parts.append(b.get("text", ""))
        elif t == "resource_link":
            parts.append(f"[file: {b.get('uri', '')}]")
        elif t == "resource":
            r = b.get("resource") or {}
            if "text" in r:
                parts.append(f"[file: {r.get('uri', '')}]\n{r['text']}")
    return "\n".join(p for p in parts if p)


def mask_prompt(text: str, mapping: dict, project: Path, shadow: Path) -> str:
    """Known secrets become their placeholders; secrets only typed in the chat get new ones."""
    text = shield.mask_text(text, mapping).replace(str(project), str(shadow))
    try:
        cands = detectors.run_pipeline({"prompt.txt": text}, use_mellum=False)
        spans = [(c.start, c.end) for c in cands if c.verdict == "SECRET" or (c.verdict == "ASK" and c.prior >= 0.5)]
    except Exception:  # noqa: BLE001
        spans = []
    next_id = max([int(m) for m in re.findall(r"<SECRET_(\d+)>", " ".join(mapping))] or [0]) + 1
    by_value = {v: k for k, v in mapping.items()}
    pieces, last = [], 0
    for s, e in gateway.merge(spans):
        value = text[s:e]
        if "<SECRET_" in value or "\n" in value:
            continue
        if value not in by_value:
            by_value[value] = mapping_key = f"<SECRET_{next_id}>"
            mapping[mapping_key] = value
            next_id += 1
        pieces += [text[last:s], by_value[value]]
        last = e
    pieces.append(text[last:])
    return "".join(pieces)


def changed_files(sess: Session, mapping: dict):
    """(relative path, old real text or None, new real text) for files the agent touched in the shadow copy."""
    shadow = sess.state / "shadow"
    before = json.loads((sess.state / "manifest.json").read_text())
    after = shield.snapshot(shadow)
    for rel, h in sorted(after.items()):
        if before.get(rel) != h:
            new = shield.unmask_text(gateway.read(shadow / rel), mapping)
            real = sess.project / rel
            old = gateway.read(real) if real.exists() else None
            yield rel, old, new
    (sess.state / "manifest.json").write_text(json.dumps(after))


def run_prompt(mid, params: dict):
    sid = params.get("sessionId")
    sess = sessions.get(sid)
    if not sess:
        return reply(mid, error={"code": -32002, "message": "Resource not found", "data": {"sessionId": sid}})
    sess.cancelled = False
    try:
        text = prompt_text(params.get("prompt"))
        sess.state.mkdir(parents=True, exist_ok=True)

        tid = tool(sid, "Matrix Shield: sanitizing the workspace")
        mapping = shield.prepare(sess.project, sess.state, os.environ.get("SHIELD_DETECTOR", gateway.DEFAULT_DETECTOR))
        shadow = sess.state / "shadow"
        per_file = []
        for p in shield.project_files(shadow):
            n = len(set(gateway.PLACEHOLDER.findall(gateway.read(p))))
            if n:
                per_file.append(f"{p.relative_to(shadow)}: {n}")
        masked = mask_prompt(text, mapping, sess.project, shadow)
        (sess.state / "mapping.json").write_text(json.dumps(mapping, indent=1, ensure_ascii=True), encoding="utf-8")
        summary = (f"{len(mapping)} sensitive values replaced by placeholders in {len(per_file)} files.\n"
                   + "\n".join(per_file[:30]) + f"\n\nPrompt as sent to the model:\n{masked}")
        tool_done(sid, tid, f"Matrix Shield: {len(mapping)} values masked in {len(per_file)} files", summary)
        if sess.cancelled:
            return reply(mid, {"stopReason": "cancelled"})

        cmd = json.loads(os.environ["SHIELD_AGENT_CMD"]) if os.environ.get("SHIELD_AGENT_CMD") else list(DEFAULT_AGENT)
        is_claude = Path(cmd[0]).name == "claude" and "-p" in cmd
        if is_claude and sess.turns:
            cmd.insert(cmd.index("-p") + 1, "--continue")
        stream = is_claude and "--output-format" not in cmd
        if stream:
            cmd += ["--output-format", "stream-json", "--verbose"]
        tid = tool(sid, f"Running {Path(cmd[0]).name} on the sanitized copy", kind="execute")
        env = {k: v for k, v in os.environ.items() if not k.startswith(("MELLUM_", "GW_", "SHIELD_"))}
        with open(sess.state / "sent.log", "a", encoding="utf-8") as f:
            f.write("\n$ " + " ".join(cmd) + " " + masked + AGENT_NOTE + "\n")
            sess.proc = subprocess.Popen(cmd + [masked + AGENT_NOTE], cwd=shadow, env=env, stdin=subprocess.DEVNULL,
                                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
            spoke = False
            for line in sess.proc.stdout:
                event = None
                if stream and line.startswith("{"):
                    try:
                        event = json.loads(line)
                    except ValueError:
                        event = None
                if event is None:
                    f.write(line)
                    say(sid, shield.unmask_text(line, mapping))
                    continue
                if event.get("type") == "assistant":
                    for block in (event.get("message") or {}).get("content") or []:
                        if block.get("type") == "text" and block.get("text"):
                            f.write(block["text"].rstrip("\n") + "\n")
                            say(sid, shield.unmask_text(block["text"], mapping))
                            spoke = True
                        elif block.get("type") == "tool_use":
                            step = describe_step(block, shadow)
                            f.write(f"[agent step] {step}\n")
                            done = tool(sid, shield.unmask_text(step, mapping), kind=STEP_KIND.get(block.get("name"), "other"))
                            tool_done(sid, done)
                elif event.get("type") == "result" and not spoke and event.get("result"):
                    f.write(str(event["result"]).rstrip("\n") + "\n")
                    say(sid, shield.unmask_text(str(event["result"]), mapping))
            code = sess.proc.wait()
        sess.proc = None
        sess.turns += 1
        if sess.cancelled:
            tool_done(sid, tid, status="failed")
            return reply(mid, {"stopReason": "cancelled"})
        tool_done(sid, tid, status="completed" if code == 0 else "failed")

        for rel, old, new in changed_files(sess, mapping):
            diff = {"type": "diff", "path": str(sess.project / rel), "newText": new}
            if old is not None:
                diff["oldText"] = old
            gateway.write(sess.project / rel, new)
            etid = tool(sid, f"{'Edit' if old is not None else 'Create'} {rel} (real values restored)", kind="edit")
            tool_done(sid, etid, content=[diff])
        reply(mid, {"stopReason": "end_turn"})
    except FileNotFoundError as e:
        say(sid, f"Matrix Shield could not start the downstream agent: {e}. Set SHIELD_AGENT_CMD.")
        reply(mid, {"stopReason": "end_turn"})
    except Exception:  # noqa: BLE001
        log(traceback.format_exc())
        reply(mid, error={"code": -32603, "message": "Internal error", "data": traceback.format_exc()[-800:]})


def handle(msg: dict):
    method, mid, params = msg.get("method"), msg.get("id"), msg.get("params") or {}
    if method is None:
        return
    if method == "initialize":
        return reply(mid, {
            "protocolVersion": 1,
            "agentCapabilities": {"loadSession": False,
                                  "promptCapabilities": {"image": False, "audio": False, "embeddedContext": True}},
            "agentInfo": {"name": "matrix-shield", "title": "Matrix Shield", "version": VERSION},
            "authMethods": [],
        })
    if method == "authenticate":
        return reply(mid, {})
    if method == "session/new":
        cwd = params.get("cwd") or os.getcwd()
        if not Path(cwd).is_dir():
            return reply(mid, error={"code": -32602, "message": f"Invalid params: cwd {cwd!r} is not a directory"})
        sess = Session(cwd)
        sessions[sess.id] = sess
        log(f"session {sess.id} for {sess.project}, state in {sess.state}")
        return reply(mid, {"sessionId": sess.id})
    if method == "session/prompt":
        threading.Thread(target=run_prompt, args=(mid, params), daemon=True).start()
        return
    if method == "session/cancel":
        sess = sessions.get(params.get("sessionId"))
        if sess:
            sess.cancelled = True
            if sess.proc and sess.proc.poll() is None:
                sess.proc.terminate()
        return
    if mid is not None:
        reply(mid, error={"code": -32601, "message": f"Method not found: {method}"})


def main():
    log(f"started, version {VERSION}")
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            handle(json.loads(line))
        except Exception:  # noqa: BLE001
            log(traceback.format_exc())
    for t in threading.enumerate():
        if t is not threading.current_thread() and t.daemon:
            t.join(timeout=600)


if __name__ == "__main__":
    main()
