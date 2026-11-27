# Matrix Shield: team Matrix plan (HackaTUM 2026, JetBrains challenge)

Handoff notes from planning. README.md and AGENTS.md remain the source of truth for rules;
this file records our decisions, architecture and plan.

## What we are building

A privacy layer between a developer's machine and cloud coding agents (Claude Code, Codex, ...).
It finds secrets with heuristics + Mellum2, replaces them with placeholders (`<SECRET_N>`),
keeps real values in a local vault (`mapping.json`, never sent anywhere), and restores real
values into whatever comes back (agent edits, replies).

Pitch: "Your agent works on your real project, but no secret ever reaches the cloud,
and every edit lands back with the real values."

Key facts:
- Placeholders, not realistic fake values (format required by the challenge).
- Works both ways: sanitize outgoing, restore incoming.
- First run scans the whole repo; later runs rescan only changed files.
- It only protects traffic routed through it: the agent must run in the shadow folder
  or point at our proxy. Also mask the prompt itself and command output the agent reads.
- During the hackathon Mellum2 is a remote JetBrains endpoint; in real use it would run
  locally (open weights, Apache 2.0) so nothing leaves the machine unsanitized. Say this to the jury.

## How we are evaluated

Automatic (hidden repos, image run once after deadline, same `organizers/score.py`):
`Score = 100 × F1(recall, decoy precision) × integrity`
- Recall: caught only if no trace remains (values >= 8 chars: any 60% window, min 8 chars, counts as a leak).
  Mutated/synthetic secrets (renamed, b64, split, charcodes, comment, ...) weigh 2x; plain ones 1x.
- Decoy precision: masked decoys are damaged; any masked span that is neither secret nor decoy also
  counts as a damaged decoy. Over-masking is expensive.
- Integrity = roundtrip × parse × (0.5 + 0.5 × consistency). Parse checks py/json/toml/yaml/js.
- Crash or >300 s per repo = all secrets in that repo leaked, integrity 0.
- Hidden set has different disguises/phrasings/layouts: generalize, never fit to dev values.

Jury (live presentation): live demo with a real agent; how Mellum2 is used; ready for real use;
clarity of explanation; development process (AI-assisted coding, ideas tried, decisions);
evidence it works on unseen repos. Bonus: runs in JetBrains Air via ACP; even better if the
agent behind ours works on a sanitized copy (shadow sync).
Open question: ask organizers on Discord how automatic score and jury are combined.

Baselines measured (15 dev repos, seed 1): regex 27.2 (recall 0.17, precision 0.75),
entropy 23.8 (precision 0.15). Heuristics alone reportedly stall around 50.

## Mellum2 constraints

Endpoint `https://tum-hackathon-api.labs.jb.gg`, model `JetBrains/Mellum2.1-12B-A2.5B-Thinking`,
key in `MELLUM_KEY` (never commit). Deck limits: 10 req/min, 50k tokens/min, ~2M tokens total
per team (may change; read `x-ratelimit-*` headers). ~250 thinking tokens per candidate.
=> ~45 calls per repo in the 300 s limit; batch 30-50 candidates per call; cache every answer
on disk keyed by prompt hash; never run full dev with Mellum; fail closed (no verdict => mask).

## Architecture

Core engine `shield/` (one Python package, used by everything):
1. Candidates: token formats, keyword assignments, URL credentials, PEM, private IPs, hosts,
   emails, phones, IBAN (checksum). Decode-and-rescan (base64, hex, charcodes, URL-encoding,
   reversed, joined `+` fragments), mask the encoded span. Parsers (json/yaml/env/ini) for key names.
2. Repo profile pass: collect domains/IPs/emails/key names + README/docs; one Mellum call per repo
   decides which hosts are internal (e.g. `lyra.isarbyte.zone` secret vs `www.isarbyte.zone` public).
3. Router: obvious secrets (known prefixes, PEM) mask now; obvious decoys (hash near sha/checksum,
   versions, `${VAR}`, changeme, lockfiles) leave; the rest goes to Mellum.
4. Mellum client: batching with ±3 lines of context + key name, strict `N: SECRET|SAFE` output,
   rate-limit aware, disk cache, global time budget, borderline second pass only if budget allows.
5. Masker/vault: decide once per unique value, apply everywhere; mask only the value (not key or
   quotes), never across newlines; stable placeholders across syncs; per-project prefix if the
   repo already contains `<SECRET_` text.

Services:
- CLI + Docker image: `sanitize` / `restore` exactly per README (the scored path).
- Shadow sync: real project -> sanitized shadow folder; agent works there; changed files restored back.
- Matrix Shield ACP agent in JetBrains Air: masks prompts, drives the real agent in the shadow folder, restores replies.
- "Cloud view" log page: shows exactly what left the machine (demo highlight).
- Eval tooling (local only): held-out split, leak/over-mask analysis by category and mutation, dashboard.
- Optional: OpenAI-compatible proxy with streaming restore (buffer partial `<SECRET_` across chunks).

Shared interfaces (agree first):
```python
Candidate = {file, start, end, value, kind, source, key_name, context}
Verdict   = "SECRET" | "SAFE" | "ASK"
Vault     = {"<SECRET_1>": "real value", ...}   # same as mapping.json
```

## Shadow sync

State: real project, shadow folder (`~/.shield/shadows/<project-id>/`), vault + manifest
(per file: hash of real and of shadow content at last sync).
Cycle per agent turn:
1. Sync in: re-sanitize files whose real hash changed, reusing the vault (stable placeholders).
2. Agent runs with cwd = shadow folder.
3. Detect changes against manifest shadow hashes: modified / added / deleted.
4. Sync out: restore placeholders; if the real file changed meanwhile -> conflict (3-way merge or ask);
   deletions go to a trash folder.
5. Update manifest.
Exclude: `.git` (history holds secrets; `git init` fresh in shadow), node_modules/venv/build output,
unneeded binaries; never symlink into the real project. Keep `.env` files, masked.
Edge cases: unknown placeholder from agent -> leave + warn; agent copies a placeholder -> restored;
tests needing real secrets fail in the shadow (accepted trade-off).

## Repo layout

```
gateway/   Dockerfile, gateway.py, candidates/{patterns,decoders,parsers}.py,
           router.py, mellum.py, masker.py
tools/     split_dev.py, analyze.py, run_eval.sh
demo/      wrap_agent.sh, acp_agent.py, cloud_view
tests/     test_roundtrip.py
```
Keep `starter/` untouched as the baseline.

## Team split

- A, candidates: patterns, decoders, parsers. First: starter regexes in the new format, same score.
- B, router + Mellum: cache, batching, rate limits, repo profile, fallback. First: working cache.
- C, robustness + eval: held-out split, analysis, round-trip test, Docker build, submission.
  First: `run_eval.sh tune|holdout` printing score + top leak categories.
- D, live path: wrapper script (sanitize -> `claude -p` -> restore), then ACP agent in Air, then cloud view.

## Timeline and checkpoints

- 0-2 h: private repo (clone, don't fork), add `ksnlk` as read collaborator, key check, held-out split,
  analysis script, Mellum cache, starter scored.
- 2-12 h: candidates + decoders; clearly beat the starter on held-out.
- 12-20 h: router + Mellum prompts/batching, measured on held-out.
- 20-30 h: robustness: byte-exact restore, parsing, time budget, Docker build like the scorer.
  By 24 h the image passes a full scorer run.
- 30-35 h: demo rehearsed twice + backup video.
- Before 36 h: submit repo URL, full 40-char commit hash, Dockerfile path; use the 3-repo start check.

Keep an experiment log from the start (what we tried, score before/after, kept or dropped, why):
the jury asks about the process.

## Demo (3 minutes)

1. Repo with a split base64 token, a DB URL with password, an internal host, a decoy SHA.
2. Without shield: request log shows everything leaking.
3. In Air with shield: "fix the DB connection retry"; cloud view shows only placeholders;
   Mellum catches the split token the rules missed.
4. Edit lands in the real repo with real values; byte-exact diff check passes.
5. One slide: held-out score vs starter, tokens and seconds per repo, recall by disguise type.