# Matrix Shield

**🏆 Winner — JetBrains Challenge at hackaTUM 2026**

Project page: https://devpost.com/software/test-8qvdpb

Matrix Shield is a privacy gateway for AI coding agents. It sits between your project and a cloud
model: before your code leaves your machine, it replaces passwords, keys, internal hostnames and
personal data with placeholders. The model works on the sanitized copy. When the answer comes back,
the real values are put back locally.

The model gets the code. You keep the secrets.

## What it does

When you use an AI coding agent, the whole repository goes to the cloud, including things that should
never leave the building. Matrix Shield changes what is sent:

| On your machine | What the model sees |
|---|---|
| `host: atlas.northwind.systems` | `host: <SECRET_5>` |
| `password: "Kranich-Winter-2291!"` | `password: "<SECRET_6>"` |
| `release: 4.12.3` | `release: 4.12.3` |

- **Secrets are masked:** credentials, private keys, internal hosts and IP addresses, personal data.
- **Harmless values stay readable:** hashes, versions, UUIDs, placeholders, public websites. The model
  can still understand and edit the code.
- **One value, one placeholder,** everywhere in the repository, so the code stays consistent.
- **Restore is exact:** every file comes back byte for byte, using a mapping that never leaves your machine.

It was built for the [Mellum2 Privacy Gateway challenge](CHALLENGE.md) by JetBrains. The rules of the
challenge shaped the design: the gateway may call only JetBrains' Mellum2 model, no trained models and
no ready-made secret scanners, and each repository must be processed within 300 seconds.

## Architecture

About 2,000 lines of Python, standard library only, in [`gateway/`](gateway/).

```
repo files
   │
   ▼
candidates.py   find everything that could be sensitive (generous, cheap)
shape.py        describe each value and key: random? words? hex? credential-like key?
   │
   ▼
router.py       hand-written rules, using the repository as context
   │              SECRET → mask        SAFE → leave readable
   │              ASK    → doubtful, with a prior and a reason
   ▼
ask.py          only ASK items go to Mellum2: batches of 12, one question per unique value,
mellum.py       with matching sentences from the project's own documentation
   │
   ▼
detectors.py    final decision; no answer from Mellum2 → mask (fail closed)
gateway.py      replace inline, write mapping.json; `restore` reverses it
```

**Rules decide what a value looks like. Mellum2 decides what it means.**

- **Rules first.** A known token format or a random string under `password` is masked straight away.
  A commit hash or an example domain is left alone. Neither is sent to the model.
- **The model for doubtful cases.** Is this hostname internal or a public site? Is this word a real
  password or a placeholder? Those go to Mellum2, together with the lines of the repository's docs
  that mention them.
- **Fail closed.** On a timeout, a rate limit or an unclear answer, the value is masked anyway.
- **Bounded time.** Scanning, rules and model calls each have a deadline, so large repositories
  finish inside the limit. Tested up to 430 MB (202 s, exact round trip).
- **Integrity.** Only the value is replaced, never the key or the quotes, and a replacement that
  would break a Python, JSON or TOML file is dropped.

## Benchmark results

Measured with the organizers' scorer ([`organizers/score.py`](organizers/score.py)) on the 236
development repositories. `Score = 100 × F1(recall, decoy precision) × integrity`.

| Gateway | Score | Recall | Precision | Integrity |
|---|---|---|---|---|
| Starter, `regex` detector | 29.9 | 0.19 | 0.80 | 0.98 |
| Starter, `entropy` detector | 21.3 | 0.58 | 0.18 | 0.79 |
| **Matrix Shield, rules only** (Docker image, no network) | **89.5** | 0.94 | 0.86 | 1.00 |
| **Matrix Shield with Mellum2** (samples of 10–12 repositories) | **≈ 92** | | | |

Further checks:

- **Held-out data:** 88.8 on a quarter of the development set that was never inspected while tuning.
- **Outside the benchmark:** 85.9 on 101 [Samsung CredData](https://github.com/Samsung/CredData)
  repositories that are not in the development set (starter: 65.0).
- **Speed:** the slowest repository takes 15 s without the model and 91 s with it, of 300 s allowed.
- **Reliability:** 0 of 236 repositories failed or timed out.

These are development-set numbers. The final ranking used a hidden set run by the organizers.

## Try it

```bash
# sanitize a project, then restore it
python3 gateway/gateway.py sanitize --in my-project --out sanitized --map mapping.json
python3 gateway/gateway.py restore  --in sanitized  --out restored  --map mapping.json

# or through Docker, as in the challenge
docker build -t matrix-shield gateway/
```

Without a Mellum2 key the gateway runs on rules alone. With one, set `MELLUM_KEY` (and optionally
`MELLUM_URL`) in the environment; see [`.env.example`](.env.example).

To score it on the benchmark:

```bash
python3 organizers/score.py --bench bench/dev --gateway "python3 gateway/gateway.py" --jobs 8
```

## Use it with a coding agent

[`demo/`](demo/) contains a wrapper that runs the gateway as an
[Agent Client Protocol](https://agentclientprotocol.com) agent, for example in JetBrains Air:

1. Each prompt, the project is sanitized into a shadow copy.
2. The downstream agent (Claude Code in our demo) works on that copy.
3. Its answer and its file edits are brought back with the real values restored.

`demo/install_air_agent.py` registers it in Air, and `demo/cloud_view.py` builds a local page that
shows, side by side, what you saw and what the model actually received.

## Repository layout

| Path | Contents |
|---|---|
| `gateway/` | Matrix Shield: the submitted gateway and its Dockerfile |
| `demo/` | ACP agent, shadow-copy wrapper and the cloud view page |
| `tools/` | Evaluation helpers: dev split, report analysis, candidate oracle |
| `tests/` | Contract and detection tests |
| `starter/`, `organizers/`, `bench/` | The challenge kit: baseline gateway, scorer and data |
| `CHALLENGE.md` | The original task description |

## Credits

Challenge, starter kit, scorer and benchmark by JetBrains for hackaTUM 2026. Most benchmark
repositories are derived from Samsung CredData; see [`NOTICE.md`](NOTICE.md) and [`LICENSE`](LICENSE).
