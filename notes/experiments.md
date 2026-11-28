# Experiment log

What we tried, the score before and after, and whether we kept it. Scores are from
`organizers/score.py`; "tune" is 184 dev repos, "holdout" is 52 dev repos we never look into
(`tools/split_dev.py`). One repo (`2ba83c6a`, crypto test vectors) holds a third of all tune
secrets, so tune numbers run higher than holdout.

| # | Change | Tune | Holdout | Kept | Why |
|---|---|---|---|---|---|
| 0 | Starter regex detector | 29.8 | 30.7 | baseline | recall 0.19: misses renamed keys, hosts, IPs, PII |
| 1 | Candidates for every `key = value` + value-shape rules (hex, base64, random, password-like), hosts, IPs, emails, phones, IBAN, PEM, char codes, split strings | 70.7 | | yes | recall 0.72, but precision 0.72: 10.9k over-masked lines in real code |
| 2 | Propagate a secret value to all its other occurrences | 70.7 → 74.5 when removed | | no | no recall gain, 3.7k extra over-masked lines |
| 3 | Fix PEM mode running past the key, tighten the base64 test, shrink the "weak credential key" word list (`sid`, `cookie`, `session` out) | 79.6 | 68.2 | yes | precision 0.79 → 0.91 |
| 4 | People as rows (name + email + phone judged together, fake rows detected), list of well-known public domains, hex-of-hex decoding | 82.2 | | yes | PII recall 60% → 88% |
| 5 | Narrow "hash context" words (`release`, `build`, `test` were hiding comment secrets), UUID under a credential key, hosts after `user@`, structured strings judged by their parts | 83.3 | | yes | |

## Baselines (organizers' starter, same scorer, same repos)

| Detector | All 236 dev | Holdout (52) | Same 10 holdout repos as our Mellum2 sample |
|---|---|---|---|
| Starter `regex` | 29.9 (recall 0.19, precision 0.80, integrity 0.98) | 30.7 | 33.3 |
| Starter `entropy` | 21.3 (recall 0.58, precision 0.18, integrity 0.79) | 18.8 | 22.4 |
| Ours, Mellum2 unreachable | 87.3 (recall 0.90, precision 0.85, integrity 1.0) | 85.5 | 83.6 |
| Ours, with Mellum2 | | | 88.9 |

The starter's `mellum` detector was not run: it asks about every candidate (about 75k tokens per repo by the
README's own figures).

## Mellum2

- **Thinking can be switched off** with `chat_template_kwargs: {"enable_thinking": false}`:
  about 80 tokens per candidate instead of about 330, and 0.3 s per request. The docs say it
  cannot be switched off, so confirm with the organizers before relying on it.
- **Without thinking the answers are too loose.** On 6 tune repos (169 questions) it called 16 of
  25 public IPs secret and marked `'Invalid Password'` and `'a secret secret'` as credentials.
- **With thinking the answers are precise.** Same 6 repos: hosts 7 secret / 0 decoys flagged,
  credential-key values 17 secrets / 0 decoys flagged, nothing secret among the SAFE answers.
  We use thinking by default.
- **`max_tokens` is not charged against the per-minute token limit**, only real usage is
  (the header shows a reservation while the request is in flight).

| # | Change | 12-repo tune sample | Kept | Why |
|---|---|---|---|---|
| 6 | Rules only | 71.7 | | reference for the sample |
| 7 | + Mellum2 (thinking) on everything the rules left open, with repo notes for hosts/IPs/people | 78.5 | yes | generated-file recall 67% → 88%; about 25k tokens and up to 200 s per repo |
| 8 | Ask less: dropped question types that never paid off (bare hex, random tokens without a key, common-word passwords), one question per field name instead of per value, public IPs only where a key or prose gives context | rules 74.2 → with Mellum2 81.7 | yes | questions per repo about 100 → 42, tokens per repo about 25k → 14k, slowest repo 198 s → 102 s |

| # | Change | Tune | Holdout | Kept | Why |
|---|---|---|---|---|---|
| 9 | Mask every repeated occurrence of any masked value | 83.3 → 82.5 | | no | precision only |
| 10 | Same, but only for strong credential values quoted again elsewhere | 83.2 | 76.3 | yes | the same password under another variable name is still a leak; costs nothing measurable |
| 11 | `sanitize` never fails: detector errors fall back to rules, then to the starter regex; literal `<SECRET_n>` text in a repo is never used as a placeholder; mapping written ASCII-escaped so undecodable bytes survive | | | yes | a crash scores the repo as fully leaked |

Rules only, through the Docker image with no network (how `restore` and a Mellum2 outage look): holdout 76.3.

## Leak-class round

| # | Change | Result | Kept | Why |
|---|---|---|---|---|
| 12 | `Basic` / `Bearer` / `NTLM` values masked by rule; fields inside a JSON or query string inherit the outer key | tune rules 83.2 → 84.0 | yes | about 650 secrets on tune at almost no precision cost |
| 13 | Prose `user / password` pairs masked by rule whenever a login word is on the line | 14 secrets for about 1,000 over-masked lines | no | far too broad; only the clearest case (typed-looking password in a pair) stayed |
| 14 | Renamed short passwords and call arguments sent to Mellum2; one "is this field a credential?" answer applied to every value of the field | 12-repo sample with Mellum2 81.7 → 80.3 | no | the field answers were right, but they were applied to junk values (IP fragments, patterns): 14 secrets for 147 over-masked lines |
| 15 | Same, with field answers applied only to single-token values, and prose-login questions dropped (181 questions, 0 secrets) | 81.7 → 82.9 | yes | recall 0.757 → 0.786, precision back to 0.876 |
| 16 | Per-question answer cache for development | re-measuring cost 3k tokens instead of 140k | yes | dev only, never active in the image |

## Fail closed or not (Mellum2 unavailable)

`AGENTS.md` says to mask what Mellum2 did not answer. We first masked only candidates whose rule prior was at least 0.5.

| Unanswered candidates masked when prior is at least | Tune | Holdout |
|---|---|---|
| 0.5 (our first choice) | 84.0 | 76.4 |
| 0.3 | 83.3 | 78.8 |
| 0.25 | 83.4 | 79.3 |
| 0 (mask all, the organizers' advice) | 83.1 | 81.5 |

Kept: mask all. After tidying one rule it scores tune 84.3 and holdout 82.4 with no Mellum2 at all, and the
12-repo sample with Mellum2 is unchanged at 82.9. The organizers' advice was right and our first choice cost
5 points on unseen repos whenever the model is not reachable.

## Third round: candidates that were never proposed

| # | Change | Result | Kept | Why |
|---|---|---|---|---|
| 17 | Hostnames directly after `scheme://` were never candidates (a lookbehind excluded `/`). Fixed. | recall up, but every third-party URL host became a question | partly | a real bug: internal hosts in URLs leaked |
| 18 | URL hosts stay open questions only when the repo uses their zone for several hosts or for mail; one-off links are left alone | no-Mellum tune 83.4 → 84.7 | yes | a zone used for many hosts is the organisation's own |
| 19 | Service-style hostnames (`orders-db-02.`) masked by rule | 9 secrets for 139 over-masked lines on the 12-repo sample | no | such names are common in public URLs |
| 20 | Same hostnames sent to Mellum2 instead | 12-repo sample with Mellum2 83.6 → 86.2 | yes | precision 0.85 → 0.91 at the same recall |
| 21 | Private IPs sent to Mellum2 instead of masked by rule | no change (it answered SECRET for all 46) | no | same outcome, more tokens |
| 22 | SQL `identified by X`, `--password X` flags, credential-comment tokens, short renamed values to the field question, publishable keys and `ENC(...)` values left alone, example logins in URLs left alone | included in the numbers below | yes | each a small class |

Numbers after this round:

| | Tune (184) | Holdout (52) |
|---|---|---|
| Starter regex | 29.8 | 30.7 |
| Ours, Mellum2 unreachable (fail closed) | 84.7 | 84.3 |

| Same 10 holdout repos (seed 2) | Score | Recall | Decoy precision |
|---|---|---|---|
| Mellum2 unreachable | 83.6 | 0.92 | 0.77 |
| With Mellum2 | 88.3 | 0.91 | 0.86 |

The earlier version scored 84.65 on these 10 repos. Cost: about 11k tokens and at most 83 s per repo.

## Fourth round: precision, arrays, parsing

| # | Change | Result | Kept | Why |
|---|---|---|---|---|
| 23 | Hex under an ordinary key goes to Mellum2 as a field question; counting byte patterns (`000102...`) left alone; publishable and site keys, pagination cursors, the jwt.io example token, `user:pass@host` mistaken for an email | no-Mellum tune 84.7 → 85.5; holdout sample with Mellum2 88.3 → 88.5 | yes | precision 0.86 → 0.885 on the holdout sample |
| 24 | "Internal" markers (`corp`, `ops`) must be a host label, not part of the company domain (`docs.acme-corp.de` was masked) | in the numbers above | yes | 162 damaged decoys on tune |
| 25 | A rule that treated `letters + up to 3 digits` under a credential key as a label | dropped real passwords such as `lgaquke868` | no | caught by reading leaks the same hour; removed |
| 26 | Values inside arrays (`"tokens": ["...", "..."]`) were never candidates | tune sample with Mellum2 86.6 → 90.3 | yes | about 110 tokens in one repo |
| 27 | Parsing: single-line PEM in JSON (mask swallowed the `n` of `\n`), Python import paths taken for hostnames, mis-paired quotes in minified JS, identifiers in code | tune integrity 0.990 → 0.999, no-Mellum tune 85.7 → 86.8 | yes | integrity multiplies the whole score |
| 28 | Safety net in `sanitize`: a `.py`, `.json` or `.toml` file that parsed before must parse after; the mask that breaks it is dropped | holdout integrity 1.0 | yes | one leaked value costs far less than a broken file |

| 29 | Words the scanned repo itself uses three or more times no longer count as "random" (`String`, `MapOfStringToString`); keys for encrypted values (`secure:`); dotted property names being assigned; GitHub node ids | no-Mellum tune 86.8 → 87.6, holdout 84.7 → 85.5; with Mellum2 tune sample 90.3 → 91.0, holdout sample 88.5 → 88.9 | yes | precision 0.83 → 0.845 at unchanged recall |

| 30 | Instruction for IP addresses in the Mellum2 prompt: secret only if private-range or the notes say the organisation owns it; services run by others are safe even when the text says "our" (NTP, mirrors, webhook sources, a partner's relay) | on the tune sample its SECRET answers went from 33 secrets + 20 decoys to 26 secrets + 0 decoys; tune sample 91.0 → 91.4, holdout sample 88.85 → 88.92 | yes | about 80k tokens to measure |
| 31 | Larger `max_tokens` for small thinking batches | a 5-item batch had returned an empty answer after 4,500 thinking tokens | yes | an empty answer means the whole batch is masked by the fallback |

Final numbers (rows 1 and 2 measured before change 29, the rest after):

| | Score | Recall | Decoy precision | Integrity |
|---|---|---|---|---|
| Starter regex, all dev | about 30 | 0.19 | 0.82 | 0.98 |
| Docker image, no network, all 236 dev repos | 86.5 | 0.90 | 0.83 | 0.999 |
| Holdout (52), Mellum2 unreachable | 85.5 | 0.86 | 0.845 | 1.0 |
| Holdout sample (10), with Mellum2 | 88.9 | 0.88 | 0.90 | 1.0 |
| Tune sample (12), with Mellum2 | 91.4 | 0.88 | 0.94 | 1.0 |

Slowest repo through Docker: 23 s without Mellum2; with Mellum2 the slowest sample repo took 83 s.

## Large repositories and the 300 s limit

The rule stage had no overall time limit: at about 0.6 MB/s through Docker a repository well above 100 MB
would have timed out, which scores as fully leaked. The largest dev repo is 12 MB, so dev never showed it.

Added: scanning stops starting new files 110 s after start and rule decisions 60 s later (the rest is copied
unmasked), files are scanned configuration and docs first and large files last, repositories over 6 MB are
scanned in up to 4 processes, and files over 8 MB are copied without being loaded.

| Repository (Docker, 4 CPUs, no network) | Files | sanitize | restore | Round trip |
|---|---|---|---|---|
| Largest dev repo, 12 MB | 500 | 16 s (was 21 s) | under 1 s | identical |
| Synthetic, 64 MB | 4,916 | 32 s | 4 s | identical |
| Synthetic, 430 MB | 27,895 | 202 s | 14 s | identical |

Score on all 236 dev repos is unchanged at 87.31. Forcing the scan limit down to see the failure mode:
3 s gives 87.26 (up to 8 repos cut off), 1 s gives 74.1. Only recall drops; nothing fails.

## A real project, and strict mode

We ran the gateway on a real Java service (1,152 files, 8.6 MB) through the Air agent, with a local check
that reports only shapes and key names. It masked 321 values in 28 files with no false alarms among the 43
we inspected, and left about 13 real-looking passwords and tokens readable in `.properties` files.

Why: those values look like ordinary words, constants or dotted names. On the benchmark that class is almost
always a decoy (1 secret against 96 decoys on tune), so the rules leave it alone.

| # | Change | Benchmark | Real project | Kept |
|---|---|---|---|---|
| 32 | Send that class to Mellum2 in the scored path | no-Mellum tune 87.6 → 87.5, holdout 85.45 → 85.36 | would catch them | no |
| 33 | `GW_STRICT=1`: in configuration files every literal under a password-like key is masked unless it is a template or `ENC(...)`. On in the demo wrapper and the Air agent, off in the scored image | unchanged (87.6 / 85.45) | all 13 masked | yes |

The benchmark rewards leaving word-like passwords alone; a real deployment should not. Both behaviours are
one flag apart.

## Score rounds after the real-project test

Leaks read by file type on tune showed Go, Java, C# and `.http` files at 63 to 74% recall against 90% overall.

| # | Change | Result | Kept |
|---|---|---|---|
| 34 | Assignments aligned with more than three spaces before `=` were never read (common in Go and Java) | part of the gain below | yes |
| 35 | Session cookies; passwords in URLs whose host is `%s`, `{}` or `localhost`; `key: value` pairs inside string literals; percent-encoded pairs; `testPassword` / `expectedToken` no longer treated as harmless; IBAN-shaped numbers without a valid checksum; the second half of "`user` / `password`" | no-Mellum tune 87.6 → 88.5, holdout 85.5 → 87.2; with Mellum2 tune sample 91.4 → 93.1, holdout sample 88.9 → 90.6 | yes |
| 36 | Nested JSON with escaped quotes, chained `a=1&b=2` pairs, short last line of PEM bodies, SQL `PASSWORD 'x'`, obfuscated UUIDs, dotted made-up passwords and tokens next to a URL (both as Mellum2 questions), wider field-name questions | with Mellum2: holdout sample 90.6 → 91.8, tune sample 93.1 → 93.0. Without Mellum2: holdout 87.2 → 85.9 | yes, with 37 |
| 37 | Unanswered field-name questions are no longer masked by the fallback (353 weight caught for 716 over-masked lines) | no-Mellum tune 88.6, holdout 87.05; with Mellum2 unchanged | yes |

Thresholds between 0.25 and 0.45 for the fallback were tried again and are all worse than masking nearly everything.

Numbers after these rounds:

| | Score | Recall | Decoy precision | Integrity |
|---|---|---|---|---|
| Tune (184), Mellum2 unreachable | 88.6 | 0.94 | 0.84 | 0.999 |
| Holdout (52), Mellum2 unreachable | 87.1 | 0.90 | 0.84 | 1.0 |
| Tune sample (12), with Mellum2 | 93.0 | 0.93 | 0.93 | 1.0 |
| Holdout sample (10), with Mellum2 | 91.8 | 0.94 | 0.89 | 1.0 |

## Samsung CredData beyond dev

The organizers confirmed on Discord that using the public CredData dataset is allowed. All 236 dev repositories
are CredData repositories with the same ids; 101 CredData repositories are not in dev. We downloaded those 101
and converted their labels to the scorer's format (`tools/creddata_labels.py`): true rows as secrets, false
rows as decoys, ambiguous rows left out. Comparing CredData's labels with the dev labels on the 236 shared
repositories shows the challenge drops pure-UUID rows (1,554 became 0) and three small categories, so the
converter drops them too. This set has none of the challenge's disguises and no generated files.

It was used like the tune split: to find classes of misses. No value, file name or repository id from it is in
the detector.

| # | Change | CredData-101 (no Mellum2) | Tune | Holdout | Kept |
|---|---|---|---|---|---|
| | Starter regex | 65.0 | 29.8 | 30.7 | |
| | Before | 78.2 | 89.6 | 87.4 | |
| 38 | From CredData's documented path words: undecided values in vendored and generated directories are not masked without an answer | | 88.6 → 89.6 | 87.1 → 87.4 | yes |
| 39 | Private IPs: never a secret in code files on either set, and common lab ranges are examples; wrappers and setters (`password = Some("x")`, `SetKey("x")`); query parameters; URL passwords with an empty user or on example hosts; bucket and Firebase hostnames; NATS seeds | 84.3 | 89.7 | 87.8 | yes |
| 40 | An unquoted "value" containing a call is code, so its string literals are scanned; ALL-CAPS runs are labels only when they read like a word; hyphenated non-words under a credential key; AWS IAM id prefixes; scattered digits mean random | 85.9 | 89.65 | 88.8 | yes |

With Mellum2 after these: holdout sample 91.8 → 92.8, tune sample 93.0 → 92.5. CredData-101 was not run with
Mellum2 (thousands of host and IP questions in real code).

Why the CredData set scores lower than dev: without generated files, every hostname and public IP question is
a false alarm when Mellum2 is unreachable (about 950 of its 1,850 over-masked lines).

## JetBrains Air

- The ACP agent worked in Air on the first try at protocol level.
- Bug found in the first real run: Mellum2 was skipped (9 values masked instead of 11, internal hosts leaked).
  The gateway's time budget counted from process start, which is right for the one-shot CLI and wrong for a
  long-running agent. Fixed by restarting the budget per prompt.
- Steps are shown live: the downstream agent's stream is turned into one tool-call card per action.
- After failing closed became the default, the prompt masker replaced plain file names with placeholders.
  Prompts are now masked only where the rules are confident.
- The cloud view counts vault values found in what was sent instead of claiming zero. On its first run it
  reported one: the host leaked in the early run described above.
- The downstream agent was confused by placeholders until the prompt it receives explained that `<SECRET_n>`
  values are redacted on purpose.

## Ideas not done yet

- Small-file reading by Mellum2 for prose passwords without any marker.
- Cheap no-thinking pass for the questions that do not fit in the time budget.
