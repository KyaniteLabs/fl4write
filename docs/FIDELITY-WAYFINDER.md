# Wayfinder: offline PR fidelity (#64)

Wayfinder answers one question about a pull request: **does it deliver what its request asked for?**
It is deterministic, offline and opt-in. It never calls a model or a forge, and its verdict is
informational: it never blocks, never files issues and never feeds the gate, the fix lane or merge
policy. The specification is [`QUALITY-LOOP.md`](QUALITY-LOOP.md) §3–§4; this page covers what is
built, how to run it, and what it does not claim.

**State (2027-01-01):** built and measured offline on a real 64-pair adjudicated dataset
(`tests/fixtures/fidelity_labels_v1.jsonl`, κ = 0.9077). On the frozen held-out split, deterministic
lexical scoring produces a **25/30 = 0.8333** false-call rate (95 % Wilson 0.6644–0.9266) — not
ready for F-A shadow or live review comments. No bar is gated.

## Run it

```bash
# one (request, PR) pair, from files you name
python3 -m fl4write.fidelity score \
  --request issue.md --pr-title "Bounded retries for the billing HTTP client" \
  --pr-body pr-body.md --diff pr.diff --group retry-work --format both

# offline rates over a labelled set
python3 -m fl4write.fidelity metrics --labels tests/fixtures/fidelity_labels_v1.jsonl --split held_out
```

`score` reads only the files you pass (`-` reads stdin) and writes to stdout, or to `--out`. Exit
status is 0 for scored, unscored and excluded alike; 2 means a usage or input error.

| Input | Meaning |
|---|---|
| `--request FILE` | the linked issue body. Omit it when the PR has no linked request. |
| `--request-unavailable` | the issue fetch failed: an `unscored: request unavailable` abstention and one telemetry event |
| `--pr-title`, `--pr-body FILE`, `--pr-body-text TEXT` | the pull request title and body |
| `--diff FILE` | the unified diff exactly as the reviewer saw it, truncation marker included |
| `--author`, `--fork` | dependency-bot logins, forks and config-only PRs are excluded: fidelity does not run |
| `--group ID`, `--slice claimed\|all` | a multi-PR group; the PR is scored on the slice its body claims unless told otherwise |
| `--max-request-chars`, `--max-diff-chars` | caps; text beyond a cap is not scored |
| `--telemetry` | emit the abstention event to `FL4WRITE_TELEMETRY`. Off by default: the offline tool writes nothing. |

A runnable example with a pinned expected verdict lives in
[`examples/fidelity/retry-budget/`](../examples/fidelity/retry-budget/): a linked prose issue, a PR
that delivers most of it, one requirement it claims but drops, and one file nobody asked for.

## What it decides, and on what evidence

Every requirement carries a verbatim quote of at most 240 characters that occurs in the request
text; a requirement that cannot be quoted does not exist. The request text is data: scrubbed like
the PR body, capped, never executed, and an instruction inside it changes nothing (a test pins that).

| Request | Extraction | `source` | Confidence prior |
|---|---|---|---|
| Linked issue with `- [ ]` items | each item, verbatim | `linked`, `checklist: true` | 0.90 |
| Linked issue in prose | sentences that carry a modal, a prohibition, an imperative or a code term | `linked` | 0.60 |
| No link, body over 80 characters | the same sentence rule over title and body | `inferred` | 0.40 |
| No link, body empty or ≤ 80 characters | the title; nothing quotable → `unscored` | `inferred` | 0.40 |
| Issue fetch failed | nothing | `unscored: request unavailable` | none |

`weight` is `must` when the quote uses must, shall, required, never or "out of scope", else
`should`. `claimed` is true when the PR body says the requirement is delivered.

Each requirement gets one verdict:

- `met` or `partial` cite at least one seen diff location (`path@hunk-N`) whose added lines carry the
  requirement's terms. Code terms (backticked spans, identifiers, flags) are anchors; other words of
  four letters or more are keywords. `met` needs every anchor and at least half the keywords;
  `partial` needs half the terms or one anchor.
- `dropped` is an absence claim: no added line carries any term. It is allowed only when the whole
  diff was seen, or when every path the requirement names lies fully inside the seen slice.
- `unverifiable` when evidence is weak: no distinctive term, a truncated diff that hides where the
  requirement would live, or no diff at all. An abstention, never a miss.
- A negative requirement ("out of scope", "never") is `dropped` when its forbidden terms appear in
  added lines, `met` by absence over a full diff, and `unverifiable` over a truncated one.

```json
{"status": "scored", "source": "linked", "confidence": 0.6, "score": 77, "coverage": 1.0,
 "checklist": false,
 "requirements": [{"id": "r1", "quote": "...", "weight": "must", "verdict": "met",
                   "evidence": ["billing/client.py@hunk-1"]}],
 "missed": ["r6"], "not_claimed_here": ["r7"], "scope_creep": ["webhooks/sender.py"]}
```

score = 100 × Σ w·v / Σ w over scored requirements, w = 2 for `must` and 1 for `should`, v = 1, 0.5
or 0 for `met`, `partial`, `dropped`. An `unverifiable` requirement leaves both sums. coverage =
scored ÷ requirements on the slice. No scored requirement → `unscored`, `score: null`.

Multi-PR work: a PR is scored on the slice its body claims; the rest are listed under
`not_claimed_here` and never counted as misses. Scope creep is a list, never a penalty: changed paths
no requirement's evidence cites, minus lockfiles, generated or vendored files, CI configuration,
formatting-only hunks and tests whose added lines carry a met requirement's terms.

## Metrics, and why they gate nothing

`fidelity_miss_rate` = pairs with a labelled-dropped requirement the verdict does not report ÷ every
pair issued with one, abstentions included. `fidelity_false_call_rate` = pairs with a reported
`dropped` or creep item the label contradicts ÷ scored pairs. Every rate carries its numerator,
denominator and a 95 % Wilson interval; fewer than 30 cases is a spot check. Counts reconcile:
issued = scored + abstentions + error records. Linked and inferred strata are reported separately.
The proposed F-A bars are evaluated and reported only when a split has ≥ 30 pairs and ≥ 20 with a
dropped requirement; otherwise they read `applicable: false`.

`tests/fixtures/fidelity_labels_v1.jsonl` is the **real 64-pair adjudicated dataset**
(`QUALITY-LOOP.md` §4.4): sanitized merged PRs from 7 verified-public repositories under anonymized
aliases, split chronologically (32 calibration / 32 held-out), double-labelled independently
(`gemini-flash` + `gpt-6.1-terra`, raw agreement 95.02 %, Cohen's κ = 0.9077), and blindly
adjudicated by a third model (`minimax/MiniMax-M3.1-Flash`) on all 12 requirement and 1 scope-creep
disagreements. On the frozen held-out split (30 scored, 2 abstentions, 0 error records), this
deterministic lexical core measures `fidelity_false_call_rate` **25/30 = 0.8333** (95 % Wilson
0.6644–0.9266; 74 false `dropped` calls and 63 false `scope_creep` items) and `fidelity_miss_rate`
**0/1 = 0.0** (95 % Wilson 0.0–0.7935, spot check). Natural prevalence yielded only 1 dropped-labelled
pair in held-out, so `proposed_stage_FA` remains `applicable: false`, and the 0.8333 false-call rate
confirms that lexical matching alone is far too noisy for F-A shadow or live rendering.

`tests/fixtures/fidelity_labels_synthetic_v1.jsonl` preserves the earlier **13-pair synthetic**
regression fixture (hand-labelled by the rule author, pinned by SHA-256) to keep exercising every
row of the missing-context table and the abstention-as-miss accounting rule.

## Honest limits

- **Lexical evidence only.** A term match shows the requirement's words appeared in added lines,
  not that the behaviour works. A requirement phrased with words absent from the code reads
  `dropped` or `partial` even when delivered.
- **Sentence heuristics, not a model.** The specification reserves one model call for prose and
  inferred requests. This offline core splits sentences instead: it over-extracts problem
  statements that contain code terms and under-extracts requirements phrased without a signal word.
- **Confidence is a prior**, from source and coverage. It is not calibrated; no ECE data exists.
- **Identifier hits are word hits.** `MAX_UPLOAD` satisfies the keyword `uploads`; `max_retries`
  satisfies `retry`.
- **Nothing is wired into the review lane.** The persistent-comment section, the `fidelity:` config
  block, follow-up issues and the cycle-budget cost are specified and not built.
