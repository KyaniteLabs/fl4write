# Exhaustive bug-resolution loop — product decisions and expected outcome

Status: accepted product ruling, recorded in-repo (card t_6d7a0dce, ported from
PR #61 onto `main`). Owner: Product (PM Sinter). Implementer: Engineering.
Date: 2026-11-10. Source issue: KyaniteLabs/fl4write #13 (canonical Forgejo
repository; GitHub is a public mirror). Behavior spec:
`EXHAUSTIVE-BUG-RESOLUTION.md`.

## Expected outcome of issue #13

A finished or close-to-finished repository can be put through the exhaustive
loop on request. Each round is recon → fix → refresh → note → fresh context.
The loop certifies the repository as **exhaustively flushed @ `<sha>`** only
after **three consecutive green rounds**, where a green round means all three
of:

1. recon produced zero new valid, unadjudicated defects at the reviewed HEAD;
2. the full configured suite is 100% green, with stored JUnit evidence;
3. no test that passed in the prior green round at the same HEAD is missing or red.

Any finding, any red suite, any regression, any truncated round, and any
outage/deferral resets the consecutive-green counter to zero. Partial coverage
never certifies. The round ledger is the only state that crosses rounds; each
round starts in a fresh context.

Explicitly out of this outcome: declaring exhaustion from prose, from a single
clean review, or from a budget-limited recon that did not cover the whole tree.

## The five accepted decisions (Product, 2026-11-10)

1. **Trigger surface** — an explicit operator CLI plus central per-repo config,
   requested by the repository owner.
2. **Automatic markers** — none in v1; default off.
3. **Caps** — hard cap of 12 rounds; existing per-round bounds of 64 model calls
   and 100,000 reserved output tokens; the fix floor defaults to Critical, with
   an explicit Major option.
4. **Certification surface** — an owned per-repo audit issue carrying the
   state/ledger and stored JUnit/log references; telemetry is supplemental only.
5. **Tier scheduling** — enqueue as bounded maintenance work, never preempt
   normal tiers, one active loop per repository.

## Engineering interpretation recorded with the decisions

- **Trigger.** `python3 -m fl4write.exhaustive …` is the request. The per-repo
  `.fl4write.yaml` may carry the loop policy in its `exhaustive:` section
  (bounds, severity floor, audit issue). Nothing in the engine, tier scheduler,
  or forge watcher imports the loop, so "default off" is structural: there is no
  code path that can start a loop without an operator invocation.
- **Whole-tree coverage versus per-round bounds.** The recon chunker works per
  file, so a complete whole-tree pass on large repositories requires an
  explicitly raised `--max-model-calls` above the 64-call default. The loop
  defers when a budget is exhausted and refuses to certify partial coverage.
- **Fix floor.** Findings below the configured floor are never auto-repaired and
  never silently erased. They are recorded in the round evidence and escalate
  for human disposition; the round stays non-green.
- **Certification.** `--ledger-issue` / `exhaustive.audit_issue` selects the
  owned audit issue. The public body is an allowlisted DTO (round, green flag,
  reviewed/tested head, finding counts, JUnit SHA-256, model usage). Full
  findings and the sealed evidence bundles stay in the private state directory.
- **Tier scheduling.** The loop is a bounded maintenance CLI, never a tier
  preprocessor. The per-repo kernel lock (`CycleLock`, `fl4write/state.py`)
  makes a second concurrent loop exit as "locked" instead of queueing behind the
  first.

## Gates that remain with Simon

- Posting these rulings on public GitHub issue #13 is a public post and still
  needs Simon's explicit go.
- A delegate-quorum audit is required before any fleet enablement (standing
  authority #2).
