# FL4WRITE

A self-hosted multi-forge review bot: collect and deduplicate PRs by head SHA, scrub untrusted text, ask a configured model for findings, ground them against rule/severity/diff evidence, filter noise, and maintain one persistent review comment per PR. Optional gated lanes verify changed tests, propose own-PR fixes and run broader sweep, triage and exhaustive-loop modes.

## What exists

- GitHub and Forgejo/Gitea adapters, per-repository `*.fl4write.yaml` configs (fail-loud schema), model routes with fallback, persistent comments with deltas, head-SHA review state and atomic checkpoints.
- Open-PR, post-merge, retro, CI-watch and omni (full-tree) review paths; optional issue triage; a test-verifying fix executor with its own-PR merge rails; a failure loop (failure in, fix PR out); a default-off exhaustive bug-resolution loop with Docker test isolation.
- Safety layers: scrubbing and grounding, a second-pass gatekeeper, fork/bot-PR and dependency constraints, own-PR authorship/CI checks, an outbound-write guard limited to KyaniteLabs namespaces, and a protected-path merge policy that keeps guard/auth/merge changes out of auto-merge.
- Measurement: a reliability harness over a 20-defect / 20-clean corpus reporting determinism, recall, false-positive rates (including noise per rule) and calibration; a credential-free operator-path QA runner (`qa/run.sh`). Fleet counts and enablement in the README are dated deployment claims, not live state. The corpus and QA runner are engineering assets, not independent evidence that the bot catches every defect.

CLI is not a safe dry-run default: `shadow` is a config field that defaults to false, so a config that omits it runs live, and `--live` forces writes. Shadow mode still may call models and use credentials. The README names BEHAVIOR.md, but that file is absent from this tree; do not assume its contract was read.

## Proof and limits

The documents and QA runner were checked against this tree's source. The QA runner exercises only dead-loopback, credential-free paths (CLI refusal guards, an unreachable-forge cycle, tier plan envelope, `run-cycle.sh`/`check-dirty.sh` guards); fixture-gated paths (live posting, model-backed reliability eval, Docker exhaustive loop) are reported BLOCKED, not passed. None of this is security sign-off or approval to activate or automerge anything. See [ARCHITECTURE.md](ARCHITECTURE.md), [README.md](README.md) and [qa/operator-paths.yaml](qa/operator-paths.yaml).
