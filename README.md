# FL4WRITE (`fl4write`)

<p align="center"><img src="branding/fl4write-512.png" alt="FL4WRITE icon: a raw fluorite octahedron with phantom growth and a healed seam" width="160"></p>

**Capability-grounded review:** findings ground in the configured rule set (the org's own CheckYourself capabilities merge into every config); the ``general`` rule remains the bounded fallback for defects no capability names (F2-004 doc truth). Readiness score per repo.

**Day-1 state (2026-09-02, HISTORICAL — current numbers in Status below):** 54 repos across GitHub + Forgejo (own bot identity on both); five review modes live (open-PR, post-merge, retro, ci_watch, omnisweep full-tree); fix lane working (first real fix: Epoch #199); verify-tests runs the diff's own tests deterministically; plus-ultra telemetry stream + Quality Loop (issue #5). 224 tests at the time.

*Official stylization (CEO, 2026-09-01): **FL4WRITE**. Identity surfaces unchanged by law: repo/package `fl4write`, env vars `CODESITTER_*`, markers `fl4write:v1:`, bot logins.*

Self-hosted, multi-forge code review bot — the org's CodeRabbit replacement.
Chartered by the CEO 2026-08-31; built under wayfinder map
[KyaniteLabs/.github #63](https://github.com/KyaniteLabs/.github/issues/63)
(ralplan consensus-approved; behavior contract = BEHAVIOR.md from ticket #64;
best-practices register = ticket #70).

## What it does

One poll-invariant cycle per run: collect open PRs (GitHub primary + Forgejo
mirror, SHA-deduped) → scrub all untrusted text → LLM-brained findings
(champion route + fallback) → ground every finding (rule in vocab, severity in
vocab, path in diff — ungrounded findings are dropped+logged, never posted) →
render the persistent comment (one per PR, edited in place, 🆕 deltas) →
hand actionable findings to the fix lane. **The fix lane is live**: findings
become own-PR fixes under hard rails (fork = comment-only; bot-authored
dependency PRs = read-only; merge re-verifies authorship+CI at the call site;
sandboxed test evidence gates every push). The v0.1 plan shipped the lane as a
tested library first; engine wiring landed with the first live deployment.

## Safety architecture (the parts that are laws, not features)

- **State correctness never depends on timestamps**: re-review fires on
  `head_sha != last_reviewed_sha`, so missed events self-heal next cycle.
  Atomic writes (kill-mid-write safe), cycle lock (no double-post), corrupt
  state = bounded reconcile.
- **The model is never on a direct path to a write.** Its output is data
  until code validates it (grounding + scrub); actions are code-gated.
- **Scrub gate**: control/bidi/zero-width chars, data: URLs, base64 images,
  remote src=, hidden HTML, and our own comment markers are neutralized on
  everything crossing the trust boundary (PR bodies, commit text, findings).
- **Fix-lane rails asserted in code at call sites**: fork = comment-only;
  bot-authored dependency PRs = read-only; merge re-verifies authorship+CI
  regardless of config.
- **Tone is a renderer-only preset** (`quiet|balanced|assertive|roast`); the
  analyzer is tone-blind; forks are hard-overridden to `balanced`; Critical
  findings always render urgency.

## Adding a repo

Drop a `.fl4write.yaml` in the repo (see the tracked reference instance
`kinocut.fj.fl4write.yaml` for the canonical all-Forgejo form, or any
`*.fl4write.yaml` central config in this repo's root): forge bindings
(exactly one `primary`, others `mirror`), model routes, repo law as `review:`
rules, severity vocab, tone, fix-lane autonomy, known-env failures. Config
validates fail-loud at startup.

## Deployment

v1 trigger = cron (the engine's entry point takes a normalized trigger —
cron is an adapter, not the architecture; the flip list for an event adapter:
hosted brain / acceptable standing listener / existing self-hosted runner).
Run in shadow mode (`shadow: true`) first — findings log, nothing posts.
Cutover checklist: 48h shadow diff reviewed → host decision recorded (always-on
host OR explicitly accepted sleep gap) → PAT scopes enumerated + rotation set.

## Failure loop (generated registry)

One command runs the whole chain:
`python3 -m fl4write.failure_loop --repo O/N --head <sha> --cmd "<failing cmd>"
--branch <base> --config <yaml>`. It runs the command at the exact head,
appends one scrubbed telemetry event through `fl4write.telemetry`, appends one
generated row to [`BUG-SMELL-REGISTRY.md`](BUG-SMELL-REGISTRY.md) (the
hand-written history above the marker is frozen), generates a regression test
pinned to that head SHA and command, and hands the failing file to the existing
fix lane, which writes the fix and opens the PR. `guard_refusal` events are
record-only: they can never produce a fix that touches guard/auth/merge code.
`--no-push` is the local and test path. See
[`docs/FAILURE-LOOP.md`](docs/FAILURE-LOOP.md).

### Deterministic Comorbidity & Static Checks (`MP1–MP9`)

Run FL4WRITE's recursive twin-hunting static audit over any repository (or FL4WRITE itself):

```bash
python3 -m fl4write.comorbidity . --json --fail-on high
```

Checks `MP1`–`MP9` cover silent exception swallowing (`MP1`), raw `urllib` transports (`MP2`), unsafe XML parsing (`MP3`), `shell=True`/missing `git --` separators (`MP4`), non-atomic artifact writes (`MP5`), unsafe `yaml.load`/`eval`/`exec` (`MP6`), Forgejo pagination short-page truncation (`MP7`), fail-open gate/policy defaults (`MP8`), and public-mirror topology/secret leaks (`MP9`).

## Status — v0.4+ production (fleet of 81 central configs + 44 parked personal-fork configs + 4 parked archived configs)

All five review modes live (open-PR, post-merge, retro audit, ci_watch,
omnisweep) plus gatekeeper, verify-tests and acceptance metrics. The issues
triage lane is available per-repo via `issues_enabled` + `--issues` (opt-in;
no fleet repo has enabled it yet — luna F3-004 doc truth).
**Usage:** `python3 -m fl4write.cli <config> [--live] [--fixes] [--issues] [--omni] [--static-only] [--pr <N>]`
(mode flag typos are refused — unknown flags exit 2). CI runs this block on every PR:

```bash readme-test
python3 -m fl4write.cli config.yaml --lvie 2>&1 || echo "exit=$?"
# expect: refusing to run (typo guard)
# expect: exit=2
```

Current fleet state (2026-11-23): **81 central configs** (+44 personal-account fork configs in `parked-forks/` and +4 dormant archived GitHub configs in `parked-archived/`, outside the `*.fl4write.yaml` planner glob — FL4WRITE writes only to KyaniteLabs)
across GitHub + Forgejo in hourly cycles; the tier scheduler selects due repos
(`run-cycle.sh`, hourly crontab, single-host law — LEARNINGS #17).

The merged suite (exhaustive-loop candidate + main) is **3144 passing + 13 skipped** — count stamped by the doc-truth verifier run on a clean tree; hand-editing this figure is a false receipt (REVIEW LAWS 2026-09-19). (2026-11-23 restamp: +789 net tests from UltraQA Waves 1–6 (`+120`), Lane 1 transports/Forgejo/Docker (`+94`), Lane 2 `screen_model`/`gate` v3/capabilities/perf (`+92`), Lane 3 fuzzing/conftest/scrub (`+33`), merge-client `gate` wiring (`+1`), GitHub-audit backports Lanes A/B/C covering PRs #20/#21/#23/#28/#29/#31/#33/#35/#41 (`+408`), Security #291 ASCII-linebreak comorbidities + high-history merged-PR pagination + `ag4te` rename (`+39`), exhaustive per-repo policy + `Critical` fix floor ported from PR #61 (`+5`), and active Forgejo config migration + 4 archived configs parked (`+1` pin, `-4` per-config parametrized cases), and fast non-duplicative CI: single-pass JUnit doc-truth verifier + CI-parity invariant/exec-bit pins (`+8`), and the zero-debt CI pass: blocking mypy (`check_untyped_defs`) + its bug regressions, CI tooling (failure-issue notifier, structure ratchet, `--write` stamping, pinned constraints, workflow invariants) and classified verifier UNVERIFIED health (`+58`); the figure is now stamped by `FL4WRITE_STAMP=1 tools/ci-fast.sh`, never by hand, and the zero-structure-debt pass: every function at cyclomatic complexity <= 25 and every file <= 800 significant lines (31 and 13 offenders before), split-safe protected-merge globs with definition-located coverage pins (`+21`), a gatekeeper demotion-loop mutant pin (`+1`) and closed failed-HTTP responses (`+2`); and the gatekeeper mutation score restored from 90.8% (regressed on `main` since `688eed3`) to 99.7% with the floor raised to 99% (`+5`), and failed HTTP responses closed centrally in `http_client.urlopen` with `http_client`/`git_client`/`model_proxy` added to the protected-merge policy (`+5` coverage pins) and a zero-warning suite enforced (`filterwarnings = error`); historical restamps are in git history (`docs/pm-recovery/ROUND-LEDGER.md`, removed from the tree in `03cd1dd`).)

Older candidate and round counts (round 13 through the 2026-09-16
integration pass) are history and no longer in this tree: the audit ledger and
its round checkpoints (`docs/pm-recovery/ROUND-LEDGER.md`) were removed in the
Tranche 1 hardening (`03cd1dd`) and remain readable in git history. What is
still open: three fresh clean whole-project
rounds, full recon/quorum dogfood, security review sign-off, the CEO quality
adjudication and final main/mirror/runner delivery.

**Live (paid-model) suite:** `FL4WRITE_EVAL=1 python3 -m pytest -q` runs the
cases the default suite skips. It uses `fl4write.fl4write.yaml` (override with
`FL4WRITE_EVAL_CONFIG`) and runtime model credentials, so it exercises whatever
route that config names at the time — check the config, not this README, for
the current route.

For providers that support it, a model route can set `thinking: enabled` or
`thinking: disabled`. Omitting it preserves the provider default. The proxy pins
this setting to the selected route, so isolated callers cannot override it.
For the OpenAI-compatible servers that ignore it (vLLM, llama.cpp, SGLang — the
local thinking models the v0.4.0 dogfood used), a route can instead set
`chat_template_kwargs: {enable_thinking: false}` and/or `reasoning_budget: 0`
(llama.cpp: 0 turns thinking off, a positive number caps it, -1 is unlimited).
Both ride in the request only when set, and the proxy pins them to the route
the same way.
A completion that spends its whole `max_tokens` on reasoning is reported as a
truncation, never as "model down", and counts `model_truncated` in the cycle
line. The review lane retries once with a raised budget only on a direct
`chat`-protocol route with budget headroom — never through the budget proxy,
which admits only the configured budget — and the exhaustive recon defers the
round with the cause.
Run it with `FL4WRITE_EVAL=1 python3 -m pytest -q`;
it uses `fl4write.fl4write.yaml` (override with `FL4WRITE_EVAL_CONFIG`) and
runtime model credentials. The default suite skips those three paid model
cases.

**Host addresses in configs:** tracked configs never carry LAN (RFC1918) host
addresses (pinned by `tests/test_fleet_configs.py`): local engines are reached
on loopback, `run-cycle.sh` supplies `FL4WRITE_MODEL_ENDPOINT` (defaults to
loopback), and the Forgejo configs' `api_base` comes from the runner
environment (`${FL4WRITE_FORGEJO_API_BASE}`, extracted from `~/.bashrc` by
`run-cycle.sh` — no tracked default; an unset var fails the load loud).
Runtime credentials (`CODESITTER_FORGEJO_TOKEN`, `CODESITTER_DEEPSEEK_KEY`)
reach cron-launched cycles from the runner host's 0600 env file
(`~/.config/fl4write/env`, overridable via `FL4WRITE_ENV_FILE`) — cron
never sources `~/.bashrc`, so `run-cycle.sh` reads the file directly;
a group/world-readable file is refused rather than read, and secret
values never reach the repo, the crontab, or any log.

Clean whole-project rounds: **0 of 3**. The exhaustive loop is merged, but no
round has been certified and no exhaustive certification is claimed. CI on
every push. Quality loop on issue #5, specified in
[docs/QUALITY-LOOP.md](docs/QUALITY-LOOP.md); desk charter + incident history on
issue #3 and map #63. Two offline instruments belong to that loop and claim
nothing live: [docs/FIDELITY-WAYFINDER.md](docs/FIDELITY-WAYFINDER.md) (does a
pull request deliver its request, #64; a synthetic set only) and
[docs/OFFLINE-SCALE-BENCH.md](docs/OFFLINE-SCALE-BENCH.md) (scale, #6; timings
bound to one host and its fixtures).

Requested behavior (CEO 2026-09-04, implemented in this draft but not certified or deployed): the **exhaustive bug-resolution
loop** — repeated fresh-eyes recon→fix→refresh→note rounds (new context every round) until
THREE CONSECUTIVE 100%-green loops with zero regressions, then the repo is certified
exhaustively flushed. Spec: [EXHAUSTIVE-BUG-RESOLUTION.md](EXHAUSTIVE-BUG-RESOLUTION.md) ·
tracker: issue #13. Feature tranche; delegate-audited before fleet enablement.
The draft's isolated test runtime and its validation limits are documented in
[the runtime guide](tools/exhaustive-runtime/README.md).

Honest status line (post 2026-09-03 adjudication): the bot is NOT yet
declared fit-for-use at scale — the desk's own adjudicated sample found the
majority of posted Criticals were false positives (see #5 and LEARNINGS
#38-42). Severity-integrity gates, execution-evidence test gating, adapter
containment and the scrub/injection surface were rebuilt under the readiness
gauntlet; phase-2 citation grounding (findings must quote the reviewed
code's bytes) is the remaining gate before re-quoting Q1.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
