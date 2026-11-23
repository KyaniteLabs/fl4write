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

## Status — v0.4+ production (fleet of 86 central configs + 44 parked personal-fork configs; see PILOT.md)

All five review modes live (open-PR, post-merge, retro audit, ci_watch,
omnisweep) plus gatekeeper, verify-tests and acceptance metrics. The issues
triage lane is available per-repo via `issues_enabled` + `--issues` (opt-in;
no fleet repo has enabled it yet — luna F3-004 doc truth).
**Usage:** `python3 -m fl4write.cli <config> [--live] [--fixes] [--issues] [--omni]`
(mode flag typos are refused — unknown flags exit 2).

Current fleet state (2026-09-05; recovered [audit ledger](docs/pm-recovery/ROUND-LEDGER.md)): **86 central configs** (+44 personal-account fork configs in `parked-forks/`, outside the `*.fl4write.yaml` planner glob — FL4WRITE writes only to KyaniteLabs)
across GitHub + Forgejo in hourly cycles; the tier scheduler selects due repos
(`run-cycle.sh`, hourly crontab, single-host law — LEARNINGS #17).

The merged suite (exhaustive-loop candidate + main) is **1796 passing + 4 skipped** — count stamped by the doc-truth verifier run on a clean tree; hand-editing this figure is a false receipt (REVIEW LAWS 2026-09-19). (2026-11-23 restamp: +120 regression tests across six UltraQA audit waves — `test_ultraqa_wave1`..`test_ultraqa_wave6` covering URL/writeguard/config/appauth/proxy/scrub/capabilities, diff/models/metrics/gatekeeper/renderer/analyzer, cli/telemetry/state/engine/issues/tiers, forges/executor/fixlane/failure_loop, exhaustive subsystem/worker, and reliability/scripts/CI; count measured by the nested doc-truth verifier run.) (2026-11-20 restamp 4: +18 from card t_0a2166a1 — cron-safe env-file credential delivery for run-cycle.sh, honest listing-failure cycle summary with nonzero exit, and the ModelPlaneDown parking gate; three new files (test_runner_credentials 7 — the real script block under env -i, test_model_preflight 8, test_listing_honesty 4) minus 1 test_fl4write pin folded into the parked-contract rewrite; figure measured by the doc-truth verifier's nested clean-tree run at the PR head, CI is the measurer of record.) (2026-11-20 restamp 3: r2 of the t_f883c4d0 exhaustive_fix._Forge.call writeguard choke, rebased onto main `00f3a18` after #86 (v3 gate loader, +11) landed under open PR #87 — the +2 guard pins ride on top of #86’s base; provisional arithmetic 1656+2=1658, the doc-truth verifier’s nested clean-tree run at the r2 head is the measurer of record.) (2026-11-20 restamp 2: rebased onto main `89a56bc` after round-1 Security review flagged the stale base — main's E1 landing (#81) restamped the base figure to 1645 while this PR was open; the PR's +11 (10 TestConfig gate pins + 1 hidden-fixture fleet-config case) is unchanged by the rebase (the pathlib glob and env seams #81 added do not touch the dotfile fixture's path), so 1645+11=1656 is the expected live count — CI at the rebased head is the measurer of record, not this arithmetic.) (2026-11-20 restamp: +11 tests from the v3 `gate:` loader field, card t_c16ec984 — 10 TestConfig regression pins (loads, absent-is-none, identical-principals/unknown-key/unknown-nested-key/missing-field/wrong-schema-version/traversal-pattern/duplicate-entry refusals, top-level unknown-key pin) + 1 `test_all_fleet_configs_load` fixture case (hidden `.gate-schema-v3.fl4write.yaml`, synthetic principals); figure derived from the local suite arithmetic (1670 local passes + 4 host-only failures proven failing on clean main 408b371 too + 1 guarded nested doc-truth pass = 1675; cross-check 1664+11) because the nested run cannot go green on this seat host — CI at the PR head is the measurer of record.) (2026-11-18 restamp 2: net -19 from the E1 write-containment landing (card t_c7791d3f, PR t_f54af277) — the guard parks the 44 personal-account `*.fork.fl4write.yaml` configs into `parked-forks/` (outside the root `*.fl4write.yaml` planner glob), which removes 44 parametrized fleet-config cases from the suite, and the widened protected-path policy adds 25 new mergepolicy/guard pins; the doc-truth verifier's nested clean-tree run computed 1645 — this figure is the verifier's own output, not hand-declared.) (2026-11-18 restamp: +21 tests net from the #62 custody port + F1 custody enforcement, card t_1030735e — telemetry custody suite ported from PR #62 (13), F1 refusal/probe pins (8), minus none; the doc-truth verifier's nested clean-tree run failed against the stale 1643 with "README must state the live count '1664 passing + 4 skipped'"; this figure is the verifier's own output, not hand-declared.) (2026-11-13 restamp: +38 tests from the E2 protected-merge policy port — the mergepolicy suite plus the exhaustive-lane pins, PR #69; the doc-truth verifier, `TestMECERound9Pins.test_readme_and_gh_wrap_laws`, computed this figure from its nested clean-tree run in CI at head 5d72eb6, where it failed against the stale 1605 with "README must state the live count '1643 passing + 4 skipped'"; this figure is the verifier's own output, not hand-declared.) (2026-11-11 restamp: +13 tests from the telemetry custody sink + boundary-scrub lane, card t_dd1d922a, PR #62's content rebased onto main by this PR; verified by the doc-truth verifier's nested run, not hand-declared.) (2026-11-11 restamp: +10 from the failure loop — telemetry/row/generated-test/fix-lane/publish/guard/scrub pins plus the local end-to-end run; the doc-truth verifier's nested run reported 1605, so the count is derived, not hand-declared.) (2026-10-26 restamp: +41 tests from the Layer 2 mutation lane, PR #53; the doc-truth verifier, `TestMECERound9Pins.test_readme_and_gh_wrap_laws`, computed this figure from its nested clean-tree run in CI run 195, where it failed against the stale 1554, and confirmed it in CI run 196, where it passed; not hand-declared.) (2026-10-15 restamp: +6 tests from the LAW-22 SSH-transport + cadence-preflight + local-fail-closed fix lane; verified by the doc-truth verifier, not hand-declared.) (2026-10-15 restamp 2: +24 tests from the reliability queue — signature-vote anchor determinism, honest-uncertainty confidence/ECE, FP law-note split; verified by the doc-truth verifier, not hand-declared.) (2026-10-15 reconciliation restamp: four-lineage merge tree (mainline 530005d + mini lineage e3097cd + loop 7375fad + mba docs patch), 1554 passing + 4 skipped per the doc-truth verifier's nested run; not hand-declared.)

Older candidate and round counts (round 13 through the 2026-09-16
integration pass) are history; they live in the
[current audit ledger](docs/pm-recovery/ROUND-LEDGER.md) and its round
checkpoints, not here. What is still open: three fresh clean whole-project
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

Round 14 remains open; no exhaustive certification is
claimed. CI on every push. Quality loop on
issue #5; desk charter + incident history on issue #3 and map #63.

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
