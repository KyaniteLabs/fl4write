# Lineage reconciliation: GitHub-audit lineage vs. this tree

**Scope.** `git log origin/main..refs/remotes/github-audit/main` lists 28 commits that
exist only on the GitHub audit lineage: 27 numbered PRs (#17–#46, with #27, #39, #40 never
merged there) plus the unnumbered base commit `25c978f` (review-hardening toolkit).

| Ref | Commit |
|---|---|
| `refs/remotes/github-audit/main` | `5e4aeb8` |
| `refs/remotes/origin/main` | `688eed3` (157 commits that the audit lineage lacks) |
| merge-base | `1963133` |
| compared against | branch `chore/lane3-lineage-license-ci`, based on `bd81c03` |

`git cherry` marks all 28 as unmatched. The lineages diverged, so patch-ids never agree and
that command proves nothing. Each row below was checked against the **current tree** by
identifier, file, or behaviour.

## Classes

- **already-covered** — the behaviour is on this branch by a different commit. The evidence
  column names where.
- **backported-here** — landed on this branch by this lane (`chore(lane3)` commit).
- **deferred-architectural-refactor** — depends on a structural rewrite (state-machine
  vocabularies, executor/forge restructuring, new subtrees) that this tree decomposed
  differently. Taking it means a planned merge, not a cherry-pick.
- **deferred-out-of-lane** — a self-contained fix, doc, or test not owned by this lane's
  exclusive file list. It could be backported on its own. Rows with a live defect say so.

## Commit-by-commit

| # | GitHub commit | Class | Evidence on this branch |
|---|---|---|---|
| — | `25c978f` Add independently reviewed source and runtime evidence toolkit | deferred-architectural-refactor | `tools/review-hardening/` is absent (`ls tools` → `exhaustive-runtime`, `reliability-cadence.sh`). About 4k lines in a new subtree with its own conftest and tests. |
| #17 | `1da9466` rename ambiguous `l` loop var (ruff E741) | already-covered | `ruff check . --select E741` passes. The grounding window moved to `exhaustive_core.py:317` and already uses `source_line`. |
| #18 | `6c1e2a5` Apache-2.0 LICENSE + license metadata | **backported-here** | `LICENSE` replaced byte-for-byte from `github-audit/main` (the old copy carried stray "Portions Copyright (c) Microsoft / Google" lines at 189–190 where the audit copy has `Copyright 2026 KyaniteLabs`). `pyproject.toml` gained `license = "Apache-2.0"` and `license-files`. The README "License" section is the coordinator's (README is out of this lane). |
| #19 | `07d863a` LAN model endpoint → loopback in all fleet configs | already-covered | No tracked `*.yaml` holds a LAN, tailnet or private-range host. `Achiote.fl4write.yaml:14` points at `http://127.0.0.1:8908/v1/chat/completions`. The only RFC1918 literals under `fl4write/` are the deny list at `exhaustive_adjudication.py:71`. |
| #20 | `6cf494f` "no tests" reminders land at Minor, not Major | deferred-out-of-lane | `_COVERAGE_GAP_RE` / `_COVERAGE_VERB_RE` are absent from `analyzer.py`. A coverage reminder can still post at Major. The pins `TestCoverageNoteCeiling` are absent too. |
| #21 | `a276786` reliability corpus to 20 defect / 20 clean | deferred-out-of-lane | `reliability_corpus.py` has 430 lines against 993 on the audit lineage. `DEFECT_CASES`=10 and `CLEAN_CASES`=6. `noise_by_rule` is absent from `reliability.py`. |
| #22 | `b84f2dd` tidy repo root; scrub tailnet hosts from docs | deferred-architectural-refactor | The root layout is intact: `AVATAR-PROMPT.txt`, `DESIGN-SYSTEM.md`, `CEO-MENU-2026-09-21.md`, `docs-reliability-report-baseline-2026-09-17.json` and others are still at root. Fleet tooling and `README.md` reference those paths, so a move needs a coordinated re-pointing. |
| #23 | `2a2a0ec` fork detection fails closed when head repo unknown | already-covered | `forges.py:507`: `is_fork = not (isinstance(head_repo, str) and head_repo.casefold() == repo.casefold())`. This is the fail-closed form and also casefolds. `tests/test_fork_detection.py` (14 pins) was not carried. |
| #24 | `2565569` run executed tests in the isolated Docker runtime | deferred-architectural-refactor | `FL4WRITE_TEST_IMAGE` / `FL4WRITE_TEST_ISOLATION` appear nowhere. Only the exhaustive lane uses `exhaustive_sandbox.run_isolated` (`exhaustive.py:253`). The verify and fix lanes in `executor.py` still run on the runner user. `tests/test_test_isolation.py` is absent. |
| #25 | `1bfc8ac` ci: run the review-hardening toolkit tests | deferred-architectural-refactor | It exists only to test `25c978f`'s toolkit, which is absent. Adding the step now would point at a missing directory. |
| #26 | `397c2ed` Forgejo `api_base` literal → `FL4WRITE_FORGEJO_API_BASE` | already-covered | Every `*.fj.fl4write.yaml` uses `api_base: ${FL4WRITE_FORGEJO_API_BASE}` (`grep -L` over them finds none without it). `run-cycle.sh` loads the variable (pinned by `test_ultraqa_wave6`). |
| #28 | `c9c07ba` source-backed product and architecture overview | deferred-out-of-lane | `ARCHITECTURE.md` and `PRODUCT.md` are absent. The text describes the audit lineage's modules, so it needs a rewrite against this tree. |
| #29 | `c0da976` operator-path catalog + credential-free QA runner | deferred-out-of-lane | `qa/` is absent: `operator-paths.yaml`, `run.sh`, `run_paths.py`, `fixtures/`. It is self-contained and could be ported once the paths are checked against this tree. |
| #30 | `890a223` pin scrub/fixlane rails; fix 2 bugs found by mutation | **backported-here** (test fix only) | The handler-thread join race in `test_incomplete_clients_cannot_exceed_host_limit_and_capacity_recovers` was present (a 1 s unchecked `while proxy.handlers` poll). The deterministic fix is applied in `tests/test_model_proxy_boundaries.py`: join the admitted handler threads (5 s cap) and assert none is alive. **Still open from #30:** `fixlane.dependency_depth` matches substrings (`fixlane.py:58`, `"pin" in title_l`), so "typing-extensions" and "pinia" are skipped as pins and "dispatcher" hits "patch" — a live defect, deferred-out-of-lane. Scrub key matching is partly covered (`(?i:` on key names). HEAD deliberately pins the opposite for capital-A "Authorization: Bearer" (`scrub.py` comment above `_ASSIGN_KEY_QUOTED_RE`), so that half is not a drop-in. |
| #31 | `59353de` pin analyzer gates; a credential proven in the source stays Critical | deferred-out-of-lane | `VERIFIED_SECRET_CATEGORY` is absent from `models.py`, `analyzer.py` and `gatekeeper.py`. The owner decision of 2026-11-10 (a verified credential is never dropped or demoted by the gatekeeper) is therefore not implemented here. |
| #32 | `6beca20` pin executor token rails, auto-merge gate, verify/fix lanes | deferred-architectural-refactor | The commit rewrites `executor.py` by 126 lines and adds 1008 lines of pins against that shape. It sits on the same restructuring as #24. |
| #33 | `232d7ad` case-insensitive bot identity; share the forge adapter surface | already-covered (identity); deferred (pins) | `forges.py:72-74`: `is_own_identity` casefolds both sides plus the legacy slugs and fails closed on non-strings. `ForgeAdapter._row_pr` (`forges.py:482`) already serves both forges. `tests/test_mutation_pins_forges.py` (783 lines) is absent. |
| #34 | `c2e23f6` a fork is never roasted; pin the comment body | already-covered | `renderer.py:68`: `"balanced" if tone == "roast" or tone not in _TONES else tone`. The module docstring (line 7) still claims first-time contributors are overridden, which no code implements. That is a doc nit, and the pins file is absent. |
| #35 | `3facd5a` pin the nit-filter contract | deferred-out-of-lane | Test-only. `tests/test_mutation_pins_gatekeeper.py` is absent. HEAD keeps `test_gatekeeper_behavior.py` and `test_gatekeeper_path_identity.py`, which the `[tool.mutmut]` config selects. Not run against this tree. |
| #36 | `0191a2b` a malformed sweep row no longer deletes its valid twin | already-covered | `state.py:300-306` drops bad rows by object identity (`bad_ids = {id(r) ...}`), not equality, so `True == 1` cannot remove the valid twin. The pins file is absent. |
| #37 | `85e62af` a config from the reviewed tree can no longer read host secrets | already-covered | `config.py:883-922` `_expand_env(..., allow_expand=)` and `load_config(..., expand_env=)`. `exhaustive.py:402`: `load_config(config_path, expand_env=not repo_supplied)`. Behaviour is pinned by `test_exhaustive.py:379` and `test_exhaustive_cascade.py:298`. |
| #38 | `e5f8d79` own triage found with a mixed-case bot login; no "None" in public triage | already-covered | `issues.py:200,203` use `triage.get(...) or "<default>"`, so a null hint cannot print "None". The own-triage lookup goes through `is_own_identity`, which casefolds. The stray `author.lower()` at `issues.py:245` is harmless. |
| #41 | `f372902` state machines 1–3: fix-status, review-mark, review-step vocabularies | deferred-architectural-refactor | `fl4write/outcomes.py` is absent. The commit rewrites `engine.py` by 155 lines and `executor.py` by 56. |
| #42 | `fa18188` state machines 4–5: omnisweep lifecycle, per-finding fix state | deferred-architectural-refactor | `fl4write/omni_lifecycle.py` is absent. This tree split the omnisweep into `engine_omni.py` instead, so the two decompositions collide. |
| #43 | `43f7738` state machines 6–7: retro and post-merge sweep | deferred-architectural-refactor | `fl4write/sweep_lifecycle.py` is absent. Builds on #41–#42. |
| #44 | `5da63e4` state machines 8–9: issue-triage and CI-watch | deferred-architectural-refactor | Extends `sweep_lifecycle.py` and reshapes `issues.py`. Absent. |
| #45 | `96cc571` state machines 10–11: exhaustive streak/certification, fix phases | deferred-architectural-refactor | `fl4write/exhaustive_lifecycle.py` is absent. This tree's exhaustive lane has diverged (`exhaustive_core.py`, `exhaustive_recon.py`, `exhaustive_publication.py`, `exhaustive_transaction.py`). |
| #46 | `5e4aeb8` property tests, architecture guard, deterministic detector | deferred-architectural-refactor | `state_smells.py`, `test_state_machine_guard.py` and `test_state_machine_properties.py` are absent. They guard the vocabularies from #41–#45 and have no meaning without them. |

## Tally

| Class | Count | Commits |
|---|---|---|
| already-covered | 9 | #17, #19, #23, #26, #33, #34, #36, #37, #38 |
| backported-here | 2 | #18 (LICENSE and metadata), #30 (test race fix) |
| deferred-architectural-refactor | 11 | `25c978f`, #22, #24, #25, #32, #41, #42, #43, #44, #45, #46 |
| deferred-out-of-lane | 6 | #20, #21, #28, #29, #31, #35 |
| **total** | **28** | |

#33 is counted once, as already-covered: its identity fix is present and only its 783-line pin file is not.

## Findings recorded while doing this

Neither is fixed here, since the files are outside this lane's exclusive list.

1. **`scrub.scrub` is super-linear on repeated hidden-structure openers.** `"<!--" * N` takes
   0.05 s at N=1000, 0.56 s at 4000 and 8.9 s at 16000, which is quadratic. `"![](x" * N`
   behaves the same. Credential-run shapes (`a`, `a.`, `ab/`, `token=a `) stay linear. The
   linear shapes are pinned in `tests/test_lane3_fuzz_properties.py`.
2. **`redact_credentials` leaks a short value after an unterminated quote.**
   `API-KEY:"2YZ2Y2bXc12Zab` is returned unchanged, because the quoted-assignment pattern
   needs a closing quote and the bare pattern cannot start on `"`. Values of 16 or more
   characters are still caught by the run rule. The fuzz test uses balanced quotes and
   records this.
