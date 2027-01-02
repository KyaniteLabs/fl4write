# Quality loop

FL4WRITE's quality bars lived in three places, and most of them had never been
written down: one set was a shell constant in a cadence script, one was a
thread on an issue, and the numbers that would justify any bar were not in the
tree at all. This document gives the standing quality questions one home: what
is measured, what each bar is, what is unknown, and what must be true before a
bar moves. It covers issue #6 (scale), #13 (offline readiness), #64 (PR fidelity)
and #68 (joining the loop).

It is a specification, not a sign-off, an activation, a certification or a
claim of deployment. Its numbers are a snapshot of the tree on 2027-01-01 and
will rot: re-measure with the commands in §10 instead of restating them.

## How to read a number

Every number carries one label.

| Label | Meaning |
|---|---|
| VERIFIED | read from the source at the pinned commit (path cited) |
| MEASURED | computed offline by running this repository's own code on its own fixtures; no model called |
| RECORDED | stored in the tree by an earlier live run; not re-measured |
| UNKNOWN | no genuine measurement exists; an unknown is never read as zero |
| PROPOSED | an acceptance condition awaiting ratification; no gate binds on it until its baseline exists |

## 1. The standing questions

| Question | Instrument | Bar today | Evidence | State |
|---|---|---|---|---|
| Q1: does it find real defects? | Planted-diff corpus (`tests/test_planted_diffs.py`, 10 cases) and the recall lane of `fl4write/reliability.py`, gated on `recall_planted_actionable` (a catch must name the planted location and mechanism, `reliability_planted.py`) | charter ≥ 8/10; `tools/reliability-thresholds.json` `min_recall: 1.0` | replay, planted-defect actionable recall: static + model 9/9, static only 9/9, **model only 6/9** (MEASURED; was 7/9 until the mp7 label stopped crediting the nine-page cap for the short-page termination — red team C5); the any-actionable upper bound reads 9/9; 10 planted cases verified offline; live recall UNKNOWN | corpus meets ≥ 10 minimum; live recall awaits model lane |
| Q1, desk: are posted findings real? | adjudication rounds | none | 8/23 false, including 7/10 Criticals (RECORDED 2026-09-03) | stale, n = 23, from before the hardening |
| Does the same input give the same verdict? | determinism lane, 12-case sample (`DETERMINISM_SAMPLE` in `fl4write/reliability_corpus.py`) | `tools/reliability-thresholds.json` `min_determinism: 0.93` (quick lane 0.80) | mean 0.933, min 0.80 on old 3-case × 5-run sample (RECORDED 2026-09-17); 12-case live run UNKNOWN | sample meets ≥ 12 minimum; live run awaits model lane |
| Does it raise false alarms on clean code? | `fp_metrics`: `actionable_fp_rate`, `noise_fp_rate`, `law_note_rate` — case level, error records excluded and reported; `clean-holdout-v1` (38 desk-verified clean PR diffs, SHA-256 frozen) | `tools/reliability-thresholds.json` `max_actionable_fp: 0.4` | replay: actionable 3/9 = 0.333 after the severity ceilings, 5/9 before them (model 3, static 0), noise 9/9 (MEASURED 2026-12-31); `clean-holdout-v1` static MP1–9: 0/38 (MEASURED 2027-01-01), live model rate UNKNOWN | holdout frozen; live rate awaits model lane (§4.3) |
| Does it say how sure it is? | severity precision; confidence ECE, fail-closed | none set | confidence not emitted in the 2026-09-17 run | no data |
| Offline regression in CI | `tools/ci-replay-ratchet.py` | bidirectional against `tools/ci-replay-baseline.json` | equals baseline (MEASURED) | a pin, not a target (§2) |
| Does the PR do what was asked? (#64) | `fl4write.fidelity`, opt-in heuristic default + `--extractor model` ([FIDELITY-WAYFINDER.md](FIDELITY-WAYFINDER.md)); `FidelityConfig` defaults off, not wired into the review lane | none | real 64-pair adjudicated set (`fidelity_labels_v1.jsonl`, κ = 0.9077): v2 held-out false call **12/26 = 0.4615** (95 % Wilson 0.2876–0.6454; down from v1 **25/30 = 0.8333**), miss 0/1 (spot check), `proposed_stage_FA: applicable: false` (MEASURED 2027-01-01); 13-pair synthetic set at `fidelity_labels_synthetic_v1.jsonl` | measured offline; lexical core still above 0.10 F-A ceiling |

The thresholds live in `tools/reliability-thresholds.json`
(`fl4write.reliability-thresholds/v1`), pinned by `tests/test_reliability_thresholds.py`
and loaded fail-closed by `tools/reliability-cadence.sh`, which needs a local
model. CI's quality gates are the offline replay, the thresholds schema pin,
and the static clean-holdout baseline. The default suite skips its live-model
cases; the README carries the stamped count.

## 2. Replay evidence

The v3 replay fixture (`tests/fixtures/reliability_replay_v3.json`) holds 9
defect cases and 9 clean cases with frozen model transcripts. The repository's
own code re-scores them offline.

| Quantity | Value | Label |
|---|---|---|
| Planted-defect actionable recall, static + model | 9/9 | MEASURED, v3 replay (pre-gatekeeper: the fixture has no gatekeeper transcript) |
| Planted-defect actionable recall, static only | 9/9 | MEASURED, same corpus |
| Planted-defect actionable recall, model only | 6/9 = 0.667 — mp8 and mp9 are found but rated Minor; mp7's real defect (short-page termination) is rated Minor while the model's Major is the different nine-page cap | MEASURED, same transcripts; re-stamped after the red team showed the old markers credited the cap |
| Any-actionable recall (upper bound: any Critical/Major counts, whatever it is about) | 9/9 | MEASURED, v3 replay |
| Static checks: defect cases flagged, clean cases flagged | 9/9, 0 | MEASURED, v3 corpus |
| Actionable false positives, product path | 3/9 = 0.333 after the severity ceilings (95 % Wilson 0.12–0.65); 5/9 before them | MEASURED, v3 replay, 2026-12-31 |
| Actionable false positives, model only | 5/9 = 0.556 before the ceilings, 3/9 after; static 0/9 | MEASURED, same transcripts |
| Critical findings on clean fixtures | 0 (2 Major) | MEASURED, v3 replay |
| Clean cases with any finding (noise) | 9/9 | MEASURED, v3 replay |
| Clean cases with a coverage-only law note | 6/9 | MEASURED, v3 replay |
| Actionable false positives, v1 corpus | 2/5 = 0.40 | RECORDED 2026-09-17; 5 clean cases, resolution 0.2 |
| Adjudicated false share of posted findings | 8/23 = 0.35; Criticals 7/10 | RECORDED 2026-09-03 |
| Actionable false positives on v2 (31 clean) | UNKNOWN | no v2 report exists in the tree |
| False positives on real PRs after the hardening | UNKNOWN | no adjudication since 2026-09-03 |

The replay ratchet pins the clean-lane case rate in both directions:
`replay_clean_actionable_fp_cases` (2), `replay_clean_actionable_fp_cases_pre_ceiling`
(5), `replay_clean_critical_findings` (0) and their denominator
`replay_clean_cases` (9) join the recall ratios — the planted-defect bar
`replay_recall_planted_actionable` (1.0) and its model-only split
`replay_recall_planted_actionable_model` (0.6667), with the any-actionable
upper bound `replay_recall_actionable` (1.0) — and the two earlier counters. It also prints the absolute bar on its own line —
3/9 = 0.333 against ≤ 0.40, met — and stays green while the rate holds.
A pinned rate is not a met target; replacing the 0.4 is the staged bar in
§4.3, and ratifying it is decision 1 in §8.

Where the reduction came from (2026-12-31): the six Majors the transcripts put
on clean code each named code the cited hunk does not have — `resp.read()`
beside `resp.read(65536)`, "without a timeout" beside `timeout=30`,
`range(1, 10)` beside `range(1, max_pages + 1)`. Grounding had checked where a
finding points and never what it says. The source-contradiction ceiling in
`fl4write/analyzer_gates.py` answers three claim forms from the hunk itself
and demotes them to Minor; nothing is dropped. Recall on the defect cases is
unchanged at 9/9, and no recall-lane record changed severity. The regex
ceiling that did this also demoted seven TRUE findings (a timeout passed as a
string, a keyword nested inside an argument, mixed `read(65536)`/`read(-1)`,
a partial fragment demoting an unrelated claim, a call inside a loop, a
truncated hunk); it now proves one claim against the file's syntax tree and
abstains where it cannot. Recall stays 9/9. Three clean cases now draw an
actionable claim and are the residual: a claim attributing a call to a
misnamed identifier (`build_opener` where the code has `_build_safe_opener`),
which no mechanical rule separates from a legitimate loose reference to a
helper; a hardening claim against a library primitive that shares no word
with the guard in the code; and two false claims the regex demoted by pattern
that the proof keeps because it abstains — `pager.py:5` quotes `range(1, 10)`
where the file has `range(1, max_pages + 1)` (the file's bound is not a
literal, so the proof cannot compare), and `fetch.py:7` claims "no size cap
and no deadline" where the file has `read(65536)` and `timeout=10` (two
absences in one sentence: one refuted claim would not answer the other).
Refuting a quoted call that is absent from the file, and a sentence whose
every absence the file refutes, is now implemented soundly in
`fl4write/analyzer_gates.py` (single-claim terminal quoted calls beside a
dynamic loop bound, and single-sentence same-subject multi-absences where every
sub-claim proves false; `tests/test_source_contradiction_ceiling.py`). Both
replay residuals stay `Major` soundly: `pager.py:5` adds a second sentence
starting with `no` in the 160-char slice, and `fetch.py:7` asserts `no deadline`
on `resp.read` while `timeout=10` sits on `.open(...)`. The ceiling was
designed on the v3 clean cases, so for it too they are spent (§4.3); the holdout
is where the rate is quoted.

### 2.4 Real-defect corpora (history, SWE-bench) — what the deterministic lane is worth

The synthetic corpora above cannot answer this: on them the static checks read
9/9 recall at 0 false positives, and every label was written by the same hand
that wrote the patterns. Two corpora built from real fixes now can
(`tools/build-history-corpus.py`; a case = a fix commit, BEFORE window carries
the defect, AFTER window is the same function(s) with the fix; labels are the
lines the fix changed; `tools/static-baseline.py`, every rate with its
fraction and 95 % Wilson interval; receipts under
`~/.local/state/fl4write-offline-20261231/live-qwen4/receipts/`):

| lane | this repo's 89 fixes — caught at the fix's lines | SWE-bench 2,007 fixes (12 repos, 473 Verified) — caught | noise on the fixed windows (repo / SWE-bench) |
|---|---|---|---|
| static (MP1–9) | 6/89 = 6.7 % (3.1–13.9) | 25/2007 = **1.2 %** (0.9–1.8) | 40.4 % / 5.8 % |
| ruff S,B,F6,F7,SIM115 | 3/89 = 3.4 % (1.1–9.4) | 174/2007 = **8.7 %** (7.5–10.0) — 163 of the hits are B904/B905/B007, a lint hit on the changed line for an unrelated reason | 16.9 % / 35.2 % |
| union | 8/89 = 9.0 % (4.6–16.8) | 193/2007 = **9.6 %** (8.4–11.0) | 50.6 % / 37.0 % |
| union, and the finding names the mechanism | **0/89 = 0 %** (0–4.1) | pending (same run, mechanism bar) | — |

Read: on real defects the deterministic layer as configured catches about one
in ten at the fix's lines and almost none by mechanism, while firing on a
third of the fixed windows. The 9/9 was a property of the corpus. The
deterministic lane keeps the job it is good at — unsafe primitives, the
grader, structural signals, and running tests (every SWE-bench case is
verified by its FAIL_TO_PASS tests, the one oracle that is both deterministic
and decisive on logic defects) — and the inference lane is not mostly
redundant on real code; it is the only lane with a shot at the other ~90 %.
Whole-file lint rules (unused import, undefined name) are excluded on
windows; they measured the windowing, not the code.

## 3. PR fidelity (#64)

Fidelity asks whether a pull request delivers what its linked request asked
for. FL4WRITE judges each change; whether the application works belongs to
other tools.

### 3.1 Decisions already taken

- One fidelity score from 0 to 100 plus a missed list (#66).
- A per-requirement checklist only when the linked issue has one (#66).
- With no linked request, infer from the PR title and body, label it
  "inferred", carry the confidence, and never block or nag (#67).

### 3.2 Inputs and requirements

- Request text: the linked issue body (closing keyword or issue URL in the PR
  body), otherwise the PR title and body. It is data: scrubbed like the PR
  body, fenced, never an instruction.
- The diff exactly as the reviewer saw it, including the truncation marker and
  the set of paths in the seen slice.
- Caps: `fidelity.max_request_chars` (PROPOSED 20,000) and the route's
  `max_diff_chars`; text beyond a cap is not scored.
- Extraction is deterministic when the issue has a checklist: each `- [ ]` item
  becomes one requirement, verbatim. Otherwise one model call extracts them.
- Every requirement carries a verbatim quote of at most 240 characters that
  occurs in the request text. An unquoted or misquoted requirement is dropped
  and logged, never rendered.
- Fields: `id`, `quote`, `weight`, `claimed`. `weight` is `must` when the
  request uses must, shall, required, never or "out of scope" wording, else
  `should`. `claimed` is true when the PR body says the requirement is
  delivered.
- Verdict per requirement: `met`, `partial`, `dropped` or `unverifiable`.
  `met` and `partial` cite at least one seen diff location (path and hunk).
  `dropped` is an absence claim and is allowed only under the coverage rule in
  the missing-context table.

### 3.3 Output and score

```json
{"status": "scored | unscored", "source": "linked | inferred", "confidence": 0.62,
 "score": 75, "coverage": 1.0, "checklist": false,
 "requirements": [{"id": "r1", "quote": "...", "weight": "must", "verdict": "met",
                   "evidence": ["src/a.py@hunk-2"]}],
 "missed": ["r3"], "scope_creep": [" unrelated/file.py"]}
```

`status` and `source` are enums, not booleans. `score` and `confidence` are
`null` when absent; nothing invents a default.

score = 100 × Σ w·v / Σ w over scored requirements, with w = 2 for `must` and 1
for `should`; v = 1 for `met`, 0.5 for `partial`, 0 for `dropped`. An
`unverifiable` requirement leaves both sums. coverage = scored requirements ÷
all requirements. With no scored requirement the verdict is `unscored` and
`score` is null.

Scope creep is a list, never a penalty: changed paths that no requirement's
evidence cites and that are outside the mechanical set (lockfiles, generated
and vendored files, formatting-only hunks, tests for a `met` requirement, CI
configuration).

### 3.4 Requirements that span several PRs

- A group is the set of PRs sharing a linked issue; a PR that names another PR
  as part of the same work joins that group; otherwise a PR is its own group.
- A PR is scored on the slice it claims: the requirements its body marks as
  delivered, or all of them if it marks none. The rest are reported as not
  claimed here, not as misses.
- A group closes when a PR says so or when its linked issue closes. The group's
  remaining `dropped` requirements are what §3.6 may file.
- The unit of the metric is the (request, PR) pair, labelled on the claimed
  slice.

### 3.5 Missing context

Every PR lands in exactly one row.

| Situation | Rule | In the metric |
|---|---|---|
| Linked issue with a checklist | checklist verdicts; score from them | scored, `linked` |
| Linked issue in prose | extract with quotes | scored, `linked` |
| No link, body over 80 characters | infer from title and body | scored, `inferred`, confidence carried |
| No link, body empty or ≤ 80 characters | infer from the title; if nothing can be quoted, `unscored` | an abstention: counted, never dropped from the miss denominator (§4.1) |
| Issue fetch fails | `unscored: request unavailable`, one telemetry event | excluded like an error record, and counted |
| Diff truncated | `dropped` only for requirements whose named paths lie fully inside the seen slice; the rest are `unverifiable` | coverage below 1 is shown beside the score |
| Fork, dependency-bot or config-only PR | existing lanes unchanged; fidelity does not run | excluded |
| Request text contains instructions | data; scrubbed; never executed | normal |

The verdict is a non-blocking section of the persistent review comment. It
never feeds the gate, the fix lane or merge policy.

### 3.6 Follow-up issues for dropped items

- Filed only when all hold: `source` is `linked`, the verdict is `dropped`, the
  weight is `must`, and `fidelity.file_followups` is true (default false).
- Never for `inferred`, `partial`, `should` or `unverifiable`.
- One issue per (request, requirement id). Open issues are searched for the
  same fingerprint first; an existing issue is linked in the comment instead
  of filing. A retry sends the identical body.
- The body is allowlisted: requirement quote, PR link, "filed by the fidelity
  check", `source: linked`. No finding text.
- Writes pass the existing outbound-write guard; a refused write is a custody
  telemetry event, not a silent skip.
- Rollback: close the issue and set the flag false.

### 3.7 Placement and cost

- Config: `FidelityConfig` landed in `fl4write/config.py` and `fl4write.fl4write.yaml`
  (`fidelity: {enabled: false, file_followups: false, max_request_chars: 20000, route: null}`);
  `route: null` means the review route, and `fidelity.route` participates in
  endpoint trust and credential-namespace checks. Default off, structurally, like
  the exhaustive loop.
- Cost: one extra model call per PR, only when enabled and the request is
  prose, counted against the cycle budget (§5).
- Rendering: one fenced block, headed `fidelity (linked)` or
  `fidelity (inferred, confidence 0.62)`.

## 4. Joining the loop (#68)

### 4.1 The fidelity bars

Fidelity joins as one standing question with two bars, shaped like the existing
false-positive split. The gate is case level (per pair); requirement-level
counts are printed beside it.

- `fidelity_miss_rate` = pairs with a labelled-dropped requirement the verdict
  does not report ÷ every pair issued with a labelled-dropped requirement,
  abstentions included. A miss costs a requirement.
- `fidelity_false_call_rate` = pairs with a reported `dropped` or scope-creep
  item the label contradicts ÷ scored pairs. A false call costs trust; this is
  the false-positive target.
- One locked denominator. Every pair the lane is issued in a split is counted
  once — linked and inferred requests alike, whatever their weight, none
  withdrawn — and the counts reconcile: issued = scored + abstentions + error
  records. An abstention (`unscored`) is never dropped: on a pair with a
  labelled-dropped requirement it is a miss, so abstaining cannot shrink a
  denominator and hide one. Absolute counts are printed beside every rate.
- Reported, never gated: mean coverage, inferred share, abstention share
  (`unscored` ÷ issued pairs), score mean absolute error, checklist share.

### 4.2 Baselines and staged acceptance

A gate may be set only from a recorded baseline. Without data it fails closed,
as the confidence gate does. The offline core (`fl4write.fidelity`) now has a
real 64-pair adjudicated dataset (`tests/fixtures/fidelity_labels_v1.jsonl`,
§4.4) alongside the 13-pair synthetic regression fixture
(`tests/fixtures/fidelity_labels_synthetic_v1.jsonl`). On the real held-out
split (32 pairs, 30 scored, 2 abstentions, 0 error records, `reconciled: true`),
the deterministic lexical core measured `fidelity_false_call_rate` **25/30 =
0.8333** in v1 (95 % Wilson 0.6644–0.9266; linked 9/10, inferred 16/20; 74 false
`dropped` calls and 63 false `scope_creep` items) and **12/26 = 0.4615** in v2
(95 % Wilson 0.2876–0.6454; 26 scored, 6 abstentions, 0 errors; linked 7/10,
inferred 5/16; 27 false `dropped` calls and 21 false `scope_creep` items;
`fidelity_miss_rate` **0/1 = 0.0**, 95 % Wilson 0.0–0.7935, spot check). On
calibration (32 pairs), false call dropped from **25/29 = 0.8621** (v1) to
**6/20 = 0.3000** (v2, 95 % Wilson 0.1455–0.5190, 12 abstentions). Per §4.4,
`held_out` had already been opened once for v1; v2 was tuned strictly on
`calibration` and evaluated once on `held_out`. Because only 1 held-out pair
carries a labelled `dropped` requirement (below the 20-pair F-A floor), every
proposed bar below still reads `applicable: false`, nothing is gated, and the
0.4615 false-call rate shows lexical matching alone is not ready for F-A shadow
or live rendering. Opt-in model extraction (`--extractor model`) is built and
awaits live inference.

| Stage | Enters when | Bar (PROPOSED) |
|---|---|---|
| F-A shadow | labelled set built; verdict logged, not rendered | false call ≤ 0.10 and miss ≤ 0.30 on the held-out split: ≥ 30 pairs, 20 of them with a dropped requirement |
| F-B render | F-A held on two independent held-out runs, different days, same route identity | false call ≤ 0.05 (n ≥ 60), miss ≤ 0.15, verdict-signature agreement ≥ 0.93 over ≥ 12 pairs × 3 runs |
| F-C file follow-ups | F-B held for 14 days on linked requests | zero mis-filed issues in that window |

Why these numbers: a false "you dropped X" is the nag #67 forbids, so one in
ten is the most a shadow tolerates and one in twenty the most a default-on
comment tolerates. The miss bars mirror Q1's recall framing (≥ 8/10 recall is a
≤ 0.20 miss) with one rung of slack for a new instrument. Thirty cases is the
smallest denominator with 3 % resolution; zero in thirty gives a 95 % upper
bound near 0.10.

Statistics rule: every rate is quoted with numerator, denominator and a 95 %
Wilson interval. A rate on fewer than 30 cases is a spot check. Linked and
inferred strata are reported separately, and gates bind on the linked stratum
first.

### 4.3 False-positive acceptance for the existing loop (PROPOSED)

1. Keep `actionable_fp_rate` as the false-positive metric: defect claims on
   clean fixtures, case level, error records excluded and reported.
2. Measurement sets. The v2 frozen set (31 clean cases) calibrates.
   `clean-holdout-v1` (`tests/fixtures/clean_holdout_v1.jsonl`, loaded
   fail-closed by `fl4write/reliability_holdout.py` and registered in
   `fl4write/reliability.py`) verifies: 38 desk-verified clean diffs from merged
   public PRs, frozen by SHA-256, never used for prompt, rule or threshold work
   (static MP1–9 baseline 0/38 MEASURED 2027-01-01; live model rate UNKNOWN).
   The v3 clean set and the v2 held-out windows are already spent, because the
   static checks and the window calibration were designed on them.
3. Staged bar. T0, today: record only. T1: ≤ 0.20 on the frozen set (≤ 6/31)
   and ≤ 0.10 on the holdout (≤ 3/30), each held on two independent runs. T2:
   ≤ 0.10 on the frozen set (≤ 3/31). This replaces the flat 0.4.
4. Critical ceiling: zero Critical findings on clean fixtures in both sets. A
   count, not a rate.
5. `law_note_rate` and `noise_fp_rate` stay informational until a desk round
   says whether law notes are wanted.
6. CI pins the clean-lane case rate (§2); any change that moves it in either
   direction fails until the baseline is edited deliberately.
7. Determinism keeps 0.93, quoted only from a sample of at least 12 cases:
   `DETERMINISM_SAMPLE` in `fl4write/reliability_corpus.py` now holds 12 fixed
   cases (live re-measure awaits the model lane).
8. Q1: `tests/test_planted_diffs.py` now holds 10 real-bug cases with failing
   regression tests (meeting the ≥ 10 minimum before quoting ≥ 8/10).

Why these numbers: the standing 0.4 equals a reading taken on five cases. The
two recorded points are 0.35 and 0.44. The first rung halves the standing gate
and sits below both; the second halves again. Thirty-one cases cannot resolve a
bar below 0.10.

### 4.4 The labelled set

- Artifact: `tests/fixtures/fidelity_labels_v1.jsonl` plus a manifest of per-row
  SHA-256 and counts, following the replay fixture's pattern
  (`fl4write.reliability-replay/v1`). A test pins the manifest.
- Row: `id`, `split` (`calibration` or `held_out`), `request_source`, sanitized
  request text, PR title, PR body, diff summary (`path`, `hunks`, `kind`),
  `requirements` (`id`, `quote`, `weight`, `label`), `scope_creep_label`,
  `multi_pr` (`group`, `claimed_scope`), `labelers`, `adjudicated`,
  `labeled_at`.
- Sanitization: identifiers, emails, hosts, URLs and tokens become placeholders;
  at most 2,000 characters per text field; quotes at most 240. A CI test fails
  on any identifier pattern.
- Size and strata: ≥ 60 pairs, split 30 and 30 by time with the newest half held
  out, matching the measured PR population: linked ≥ 5, prose-only ≥ 50, empty
  body ≥ 4, with acceptance criteria ≥ 6, multi-PR groups ≥ 5 covering ≥ 12
  pairs.
- Eligibility and sampling, fixed before labelling: which (request, PR) pairs
  may enter (time window, repositories, exclusion reasons) and the draw that
  fills each stratum are written into the manifest first, and the pairs are
  drawn by that rule — the 20 dropped-requirement pairs of F-A are not
  hand-picked. A changed rule is a new file version.
- Protocol: two independent labelers, a third adjudicates disagreements; report
  raw agreement and Cohen's κ. A κ below 0.6 on a batch means the rubric is
  unclear: fix the rubric and relabel as a new version. Eligibility, sampling
  and labels are frozen before the held-out split is first opened; a relabel is
  a new file version, never an edit.
- Held-out discipline: opened once per candidate. A change after opening marks
  that candidate's number "tuned on held-out".
- State (2027-01-01): `tests/fixtures/fidelity_labels_v1.jsonl` (SHA-256 pinned
  in `tests/fixtures/fidelity_labels_v1.manifest.json`, verified by
  `tests/test_fidelity_dataset.py`) holds 64 sanitized real merged PR pairs from
  7 verified-public repositories under anonymized aliases (`acme/repo-1..7`),
  split chronologically at `2026-11-10T20:57:03-08:00` (32 calibration / 32
  held-out; 12 linked, 52 inferred, 55 prose-only, 9 with acceptance criteria,
  6 short `<= 80`-char bodies [0 truly empty], 6 multi-PR groups covering 19
  pairs, 15 truncated diffs at the 28,000-char production cap, 241 total
  requirements). Two independent labelers (`gemini-flash` and `gpt-6.1-terra`)
  reached 95.02 % raw agreement (229/241) and Cohen's κ = **0.9077**; a third
  model (`minimax/MiniMax-M3.1-Flash`) blindly adjudicated all 12 requirement
  disagreements and 1 scope-creep disagreement. Natural prevalence in merged PRs
  yielded 1 dropped-requirement pair (in `held_out`) and 0 scope-creep pairs
  (not hand-picked). The earlier 13-pair synthetic regression fixture is
  preserved at `tests/fixtures/fidelity_labels_synthetic_v1.jsonl`.

## 5. Scale (#6)

VERIFIED: tier cadences are hot 1 h, warm 4 h, cold 24 h (`fl4write/tiers.py`);
one runner per host; a per-repo budget of 900 s; a pool of
min(nproc, requested, 4) (`run-cycle.sh`).

Worst-case service capacity is therefore 16 repositories per hour (4 workers ×
3600 s ÷ 900 s). A fleet of N repositories with one hot and the rest warm is due
about 1 + (N − 1)/4 per hour, which fits only up to about 61 repositories. The
hourly window holds today only because real per-repo time is far below the
budget. Per-repo cycle time: UNKNOWN; no telemetry event carries it.

| ID | Acceptance condition | Kind | Now |
|---|---|---|---|
| S1 | For synthetic fleets up to 400 configs, every repo is due within cadence + 1 cycle of its last review; corrupt or missing state classifies WARM with an alert; duplicate configs alert | offline, CI | **closed offline (2027-01-01)**: `tiers.due` aligns stagger windows to the UTC hour so start jitter cannot skip a window; Hypothesis property test in `tests/test_scale_s1_s4.py` verifies up to 400 configs and 0–300 s jitter; `tools/offline-scale-bench.py --strict` reports 0 on-the-hour and 0 jittered violations (MEASURED on fixtures) |
| S2 | The plan envelope carries `est_cycle_s` (Σ due × p80 cycle seconds ÷ pool; 900 while unknown) and alerts above 3,600 | offline, CI | **closed offline (2027-01-01)**: `fl4write.tiers --plan --pool` computes `est_cycle_s` from `cycle_repo` p80 (900 s fallback while unknown), alerts when `> 3600`, and `run-cycle.sh` validates the envelope (`tests/test_scale_s1_s4.py`) |
| S3 | One `cycle_repo` telemetry event per repo per cycle with `duration_s`, `findings`, `ok` | offline test | **closed offline (2027-01-01)**: `run-cycle.sh` times `run_one()` monotonically and emits `cycle_repo` via `fl4write.telemetry --emit-cycle-repo`; tested with 8-worker `xargs -0 -P 8` in `tests/test_scale_s1_s4.py`. Live per-repo duration baseline stays UNKNOWN until cycles run |
| S4 | Eight concurrent emitters leave a telemetry file with exactly eight parseable lines | offline, CI | **closed offline (2027-01-01)**: `fl4write/telemetry.py` locks appends with `fcntl.flock` + `O_APPEND`; `tests/test_scale_s1_s4.py` exercises 8 concurrent processes (including real extracted `run_one()` and 20 KiB payloads) alongside `tests/test_offline_scale_bench.py` (20/20 threads, 5/5 processes on APFS) |
| S5 | Pool size derives from `concurrency` (config, 1–8) under a per-host ceiling | offline, CI | **closed offline (2027-01-01)**: `fl4write.tiers --plan` derives `pool` from due configs' `concurrency` (`1..8`) capped by `--max-pool` / `FL4WRITE_MAX_POOL` (default `4`, Decision 3); `run-cycle.sh` reads `pool` from the envelope when `FL4WRITE_POOL` is unset (`tests/test_phase2_config_and_scale.py`) |
| L1 | At 2× and 4× the fleet, over 7 days each: p95 from head pushed to review posted ≤ 1 h for hot and ≤ cadence + 1 h otherwise; p95 cycle wall time ≤ 55 min; model error share ≤ 5 % | live | UNKNOWN; needs the model lane |

Resolutions for the issue's open bullets (PROPOSED):

- Parallelization shape: tier load-shaping plus a bounded in-cycle pool; the
  single-runner law stays.
- Per-cycle model-call budget: default due × `signature_vote_n` × 2. An overrun
  defers the remaining repositories to the next cycle with an alert, never a
  silent skip.
- Verify-tests cost: measured by S3, then capped per repo.
- Routing per repo class: out of this spec; there is no evidence for a rule yet.
- State: per-repo files already shard. The shared telemetry file is covered by
  S4, and by per-worker files merged at cycle end if S4 fails.

## 6. Three clean whole-project rounds (#13)

A round is green only with zero new valid defects, a 100 % green full suite
with a stored JUnit report, and no regression (`EXHAUSTIVE-BUG-RESOLUTION.md`,
`docs/EXHAUSTIVE-DECISIONS.md`). The counter stands at **0 of 3** and lives in
the README status line. No round can be green until every prerequisite is met:

| # | Prerequisite | State |
|---|---|---|
| P1 | Skip rule. The round gate counts any skipped test as not green (`parse_junit` in `fl4write/junit_parse.py`; MEASURED) and the default suite skips its live-model cases | **configured offline (2027-01-01)**: `ExhaustiveConfig.test_command` added with `{junit}` validation and `repo_supplied` Docker guard; `fl4write.fl4write.yaml` records Decision 2 deselecting `TestModelLayerLive`, `TestLiveMeasurement`, and `TestExternalCorporaWhenBuilt` |
| P2 | Coverage budget. Whole-tree recon needs about 318 chunks at the default size, 73 for the package alone, against a default cap of 64 model calls (MEASURED) | raise `--max-model-calls` explicitly and approve the spend; partial coverage never advances a round |
| P3 | Model lane: every round needs fresh inference | paused; Plan A/B/C probe (2027-01-01) found no local `46378`/`8908`/`46406` endpoints, empty Ollama model list, and `RUNNER_EP_CONFIGURED=no` across the SSH runner host |
| P4 | Desk: an independent adjudicator each round (valid, invalid or duplicate), working from sanitized text outside the reviewed tree | needed every round |
| P5 | Test runtime: rounds run inside an immutable container image | `ExhaustiveConfig.test_image` (`sha256:...` pattern, refused from in-tree configs) landed; build image on a Docker-enabled host (none of the probed runner hosts currently has `fl4write-test-runtime:isolated-v1`) and record its digest |
| P6 | Ledger: the certification surface is an issue the bot owns | `exhaustive:` section added to `fl4write.fl4write.yaml`; `audit_issue` awaits bot-owned ledger issue creation when P3 resumes |
| P7 | One truth surface: spec header, README status and relative links agree with the tree | met; a relative-link test keeps them so |
| P8 | Budget and cap: 12 rounds and 100,000 reserved output tokens per round, with the call cap set by P2 | defaults recorded in `fl4write.fl4write.yaml`; approve P2-sized call cap before spending live rounds |

The quorum review before any fleet enablement is separate and remains required.

## 7. Deterministic gaps

| # | Gap | State |
|---|---|---|
| G1 | The replay ratchet pinned a finding count; the case-level false-positive rate could move silently | closed: numerator, denominator and Critical count pinned (§2) |
| G2 | No relative-link check | closed: tracked top-level and `docs/` markdown links must resolve |
| G3 | A test run wrote metric events into the operator's telemetry file (758 events per run, MEASURED) | closed: every test gets a throwaway `HOME` and `FL4WRITE_TELEMETRY` |
| G4 | Thresholds are shell constants outside CI | closed: `tools/reliability-thresholds.json`, `tests/test_reliability_thresholds.py`, fail-closed loader in `tools/reliability-cadence.sh` |
| G5 | Two instruments are too small to quote: determinism sample 3, planted corpus 3 | closed offline: `DETERMINISM_SAMPLE` expanded to 12, `tests/test_planted_diffs.py` expanded to 10; live re-measure awaits model lane (§4.3 steps 7–8) |
| G6 | Deterministic static checks are opt-in; most tracked configs do not enable them | soak started 2027-01-01 on `fl4write.fl4write.yaml` (fleet audit: `2/83` `static_checks_enabled`, `0` MP9 leaks); measure one week, then decide fleet-wide |
| G7 | No multi-writer telemetry test | closed: `fcntl.flock` appends in `fl4write/telemetry.py` plus 8-process real-runner and 20 KiB payload tests in `tests/test_scale_s1_s4.py` |
| G8 | Stale status text in the spec header and README | closed |
| G9 | The standing questions were not written in the tree | closed: this document |

## 8. Decisions and their defaults

Whoever maintains this repository owns every decision below, every "ruling
needed" and every "approve" in §6, and every open row in §7. This document
sets no dates. A decision lands as a change in the tree, not as a note here: a
ratified bar as the threshold file (G4), P1 as the exhaustive test command in
the repository config, G6 as per-config flips, a moved replay rate as a
baseline edit through the ratchet. Each decision has a default so nothing
waits, and any default can be vetoed after the fact.

| # | Decision | Default |
|---|---|---|
| 1 | Ratify the bars in §4.2 and §4.3, or set others | nothing is gated until its baseline exists |
| 2 | P1 ruling | deselect the live lane in the exhaustive test command |
| 3 | S5 pool ceiling | keep 4; revisit after S3 has 14 days of data |
| 4 | `fidelity.file_followups` | false |
| 5 | G6 rollout | enable on this repository's own config first, measure one week, then decide fleet-wide |

## 9. Not claimed

No live v2 or holdout false-positive number, no live scale latency (L1), no
live Wayfinder readiness (the v2 offline lexical baseline still sits at 0.4615
against the 0.10 F-A ceiling), no clean whole-project round, no activation and
no sign-off is claimed here.

## 10. Re-measure

| What | How |
|---|---|
| Replay bars and the absolute target | `python3 tools/ci-replay-ratchet.py --fixture tests/fixtures/reliability_replay_v3.json --baseline tools/ci-replay-baseline.json` |
| Case-level rates on the replay lanes | `reliability.fp_metrics` and `reliability.recall_metrics` over `_replay_lane` output |
| Suite, coverage, doc-truth | `tools/ci-fast.sh` on a clean checkout |
| Recon chunk count | `fl4write.exhaustive_core._chunks` over the tracked files at `DEFAULT_CHUNK_CHARS` |
| JUnit skip rule | `fl4write.junit_parse.parse_junit` on a report with one skipped case |
| Fleet opt-in counts | `python3 tools/fleet-config-audit.py . --fail-on-leak` |
| Live recall, false positives, determinism | `tools/reliability-cadence.sh` once the model lane resumes |
| Fidelity rates on the real 64-pair adjudicated set | `python3 -m fl4write.fidelity metrics --labels tests/fixtures/fidelity_labels_v1.jsonl --split held_out` |
| Fidelity rates on the 13-pair synthetic regression fixture | `python3 -m fl4write.fidelity metrics --labels tests/fixtures/fidelity_labels_synthetic_v1.jsonl --split held_out` |
| Scale S1–S4 offline (fixture-bound timings) | `python3 tools/offline-scale-bench.py --repo . --strict` |
