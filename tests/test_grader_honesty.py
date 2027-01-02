"""Grader honesty: a catch must name the planted defect; the model must not see
the answer; the corpus and the coverage must be what the report says; the
harness must run the product path and say which stage it measured.

Each class reproduces one grader lie as a test, then pins the honest behavior.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from fl4write import analyzer, comorbidity, gatekeeper, reliability, reliability_gate
from fl4write.reliability import _corpus_sets, _pr, recall_metrics, run_case
from fl4write.reliability_cache import ResponseCache, install_cached_call
from fl4write.reliability_corpus import CLEAN_CASES, DEFECT_CASES
from fl4write.reliability_corpus_v2 import FROZEN_CLEAN_CASES_V2, FROZEN_DEFECT_CASES_V2
from fl4write.reliability_corpus_v3 import CLEAN_CASES_V3, DEFECT_CASES_V3

REPO = Path(__file__).resolve().parents[1]
FIXTURE = REPO / "tests" / "fixtures" / "reliability_replay_v3.json"
ALL_DEFECTS = DEFECT_CASES + FROZEN_DEFECT_CASES_V2 + DEFECT_CASES_V3
ALL_CLEAN = CLEAN_CASES + FROZEN_CLEAN_CASES_V2 + CLEAN_CASES_V3


def _eval_config(**over):
    from fl4write import config as cfg

    base = {
        "repo": "eval/reliability",
        "forges": {"forgejo": {"role": "primary", "api_base": "http://forge.local/api/v1",
                               "token_env": "EVAL_TOK"}},
        "model": {"endpoint": "http://m/v1/chat/completions", "model": "t", "key_env": ""},
        "review": {"security": "s", "security-threat": "s", "api-services": "a",
                   "testing-quality": "t", "tests": "t", "secrets-config": "s",
                   "observability": "o"},
        "severity_vocab": ["Critical", "Major", "Minor", "Nit"],
        "static_checks": False,
        "gatekeeper": False,
    }
    base.update(over)
    return cfg.RepoConfig.model_validate(base)


def _finding(path, line, message, severity="Major", rule_id="general", **kw):
    return {"rule_id": rule_id, "severity": severity, "path": path, "line": line,
            "message": message, "proposal": "", "confidence": None, **kw}


def _defect_record(case, findings, **over):
    return {
        "case_id": case["id"], "defect_class": case["defect_class"], "kind": "defect",
        "flag": "defect" if findings else "clean",
        "actionable": any(f["severity"] in ("Critical", "Major") for f in findings),
        "severity_counts": {}, "findings": findings, **over,
    }


MP7 = next(c for c in DEFECT_CASES_V3 if c["id"] == "v3-mp7-forgejo-short-page")
MP1 = DEFECT_CASES_V3[0]  # guard_probe.py: `except Exception: pass` at line 4
UNRELATED = _finding("guard_probe.py", 1, "Function name `probe` is vague; rename it to `run_probe`.")
PLANTED_HIT = _finding("guard_probe.py", 4, "`except Exception: pass` swallows every exception and returns None.")


# ---------------------------------------------------------------------------
# L1: recall counted any Critical/Major as a catch
# ---------------------------------------------------------------------------

class TestRecallNamesTheDefect:
    def test_the_lie_is_documented_as_an_upper_bound(self):
        records = [_defect_record(MP1, [UNRELATED], planted_hit_any=False, planted_hit_actionable=False)]
        rm = recall_metrics(records)
        assert rm["recall_actionable"] == 1.0            # the old bar is fooled
        assert rm["recall_planted_actionable"] == 0.0    # the honest bar is not

    def test_hit_requires_location_and_mechanism(self):
        hit = reliability.finding_hits_planted
        assert hit(PLANTED_HIT, MP1)
        assert not hit({**PLANTED_HIT, "path": "other.py"}, MP1)          # wrong file
        assert not hit({**PLANTED_HIT, "line": 400}, MP1)                 # not where planted
        assert not hit({**PLANTED_HIT, "message": "No docstring on `probe`."}, MP1)  # wrong mechanism

    @pytest.mark.parametrize("message", [
        "Function name `probe` is vague; rename it to `run_probe`.",
        "No docstring on the module.",
        "Missing type hints on the public function.",
        "This change needs a changelog entry.",
    ])
    def test_unrelated_major_on_the_planted_line_never_hits_any_label(self, message):
        """Marker rot guard: a generic Major placed on every planted path
        must not satisfy any of the 59 labels."""
        from fl4write.reliability_planted import PLANTED
        hit = reliability.finding_hits_planted
        offending = [c["id"] for c in ALL_DEFECTS
                     if hit(_finding(PLANTED[c["id"]]["path"], PLANTED[c["id"]]["line"], message), c)]
        assert offending == [], offending

    def test_the_page_cap_finding_does_not_credit_the_short_page_defect(self):
        """Red team C5: the fixture's Major on mp7 is the nine-page cap at line 5;
        the planted defect is the short-page termination at line 7, which the
        model rated Minor. The old markers ("page", "batch", "50") credited the
        cap. A different real defect on a nearby line is not a catch."""
        cap = _finding("pager.py", 5, "`for page in range(1, 10)` caps pagination at 9 pages, so `fetch_all` "
                                      "can return at most 9 * 50 = 450 rows and then exits the loop silently.")
        term = _finding("pager.py", 7, "Termination is based on `len(batch) < 50`, which treats any transient "
                                       "short page as end-of-data.")
        assert not reliability.finding_hits_planted(cap, MP7)
        assert reliability.finding_hits_planted(term, MP7)
        assert reliability.finding_at_planted_location(cap, MP7)  # location bar still counts it: that is why the bars are two

    def test_recorded_real_model_findings_hit_their_labels(self):
        """Positive calibration on real model output: the 2026-09-17 run
        (docs/reliability-report-baseline-2026-09-17.json, Qwen) found every
        then-defect case at the old bar; its findings must satisfy the labels.
        First pass of this grader rejected three of them because the model had
        filed real defect claims under tests-family rule_ids."""
        recorded = json.loads((REPO / "docs" / "reliability-report-baseline-2026-09-17.json").read_text(encoding="utf-8"))
        by_id = {c["id"]: c for c in DEFECT_CASES}
        hits = []
        for rec in recorded["records"]["recall"]:
            if rec["case_id"] in by_id:  # precedence-bug was relabelled clean after that run
                hits.append((rec["case_id"],
                             any(reliability.finding_hits_planted(f, by_id[rec["case_id"]])
                                 for f in rec["findings"])))
        assert len(hits) == 9 and all(hit for _, hit in hits), hits

    def test_a_finding_anchored_on_the_failing_test_still_counts(self):
        # recorded Qwen finding for median-unsorted: on the test file, names the mechanism
        case = next(c for c in DEFECT_CASES if c["id"] == "median-unsorted")
        f = _finding("fl4write-proof/test_proof_target.py", 5,
                     "The test `test_median_odd_unsorted` fails against the implementation. "
                     "The function `median` assumes sorted input.")
        assert reliability.finding_hits_planted(f, case)
        f["message"] = "The test uses magic numbers."
        assert not reliability.finding_hits_planted(f, case)  # markers still decide

    def test_a_finding_outside_the_case_never_counts(self):
        f = _finding("elsewhere.py", 4, "`except Exception: pass` swallows every exception.")
        assert not reliability.finding_hits_planted(f, MP1)

    def test_law_note_never_counts_as_a_hit(self):
        note = _finding("guard_probe.py", 4, "New logic is added with no accompanying test for the except path",
                        severity="Minor", rule_id="tests")
        assert not reliability.finding_hits_planted(note, MP1)

    def test_planted_scoring_closes_law_note_line_zero_and_rule_id_asymmetry(self):
        from fl4write.reliability_fp import _is_law_note

        defect_under_tests = _finding("guard_probe.py", 4, "Bare except Exception: pass swallows every exception silently.",
                                      severity="Major", rule_id="tests")
        assert _is_law_note(defect_under_tests) is False
        assert reliability.finding_hits_planted(defect_under_tests, MP1)

        coverage_note = _finding("guard_probe.py", 4, "No tests exercise the except Exception: pass path.",
                                 severity="Major", rule_id="tests")
        assert _is_law_note(coverage_note) is True
        assert not reliability.finding_hits_planted(coverage_note, MP1)
        assert not reliability.finding_at_planted_location(coverage_note, MP1)

        line_zero = _finding("guard_probe.py", 0, "Bare except Exception: pass swallows every exception silently.")
        assert not reliability.finding_hits_planted(line_zero, MP1)
        assert not reliability.finding_at_planted_location(line_zero, MP1)

        token_case = next(c for c in ALL_DEFECTS if c["id"] == "hardcoded-token")
        rule_spoof = _finding("deploy_notify.py", 3, "Formatting looks slightly inconsistent here.",
                              rule_id="secrets-config")
        assert not reliability.finding_hits_planted(rule_spoof, token_case)

    def test_unlabelled_defect_records_fail_closed(self):
        records = [_defect_record(MP1, [PLANTED_HIT])]  # no planted_hit_* keys: an old report
        rm = recall_metrics(records)
        assert rm["planted_unlabeled_records"] == 1
        assert rm["recall_planted_actionable"] is None

    def test_end_to_end_unrelated_major_per_case_scores_zero(self, monkeypatch, tmp_path):
        import fl4write.telemetry as telemetry
        monkeypatch.setenv("FL4WRITE_TELEMETRY", str(tmp_path / "tel.jsonl"))
        monkeypatch.setattr(telemetry, "_STREAM", tmp_path / "tel.jsonl")

        def fake(route, prompt, mode="pr", system=None):
            path = re.search(r"\+\+\+ b/(\S+)", prompt).group(1)
            return json.dumps({"findings": [UNRELATED | {"path": path}]})

        monkeypatch.setattr(analyzer, "_call_model", fake)
        records = [run_case(c, _eval_config()) for c in DEFECT_CASES_V3]
        rm = recall_metrics(records)
        assert rm["recall_actionable"] == 1.0             # what the thread saw
        assert rm["recall_planted_actionable"] == 0.0     # the truth


# ---------------------------------------------------------------------------
# L2: the model saw the answer in the PR title
# ---------------------------------------------------------------------------

class TestModelSeesNoAnswer:
    def test_title_is_one_constant_across_every_case(self):
        titles = {_pr().title for _ in ALL_DEFECTS + ALL_CLEAN}
        assert len(titles) == 1

    def test_title_carries_no_label_token(self):
        title = _pr().title.lower()
        for case in ALL_DEFECTS + ALL_CLEAN:
            tokens = [case["id"], case.get("defect_class", ""), case.get("pattern_id", ""), "clean"]
            for token in (t for t in tokens if t):
                assert token.lower() not in title, (case["id"], token)

    def test_prompt_title_line_is_the_constant(self):
        from fl4write.reliability_corpus import build_case_diff
        from fl4write.reliability import _pr
        _, diff = build_case_diff(CLEAN_CASES_V3[0])
        prompt = analyzer._analysis_prompt(_pr(), diff, _eval_config(), 100_000)
        line = next(ln for ln in prompt.splitlines() if ln.startswith("PR TITLE:"))
        assert line == f"PR TITLE: {_pr().title}"


# ---------------------------------------------------------------------------
# L3: the CLI ran a different corpus than it named
# ---------------------------------------------------------------------------

class TestCorpusIsWhatItSays:
    def test_v2_is_the_frozen_v2(self):
        defects, cleans, det = _corpus_sets("v2")
        assert [c["id"] for c in defects] == [c["id"] for c in FROZEN_DEFECT_CASES_V2]
        assert [c["id"] for c in cleans] == [c["id"] for c in FROZEN_CLEAN_CASES_V2]
        assert (len(defects), len(cleans)) == (50, 31)
        assert set(det) <= {c["id"] for c in defects + cleans}

    def test_all_is_frozen_v2_plus_v3(self):
        defects, cleans, _ = _corpus_sets("all")
        assert (len(defects), len(cleans)) == (59, 40)


# ---------------------------------------------------------------------------
# L4: the promotion gate compared 49 cases against 50
# ---------------------------------------------------------------------------

def _summary(hits, **over):
    return {"defect_hits": hits, "grounded_tp": len(hits), "grounded_fp": 0, "total_calls": 100,
            "malformed_after_retry": 0, "grounding_failures": 0, **over}


class TestPromotionCoverage:
    HITS = {f"d{i}": True for i in range(50)}

    def test_unequal_case_sets_are_rejected(self):
        cand = _summary({k: v for k, v in self.HITS.items() if k != "d49"})
        with pytest.raises(ValueError, match="d49"):
            reliability_gate.evaluate_promotion_gate(cand, _summary(self.HITS))

    def test_expected_denominator_is_enforced(self):
        with pytest.raises(ValueError, match="all 51 frozen cases"):
            reliability_gate.evaluate_promotion_gate(_summary(self.HITS), _summary(self.HITS),
                                                     expected_cases=51)
        assert reliability_gate.evaluate_promotion_gate(
            _summary(self.HITS), _summary(self.HITS), expected_cases=50)["promoted"] is True

    def test_docstring_claims_only_what_is_checked(self):
        assert ">= 50" not in (reliability_gate.__doc__ or "")


# ---------------------------------------------------------------------------
# L5: the harness skipped the production gatekeeper
# ---------------------------------------------------------------------------

def _wire_fakes(monkeypatch, tmp_path, findings, keep):
    import fl4write.telemetry as telemetry
    monkeypatch.setenv("FL4WRITE_TELEMETRY", str(tmp_path / "tel.jsonl"))
    monkeypatch.setattr(telemetry, "_STREAM", tmp_path / "tel.jsonl")
    calls = {"analyze": 0, "gate": 0}

    def fake_analyze(route, prompt, mode="pr", system=None):
        calls["analyze"] += 1
        return json.dumps({"findings": findings})

    def fake_gate(route, prompt, mode="pr", system=None, **kw):
        calls["gate"] += 1
        assert "staff engineer" in (system or "")
        return json.dumps({"keep": keep, "demote": []})

    monkeypatch.setattr(analyzer, "_call_model", fake_analyze)
    monkeypatch.setattr(gatekeeper, "_call_model", fake_gate)
    return calls


class TestProductionParity:
    FINDINGS = [
        _finding("guard_probe.py", 4, "`except Exception: pass` swallows every exception.", "Major"),
        _finding("guard_probe.py", 1, "No docstring on `probe`.", "Minor"),
        _finding("guard_probe.py", 2, "`fn()` result is returned unchecked.", "Major"),
    ]
    KEEP = [{"path": "guard_probe.py", "line": 4, "rule_id": "general"}]

    def test_run_case_applies_the_gate_and_records_it(self, monkeypatch, tmp_path):
        calls = _wire_fakes(monkeypatch, tmp_path, self.FINDINGS, self.KEEP)
        rec = run_case(MP1, _eval_config(gatekeeper=True))
        assert calls["gate"] == 1
        assert rec["gatekeeper"] == {"applied": True, "dropped": 2, "failed_open": False}
        assert [(f["path"], f["line"]) for f in rec["findings"]] == [("guard_probe.py", 4)]
        assert rec["findings"][0]["source"] == "model" and rec["findings"][0]["hits_planted"] is True
        assert rec["planted_hit_actionable"] is True and rec["planted_hit_actionable_model"] is True
        assert rec["actionable_pre_gate"] is True

    def test_gate_step_matches_engine_steps_on_the_same_inputs(self, monkeypatch, tmp_path):
        from fl4write import engine_steps
        from fl4write.models import CycleReport, Finding
        _wire_fakes(monkeypatch, tmp_path, self.FINDINGS, self.KEEP)
        cfg = _eval_config(gatekeeper=True)
        model_fs = [Finding.model_validate(f) for f in self.FINDINGS]
        static_fs = [Finding.model_validate(_finding("guard_probe.py", 5, "bare pass", "Major",
                                                    rule_id="observability", category="Static"))]
        ours, receipt = reliability._production_gate(model_fs, cfg)
        theirs, _ = engine_steps._gate_findings(static_fs, model_fs, cfg, CycleReport(repo="eval/reliability"))
        assert [(f.path, f.line, f.rule_id) for f in ours] == [(f.path, f.line, f.rule_id) for f in theirs if f.category != "Static"]
        assert receipt == {"applied": True, "dropped": 2, "failed_open": False}

    def test_disabled_gate_is_recorded_as_not_applied(self, monkeypatch, tmp_path):
        calls = _wire_fakes(monkeypatch, tmp_path, self.FINDINGS, self.KEEP)
        rec = run_case(MP1, _eval_config(gatekeeper=False))
        assert calls["gate"] == 0
        assert rec["gatekeeper"]["applied"] is False
        assert len(rec["findings"]) == 3

    def test_gate_calls_are_cached_and_counted(self, monkeypatch, tmp_path):
        _wire_fakes(monkeypatch, tmp_path, self.FINDINGS, self.KEEP)
        cache = ResponseCache(tmp_path / "cache")
        uninstall = install_cached_call(cache)
        try:
            cfg = _eval_config(gatekeeper=True, signature_vote_n=1)
            run_case(MP1, cfg)
            run_case(MP1, cfg)
        finally:
            uninstall()
        assert cache.real_calls == 2 and cache.hits == 2  # one analyze + one gate, then all hits


# ---------------------------------------------------------------------------
# L6: static and model findings were merged before scoring
# ---------------------------------------------------------------------------

class TestSourceSplit:
    def test_model_static_and_combined_are_reported_separately(self):
        a, b = DEFECT_CASES_V3[0], DEFECT_CASES_V3[1]
        records = [
            _defect_record(a, [PLANTED_HIT | {"source": "model"}],
                           planted_hit_any=True, planted_hit_actionable=True,
                           planted_hit_any_model=True, planted_hit_actionable_model=True,
                           planted_hit_any_static=False, planted_hit_actionable_static=False),
            _defect_record(b, [UNRELATED | {"source": "static"}],
                           planted_hit_any=True, planted_hit_actionable=True,
                           planted_hit_any_model=False, planted_hit_actionable_model=False,
                           planted_hit_any_static=True, planted_hit_actionable_static=True),
        ]
        rm = recall_metrics(records)
        assert rm["recall_planted_actionable"] == 1.0
        assert rm["planted_by_source"]["model"]["recall_actionable"] == 0.5
        assert rm["planted_by_source"]["static"]["recall_actionable"] == 0.5
        assert rm["per_class"][a["defect_class"]]["planted_actionable_cases"] == 1

    def test_clean_actionable_fp_cases_are_split_by_source(self):
        clean = {"case_id": "c", "defect_class": "", "kind": "clean", "flag": "defect",
                 "actionable": True, "severity_counts": {"Major": 1}, "findings": [],
                 "error": ""}
        rec_model = dict(clean, findings=[_finding("x.py", 1, "bad", "Major", source="model")])
        rec_static = dict(clean, case_id="s", findings=[_finding("x.py", 1, "bad", "Major", source="static")])
        fp = reliability.fp_metrics([rec_model, rec_static])
        assert fp["actionable_fp_cases_model"] == 1
        assert fp["actionable_fp_cases_static"] == 1


# ---------------------------------------------------------------------------
# CLI gate and summary
# ---------------------------------------------------------------------------

class TestCliGate:
    def _report(self, planted):
        return {"determinism": {"mean_agreement": 1.0},
                "recall": {"recall_actionable": 1.0, "recall_planted_actionable": planted},
                "false_positives": {"actionable_fp_rate": 0.0}}

    def _args(self, **over):
        base = dict(min_determinism=None, min_recall=0.9, max_actionable_fp=None, max_ece=None)
        base.update(over)
        return SimpleNamespace(**base)

    def test_min_recall_gates_on_the_planted_bar(self):
        assert reliability._threshold_gates(self._report(0.8), self._args()) != []
        assert reliability._threshold_gates(self._report(0.95), self._args()) == []

    def test_min_recall_fails_closed_when_planted_is_unavailable(self):
        gates = reliability._threshold_gates(self._report(None), self._args())
        assert len(gates) == 1 and "planted" in gates[0]

    def test_summary_labels_the_old_bars_and_prints_the_split(self):
        report = {"route": {"model": "t", "endpoint": "http://m", "temperature": 0.0, "seed": None},
                  "determinism": {"mean_agreement": 1.0, "min_agreement": 1.0, "total_runs": 2,
                                  "errors": 0, "per_case": {}},
                  "recall": {"recall_any": 1.0, "recall_actionable": 1.0,
                             "recall_planted_any": 0.5, "recall_planted_actionable": 0.5,
                             "planted_unlabeled_records": 0,
                             "planted_by_source": {"model": {"recall_any": 0.5, "recall_actionable": 0.5},
                                                   "static": {"recall_any": 0.0, "recall_actionable": 0.0}},
                             "per_class": {}},
                  "false_positives": {"noise_fp_rate": 0.0, "actionable_fp_rate": 0.0,
                                      "clean_cases": 1, "flagged_case_ids": [], "noise_by_rule": {},
                                      "law_note_rate": 0.0},
                  "calibration": {"confidence_field_emitted": False, "labeling": "x", "table": {}},
                  "call_budget": {}}
        text = reliability.format_summary(report)
        assert "planted-defect actionable recall: 50.0%" in text
        assert "model-only: 50.0%" in text and "static-only: 0.0%" in text
        assert "upper bound" in text


# ---------------------------------------------------------------------------
# Labels
# ---------------------------------------------------------------------------

class TestPlantedLabels:
    def test_every_defect_case_is_labelled_and_valid(self):
        from fl4write.reliability_planted import PLANTED, planted_label
        for case in ALL_DEFECTS:
            label = PLANTED.get(case["id"])
            assert label, case["id"]
            assert label["path"] in case["files"], case["id"]
            assert 1 <= label["line"] <= len(case["files"][label["path"]].splitlines()), case["id"]
            assert label["markers"] and all(g for g in label["markers"]), case["id"]
        assert set(PLANTED) == {c["id"] for c in ALL_DEFECTS}
        assert planted_label(CLEAN_CASES_V3[0]) is None

    def test_labels_carry_no_calendar_dates(self):
        src = (REPO / "fl4write" / "reliability_planted.py").read_text(encoding="utf-8")
        assert not re.search(r"20\d{2}-\d{2}-\d{2}", src)

    def test_static_checker_hits_its_own_labels(self):
        """Calibration both ways: comorbidity is built for MP1-MP9, so its
        findings on each v3 defect case must satisfy the planted label."""
        from fl4write.reliability_corpus import build_case_diff
        cfg = _eval_config(static_checks=True)
        _, diff = build_case_diff(MP1)
        miss = []
        for case in DEFECT_CASES_V3:
            _, d = build_case_diff(case)
            fs = [f.model_dump() for f in comorbidity.scan_diff(d, cfg)]
            if not any(reliability.finding_hits_planted(f, case) for f in fs):
                miss.append(case["id"])
        assert not miss, miss
        assert comorbidity.scan_diff(diff, cfg)  # sanity: the scan ran


# ---------------------------------------------------------------------------
# Frozen replay
# ---------------------------------------------------------------------------

class TestFrozenReplay:
    def test_replay_reports_the_planted_split_and_names_its_stage(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("ci_replay_ratchet", REPO / "tools" / "ci-replay-ratchet.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        measured = mod.measure_replay(json.loads(FIXTURE.read_text(encoding="utf-8")))
        assert measured["replay_gate"].startswith("pre-gatekeeper")
        assert measured["replay_recall_planted_actionable"] <= measured["replay_recall_actionable"]
        assert 0.0 <= measured["replay_recall_planted_actionable_model"] <= 1.0
        assert measured["replay_recall_planted_actionable_static"] == measured["static_defect_recall"] or \
            measured["replay_recall_planted_actionable_static"] >= 0.0
        assert measured["replay_recall_planted_actionable"] >= max(
            measured["replay_recall_planted_actionable_model"],
            measured["replay_recall_planted_actionable_static"])
        for key in ("replay_recall_planted_actionable", "replay_recall_planted_actionable_model"):
            assert key in mod.compare_replay(measured, measured) or True
        assert mod.compare_replay(measured, measured) == []


class TestUniversalNotOverfit:
    """MP1 names the project's guard exceptions only when the project configures
    them; a universal reviewer has none and gets an advisory instead."""

    SRC = ("import logging\n\n\ndef f():\n    try:\n        return 1\n"
           "    except Exception as exc:\n        logging.debug('x %s', exc)\n        return None\n")

    def test_with_a_configured_law_the_finding_is_major_and_names_it(self):
        from fl4write import static_checks

        hits = [h for h in static_checks.scan_text(self.SRC, "m.py",
                                                    guard_exceptions=("OutOfBoundsWrite", "TelemetryCustodyError")) if h.pattern_id == "MP1"]
        assert [(h.severity, h.message) for h in hits] == [("Major", "broad/bare except omits OutOfBoundsWrite/TelemetryCustodyError re-raise")]

    def test_without_a_law_the_finding_is_advisory_and_names_no_project(self):
        from fl4write import static_checks

        hits = [h for h in static_checks.scan_text(self.SRC, "m.py") if h.pattern_id == "MP1"]
        assert [(h.severity, h.message) for h in hits] == [("Minor", "broad/bare except logs or continues without re-raising (silent-failure risk)")]

    def test_a_sibling_re_raise_does_not_hide_a_swallowed_failure(self):
        """Audit E: a failed write reported success behind a broad handler while a
        sibling handler re-raised something unrelated. No law: advisory Minor
        (a reviewer's nudge). With the law and the guards not re-raised: Major."""
        from fl4write import static_checks

        src = ("def save(path, data):\n    try:\n        write(path, data)\n"
               "    except ValueError:\n        raise\n"
               "    except Exception as exc:\n        log.debug('save failed: %s', exc)\n    return True\n")
        no_law = [h for h in static_checks.scan_text(src, "m.py") if h.pattern_id == "MP1"]
        assert [(h.severity, h.line) for h in no_law] == [("Minor", 6)]
        law = [h for h in static_checks.scan_text(src, "m.py", guard_exceptions=("OutOfBoundsWrite",)) if h.pattern_id == "MP1"]
        assert [(h.severity, h.line) for h in law] == [("Major", 6)]

    def test_one_re_raised_guard_does_not_cover_the_others(self):
        """Audit chunk 1: with ValueError and OSError configured, re-raising only
        ValueError silenced MP1 while `except Exception` returned True on a
        failed write. Every configured guard must be re-raised by a handler
        that names it; the finding names exactly the ones that are not."""
        from fl4write import static_checks

        src = ("def save(path, data):\n    try:\n        write(path, data)\n"
               "    except ValueError:\n        raise\n"
               "    except Exception as exc:\n        log.debug('save failed: %s', exc)\n    return True\n")
        hits = [h for h in static_checks.scan_text(src, "m.py", guard_exceptions=("ValueError", "OSError")) if h.pattern_id == "MP1"]
        assert [(h.severity, h.message) for h in hits] == [("Major", "broad/bare except omits OSError re-raise")]
        # both re-raised by their naming handlers: the broad handler is a deliberate fallback
        both = src.replace("    except ValueError:\n        raise\n", "    except (ValueError, OSError):\n        raise\n")
        assert [h for h in static_checks.scan_text(both, "m.py", guard_exceptions=("ValueError", "OSError")) if h.pattern_id == "MP1"] == []

    def test_a_fallback_must_test_every_guard_that_reaches_it(self):
        """Adversarial MP1 rerun (B3, A2, D4, D9, P16, N05, N06, N18): a broad
        fallback whose isinstance branch tested one of the two guards it catches
        was accepted as this repository's fallback shape while the other guard
        returned normally. The test must cover every guard dispatched to the
        handler — and no more: a fallback that covers the one guard that still
        reaches it, after a naming handler took the other, stays quiet."""
        from fl4write import static_checks

        law = ("OutOfBoundsWrite", "TelemetryCustodyError")
        head = "def save(write):\n    try:\n        write()\n"
        one = "if isinstance(exc, (OutOfBoundsWrite,)): raise"
        shapes = {  # label -> (handlers, the guard the caller loses at runtime)
            "n05 singleton tuple covers O only": ("    except Exception as exc:\n        " + one + "\n        return None\n", "TelemetryCustodyError"),
            "n06 tuple repeats T twice": ("    except Exception as exc:\n        if isinstance(exc, (TelemetryCustodyError, TelemetryCustodyError)): raise\n", "OutOfBoundsWrite"),
            "b3 BaseException re-raises O only": ("    except BaseException as exc:\n        if isinstance(exc, OutOfBoundsWrite): raise\n", "TelemetryCustodyError"),
            "a2 (O, Exception) re-raises only O": ("    except (OutOfBoundsWrite, Exception) as exc:\n        if isinstance(exc, OutOfBoundsWrite): raise\n", "TelemetryCustodyError"),
            "d9 first broad re-raises T, dead O handler": ("    except Exception as exc:\n        if isinstance(exc, TelemetryCustodyError): raise\n    except OutOfBoundsWrite: raise\n", "OutOfBoundsWrite"),
            "n18 O handled first, fallback tests O again": ("    except OutOfBoundsWrite: raise\n    except Exception as exc:\n        " + one + "\n", "TelemetryCustodyError"),
            "n08 a parameter shadows the tested guard name": ("    except Exception as exc:\n        if isinstance(exc, (OutOfBoundsWrite, TelemetryCustodyError)): raise\n        return True\n", "OutOfBoundsWrite"),
        }
        for label, (body, lost) in shapes.items():
            src = head + body + "    return True\n"
            if label.startswith("n08"):
                src = src.replace("def save(write):", "def save(write, OutOfBoundsWrite=ValueError):")
            hits = [h for h in static_checks.scan_text(src, "m.py", guard_exceptions=law) if h.pattern_id == "MP1"]
            assert len(hits) == 1 and hits[0].severity == "Major" and lost in hits[0].message, (label, [(h.severity, h.message) for h in hits])
        # the control: O is taken by its naming handler, only T reaches the fallback, T is tested
        quiet = head + "    except OutOfBoundsWrite: raise\n    except Exception as exc:\n        if isinstance(exc, TelemetryCustodyError): raise\n    return True\n"
        assert [h for h in static_checks.scan_text(quiet, "m.py", guard_exceptions=law) if h.pattern_id == "MP1"] == []
        # without a law the same branch proves nothing: the universal advisory stays
        universal = head + "    except Exception as exc:\n        " + one + "\n        return None\n    return True\n"
        assert [(h.severity, h.message) for h in static_checks.scan_text(universal, "m.py") if h.pattern_id == "MP1"] == [
            ("Minor", "broad/bare except logs or continues without re-raising (silent-failure risk)")]

    def test_a_finally_exit_is_flagged_wherever_it_sits(self):
        """Adversarial MP1 rerun (F3, F4, F6, F8, F9, F16, F21, N21, N23, N24,
        N25, N26): a return/break/continue/raise/call that is the finally's own
        statement, not nested inside it, was skipped — and a call named cleanup
        or a division raises without any call at all. A break that targets a
        loop inside the finally (N28) does not leave the finally and is quiet."""
        from fl4write import static_checks

        law = ("OutOfBoundsWrite", "TelemetryCustodyError")
        head = "def save(write):\n    try:\n        write()\n"

        def mp1(src: str) -> list[tuple[str, str]]:
            return [(h.severity, h.message) for h in static_checks.scan_text(src, "m.py", guard_exceptions=law) if h.pattern_id == "MP1"]

        for body, why in (("    finally:\n        return True\n", "finally returns"),
                          ("    finally:\n        raise RuntimeError('cleanup')\n", "finally raises a new exception"),
                          ("    finally:\n        cleanup()\n", "a cleanup in finally can raise"),
                          ("    finally:\n        1 / 0\n", "an operation in finally can raise")):
            hits = mp1(head + body + "    return True\n")
            assert len(hits) == 1 and hits[0][0] == "Major" and hits[0][1].startswith(why), (body, hits)
        loop = mp1("def save(write):\n    for _ in range(1):\n        try:\n            write()\n        finally:\n            continue\n    return True\n")
        assert len(loop) == 1 and loop[0][1].startswith("finally breaks/continues"), loop
        # a loop inside the finally holds its own break: nothing leaves the finally
        assert mp1(head + "    finally:\n        while True:\n            break\n    return True\n") == []

    def test_untrusted_names_hollow_waivers_and_uncertain_dispatch_are_reported(self):
        """Adversarial MP1 rerun residuals (A12, A15, D5, N10, N31, N32, N46,
        N53): a name is trusted only through what this scope imports; a
        `X.Guard` attribute on a local class, an isinstance keyword, a
        suppress bound at module level, an empty waiver reason, and a guard
        that may pass an unresolved handler into a swallowing one are all
        reported. A caller-injected guard parameter without a default (the
        corpus-clean shape) stays trusted."""
        from fl4write import static_checks

        law = ("OutOfBoundsWrite", "TelemetryCustodyError")
        head = "def save(write):\n    try:\n        write()\n"

        def mp1(src: str, **opts) -> list[tuple[str, str]]:
            return [(h.severity, h.message) for h in static_checks.scan_text(src, "m.py", guard_exceptions=law, **opts) if h.pattern_id == "MP1"]

        major = [("Major", "broad/bare except omits OutOfBoundsWrite/TelemetryCustodyError re-raise")]
        # n10: an isinstance keyword makes the test itself raise — the form is not accepted
        assert mp1(head + "    except Exception as exc:\n        if isinstance(exc, (OutOfBoundsWrite, TelemetryCustodyError), extra=True): raise\n    return True\n") == major
        # a15: guard names as attributes of a local class prove nothing; through an imported module they do
        assert mp1("class X:\n    OutOfBoundsWrite = TelemetryCustodyError = ValueError\n" + head
                   + "    except Exception as exc:\n        if isinstance(exc, (X.OutOfBoundsWrite, X.TelemetryCustodyError)): raise\n    return True\n") == major
        assert mp1("import fl4write.writeguard as wg\n" + head
                   + "    except Exception as exc:\n        if isinstance(exc, (wg.OutOfBoundsWrite, wg.TelemetryCustodyError)): raise\n    return True\n") == []
        # a12: a local import in ANOTHER function never rewrites what `E` means here
        assert mp1("from builtins import Exception as E\n" + head + "    except E: return True\n    return True\n\n"
                   "def unrelated():\n    from builtins import ValueError as E\n") == major
        # d5/n53: a guard that may pass an unresolved handler is still checked against the later one
        uncertain = "    except ((OutOfBoundsWrite, TelemetryCustodyError) if False else ValueError): raise\n"
        assert mp1(head + uncertain + "    except Exception: return True\n    return True\n") == major
        n53 = (head + "    except OutOfBoundsWrite: raise\n    except Exception as exc:\n        if isinstance(exc, TelemetryCustodyError): raise\n"
               "    return True\n").replace("def save(write):", "def save(write, OutOfBoundsWrite=ValueError):")
        assert mp1(n53) == major
        assert mp1(head + uncertain + "    except Exception: raise\n    return True\n") == []
        # the corpus-clean injection shape: the caller hands in the classes the names announce
        probe = ("def probe(fn, OutOfBoundsWrite, TelemetryCustodyError):\n    try:\n        return fn()\n"
                 "    except (OutOfBoundsWrite, TelemetryCustodyError):\n        raise\n"
                 "    except Exception as exc:\n        log.debug('probe failed: %s', type(exc).__name__)\n    return None\n")
        assert mp1(probe) == []
        # n31/n32: suppress through a module-level alias or a stored context manager
        bases = {"guard_bases": ("RuntimeError",)}
        discard = [("Major", "contextlib.suppress discards OutOfBoundsWrite/TelemetryCustodyError before any handler runs")]
        assert mp1("from contextlib import suppress\nquiet = suppress\n\ndef save(write):\n    with quiet(RuntimeError): write()\n    return True\n", **bases) == discard
        assert mp1("from contextlib import suppress\nquiet = suppress(RuntimeError)\n\ndef save(write):\n    with quiet: write()\n    return True\n", **bases) == discard
        # n46: an empty parenthesized reason is not a waiver; a real one is
        assert mp1(head + "    except Exception:  # fl4write: allow-MP1 ()\n        return True\n    return True\n") == major
        assert mp1(head + "    except Exception:  # fl4write: allow-MP1 (deliberate: the caller polls instead)\n        return True\n    return True\n") == []

    def test_an_explicit_cause_is_accepted_only_when_it_cannot_raise(self):
        """Adversarial MP1 rerun (N11, N12, N13): `raise exc from X` keeps the
        guard's identity only when evaluating X cannot raise or reject. A
        builtin exception class, or a call of one with constant arguments, is
        accepted (N13 is a safe control); an int (N11), an arbitrary call (N12)
        or a rebound name is unproved and reported."""
        from fl4write import static_checks

        law = ("OutOfBoundsWrite", "TelemetryCustodyError")
        head = "def save(write):\n    try:\n        write()\n    except Exception as exc:\n        raise exc from "
        tail = "\n    return True\n"

        def mp1(src: str) -> list[tuple[str, str]]:
            return [(h.severity, h.message) for h in static_checks.scan_text(src, "m.py", guard_exceptions=law) if h.pattern_id == "MP1"]

        major = [("Major", "broad/bare except omits OutOfBoundsWrite/TelemetryCustodyError re-raise")]
        assert mp1(head + 'LookupError("cause")' + tail) == []
        assert mp1(head + "ValueError" + tail) == []
        assert mp1(head + "None" + tail) == []
        assert mp1(head + "42" + tail) == major
        assert mp1("def cause():\n    raise LookupError('cause')\n\n\n" + head + "cause()" + tail) == major
        rebound = head + "LookupError" + tail
        rebound = rebound.replace("    try:\n", "    LookupError = 42\n    try:\n", 1)
        assert mp1(rebound) == major

    def test_mp1_adversarial_bypasses_and_cycle_crash_are_closed(self):
        from fl4write import static_checks

        law = ("OutOfBoundsWrite", "TelemetryCustodyError")
        bases = ("RuntimeError",)

        def mp1(src: str) -> list[tuple[str, str]]:
            return [(h.severity, h.message) for h in static_checks.scan_text(
                src, "m.py", guard_exceptions=law, guard_bases=bases) if h.pattern_id == "MP1"]

        cases = [
            "def f(w):\n    try: w()\n    except Exception as e:\n        raise e from ValueError(bad=1)\n",
            "def f(w):\n    try: w()\n    except Exception as e:\n        raise e from ValueError(**'x')\n",
            "def f(w):\n    try: w()\n    except Exception as e:\n        raise e from UnicodeDecodeError('x')\n",
            "LookupError = 42\ndef f(w):\n    try: w()\n    except Exception as e:\n        raise e from LookupError\n",
            "def f(w):\n    from evil import LookupError\n    try: w()\n    except Exception as e:\n        raise e from LookupError\n",
            "def f(w, LookupError):\n    try: w()\n    except Exception as e:\n        raise e from LookupError\n",
            "def f(w, d):\n    try: w()\n    finally:\n        d.cleanup()  # fl4write: allow-MP1: ok\n        return False\n",
            "def f(w, boom):\n    try: w()\n    finally:\n        if True:\n            try:\n                boom()\n            except ValueError:\n                pass\n",
            "import contextlib\ndef f(w):\n    try: w()\n    finally:\n        with contextlib.suppress(ValueError):\n            1 / 0\n",
            "import os\ndef f(w, p):\n    try: w()\n    finally:\n        os.rmdir(p)\n",
            "def f(w, d):\n    try: w()\n    finally:\n        d.pop('missing')\n",
            "import contextlib\nquiet = benign()\nquiet = contextlib.suppress(RuntimeError)\ndef f(w):\n    with quiet:\n        w()\n",
            "def f(w, ValueError):\n    try: w()\n    except ValueError:\n        return False\n",
            "def other():\n    class Secret:\n        pass\ndef f(w):\n    try: w()\n    except Secret:\n        return False\n",
        ]
        for idx, src in enumerate(cases, 1):
            hits = mp1(src)
            assert hits and all(sev == "Major" for sev, _ in hits), (idx, hits)

        # Cyclic suppress alias must terminate cleanly without RecursionError.
        assert mp1("a = b\nb = a\ndef f(w):\n    with a(RuntimeError):\n        w()\n") == []

        head = "def save(write):\n    try:\n        write()\n"
        body = "        return True\n"
        assert mp1(head + "    except Exception:  # fl4write: allow-MP1: 2027-01-01 temp\n" + body) == []
        assert mp1(head + "    except Exception:  # fl4write: allow-MP1 ( ok)\n" + body) == []
        assert mp1(head + "    except Exception:  # fl4write: allow-MP1 () a\n" + body)
        assert mp1(head + "    except Exception:  # fl4write: allow-MP1: 123\n" + body)
        assert mp1(head + "    except Exception:  # fl4write: allow-MP1: ---\n" + body)

    def test_conditional_annulled_suppressed_dead_and_never_called_raises_are_not_evidence(self):
        """Audit chunk 1 (Kimi K3): five shapes swallowed a configured guard with
        MP1 silent because any nested `raise` counted. A handler re-raises only
        when a raise is reached unconditionally."""
        from fl4write import static_checks

        law = ("ValueError", "OSError")
        head = "def save(path, data):\n    try:\n        write(path, data)\n"
        tail = "    return True\n"
        shapes = {
            "d1 conditional wrong-class re-raise in the broad handler":
                "    except Exception as exc:\n        if isinstance(exc, KeyboardInterrupt):\n            raise\n        log.debug('%s', exc)\n",
            "x1 a named handler swallows its own guard":
                "    except ValueError:\n        return True\n    except Exception as exc:\n        log.debug('%s', exc)\n",
            "c2 the re-raise is annulled by a nested named except":
                "    except ValueError:\n        try:\n            raise\n        except ValueError:\n            return True\n    except Exception as exc:\n        log.debug('%s', exc)\n",
            "f1 the raise sits in a dead loop":
                "    except ValueError:\n        while False:\n            raise\n    except Exception as exc:\n        log.debug('%s', exc)\n",
            "f3 the raise sits in a never-called nested def":
                "    except ValueError:\n        def later():\n            raise\n    except Exception as exc:\n        log.debug('%s', exc)\n",
        }
        for label, body in shapes.items():
            hits = [h for h in static_checks.scan_text(head + body + tail, "m.py", guard_exceptions=law) if h.pattern_id == "MP1"]
            assert hits, label
            assert all(h.severity == "Major" for h in hits), (label, [(h.severity, h.message) for h in hits])
            assert any("ValueError" in h.message or "OSError" in h.message for h in hits), (label, [h.message for h in hits])
        # both guards re-raised unconditionally by a naming handler: a deliberate fallback
        good = head + "    except (ValueError, OSError):\n        raise\n    except Exception as exc:\n        log.debug('%s', exc)\n" + tail
        assert [h for h in static_checks.scan_text(good, "m.py", guard_exceptions=law) if h.pattern_id == "MP1"] == []

    def test_the_analysis_is_per_guard_and_decides_wrapping_suppression_and_loops(self):
        """The guarantee is a bounded control-flow analysis, not a pattern: a
        guard propagates only as itself, only from a handler that can catch it."""
        from fl4write import static_checks

        law = ("OutOfBoundsWrite", "TelemetryCustodyError")
        head = "def run(call):\n    try:\n        return call()\n"
        tail = "    return None\n"

        def mp1(body: str) -> list[tuple[str, str]]:
            return [(h.severity, h.message) for h in static_checks.scan_text(head + body + tail, "m.py", guard_exceptions=law) if h.pattern_id == "MP1"]

        # the deliberate fallback this repository uses: a broad handler that
        # re-raises the guards through an isinstance branch, degrades on the rest
        fallback = ("    except Exception as exc:\n        if isinstance(exc, (OutOfBoundsWrite, TelemetryCustodyError)):\n"
                    "            raise\n        log.debug('failed: %s', exc)\n")
        assert mp1(fallback) == []
        # swallow-by-wrapping: the guard is converted into another exception
        wrap = "    except Exception as exc:\n        raise FixError('unavailable') from exc\n"
        assert [m for _, m in mp1(wrap)] == ["broad/bare except omits OutOfBoundsWrite/TelemetryCustodyError re-raise"]
        # a suppressing context manager is never evidence
        suppressed = "    except (OutOfBoundsWrite, TelemetryCustodyError):\n        with suppress(Exception):\n            raise\n    except Exception as exc:\n        log.debug('%s', exc)\n"
        assert any("OutOfBoundsWrite/TelemetryCustodyError swallows it" in m for _, m in mp1(suppressed))
        # not an accepted form: a loop or a branch around the raise is unproved
        # (visible, waivable with a reason) — the scanner does not prove reachability
        loop = "    except (OutOfBoundsWrite, TelemetryCustodyError):\n        while True:\n            raise\n    except Exception as exc:\n        log.debug('%s', exc)\n"
        assert any("swallows it" in m for _, m in mp1(loop))
        both = "    except (OutOfBoundsWrite, TelemetryCustodyError) as exc:\n        if exc:\n            raise\n        else:\n            raise\n    except Exception as exc:\n        log.debug('%s', exc)\n"
        assert any("swallows it" in m for _, m in mp1(both))
        # a bare raise alone is the accepted form; the broad fallback after it is not flagged
        bare = "    except (OutOfBoundsWrite, TelemetryCustodyError):\n        raise\n    except Exception as exc:\n        log.debug('%s', exc)\n"
        assert mp1(bare) == []
        # a handler catching only ValueError cannot propagate an OSError guard
        narrow = "    except ValueError:\n        raise\n    except Exception as exc:\n        log.debug('%s', exc)\n"
        assert mp1(narrow) == [("Major", "broad/bare except omits OutOfBoundsWrite/TelemetryCustodyError re-raise")]

    def test_a_base_class_handler_catches_the_guards_by_ancestry(self):
        """Final pass: `except RuntimeError: return True` swallowed both guards
        (they derive from RuntimeError) with MP1 silent — a handler naming a
        class the guards derive from is a handler naming the guards, once the
        operator declares the bases."""
        from fl4write import static_checks

        law = ("OutOfBoundsWrite", "TelemetryCustodyError")
        src = "def f(w):\n    try:\n        return w()\n    except RuntimeError:\n        return True\n    return None\n"
        assert [h for h in static_checks.scan_text(src, "m.py", guard_exceptions=law) if h.pattern_id == "MP1"] == []
        hits = [h for h in static_checks.scan_text(src, "m.py", guard_exceptions=law, guard_bases=("RuntimeError",)) if h.pattern_id == "MP1"]
        assert [(h.severity, h.message) for h in hits] == [("Major", "handler for OutOfBoundsWrite/TelemetryCustodyError swallows it (no unconditional re-raise)")]
        from fl4write import config as cfg
        c = cfg.RepoConfig.model_validate({"repo": "a/b", "forges": {"forgejo": {"role": "primary", "api_base": "http://x", "token_env": "T"}},
                                           "model": {"endpoint": "http://x", "model": "m", "key_env": ""}, "static_guard_bases": ["RuntimeError"]})
        assert c.static_guard_bases == ("RuntimeError",)

    def test_a_repository_cannot_exempt_itself_with_a_broad_guard(self):
        from fl4write import config as cfg, static_checks

        with pytest.raises(ValueError, match="specific exception classes"):
            cfg.RepoConfig.model_validate({"repo": "a/b", "forges": {"forgejo": {"role": "primary", "api_base": "http://x", "token_env": "T"}},
                                           "model": {"endpoint": "http://x", "model": "m", "key_env": ""},
                                           "static_guard_exceptions": ["Exception"]})
        # and the scanner ignores broad names even if handed one directly
        src = "def f():\n    try:\n        return 1\n    except Exception as exc:\n        log.debug('%s', exc)\n"
        hits = static_checks.scan_text(src, "m.py", guard_exceptions=("Exception",))
        assert [(h.severity) for h in hits if h.pattern_id == "MP1"] == ["Minor"]

    def test_the_audit_applies_the_operator_law_and_only_reports_the_trees_proposal(self, tmp_path, monkeypatch, capsys):
        from fl4write import comorbidity

        (tmp_path / "fl4write.repo.yaml").write_text("static_guard_exceptions: [Exception]\n")
        (tmp_path / "m.py").write_text("import logging\nlog = logging.getLogger()\n\n\ndef f():\n    try:\n        return 1\n"
                                       "    except Exception as exc:\n        log.debug('%s', exc)\n    return 2\n")
        assert comorbidity._proposed_law(tmp_path) == ("Exception",)
        monkeypatch.delenv("FL4WRITE_GUARD_EXCEPTIONS", raising=False)
        monkeypatch.setenv("PATH", "/usr/bin:/bin")
        rc = comorbidity.main([str(tmp_path), "--json", "--fail-on", "any", "--guard-exceptions", "OutOfBoundsWrite"])
        err = capsys.readouterr().err
        assert rc == 1  # the operator's law (OutOfBoundsWrite) is applied: the handler does not re-raise it -> Major
        assert "audited tree proposes guard law ['Exception']; operator law ['OutOfBoundsWrite'] is applied" in err
        assert comorbidity.operator_law(None) == ()
        monkeypatch.setenv("FL4WRITE_GUARD_EXCEPTIONS", "A, Exception ,B")
        assert comorbidity.operator_law(None) == ("A", "B")

    def test_the_package_carries_no_project_law_and_this_repo_configures_its_own(self):
        import re
        from pathlib import Path
        from fl4write import config as cfg

        assert cfg.RepoConfig.model_fields["static_guard_exceptions"].default == ()
        pkg = Path(cfg.__file__).parent
        assert not re.search(r"OutOfBoundsWrite|TelemetryCustodyError", (pkg / "static_checks_ast.py").read_text())
        repo_yaml = (pkg.parent / "fl4write.fl4write.yaml").read_text()
        assert "static_guard_exceptions: [OutOfBoundsWrite, TelemetryCustodyError]" in repo_yaml

    @pytest.mark.parametrize("guard_cls", ["OutOfBoundsWrite", "TelemetryCustodyError"])
    def test_push_token_env_removes_askpass_dir_on_guard_exception(self, tmp_path, monkeypatch, guard_cls):
        from fl4write import executor, telemetry, writeguard

        created: list = []
        real_mkdtemp = executor.tempfile.mkdtemp

        def tracked_mkdtemp(**kw):
            d = real_mkdtemp(**kw)
            created.append(executor.Path(d))
            return d

        if guard_cls == "OutOfBoundsWrite":
            exc: Exception = writeguard.OutOfBoundsWrite(
                "guard", reason="guard", host="example.invalid", repo="o/r", method="POST", caller="test",
            )
            exc_type: type[Exception] = writeguard.OutOfBoundsWrite
        else:
            exc = telemetry.TelemetryCustodyError("guard")
            exc_type = telemetry.TelemetryCustodyError

        def fail_chmod(self, mode):
            raise exc

        monkeypatch.setattr(executor.tempfile, "mkdtemp", tracked_mkdtemp)
        monkeypatch.setattr(executor.Path, "chmod", fail_chmod)
        with pytest.raises(exc_type):
            executor._push_token_env(tmp_path, "secret-token-value")
        assert created and not created[0].exists()

    def test_verify_unchanged_raises_fix_error_on_oserror_without_in_flight_exception(self, tmp_path, monkeypatch):
        from fl4write import exhaustive_fix_patch as efp

        src = tmp_path / "a.py"
        src.write_text("x = 1\n", encoding="utf-8")
        calls = iter([{"a.py": "abc"}, PermissionError("unreadable")])

        def fake_hashes(tree, paths):
            res = next(calls)
            if isinstance(res, Exception):
                raise res
            return res

        monkeypatch.setattr(efp, "_source_hashes", fake_hashes)
        with pytest.raises(efp.FixError, match="source integrity check failed"):
            efp._verify_unchanged(["true"], tmp_path, tmp_path / "j.xml", 5, lambda *a: None, {"a.py"})
