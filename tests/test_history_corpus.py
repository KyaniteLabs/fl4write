"""Real-defect corpora: before/after windows from fix commits, labelled by the
lines the fix changed. In tree: this repository's own history (86 cases).
External: SWE-bench (built by tools/build-history-corpus.py, identity pinned in
tools/corpora/swebench.json). The determinism lane is opt-in."""
from __future__ import annotations

import ast
import hashlib
import json
import re
from pathlib import Path

import pytest

from fl4write import reliability as rel, reliability_history as hist
from fl4write.reliability_planted import finding_at_planted_location, finding_hits_planted

REPO = Path(__file__).resolve().parent.parent
HOST_RE = re.compile(r"@gmail|@kyanite|simongonzalez" + r"decruz|\.ts\.net", re.I)  # personal identifiers; MP9 covers hosts


def _finding(path: str, line: int, message: str, severity: str = "Major", rule_id: str = "observability") -> dict:
    return {"rule_id": rule_id, "severity": severity, "path": path, "line": line, "message": message}


class TestInTreeHistoryCorpus:
    def test_cases_are_well_formed_windows_of_real_fixes(self):
        data = json.loads((hist.ROOT / "cases.json").read_text(encoding="utf-8"))
        assert data["digest"] == hist.history_digest()
        cases = data["cases"]
        assert len(cases) >= 80, "the in-tree history corpus shrank"
        from fl4write import static_checks
        for cid, row in cases.items():
            before = (hist.ROOT / cid / "before.py.txt").read_text(encoding="utf-8")
            after = (hist.ROOT / cid / "after.py.txt").read_text(encoding="utf-8")
            ast.parse(before), ast.parse(after)  # a window is real, parseable code
            assert before != after, cid
            n_lines = len(before.splitlines())
            assert all(1 <= ln <= n_lines for ln in row["before_lines"]), cid
            for text in (before, after):
                assert not any(sf.pattern_id == "MP9" for sf in static_checks.scan_text(text, row["path"])), cid
                assert not HOST_RE.search(text), cid
            assert re.fullmatch(r"[0-9a-f]{40}", row["fix"]), cid
            assert row["tests"], cid  # every in-tree case ships its regression test

    def test_mechanism_words_exist_for_most_cases(self):
        cases = hist._load()["cases"]
        with_words = sum(1 for row in cases.values() if len(row["mechanism_words"]) >= 2)
        assert with_words / len(cases) >= 0.8

    def test_loader_and_manifest_carry_no_calendar_dates(self):
        text = (REPO / "fl4write" / "reliability_history.py").read_text(encoding="utf-8")
        assert not re.search(r"20\d{2}-\d{2}-\d{2}", text)

    def test_history_cases_shape(self):
        before, after = hist.history_cases()
        assert len(before) == len(after) >= 80
        bodies = lambda cases: {hashlib.sha256(next(iter(c["files"].values())).encode()).hexdigest() for c in cases}  # noqa: E731
        assert not (bodies(before) & bodies(after)), "the same code is both clean and defective"
        assert all(c["defect_class"] == "history" and c["planted"]["lines"] for c in before)
        assert all("planted" not in c and c["after_lines"] for c in after)
        assert all(set(c["files"]) == {c["planted"]["path"]} for c in before)
        assert all("Historical window" == c["title"] for c in before + after)  # nothing from the commit message leaks


class TestHistoryGrader:
    def _case(self) -> dict:
        return hist.history_cases()[0][0]

    def test_location_bar_hits_a_finding_on_a_changed_line_without_mechanism_words(self):
        case = self._case()
        line = case["planted"]["lines"][0]
        f = _finding(case["planted"]["path"], line, "This branch drops the error without recording it.")
        assert finding_at_planted_location(f, case)
        assert not finding_hits_planted(f, case)  # mechanism bar needs the subject's words

    def test_more_than_two_lines_from_every_changed_line_is_a_miss(self):
        case = self._case()
        anchors = case["planted"]["lines"]
        far = next(ln for ln in range(1, len(case["files"][case["planted"]["path"]].splitlines()) + 1)
                   if min(abs(ln - a) for a in anchors) > 2)
        f = _finding(case["planted"]["path"], far, "Unrelated.")
        assert not finding_at_planted_location(f, case)
        assert not finding_hits_planted(f, case)

    def test_mechanism_bar_needs_two_subject_words(self):
        case = next(c for c in hist.history_cases()[0] if len(c["planted"]["mechanism_words"]) >= 2)
        w = case["planted"]["mechanism_words"]
        hit = _finding(case["planted"]["path"], case["planted"]["lines"][0], f"The {w[0]} and {w[1]} disagree.")
        assert finding_hits_planted(hit, case)
        one = _finding(case["planted"]["path"], case["planted"]["lines"][0], f"Only the {w[0]} is off.")
        assert not finding_hits_planted(one, case)

    def test_a_coverage_request_never_counts(self):
        case = self._case()
        f = _finding(case["planted"]["path"], case["planted"]["lines"][0], "New logic with no accompanying test.",
                     rule_id="tests")
        assert not finding_at_planted_location(f, case)


class TestDeterminismLaneIsOptIn:
    def _config(self, **over):
        from fl4write import config as cfg
        base = {"repo": "eval/reliability",
                "forges": {"forgejo": {"role": "primary", "api_base": "http://forge.local/api/v1", "token_env": "EVAL_TOK"}},
                "model": {"endpoint": "http://m/v1/chat/completions", "model": "t", "key_env": ""},
                "review": {"security": "s", "observability": "o", "tests": "t", "testing-quality": "t"},
                "severity_vocab": ["Critical", "Major", "Minor", "Nit"],
                "static_checks": False, "gatekeeper": False, "signature_vote_n": 1}
        base.update(over)
        return cfg.RepoConfig.model_validate(base)

    def _wire(self, monkeypatch, tmp_path):
        import fl4write.telemetry as telemetry
        from fl4write import analyzer
        monkeypatch.setenv("FL4WRITE_TELEMETRY", str(tmp_path / "tel.jsonl"))
        monkeypatch.setattr(telemetry, "_STREAM", tmp_path / "tel.jsonl")
        monkeypatch.setattr(analyzer, "_post_model_request",
                            lambda route, payload, headers, proxy: {"choices": [{"message": {"content": '{"findings": []}'}, "finish_reason": "stop"}], "usage": {}})

    def test_skipping_the_lane_makes_no_stability_claim(self, monkeypatch, tmp_path):
        self._wire(monkeypatch, tmp_path)
        report = rel.run_measurement(self._config(), runs=2, determinism_ids=[], cache_dir=None,
                                     out_dir=tmp_path / "o", corpus_name="v3")
        assert report["determinism"]["skipped"] is True and report["determinism"]["mean_agreement"] is None
        assert "SKIPPED (--no-determinism)" in rel.format_summary(report)
        assert report["determinism"]["total_runs"] == 0

    def test_default_still_measures_stability(self, monkeypatch, tmp_path):
        self._wire(monkeypatch, tmp_path)
        report = rel.run_measurement(self._config(), runs=2, cache_dir=None, out_dir=None, corpus_name="v3")
        assert report["determinism"].get("skipped") is not True
        assert report["determinism"]["total_runs"] > 0


class TestSweBenchWhenBuilt:
    def test_identity_matches_the_pin(self):
        pin_path = REPO / "tools" / "corpora" / "swebench.json"
        if not hist.external_available("swebench"):
            pytest.skip("SWE-bench corpus not built on this machine (tools/build-history-corpus.py --source swebench)")
        pin = json.loads(pin_path.read_text(encoding="utf-8"))
        before, after = hist.external_cases("swebench")
        root = hist.EXTERNAL_ROOT / "swebench"
        data = json.loads((root / "cases.json").read_text(encoding="utf-8"))
        expected = {"dataset": "princeton-nlp/SWE-bench", "config": "default", "split": "test", "rows": 2294}
        assert {k: pin["source"].get(k) for k in expected} == expected
        assert re.fullmatch(r"[0-9a-f]{64}", pin["source"]["rows_sha256"])  # the rows are pinned too
        assert data["digest"] == pin["digest"], "corpus rebuilt: update the pin with the reason"
        assert len(before) == len(after) == pin["built_cases"]
        assert pin["built_cases"] >= 1500, "SWE-bench build lost most of its cases"
        repos = {c["origin"].split(" ")[1].split("/")[0] for c in before}
        assert len(repos) >= 10, "expected the 12 SWE-bench repositories"
        # the same code is never both clean and defective (a later fix touching the
        # same function would otherwise make an AFTER window a BEFORE window)
        after_bodies = {hashlib.sha256(next(iter(c["files"].values())).encode()).hexdigest() for c in after}
        assert not any(hashlib.sha256(next(iter(c["files"].values())).encode()).hexdigest() in after_bodies for c in before)
