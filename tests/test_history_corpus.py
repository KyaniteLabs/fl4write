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


class TestExternalCorporaWhenBuilt:
    """Every pinned external corpus present on this machine matches its pin and,
    together with the others, is MECE by language (tools/corpora-mece.py)."""

    def _pins(self) -> dict[str, dict]:
        pins = {}
        for pin_path in sorted((REPO / "tools" / "corpora").glob("*.json")):
            if hist.external_available(pin_path.stem):
                pins[pin_path.stem] = json.loads(pin_path.read_text(encoding="utf-8"))
        if not pins:
            pytest.skip("no external corpus built on this machine (tools/build-history-corpus.py)")
        return pins

    def test_polyglot_carries_both_halves_and_only_proven_defects(self):
        """Audit chunk 3: the union lane delivered 3,640 defect windows and ZERO
        clean windows (ids were matched with their -before/-after suffixes), and
        the repository's own unproven fixes sat in the defect lane. No stubs:
        whatever is installed on this machine must pair up."""
        before, after = hist.polyglot_cases()
        if not before:
            pytest.skip("no corpus installed")
        halves = {c["id"].rsplit("-", 1)[0] for c in before}
        assert {c["id"].rsplit("-", 1)[0] for c in after} == halves
        assert len(before) == len(after)
        hb, _ = hist.history_cases()
        proven = {c["id"].rsplit("-", 1)[0] for c in hb if c["proven"]}
        in_lane = {c["id"].rsplit("-", 1)[0] for c in before if c["source"] == "history"}
        assert in_lane == proven, "an unproven in-tree case is in the polyglot defect lane"
        assert all(c["source"] != "swift_history" for c in before), "an unproven source is in the defect lane"

    def test_every_present_corpus_matches_its_pin(self):
        for source, pin in self._pins().items():
            before, after = hist.external_cases(source)
            root = hist._external_root() / source
            data = json.loads((root / "cases.json").read_text(encoding="utf-8"))
            assert data["digest"] == pin["digest"], f"{source}: corpus rebuilt — update the pin with the reason"
            assert len(before) == len(after) == pin["built_cases"], source
            langs = {c["language"] for c in before}
            assert langs <= set(pin["by_language"]), source
            assert all(c["language"] != "Other" for c in before), f"{source}: a case with no language"

    def test_swebench_is_the_professional_python_source(self):
        pins = self._pins()
        if "swebench" not in pins:
            pytest.skip("SWE-bench not built")
        before, after = hist.external_cases("swebench")
        pin = pins["swebench"]
        expected = {"dataset": "princeton-nlp/SWE-bench", "config": "default", "split": "test", "rows": 2294}
        assert {k: pin["source"].get(k) for k in expected} == expected
        assert re.fullmatch(r"[0-9a-f]{64}", pin["source"]["rows_sha256"])
        assert pin["built_cases"] >= 1500
        repos = {c["origin"].split(" ")[1].split("/")[0] for c in before}
        assert len(repos) >= 10

    def test_corpora_are_mece_by_language(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("mece", REPO / "tools" / "corpora-mece.py")
        mece = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mece)
        out = mece.check(verbose=False)
        assert out["problems"] == [], out["problems"][:5]
        assert out["total"] >= 80  # the in-tree history corpus alone
        python = out["by_language"].get("Python", {})
        assert python.get("swebench", 0) >= 1500 or "swebench" not in python


class TestUnprovenSourcesStayOutOfTheDefectLane:
    def test_an_unproven_source_is_excluded_from_polyglot_and_says_why(self, monkeypatch, tmp_path):
        """Swift: the fix's own test passes on the parent too (10 of the first 10
        sampled), so its cases are fix commits, not proven defects. A source
        whose pin says `defect_lane: unproven` must not inflate the polyglot
        defect lane."""
        import json as _json
        monkeypatch.setattr(hist, "EXTERNAL_SOURCES", ("swebench", "swift_history"))
        monkeypatch.setattr(hist, "external_available", lambda s: True)
        monkeypatch.setattr(hist, "external_cases", lambda s: ([], []))
        pin_dir = tmp_path / "corpora"
        pin_dir.mkdir()
        monkeypatch.setattr(hist, "_PIN_DIR", pin_dir)
        (pin_dir / "swebench.json").write_text(_json.dumps({"defect_lane": "proven"}))
        (pin_dir / "swift_history.json").write_text(_json.dumps({"defect_lane": "unproven"}))
        assert hist.defect_lane_proven("swebench") and not hist.defect_lane_proven("swift_history")
        hist.polyglot_cases()  # must not raise, must not consult the unproven source

    def test_swift_proof_summary_stays_unproven_unless_full_sample_is_proven(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location("build_swift_corpus_test", REPO / "tools" / "build-swift-corpus.py")
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        mixed = {"c0": {"before": "fail", "after": "pass"},
                 **{f"c{i}": {"before": "pass", "after": "pass"} for i in range(1, 12)}}
        lane, sample = mod.proof_summary(mixed)
        assert lane == "unproven"
        assert sample["sampled"] == 12
        assert sample["fail_before_pass_after"] == 1
        assert sample["pass_on_parent_too"] == 11
        assert isinstance(sample["note"], str) and "unproven" in sample["note"]

        small = {f"c{i}": {"before": "fail", "after": "pass"} for i in range(9)}
        assert mod.proof_summary(small)[0] == "unproven"

        full = {f"c{i}": {"before": "fail", "after": "pass"} for i in range(10)}
        lane_full, sample_full = mod.proof_summary(full)
        assert lane_full == "proven"
        assert "10 of 10" in sample_full["note"]
