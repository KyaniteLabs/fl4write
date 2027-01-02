"""Tests for promotion/screen ruling (2026-11-23) Q3 & Q4 controls."""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

from fl4write import analyzer, exhaustive
from fl4write.config import ModelRoute, RepoConfig
from fl4write.model_proxy import ModelProxy, ProxyError, request
from fl4write.models import PullRequest
from fl4write.reliability_corpus import CLEAN_CASES, DEFECT_CASES
from fl4write.reliability_corpus_v2 import (
    EXTRA_CLEAN_CASES_V2,
    EXTRA_DEFECT_CASES_V2,
    FROZEN_CLEAN_CASES_V2,
    FROZEN_DEFECT_CASES_V2,
    HELD_OUT_WINDOW_CASES,
    frozen_v2_manifest,
)
from fl4write.reliability_gate import evaluate_promotion_gate, paired_recall_delta_ci95
from fl4write.systemone import calibrate_windows, max_aggregate_scores, wilson_ci, window_lines


def _raw_cfg() -> dict:
    return {
        "repo": "acme/widget",
        "forges": {
            "origin": {
                "role": "primary",
                "api_base": "https://api.github.com",
                "token_env": "TEST_FORGE_TOKEN",
            }
        },
        "model": {"endpoint": "http://127.0.0.1:46378/v1/chat/completions", "model": "Inkling-2-Mini"},
    }


class TestSystemOneWindowingAndModes:
    def test_window_lines_covers_all_content_with_overlap(self):
        lines = [f"line_{i:03d} = {i}\n" for i in range(60)]
        text = "".join(lines)
        wins = window_lines(text, max_chars=200, overlap_lines=3)
        assert len(wins) >= 4
        assert all(len(w) <= 200 for w in wins)
        assert "line_000" in wins[0] and "line_059" in wins[-1]
        # Overlap preserved between consecutive windows
        first_tail = wins[0].splitlines()[-1]
        assert first_tail in wins[1]

    def test_window_lines_handles_oversized_single_line(self):
        wins = window_lines("x" * 500, max_chars=128, overlap_lines=2)
        assert "".join(wins) == "x" * 500
        assert all(len(w) <= 128 for w in wins)

    def test_max_aggregate_and_wilson_ci(self):
        assert max_aggregate_scores([0.05, 0.22, 0.08], 0.15) == (True, pytest.approx(0.22))
        assert max_aggregate_scores([0.05, 0.14], 0.15) == (False, pytest.approx(0.14))
        assert max_aggregate_scores([0.05, None], 0.15) == (True, 1.0)
        lo, hi = wilson_ci(20, 20)
        assert 0.83 < lo < 0.85 and hi == pytest.approx(1.0)

    def test_calibrate_windows_reports_ci(self):
        cases = [
            {"id": "d1", "has_defect": True, "text": "x = 1\n" * 40 + "eval(user_input)\n"},
            {"id": "c1", "has_defect": False, "text": "x = 1\n" * 40},
        ]
        res = calibrate_windows(cases, lambda w: 0.9 if "eval(" in w else 0.05, window_chars=128)
        assert res["n_defects"] == 1 and res["n_cleans"] == 1
        assert res["thresholds"]["0.15"]["defect_recall"]["rate"] == 1.0
        assert res["thresholds"]["0.15"]["clean_skip"]["rate"] == 1.0
        assert len(res["thresholds"]["0.15"]["defect_recall"]["ci95"]) == 2

    def test_screen_modes_restricts_d1_to_pr_diffs_only(self, monkeypatch):
        cfg = RepoConfig.model_validate({
            **_raw_cfg(),
            "screen_model": {
                "endpoint": "http://127.0.0.1:46406/v1/systemone",
                "model": "d1-2b",
                "protocol": "systemone",
                "screen_modes": ["pr"],
                "screen_window_chars": 256,
                "screen_threshold": 0.15,
            },
        })
        pr = PullRequest(forge="github", number=5, repo="acme/widget", head_sha="a" * 40)
        seen: list[tuple[str, str]] = []

        def fake_call(route, prompt, mode="pr", system=None):
            seen.append((route.model, mode))
            if route.protocol == "systemone":
                return json.dumps({"flag": "eval(" in prompt})
            return json.dumps({"findings": []})

        monkeypatch.setattr(analyzer, "_call_model", fake_call)

        # Clean PR diff across multiple windows -> skipped by d1-2b without calling Inkling
        clean_diff = "diff --git a/a.py b/a.py\n+++ b/a.py\n@@ -0,0 +1,20 @@\n" + "+x = 1\n" * 40
        doc = analyzer.analyze(pr, {"a.py"}, clean_diff, cfg, mode="pr", vote_n=1)
        assert doc.digest["_screen_skipped"] == 1
        assert all(m == "d1-2b" for m, _ in seen) and len(seen) >= 2

        # Flagged window short-circuits to primary model
        seen.clear()
        buggy_diff = "diff --git a/a.py b/a.py\n+++ b/a.py\n@@ -0,0 +1,25 @@\n" + "+x = 1\n" * 40 + "+eval(u)\n"
        analyzer.analyze(pr, {"a.py"}, buggy_diff, cfg, mode="pr", vote_n=1)
        assert seen[-1][0] == "Inkling-2-Mini"

        # Whole-file mode bypasses d1-2b because screen_modes == ["pr"]
        seen.clear()
        analyzer.analyze(pr, {"a.py"}, "x = 1\n", cfg, mode="file", vote_n=1)
        assert seen == [("Inkling-2-Mini", "file")]

    def test_invalid_screen_modes_rejected(self):
        with pytest.raises(ValidationError):
            ModelRoute(endpoint="http://127.0.0.1:46406/v1/systemone", model="d1-2b", screen_modes=[])
        with pytest.raises(ValidationError):
            ModelRoute(endpoint="http://127.0.0.1:46406/v1/systemone", model="d1-2b", screen_modes=["pr", "pr"])


class TestJsonModeAndMalformedRetry:
    def test_json_mode_pinned_by_model_proxy(self, monkeypatch):
        route = ModelRoute(
            endpoint="http://127.0.0.1:46378/v1/chat/completions",
            model="Inkling-2-Mini",
            json_mode=True,
        )
        payload = analyzer._model_payload(route, "audit")
        assert payload["response_format"] == {"type": "json_object"}
        with ModelProxy(route, max_calls=2, max_output_tokens=8000) as proxy:
            monkeypatch.setattr(
                proxy,
                "_forward",
                lambda p, e, k: {"choices": [{"message": {"content": '{"findings": []}'}, "finish_reason": "stop"}]},
            )
            assert request(str(proxy.socket_path), route.endpoint, payload)["choices"]
            drifted = {k: v for k, v in payload.items() if k != "response_format"}
            with pytest.raises(ProxyError):
                request(str(proxy.socket_path), route.endpoint, drifted)

    def test_analyzer_one_capped_retry_on_malformed_json(self, monkeypatch):
        cfg = RepoConfig.model_validate({
            **_raw_cfg(),
            "model": {
                "endpoint": "http://127.0.0.1:46378/v1/chat/completions",
                "model": "Inkling-2-Mini",
                "malformed_retries": 1,
            },
        })
        pr = PullRequest(forge="github", number=2, repo="acme/widget", head_sha="b" * 40)
        replies = iter(["{broken json", '{"findings": []}'])
        calls: list[str] = []

        def fake_call(route, prompt, mode="pr", system=None):
            calls.append(route.model)
            return next(replies)

        monkeypatch.setattr(analyzer, "_call_model", fake_call)
        doc = analyzer.analyze(pr, {"a.py"}, "diff --git a/a.py b/a.py\n+++ b/a.py\n@@ -0,0 +1,1 @@\n+x = 1\n", cfg, mode="pr", vote_n=1)
        assert doc.findings == []
        assert calls == ["Inkling-2-Mini", "Inkling-2-Mini"]

        # Two consecutive malformed replies exhaust the 1-retry cap and fail closed
        calls.clear()
        monkeypatch.setattr(analyzer, "_call_model", lambda *a, **kw: (calls.append("hit"), "{broken")[1])
        with pytest.raises(analyzer.ModelUnavailable):
            analyzer.analyze(pr, {"a.py"}, "diff --git a/a.py b/a.py\n+++ b/a.py\n@@ -0,0 +1,1 @@\n+x = 1\n", cfg, mode="pr", vote_n=1)
        assert len(calls) == 2

    @pytest.mark.parametrize("concurrency", [1, 2])
    def test_exhaustive_recon_charges_one_capped_retry_on_malformed_json(self, tmp_path, concurrency):
        tree = tmp_path / "tree"
        tree.mkdir()
        (tree / "a.py").write_text("x = 1\n")
        ledger = tmp_path / "ledger.json"
        ledger.write_text('{"ledger": []}')
        route = ModelRoute(
            endpoint="http://127.0.0.1:46378/v1/chat/completions",
            model="Inkling-2-Mini",
            max_tokens=100,
            malformed_retries=1,
        )
        req_path = tmp_path / "req.json"
        req_path.write_text(json.dumps({
            "tree": str(tree),
            "ledger": str(ledger),
            "result": str(tmp_path / "res.json"),
            "checkpoint": str(tmp_path / "ckpt.json"),
            "binding": {"round": 1, "head": "a" * 40},
            "route": route.model_dump(),
            "chunk_chars": 1000,
            "max_calls": 4,
            "max_tokens": 400,
            "concurrency": concurrency,
        }))
        replies = iter(["not-json{{{", '{"findings": []}'])
        assert exhaustive._worker(req_path, lambda *_: next(replies)) == 0
        result = json.loads((tmp_path / "res.json").read_bytes())
        assert result["calls"] == 2  # initial attempt + 1 charged retry


class TestFrozenCorpusV2AndPromotionGate:
    def test_frozen_v2_corpus_has_50_distinct_defects_and_disjoint_held_out(self):
        assert len(FROZEN_DEFECT_CASES_V2) == 50
        assert len(FROZEN_CLEAN_CASES_V2) == 31
        assert len(HELD_OUT_WINDOW_CASES) == 24

        all_ids = [c["id"] for c in FROZEN_DEFECT_CASES_V2 + FROZEN_CLEAN_CASES_V2]
        assert len(all_ids) == len(set(all_ids))

        classes = [c["defect_class"] for c in FROZEN_DEFECT_CASES_V2]
        assert len(classes) == len(set(classes)) == 50

        v1_ids = {c["id"] for c in DEFECT_CASES + CLEAN_CASES}
        ho_ids = {c["id"] for c in HELD_OUT_WINDOW_CASES}
        assert v1_ids.isdisjoint(ho_ids)
        assert sum(1 for c in HELD_OUT_WINDOW_CASES if c["has_defect"]) == 12
        assert sum(1 for c in HELD_OUT_WINDOW_CASES if not c["has_defect"]) == 12

        m1, m2 = frozen_v2_manifest(), frozen_v2_manifest()
        assert m1["corpus_sha256"] == m2["corpus_sha256"] and len(m1["corpus_sha256"]) == 64

        src = (Path(__file__).resolve().parents[1] / "fl4write" / "reliability_corpus_v2.py").read_text(encoding="utf-8")
        assert not re.search(r"20\d{2}-\d{2}-\d{2}", src)
        assert len(EXTRA_DEFECT_CASES_V2) == 30

    def test_extra_clean_cases_v2_pass_their_own_tests(self, tmp_path):
        import concurrent.futures
        import os

        def _run_case(case: dict) -> str | None:
            d = tmp_path / case["id"]
            d.mkdir()
            for name, code in case["files"].items():
                (d / name).write_text(code, encoding="utf-8")
            run = subprocess.run(
                [sys.executable, "-m", "pytest", "-q", "-o", "addopts=",
                 "-p", "no:cov", "-p", "no:xdist", "-p", "no:hypothesis", "-p", "no:cacheprovider"],
                cwd=d, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60,
            )
            return f"{case['id']}: {run.stdout[-300:]}" if run.returncode != 0 else None

        with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, os.cpu_count() or 1)) as pool:
            failures = [err for err in pool.map(_run_case, EXTRA_CLEAN_CASES_V2) if err]
        assert not failures, "\n".join(failures)

    def test_promotion_gate_enforces_all_four_cs_criteria(self):
        hits = {f"d{i}": True for i in range(50)}
        incumbent = {
            "defect_hits": hits,
            "grounded_tp": 48,
            "grounded_fp": 2,
            "total_calls": 200,
            "malformed_after_retry": 0,
            "grounding_failures": 0,
        }
        good_cand = dict(incumbent, malformed_after_retry=1, grounding_failures=2)
        res = evaluate_promotion_gate(good_cand, incumbent)
        assert res["promoted"] is True

        # 1) Recall drops > 5pp
        bad_recall = dict(good_cand, defect_hits={**hits, "d0": False, "d1": False, "d2": False})
        assert evaluate_promotion_gate(bad_recall, incumbent)["checks"]["recall_within_5pp_ci95"]["passed"] is False

        # 2) Grounded precision below incumbent
        bad_prec = dict(good_cand, grounded_fp=5)
        assert evaluate_promotion_gate(bad_prec, incumbent)["checks"]["grounded_precision_ge_incumbent"]["passed"] is False

        # 3) Malformed rate > 0.5%
        bad_mal = dict(good_cand, malformed_after_retry=2)
        assert evaluate_promotion_gate(bad_mal, incumbent)["checks"]["malformed_after_retry_le_0_5pct"]["passed"] is False

        # 4) Grounding failure rate > 1%
        bad_gnd = dict(good_cand, grounding_failures=3)
        assert evaluate_promotion_gate(bad_gnd, incumbent)["checks"]["grounding_failure_le_1pct"]["passed"] is False

        delta, lo, hi = paired_recall_delta_ci95(hits, hits)
        assert delta == 0.0 and lo < 0.0 < hi
