"""UltraQA regression tests for Wave 6 (reliability harness, corpus, shell scripts, CI parity)."""

from __future__ import annotations

import json
import math
import subprocess
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest
import yaml

from fl4write import config, reliability, reliability_corpus as corpus

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestReliabilityCorpusAndManifest:
    def test_precedence_bug_reclassified_clean_and_replacement_defect_is_buggy(self):
        defect_ids = {c["id"] for c in corpus.DEFECT_CASES}
        clean_ids = {c["id"] for c in corpus.CLEAN_CASES}
        assert "precedence-bug" not in defect_ids
        assert "precedence-bug" in clean_ids
        assert "bitwise-boolean-mask" in defect_ids

        clean_ns: dict = {}
        exec(corpus.case_by_id("precedence-bug")["files"]["ready_check.py"], clean_ns)
        assert clean_ns["is_loaded"](2) is True
        assert clean_ns["is_loaded"](1) is False

        bug_ns: dict = {}
        exec(corpus.case_by_id("bitwise-boolean-mask")["files"]["ready_check.py"], bug_ns)
        assert bug_ns["is_loaded"](2) is False
        assert bug_ns["is_loaded"](1) is True

    def test_corpus_manifest_tracks_schema_and_hashes(self):
        manifest = corpus.manifest()
        assert manifest["schema_version"] == corpus.CORPUS_SCHEMA
        assert manifest["label_corrections"][0]["id"] == "precedence-bug"
        assert len(manifest["defect_cases"]) == len(corpus.DEFECT_CASES)
        assert len(manifest["clean_cases"]) == len(corpus.CLEAN_CASES)
        for row in manifest["defect_cases"]:
            assert row["files_sha256"]


class TestReliabilityHarnessHardening:
    def test_response_cache_key_includes_thinking_and_delimiters(self):
        r1 = config.ModelRoute(
            endpoint="http://127.0.0.1:46399/v1", model="m", thinking="enabled"
        )
        r2 = config.ModelRoute(
            endpoint="http://127.0.0.1:46399/v1", model="m", thinking="disabled"
        )
        assert reliability.ResponseCache.key(r1, "sys", "p") != reliability.ResponseCache.key(r2, "sys", "p")

        r3 = config.ModelRoute(endpoint="http://a|b", model="c")
        r4 = config.ModelRoute(endpoint="http://a", model="b|c")
        assert reliability.ResponseCache.key(r3, "sys", "p") != reliability.ResponseCache.key(r4, "sys", "p")

    def test_confidence_calibration_filters_nan_bool_and_out_of_range(self):
        records = [
            {
                "kind": "defect",
                "findings": [
                    {"confidence": float("nan")},
                    {"confidence": float("inf")},
                    {"confidence": True},
                    {"confidence": -0.5},
                    {"confidence": 1.5},
                    {"confidence": 0.9},
                ],
            }
        ]
        cal = reliability.confidence_calibration(records)
        assert cal["n_findings"] == 6
        assert cal["n_with_confidence"] == 1
        assert math.isfinite(cal["ece"])

    def test_build_config_validates_overrides(self, tmp_path):
        cfg = tmp_path / "c.yaml"
        cfg.write_text(
            yaml.safe_dump({
                "repo": "KyaniteLabs/fl4write",
                "forges": {
                    "gh": {"role": "primary", "api_base": "https://api.github.com", "token_env": "GH_TOKEN"}
                },
                "model": {"endpoint": "http://127.0.0.1:46399/v1", "model": "qwen27"},
            }),
            encoding="utf-8",
        )
        with pytest.raises(Exception):
            reliability.build_config(cfg, {"temperature": 9.0})
        with pytest.raises(Exception):
            reliability.build_config(cfg, {"endpoint": "file:///etc/passwd"})

    def test_cli_rejects_nan_and_out_of_range_gates(self, tmp_path):
        cfg = tmp_path / "c.yaml"
        cfg.write_text("{}", encoding="utf-8")
        for bad in ("nan", "inf", "-0.1", "1.5"):
            with pytest.raises(SystemExit) as exc:
                reliability.main(["--config", str(cfg), "--min-determinism", bad])
            assert exc.value.code == 2

    def test_transport_collector_records_http_error_status_and_is_thread_safe(self, monkeypatch):
        def fake_urlopen(req, *a, **kw):
            if "fail" in str(req):
                raise urllib.error.HTTPError(str(req), 429, "rate limit", hdrs=None, fp=None)

            class _Resp:
                status = 200
                headers = {"Date": "Mon, 01 Jan 2026 00:00:00 GMT"}

            return _Resp()

        monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
        collector = reliability.TransportCollector()
        with collector:
            def worker(idx: int):
                url = "https://example.test/fail" if idx % 2 else "https://example.test/ok"
                try:
                    urllib.request.urlopen(url)
                except urllib.error.HTTPError:
                    pass

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(10)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

        assert len(collector.records) == 10
        assert len({r["call_seq"] for r in collector.records}) == 10
        failed = [r for r in collector.records if not r["success"]]
        assert len(failed) == 5
        assert all(r["http_status"] == 429 for r in failed)

    def test_check_identity_binding_fails_closed_on_empty_or_changed_fields(self):
        assert not reliability.check_identity_binding({}, {})["ok"]
        assert not reliability.check_identity_binding(
            {"runtime": {"boot_id": "", "pid": 1}},
            {"runtime": {"boot_id": "", "pid": 1}},
        )["ok"]
        assert not reliability.check_identity_binding(
            {"runtime": {"boot_id": "b1", "pid": True}},
            {"runtime": {"boot_id": "b1", "pid": True}},
        )["ok"]
        base = {
            "runtime": {
                "boot_id": "b1",
                "pid": 123,
                "start_ticks": 1000,
                "executable_sha256": "aaa",
                "argv_sha256": "bbb",
                "environment_sha256": "ccc",
            },
            "manifest_sha256": "ddd",
        }
        assert reliability.check_identity_binding(base, base)["ok"]
        mutated = json.loads(json.dumps(base))
        mutated["runtime"]["start_ticks"] = 2000
        assert not reliability.check_identity_binding(base, mutated)["ok"]
        mutated2 = json.loads(json.dumps(base))
        mutated2["manifest_sha256"] = "eee"
        assert not reliability.check_identity_binding(base, mutated2)["ok"]

    def test_gather_remote_serving_state_rejects_option_injection_and_no_host_key_bypass(self, monkeypatch):
        res = reliability.gather_remote_serving_state("-oProxyCommand=evil")
        assert res["unavailable"] is True

        captured = {}

        def fake_run(cmd, **kw):
            captured["cmd"] = cmd
            return subprocess.CompletedProcess(cmd, 1, "", "refused")

        monkeypatch.setattr(subprocess, "run", fake_run)
        reliability.gather_remote_serving_state("nucbox")
        assert "StrictHostKeyChecking=no" not in " ".join(captured["cmd"])
        assert "BatchMode=yes" in captured["cmd"]
        assert "--" in captured["cmd"]

    def test_build_receipt_row_honest_outcome_on_identity_or_measurement_failure(self, tmp_path):
        good_state = {"runtime": {"boot_id": "b1", "pid": 42}, "manifest_sha256": "m1"}
        bad_state = {"unavailable": True, "reason": "down"}
        report_err = {
            "route": {"endpoint": "http://127.0.0.1:46377/v1", "model": "qwen27", "temperature": 0.0},
            "determinism": {"total_runs": 2, "errors": 1},
            "records": {"determinism": [{"error": "boom", "flag": "error"}]},
        }
        row_id_fail, _ = reliability.build_receipt_row(
            report_err, str(tmp_path / "r.json"), bad_state, good_state, [], out_dir=str(tmp_path / "o1")
        )
        assert row_id_fail["outcome"] == "identity_binding_failed"

        row_meas_err, _ = reliability.build_receipt_row(
            report_err, str(tmp_path / "r.json"), good_state, good_state, [], out_dir=str(tmp_path / "o2")
        )
        assert row_meas_err["outcome"] == "measurement_errors"


class TestShellScriptsAndCIParity:
    def test_run_cycle_loads_forgejo_api_base_and_uses_strict_cycle_anchor(self):
        script = (REPO_ROOT / "run-cycle.sh").read_text(encoding="utf-8")
        assert "CODESITTER_DEEPSEEK_KEY CODESITTER_FORGEJO_TOKEN FL4WRITE_FORGEJO_API_BASE" in script
        assert 'grep -q "^fl4write cycle:"' in script

    def test_reliability_cadence_rejects_unknown_flag_and_missing_arg(self):
        script = REPO_ROOT / "tools" / "reliability-cadence.sh"
        for args in (["--bogus"], ["--dry-run"], ["--serving-host"]):
            proc = subprocess.run(
                ["bash", str(script), *args],
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert proc.returncode == 2, (args, proc.returncode, proc.stderr)

    def test_forgejo_and_github_ci_workflows_match_pinned_ref_and_layers(self):
        # The two workflows are deliberately NOT identical any more (Forgejo is
        # authoritative; GitHub only gates external PRs + weekly compat). Pin
        # the invariants that must stay shared instead of byte equality.
        fg = yaml.safe_load((REPO_ROOT / ".forgejo" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
        gh = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))

        def _runs(job):
            return "\n".join(str(s.get("run", "")) + str(s.get("with", "")) for s in job["steps"])

        for wf in (fg, gh):
            gate = wf["jobs"]["test"]
            text = _runs(gate)
            assert "./tools/ci-fast.sh" in text
            assert "acc41fc663d5b1ef623a406fddff912823b29f93" in text
            assert "readme_exec.py" in text
            assert "self_description_check.py" in text
            assert gate["container"]["image"] == fg["jobs"]["test"]["container"]["image"]
            # The blocking gate must never be advisory.
            assert not any(s.get("continue-on-error") and "ci-fast" in str(s.get("run", ""))
                           for s in gate["steps"])
        # Advisory signals live off the PR critical path on Forgejo.
        adv = _runs(fg["jobs"]["advisory"])
        assert "structure_signals.py" in adv and "mypy" in adv
        assert fg["jobs"]["advisory"]["if"].strip("${} ") == "github.event_name != 'pull_request'"
        # Non-duplicative: GitHub never re-runs mirror pushes to main.
        gh_on = gh.get("on", gh.get(True))
        assert "push" not in gh_on and "pull_request" in gh_on

    def test_ci_fast_gate_scripts_are_executable(self):
        # The workflows invoke ./tools/ci-fast.sh directly; a missing +x bit
        # fails CI with "Permission denied" before any test runs.
        import os as _os
        for rel in ("tools/ci-fast.sh", "tools/verify-doc-truth.py"):
            assert _os.access(REPO_ROOT / rel, _os.X_OK), rel
        proc = subprocess.run(["git", "ls-files", "-s", "tools/ci-fast.sh"], capture_output=True,
                              text=True, cwd=REPO_ROOT, timeout=10)
        if proc.stdout.strip():
            assert proc.stdout.startswith("100755"), proc.stdout

    def test_make_gauntlet_pr_rejects_invalid_repo_slugs(self):
        script = REPO_ROOT / "make-gauntlet-pr.sh"
        for bad in ("../evil", "-opt/repo", "KyaniteLabs/.."):
            proc = subprocess.run(
                ["bash", str(script), bad],
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert proc.returncode == 2, (bad, proc.returncode, proc.stderr)
