"""Unit tests for CI coverage ratchet, replay ratchet, diff-mutmut, and fuzz workflow."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


cov_r = _load("ci_coverage_ratchet", "tools/ci-coverage-ratchet.py")
rep_r = _load("ci_replay_ratchet", "tools/ci-replay-ratchet.py")
diff_m = _load("ci_diff_mutmut", "tools/ci-diff-mutmut.py")


def _sample_cov(overall: float = 82.0, sec: float = 90.0) -> dict:
    return {
        "totals": {"percent_covered": overall},
        "files": {
            m: {"summary": {"percent_covered": sec}, "executed_lines": [1, 2, 3, 4, 5], "missing_lines": [6]}
            for m in cov_r.PROTECTED_SECURITY_MODULES
        },
    }


def test_coverage_ratchet_bidirectional_and_write(tmp_path: Path) -> None:
    measured_p = tmp_path / "cov.json"
    base_p = tmp_path / "base.json"
    measured_p.write_text(json.dumps(_sample_cov(82.0, 90.0)), encoding="utf-8")
    assert cov_r.main(["--measured", str(measured_p), "--baseline", str(base_p), "--write"]) == 0
    assert cov_r.main(["--measured", str(measured_p), "--baseline", str(base_p)]) == 0

    measured_p.write_text(json.dumps(_sample_cov(81.5, 90.0)), encoding="utf-8")
    assert cov_r.main(["--measured", str(measured_p), "--baseline", str(base_p)]) == 1

    measured_p.write_text(json.dumps(_sample_cov(82.0, 89.0)), encoding="utf-8")
    assert cov_r.main(["--measured", str(measured_p), "--baseline", str(base_p)]) == 1

    measured_p.write_text(json.dumps(_sample_cov(83.0, 90.0)), encoding="utf-8")
    assert cov_r.main(["--measured", str(measured_p), "--baseline", str(base_p)]) == 1


def test_coverage_ratchet_diff_coverage_gate() -> None:
    cov_data = _sample_cov(82.0, 90.0)
    cov_data["files"]["fl4write/writeguard.py"]["executed_lines"] = [1]
    cov_data["files"]["fl4write/writeguard.py"]["missing_lines"] = [2, 3, 4, 5, 6]
    diff = (
        "diff --git a/fl4write/writeguard.py b/fl4write/writeguard.py\n"
        "+++ b/fl4write/writeguard.py\n"
        "@@ -0,0 +1,6 @@\n"
    )
    problems = cov_r.check_diff_coverage(cov_data, diff)
    assert any("security diff coverage" in p for p in problems)


def test_replay_ratchet_real_fixture_and_bidirectional_checks() -> None:
    fixture = json.loads((ROOT / "tests/fixtures/reliability_replay_v3.json").read_text(encoding="utf-8"))
    measured = rep_r.measure_replay(fixture)
    assert measured["static_defect_recall"] == 1.0
    assert measured["static_clean_fp"] == 0
    assert measured["replay_recall_actionable"] == 1.0
    assert rep_r.compare_replay(measured, dict(measured)) == []
    assert rep_r.compare_replay({**measured, "replay_clean_crit_major_findings": measured["replay_clean_crit_major_findings"] + 1}, measured)
    assert rep_r.compare_replay({**measured, "replay_clean_crit_major_findings": measured["replay_clean_crit_major_findings"] - 1}, measured)


def test_replay_ratchet_pins_the_clean_lane_case_rate(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """The clean-lane case rate is pinned numerator AND denominator, so it
    cannot move in either direction without a baseline edit. A pinned rate is
    not a met target: the absolute bar is reported on its own line and the
    ratchet stays green while non-regression holds."""
    fixture_path = ROOT / "tests/fixtures/reliability_replay_v3.json"
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    measured = rep_r.measure_replay(fixture)
    # real replay evidence: three of the nine clean cases draw an actionable defect claim (4 findings),
    # none a Critical. The third is the AST proof abstaining where the regex ceiling demoted a false
    # claim (pager.py:5 quotes range(1, 10); the file has range(1, max_pages + 1)) — see QUALITY-LOOP §4.2.
    assert measured["replay_clean_actionable_fp_cases"] == 3
    assert measured["replay_clean_crit_major_findings"] == 4
    assert measured["replay_clean_critical_findings"] == 0
    assert measured["replay_clean_cases"] == 9
    for key in ("replay_clean_actionable_fp_cases", "replay_clean_critical_findings", "replay_clean_cases"):
        assert rep_r.compare_replay({**measured, key: measured[key] + 1}, measured), key
        assert rep_r.compare_replay({**measured, key: measured[key] - 1}, measured), key
    baseline = json.loads((ROOT / "tools/ci-replay-baseline.json").read_text(encoding="utf-8"))
    assert rep_r.compare_replay(measured, baseline) == []

    line = rep_r.absolute_target(measured)
    assert "3/9 = 0.333 against <= 0.40: met" in line and "NOT MET" not in line
    # the bar is reported, not gated: a rate above it still prints, and the ratchet pins the rate
    over_bar = {**measured, "replay_clean_actionable_fp_cases": 5}
    assert "5/9 = 0.556 against <= 0.40: NOT MET" in rep_r.absolute_target(over_bar)
    # an empty denominator is no measurement: it must never read as 0.000 "met"
    empty = rep_r.absolute_target({**measured, "replay_clean_actionable_fp_cases": 0, "replay_clean_cases": 0})
    assert "0/0: UNKNOWN" in empty and "0.000" not in empty and "met" not in empty
    # a smaller clean denominator is not a reduction: the failure must not invite lowering it
    shrunk = rep_r.compare_replay({**measured, "replay_clean_cases": 8}, measured)
    assert shrunk == ["replay_clean_cases: 8 < baseline 9 — the clean denominator shrank; "
                      "that is not a reduction. Restore the cases, or edit the baseline with the reason"]
    assert rep_r.compare_replay({**measured, "replay_clean_actionable_fp_cases": 1}, measured) == [
        "replay_clean_actionable_fp_cases: 1 < baseline 3 — lower baseline in this PR"]

    base_copy = tmp_path / "baseline.json"
    base_copy.write_text(json.dumps(baseline), encoding="utf-8")
    argv = ["--fixture", str(fixture_path), "--baseline", str(base_copy)]
    assert rep_r.main(argv) == 0
    out = capsys.readouterr().out
    assert "3/9 = 0.333 against <= 0.40: met" in out and "replay ratchet ok" in out
    base_copy.write_text(json.dumps({**baseline, "replay_clean_actionable_fp_cases": 4}), encoding="utf-8")
    assert rep_r.main(argv) == 1
    assert "replay_clean_actionable_fp_cases: 3 < baseline 4" in capsys.readouterr().err


def test_diff_mutmut_detects_protected_targets(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(diff_m, "_git_changed_files", lambda _base: ["README.md", "docs/notes.md"])
    assert diff_m.main(["--base", "origin/main", "--check-only"]) == 0
    assert "changed=0" in capsys.readouterr().out

    monkeypatch.setattr(diff_m, "_git_changed_files", lambda _base: ["fl4write/http_client.py"])
    assert diff_m.main(["--base", "origin/main", "--dry-run"]) == 0
    assert "targets=fl4write/http_client.py" in capsys.readouterr().out


def test_fuzz_workflow_has_failure_notifier_and_safe_continue_on_error() -> None:
    wf = yaml.safe_load((ROOT / ".forgejo/workflows/fuzz.yml").read_text(encoding="utf-8"))
    assert wf["permissions"]["issues"] == "write"
    steps = [s for j in wf["jobs"].values() for s in j["steps"]]
    for s in steps:
        if s.get("continue-on-error"):
            assert "actions/cache/" in str(s.get("uses", ""))
    runs = "\n".join(str(s.get("run", "")) for s in steps)
    assert "ci-failure-issue.py fail" in runs
    assert "ci-failure-issue.py resolve" in runs
