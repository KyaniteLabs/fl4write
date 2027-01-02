"""Stage 1 self-dogfood proof and frozen v3 comorbidity corpus checks."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from fl4write import comorbidity, static_checks
from fl4write.reliability_corpus_v3 import CLEAN_CASES_V3, CORPUS_V3_SCHEMA, DEFECT_CASES_V3

LAW = ("OutOfBoundsWrite", "TelemetryCustodyError")

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_corpus_v3_has_100_pct_recall_and_zero_false_positives() -> None:
    assert CORPUS_V3_SCHEMA == "fl4write.reliability-corpus/v3"
    assert len(DEFECT_CASES_V3) == 9
    assert len(CLEAN_CASES_V3) == 9
    assert {c["pattern_id"] for c in DEFECT_CASES_V3} == {f"MP{i}" for i in range(1, 10)}

    for case in DEFECT_CASES_V3:
        found = [
            f
            for rel, content in case["files"].items()
            # this repository's law (fl4write.fl4write.yaml): the v3 corpus is about it
            for f in static_checks.scan_text(content, rel, guard_exceptions=LAW)
        ]
        assert any(f.pattern_id == case["pattern_id"] for f in found), (
            f"missed {case['id']} ({case['pattern_id']}): {found}"
        )

    for case in CLEAN_CASES_V3:
        found = [
            f
            for rel, content in case["files"].items()
            # this repository's law (fl4write.fl4write.yaml): the v3 corpus is about it
            for f in static_checks.scan_text(content, rel, guard_exceptions=LAW)
        ]
        assert found == [], f"false positive on {case['id']}: {found}"


def test_fl4write_runtime_has_zero_critical_or_major_comorbidity_findings() -> None:
    scorecard = comorbidity.run_comorbidity_audit(REPO_ROOT / "fl4write")
    assert scorecard["by_severity"]["Critical"] == 0, scorecard["findings"]
    assert scorecard["by_severity"]["Major"] == 0, scorecard["findings"]
    assert scorecard["rounds"] >= 1


def test_comorbidity_cli_json_exits_zero_on_fl4write_runtime() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "fl4write.comorbidity", str(REPO_ROOT / "fl4write"), "--json", "--fail-on", "high"],
        cwd=REPO_ROOT,
        # the law is the operator's (CI sets the same variable); the audited tree cannot relax it
        env={**os.environ, "FL4WRITE_GUARD_EXCEPTIONS": "OutOfBoundsWrite,TelemetryCustodyError",
             "FL4WRITE_GUARD_BASES": "RuntimeError"},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    data = json.loads(proc.stdout)
    assert data["total_findings"] == 0
    assert set(data["by_pattern"]) == {f"MP{i}" for i in range(1, 10)}
