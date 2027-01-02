"""Schema and cadence-loader tests for tools/reliability-thresholds.json (G4)."""

from __future__ import annotations

import json
import math
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
THRESHOLDS = ROOT / "tools" / "reliability-thresholds.json"
CADENCE = ROOT / "tools" / "reliability-cadence.sh"


def _extract_loader() -> str:
    src = CADENCE.read_text(encoding="utf-8")
    start = src.index("# --- load thresholds from tools/reliability-thresholds.json")
    end = src.index("# --- endpoint: the CHAMPION route")
    return src[start:end]


class TestReliabilityThresholds:
    def test_schema_and_ranges_match_quality_loop(self):
        data = json.loads(THRESHOLDS.read_text(encoding="utf-8"))
        assert data["schema"] == "fl4write.reliability-thresholds/v1"
        for lane in ("full", "quick"):
            cfg = data["cadence"][lane]
            assert isinstance(cfg["runs"], int) and not isinstance(cfg["runs"], bool) and cfg["runs"] >= 2
            for key in ("min_determinism", "min_recall", "max_actionable_fp"):
                val = cfg[key]
                assert isinstance(val, (int, float)) and not isinstance(val, bool)
                assert math.isfinite(val) and 0.0 <= val <= 1.0
        assert data["cadence"]["full"]["runs"] == 5
        assert data["cadence"]["full"]["min_determinism"] == pytest.approx(0.93)
        assert data["cadence"]["quick"]["runs"] == 3
        assert data["cadence"]["quick"]["min_determinism"] == pytest.approx(0.80)
        assert data["sample_minimums"]["planted_diff_cases"] >= 10
        assert data["sample_minimums"]["determinism_cases"] >= 12
        assert data["sample_minimums"]["clean_holdout_cases"] >= 30
        assert data["staged_fp_bars"]["ratified"] is False
        assert data["staged_fp_bars"]["active_stage"] == "T0"
        assert data["fidelity_proposed_bars"]["ratified"] is False

    @pytest.mark.parametrize(
        "lane,expected_runs,expected_det",
        [("full", "5", "0.93"), ("quick", "3", "0.8")],
    )
    def test_cadence_loader_reads_lane_from_file(self, lane: str, expected_runs: str, expected_det: str):
        loader = _extract_loader()
        script = (
            f"set -euo pipefail\nREPO_HOME={str(ROOT)!r}\nLANE={lane!r}\n"
            + loader
            + '\nprintf "%s|%s|%s|%s\\n" "$RUNS" "$MIN_DET" "$MIN_RECALL" "$MAX_ACTIONABLE_FP"\n'
        )
        cp = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False)
        assert cp.returncode == 0, cp.stderr
        runs, det, recall, fp = cp.stdout.strip().split("|")
        assert runs == expected_runs
        assert float(det) == pytest.approx(float(expected_det))
        assert float(recall) == pytest.approx(1.0)
        assert float(fp) == pytest.approx(0.4)

    def test_cadence_loader_fails_closed_on_missing_or_malformed_file(self, tmp_path):
        loader = _extract_loader()
        missing = tmp_path / "absent.json"
        cp_missing = subprocess.run(
            ["bash", "-c", f"set -euo pipefail\nREPO_HOME={str(tmp_path)!r}\nFL4WRITE_THRESHOLDS_FILE={str(missing)!r}\nLANE=full\n" + loader],
            capture_output=True, text=True, check=False,
        )
        assert cp_missing.returncode != 0
        assert "PREFLIGHT FAILED" in cp_missing.stderr

        bad = tmp_path / "bad.json"
        bad.write_text('{"schema": "fl4write.reliability-thresholds/v1", "cadence": {"full": {"runs": 1}}}\n',
                       encoding="utf-8")
        cp_bad = subprocess.run(
            ["bash", "-c", f"set -euo pipefail\nREPO_HOME={str(tmp_path)!r}\nFL4WRITE_THRESHOLDS_FILE={str(bad)!r}\nLANE=full\n" + loader],
            capture_output=True, text=True, check=False,
        )
        assert cp_bad.returncode != 0
        assert "PREFLIGHT FAILED" in cp_bad.stderr

    def test_cadence_script_has_no_hardcoded_threshold_literals(self):
        src = CADENCE.read_text(encoding="utf-8")
        assert not re.search(r"--min-determinism\s+[0-9]", src)
        assert not re.search(r"--min-recall\s+[0-9]", src)
        assert not re.search(r"--max-actionable-fp\s+[0-9]", src)
