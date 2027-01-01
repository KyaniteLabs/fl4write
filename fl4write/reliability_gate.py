"""Paired model promotion gate (ruling 2026-11-23).

Evaluates a candidate model against the incumbent on paired runs over the
SAME defect cases and enforces all four promotion criteria:
  1. Paired recall delta 95% CI lower bound >= -0.05 (not worse by > 5 points)
  2. Candidate grounded precision >= incumbent grounded precision
  3. Malformed output rate after one capped retry <= 0.005 (0.5%)
  4. Grounding failure rate <= 0.01 (1.0%)

Coverage is checked, not assumed: candidate and incumbent must carry hits
for exactly the same case ids (a 49-vs-50 comparison is refused, not
silently intersected), and ``expected_cases`` pins the denominator to the
frozen corpus size when the caller knows it.
"""
from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
from typing import Any

TEMP_SWEEP: tuple[float, ...] = (0.3, 0.7, 1.0)
MAX_RECALL_DROP = 0.05
MAX_MALFORMED_RATE = 0.005
MAX_GROUNDING_FAILURE_RATE = 0.01
Z_95 = 1.959963984540054


def _require_same_cases(
    candidate_hits: dict[str, bool],
    incumbent_hits: dict[str, bool],
    expected_cases: int | None,
) -> list[str]:
    """The paired comparison is over identical, complete case sets or it is
    not made: lists the differing ids in the error."""
    cand_keys, inc_keys = set(candidate_hits), set(incumbent_hits)
    if cand_keys != inc_keys:
        raise ValueError(
            "paired recall requires identical case coverage: "
            f"candidate-only={sorted(cand_keys - inc_keys)} "
            f"incumbent-only={sorted(inc_keys - cand_keys)}")
    if expected_cases is not None and len(cand_keys) != expected_cases:
        raise ValueError(
            f"paired recall requires all {expected_cases} frozen cases, got {len(cand_keys)}")
    keys = sorted(cand_keys)
    if not keys:
        raise ValueError("paired recall requires at least one defect case")
    return keys


def paired_recall_delta_ci95(
    candidate_hits: dict[str, bool],
    incumbent_hits: dict[str, bool],
    expected_cases: int | None = None,
) -> tuple[float, float, float]:
    """Return (delta, ci95_low, ci95_high) for candidate - incumbent paired recall.

    Uses the standard paired binomial variance with continuity/Agresti-Min
    stabilization so discordant pairs (b, c) remain well-behaved at small counts.
    ``defect_hits`` booleans are catches at the planted-defect bar, never
    "any actionable finding".
    """
    keys = _require_same_cases(candidate_hits, incumbent_hits, expected_cases)
    n = len(keys)
    b = sum(1 for k in keys if candidate_hits[k] and not incumbent_hits[k])
    c = sum(1 for k in keys if not candidate_hits[k] and incumbent_hits[k])
    delta = (b - c) / n
    # Agresti-Min (+0.5 per discordant cell) avoids degenerate 0-width CI when b=c=0.
    n_adj = n + 2.0
    b_adj, c_adj = b + 0.5, c + 0.5
    p_diff = (b_adj - c_adj) / n_adj
    var = ((b_adj + c_adj) / n_adj - p_diff * p_diff) / n_adj
    se = math.sqrt(max(0.0, var))
    return delta, max(-1.0, p_diff - Z_95 * se), min(1.0, p_diff + Z_95 * se)


def evaluate_promotion_gate(
    candidate: dict[str, Any],
    incumbent: dict[str, Any],
    expected_cases: int | None = None,
) -> dict[str, Any]:
    """Evaluate all four CS Q4 promotion criteria on paired candidate vs incumbent runs.

    Expected keys per summary dict:
      - ``defect_hits``: dict[case_id, bool] (True = caught at the
        planted-defect bar; same ids for both sides or ValueError)
      - ``grounded_tp``: int, ``grounded_fp``: int
      - ``total_calls``: int
      - ``malformed_after_retry``: int
      - ``grounding_failures``: int
    """
    cand_hits: dict[str, bool] = candidate["defect_hits"]
    inc_hits: dict[str, bool] = incumbent["defect_hits"]
    delta, ci_lo, ci_hi = paired_recall_delta_ci95(cand_hits, inc_hits, expected_cases)

    cand_denom = int(candidate["grounded_tp"]) + int(candidate["grounded_fp"])
    inc_denom = int(incumbent["grounded_tp"]) + int(incumbent["grounded_fp"])
    cand_prec = (int(candidate["grounded_tp"]) / cand_denom) if cand_denom > 0 else 0.0
    inc_prec = (int(incumbent["grounded_tp"]) / inc_denom) if inc_denom > 0 else 0.0

    raw_calls = int(candidate["total_calls"])
    malformed = int(candidate["malformed_after_retry"])
    grounding = int(candidate["grounding_failures"])
    if raw_calls <= 0 or malformed < 0 or grounding < 0:
        malformed_rate = 1.0
        grounding_fail_rate = 1.0
    else:
        malformed_rate = malformed / raw_calls
        grounding_fail_rate = grounding / raw_calls
    if not all(
        math.isfinite(val)
        for val in (delta, ci_lo, ci_hi, cand_prec, inc_prec, malformed_rate, grounding_fail_rate)
    ):
        raise ValueError("promotion gate inputs produced non-finite metric")

    checks: dict[str, dict[str, Any]] = {
        "recall_within_5pp_ci95": {
            "passed": ci_lo >= -MAX_RECALL_DROP,
            "delta": round(delta, 4),
            "ci95": [round(ci_lo, 4), round(ci_hi, 4)],
            "floor": -MAX_RECALL_DROP,
        },
        "grounded_precision_ge_incumbent": {
            "passed": cand_prec >= inc_prec,
            "candidate": round(cand_prec, 4),
            "incumbent": round(inc_prec, 4),
        },
        "malformed_after_retry_le_0_5pct": {
            "passed": malformed_rate <= MAX_MALFORMED_RATE,
            "rate": round(malformed_rate, 6),
            "cap": MAX_MALFORMED_RATE,
        },
        "grounding_failure_le_1pct": {
            "passed": grounding_fail_rate <= MAX_GROUNDING_FAILURE_RATE,
            "rate": round(grounding_fail_rate, 6),
            "cap": MAX_GROUNDING_FAILURE_RATE,
        },
    }
    promoted = all(bool(c["passed"]) for c in checks.values())
    return {"promoted": promoted, "checks": checks}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate paired candidate vs incumbent promotion gate")
    parser.add_argument("--candidate", type=Path, required=True, help="Candidate summary JSON")
    parser.add_argument("--incumbent", type=Path, required=True, help="Incumbent summary JSON")
    parser.add_argument("--expected-cases", type=int, default=None,
                        help="pin the denominator: both summaries must carry exactly this many cases")
    args = parser.parse_args(argv)
    result = evaluate_promotion_gate(
        json.loads(args.candidate.read_text(encoding="utf-8")),
        json.loads(args.incumbent.read_text(encoding="utf-8")),
        expected_cases=args.expected_cases,
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["promoted"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
