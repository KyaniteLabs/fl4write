"""Offline metrics over a labelled set (QUALITY-LOOP §4.1–§4.2).

Every pair the lane is issued is counted once: issued = scored + abstentions
+ error records. An abstention on a pair with a labelled-dropped requirement
is a miss, so abstaining can never shrink a denominator and hide one. Rates
carry numerator, denominator and a 95 % Wilson interval; fewer than 30 cases
is a spot check. Nothing here gates: a bar may be set only from a recorded
baseline, and this reports.
"""
from __future__ import annotations

import math
from typing import Any

from .diff import DEFAULT_MAX_DIFF_CHARS, parse_diff
from .request import INFERRED, LINKED, PROPOSED_MAX_REQUEST_CHARS, build_request
from .verdict import DROPPED, SCORED, UNSCORED, VALUE, WEIGHT, score_pr

Z95 = 1.959963984540054
SPOT_CHECK_BELOW = 30
STRATA = (LINKED, INFERRED)
# PROPOSED stage F-A (QUALITY-LOOP §4.2); reported, never binding.
STAGE_FA = {"min_pairs": 30, "min_dropped_pairs": 20, "max_false_call": 0.10, "max_miss": 0.30}
CAVEAT = ("Rates describe this labelled file only. A synthetic or self-labelled set is a regression "
          "instrument, not evidence of accuracy on real pull requests; no such accuracy is claimed.")


def wilson(k: int, n: int) -> list[float] | None:
    """95 % Wilson score interval for k/n, or None without a denominator."""
    if n <= 0:
        return None
    z2 = Z95 * Z95
    p = k / n
    centre = (p + z2 / (2 * n)) / (1 + z2 / n)
    half = Z95 * math.sqrt(p * (1 - p) / n + z2 / (4 * n * n)) / (1 + z2 / n)
    return [round(max(0.0, centre - half), 4), round(min(1.0, centre + half), 4)]


def rate(k: int, n: int) -> dict[str, Any]:
    return {"numerator": k, "denominator": n, "rate": round(k / n, 4) if n else None, "wilson95": wilson(k, n),
            "spot_check": 0 < n < SPOT_CHECK_BELOW}


def _mean(values: list[float]) -> float | None:
    return round(sum(values) / len(values), 4) if values else None


def _share(k: int, n: int) -> float | None:
    return round(k / n, 4) if n else None


def score_from_labels(requirements: list[dict]) -> int | None:
    """The score the labels imply, by the same formula the verdict uses."""
    numerator = denominator = 0.0
    for req in requirements:
        if req["label"] in VALUE:
            weight = WEIGHT[req["weight"]]
            numerator += weight * VALUE[req["label"]]
            denominator += weight
    return round(100 * numerator / denominator) if denominator else None


def score_row(row: dict) -> dict[str, Any]:
    """Score one labelled row offline; no telemetry, no network, no model."""
    multi = row.get("multi_pr") or {}
    seen = parse_diff(row.get("diff") or "", int(row.get("max_diff_chars") or DEFAULT_MAX_DIFF_CHARS))
    request = build_request(row.get("request_text"), row.get("pr_title", ""), row.get("pr_body", ""),
                            request_unavailable=bool(row.get("request_unavailable")),
                            max_request_chars=int(row.get("max_request_chars") or PROPOSED_MAX_REQUEST_CHARS))
    return score_pr(request, seen, row.get("pr_body", ""), group=multi.get("group"),
                    slice_mode=multi.get("slice") or "claimed", emit=None)


def require_row(row: dict[str, Any]) -> None:
    """Raise for a malformed label row so it becomes an error record, never a crash of the report."""
    for key in ("id", "split", "request_source", "requirements"):
        if not isinstance(row, dict) or key not in row:
            raise KeyError(key)
    for req in row["requirements"]:
        if not isinstance(req, dict) or not {"id", "quote", "weight", "label"} <= set(req):
            raise KeyError("requirement")


def _pair(row: dict[str, Any], result: dict[str, Any] | BaseException) -> dict[str, Any]:
    pair: dict[str, Any] = {
        "id": row.get("id"), "request_source": row.get("request_source"), "checklist": bool(row.get("checklist")),
        "label_dropped": frozenset(), "creep_label": frozenset(), "label_score": None,
        "reported_dropped": frozenset(), "reported_creep": frozenset(),
        "scored": False, "abstained": False, "error": False,
        "coverage": None, "score": None, "signature": None, "error_detail": None,
    }
    if isinstance(result, BaseException) or result.get("status") not in (SCORED, UNSCORED):
        pair["error"] = True
        pair["error_detail"] = str(result)[:200]
        return pair
    requirements = row["requirements"]  # a valid verdict implies require_row passed
    pair.update({
        "label_dropped": frozenset(r["id"] for r in requirements if r["label"] == DROPPED),
        "creep_label": frozenset(row.get("scope_creep_label") or []),
        "label_score": score_from_labels(requirements),
        "scored": result["status"] == SCORED, "abstained": result["status"] == UNSCORED,
        "reported_dropped": frozenset(result["missed"]), "reported_creep": frozenset(result["scope_creep"]),
        "coverage": result["coverage"], "score": result["score"], "signature": result["signature"],
    })
    return pair


def _requirement_level(pairs: list[dict[str, Any]]) -> dict[str, int]:
    """Requirement-level counts, printed beside the case-level rates."""
    return {
        "labelled_dropped": sum(len(p["label_dropped"]) for p in pairs),
        "reported_dropped": sum(len(p["reported_dropped"]) for p in pairs),
        "missed_requirements": sum(len(p["label_dropped"] - p["reported_dropped"]) for p in pairs),
        "false_dropped_requirements": sum(len(p["reported_dropped"] - p["label_dropped"]) for p in pairs),
        "false_creep_items": sum(len(p["reported_creep"] - p["creep_label"]) for p in pairs),
    }


def _reported(pairs: list[dict[str, Any]], scored: list[dict[str, Any]]) -> dict[str, Any]:
    """Reported, never gated (QUALITY-LOOP §4.1)."""
    return {
        "mean_coverage": _mean([p["coverage"] for p in scored]),
        "inferred_share": _share(sum(1 for p in pairs if p["request_source"] == INFERRED), len(pairs)),
        "abstention_share": _share(sum(1 for p in pairs if p["abstained"]), len(pairs)),
        "score_mae": _mean([abs(p["score"] - p["label_score"]) for p in scored if p["label_score"] is not None]),
        "checklist_share": _share(sum(1 for p in pairs if p["checklist"]), len(pairs)),
    }


def _rates(pairs: list[dict[str, Any]]) -> dict[str, Any]:
    with_dropped = [p for p in pairs if p["label_dropped"]]
    misses = sum(1 for p in with_dropped if p["label_dropped"] - p["reported_dropped"])
    scored = [p for p in pairs if p["scored"]]
    false_calls = sum(1 for p in scored if (p["reported_dropped"] - p["label_dropped"])
                      or (p["reported_creep"] - p["creep_label"]))
    return {
        "issued": len(pairs),
        "scored": len(scored),
        "abstentions": sum(1 for p in pairs if p["abstained"]),
        "error_records": sum(1 for p in pairs if p["error"]),
        "fidelity_miss_rate": rate(misses, len(with_dropped)),
        "fidelity_false_call_rate": rate(false_calls, len(scored)),
        "requirement_level": _requirement_level(pairs),
        "reported": _reported(pairs, scored),
    }


def _stage_fa(summary: dict[str, Any]) -> dict[str, Any]:
    miss, false_call = summary["fidelity_miss_rate"], summary["fidelity_false_call_rate"]

    def within(r: dict[str, Any], cap: float) -> bool:
        return r["rate"] is not None and r["rate"] <= cap

    applicable = summary["issued"] >= STAGE_FA["min_pairs"] and miss["denominator"] >= STAGE_FA["min_dropped_pairs"]
    return {"label": "PROPOSED", "applicable": applicable,
            "false_call_within": within(false_call, STAGE_FA["max_false_call"]) if applicable else None,
            "miss_within": within(miss, STAGE_FA["max_miss"]) if applicable else None,
            "note": "reported, never gating; a split under 30 pairs or 20 dropped-requirement pairs cannot enter F-A"}


def evaluate(rows: list[dict[str, Any]], results: list[dict[str, Any] | BaseException]) -> dict[str, Any]:
    """Metrics for one split; ``results[i]`` is the verdict for ``rows[i]`` or the error it raised."""
    pairs = [_pair(row, result) for row, result in zip(rows, results, strict=True)]
    summary: dict[str, Any] = {"issued_pairs": [p["id"] for p in pairs]}
    summary.update(_rates(pairs))
    summary["reconciled"] = summary["issued"] == summary["scored"] + summary["abstentions"] + summary["error_records"]
    summary["strata"] = {name: _rates([p for p in pairs if p["request_source"] == name])
                         for name in STRATA if any(p["request_source"] == name for p in pairs)}
    summary["signatures"] = {p["id"]: p["signature"] for p in pairs}
    summary["proposed_stage_FA"] = _stage_fa(summary)
    summary["caveat"] = CAVEAT
    return summary
