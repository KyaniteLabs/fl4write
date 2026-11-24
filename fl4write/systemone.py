"""System-1 decision-model protocol (/v1/systemone, e.g. LiquidAI d1-2b)."""
from __future__ import annotations

import json
import math
from typing import Any, Callable

SYSTEMONE_QUESTION = "flag"


def build_payload(prompt: str, instructions: str) -> dict[str, Any]:
    """Build a bounded /v1/systemone noul-probability request."""
    return {
        "state": prompt,
        "questions": {
            SYSTEMONE_QUESTION: {
                "type": "noul",
                "instructions": instructions,
            }
        },
    }


def validate_payload(payload: object) -> bool:
    """Strict allowlist check for ModelProxy admission of /v1/systemone requests."""
    if not isinstance(payload, dict) or set(payload) != {"state", "questions"}:
        return False
    if not isinstance(payload["state"], str):
        return False
    questions = payload["questions"]
    if not isinstance(questions, dict) or set(questions) != {SYSTEMONE_QUESTION}:
        return False
    question = questions[SYSTEMONE_QUESTION]
    return (
        isinstance(question, dict)
        and set(question) == {"type", "instructions"}
        and question["type"] == "noul"
        and isinstance(question["instructions"], str)
    )


def decode_flag_response(data: dict[str, Any], threshold: float) -> tuple[str, dict[str, Any]]:
    """Decode a /v1/systemone response into strict '{"flag": true|false}' JSON.

    Truncated evaluations fail open to flag=true so oversized chunks always reach
    the deep model. Missing or non-finite scores raise ValueError so callers can
    treat malformed server output consistently with chat-protocol errors.
    """
    answers = data.get("answers")
    if not isinstance(answers, dict):
        raise ValueError("systemone response missing answers object")
    entry = answers.get(SYSTEMONE_QUESTION)
    if not isinstance(entry, dict):
        raise ValueError(f"systemone response missing {SYSTEMONE_QUESTION!r} answer")

    raw_usage = data.get("usage")
    usage: dict[str, Any] = {}
    if isinstance(raw_usage, dict):
        if "input_tokens" in raw_usage:
            usage["prompt_tokens"] = raw_usage["input_tokens"]
        if "output_tokens" in raw_usage:
            usage["completion_tokens"] = raw_usage["output_tokens"]

    if entry.get("truncated") is True:
        return json.dumps({"flag": True}), usage

    score = entry.get("noul")
    if isinstance(score, bool) or not isinstance(score, (int, float)):
        raise ValueError("systemone noul score is not numeric")
    fscore = float(score)
    if not math.isfinite(fscore) or fscore < 0.0 or fscore > 1.0:
        raise ValueError(f"systemone noul score out of range: {fscore!r}")

    return json.dumps({"flag": fscore >= threshold}), usage


def window_lines(text: str, *, max_chars: int = 1400, overlap_lines: int = 4) -> list[str]:
    """Split text into diff-sized line windows with bounded overlap.

    Removes length-dependent covariate shift on System-1 decision models while
    keeping every window under typical physical ubatch limits (e.g. -ub 512).
    """
    if max_chars < 64:
        raise ValueError("max_chars must be >= 64")
    if not text:
        return [""]
    if len(text) <= max_chars:
        return [text]

    raw_lines = text.splitlines(keepends=True)
    # Break any single line longer than max_chars into bounded slices.
    lines: list[str] = []
    for ln in raw_lines:
        if len(ln) <= max_chars:
            lines.append(ln)
        else:
            for start in range(0, len(ln), max_chars):
                lines.append(ln[start : start + max_chars])

    windows: list[str] = []
    idx = 0
    total = len(lines)
    while idx < total:
        buf: list[str] = []
        size = 0
        end = idx
        while end < total and (not buf or size + len(lines[end]) <= max_chars):
            buf.append(lines[end])
            size += len(lines[end])
            end += 1
        windows.append("".join(buf))
        if end >= total:
            break
        step_back = min(overlap_lines, max(0, end - idx - 1))
        idx = end - step_back
    return windows


def max_aggregate_scores(scores: list[float | None], threshold: float) -> tuple[bool, float]:
    """Max-aggregate window noul probabilities; any None (truncated) fails open."""
    if not scores:
        return False, 0.0
    if any(s is None for s in scores):
        return True, 1.0
    numeric = [float(s) for s in scores if s is not None]
    peak = max(numeric)
    return peak >= threshold, peak


def wilson_ci(successes: int, total: int, z: float = 1.959963984540054) -> tuple[float, float]:
    """Exact Wilson score confidence interval for a binomial proportion."""
    if total <= 0:
        return 0.0, 1.0
    p = successes / total
    z2 = z * z
    denom = 1.0 + z2 / total
    center = (p + z2 / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * total)) / total)) / denom
    return max(0.0, center - half), min(1.0, center + half)


def calibrate_windows(
    cases: list[dict[str, Any]],
    score_fn: Callable[[str], float | None],
    *,
    thresholds: tuple[float, ...] = (0.10, 0.15, 0.20, 0.25, 0.30, 0.40),
    window_chars: int = 1400,
    overlap_lines: int = 4,
) -> dict[str, Any]:
    """Calibrate diff-sized windowing + max aggregation on a held-out labelled set.

    Each case dict must carry ``id``, ``text``, and boolean ``has_defect``.
    Returns per-threshold defect recall and clean-skip rates with 95% Wilson CIs.
    """
    scored: list[dict[str, Any]] = []
    for case in cases:
        wins = window_lines(case["text"], max_chars=window_chars, overlap_lines=overlap_lines)
        win_scores = [score_fn(w) for w in wins]
        _, peak = max_aggregate_scores(win_scores, 0.0)
        scored.append({
            "id": case["id"],
            "has_defect": bool(case["has_defect"]),
            "windows": len(wins),
            "peak_score": round(peak, 6),
        })

    defects = [r for r in scored if r["has_defect"]]
    cleans = [r for r in scored if not r["has_defect"]]
    table: dict[str, Any] = {}
    for th in thresholds:
        rec_k = sum(1 for r in defects if r["peak_score"] >= th)
        skip_k = sum(1 for r in cleans if r["peak_score"] < th)
        rec_lo, rec_hi = wilson_ci(rec_k, len(defects))
        skip_lo, skip_hi = wilson_ci(skip_k, len(cleans))
        table[f"{th:.2f}"] = {
            "defect_recall": {"hits": rec_k, "total": len(defects),
                              "rate": round(rec_k / len(defects), 4) if defects else 0.0,
                              "ci95": [round(rec_lo, 4), round(rec_hi, 4)]},
            "clean_skip": {"hits": skip_k, "total": len(cleans),
                           "rate": round(skip_k / len(cleans), 4) if cleans else 0.0,
                           "ci95": [round(skip_lo, 4), round(skip_hi, 4)]},
        }
    return {
        "window_chars": window_chars,
        "overlap_lines": overlap_lines,
        "n_defects": len(defects),
        "n_cleans": len(cleans),
        "cases": scored,
        "thresholds": table,
    }
