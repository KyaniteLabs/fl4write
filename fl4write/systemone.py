"""System-1 decision-model protocol (/v1/systemone, e.g. LiquidAI d1-2b)."""
from __future__ import annotations

import json
import math
from typing import Any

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
