"""Wayfinder: offline PR fidelity (#64) — does a pull request deliver what its request asked for?

Deterministic, opt-in and separate from the live review engine: nothing here
calls a model, touches a forge, or feeds the gate, the fix lane or merge
policy. The spec is docs/QUALITY-LOOP.md §3–§4; usage is docs/FIDELITY-WAYFINDER.md.
"""
from __future__ import annotations

from .diff import DEFAULT_MAX_DIFF_CHARS, DiffFile, DiffHunk, SeenDiff, parse_diff
from .model_extract import build_request_with_model, route_caller
from .metrics import evaluate, rate, score_row, wilson
from .render import render_verdict
from .request import MAX_QUOTE_CHARS, PROPOSED_MAX_REQUEST_CHARS, Requirement, Request, build_request, mark_claimed
from .verdict import SCHEMA, exclusion, score_pr

__all__ = [
    "DEFAULT_MAX_DIFF_CHARS", "MAX_QUOTE_CHARS", "PROPOSED_MAX_REQUEST_CHARS", "SCHEMA", "DiffFile", "DiffHunk",
    "Request", "Requirement", "SeenDiff", "build_request", "evaluate", "exclusion", "mark_claimed", "parse_diff",
    "build_request_with_model", "route_caller", "rate", "render_verdict", "score_pr", "score_row", "wilson",
]
