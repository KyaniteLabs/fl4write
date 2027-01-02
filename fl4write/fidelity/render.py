"""One fenced block for the persistent review comment: a non-blocking section."""
from __future__ import annotations

from typing import Any

from .. import scrub
from .request import INFERRED, LINKED
from .verdict import DROPPED, MET, PARTIAL, SCORED

QUOTE_LIMIT = 80


def _quote(text: str) -> str:
    return scrub.inline(text, QUOTE_LIMIT)


def render_verdict(result: dict[str, Any]) -> str:
    """``fidelity (linked)`` or ``fidelity (inferred, confidence 0.62)`` followed by the verdict."""
    source, confidence = result["source"], result["confidence"]
    if result["status"] == SCORED:
        head = (f"fidelity ({LINKED})" if source == LINKED
                else f"fidelity ({INFERRED}, confidence {confidence:.2f})")
    else:
        head = f"fidelity (unscored: {scrub.inline(str(result.get('reason')), 60)})"
    lines = [head]
    if result["status"] == SCORED:
        rows = result["requirements"]
        lines.append(f"score: {result['score']}/100 · coverage {result['coverage']:.2f} "
                     f"({sum(1 for r in rows if r['verdict'] in (MET, PARTIAL, DROPPED))} of {len(rows)} scored)"
                     f" · confidence {confidence:.2f}")
        diff = result["diff"]
        if diff["truncated"]:
            lines.append(f"diff truncated: {diff['paths_seen']} paths in the seen slice; "
                         "coverage below 1.0 is shown beside the score")
        for row in rows:
            where = ", ".join(scrub.inline(loc, 120) for loc in row["evidence"][:2])
            lines.append(f"- {row['id']} [{row['weight']}] {row['verdict']}"
                         + (f" — {where}" if where else "") + f" — \"{_quote(row['quote'])}\"")
        if result["missed"]:
            lines.append("missed (dropped): " + ", ".join(result["missed"]))
        if result["not_claimed_here"]:
            lines.append("not claimed here (not a miss): " + ", ".join(result["not_claimed_here"]))
        if result["scope_creep"]:
            lines.append("scope creep (informational, no penalty): "
                         + ", ".join(scrub.inline(p, 120) for p in result["scope_creep"]))
    else:
        lines.append("abstention: counted in the metrics, never read as a miss or a pass")
    lines.append("informational only — never blocks, never files, never feeds the gate")
    return "```text\n" + "\n".join(lines) + "\n```"
