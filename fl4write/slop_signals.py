"""Fleet Slop Signals Database integration for FL4WRITE (Constitution §26).

The canonical database lives in agent-policy/policy/slop-signals/signals.json;
FL4WRITE reads the synced bundled snapshot (fl4write/data/slop-signals.json) or
a live installed copy (~/.agents/rules/slop-signals.json) and exposes grounded
review rules so the analyzer flags design/quality slop with stable rule ids.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

BUNDLED = Path(__file__).resolve().parent / "data" / "slop-signals.json"
INSTALLED = Path.home() / ".agents/rules/slop-signals.json"

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

RULE_SPECS = (
    ("slop-design", ("language", "ui", "product", "docs"),
     "Design, copy, and docs slop (Constitution §26)"),
    ("slop-code", ("code", "architecture", "data-ml"),
     "Code, architecture, and data slop (Constitution §26)"),
    ("slop-process", ("agent", "process"),
     "Agent execution and process slop (Constitution §26)"),
)


class SlopDatabaseError(ValueError):
    """Raised when the slop database snapshot is missing or malformed."""


def database_path() -> Path:
    override = os.environ.get("FL4WRITE_SLOP_SIGNALS_DB")
    if override:
        return Path(override)
    if INSTALLED.is_file():
        return INSTALLED
    return BUNDLED


def load_slop_signals() -> dict:
    path = database_path()
    if not path.is_file():
        raise SlopDatabaseError(f"slop signals database not found: {path}")
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise SlopDatabaseError(f"slop signals database is not valid JSON: {error}") from error
    if not isinstance(document, dict) or not isinstance(document.get("signals"), list):
        raise SlopDatabaseError("slop signals database must contain a signals list")
    if not document["signals"]:
        raise SlopDatabaseError("slop signals database is empty")
    return document


def signals_for_categories(categories) -> list[dict]:
    wanted = set(categories)
    return [
        signal
        for signal in load_slop_signals()["signals"]
        if signal.get("status", "active") == "active" and signal.get("category") in wanted
    ]


def _balanced_signals(categories, max_per_rule: int) -> list[dict]:
    """Pick highest-severity signals round-robin so every category is represented."""
    queues = [
        sorted(
            signals_for_categories((category,)),
            key=lambda s: (SEVERITY_ORDER.get(str(s.get("severity") or ""), 9), str(s.get("id") or "")),
        )
        for category in categories
    ]
    picked: list[dict] = []
    while len(picked) < max_per_rule and any(queues):
        for queue in queues:
            if queue and len(picked) < max_per_rule:
                picked.append(queue.pop(0))
    return picked


def slop_review_rules(max_per_rule: int = 14) -> dict[str, str]:
    """Return FL4WRITE review rules summarizing the highest-severity signals."""
    rules: dict[str, str] = {}
    for rule_id, categories, heading in RULE_SPECS:
        signals = _balanced_signals(categories, max_per_rule)
        lines = [
            f"{heading}. Flag these signals when they appear in added lines; cite the signal id in "
            "message, and use the fleet Slop Signals Database for the full list:"
        ]
        for signal in signals:
            lines.append(
                f"- {signal['id']} ({signal.get('severity')}): {signal.get('tell')} Fix: {signal.get('replace_with')}"
            )
        rules[rule_id] = "\n".join(lines)
    return rules
