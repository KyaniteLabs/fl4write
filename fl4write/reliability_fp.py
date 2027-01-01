"""False-positive metrics on clean fixtures (split out of reliability.py to
keep that module under the structure ratchet's large-file ceiling; pure code
motion, re-exported from ``fl4write.reliability``)."""
from __future__ import annotations

from collections import Counter
import re

from .analyzer_gates import _COVERAGE_GAP_RE, _failure_claimed

ACTIONABLE = ("Critical", "Major")

_LAW_NOTE_RULES = ("tests", "testing-quality")
_COVERAGE_ONLY_RE = re.compile(
    _COVERAGE_GAP_RE.pattern
    + r"|\b(?:not\s+(?:include|have|add|ship)\s+(?:any\s+)?tests?|add\s+(?:a\s+|an\s+|unit\s+|regression\s+)?tests?|"
      r"no\s+assertion|test\s+coverage|ships?\s+with\s+no\s+test|no\s+test\s+ships)\b"
)


def _is_law_note(finding: dict) -> bool:
    """Coverage-only testing-law note: a tests-family finding asserting
    missing/weak coverage WITHOUT a failure claim. These are law-reading
    noise, not defect claims — they ride their own bar (law_note_rate) so
    actionable_fp_rate measures DEFECT-FINDING ERROR (reliability queue
    item 3: both actionable FPs in the 09-17 baseline were coverage claims
    and inflated the defect-error signal)."""
    if finding.get("rule_id") not in _LAW_NOTE_RULES:
        return False
    msg = str(finding.get("message", "")).lower()
    return bool(_COVERAGE_ONLY_RE.search(msg)) and not _failure_claimed(msg)


def _actionable_defect_claim(runs: list[dict]) -> bool:
    """Case-level actionable-FP bar: any run posts an actionable-severity
    finding that is NOT a coverage-only law note. Records without a
    findings list (pre-split synthetic records) fall back to the record's
    own actionable flag — same bar as before the split."""
    for r in runs:
        findings = r.get("findings") or []
        if not findings:
            if r.get("actionable"):
                return True
            continue
        for f in findings:
            if f.get("severity") in ACTIONABLE and not _is_law_note(f):
                return True
    return False


def _measured_clean_runs(clean_records: list[dict]) -> tuple[dict[str, list[dict]], int]:
    """Group clean records by case, dropping error runs (an outage is missing
    data, not a clean review) and cases left with no measured run. Returns
    (measured runs per case, excluded error-record count)."""
    by_case: dict[str, list[dict]] = {}
    for r in clean_records:
        by_case.setdefault(r["case_id"], []).append(r)
    errors = sum(1 for runs in by_case.values() for r in runs if r.get("error"))
    measured = {cid: [r for r in runs if not r.get("error")]
                for cid, runs in by_case.items()}
    return {cid: runs for cid, runs in measured.items() if runs}, errors


def _run_findings(runs: list[dict]) -> list[dict]:
    """Every finding across a case's runs (records may lack the list)."""
    return [f for r in runs for f in (r.get("findings") or [])]


def _any_flagged(runs: list[dict]) -> bool:
    return any(r["flag"] == "defect" for r in runs)


def _rate(count: int, n: int) -> float:
    return count / n if n else 0.0


def _noise_by_rule(measured: dict[str, list[dict]]) -> dict[str, int]:
    """Which rules generate the noise: clean cases flagged per rule_id (a case
    counts once per rule however many runs/findings repeat it)."""
    noise_by_rule: Counter = Counter()
    for runs in measured.values():
        noise_by_rule.update({f["rule_id"] for f in _run_findings(runs)})
    return dict(sorted(noise_by_rule.items()))


def fp_metrics(clean_records: list[dict]) -> dict:
    """Fail-closed like recall: error records are non-findings here, and
    tainted runs never reach the trend renderer (CLI gate + ``set -e``).

    Error records are excluded from the denominator: an outage is missing
    data, not a clean review, so dead-route clean lanes no longer score a
    0.0 false-positive rate on reviews that never happened. The excluded
    count is reported as ``errors``.

    Two FP bars (queue item 3 split): ``actionable_fp_rate`` counts only
    ACTIONABLE DEFECT CLAIMS on clean fixtures — the defect-finding error;
    coverage-only testing-law notes are counted on ``law_note_rate``
    instead. ``noise_fp_rate`` keeps its original any-finding meaning."""
    measured, errors = _measured_clean_runs(clean_records)
    n = len(measured)
    noise = sum(_any_flagged(runs) for runs in measured.values())
    actionable = sum(_actionable_defect_claim(runs) for runs in measured.values())
    law_note = sum(any(_is_law_note(f) for f in _run_findings(runs))
                   for runs in measured.values())

    def _actionable_from(source: str) -> int:
        return sum(
            any(f.get("severity") in ACTIONABLE and not _is_law_note(f)
                and f.get("source") == source for f in _run_findings(runs))
            for runs in measured.values())

    return {
        "clean_cases": n,
        "errors": errors,
        "noise_fp_rate": _rate(noise, n),
        "actionable_fp_rate": _rate(actionable, n),
        "actionable_fp_cases_model": _actionable_from("model"),
        "actionable_fp_cases_static": _actionable_from("static"),
        "law_note_rate": _rate(law_note, n),
        "flagged_case_ids": sorted(cid for cid, runs in measured.items()
                                   if _any_flagged(runs)),
        "noise_by_rule": _noise_by_rule(measured),
    }
