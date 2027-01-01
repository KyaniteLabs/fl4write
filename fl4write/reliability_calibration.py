"""Trend rows and severity/confidence calibration tables for a reliability
report (split out of reliability.py to keep it under the 800-line ceiling)."""
from __future__ import annotations

import math
import time

from .models import Finding  # noqa: F401  (type reference in calibration rows)

SEVERITY_ORDER = ["Critical", "Major", "Minor", "Nit"]


def _caught_counts(entry: dict) -> tuple[int, int, int]:
    """Per-class (total, caught_any, caught_actionable) with backward compat.

    Current reports carry explicit ``caught_*_cases`` counts. Pre-REL-002
    reports only have boolean ``caught_any``/``caught_actionable`` meaning
    "at least one case in the class was caught", so a true boolean maps to
    a lower bound of 1 (not the whole class) and a false/absent one to 0.
    Each bar falls back independently, so partially migrated entries never
    silently zero the other bar.
    """
    total = int(entry.get("cases", 0))

    def _one(count_key: str, flag_key: str) -> int:
        if count_key in entry:
            raw = int(entry.get(count_key, 0))
        else:
            raw = 1 if entry.get(flag_key) else 0
        # Cycle-3: clamp to the class size — hand-edited rot like
        # caught=3/cases=2 (or caught=1/cases=0) renders sanely instead
        # of recall > 1 or "1/0".
        return max(0, min(raw, total))

    return (total, _one("caught_any_cases", "caught_any"),
            _one("caught_actionable_cases", "caught_actionable"))


def trend_row(report: dict, report_path: str = "") -> dict:
    """Single trend-row emitter shared by the cadence runner and tests.

    Keeps recall math in one place so metric fixes never need parallel
    edits in shell-embedded Python.
    """
    det = report.get("determinism", {})
    rec = report.get("recall", {})
    fp = report.get("false_positives", {})
    totals = [_caught_counts(v) for v in rec.get("per_class", {}).values()]
    tot = sum(t for t, _, _ in totals)
    caught = sum(c for _, c, _ in totals)
    caught_a = sum(a for _, _, a in totals)
    tbl = report.get("calibration", {}).get("table", {})

    def _count(row: dict, key: str) -> int:
        # Cycle-5 review: one coercion for both the aggregate and the
        # per-severity list (exact int; bools and junk read as 0).
        value = row.get(key, 0) if isinstance(row, dict) else 0
        return value if type(value) is int else 0

    tp = sum(_count(v, "tp") for v in tbl.values())
    fpn = sum(_count(v, "fp") for v in tbl.values())
    precisions = [_count(v, "tp") / (_count(v, "tp") + _count(v, "fp"))
                  for v in tbl.values()
                  if _count(v, "tp") + _count(v, "fp") > 0]
    route = report.get("route", {})
    return {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "route": f'{route.get("model", "?")}@{route.get("endpoint", "?")}',
        "determinism": round(float(det.get("mean_agreement", 0.0)), 4),
        "det_min": det.get("min_agreement", 0.0),
        "recall_any": f"{caught}/{tot}",
        "recall_actionable": f"{caught_a}/{tot}",
        "actionable_fp": fp.get("actionable_fp_rate", 0.0),
        "noise_fp": fp.get("noise_fp_rate", 0.0),
        # FP split (queue item 3): coverage-only law notes ride their own bar
        "law_note_fp": fp.get("law_note_rate", 0.0),
        # honest uncertainty: confidence ECE (null = no confidence data)
        "ece": (report.get("confidence_calibration") or {}).get("ece"),
        "severity_precision": round(tp / (tp + fpn), 4) if tp + fpn else None,
        # Cycle-5: the aggregate above can hide a per-severity inversion
        # (Critical 1/1 + Nit 0/10 reads ~0.09); the worst bar rides along.
        "worst_severity_precision": round(min(precisions), 4) if precisions else None,
        "report": report_path,
    }


def severity_calibration(records: list[dict]) -> dict:
    """Honest-uncertainty table. Severity is the ordinal claim-strength
    signal; its calibration = per-severity precision on labeled fixtures
    (defect-case finding = TP, clean-case finding = FP; path-level labeling,
    upper bound for Nit/Minor). Numeric confidence (Finding.confidence) is
    calibrated separately — see confidence_calibration() (ECE)."""
    rows: dict[str, dict[str, int]] = {}
    for r in records:
        label = "tp" if r["kind"] == "defect" else "fp"
        for sev, count in r["severity_counts"].items():
            row = rows.setdefault(sev, {"n": 0, "tp": 0, "fp": 0})
            row["n"] += count
            row[label] += count
    table = {}
    for sev, row in sorted(rows.items(), key=lambda kv: SEVERITY_ORDER.index(kv[0])
                           if kv[0] in SEVERITY_ORDER else 99):
        table[sev] = {**row, "precision": row["tp"] / row["n"] if row["n"] else None}
    emitted = any(f.get("confidence") is not None
                  for r in records for f in (r.get("findings") or []))
    return {
        "confidence_field_emitted": emitted,
        "proxy": "severity",
        "labeling": "path-level: defect-case finding = TP, clean-case finding = FP",
        "table": table,
    }


ECE_BINS = ((0.0, 0.2), (0.2, 0.4), (0.4, 0.6), (0.6, 0.8), (0.8, 1.0))


def confidence_calibration(records: list[dict]) -> dict:
    """Numeric-confidence calibration (the CEO's honest-uncertainty bar,
    answered with a number): ECE over the findings that carry
    Finding.confidence, labeled path-level (defect-case finding = 1,
    clean-case finding = 0).

    ECE = sum_b (n_b / N) * |empirical_precision_b - mean_confidence_b|
    over 5 fixed bins. A model that emits 0.9 on claims that turn out true
    90% of the time scores near 0. ``emitted_rate`` is the share of findings
    carrying any confidence claim — honest ABSSENCE is fine (optional
    field), but a gate on ECE cannot pass without data (fail-closed)."""
    points: list[tuple[float, int]] = []
    total = 0
    for r in records:
        label = 1 if r["kind"] == "defect" else 0
        for f in (r.get("findings") or []):
            total += 1
            conf = f.get("confidence")
            if conf is None or isinstance(conf, bool):
                continue
            try:
                val = float(conf)
            except (TypeError, ValueError, OverflowError):
                continue
            if not math.isfinite(val) or not (0.0 <= val <= 1.0):
                continue
            points.append((val, label))
    bins = []
    ece = 0.0
    n = len(points)
    for lo, hi in ECE_BINS:
        in_bin = [(c, y) for c, y in points
                  if (lo <= c < hi) or (hi == 1.0 and c == 1.0)]
        if not in_bin:
            bins.append({"lo": lo, "hi": hi, "n": 0,
                         "mean_confidence": None, "empirical_precision": None})
            continue
        mean_conf = sum(c for c, _ in in_bin) / len(in_bin)
        precision = sum(y for _, y in in_bin) / len(in_bin)
        ece += (len(in_bin) / n) * abs(precision - mean_conf)
        bins.append({"lo": lo, "hi": hi, "n": len(in_bin),
                     "mean_confidence": round(mean_conf, 4),
                     "empirical_precision": round(precision, 4)})
    return {
        "n_findings": total,
        "n_with_confidence": n,
        "emitted_rate": (n / total) if total else 0.0,
        "ece": round(ece, 4) if n else None,
        "bins": bins,
    }


# ---------------------------------------------------------------------------
# orchestration
# ---------------------------------------------------------------------------
