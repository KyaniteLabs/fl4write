"""Reliability measurement harness (CEO verdict 2026-09-16: "not even a
reliable code review bot yet").

Measures the THREE ruled properties through the REAL product path
(analyzer.analyze -> _call_model -> grounding gates), so every number
reflects the shipped behavior, not the model in isolation:

1. DETERMINISM  — same input diff, N fresh calls (cache bypassed by
   design: cached repeats would fabricate stability), verdict signature
   agreement measured per case.
2. PLANTED-DEFECT RECALL — labeled corpus (reliability_corpus), catch
   rate per defect class at two bars: any-finding and actionable
   (Critical/Major). False-positive rate on clean diffs at the same bars.
3. HONEST UNCERTAINTY — the product schema emits an OPTIONAL numeric
   confidence per finding (Finding.confidence: the model's own probability
   [0,1] that the finding is a real defect; absent = no calibrated claim).
   Calibration is measured two ways: per-severity precision (P(finding is on
   truly-defective code | severity)) and, when confidence is emitted, a
   binned ECE against path-level labels. Path-level labeling caveat: every
   grounded finding on a defect-case file counts TP, every finding on a
   clean-case file counts FP — an upper bound on precision for Nit/Minor
   style claims.

Posted findings are signature-voted (analyzer.analyze: best-of-N modal over
config.signature_vote_n samples) — the determinism lane measures the POSTED
verdict, so the anchor-flip class (2026-09-17 baseline) is killed engine-
side, not papered over in the metric.

Re-usability: `python -m fl4write.reliability --config <yaml> [route
overrides] --runs 5` re-measures any time; recall/clean lanes cache
honestly (key = exact prompt + route params + vote slot; parse + gates
always re-run locally), determinism lanes never cache. Optional regression
gates (--min-determinism/--min-recall/--max-actionable-fp/--max-ece) make
reliability a CI-able property once thresholds are set from a recorded
baseline.

Call-budget law: determinism = len(DETERMINISM_SAMPLE) * runs * vote_n
fresh calls; recall/clean = vote_n calls per case (cache-served per slot
after first run).
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import math
import os
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path
from typing import Any, Callable

from . import reliability_corpus as corpus
from .analyzer import ModelUnavailable, _failure_claimed, _system_prompt, analyze
from .analyzer import verdict_signature  # canonical home: analyzer (re-export)
from .config import ModelRoute, RepoConfig, load_config
from .models import PullRequest

# Transport evidence, serving identity and receipt building live in sibling
# modules; re-exported here so `from fl4write.reliability import ...` (tests,
# tools/reliability-cadence.sh) keeps working.
from .reliability_receipt import (  # noqa: F401  (re-export)
    _save_artifact,
    build_receipt_row,
    check_identity_binding,
)
from .reliability_serving import (  # noqa: F401  (re-export)
    _ROUTE_PATH,
    _canonical_json_bytes,
    _gather_local_serving_state,
    _sha256_dict,
    _sha256_file,
    gather_remote_serving_state,
    gather_serving_state,
)
from .reliability_transport import TransportCollector

SEVERITY_ORDER = ["Critical", "Major", "Minor", "Nit"]
ACTIONABLE = ("Critical", "Major")


# ---------------------------------------------------------------------------
# run one case through the REAL product path
# ---------------------------------------------------------------------------

def _pr(case_id: str) -> PullRequest:
    return PullRequest(forge="forgejo", number=1, repo="eval/reliability",
                       title=f"eval: {case_id}", head_sha="0" * 40)


def _corpus_sets(corpus_name: str) -> tuple[list[dict], list[dict], list[str]]:
    from .reliability_corpus_v3 import CLEAN_CASES_V3, DEFECT_CASES_V3  # noqa: PLC0415

    if corpus_name == "v2":
        return list(corpus.DEFECT_CASES), list(corpus.CLEAN_CASES), list(corpus.DETERMINISM_SAMPLE)
    v3_det = ["v3-mp1-silent-except", "v3-mp2-raw-urlopen", "v3-clean-mp1-propagates-guards"]
    if corpus_name == "v3":
        return list(DEFECT_CASES_V3), list(CLEAN_CASES_V3), v3_det
    if corpus_name == "all":
        return (list(corpus.DEFECT_CASES) + list(DEFECT_CASES_V3),
                list(corpus.CLEAN_CASES) + list(CLEAN_CASES_V3),
                list(corpus.DETERMINISM_SAMPLE) + v3_det)
    raise ValueError(f"unknown corpus: {corpus_name!r}")


def run_case(case: dict, config: RepoConfig) -> dict:
    """One analyze() call on one corpus case -> a verdict record.

    Raises only what analyze raises (ModelUnavailable after all routes
    fail); transport errors are part of the measurement, never hidden.
    """
    diff_files, diff_text = corpus.build_case_diff(case)
    doc = analyze(_pr(case["id"]), diff_files, diff_text, config)
    findings = list(doc.findings)
    if config.static_checks:
        from . import comorbidity  # noqa: PLC0415

        seen = {(f.path, f.line, f.message) for f in findings}
        for sf in comorbidity.scan_diff(diff_text, config, whole_file=config.comorbidity_sweep):
            key = (sf.path, sf.line, sf.message)
            if key not in seen:
                seen.add(key)
                findings.append(sf)
    return {
        "case_id": case["id"],
        "defect_class": case.get("defect_class", ""),
        "kind": "defect" if case.get("defect_class") else "clean",
        "signature": [list(t) for t in verdict_signature(findings)],
        "flag": "defect" if findings else "clean",
        "actionable": any(f.severity in ACTIONABLE for f in findings),
        "severity_counts": dict(Counter(f.severity for f in findings)),
        "findings": [
            {"rule_id": f.rule_id, "severity": f.severity, "path": f.path,
             "line": f.line, "message": f.message[:160],
             "confidence": f.confidence}
            for f in findings
        ],
    }


# verdict_signature lives in analyzer (the post-time signature-vote needs
# the same identity); it is re-exported above for harness callers.


# ---------------------------------------------------------------------------
# honest cache: raw model content keyed by route+prompt; gates re-run local
# ---------------------------------------------------------------------------

class ResponseCache:
    """Disk cache of RAW model content. Key = endpoint|model|temperature|
    seed|max_tokens|system-hash|prompt-hash. A hit returns the recorded
    content — parse + grounding gates re-run in-process, so gate or parser
    changes always re-measure from cached content without new spend."""

    def __init__(self, dirpath: Path | None):
        self.dir = dirpath
        # call accounting; reset by install_cached_call for each run
        self.real_calls = 0
        self.hits = 0
        self.misses = 0
        if self.dir is not None:
            self.dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def key(route: ModelRoute, system: str, prompt: str) -> str:
        h = hashlib.sha256()
        for part in (route.endpoint, route.model, repr(route.temperature),
                     repr(route.seed), repr(route.max_tokens),
                     repr(route.thinking),
                     hashlib.sha256(system.encode()).hexdigest(),
                     hashlib.sha256(prompt.encode()).hexdigest()):
            raw = part.encode() if isinstance(part, str) else repr(part).encode()
            h.update(f"{len(raw)}:".encode() + raw + b"\x00")
        return h.hexdigest()

    def get(self, key: str) -> str | None:
        if self.dir is None:
            return None
        p = self.dir / f"{key}.txt"
        try:
            return p.read_text(encoding="utf-8")
        except OSError:
            return None

    def put(self, key: str, content: str) -> None:
        if self.dir is None:
            return
        tmp: Path | None = None
        try:
            fd, tmp_name = tempfile.mkstemp(prefix=".cache-", suffix=".tmp", dir=str(self.dir))
            tmp = Path(tmp_name)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(content)
            os.replace(tmp, self.dir / f"{key}.txt")
        except OSError:
            if tmp is not None:
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    pass


def install_cached_call(cache: ResponseCache | None) -> Callable[[], None]:
    """Wrap analyzer._call_model/_call_sample with the cache (None =
    pass-through). Returns an uninstall callable. Real-call accounting is
    exposed via cache.real_calls for budget receipts.

    Signature-vote samples key by ``key#slot``: N vote samples are N
    INDEPENDENT recorded responses. Slot-blind caching would serve sample
    1's content N times and fabricate a unanimous vote (the same defect as
    a cached determinism repeat)."""
    from . import analyzer as _an

    real = _an._call_model
    real_sample = _an._call_sample
    if cache is None:
        cache = ResponseCache(None)
    cache.real_calls = 0
    cache.hits = 0
    cache.misses = 0

    def _fetch(key: str, produce) -> str:
        hit = cache.get(key)
        if hit is not None:
            cache.hits += 1
            return hit
        cache.misses += 1
        cache.real_calls += 1
        content = produce()
        cache.put(key, content)
        return content

    def _produce(route: ModelRoute, prompt: str, mode: str, system: str | None):
        # arity guard: 3-arg monkeypatched stubs must keep working
        if system is None:
            return real(route, prompt, mode)
        return real(route, prompt, mode, system)

    def cached(route: ModelRoute, prompt: str, mode: str = "pr",
               system: str | None = None) -> str:
        sys_prompt = system if system is not None else _system_prompt(mode)
        key = ResponseCache.key(route, sys_prompt, prompt)
        return _fetch(key, lambda: _produce(route, prompt, mode, system))

    def cached_sample(route: ModelRoute, prompt: str, mode: str = "pr",
                      system: str | None = None, slot: int = 0) -> str:
        sys_prompt = system if system is not None else _system_prompt(mode)
        key = ResponseCache.key(route, sys_prompt, prompt) + f"#{slot}"
        return _fetch(key, lambda: _produce(route, prompt, mode, system))

    _an._call_model = cached
    _an._call_sample = cached_sample

    def uninstall() -> None:
        _an._call_model = real
        _an._call_sample = real_sample

    return uninstall


# ---------------------------------------------------------------------------
# metrics — pure functions, unit-tested offline
# ---------------------------------------------------------------------------

def _flag_of(record: dict) -> str:
    return record["flag"]


def _sev_key(record: dict) -> tuple:
    return tuple(sorted(record["severity_counts"].items()))


def determinism_metrics(records: list[dict]) -> dict:
    """Per-case and aggregate verdict stability over N runs.

    agreement_rate = frequency of the MODAL signature (1.0 = every run
    identical). flag_flips = runs whose defect/clean verdict differs from
    the modal verdict. severity_flips = runs whose severity multiset
    differs from the modal one. Error records are EXCLUDED from agreement:
    N identical outages used to score 1.0 (empty signatures agree); a case
    with no successful runs now scores 0.0 fail-closed (errors are counted
    separately and the CLI gate fails the run). The mean is over successful
    runs by design: partial-outage errors neither inflate agreement nor
    count as flips — they ride the errors count and the gate, so a mixed
    run reads 1.0 + N errors rather than a diluted fraction.
    """
    by_case: dict[str, list[dict]] = {}
    for r in records:
        by_case.setdefault(r["case_id"], []).append(r)
    per_case: dict[str, dict] = {}
    for case_id, runs in by_case.items():
        clean = [r for r in runs if not r.get("error")]
        n_err = len(runs) - len(clean)
        if not clean:
            per_case[case_id] = {
                "runs": len(runs),
                "errors": n_err,
                "distinct_signatures": 0,
                "agreement_rate": 0.0,
                "flag_flips": 0,
                "severity_flips": 0,
                "modal_signature": [],
                "signatures_seen": [],
            }
            continue
        sigs = [tuple(map(tuple, r["signature"])) for r in clean]
        modal_sig, modal_n = Counter(sigs).most_common(1)[0]
        modal_flag = Counter(_flag_of(r) for r in clean).most_common(1)[0][0]
        modal_sev = Counter(_sev_key(r) for r in clean).most_common(1)[0][0]
        per_case[case_id] = {
            "runs": len(runs),
            "errors": n_err,
            "distinct_signatures": len(set(sigs)),
            "agreement_rate": modal_n / len(clean),
            "flag_flips": sum(1 for r in clean if _flag_of(r) != modal_flag),
            "severity_flips": sum(1 for r in clean if _sev_key(r) != modal_sev),
            "modal_signature": [list(t) for t in modal_sig],
            "signatures_seen": sorted({json.dumps([list(t) for t in s]) for s in sigs}),
        }
    rates = [c["agreement_rate"] for c in per_case.values()]
    return {
        "per_case": per_case,
        "mean_agreement": sum(rates) / len(rates) if rates else 0.0,
        "min_agreement": min(rates) if rates else 0.0,
        "total_runs": len(records),
        "errors": sum(1 for r in records if r.get("error")),
    }


def recall_metrics(defect_records: list[dict]) -> dict:
    """Case-weighted recall, with counts summarized per defect class.

    Each distinct case counts once and is caught at a bar when at least
    one run has any finding / any actionable finding on that case.
    Class booleans indicate coverage of at least one case, not every case.
    Error records (``flag == "error"``) count as misses: fail-closed, so an
    outage reads as 0/N rather than silently shrinking the denominator.
    Trend rows are only appended from error-free runs (the CLI error gate
    plus the cadence script's ``set -e`` stop a tainted run before render).
    """
    by_class: dict[str, list[dict]] = {}
    for r in defect_records:
        by_class.setdefault(r["defect_class"], []).append(r)
    per_class = {}
    for cls, runs in sorted(by_class.items()):
        by_case: dict[str, list[dict]] = {}
        for record in runs:
            by_case.setdefault(record["case_id"], []).append(record)
        caught_any = sum(any(r["flag"] == "defect" for r in samples) for samples in by_case.values())
        caught_actionable = sum(any(r["actionable"] for r in samples) for samples in by_case.values())
        per_class[cls] = {
            "cases": len(by_case),
            "caught_any": bool(caught_any),
            "caught_actionable": bool(caught_actionable),
            "caught_any_cases": caught_any,
            "caught_actionable_cases": caught_actionable,
        }
    n = sum(c["cases"] for c in per_class.values())
    return {
        "per_class": per_class,
        "recall_any": sum(c["caught_any_cases"] for c in per_class.values()) / n if n else 0.0,
        "recall_actionable": sum(c["caught_actionable_cases"] for c in per_class.values()) / n if n else 0.0,
    }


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


_LAW_NOTE_RULES = ("tests", "testing-quality")


def _is_law_note(finding: dict) -> bool:
    """Coverage-only testing-law note: a tests-family finding asserting
    missing/weak coverage WITHOUT a failure claim. These are law-reading
    noise, not defect claims — they ride their own bar (law_note_rate) so
    actionable_fp_rate measures DEFECT-FINDING ERROR (reliability queue
    item 3: both actionable FPs in the 09-17 baseline were coverage claims
    and inflated the defect-error signal)."""
    if finding.get("rule_id") not in _LAW_NOTE_RULES:
        return False
    return not _failure_claimed(finding.get("message", ""))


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
    return {
        "clean_cases": n,
        "errors": errors,
        "noise_fp_rate": _rate(noise, n),
        "actionable_fp_rate": _rate(actionable, n),
        "law_note_rate": _rate(law_note, n),
        "flagged_case_ids": sorted(cid for cid, runs in measured.items()
                                   if _any_flagged(runs)),
        "noise_by_rule": _noise_by_rule(measured),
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

def _route_overrides(args: argparse.Namespace) -> dict[str, Any]:
    ov: dict[str, Any] = {}
    if args.endpoint:
        ov["endpoint"] = args.endpoint
    if args.model:
        ov["model"] = args.model
    if args.key_env is not None:
        ov["key_env"] = args.key_env
    if args.temperature is not None:
        ov["temperature"] = args.temperature
    if args.max_tokens is not None:
        ov["max_tokens"] = args.max_tokens
    if args.seed is not None:
        ov["seed"] = args.seed
    return ov


def build_config(base_config_path: str | Path,
                 overrides: dict[str, Any] | None = None) -> RepoConfig:
    base = load_config(base_config_path)
    if overrides:
        merged = {**base.model.model_dump(), **overrides}
        route = ModelRoute.model_validate(merged)
        base = base.model_copy(update={"model": route})
    return base


def _guarded_run(case: dict, config: RepoConfig) -> dict:
    try:
        rec = run_case(case, config)
        rec["error"] = ""
        return rec
    except ModelUnavailable as exc:
        return {"case_id": case["id"], "defect_class": case.get("defect_class", ""),
                "kind": "defect" if case.get("defect_class") else "clean",
                "signature": [], "flag": "error", "actionable": False,
                "severity_counts": {}, "findings": [], "error": str(exc)[:200]}
    except Exception as exc:  # noqa: BLE001 — transport-level failures are measured, not fatal
        return {"case_id": case["id"], "defect_class": case.get("defect_class", ""),
                "kind": "defect" if case.get("defect_class") else "clean",
                "signature": [], "flag": "error", "actionable": False,
                "severity_counts": {}, "findings": [], "error": f"{type(exc).__name__}: {exc}"[:200]}


def run_measurement(config: RepoConfig, runs: int = 5,
                    determinism_ids: list[str] | None = None,
                    cache_dir: Path | None = None,
                    out_dir: Path | None = None,
                    corpus_name: str = "v2") -> dict:
    """Full measurement. Determinism lane: N FRESH calls per sample case,
    completely outside the cache (repeats must be independent samples —
    a cached repeat would fabricate stability). Recall/clean lanes: one
    cached call per case (parse + gates always re-run in-process).

    TransportCollector wraps the measurement to capture per-request
    transport evidence from every actual HTTP call.  Cache hits produce
    no transport record — only real HTTP exchanges are observed.
    """
    defect_cases, clean_cases, default_det = _corpus_sets(corpus_name)
    by_id = {c["id"]: c for c in defect_cases + clean_cases}
    sample_ids = determinism_ids or default_det
    vote_n = max(1, min(9, int(getattr(config, "signature_vote_n", 1) or 1)))
    cache = ResponseCache(cache_dir)
    collector = TransportCollector()

    with collector:
        # --- determinism lane: bare calls, no wrapper installed at all ---
        det_records: list[dict] = []
        for cid in sample_ids:
            if cid not in by_id:
                det_records.extend({
                    "case_id": cid, "defect_class": "", "kind": "clean",
                    "signature": [], "flag": "error", "actionable": False,
                    "severity_counts": {}, "findings": [],
                    "error": f"unknown determinism case id: {cid}",
                } for _ in range(runs))
                continue
            case = by_id[cid]
            for _ in range(runs):
                det_records.append(_guarded_run(case, config))
        det = determinism_metrics(det_records)

        # --- recall + clean lanes: honest cache ---
        uninstall = install_cached_call(cache)
        try:
            recall_records = [_guarded_run(c, config) for c in defect_cases]
            clean_records = [_guarded_run(c, config) for c in clean_cases]
        finally:
            uninstall()

    report = {
        "measured_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "corpus": corpus_name,
        "static_checks": bool(config.static_checks),
        "route": {"endpoint": config.model.endpoint, "model": config.model.model,
                  "temperature": config.model.temperature,
                  "seed": config.model.seed, "max_tokens": config.model.max_tokens},
        "determinism": det,
        "recall": recall_metrics(recall_records),
        "false_positives": fp_metrics(clean_records),
        "calibration": severity_calibration(
            [r for r in recall_records + clean_records if not r.get("error")]),
        "confidence_calibration": confidence_calibration(
            [r for r in recall_records + clean_records if not r.get("error")]),
        # Cycle-1: real_calls counts attempted model calls (failed attempts
        # still cost sockets/time); failed_calls breaks out the error share
        # so a dead route no longer reads as full-measure spend. Vote-aware:
        # every sample is a real call (determinism lane = runs * cases *
        # vote_n, cache lane counts per slot); a fully failed record cost
        # all vote_n of its samples (partial sample failures inside a
        # successful vote are invisible here — the same approximation class
        # as multi-route fallback attempts).
        "call_budget": {"real_calls": cache.real_calls + runs * len(sample_ids) * vote_n,
                        "failed_calls": (det["errors"] + sum(
                            1 for r in recall_records + clean_records
                            if r.get("error"))) * vote_n,
                        "cache_hits": cache.hits, "cache_misses": cache.misses},
        "records": {"determinism": det_records, "recall": recall_records,
                    "clean": clean_records},
        # Transport-real evidence: one record per actual HTTP call observed.
        "transport_records": collector.records,
    }
    if out_dir is not None:
        import os
        import tempfile

        out_dir.mkdir(parents=True, exist_ok=True)
        target = out_dir / "reliability-report.json"
        payload = json.dumps(report, indent=2).encode("utf-8")
        fd, tmp_name = tempfile.mkstemp(dir=out_dir, prefix=".reliability-report.", suffix=".tmp")
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp_path, target)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise
    return report


def format_summary(report: dict) -> str:
    lines = []
    r = report["route"]
    lines.append(f"# fl4write reliability report ({r['model']} @ {r['endpoint']}, "
                 f"T={r['temperature']}, seed={r['seed']})")
    d = report["determinism"]
    lines.append(f"\n## Determinism (verdict-signature agreement, N runs/case)\n"
                 f"- mean agreement: {d['mean_agreement']:.1%}  "
                 f"(min across cases: {d['min_agreement']:.1%}, "
                 f"{d['total_runs']} runs, errors: {d['errors']})")
    for cid, c in d["per_case"].items():
        lines.append(f"  - {cid}: {c['agreement_rate']:.1%} agreement, "
                     f"{c['distinct_signatures']} distinct signatures, "
                     f"{c['flag_flips']} flag flips, {c['severity_flips']} severity flips")
    rc = report["recall"]
    lines.append(f"\n## Planted-defect recall\n- any-finding: {rc['recall_any']:.1%}  "
                 f"actionable (Crit/Major): {rc['recall_actionable']:.1%}")
    for cls, c in rc["per_class"].items():
        _, any_n, act_n = _caught_counts(c)
        lines.append(f"  - {cls}: any={any_n}/{c.get('cases', 0)} "
                     f"actionable={act_n}/{c.get('cases', 0)}")
    fp = report["false_positives"]
    lines.append(f"\n## False positives (clean diffs)\n- noise: {fp['noise_fp_rate']:.1%}  "
                 f"actionable defect-claims: {fp['actionable_fp_rate']:.1%} "
                 f"({fp['clean_cases']} clean cases; flagged: {', '.join(fp['flagged_case_ids']) or 'none'})")
    if fp.get("noise_by_rule"):
        lines.append("- noise by rule: " + ", ".join(
            f"{rule}={n}" for rule, n in fp["noise_by_rule"].items()))
    if fp.get("law_note_rate") is not None:
        lines.append(f"- coverage-only law notes (excluded from actionable bar): "
                     f"{fp['law_note_rate']:.1%}")
    cal = report["calibration"]
    lines.append(f"\n## Honest uncertainty\n- numeric confidence emitted by product: "
                 f"{cal['confidence_field_emitted']}")
    cc = report.get("confidence_calibration") or {}
    if cc.get("n_with_confidence"):
        lines.append(f"- confidence ECE (5 bins, path-level labels): {cc['ece']}  "
                     f"(emitted on {cc['n_with_confidence']}/{cc['n_findings']} "
                     f"findings, rate {cc['emitted_rate']:.1%})")
        for b in cc.get("bins", []):
            if b["n"]:
                lines.append(f"  - [{b['lo']:.1f},{b['hi']:.1f}]: n={b['n']} "
                             f"mean_conf={b['mean_confidence']} "
                             f"precision={b['empirical_precision']}")
    else:
        lines.append("- confidence ECE: NO confidence data (a --max-ece gate "
                     "cannot pass without it)")
    lines.append(f"- labeling: {cal['labeling']}")
    for sev, row in cal["table"].items():
        p = f"{row['precision']:.1%}" if row["precision"] is not None else "n/a"
        lines.append(f"  - {sev}: n={row['n']} tp={row['tp']} fp={row['fp']} precision={p}")
    lines.append(f"\ncall budget: {report['call_budget']}")
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="fl4write.reliability",
                                 description="measure review reliability "
                                 "(determinism / recall / FP / calibration)")
    ap.add_argument("--config", required=True, help="base repo yaml (review rules "
                    "+ severity vocab are taken from it)")
    ap.add_argument("--endpoint", help="override model endpoint")
    ap.add_argument("--model", help="override model name")
    ap.add_argument("--key-env", help="override key env var (empty string = no auth)")
    ap.add_argument("--temperature", type=float, help="override temperature")
    ap.add_argument("--max-tokens", type=int, help="override max_tokens")
    ap.add_argument("--seed", type=int, help="set a generation seed")
    ap.add_argument("--runs", type=int, default=5, help="determinism runs per case (>=2)")
    ap.add_argument("--vote-n", type=int, default=None,
                    help="override config.signature_vote_n (posted-findings "
                    "best-of-N modal; 1 = single-shot)")
    ap.add_argument("--corpus", choices=("v2", "v3", "all"), default="v2",
                    help="corpus to evaluate (default: v2)")
    ap.add_argument("--static-checks", action=argparse.BooleanOptionalAction, default=None,
                    help="enable/disable deterministic MP1-MP9 static checks")
    ap.add_argument("--out", default=None, help="report output dir (default "
                    "~/.fl4write/reliability)")
    ap.add_argument("--cache-dir", default=None, help="response cache dir "
                    "(default ~/.fl4write/rel-cache; 'none' disables)")
    ap.add_argument("--min-determinism", type=float, default=None,
                    help="regression gate: fail exit 1 below this agreement")
    ap.add_argument("--min-recall", type=float, default=None,
                    help="regression gate: fail exit 1 below this actionable recall")
    ap.add_argument("--max-actionable-fp", type=float, default=None,
                    help="regression gate: fail exit 1 above this actionable FP rate")
    ap.add_argument("--max-ece", type=float, default=None,
                    help="regression gate: fail exit 1 above this confidence ECE "
                    "(fail-closed: no confidence data = gate fails)")
    return ap


def _validate_args(ap: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    """Reject out-of-range CLI values (argparse exit 2) before any model call."""
    if args.runs < 2:
        ap.error("--runs must be >= 2 (stability needs repeats)")
    for flag, val in (
        ("--min-determinism", args.min_determinism),
        ("--min-recall", args.min_recall),
        ("--max-actionable-fp", args.max_actionable_fp),
        ("--max-ece", args.max_ece),
    ):
        if val is not None and (not math.isfinite(val) or not (0.0 <= val <= 1.0)):
            ap.error(f"{flag} must be a finite number in [0.0, 1.0], got {val!r}")


def _measurement_error_gates(report: dict) -> list[str]:
    """One failed gate per lane holding error records (fail-closed: an
    outage is never a passing measurement)."""
    failed_gates = []
    for lane, records in report["records"].items():
        errors = sum(1 for record in records
                     if record.get("error") or record.get("flag") == "error")
        if errors:
            failed_gates.append(f"{lane} measurement errors: {errors}/{len(records)}")
    return failed_gates


def _threshold_gates(report: dict, args: argparse.Namespace) -> list[str]:
    """Optional regression gates set from a recorded baseline."""
    failed_gates: list[str] = []
    if args.min_determinism is not None \
            and report["determinism"]["mean_agreement"] < args.min_determinism:
        failed_gates.append(f"determinism {report['determinism']['mean_agreement']:.1%} "
                            f"< {args.min_determinism:.1%}")
    if args.min_recall is not None \
            and report["recall"]["recall_actionable"] < args.min_recall:
        failed_gates.append(f"recall {report['recall']['recall_actionable']:.1%} "
                            f"< {args.min_recall:.1%}")
    if args.max_actionable_fp is not None \
            and report["false_positives"]["actionable_fp_rate"] > args.max_actionable_fp:
        failed_gates.append(f"actionable-FP {report['false_positives']['actionable_fp_rate']:.1%} "
                            f"> {args.max_actionable_fp:.1%}")
    if args.max_ece is not None:
        _ece = (report.get("confidence_calibration") or {}).get("ece")
        if _ece is None:
            failed_gates.append(f"confidence ECE: no confidence data "
                                f"(gate {args.max_ece} cannot pass fail-closed)")
        elif _ece > args.max_ece:
            failed_gates.append(f"confidence ECE {_ece} > {args.max_ece}")
    return failed_gates


def main(argv: list[str] | None = None) -> int:
    ap = _build_parser()
    args = ap.parse_args(argv)
    _validate_args(ap, args)

    config = build_config(args.config, _route_overrides(args))
    if args.vote_n is not None:
        config = config.model_copy(
            update={"signature_vote_n": max(1, min(9, args.vote_n))})
    if args.static_checks is not None:
        config = config.model_copy(update={"static_checks": args.static_checks})
    out_dir = Path(args.out) if args.out else Path.home() / ".fl4write" / "reliability"
    cache_dir = None if (args.cache_dir == "none") else (
        Path(args.cache_dir) if args.cache_dir else Path.home() / ".fl4write" / "rel-cache")
    report = run_measurement(config, runs=args.runs, cache_dir=cache_dir,
                             out_dir=out_dir, corpus_name=args.corpus)
    print(format_summary(report))
    print(f"\nreport: {out_dir / 'reliability-report.json'}")

    failed_gates = _measurement_error_gates(report) + _threshold_gates(report, args)
    if failed_gates:
        print("RELIABILITY GATES FAILED: " + "; ".join(failed_gates), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
