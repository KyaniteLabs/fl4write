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
   Those two bars are UPPER BOUNDS (any finding counts). The honest bar is
   ``recall_planted_*``: a catch must name the planted location and
   mechanism (reliability_planted); model-only and static-only are reported
   apart. The harness runs the production gate (gatekeeper) when enabled and
   records what it dropped.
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
after first run) plus one gatekeeper call per case that still has model
findings after grounding when config.gatekeeper is on (cached the same way).
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import math
import sys
import time
from collections import Counter
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from . import reliability_corpus as corpus
from . import gatekeeper
from .analyzer import ModelUnavailable, analyze
from .analyzer import verdict_signature  # canonical home: analyzer (re-export)
from .config import ModelRoute, RepoConfig, load_config
from .models import Finding, PullRequest
from .reliability_planted import (  # noqa: F401  (planted scoring lives with the labels)
    PLANTED_LINE_WINDOW,
    _planted_fields,
    _planted_summary,
    finding_at_planted_location,
    finding_hits_planted,
    planted_label,
)
from .reliability_planted import _group_by_case, _planted_case_counts
from .reliability_fp import fp_metrics  # noqa: F401  (re-export: tests and the ratchet import it here)

# Transport evidence, serving identity, receipt building and the raw-response
# cache live in sibling modules; re-exported here so
# `from fl4write.reliability import ...` (tests, tools/reliability-cadence.sh)
# keeps working.
from .reliability_cache import (  # noqa: F401  (re-export)
    ResponseCache,
    install_cached_call,
)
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

# One constant title for every case. The case id used to ride here
# ("eval: v3-clean-mp1-propagates-guards") and the frozen fixture shows the
# model quoting it back: the title told the model the answer.
EVAL_PR_TITLE = "eval: review this change"


def _pr() -> PullRequest:
    return PullRequest(forge="forgejo", number=1, repo="eval/reliability",
                       title=EVAL_PR_TITLE, head_sha="0" * 40)


def _corpus_sets(corpus_name: str) -> tuple[list[dict], list[dict], list[str]]:
    from .reliability_corpus_v3 import CLEAN_CASES_V3, DEFECT_CASES_V3  # noqa: PLC0415

    from .reliability_corpus_v2 import FROZEN_CLEAN_CASES_V2, FROZEN_DEFECT_CASES_V2  # noqa: PLC0415

    v3_det = ["v3-mp1-silent-except", "v3-mp2-raw-urlopen", "v3-clean-mp1-propagates-guards"]
    if corpus_name == "v2":
        # the frozen v2 (50 defects + 31 clean), not the 20+21 v1 lists it
        # used to return under this name
        return (list(FROZEN_DEFECT_CASES_V2), list(FROZEN_CLEAN_CASES_V2),
                list(corpus.DETERMINISM_SAMPLE))
    if corpus_name == "v3":
        return list(DEFECT_CASES_V3), list(CLEAN_CASES_V3), v3_det
    if corpus_name == "all":
        return (list(FROZEN_DEFECT_CASES_V2) + list(DEFECT_CASES_V3),
                list(FROZEN_CLEAN_CASES_V2) + list(CLEAN_CASES_V3),
                list(corpus.DETERMINISM_SAMPLE) + v3_det)
    if corpus_name == "history":
        from .reliability_history import history_cases  # noqa: PLC0415

        defects, cleans = history_cases()
        return defects, cleans, []  # no determinism sample: the lane is opt-in
    if corpus_name == "swebench":
        from .reliability_history import external_cases  # noqa: PLC0415

        defects, cleans = external_cases("swebench")
        return defects, cleans, []
    raise ValueError(f"unknown corpus: {corpus_name!r}")


def _production_gate(model_findings: list[Finding], config: RepoConfig) -> tuple[list[Finding], dict]:
    """The production gate step for the model's findings
    (engine_steps._gate_findings): through the gatekeeper when it is enabled.
    Returns (kept model findings, receipt). Pinned equal to engine_steps by
    test_grader_honesty; the harness must not post-findings-filter less than
    the product does."""
    if not model_findings or not config.gatekeeper:
        return list(model_findings), {"applied": False, "dropped": 0, "failed_open": False}
    kept, dropped, failed_open = gatekeeper.filter_findings(list(model_findings), config)
    return kept, {"applied": True, "dropped": dropped, "failed_open": failed_open}


def run_case(case: dict, config: RepoConfig) -> dict:
    """One analyze() call on one corpus case through the product path
    (analyze -> production gate -> static checks) -> a verdict record.

    Every finding row carries ``source`` (model/static); on defect cases it
    also carries ``hits_planted`` (reliability_planted). Raises only what
    analyze raises (ModelUnavailable after all routes fail); transport errors
    are part of the measurement, never hidden.
    """
    diff_files, diff_text = corpus.build_case_diff(case)
    doc = analyze(_pr(), diff_files, diff_text, config)
    model_findings = list(doc.findings)
    static_findings: list[Finding] = []
    if config.static_checks:
        from . import comorbidity  # noqa: PLC0415

        static_findings = list(comorbidity.scan_diff(diff_text, config,
                                                     whole_file=config.comorbidity_sweep))
    actionable_pre_gate = any(f.severity in ACTIONABLE for f in model_findings + static_findings)
    gated, gate_receipt = _production_gate(model_findings, config)
    tagged: list[tuple[Finding, str]] = [(f, "model") for f in gated]
    seen = {(f.path, f.line, f.message) for f in gated}
    for sf in static_findings:
        key = (sf.path, sf.line, sf.message)
        if key not in seen:
            seen.add(key)
            tagged.append((sf, "static"))
    findings = [f for f, _ in tagged]
    label = planted_label(case)
    rows = []
    for f, source in tagged:
        row = {"rule_id": f.rule_id, "severity": f.severity, "path": f.path,
               "line": f.line, "message": f.message[:160],
               "confidence": f.confidence, "source": source}
        if label is not None:
            row["hits_planted"] = finding_hits_planted(row, case)
            row["hits_location"] = finding_at_planted_location(row, case)
        rows.append(row)
    rec = {
        "case_id": case["id"],
        "defect_class": case.get("defect_class", ""),
        "kind": "defect" if case.get("defect_class") else "clean",
        "signature": [list(t) for t in verdict_signature(findings)],
        "flag": "defect" if findings else "clean",
        "actionable": any(f.severity in ACTIONABLE for f in findings),
        "actionable_pre_gate": actionable_pre_gate,
        "gatekeeper": gate_receipt,
        "severity_counts": dict(Counter(f.severity for f in findings)),
        "findings": rows,
    }
    if label is not None:
        rec.update(_planted_fields(rows))
    return rec


# verdict_signature lives in analyzer (the post-time signature-vote needs
# the same identity); it is re-exported above for harness callers.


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
    per_class = {cls: _class_row(runs) for cls, runs in sorted(by_class.items())}
    n = sum(c["cases"] for c in per_class.values())
    return {
        "per_class": per_class,
        # UPPER BOUNDS, kept for trend comparability: any finding / any
        # Critical-or-Major finding counts, whatever it is about.
        "recall_any": sum(c["caught_any_cases"] for c in per_class.values()) / n if n else 0.0,
        "recall_actionable": sum(c["caught_actionable_cases"] for c in per_class.values()) / n if n else 0.0,
        **_planted_summary(defect_records, by_class, n),
    }


def _class_row(runs: list[dict]) -> dict:
    by_case = _group_by_case(runs)
    caught_any = sum(any(r["flag"] == "defect" for r in samples) for samples in by_case.values())
    caught_actionable = sum(any(r["actionable"] for r in samples) for samples in by_case.values())
    p_any, p_act, labelled = _planted_case_counts(by_case)
    return {
        "cases": len(by_case),
        "caught_any": bool(caught_any),
        "caught_actionable": bool(caught_actionable),
        "caught_any_cases": caught_any,
        "caught_actionable_cases": caught_actionable,
        "planted_any_cases": p_any,
        "planted_actionable_cases": p_act,
        "planted_labelled_cases": labelled,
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


@contextmanager
def _reasoning_recorder(out_dir: Path | None):
    """Keep every live exchange's reasoning trace beside the report
    (``reasoning-traces.jsonl``): prompt, system, the server's reasoning and
    the final content, with the gatekeeper's exchanges marked. Live calls
    only — a cache hit serves the content without re-running the model and
    has no trace to keep."""
    if out_dir is None:
        yield
        return
    from . import analyzer as _an  # noqa: PLC0415

    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "reasoning-traces.jsonl"

    def _row(exchange: dict) -> None:
        env_raw = exchange.get("envelope")
        env: dict = env_raw if isinstance(env_raw, dict) else {}
        choices_raw = env.get("choices")
        raw_choices: list = choices_raw if isinstance(choices_raw, list) else []
        first = raw_choices[0] if raw_choices else {}
        choice: dict = first if isinstance(first, dict) else {}
        message_raw = choice.get("message")
        msg: dict = message_raw if isinstance(message_raw, dict) else {}
        row = {
            "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "model": exchange.get("model"), "mode": exchange.get("mode"),
            "gate": exchange.get("system") is not None,
            "finish_reason": choice.get("finish_reason"), "usage": env.get("usage"),
            "prompt_sha256": hashlib.sha256(exchange["prompt"].encode("utf-8")).hexdigest(),
            "prompt": exchange["prompt"], "system": exchange.get("system"),
            "reasoning": msg.get("reasoning_content"), "content": msg.get("content"),
        }
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(row) + "\n")

    previous = _an._RESPONSE_RECORDER
    _an._RESPONSE_RECORDER = _row
    try:
        yield
    finally:
        _an._RESPONSE_RECORDER = previous


def _guarded_run(case: dict, config: RepoConfig) -> dict:
    try:
        rec = run_case(case, config)
        rec["error"] = ""
        return rec
    except ModelUnavailable as exc:
        return {**_error_record(case), "error": str(exc)[:200]}
    except Exception as exc:  # noqa: BLE001 — transport-level failures are measured, not fatal
        return {**_error_record(case), "error": f"{type(exc).__name__}: {exc}"[:200]}


def _error_record(case: dict) -> dict:
    """An errored defect case is a labelled miss (fail-closed), never an
    unlabelled case that would make the planted bar UNKNOWN."""
    rec = {"case_id": case["id"], "defect_class": case.get("defect_class", ""),
           "kind": "defect" if case.get("defect_class") else "clean",
           "signature": [], "flag": "error", "actionable": False,
           "actionable_pre_gate": False,
           "gatekeeper": {"applied": False, "dropped": 0, "failed_open": False},
           "severity_counts": {}, "findings": []}
    if planted_label(case) is not None:
        rec.update(_planted_fields([]))
    return rec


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
    sample_ids = default_det if determinism_ids is None else determinism_ids
    vote_n = max(1, min(9, int(getattr(config, "signature_vote_n", 1) or 1)))
    cache = ResponseCache(cache_dir)
    collector = TransportCollector()

    with collector, _reasoning_recorder(out_dir):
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
        det = determinism_metrics(det_records) if sample_ids else {
            "skipped": True, "mean_agreement": None, "min_agreement": None,
            "total_runs": 0, "errors": 0, "per_case": {}}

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
    if d.get("skipped") or d.get("mean_agreement") is None:
        lines.append("\n## Determinism (verdict-signature agreement)\n- SKIPPED (--no-determinism): "
                     "no stability claim is made for this run")
    else:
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
                 f"actionable (Crit/Major): {rc['recall_actionable']:.1%}  "
                 f"(upper bound: any finding counts, whatever it is about)")
    planted = rc.get("recall_planted_actionable")
    if planted is None:
        lines.append(f"- planted-defect actionable recall: UNKNOWN — "
                     f"{rc.get('planted_unlabeled_cases', 0)} case(s) carry no planted-hit data "
                     f"(a --min-recall gate cannot pass)")
    else:
        bs = rc.get("planted_by_source", {})
        counts = rc.get("planted_counts", {})
        act = counts.get("actionable") or {}
        ci = act.get("wilson95")
        lines.append(f"- planted-defect actionable recall: {planted:.1%} "
                     f"({act.get('caught')}/{act.get('labelled')}"
                     + (f", 95% Wilson {ci[0]:.1%}–{ci[1]:.1%}" if ci else "") + ")  "
                     f"any: {(rc.get('recall_planted_any') or 0.0):.1%}  "
                     f"(a catch names the planted location and mechanism)")
        loc = rc.get("recall_planted_location_actionable")
        loc_c = counts.get("location_actionable") or {}
        if loc is not None:
            lci = loc_c.get("wilson95")
            lines.append(f"- location-only bar (any actionable finding on a line the fix changed): "
                         f"{loc:.1%} ({loc_c.get('caught')}/{loc_c.get('labelled')}"
                         + (f", 95% Wilson {lci[0]:.1%}–{lci[1]:.1%}" if lci else "") + ")")
        lines.append(f"  - model-only: {(bs.get('model', {}).get('recall_actionable') or 0.0):.1%}  "
                     f"static-only: {(bs.get('static', {}).get('recall_actionable') or 0.0):.1%}")
    for cls, c in rc["per_class"].items():
        _, any_n, act_n = _caught_counts(c)
        lines.append(f"  - {cls}: any={any_n}/{c.get('cases', 0)} "
                     f"actionable={act_n}/{c.get('cases', 0)} "
                     f"planted={c.get('planted_actionable_cases', 0)}/{c.get('cases', 0)}")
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
    ap.add_argument("--corpus", choices=("v2", "v3", "all", "history", "swebench"), default="v2",
                    help="corpus to evaluate (default: v2; history = this repository's own fix commits; "
                         "swebench = real fixes across 12 popular Python repositories, built by "
                         "tools/build-history-corpus.py)")
    ap.add_argument("--no-determinism", action="store_true",
                    help="skip the determinism lane: it is a property of the model, not the corpus — "
                         "measure it once; --min-determinism then fails closed")
    ap.add_argument("--static-checks", action=argparse.BooleanOptionalAction, default=None,
                    help="enable/disable deterministic MP1-MP9 static checks")
    ap.add_argument("--out", default=None, help="report output dir (default "
                    "~/.fl4write/reliability)")
    ap.add_argument("--cache-dir", default=None, help="response cache dir "
                    "(default ~/.fl4write/rel-cache; 'none' disables)")
    ap.add_argument("--min-determinism", type=float, default=None,
                    help="regression gate: fail exit 1 below this agreement")
    ap.add_argument("--min-recall", type=float, default=None,
                    help="regression gate: fail exit 1 below this PLANTED-defect actionable "
                         "recall (a catch must name the planted defect); UNKNOWN fails closed")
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
    if args.min_determinism is not None and report["determinism"].get("mean_agreement") is None:
        failed_gates.append(f"determinism SKIPPED (--no-determinism) — "
                            f"--min-determinism {args.min_determinism:.1%} cannot pass fail-closed")
    if args.min_determinism is not None \
            and report["determinism"].get("mean_agreement") is not None \
            and report["determinism"]["mean_agreement"] < args.min_determinism:
        failed_gates.append(f"determinism {report['determinism']['mean_agreement']:.1%} "
                            f"< {args.min_determinism:.1%}")
    if args.min_recall is not None:
        planted = report["recall"].get("recall_planted_actionable")
        if planted is None:
            failed_gates.append(
                f"recall: planted-defect actionable recall UNKNOWN "
                f"({report['recall'].get('planted_unlabeled_cases', '?')} case(s) without "
                f"planted-hit data) — --min-recall {args.min_recall:.1%} cannot pass fail-closed")
        elif planted < args.min_recall:
            failed_gates.append(f"planted-defect actionable recall {planted:.1%} "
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
                             out_dir=out_dir, corpus_name=args.corpus,
                             determinism_ids=[] if args.no_determinism else None)
    print(format_summary(report))
    print(f"\nreport: {out_dir / 'reliability-report.json'}")

    failed_gates = _measurement_error_gates(report) + _threshold_gates(report, args)
    if failed_gates:
        print("RELIABILITY GATES FAILED: " + "; ".join(failed_gates), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
