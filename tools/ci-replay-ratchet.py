#!/usr/bin/env python3
"""Offline reliability-replay ratchet over sanitized v3 transcripts."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from fl4write import analyzer_gates, comorbidity, config, reliability  # noqa: E402
from fl4write.diff_texts import _diff_path_texts  # noqa: E402
from fl4write.models import Finding  # noqa: E402
from fl4write.reliability_corpus_v3 import CLEAN_CASES_V3, DEFECT_CASES_V3  # noqa: E402
from fl4write.telemetry import TelemetryCustodyError  # noqa: E402
from fl4write.writeguard import OutOfBoundsWrite  # noqa: E402


def _eval_config() -> config.RepoConfig:
    return config.RepoConfig.model_validate({
        "repo": "eval/reliability",
        "forges": {
            "forgejo": {
                "role": "primary",
                "api_base": "https://git.kyanitelabs.tech/api/v1",
                "token_env": "CODESITTER_FORGEJO_TOKEN",
            }
        },
        "model": {"endpoint": "http://127.0.0.1:8908/v1/chat/completions", "model": "replay", "key_env": ""},
        "review": {
            "security": "s", "security-threat": "s", "api-services": "a",
            "testing-quality": "t", "tests": "t", "secrets-config": "s", "observability": "o",
        },
        "severity_vocab": ["Critical", "Major", "Minor", "Nit"],
        "static_checks": True,
        # this repository's law, mirrored from fl4write.fl4write.yaml: the v3 clean
        # counterpart of mp1 is ABOUT these guard exceptions
        "static_guard_exceptions": ["OutOfBoundsWrite", "TelemetryCustodyError"],
        "static_guard_bases": ["RuntimeError"],
    })


def _synth_diff(files: dict[str, str]) -> str:
    chunks: list[str] = []
    for rel, body in sorted(files.items()):
        lines = body.splitlines()
        chunks.extend([f"diff --git a/{rel} b/{rel}", "--- /dev/null", f"+++ b/{rel}", f"@@ -0,0 +1,{len(lines)} @@"])
        chunks.extend(f"+{ln}" for ln in lines)
    return "\n".join(chunks) + "\n"


def _replay_lane(records: list[dict[str, Any]], cases_by_id: dict[str, dict[str, Any]], cfg: config.RepoConfig) -> list[dict[str, Any]]:
    """Frozen model transcripts + live static checks, through the same
    severity ceilings the product applies. The fixture carries no gatekeeper
    transcript, so this lane is PRE-gatekeeper and says so on every record."""
    out: list[dict[str, Any]] = []
    for rec in records:
        case = cases_by_id[rec["case_id"]]
        model_fs = [Finding.model_validate(f) for f in rec.get("findings", [])]
        diff_text = _synth_diff(case["files"])
        actionable_pre_ceiling = any(f.severity in ("Critical", "Major") for f in model_fs)
        # The product path hands the ceilings the hunk text the model saw
        # (analyzer._analyze_once); the replay must too, or a gate that reads
        # the source is invisible here and the replay under-reports.
        analyzer_gates.apply_severity_ceilings(model_fs, cfg, "pr", _diff_path_texts(diff_text), diff_text)
        seen = {(f.path, f.line, f.message) for f in model_fs}
        static_fs: list[Finding] = []
        for sh in comorbidity.scan_diff(diff_text, cfg):
            key = (sh.path, sh.line, sh.message)
            if key not in seen:
                seen.add(key)
                static_fs.append(sh)
        rows: list[dict[str, Any]] = []
        for source, group in (("model", model_fs), ("static", static_fs)):
            for f in group:
                row = f.model_dump()
                row["source"] = source
                if case.get("defect_class"):
                    row["hits_planted"] = reliability.finding_hits_planted(row, case)
                rows.append(row)
        out.append({
            **rec,
            "findings": rows,
            "flag": "defect" if rows else "clean",
            "actionable": any(r["severity"] in ("Critical", "Major") for r in rows),
            "actionable_pre_ceiling": actionable_pre_ceiling,
            "gatekeeper": {"applied": False, "dropped": 0, "failed_open": False,
                           "note": "offline replay: the fixture has no gatekeeper transcript"},
            **(reliability._planted_fields(rows) if case.get("defect_class") else {}),
        })
    return out


def measure_replay(fixture: dict[str, Any]) -> dict[str, Any]:
    """Measure live static v3 checks plus offline replay over frozen findings."""
    cfg = _eval_config()
    defect_caught = sum(1 for c in DEFECT_CASES_V3 if comorbidity.scan_diff(_synth_diff(c["files"]), cfg))
    clean_fp = sum(1 for c in CLEAN_CASES_V3 if comorbidity.scan_diff(_synth_diff(c["files"]), cfg))
    cases_by_id = {c["id"]: c for c in DEFECT_CASES_V3 + CLEAN_CASES_V3}
    recall_recs = _replay_lane(fixture["recall"], cases_by_id, cfg)
    clean_recs = _replay_lane(fixture["clean"], cases_by_id, cfg)
    rm = reliability.recall_metrics(recall_recs)
    fp = reliability.fp_metrics(clean_recs)
    crit_major_fp = sum(
        1 for rec in clean_recs for f in rec["findings"] if f.get("severity") in ("Critical", "Major")
    )
    if rm["recall_planted_actionable"] is None:
        raise ValueError("replay lane could not score the planted bar on every v3 defect case")
    return {
        "static_defect_recall": round(defect_caught / len(DEFECT_CASES_V3), 4),
        "static_clean_fp": clean_fp,
        # Upper bound (any Critical/Major anywhere): kept so the ratchet still
        # sees a model that stops finding anything actionable at all.
        "replay_recall_actionable": round(float(rm["recall_actionable"]), 4),
        # The honest bar, same frozen transcripts: a catch names the planted
        # location and mechanism. Static + model, after the severity ceilings.
        "replay_recall_planted_actionable": round(float(rm["recall_planted_actionable"]), 4),
        "replay_recall_planted_actionable_model": round(float(
            rm["planted_by_source"]["model"]["recall_actionable"] or 0.0), 4),
        "replay_recall_planted_actionable_static": round(float(
            rm["planted_by_source"]["static"]["recall_actionable"] or 0.0), 4),
        "replay_gate": ("pre-gatekeeper (offline; the fixture has no gatekeeper transcript); "
                        "transcripts were produced under PR titles that leaked the case id"),
        "replay_clean_crit_major_findings": crit_major_fp,
        # Case level, from the same fp_metrics the cadence report gates on:
        # the numerator, its denominator, and Critical findings as a count.
        "replay_clean_actionable_fp_cases": round(fp["actionable_fp_rate"] * fp["clean_cases"]),
        "replay_clean_critical_findings": sum(
            1 for rec in clean_recs for f in rec["findings"] if f.get("severity") == "Critical"
        ),
        "replay_clean_cases": fp["clean_cases"],
        # Before the severity ceilings, so the ceilings' work is visible:
        # the same transcripts, any Critical/Major model finding.
        "replay_clean_actionable_fp_cases_pre_ceiling": sum(
            1 for rec in clean_recs if rec.get("actionable_pre_ceiling")),
        "replay_clean_actionable_fp_cases_model": fp.get("actionable_fp_cases_model", 0),
        "replay_clean_actionable_fp_cases_static": fp.get("actionable_fp_cases_static", 0),
    }


def compare_replay(measured: dict[str, Any], baseline: dict[str, Any]) -> list[str]:
    """Bidirectional check: fail on regressions AND unrecorded FP reductions."""
    problems: list[str] = []
    for key in ("static_defect_recall", "replay_recall_actionable",
                "replay_recall_planted_actionable", "replay_recall_planted_actionable_model"):
        got, cap = float(measured[key]), float(baseline[key])
        if got < cap:
            problems.append(f"{key}: {got:.4f} < baseline {cap:.4f} (recall regression)")
        elif got > cap:
            problems.append(f"{key}: {got:.4f} > baseline {cap:.4f} — raise baseline")
    for key in ("static_clean_fp", "replay_clean_crit_major_findings",
                "replay_clean_actionable_fp_cases", "replay_clean_critical_findings",
                "replay_clean_actionable_fp_cases_pre_ceiling"):
        got, cap = int(measured[key]), int(baseline[key])
        if got > cap:
            problems.append(f"{key}: {got} > baseline {cap} (false-positive regression)")
        elif got < cap:
            problems.append(f"{key}: {got} < baseline {cap} — lower baseline in this PR")
    # The denominator is not a count to drive down: removing a clean case
    # (a false-positive one especially) lowers the rate without fixing anything.
    got, cap = int(measured["replay_clean_cases"]), int(baseline["replay_clean_cases"])
    if got < cap:
        problems.append(f"replay_clean_cases: {got} < baseline {cap} — the clean denominator shrank; "
                        "that is not a reduction. Restore the cases, or edit the baseline with the reason")
    elif got > cap:
        problems.append(f"replay_clean_cases: {got} > baseline {cap} — clean cases added; raise the baseline")
    return problems


# The standing absolute bar for actionable false positives on clean fixtures.
# tools/reliability-cadence.sh passes the same number to the live report.
ABSOLUTE_MAX_ACTIONABLE_FP = 0.4


def absolute_target(measured: dict[str, Any], bar: float = ABSOLUTE_MAX_ACTIONABLE_FP) -> str:
    """One line saying whether the replay meets the absolute bar. The ratchet
    pins the clean-lane case rate so it cannot move unnoticed; a pinned rate
    is not a met target, and this line keeps the two apart."""
    cases = int(measured["replay_clean_actionable_fp_cases"])
    total = int(measured["replay_clean_cases"])
    if not total:
        # no clean case, no rate: an empty denominator is unknown, never 0.000
        return ("replay absolute target (reported, not gated): actionable false positives on clean "
                "fixtures 0/0: UNKNOWN — no clean case measured; never read as zero")
    rate = cases / total
    verdict = "met" if rate <= bar else "NOT MET"
    return (f"replay absolute target (reported, not gated): actionable false positives on clean "
            f"fixtures {cases}/{total} = {rate:.3f} against <= {bar:.2f}: {verdict}")


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=".replay-base.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except (OutOfBoundsWrite, TelemetryCustodyError):
        raise
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline reliability replay ratchet.")
    parser.add_argument("--fixture", type=Path, default=Path("tests/fixtures/reliability_replay_v3.json"))
    parser.add_argument("--baseline", type=Path, default=Path("tools/ci-replay-baseline.json"))
    parser.add_argument("--write", action="store_true", help="Stamp measured metrics into baseline JSON")
    args = parser.parse_args(argv)
    try:
        fixture = json.loads(args.fixture.read_text(encoding="utf-8"))
        measured = measure_replay(fixture)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"replay ratchet FAIL: {exc}", file=sys.stderr)
        return 1
    if args.write:
        _atomic_write_json(args.baseline, measured)
        print(f"replay baseline stamped: {measured}")
        return 0
    try:
        baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"replay ratchet FAIL: unreadable baseline: {exc}", file=sys.stderr)
        return 1
    problems = compare_replay(measured, baseline)
    print(absolute_target(measured))
    if problems:
        for msg in problems:
            print(f"replay ratchet FAIL: {msg}", file=sys.stderr)
        return 1
    print(f"replay ratchet ok: {measured}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
