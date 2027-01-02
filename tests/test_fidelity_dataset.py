"""Integrity, sanitization, and §4.4 strata pins for the real fidelity_labels_v1 dataset.

Does NOT assert an accuracy threshold: Wayfinder gates nothing until a recorded
baseline and ratified bar exist (docs/QUALITY-LOOP.md §4.2, §4.4).
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from fl4write.fidelity.metrics import evaluate, require_row, score_row

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = REPO_ROOT / "tests" / "fixtures"
LABELS = FIXTURES / "fidelity_labels_v1.jsonl"
MANIFEST = FIXTURES / "fidelity_labels_v1.manifest.json"
VALID_LABELS = frozenset({"met", "partial", "dropped", "unverifiable", "not_claimed"})
LEAK_PATTERNS = (
    r"[\w.+-]+@[\w-]+\.[\w.]+",
    r"https?://",
    r"\b(?:ghp|gho|github_pat|xox[bp])_\w+",
    r"\b[\w-]+\.(?:com|io|org|net|dev|tech|local|internal)\b",
    r"/Users/",
    r"/home/",
)


def _load() -> tuple[list[str], list[dict[str, Any]], dict[str, Any]]:
    raw = LABELS.read_bytes()
    lines = raw.decode("utf-8").splitlines()
    rows = [json.loads(line) for line in lines if line.strip()]
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    return lines, rows, manifest


def test_real_dataset_manifest_pins_hashes_and_provenance():
    raw_sha = hashlib.sha256(LABELS.read_bytes()).hexdigest()
    lines, rows, manifest = _load()
    non_empty_lines = [line for line in lines if line.strip()]
    assert manifest["schema"] == "fl4write.fidelity-labels/v1"
    assert manifest["synthetic"] is False
    assert manifest["adjudicated"] is True
    assert manifest["dataset_sha256"] == raw_sha
    assert len(manifest["labelers"]) == 2 and manifest["labelers"][0] != manifest["labelers"][1]
    assert manifest["adjudicator"] and manifest["adjudicator"] not in manifest["labelers"]
    ir = manifest["inter_rater"]
    assert ir["cohens_kappa"] >= 0.6
    assert 0.0 <= ir["raw_agreement"] <= 1.0
    assert ir["requirements_compared"] == sum(len(row["requirements"]) for row in rows)
    assert [entry["id"] for entry in manifest["rows"]] == [row["id"] for row in rows]
    assert [entry["sha256"] for entry in manifest["rows"]] == [
        hashlib.sha256(line.encode("utf-8")).hexdigest() for line in non_empty_lines
    ]


def _count_strata(rows: list[dict[str, Any]]) -> dict[str, int]:
    counts = {
        "rows": len(rows), "calibration": 0, "held_out": 0, "linked": 0,
        "prose_only": 0, "with_acceptance_criteria": 0, "body_empty_or_le80": 0,
        "multi_pr_pairs": 0, "multi_pr_groups": 0,
    }
    groups: set[str] = set()
    for row in rows:
        counts[row["split"]] += 1
        if row["request_source"] == "linked":
            counts["linked"] += 1
        counts["with_acceptance_criteria" if row.get("checklist") else "prose_only"] += 1
        if len((row.get("pr_body") or "").strip()) <= 80:
            counts["body_empty_or_le80"] += 1
        if row.get("multi_pr"):
            counts["multi_pr_pairs"] += 1
            groups.add(row["multi_pr"]["group"])
    counts["multi_pr_groups"] = len(groups)
    return counts


def test_real_dataset_meets_strata_and_chronological_split():
    _, rows, manifest = _load()
    counts = manifest["counts"]
    actual = _count_strata(rows)
    minimums = {
        "rows": 60, "calibration": 30, "held_out": 30, "linked": 5, "prose_only": 50,
        "with_acceptance_criteria": 6, "body_empty_or_le80": 4, "multi_pr_groups": 5, "multi_pr_pairs": 12,
    }
    for key, floor in minimums.items():
        assert actual[key] >= floor, (key, actual[key], floor)
        assert counts[key] == actual[key], (key, counts[key], actual[key])
    cal_max = max(row["merged_at"] for row in rows if row["split"] == "calibration")
    ho_min = min(row["merged_at"] for row in rows if row["split"] == "held_out")
    assert cal_max <= ho_min


def _check_row_and_reqs(row: dict[str, Any], required_keys: set[str]) -> None:
    require_row(row)
    assert set(row) >= required_keys
    assert row["adjudicated"] is True and row["synthetic"] is False
    for field in ("request_text", "pr_title", "pr_body"):
        assert len(row[field] or "") <= 2000
    seen_paths = {entry["path"] for entry in row["diff_summary"]}
    for path in row["scope_creep_label"]:
        assert path in seen_paths, (row["id"], path)
    haystack = row["request_text"] or f"{row['pr_title']}\n{row['pr_body']}"
    for req in row["requirements"]:
        assert set(req) == {"id", "quote", "weight", "label"}
        assert req["label"] in VALID_LABELS and len(req["quote"]) <= 240
        if req["label"] == "not_claimed":
            assert row["multi_pr"] is not None, (row["id"], req["id"])
        assert req["quote"] in haystack, (row["id"], req["id"])


def test_real_dataset_row_shapes_and_caps():
    _, rows, _ = _load()
    required_keys = {
        "id", "split", "request_source", "request_text", "pr_title", "pr_body",
        "diff_summary", "diff", "requirements", "scope_creep_label", "multi_pr",
        "labelers", "adjudicated", "labeled_at",
    }
    for row in rows:
        _check_row_and_reqs(row, required_keys)


def test_real_dataset_is_sanitized():
    text = LABELS.read_text(encoding="utf-8") + "\n" + MANIFEST.read_text(encoding="utf-8")
    for pattern in LEAK_PATTERNS:
        assert not re.search(pattern, text), pattern


def test_real_dataset_scores_offline_without_telemetry(isolated_home):
    _, rows, _ = _load()
    for split in ("calibration", "held_out"):
        subset = [row for row in rows if row["split"] == split]
        summary = evaluate(subset, [score_row(row) for row in subset])
        assert summary["issued"] == len(subset)
        assert summary["reconciled"] is True
        assert summary["error_records"] == 0
        assert set(summary["strata"]) == {"linked", "inferred"}
    assert not isolated_home.exists()
