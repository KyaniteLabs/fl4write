"""Clean holdout verifier corpus (`clean-holdout-v1`, QUALITY-LOOP §4.3).

Holds >= 30 desk-verified clean diffs from merged PRs across public repos,
sanitized and frozen by SHA-256. Never used for prompt, rule or threshold
tuning — only to verify false-positive rates on unspent data.

Loads fail-closed: any SHA-256 mismatch against the manifest raises
RuntimeError so a silently edited holdout can never look intact.
"""
from __future__ import annotations

import hashlib
import json
from functools import lru_cache
from pathlib import Path
from typing import Any

from .analyzer import _diff_path_texts

SCHEMA = "fl4write.clean-holdout/v1"
FIXTURES = Path(__file__).resolve().parent.parent / "tests" / "fixtures"
DATA_PATH = FIXTURES / "clean_holdout_v1.jsonl"
MANIFEST_PATH = FIXTURES / "clean_holdout_v1.manifest.json"


def _verify_and_read(data_path: Path = DATA_PATH, manifest_path: Path = MANIFEST_PATH) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    if not data_path.exists() or not manifest_path.exists():
        raise RuntimeError(
            f"clean-holdout-v1 missing: expected {data_path} and {manifest_path}"
        )
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema") != SCHEMA:
        raise RuntimeError(f"clean-holdout-v1 schema {manifest.get('schema')!r} != {SCHEMA!r}")
    raw_lines = [ln for ln in data_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    expected_rows = manifest.get("rows") or []
    if len(raw_lines) != len(expected_rows):
        raise RuntimeError(
            f"clean-holdout-v1 row count mismatch: data={len(raw_lines)} manifest={len(expected_rows)}"
        )
    rows: list[dict[str, Any]] = []
    for line, entry in zip(raw_lines, expected_rows, strict=True):
        row_sha = hashlib.sha256(line.encode("utf-8")).hexdigest()
        row = json.loads(line)
        if row.get("id") != entry.get("id") or row_sha != entry.get("sha256"):
            raise RuntimeError(
                f"clean-holdout-v1 integrity failure on row {entry.get('id')!r}"
            )
        rows.append(row)
    dataset_sha = hashlib.sha256("\n".join(raw_lines).encode("utf-8")).hexdigest()
    if dataset_sha != manifest.get("dataset_sha256"):
        raise RuntimeError("clean-holdout-v1 dataset_sha256 mismatch")
    return manifest, rows


@lru_cache(maxsize=1)
def clean_holdout_manifest() -> dict[str, Any]:
    manifest, _ = _verify_and_read()
    return manifest


def clean_holdout_cases(
    data_path: Path = DATA_PATH,
    manifest_path: Path = MANIFEST_PATH,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return ``([], clean_cases)`` shaped for ``fl4write.reliability``."""
    _, rows = _verify_and_read(data_path=data_path, manifest_path=manifest_path)
    clean_cases: list[dict[str, Any]] = []
    for row in rows:
        diff_text = str(row["diff"])
        files_map: dict[str, str] = {}
        for path in sorted(set(_diff_path_texts(diff_text))):
            files_map[path] = diff_text
        clean_cases.append({
            "id": str(row["id"]),
            "title": "Clean holdout change",
            "files": files_map or dict(row.get("files") or {}),
            "diff_text": diff_text,
            "holdout": True,
            "desk_verified": bool(row.get("desk_verified")),
        })
    return [], clean_cases
