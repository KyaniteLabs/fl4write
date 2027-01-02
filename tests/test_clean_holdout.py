"""Integrity, sanitization, loader and static-baseline pins for clean-holdout-v1 (QUALITY-LOOP §4.3)."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import pytest

from fl4write import comorbidity, config as cfg, reliability, reliability_holdout as holdout
from fl4write.analyzer import _diff_line_spans, _diff_path_texts

ROOT = Path(__file__).resolve().parent.parent
DATA = holdout.DATA_PATH
MANIFEST = holdout.MANIFEST_PATH


def _holdout_config() -> cfg.RepoConfig:
    return cfg.RepoConfig.model_validate({
        "repo": "acme/holdout",
        "forges": {"github": {"role": "primary", "api_base": "https://api.github.com", "token_env": "T"}},
        "model": {"endpoint": "http://127.0.0.1:9/v1/chat/completions", "model": "m", "key_env": ""},
        "static_checks": True,
        "comorbidity_sweep": False,
    })


class TestCleanHoldoutV1:
    def test_manifest_pins_every_row_and_meets_minimum_size(self):
        thresholds = json.loads((ROOT / "tools" / "reliability-thresholds.json").read_text(encoding="utf-8"))
        min_cases = thresholds["sample_minimums"]["clean_holdout_cases"]
        manifest = holdout.clean_holdout_manifest()
        assert manifest["schema"] == holdout.SCHEMA
        lines = [ln for ln in DATA.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert len(lines) == manifest["counts"]["rows"] >= min_cases
        assert [r["sha256"] for r in manifest["rows"]] == [
            hashlib.sha256(ln.encode("utf-8")).hexdigest() for ln in lines
        ]
        assert manifest["dataset_sha256"] == hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()
        defects, cleans = holdout.clean_holdout_cases()
        assert defects == [] and len(cleans) == len(lines)
        assert len({c["id"] for c in cleans}) == len(cleans)
        assert all(c["desk_verified"] is True and c["holdout"] is True for c in cleans)

    def test_tampered_holdout_fails_closed(self, tmp_path):
        d = tmp_path / "clean_holdout_v1.jsonl"
        m = tmp_path / "clean_holdout_v1.manifest.json"
        m.write_text(MANIFEST.read_text(encoding="utf-8"), encoding="utf-8")
        lines = DATA.read_text(encoding="utf-8").splitlines()
        lines[0] = lines[0].replace('"desk_verified": true', '"desk_verified": false')
        d.write_text("\n".join(lines) + "\n", encoding="utf-8")
        with pytest.raises(RuntimeError, match="integrity failure"):
            holdout.clean_holdout_cases(data_path=d, manifest_path=m)

        with pytest.raises(RuntimeError, match="missing"):
            holdout.clean_holdout_cases(data_path=tmp_path / "absent.jsonl", manifest_path=m)

        bad_schema = json.loads(MANIFEST.read_text(encoding="utf-8"))
        bad_schema["schema"] = "wrong/v0"
        m.write_text(json.dumps(bad_schema), encoding="utf-8")
        d.write_text(DATA.read_text(encoding="utf-8"), encoding="utf-8")
        with pytest.raises(RuntimeError, match="schema"):
            holdout.clean_holdout_cases(data_path=d, manifest_path=m)

        bad_count = json.loads(MANIFEST.read_text(encoding="utf-8"))
        bad_count["rows"] = bad_count["rows"][:-1]
        m.write_text(json.dumps(bad_count), encoding="utf-8")
        with pytest.raises(RuntimeError, match="count"):
            holdout.clean_holdout_cases(data_path=d, manifest_path=m)

        bad_sha = json.loads(MANIFEST.read_text(encoding="utf-8"))
        bad_sha["dataset_sha256"] = "0" * 64
        m.write_text(json.dumps(bad_sha), encoding="utf-8")
        with pytest.raises(RuntimeError, match="dataset_sha256"):
            holdout.clean_holdout_cases(data_path=d, manifest_path=m)

    def test_holdout_is_sanitized_and_diffs_are_groundable(self):
        raw = DATA.read_text(encoding="utf-8")
        for pat in (
            r"[\w.+-]+@[\w-]+\.[\w.]+",
            r"https?://",
            r"\b(?:ghp|gho|github_pat|xox[bp])_\w+",
            r"\b[\w-]+\.(?:com|io|org|net|dev|tech)\b",
            r"/Users/",
            r"/home/",
        ):
            assert not re.search(pat, raw), pat
        _, cleans = holdout.clean_holdout_cases()
        for case in cleans:
            diff_text = case["diff_text"]
            paths = _diff_path_texts(diff_text)
            spans = _diff_line_spans(diff_text)
            assert paths and spans, case["id"]
            assert any(p.endswith(".py") for p in paths), case["id"]

    def test_reliability_loads_clean_holdout_v1_and_static_checks_produce_zero_actionables(self):
        defects, cleans, det = reliability._corpus_sets("clean_holdout_v1")
        assert defects == [] and det == [] and len(cleans) >= 30
        c = _holdout_config()
        actionables = []
        for case in cleans:
            hits = list(comorbidity.scan_diff(case["diff_text"], c, whole_file=False))
            for h in hits:
                if h.severity in ("Critical", "Major"):
                    actionables.append((case["id"], h.rule_id, h.severity, h.message))
        assert actionables == [], actionables
