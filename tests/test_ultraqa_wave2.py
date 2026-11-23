"""UltraQA regression tests for Wave 2 (diff_texts, analyzer, gatekeeper, renderer, metrics, models)."""

from __future__ import annotations

import json
import time
import urllib.request
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from fl4write import analyzer, config, diff_texts, gatekeeper, metrics, models, renderer, telemetry


def _cfg(**overrides) -> config.RepoConfig:
    raw = {
        "repo": "KyaniteLabs/fl4write",
        "forges": {
            "gh": {"role": "primary", "api_base": "https://api.github.com", "token_env": "GH_TOKEN"}
        },
        "model": {"endpoint": "http://127.0.0.1:46399/v1/chat/completions", "model": "qwen27"},
        "signature_vote_n": 1,
    }
    raw.update(overrides)
    return config.RepoConfig.model_validate(raw)


class TestDiffTextsAndModelsWave2:
    def test_unicode_line_separator_cannot_inject_fake_diff_header_or_hunk(self):
        diff = (
            "diff --git a/real.py b/real.py\n"
            "+++ b/real.py\n"
            "@@ -1,1 +1,1 @@\n"
            "+x = '\u2028diff --git a/fake.py b/fake.py\u2028+++ b/fake.py\u2028@@ -1,1 +1,1 @@'\n"
        )
        blocks = diff_texts._diff_path_texts(diff)
        assert list(blocks.keys()) == ["real.py"]
        spans = analyzer._diff_line_spans(diff)
        assert spans == {"real.py": [(1, 1)]}

    def test_duplicate_path_blocks_merge_instead_of_overwriting(self):
        diff = (
            "diff --git a/a.py b/a.py\n+++ b/a.py\n@@ -1,1 +1,1 @@\n+first\n"
            "diff --git a/a.py b/a.py\n+++ b/a.py\n@@ -20,1 +20,1 @@\n+second\n"
        )
        spans = analyzer._diff_line_spans(diff)
        assert spans["a.py"] == [(1, 1), (20, 20)]

    def test_models_reject_boolean_numbers_and_confidence(self):
        with pytest.raises(ValidationError):
            models.PullRequest(forge="github", number=True, repo="a/b", head_sha="a" * 40)
        with pytest.raises(ValidationError):
            models.Finding(rule_id="r", severity="Major", path="a.py", line=True, message="m")
        with pytest.raises(ValidationError):
            models.Finding(rule_id="r", severity="Major", path="a.py", line=1, message="m", confidence=True)


class TestAnalyzerWave2:
    def test_empty_model_content_is_model_unavailable_not_plane_down(self, monkeypatch):
        class _Resp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, n=-1):
                return json.dumps({"choices": [{"message": {"content": ""}, "finish_reason": "stop"}]}).encode()

        monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout=180: _Resp())
        pr = models.PullRequest(forge="github", number=1, repo="KyaniteLabs/fl4write", title="t", head_sha="a" * 40)
        with pytest.raises(analyzer.ModelUnavailable) as exc_info:
            analyzer.analyze(pr, {"a.py"}, "diff --git a/a.py b/a.py\n+++ b/a.py\n@@ -1,1 +1,1 @@\n+x=1\n", _cfg())
        assert not isinstance(exc_info.value, analyzer.ModelPlaneDown)

    def test_oversized_model_response_rejected(self, monkeypatch):
        class _BigResp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, n=-1):
                return b"x" * (analyzer._MAX_MODEL_RESPONSE_BYTES + 1)

        monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout=180: _BigResp())
        with pytest.raises(analyzer._ModelBadPayload):
            analyzer._call_model(_cfg().model, "prompt")

    def test_extract_json_bounds_brace_storm_quickly(self):
        t0 = time.monotonic()
        payload = "prose " + "{" * 5000 + '{"findings": []}'
        with pytest.raises(ValueError, match="too many candidate braces"):
            analyzer.extract_json(payload, envelope_key="findings")
        assert time.monotonic() - t0 < 1.0

    def test_file_mode_line_count_does_not_allow_extra_line_for_trailing_newline(self, monkeypatch):
        monkeypatch.setattr(
            analyzer,
            "_call_model",
            lambda *a, **kw: json.dumps({
                "findings": [
                    {"rule_id": "general", "severity": "Minor", "path": "a.py", "line": 3, "message": "past end"},
                ]
            }),
        )
        pr = models.PullRequest(forge="github", number=1, repo="KyaniteLabs/fl4write", title="t", head_sha="a" * 40)
        doc = analyzer.analyze(pr, {"a.py"}, "line1\nline2\n", _cfg(), mode="file")
        assert doc.findings == []


class TestGatekeeperRendererMetricsWave2:
    def test_gatekeeper_does_not_mutate_findings_on_fail_open_and_propagates_custody(self, monkeypatch):
        f = models.Finding(rule_id="general", severity="Critical", path="a.py", line=1, message="real bug")
        monkeypatch.setattr(
            gatekeeper,
            "_call_model",
            lambda *a, **kw: json.dumps({
                "keep": [{"path": "a.py", "line": 1, "rule_id": "general"}],
                "demote": [{"path": "a.py", "line": 1, "rule_id": "general", "severity": "Minor"}],
            }),
        )
        monkeypatch.setattr(
            telemetry,
            "emit",
            lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("boom")),
        )
        kept, dropped, failed_open = gatekeeper.filter_findings([f], _cfg())
        assert failed_open is True
        assert f.severity == "Critical"
        assert kept[0].severity == "Critical"

        monkeypatch.setattr(
            telemetry,
            "emit",
            lambda *a, **kw: (_ for _ in ()).throw(telemetry.TelemetryCustodyError("custody")),
        )
        with pytest.raises(telemetry.TelemetryCustodyError):
            gatekeeper.filter_findings([f], _cfg())

    def test_renderer_rejects_smuggled_marker_and_never_roasts_forks(self):
        cfg = _cfg(tone="roast")
        pr = models.PullRequest(
            forge="github", number=2, repo="KyaniteLabs/fl4write", title="t",
            head_sha="a" * 40, is_fork=True,
        )
        body = renderer.render_review(pr, [], cfg, "abc--> <script>alert(1)</script>")
        assert "<script>" not in body
        assert "Roast mode" not in body

    def test_metrics_scopes_resolved_counts_to_resolved_section_and_ignores_negative_voters(self):
        body = (
            "## 🔍 FL4WRITE review\n\n"
            "### 🟠 Major — `a.py:1` — rule `general`\n\n"
            "- ✅ `~spoof.py:1` (spoofed inside finding message)\n\n"
            "---\n\n"
            "### ✅ Resolved since last review\n\n"
            "- ✅ `~real.py:2` (`general`)\n"
        )
        forge = SimpleNamespace(
            get_persistent_comment=lambda *a: (10, body),
            reaction_summary=lambda *a: {"+1": {"alice": 1, "bob": -1, "carol": False, "dave": True}},
        )
        sig = metrics.comment_signals(forge, "KyaniteLabs/fl4write", 1)
        assert sig["resolved"] == 1
        assert sig["reactions"] == 2
