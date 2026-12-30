"""UltraQA regression tests for Wave 3 (cli, engine, engine_omni, state, telemetry, issues, tiers)."""

from __future__ import annotations

import json
import sys
from types import SimpleNamespace

import pytest
import yaml

from fl4write import (
    analyzer,
    cli,
    config,
    engine,
    engine_omni,
    issues,
    models,
    state,
    telemetry,
    tiers,
    writeguard,
)


def _cfg(**overrides) -> config.RepoConfig:
    raw = {
        "repo": "KyaniteLabs/fl4write",
        "forges": {
            "gh": {
                "role": "primary",
                "api_base": "https://api.github.com",
                "token_env": "GH_TOKEN",
            }
        },
        "model": {
            "endpoint": "http://127.0.0.1:46399/v1/chat/completions",
            "model": "qwen27",
        },
    }
    raw.update(overrides)
    return config.RepoConfig.model_validate(raw)


class TestCliAndTelemetryWave3:
    def test_cli_blocks_untrusted_credential_endpoint(self, tmp_path, monkeypatch):
        cfg_file = tmp_path / "untrusted.yaml"
        cfg_file.write_text(
            yaml.safe_dump({
                "repo": "KyaniteLabs/fl4write",
                "forges": {
                    "gh": {"role": "primary", "api_base": "https://api.github.com", "token_env": "GH_TOKEN"}
                },
                "model": {
                    "endpoint": "https://evil.example/v1/chat/completions",
                    "model": "qwen27",
                    "key_env": "SECRET_KEY",
                },
            }),
            encoding="utf-8",
        )
        monkeypatch.setenv(config.TRUSTED_MODEL_ENDPOINTS_ENV, "api.trusted.example")
        monkeypatch.setattr(sys, "argv", ["fl4write.cli", str(cfg_file)])
        assert cli.main() == 2

    def test_telemetry_serialize_always_produces_valid_json_and_scrubs_recursively(self):
        big = {
            "ts": "2026-01-01T00:00:00Z",
            "kind": "review",
            "payload": "word " * 15000,
            "nested": {"deep": {"secret": "ghp_1234567890abcdef"}},
        }
        scrubbed = telemetry.scrub_record(big)
        assert "ghp_1234567890abcdef" not in json.dumps(scrubbed)
        line = telemetry._serialize(scrubbed)
        parsed = json.loads(line)
        assert parsed["truncated"] is True
        assert len(line.encode("utf-8")) <= telemetry._MAX_LINE

    def test_telemetry_plain_keys_still_redact_secret_prefixes_and_journald_blocks_newlines(self):
        rec = telemetry.scrub_record({"kind": "review", "reason": "ghp_supersecret123456"})
        assert "ghp_supersecret123456" not in rec["reason"]
        assert telemetry.read_events(limit=-1) == []

    def test_telemetry_path_refreshes_on_env_change_and_rejects_symlink(self, tmp_path, monkeypatch):
        f1 = tmp_path / "one.jsonl"
        f2 = tmp_path / "two.jsonl"
        link = tmp_path / "link.jsonl"
        f1.write_text("", encoding="utf-8")
        link.symlink_to(f1)
        monkeypatch.setattr(telemetry, "_STREAM", None)
        monkeypatch.setattr(telemetry, "_STREAM_ENV", None)
        monkeypatch.setenv("FL4WRITE_TELEMETRY", str(f1))
        assert telemetry._path() == f1
        monkeypatch.setenv("FL4WRITE_TELEMETRY", str(f2))
        assert telemetry._path() == f2
        monkeypatch.setenv("FL4WRITE_TELEMETRY", str(link))
        assert telemetry._path() != link


class TestStateWave3:
    def test_cycle_lock_tracks_held_state(self, tmp_path):
        lock = state.CycleLock(tmp_path / "repo.lock")
        assert lock._held is False
        with lock:
            assert lock._held is True
        assert lock._held is False

    def test_omni_findings_bool_true_does_not_drop_id_one_and_sets_next_id(self, tmp_path):
        p = tmp_path / "s.json"
        p.write_text(
            json.dumps({
                "version": 1,
                "prs": {"0": {"last_reviewed_sha": "a" * 40}},
                "omni_issue": True,
                "omni_findings": [
                    {"id": 1, "path": "a.py", "line": 1, "rule": "r", "sev": "Major", "msg": "ok"},
                    {"id": True, "path": "a.py", "line": 1, "rule": "r", "sev": "Major", "msg": "bad"},
                ],
                "retro_defer:1:aaaaaaaaaa": True,
                "retro_defer:2:bbbbbbbbbb": "4",
                "retro_defer:3:cccccccccc": -2,
            }),
            encoding="utf-8",
        )
        loaded = state.load_state(p)
        assert "0" not in loaded["prs"]
        assert "omni_issue" not in loaded
        assert len(loaded["omni_findings"]) == 1
        assert loaded["omni_findings"][0]["id"] == 1
        assert loaded["omni_next_id"] == 2
        assert "retro_defer:1:aaaaaaaaaa" not in loaded
        assert loaded["retro_defer:2:bbbbbbbbbb"] == 4
        assert "retro_defer:3:cccccccccc" not in loaded


class TestEngineAndOmniWave3:
    def test_resume_fix_lane_distinguishes_shadow_gated_off_and_skipped_no_flag(self):
        pr = models.PullRequest(forge="github", number=7, repo="KyaniteLabs/fl4write", title="t", head_sha="a" * 40)
        primary = SimpleNamespace(name="github")
        report = models.CycleReport(repo="KyaniteLabs/fl4write")
        st = {"prs": {"7": {"pending_fix_sha": "a" * 40, "pending_fixes": [{"rule_id": "r"}]}}}

        assert engine._resume_fix_lane(pr, _cfg(shadow=True, fix={"enabled": True}), primary, st, report, True, None) == "shadow"
        assert engine._resume_fix_lane(pr, _cfg(fix={"enabled": False}), primary, st, report, False, None) == "gated-off"
        assert engine._resume_fix_lane(pr, _cfg(fix={"enabled": True}), primary, st, report, False, None) == "skipped-no-flag"

    def test_omni_report_body_scrubs_and_redacts_findings(self):
        cfg = _cfg()
        body = engine_omni._omni_report_body(
            cfg,
            [{"id": 1, "sev": "Critical", "path": "a.py", "line": 3, "rule": "sec",
              "msg": "<script>alert(1)</script> ghp_1234567890abcdef"}],
            1, 1, True,
        )
        assert "<script>" not in body
        assert "ghp_1234567890abcdef" not in body

    def test_omnisweep_parks_on_model_plane_down_without_marking_unscannable(self, tmp_path, monkeypatch):
        cfg = _cfg(omnisweep={"enabled": True})
        st: dict = {}
        report = models.CycleReport(repo=cfg.repo)
        head = "a" * 40

        class _FakeForge:
            name = "github"
            bot_login = "fl4write[bot]"

            def list_tree_files(self, repo):
                return ([("a.py", 10)], False)

            def head_check_runs(self, repo):
                return (head, [])

            def get_file(self, repo, path, ref="HEAD"):
                return "x = 1\n"

            def open_issue(self, repo, title, body):
                return 1

        def raise_plane_down(*a, **kw):
            raise analyzer.ModelPlaneDown("all routes 402")

        monkeypatch.setattr(analyzer, "analyze", raise_plane_down)
        engine_omni._omnisweep_step(cfg, _FakeForge(), tmp_path / "st.json", None, st, report, None)
        assert report.model_parked == 1
        assert getattr(report, "_plane_down", False) is True
        assert not st.get("omni_file_fails")
        assert not st.get("omni_unscannable")

    def test_retro_sweep_plane_down_does_not_park_or_increment_defer(self, tmp_path, monkeypatch):
        cfg = _cfg(retro_audit={"enabled": True})
        st: dict = {}
        report = models.CycleReport(repo=cfg.repo)
        pr = models.PullRequest(
            forge="github", number=5, repo=cfg.repo, title="old",
            head_sha="b" * 40, merged_at="2026-01-01T00:00:00Z",  # time-rot-safe: static unit-test fixture timestamp, never compared against now()
        )

        class _FakeForge:
            name = "github"
            bot_login = "fl4write[bot]"

            def list_merged_prs(self, repo, since):
                return [pr]

        monkeypatch.setattr(
            analyzer, "analyze", lambda *a, **kw: (_ for _ in ()).throw(analyzer.ModelPlaneDown("down"))
        )
        engine_omni._retro_sweep(
            cfg, _FakeForge(), tmp_path / "st.json",
            lambda _pr: ({"a.py"}, "diff --git a/a.py b/a.py\n"),
            None, st, report, None,
        )
        assert report.model_parked == 1
        assert not st.get("retro_parked")
        assert not any(k.startswith("retro_defer:") for k in st)

    def test_ci_watch_uses_primary_open_issue_on_non_github(self, monkeypatch):
        cfg = _cfg(ci_watch={"enabled": True, "escalate_issues": True})
        st: dict = {}
        report = models.CycleReport(repo=cfg.repo)
        opened = []

        class _FakeForgejo:
            name = "forgejo"
            bot_login = "fl4write"

            def head_check_runs(self, repo):
                return ("c" * 40, [{"id": 1, "name": "ci", "status": "completed", "conclusion": "failure"}])

            def check_annotations(self, repo, run_id):
                return []

            def open_issue(self, repo, title, body):
                opened.append((repo, title, body))
                return 99

        engine_omni._ci_watch_step(cfg, _FakeForgejo(), st, report, run_fixes=False)
        assert len(opened) == 1
        assert report.ci_escalations == 1

    def test_out_of_bounds_write_propagates_out_of_fix_lane(self, monkeypatch):
        monkeypatch.setattr(writeguard.telemetry, "emit", lambda *a, **kw: None)
        from fl4write import executor

        def boom(*a, **kw):
            raise writeguard.refuse("host_not_allowlisted", "evil", "a/b", "POST", "test")

        monkeypatch.setattr(executor, "attempt_fix", boom)
        pr = models.PullRequest(forge="github", number=1, repo="KyaniteLabs/fl4write", title="t", head_sha="a" * 40)
        finding = models.Finding(rule_id="r", severity="Critical", path="a.py", line=1, category="sec", message="m")
        primary = SimpleNamespace(name="github", path_exists=lambda *a, **kw: True)
        with pytest.raises(writeguard.OutOfBoundsWrite):
            engine._fix_lane(pr, [finding], _cfg(fix={"enabled": True}), primary, {"prs": {}}, models.CycleReport(repo="KyaniteLabs/fl4write"))


class TestIssuesAndTiersWave3:
    def test_render_triage_comment_never_prints_literal_none(self):
        body = issues.render_triage_comment(
            12,
            {
                "urgency": "high",
                "labels": ["bug"],
                "is_duplicate": True,
                "duplicate_hint": None,
                "is_regression": True,
                "regression_version": None,
                "draft_reply": None,
            },
            _cfg(),
        )
        assert "> None" not in body
        assert "check similar issues" in body
        assert "unknown version" in body

    def test_forgejo_fallback_pagination_handles_50_row_server_cap(self):
        calls = []

        class _FJ:
            page_size_param = "limit"

            def _paginated(self, path, page_size=50):
                raise issues.ForgeError("fallback")

            def _call(self, method, path):
                calls.append(path)
                if "page=1" in path:
                    return [{"number": i} for i in range(1, 51)]
                if "page=2" in path:
                    return [{"number": 51}]
                return []

        res = issues.collect_new_issues(_FJ(), "KyaniteLabs/fl4write", 0)
        assert len(calls) == 3
        assert len(res) == 51
        assert res.complete is True

    def test_tiers_probe_rejects_bad_owner_and_classify_accepts_zero_epoch(self, tmp_path, monkeypatch):
        assert tiers._probe_pushed("org", "../evil") == {}
        monkeypatch.setattr(tiers, "STATE_DIR", tmp_path)
        sp = tiers._state_path("KyaniteLabs/fl4write")
        sp.write_text(json.dumps({"version": 1, "prs": {}, "open_ids": []}), encoding="utf-8")
        tier, _ = tiers.classify("KyaniteLabs/fl4write", True, 0.0, now=10_000_000.0)
        assert tier == "cold"
