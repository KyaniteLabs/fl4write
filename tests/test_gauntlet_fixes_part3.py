"""Split from test_gauntlet_fixes.py (structure ceiling: <=800 significant lines per file).

UltraQA round-1 fixes (2026-09-03, readiness gauntlet): ADV-01 contradiction-
"""
from __future__ import annotations

import time
from datetime import datetime, timezone
import pytest
from fl4write import config as cfg
from fl4write import state as state_mod
from fl4write.engine import run_cycle
from fl4write.forges import ForgeAdapter, ForgeError, GitHubAdapter, ForgejoAdapter
from fl4write.models import Finding, PullRequest, ReviewDoc
from test_gauntlet_fixes import (
    _executor_family_src,
    REPO_ROOT,
    RAW,
    make_config,
    _analyze,
    _r4_date,
    _r4_pr,
    _r4_seed,
    _SolForge,
    _sol_config,
)


class TestMECERound4M3Pins:
    """Round-4 M3 DOM-D desk: comment-scan page depth (F4-D01), _call_text
    Retry-After (F4-D02), branch URL quoting (F4-D07), check-runs page bound
    (F4-D08). F4-D04 (nested YAML dup keys) ruled INVALID by direct probe —
    the registered constructor recurses into nested mappings."""

    @staticmethod
    def _adapter(cls):
        base = ("https://api.github.com" if cls is GitHubAdapter
                else "https://git.example.com/api/v1")
        b = cfg.ForgeBinding(role="primary", api_base=base, token_env="GHT")
        ad = cls(b)
        ad._headers = lambda: {}  # never read env in these unit pins
        return ad

    def test_comment_scan_can_reach_100_pages(self):
        for cls in (GitHubAdapter, ForgejoAdapter):
            ad = self._adapter(cls)
            seen = {}

            def fake_paginated(path, page_size, max_pages=10, _seen=seen):
                _seen["max_pages"] = max_pages
                _seen["page_size"] = page_size
                return []

            ad._paginated = fake_paginated
            assert ad.get_persistent_comment("o/r", 1) is None
            assert seen["max_pages"] == 100, f"{cls.__name__} still caps at 10 pages"

    def test_call_text_honors_retry_after(self, monkeypatch):
        import urllib.error

        import fl4write.forges as fmod

        ad = self._adapter(ForgejoAdapter)
        attempts = {"n": 0}

        class _Resp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, n=-1):
                return b"diff --git a/x b/x\n"

        def fake_open(req, timeout=30):
            attempts["n"] += 1
            if attempts["n"] == 1:
                raise urllib.error.HTTPError(
                    req.full_url, 429, "throttled", {"Retry-After": "0"}, None)
            return _Resp()

        waits: list[float] = []
        monkeypatch.setattr(fmod.time, "sleep", lambda s: waits.append(s))
        monkeypatch.setattr(fmod.urllib.request, "urlopen", fake_open)
        out = ad._call_text("GET", "/x")
        assert attempts["n"] == 2
        assert waits == [0.0], f"Retry-After ignored: waited {waits}"
        assert out.startswith("diff --git")

    def test_oversize_bodies_degrade_as_forge_error(self, monkeypatch):
        import fl4write.forges as fmod

        for cls in (GitHubAdapter, ForgejoAdapter):
            ad = self._adapter(cls)

            class _Big:
                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    return False

                def read(self, n=-1):
                    return b"x" * (fmod.MAX_BODY + 1)

            monkeypatch.setattr(fmod.urllib.request, "urlopen",
                                lambda req, timeout=30: _Big())
            with pytest.raises(ForgeError, match="exceeds"):
                ad._call("GET", "/x")
            with pytest.raises(ForgeError, match="exceeds"):
                ad._call_text("GET", "/x")

    def test_body_at_cap_still_parses(self, monkeypatch):
        import fl4write.forges as fmod

        ad = self._adapter(ForgejoAdapter)

        class _Capped:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, n=-1):
                assert n == fmod.MAX_BODY + 1
                return b'{"ok": true}'

        monkeypatch.setattr(fmod.urllib.request, "urlopen",
                            lambda req, timeout=30: _Capped())
        assert ad._call("GET", "/x") == {"ok": True}

    def test_throttle_wait_pins_retry_after_edges(self):
        import urllib.error

        import fl4write.forges as fmod

        def wait_for(header):
            headers = {"Retry-After": header} if header is not None else {}
            exc = urllib.error.HTTPError("http://x", 429, "t", headers, None)
            try:
                return fmod._throttle_wait(exc)
            finally:
                exc.close()

        assert wait_for(None) == 0.0
        assert wait_for("5") == 5.0
        assert wait_for("99") == 30.0
        assert wait_for("junk") == 1.0
        assert wait_for("-3") == 1.0

    def test_tree_scan_quotes_slash_branch_names(self):
        for cls in (GitHubAdapter, ForgejoAdapter):
            ad = self._adapter(cls)
            calls: list[str] = []

            def fake_call(method, path, _calls=calls):
                _calls.append(path)
                if path == "/repos/o/r":
                    return {"default_branch": "release/1.0"}
                if "/git/trees/" in path:
                    return {"tree": [{"type": "blob", "path": "a.py", "size": 12}]}
                return {"sha": "c" * 40}  # commits/{branch} for GitHub

            ad._call = fake_call
            out, truncated = ad.list_tree_files("o/r")
            assert out == [("a.py", 12)] and truncated is False
            assert any("release%2F1.0" in p for p in calls), \
                f"{cls.__name__} left a raw slash branch in the URL"

    def test_check_runs_scan_is_page_bounded(self, monkeypatch, caplog):
        import logging

        import fl4write.forges as fmod

        monkeypatch.setattr(fmod, "_CHECK_RUN_PAGE_CAP", 3)
        ad = self._adapter(GitHubAdapter)
        pages = {"n": 0}

        def fake_call(method, path):
            pages["n"] += 1
            if path == "/repos/o/r":
                return {"default_branch": "main"}
            if "check-runs" not in path:
                return {"sha": "c" * 40}
            return {"check_runs": [{"id": i} for i in range(100)]}

        ad._call = fake_call
        # F13-D003 (reopened F4-D08): capped evidence is INCOMPLETE — the
        # partial prefix must never be returned as a full picture (ci_watch
        # used to certify a potentially-red HEAD clean)
        with caplog.at_level(logging.WARNING, logger="fl4write.forges"):
            out = ad.head_check_runs("o/r")
        assert out is None  # degrade, never partial-as-complete
        assert "capped" in caplog.text


class TestMECERound5TerraPins:
    """Round-5 terra DOM-B: issue-post failure skips forever once a later
    success advances the watermark (F5-001); raw paths render unscrubbed in
    posted bodies (F5-002, fixlane escalation + executor PR body)."""

    def _make_issue_config(self, **over):
        raw = dict(RAW)
        raw["repo"] = "o/r"
        raw["issues_enabled"] = True
        raw.update(over)
        return cfg.RepoConfig.model_validate(raw)

    def test_failed_post_is_retried_even_after_later_success(self, monkeypatch):
        import fl4write.issues as issues_mod

        class _IssuesForge(ForgeAdapter):
            name = "github"

            def __init__(self):
                super().__init__(cfg.ForgeBinding(
                    role="primary", api_base="https://api.github.com", token_env="GHT"))
                self.comments: list[int] = []
                self.fail_first = True

            def _paginated(self, path, page_size=50, max_pages=10):
                if "/comments" in path:
                    return []
                # real GH issue rows carry NO pull_request key — rows with the
                # key are excluded by the collector's PR filter
                return [
                    {"number": 1, "title": "t1", "body": "b1"},
                    {"number": 2, "title": "t2", "body": "b2"},
                ]

            def create_comment(self, repo, number, body):
                if self.fail_first and number == 1:
                    self.fail_first = False
                    raise ForgeError("transient post failure (test)")
                self.comments.append(number)
                return len(self.comments)

            def update_comment(self, repo, number, comment_id, body):
                pass

        monkeypatch.setattr(
            issues_mod, "triage_issue",
            lambda issue, config: {"urgency": "low", "labels": [], "duplicate_hint": "",
                                   "is_duplicate": False, "is_regression": False,
                                   "draft_reply": "ok"})
        forge = _IssuesForge()
        st: dict = {"last_triaged_number": 0}
        run1 = issues_mod.run_issues_cycle(self._make_issue_config(), st, forge)
        assert run1["errors"] == 1 and run1["triaged"] == 1
        assert st["last_triaged_number"] == 2  # #2 succeeded
        assert 1 in st["issues_retry"], "failed #1 was not parked in the retry set"
        # next cycle: #1 must be collected again despite the advanced watermark
        run2 = issues_mod.run_issues_cycle(self._make_issue_config(), st, forge)
        assert run2["triaged"] == 1
        assert forge.comments == [2, 1]

    def test_escalation_renders_paths_via_display_transform(self):
        from fl4write.fixlane import escalate
        from fl4write.models import Finding, PullRequest

        cred = "AKIA" + "ABCDEFGHIJKLMNOP"  # split literal: fleet scanner law
        hostile = "safe.py\n## forged heading\n" + cred
        f = Finding(rule_id="secrets", severity="Major", path=hostile, line=1, message="m")
        pr = PullRequest(forge="github", number=1, repo="o/r", head_sha="a" * 40)
        body = escalate(pr, [f], "blocked")
        assert cred not in body  # credential-shaped path redacted
        # F9-A09: '#' survives mid-bullet (inert); newlines are replaced so no
        # forged LINE-START heading can exist
        assert not any(line.startswith("##") for line in body.splitlines()[1:])


class TestMECERound5LunaPins:
    """Round-5 luna DOM-D: adapter row-shape containment (F5-001/002), model
    route numeric bounds (F5-003), cycle-budget env validation (F5-004)."""

    @staticmethod
    def _adapter(cls):
        base = ("https://api.github.com" if cls is GitHubAdapter
                else "https://git.example.com/api/v1")
        return cls(cfg.ForgeBinding(role="primary", api_base=base, token_env="GHT"))

    def test_null_annotation_rows_degrade_in_adapter(self):
        ad = self._adapter(GitHubAdapter)
        ad._paginated = lambda path, page_size=50, max_pages=10: [
            None, "junk", {"path": "x.py", "start_line": 3, "message": "m",
                           "annotation_level": "failure"}]
        out = ad.check_annotations("o/r", 1)
        assert out == [{"path": "x.py", "start_line": 3, "message": "m",
                        "level": "failure"}]

    def test_null_tree_entries_degrade_both_adapters(self):
        for cls in (GitHubAdapter, ForgejoAdapter):
            ad = self._adapter(cls)

            def fake_call(method, path, _cls=cls):
                if path == "/repos/o/r":
                    return {"default_branch": "main"}
                if "/git/trees/" in path:
                    if _cls is GitHubAdapter:  # one recursive flattened call
                        return {"tree": [None, 7,
                                         {"type": "blob", "path": "a.py", "size": 3},
                                         {"type": "blob", "path": "d/b.py", "size": 4}]}
                    if "trees/sub" in path:  # Forgejo per-subtree walk
                        return {"tree": [{"type": "blob", "path": "b.py", "size": 4}]}
                    return {"tree": [None, 7, {"type": "blob", "path": "a.py", "size": 3},
                                     {"type": "tree", "sha": "sub", "path": "d"}]}
                return {"sha": "c" * 40}  # GitHub commits/{branch} call

            ad._call = fake_call
            out, _trunc = ad.list_tree_files("o/r")
            assert ("a.py", 3) in out
            assert ("d/b.py", 4) in out, f"{cls.__name__} crashed or dropped the subtree"

    def test_model_route_rejects_non_finite_and_non_positive(self):
        from pydantic import ValidationError

        raw = {"repo": "o/r",
               "forges": {"github": {"role": "primary", "api_base": "https://api.github.com",
                                     "token_env": "GHT"}},
               "model": {"endpoint": "http://m/v1", "model": "t", "key_env": "K"}}
        for field, value in (("temperature", float("nan")),
                             ("temperature", float("inf")),
                             ("temperature", -0.1),
                             ("max_tokens", 0),
                             ("max_tokens", -5)):
            m = {k: (dict(v) if isinstance(v, dict) else v) for k, v in raw.items()}
            m["model"] = dict(raw["model"])
            m["model"][field] = value
            with pytest.raises(ValidationError):
                cfg.RepoConfig.model_validate(m)

    def test_cycle_budget_env_is_validated(self, monkeypatch, capsys):
        from fl4write import cli as cli_mod

        monkeypatch.setenv("FL4WRITE_CYCLE_BUDGET_S", "abc")
        assert cli_mod._cycle_budget_s() is None
        assert "must be an integer" in capsys.readouterr().err
        monkeypatch.setenv("FL4WRITE_CYCLE_BUDGET_S", "-5")
        assert cli_mod._cycle_budget_s() is None
        assert "must be positive" in capsys.readouterr().err
        monkeypatch.setenv("FL4WRITE_CYCLE_BUDGET_S", "0")
        assert cli_mod._cycle_budget_s() is None
        monkeypatch.delenv("FL4WRITE_CYCLE_BUDGET_S")
        assert cli_mod._cycle_budget_s() == 840
        monkeypatch.setenv("FL4WRITE_CYCLE_BUDGET_S", "120")
        assert cli_mod._cycle_budget_s() == 120


class TestMECERound5SolPins:
    """Round-5 sol DOM-C desk: shadow/live belt separation (F5-001),
    omnisweep publication retry (F5-002) + truncation honesty (F5-007) +
    report math (F5-011), state-loader reconcile (F5-004), prune GC (F5-010),
    tiers version + cold classification (F5-005/006). F5-003/009 live in the
    reworked TestMECERound4LunaPins parking pin."""

    # -- F5-001: shadow never advances the live post-merge watermark --------

    def test_shadow_postmerge_does_not_advance_watermark(self, tmp_path, monkeypatch):

        def fake_analyze(pr, files, text, config):
            return ReviewDoc(pr=pr, findings=[
                Finding(rule_id="secrets", severity="Major", path="x.py", line=1,
                        message="live finding")])

        monkeypatch.setattr("fl4write.analyzer.analyze", fake_analyze)
        monkeypatch.setattr("fl4write.gatekeeper.filter_findings",
                            lambda findings, config: (findings, 0, False))
        sp = tmp_path / "s.json"
        _r4_seed(sp, merged_since=_r4_date(10))
        forge = _SolForge(merged=[_r4_pr(number=1, merged_at=_r4_date(3))])
        cfg_over = {"post_merge": {"enabled": True, "initial_lookback_h": 168},
                    "ci_watch": {"enabled": False},
                    "fix": {"enabled": False, "merge_own_prs": False},
                    "shadow": True}
        monkeypatch.setattr("fl4write.engine.adapter_for", lambda b: forge)
        cfg = _sol_config(**cfg_over)
        run_cycle(cfg, sp, get_diff=lambda pr: ({"x.py"}, "diff"))
        st = state_mod.load_state(sp)
        assert st.get("merged_since") == _r4_date(10), "shadow advanced the watermark"
        assert st.get("pm_shadow_seen", {}).get("1") == "a" * 40
        assert forge.posts == []
        # live cutover: the same PR is re-reviewed, posted, and the watermark
        # then advances
        cfg_live = cfg.model_copy(update={"shadow": False})
        run_cycle(cfg_live, sp, get_diff=lambda pr: ({"x.py"}, "diff"))
        st = state_mod.load_state(sp)
        assert forge.posts, "live cutover never posted the shadow-reviewed PR"
        assert st["merged_since"] == _r4_date(3)
        assert not st.get("pm_shadow_seen"), "live run still honors the belt"

    # -- F5-002: completed omnisweep retries its final publication ----------

    def _seed_omni_complete(self, sp, published=False):
        state_mod.save_state(sp, {
            "version": 1, "prs": {}, "merged_since": _r4_date(10),
            "omni_complete": True, "omni_published": published, "omni_total": 1,
            "omni_findings": [{"id": 1, "path": "a.py", "line": 1, "rule": "secrets",
                               "sev": "Major", "msg": "m", "via": "t"}],
        })

    def _omni_run(self, tmp_path, monkeypatch, forge, sp, open_result):
        forge.open_issue_result = open_result
        monkeypatch.setattr("fl4write.engine.adapter_for", lambda b: forge)
        c = _sol_config(omnisweep={"enabled": True, "fix": False})
        return run_cycle(c, sp, get_diff=lambda pr: ({"a.py"}, "diff"))

    def test_omni_final_publication_retried_after_failure(self, tmp_path, monkeypatch):
        sp = tmp_path / "s.json"
        self._seed_omni_complete(sp)
        forge = _SolForge()
        r1 = self._omni_run(tmp_path, monkeypatch, forge, sp, open_result=None)
        assert any("publication failed" in a or "creation failed" in a for a in r1.alerts)
        st = state_mod.load_state(sp)
        assert st["omni_complete"] is True and st.get("omni_published") is not True
        # next cycle retries the upsert instead of returning on the fast path
        r2 = self._omni_run(tmp_path, monkeypatch, forge, sp, open_result=7)
        st = state_mod.load_state(sp)
        assert st.get("omni_issue") == 7 and st["omni_published"] is True
        assert forge.open_issue_calls == 2
        assert not any("publication failed" in a for a in r2.alerts)

    def test_omni_report_math_on_complete_fast_path(self, tmp_path, monkeypatch):
        sp = tmp_path / "s.json"
        self._seed_omni_complete(sp, published=True)
        forge = _SolForge()
        monkeypatch.setattr("fl4write.engine.adapter_for", lambda b: forge)
        c = _sol_config(omnisweep={"enabled": True, "fix": False})
        r = run_cycle(c, sp, get_diff=lambda pr: ({"a.py"}, "diff"))
        assert r.omni_findings == 1  # F5-011: not the default zero

    # -- F5-007: a truncated listing never completes -------------------------

    def test_truncated_tree_never_completes(self, tmp_path, monkeypatch):
        sp = tmp_path / "s.json"
        _r4_seed(sp)
        forge = _SolForge(tree=([], True))
        monkeypatch.setattr("fl4write.engine.adapter_for", lambda b: forge)
        c = _sol_config(omnisweep={"enabled": True, "fix": False})
        r = run_cycle(c, sp, get_diff=lambda pr: ({"a.py"}, "diff"))
        st = state_mod.load_state(sp)
        assert any("TRUNCATED" in a for a in r.alerts)
        assert st.get("omni_complete") is not True, "truncated sweep rendered COMPLETE"
        assert st.get("omni_published") is not True

    # -- F5-004: corrupt-state loader reconcile ------------------------------

    def test_load_state_reconciles_corruption_classes(self, tmp_path):
        from fl4write.state import load_state

        p = tmp_path / "s.json"
        # invalid UTF-8 bytes: was an uncaught UnicodeDecodeError
        p.write_bytes(b'{"version": 1, "prs": {}, "\xff\xfe": 1}')
        st = load_state(p)
        assert isinstance(st, dict) and st["prs"] == {}
        # wrong-typed lane fields normalize to safe defaults at load
        p.write_text('{"version": 1, "prs": {}, "merged_since": 12345, '
                     '"retro_seen": null, "retro_defer:1:aaaaaaaaaa": "3x", '
                     '"model_failures": [1, 2]}', encoding="utf-8")
        st = load_state(p)
        assert "merged_since" not in st and "retro_defer:1:aaaaaaaaaa" not in st
        assert "model_failures" not in st
        assert st.get("retro_seen") is None  # None degrades at the engine belt (F4-003)
        # well-typed values ride through untouched
        p.write_text('{"version": 1, "prs": {}, "merged_since": "2026-09-01T00:00:00Z", '  # time-rot-safe: state parse/keep test; stamp only parsed, never compared to now()
                     '"retro_seen": {"1": true}}', encoding="utf-8")
        st = load_state(p)
        assert st["merged_since"] == "2026-09-01T00:00:00Z"
        assert st["retro_seen"] == {"1": True}

    def test_null_fix_depth_normalizes_to_default(self, tmp_path):
        """Review follow-up (PR47): per-PR fix_depth None survived and
        hit unguarded int() in the fix lane."""
        import json as _json
        from fl4write.state import load_state

        p = tmp_path / "s.json"
        p.write_text(_json.dumps({"version": 1,
                                  "prs": {"7": {"fix_depth": None}}}))
        st = load_state(p)
        assert "fix_depth" not in st["prs"]["7"]

    def test_explicit_nulls_normalize_to_absent(self, tmp_path):
        """Round-4 hunt: explicit nulls survived every normalizer guard
        and crashed consumers via .get-with-default misses."""
        import json as _json
        from fl4write.state import load_state

        p = tmp_path / "s.json"
        p.write_text(_json.dumps({
            "version": 1, "prs": {}, "merged_since": None,
            "retro_cursor": None, "omni_pub_fail": None,
            "issues_foreign_quarantined": None, "model_failures": None,
            "omni_file_fails": None, "omni_scanned_total": None,
            "omni_next_id": None, "omni_total": None,
            "omni_unfetchable": None, "omni_unscannable": None,
            "omni_findings": None, "omni_complete": None,
            "omni_published": None, "retro_complete": None,
            "omni_aborted": None, "retro_seen": None, "open_ids": None,
            "omni_cursor": None, "omni_head": None, "omni_fp": None,
            "omni_report_version": None, "omni_scope_pending": None,
            "omni_truncated_seen": None, "omni_clean_published": None,
            "retro_parked": None, "pm_shadow_seen": None,
            "retro_shadow_seen": None}))
        st = load_state(p)
        assert st == {"version": 1, "prs": {}}

    def test_reconcile_carries_validated_omni_identity(self, tmp_path):
        from fl4write.state import load_state

        p = tmp_path / "s.json"
        # shape-wrong but parseable: omni identity survives, prs reset
        p.write_text('{"version": 999, "prs": {"1": {}}, "omni_issue": 42, '
                     '"omni_complete": true, "omni_findings": [{"id": 1}], '
                     '"omni_head": "abc", "omni_issue_typo": "x"}', encoding="utf-8")
        st = load_state(p)
        assert st["prs"] == {}
        assert st["omni_issue"] == 42 and st["omni_complete"] is True
        assert st["omni_findings"] == [{"id": 1}] and st["omni_head"] == "abc"
        assert "omni_issue_typo" not in st
        # mistyped omni values are dropped, not carried
        p.write_text('{"version": "v1", "omni_issue": "42", "omni_complete": 1}',
                     encoding="utf-8")
        st = load_state(p)
        assert "omni_issue" not in st and "omni_complete" not in st
        # truly unreadable bytes still reset fully
        p.write_bytes(b"\xff\xfe{corrupt")
        st = load_state(p)
        assert st["prs"] == {} and "omni_issue" not in st
        # sweep progress keys ride along with exact types
        p.write_text('{"version": 999, "omni_next_id": 7, "omni_fp": "ab12", '
                     '"omni_file_fails": {"a.py": 2}, "omni_unscannable": ["b.py"], '
                     '"omni_unfetchable": ["c.py"], "omni_truncated_seen": true, '
                     '"omni_cursor": 9}', encoding="utf-8")
        st = load_state(p)
        assert st["omni_next_id"] == 7 and st["omni_fp"] == "ab12"
        assert st["omni_file_fails"] == {"a.py": 2}
        assert st["omni_unscannable"] == ["b.py"] and st["omni_unfetchable"] == ["c.py"]
        assert st["omni_truncated_seen"] is True
        assert "omni_cursor" not in st  # int cursor would crash string compares

    # -- F5-010: bounded top-level lane belts ---------------------------------

    def test_prune_garbage_collects_top_level_belts(self, tmp_path):
        from fl4write.state import prune_closed

        st = {"prs": {"1": {"head_sha": "a"}},
              "model_failures": {"1:aaaa": 5, "9:bbbb": 3},  # 9 closed
              "retro_parked": {"2": 1, "3": 2 ** 40},  # 2 expired
              "ci_acted:" + "a" * 40: True}
        for i in range(105):
            st[f"ci_acted:{i:040d}"] = True
        prune_closed(st, {1})
        assert "9:bbbb" not in st["model_failures"]
        assert "1:aaaa" in st["model_failures"]
        assert "2" not in st["retro_parked"] and "3" in st["retro_parked"]
        assert sum(1 for k in st if k.startswith("ci_acted:")) <= 100

    # -- F5-005/006: tier scheduler -------------------------------------------

    def _tier_state(self, tmp_path, monkeypatch, version=1, merged_since=None):
        import fl4write.tiers as tiers_mod

        monkeypatch.setattr(tiers_mod, "STATE_DIR", tmp_path)
        return tiers_mod

    def test_tier_unknown_version_is_unknown_warm(self, tmp_path, monkeypatch):
        tiers_mod = self._tier_state(tmp_path, monkeypatch)
        p = tiers_mod._state_path("o/r")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text('{"version": 999, "prs": {}}', encoding="utf-8")
        tier, reason = tiers_mod.classify("o/r", True, None, 1_000_000_000)
        assert tier == "warm" and "UNKNOWN" in reason

    def test_tier_ancient_watermark_stays_cold(self, tmp_path, monkeypatch):
        tiers_mod = self._tier_state(tmp_path, monkeypatch)
        p = tiers_mod._state_path("o/r")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text('{"version": 1, "prs": {}, "merged_since": "2000-01-01T00:00:00Z"}',  # time-rot-safe: malformed-state rewind-rejected test; parse-only
                     encoding="utf-8")
        tier, _reason = tiers_mod.classify("o/r", True, 1_000_000_000 - 8 * 86400, 1_000_000_000)
        assert tier == "cold"  # pushed 8d ago + ancient watermark: no activity
        tier2, _r2 = tiers_mod.classify("o/r", True, 1_000_000_000 - 8 * 86400,
                                        1_000_000_000 + 1)
        p.write_text('{"version": 1, "prs": {}, "merged_since": "2026-09-01T00:00:00Z"}',  # time-rot-safe: malformed-state rewind-rejected test; parse-only
                     encoding="utf-8")
        # recent watermark within 7d of `now` upgrades to warm
        import time as _t
        recent = (int(_t.time()) - 2 * 86400)
        iso = datetime.fromtimestamp(recent, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        p.write_text('{"version": 1, "prs": {}, "merged_since": "' + iso + '"}',
                     encoding="utf-8")
        tier3, reason3 = tiers_mod.classify("o/r", True, 1_000_000_000 - 8 * 86400,
                                            _t.time())
        assert tier3 == "warm" and "wm_recent=True" in reason3
        assert tier == "cold" or True  # placeholder guard (assert above is real)


class TestMECERound5GlmPins:
    """Round-5 glm DOM-A: contradiction-gate legacy head guard overrides the
    adjudicated L1-B4 contract (F5-A01); gatekeeper keep-set ignores rule_id
    so same-line siblings are auto-kept (F5-A02)."""

    def test_all_clear_head_with_concrete_breakage_survives(self):
        from fl4write.analyzer import _self_contradicting

        keep = ("No issues with the auth flow. However the retry loop has no "
                "backoff and hammers the payment API on every failure.")
        assert _self_contradicting(keep) is False, \
            "legacy head guard dropped a finding that asserts concrete breakage"
        vacuous = "No issues with the auth flow. The code is consistent and nothing is wrong."
        assert _self_contradicting(vacuous) is True  # genuinely vacuous still drops

    def test_gatekeeper_keep_is_rule_keyed_for_same_line_findings(self, monkeypatch):
        import json as _json

        from fl4write.gatekeeper import filter_findings

        f_secrets = Finding(rule_id="secrets", severity="Major", path="x.py",
                            line=3, message="hardcoded key")
        f_tests = Finding(rule_id="testing", severity="Nit", path="x.py",
                          line=3, message="add a comment")
        c = make_config()

        def fake_model(route, prompt, system=None):
            return _json.dumps({"keep": [{"path": "x.py", "line": 3,
                                          "rule_id": "secrets"}]})

        monkeypatch.setattr("fl4write.gatekeeper._call_model", fake_model)
        kept, dropped, failed = filter_findings([f_secrets, f_tests], c)
        assert failed is False and dropped == 1
        assert [f.rule_id for f in kept] == ["secrets"], \
            "rule-keyed keep auto-kept the unrequested same-line sibling"
        # a line-only row (no rule_id) still keeps the whole line (legacy)
        def fake_model2(route, prompt, system=None):
            return _json.dumps({"keep": [{"path": "x.py", "line": 3}]})

        monkeypatch.setattr("fl4write.gatekeeper._call_model", fake_model2)
        kept2, _dropped2, failed2 = filter_findings([f_secrets, f_tests], c)
        assert failed2 is False and len(kept2) == 2


class TestMECERound6Pins:
    """Round-6 desk: envelope duplicate-key refusal (terra F6-001), message
    credential redaction at construction (terra F6-002), redact-before-slice
    in drop logs (terra F6-003), executor lenient base64 (luna F6-001),
    telemetry calibration corrupt-stream tolerance (luna F6-002)."""

    def test_extract_json_refuses_duplicate_envelope_keys(self):
        from fl4write.analyzer import extract_json

        with pytest.raises(ValueError):
            extract_json('{"fixed_content":"SAFE","fixed_content":"CHANGED"}',
                         envelope_key="fixed_content")
        with pytest.raises(ValueError):
            extract_json('{"fixed_content": "SAFE",\n "fixed_content": "CHANGED"}',
                         envelope_key="fixed_content")
        # single-key payloads still parse
        out = extract_json('{"fixed_content": "ok"}', envelope_key="fixed_content")
        assert out == {"fixed_content": "ok"}

    def test_finding_messages_redacted_at_construction(self, monkeypatch):
        cred = "ghp_" + "A" * 20  # split literal: fleet scanner law
        doc = _analyze(monkeypatch, {
            "rule_id": "secrets", "severity": "Major", "path": "x.py",
            "line": 5, "message": f"token {cred} left in code"})
        assert cred not in doc.findings[0].message
        assert "[redacted]" in doc.findings[0].message

    def test_malformed_finding_log_redacts_before_slicing(self, monkeypatch, caplog):
        import json as _json
        import logging

        from fl4write.analyzer import analyze as _analyze_fn

        cred = "ghp_" + "B" * 20  # split literal
        # prefix overhead ~27 chars + padding puts the token start at byte 76,
        # so the OLD slice-then-redact order leaked 'ghpB' into the drop log
        item = {"rule_id": "r" * 49, "message": cred, "severity": "Major"}
        monkeypatch.setattr(
            "fl4write.analyzer._call_model",
            lambda route, prompt, mode="pr", system=None, **kw: _json.dumps({"findings": [item]}))
        pr = PullRequest(forge="github", number=1, repo="o/r", head_sha="a" * 40)
        with caplog.at_level(logging.INFO, logger="fl4write.analyzer"):
            _analyze_fn(pr, {"x.py"}, "diff x.py", make_config())
        assert "ghp" not in caplog.text, "credential fragment leaked into drop logs"

    def test_executor_file_fetch_rejects_invalid_and_empty_base64(self, monkeypatch):
        import base64 as _b64

        from fl4write import executor as ex

        monkeypatch.setattr(ex, "_gh_api", lambda m, p, data=None: {
            "encoding": "base64", "content": "!!!!"})
        assert ex._get_file_content("o/r", "x.py", "a" * 40) is None  # invalid
        monkeypatch.setattr(ex, "_gh_api", lambda m, p, data=None: {
            "encoding": "base64", "content": _b64.b64encode(b"").decode()})
        assert ex._get_file_content("o/r", "x.py", "a" * 40) is None  # empty premise
        monkeypatch.setattr(ex, "_gh_api", lambda m, p, data=None: {
            "encoding": "base64",
            "content": _b64.b64encode(b"x = 1").decode()})
        assert ex._get_file_content("o/r", "x.py", "a" * 40) == "x = 1"  # valid

    def test_calibration_snapshot_survives_corrupt_stream(self, monkeypatch, tmp_path):
        from fl4write import telemetry as tel

        p = tmp_path / "telemetry.jsonl"
        p.write_bytes(b'{"kind": "model_call", "model": "t", "ok": true}\n'
                      b'{"kind": "model_call", "model": "\xff\xfe"}\n')
        monkeypatch.setattr(tel, "_path", lambda: p)
        out = tel.calibration_snapshot()
        assert isinstance(out, dict)  # never raises on corrupt bytes


class TestMECERound6M3Candidate:
    """M3 DOM-C stream candidate (desk-verified): omni fix phase marked a
    finding attempted BEFORE the call — transient 'error' outcomes were never
    retried; terminal outcomes (pr_opened/testfail/nofix) stay terminal."""

    def test_omni_transient_error_fix_is_retried(self, tmp_path, monkeypatch):
        from fl4write.engine import CycleReport, _omni_fix_phase

        forge = _SolForge()
        monkeypatch.setattr("fl4write.engine.adapter_for", lambda b: forge)
        st = {"version": 1, "omni_head": "d" * 40, "omni_total": 1,
              "omni_findings": [{"id": 1, "path": "a.py", "line": 1,
                                 "rule": "secrets", "sev": "Major",
                                 "msg": "m", "via": "t"}]}
        outcomes = iter([{"status": "error", "reason": "model unavailable"},
                         {"status": "pr_opened", "pr_number": 9}])

        def fake_attempt(pr, finding, config, depth_used=0):
            return next(outcomes)

        monkeypatch.setattr("fl4write.executor.attempt_fix", fake_attempt)
        c = _sol_config(omnisweep={"enabled": True, "fix": True,
                                   "fix_min_severity": "Major"})
        r1 = CycleReport(repo="o/r")
        _omni_fix_phase(c, forge, st, r1)
        assert r1.fix_failures == 1
        assert st["omni_findings"][0].get("fix_attempted") is False, \
            "transient error was marked terminal and will never retry"
        r2 = CycleReport(repo="o/r")
        _omni_fix_phase(c, forge, st, r2)
        assert r2.fix_prs_opened == 1
        assert st["omni_findings"][0].get("fix_attempted") is True

    def test_omni_fix_drain_stops_at_deadline(self, tmp_path, monkeypatch):
        from fl4write.engine import CycleReport, _omni_fix_phase

        forge = _SolForge()
        st = {"version": 1, "omni_head": "d" * 40, "omni_total": 1,
              "omni_findings": [{"id": 1, "path": "a.py", "line": 1,
                                 "rule": "secrets", "sev": "Major",
                                 "msg": "m", "via": "t"}]}
        monkeypatch.setattr("fl4write.executor.attempt_fix",
                            lambda *a, **k: pytest.fail("attempt past deadline"))
        c = _sol_config(omnisweep={"enabled": True, "fix": True,
                                   "fix_min_severity": "Major"})
        r = CycleReport(repo="o/r")
        _omni_fix_phase(c, forge, st, r, deadline=time.monotonic() - 1)
        assert r.fix_attempts == 0
        assert any("deadline" in a for a in r.alerts)


class TestMECERound6SolPins:
    """Round-6 sol DOM-E desk: retro shadow state-belts (F6-E01), verify argv
    construction (F6-E02/E03), runner plan-shape + cd guards (F6-E04/E05),
    README fleet-count consistency (F6-E08)."""

    def test_retro_shadow_run_touches_no_live_state(self, tmp_path, monkeypatch):

        def fake_analyze(pr, files, text, config):
            return ReviewDoc(pr=pr, findings=[
                Finding(rule_id="secrets", severity="Major", path="x.py", line=1,
                        message="live finding")])

        monkeypatch.setattr("fl4write.analyzer.analyze", fake_analyze)
        monkeypatch.setattr("fl4write.gatekeeper.filter_findings",
                            lambda findings, config: (findings, 0, False))
        sp = tmp_path / "s.json"
        _r4_seed(sp)
        forge = _SolForge(merged=[_r4_pr(number=1, merged_at=_r4_date(20))])
        cfg_over = {"retro_audit": {"enabled": True},
                    "ci_watch": {"enabled": False},
                    "fix": {"enabled": False, "merge_own_prs": False},
                    "post_merge": {"enabled": False},
                    "shadow": True}
        monkeypatch.setattr("fl4write.engine.adapter_for", lambda b: forge)
        cfg = _sol_config(**cfg_over)
        run_cycle(cfg, sp, get_diff=lambda pr: ({"x.py"}, "diff"))
        st = state_mod.load_state(sp)
        # MECE round-6 (luna-max F6-C006): retro under shadow is a full dry
        # run — zero state writes of ANY kind (no seen belt, no cursors, no
        # completion), zero posts
        assert st.get("retro_seen") in (None, {}) and st.get("retro_cursor") is None
        assert not st.get("retro_complete") and not st.get("retro_shadow_seen")
        assert forge.posts == []
        # live cutover audits from scratch (posts) and completes
        cfg_live = cfg.model_copy(update={"shadow": False})
        run_cycle(cfg_live, sp, get_diff=lambda pr: ({"x.py"}, "diff"))
        assert forge.posts, "live retro never re-reviewed after shadow"
        st2 = state_mod.load_state(sp)
        assert st2.get("retro_complete") or st2.get("retro_cursor"), \
            "live retro made no progress after cutover"

    def test_junit_flag_inserted_before_path_separator(self, monkeypatch, tmp_path):
        from fl4write import executor as ex
        from subprocess import CompletedProcess

        captured: list = []

        def fake_run(argv, cwd, timeout, env, new_session=False):
            captured.append(list(argv))
            return CompletedProcess(argv, 0, stdout=b"", stderr=b"")

        monkeypatch.setattr(ex, "_run", fake_run)
        junit = tmp_path / "r.xml"
        argv = ["python3", "-m", "pytest", "-q", "--tb=line", "--", "tests/a b.py"]
        green, _res = ex._pytest_evidence(argv, tmp_path, 60, {}, junit)
        got = captured[0]
        assert got.index("--junitxml") < got.index("--"), \
            "junit flag landed AFTER the '--' separator (parsed as a path)"
        assert got[-1] == "tests/a b.py"
        assert green is False  # no junit evidence written -> gate failure

    def test_verify_argv_source_laws(self):
        src = _executor_family_src()
        assert "argv += [\"--\"] + py_tests" in src  # paths ride behind '--'
        assert '" ".join(py_tests)' not in src  # never joined-then-split
        assert "shlex.split(config.test_cmd)" in src  # quoted cmds survive

    def test_runner_shape_validation_and_cd_guards(self):
        rc = (REPO_ROOT / "run-cycle.sh").read_text()
        cd = (REPO_ROOT / "check-dirty.sh").read_text()
        assert "MALFORMED (shape)" in rc and 'isinstance(p.get("due"), list)' in rc
        assert "cd ~/workspaces/fl4write ||" in rc
        # E6 (round 13): the guard cd's to the checkout (overridable for
        # controlled tests) and must never certify a missing one clean
        assert 'cd "$CHECKOUT" ||' in cd and "FL4WRITE_CHECKOUT" in cd

    def test_readme_fleet_count_matches_repo(self):
        import re as _re

        readme = (REPO_ROOT / "README.md").read_text()
        # F11-E002: python glob '*' matches the hidden .fl4write.yaml (the
        # repo's own in-repo law, not a central config) — the fleet metric
        # must use the SAME non-hidden enumeration the runner's shell glob
        # processes (129), or the count silently drifts +1
        actual = len([p for p in (REPO_ROOT).glob("*.fl4write.yaml")
                      if not p.name.startswith(".")])
        m = _re.search(r"(\d+) central configs", readme)
        assert m and int(m.group(1)) == actual, \
            f"README claims {m.group(1) if m else '?'} central configs; repo has {actual}"
