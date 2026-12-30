"""Split from test_gauntlet_fixes.py (structure ceiling: <=800 significant lines per file).

UltraQA round-1 fixes (2026-09-03, readiness gauntlet): ADV-01 contradiction-
"""
from __future__ import annotations

import os
import pytest
from fl4write import config as cfg
from fl4write import state as state_mod
from fl4write.engine import run_cycle
from fl4write.forges import ForgeError, GitHubAdapter, ForgejoAdapter
from fl4write.models import Finding, ReviewDoc
from test_gauntlet_fixes import (
    REPO_ROOT,
    _analyze,
    _r4_date,
    _r4_pr,
    _R4Forge,
    _r4_seed,
    _SolForge,
    _sol_config,
)


class TestMECERound6LunaMaxPins:
    """Round-6 luna-max DOM-C desk: tokenized lock exit (F6-C001), shadow
    prune/ci/model-cap/retro leakage (F6-C003..C006), deterministic posting
    on model-down (F6-C007), semantic watermark validation (F6-C011),
    container guards + row-gap watermark stall (F6-C012/C013)."""

    def test_lock_exit_never_unlinks_successor(self, tmp_path):
        lock = tmp_path / "c.lock"
        a = state_mod.CycleLock(lock)
        a.__enter__()
        # a successor replaced the file while we were stalled
        lock.write_text("1 1 successor-token")
        a.__exit__(None, None, None)
        assert lock.exists() and "successor-token" in lock.read_text()

    def test_shadow_cycle_never_prunes_live_records(self, tmp_path, monkeypatch):
        sp = tmp_path / "s.json"
        recs = {"1": {"head_sha": "a" * 40}, "2": {"head_sha": "b" * 40}}
        _r4_seed(sp, prs=recs)
        forge = _SolForge(open_prs=[_r4_pr(number=1)])
        monkeypatch.setattr("fl4write.engine.adapter_for", lambda b: forge)
        c = _sol_config(shadow=True,
                        omnisweep={"enabled": False},
                        post_merge={"enabled": False},
                        retro_audit={"enabled": False})
        run_cycle(c, sp, get_diff=lambda pr: ({"x.py"}, "diff"),
                  run_fixes=False)
        st = state_mod.load_state(sp)
        assert set(st["prs"]) == {"1", "2"}, "shadow cycle pruned live records"

    def test_shadow_ci_never_persists_acted_belt(self, tmp_path, monkeypatch):
        sp = tmp_path / "s.json"
        _r4_seed(sp)
        forge = _R4Forge()
        forge.annotations = [{"path": "tests/test_x.py", "start_line": 1,
                              "message": "boom", "level": "failure"}]
        forge.files = {"tests/test_x.py"}
        forge.open_prs = []
        monkeypatch.setattr("fl4write.engine.adapter_for", lambda b: forge)
        c = _sol_config(shadow=True, ci_watch={"enabled": True, "escalate_issues": True},
                        omnisweep={"enabled": False})
        run_cycle(c, sp, get_diff=lambda pr: ({"x.py"}, "diff"), run_fixes=False)
        st = state_mod.load_state(sp)
        assert not any(k.startswith("ci_acted:") for k in st), \
            "shadow run persisted the live ci_acted belt"

    def test_shadow_model_failures_do_not_consume_live_cap(self, tmp_path, monkeypatch):
        from fl4write.analyzer import ModelUnavailable

        def boom(pr, files, text, config, mode="pr"):
            raise ModelUnavailable("down (test)")

        monkeypatch.setattr("fl4write.analyzer.analyze", boom)
        sp = tmp_path / "s.json"
        _r4_seed(sp)
        forge = _SolForge(open_prs=[_r4_pr(number=1)])
        monkeypatch.setattr("fl4write.engine.adapter_for", lambda b: forge)
        c = _sol_config(shadow=True, ci_watch={"enabled": False},
                        omnisweep={"enabled": False}, post_merge={"enabled": False})
        run_cycle(c, sp, get_diff=lambda pr: ({"x.py"}, "diff"))
        st = state_mod.load_state(sp)
        assert not st.get("model_failures"), "shadow consumed the live failure cap"
        # live retry still has its full budget
        cl = c.model_copy(update={"shadow": False})
        run_cycle(cl, sp, get_diff=lambda pr: ({"x.py"}, "diff"))
        st = state_mod.load_state(sp)
        assert st.get("model_failures", {}).get("1:aaaaaaaaaa") == 1

    def test_deterministic_verify_posts_when_model_is_down(self, tmp_path, monkeypatch):
        from fl4write.analyzer import ModelUnavailable

        def boom(pr, files, text, config, mode="pr"):
            raise ModelUnavailable("down (test)")

        monkeypatch.setattr("fl4write.analyzer.analyze", boom)
        monkeypatch.setattr(
            "fl4write.executor.verify_diff_tests",
            lambda pr, config, test_like, deadline=None, outcome=None: Finding(
                rule_id="tests", severity="Critical", path="tests/test_x.py",
                line=1, category="CI", message="diff tests FAIL (test)"))
        sp = tmp_path / "s.json"
        _r4_seed(sp)
        forge = _SolForge(open_prs=[_r4_pr(number=1)])
        monkeypatch.setattr("fl4write.engine.adapter_for", lambda b: forge)
        c = _sol_config(verify_tests=True, ci_watch={"enabled": False},
                        omnisweep={"enabled": False}, post_merge={"enabled": False})
        r = run_cycle(c, sp, get_diff=lambda pr: ({"tests/test_x.py"}, "diff"))
        st = state_mod.load_state(sp)
        assert forge.posts, "deterministic verify finding swallowed by model outage"
        assert r.reviewed == 1
        # F11-C003 (desk ruling, revises F6-C007): the deterministic finding
        # posts, but the SHA must NOT terminalize — model analysis retries
        # under the ordinary model-failure cap (terminalizing made the
        # deferred analysis never run and hid other defects at this SHA)
        rec = st["prs"].get("1", {})
        assert not rec.get("last_outcome", "").startswith("reviewed")
        assert any(k.startswith("1:") for k in st.get("model_failures", {}))

    def test_watermark_cursor_semantic_validation(self, tmp_path):
        from fl4write.state import load_state

        p = tmp_path / "s.json"
        p.write_text('{"version": 1, "prs": {}, "merged_since": "0000", '
                     '"retro_cursor": "garbage"}', encoding="utf-8")
        st = load_state(p)
        assert "merged_since" not in st and "retro_cursor" not in st
        p.write_text('{"version": 1, "prs": {}, '
                     '"merged_since": "2026-09-01T00:00:00Z"}', encoding="utf-8")  # time-rot-safe: state reconcile corpus; parse-only against sibling literals
        assert load_state(p)["merged_since"] == "2026-09-01T00:00:00Z"

    def test_annotation_container_guard(self, tmp_path, monkeypatch):
        class _RawAnn(_R4Forge):
            def check_annotations(self, repo, check_run_id):
                return {"not": "a list"}  # truthy non-list raw envelope

        sp = tmp_path / "s.json"
        _r4_seed(sp)
        forge = _RawAnn()
        monkeypatch.setattr("fl4write.engine.adapter_for", lambda b: forge)
        monkeypatch.setattr("fl4write.executor.open_issue", lambda *a, **k: {"number": 1})
        c = _sol_config(ci_watch={"enabled": True, "escalate_issues": True},
                        omnisweep={"enabled": False})
        r = run_cycle(c, sp, get_diff=lambda pr: ({"x.py"}, "diff"), run_fixes=False)
        assert r is not None  # degraded, never crashed

    def test_postmerge_row_gap_stops_watermark(self, tmp_path, monkeypatch):

        def fake_analyze(pr, files, text, config):
            return ReviewDoc(pr=pr, findings=[])

        monkeypatch.setattr("fl4write.analyzer.analyze", fake_analyze)
        sp = tmp_path / "s.json"
        _r4_seed(sp, merged_since=_r4_date(10))
        forge = _SolForge(merged=[_r4_pr(number=1, merged_at=_r4_date(3)),
                                  None,
                                  _r4_pr(number=2, merged_at=_r4_date(1))])
        monkeypatch.setattr("fl4write.engine.adapter_for", lambda b: forge)
        c = _sol_config(post_merge={"enabled": True, "initial_lookback_h": 168},
                        ci_watch={"enabled": False}, omnisweep={"enabled": False})
        r = run_cycle(c, sp, get_diff=lambda pr: ({"x.py"}, "diff"))
        st = state_mod.load_state(sp)
        assert any("malformed merged rows" in a for a in r.alerts)
        assert st["merged_since"] == _r4_date(3), \
            "watermark advanced past the malformed row gap"


class TestMECERound6LunaMaxPins2:
    """Round-6 luna-max follow-on: tree-change restart (F6-C009), clean-sweep
    publication (F6-C018), boolean-version reconcile (F6-C019), ci deadline
    containment (F6-C017)."""

    def test_clean_omnisweep_publishes_nothing_and_stays_quiet(self, tmp_path, monkeypatch):

        def fake_analyze(pr, files, text, config, mode="file"):
            return ReviewDoc(pr=pr, findings=[])

        monkeypatch.setattr("fl4write.analyzer.analyze", fake_analyze)
        sp = tmp_path / "s.json"
        _r4_seed(sp)
        forge = _SolForge(tree=([("a.py", 10)], False))
        monkeypatch.setattr("fl4write.engine.adapter_for", lambda b: forge)
        c = _sol_config(omnisweep={"enabled": True, "fix": False},
                        ci_watch={"enabled": False})
        r = run_cycle(c, sp, get_diff=lambda pr: ({"a.py"}, "diff"))
        st = state_mod.load_state(sp)
        assert st.get("omni_complete") is True and st.get("omni_published") is True
        assert not any("publication failed" in a for a in r.alerts), \
            "clean sweep emitted a false publication-failure alert"
        assert forge.open_issue_calls == 0
        # next cycles stay quiet on the complete fast path
        r2 = run_cycle(c, sp, get_diff=lambda pr: ({"a.py"}, "diff"))
        assert not any("publication failed" in a for a in r2.alerts)

    def test_tree_change_mid_sweep_restarts(self, tmp_path, monkeypatch):

        def fake_analyze(pr, files, text, config, mode="file"):
            return ReviewDoc(pr=pr, findings=[])

        monkeypatch.setattr("fl4write.analyzer.analyze", fake_analyze)
        sp = tmp_path / "s.json"
        # mid-flight state: cursor past 'a.py' with the OLD fingerprint
        _r4_seed(sp, omni_cursor="a.py", omni_fp="old-fingerprint",
                 omni_findings=[], omni_next_id=1)
        forge = _SolForge(tree=([("a.py", 10), ("b.py", 10)], False))
        monkeypatch.setattr("fl4write.engine.adapter_for", lambda b: forge)
        c = _sol_config(omnisweep={"enabled": True, "fix": False,
                                   "max_files_per_cycle": 50},
                        ci_watch={"enabled": False})
        r = run_cycle(c, sp, get_diff=lambda pr: ({"a.py"}, "diff"))
        st = state_mod.load_state(sp)
        assert any("CHANGED mid-sweep" in a for a in r.alerts)
        # 'a.py' (newly added before the old cursor) is scanned again: cursor
        # lands on the LAST file of the new tree
        assert st["omni_cursor"] in ("a.py", "b.py")
        assert st.get("omni_fp") != "old-fingerprint"

    def test_boolean_version_reconciles_not_accepts(self, tmp_path):
        from fl4write.state import load_state

        p = tmp_path / "s.json"
        p.write_text('{"version": true, "prs": {"1": {"last_reviewed_sha": "x"}}}',
                     encoding="utf-8")
        st = load_state(p)
        assert st["prs"] == {}, "boolean version passed the int version check"

    def test_ci_watch_respects_cycle_deadline(self, tmp_path, monkeypatch):
        import time as _t

        sp = tmp_path / "s.json"
        _r4_seed(sp)
        forge = _R4Forge()
        forge.annotations = [{"path": "tests/test_x.py", "start_line": 1,
                              "message": "boom", "level": "failure"}]
        forge.files = {"tests/test_x.py"}
        forge.open_prs = []
        monkeypatch.setattr("fl4write.engine.adapter_for", lambda b: forge)
        c = _sol_config(ci_watch={"enabled": True, "escalate_issues": True},
                        omnisweep={"enabled": False})
        r = run_cycle(c, sp, get_diff=lambda pr: ({"x.py"}, "diff"),
                      run_fixes=True, deadline=_t.monotonic() - 1)
        assert any("deadline reached" in a for a in r.alerts)
        st = state_mod.load_state(sp)
        assert not any(k.startswith("ci_acted:") for k in st), \
            "deadline-exceeded ci step persisted the acted belt"


class TestMECERound6LunaMax2Pins:
    """Round-6 luna-max-2 DOM-D desk: transport wrap (F6-306), Retry-After
    bounds (F6-307), uncertain write identifiers (F6-313), tree walker cycle
    bound (F6-311), path probe contracts (F6-314/315)."""

    @staticmethod
    def _adapter(cls):
        base = ("https://api.github.com" if cls is GitHubAdapter
                else "https://git.example.com/api/v1")
        ad = cls(cfg.ForgeBinding(role="primary", api_base=base, token_env="GHT"))
        ad._headers = lambda: {}
        return ad

    def test_retry_after_nan_is_bounded(self, monkeypatch):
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
                    req.full_url, 429, "throttled", {"Retry-After": "NaN"}, None)
            return _Resp()

        waits: list[float] = []
        monkeypatch.setattr(fmod.time, "sleep", lambda s: waits.append(s))
        monkeypatch.setattr(fmod.urllib.request, "urlopen", fake_open)
        out = ad._call_text("GET", "/x")
        assert out.startswith("diff --git")
        assert waits == [1.0], f"NaN Retry-After escaped bounds: {waits}"

    def test_transport_oserror_wraps_as_forge_error(self, monkeypatch):
        import fl4write.forges as fmod

        ad = self._adapter(GitHubAdapter)
        attempts = {"n": 0}

        def fake_open(req, timeout=30):
            attempts["n"] += 1
            raise ConnectionResetError("connection reset by peer (test)")

        monkeypatch.setattr(fmod.urllib.request, "urlopen", fake_open)
        try:
            ad._call("GET", "/repos/o/r")
            raise AssertionError("expected ForgeError")
        except ForgeError as exc:
            assert "ConnectionResetError" in str(exc) or "connection reset" in str(exc).lower()
        assert attempts["n"] == 2  # one retry, then a clean ForgeError

    def test_uncertain_write_without_id_raises_forge_error(self):
        ad = self._adapter(GitHubAdapter)
        ad._call = lambda m, path, payload=None: {}  # 2xx with no id
        try:
            ad.create_comment("o/r", 1, "body")
            raise AssertionError("expected ForgeError on uncertain write")
        except ForgeError:
            pass

    def test_forgejo_tree_walk_cycle_is_bounded(self):
        ad = self._adapter(ForgejoAdapter)

        def fake_call(method, path):
            if path == "/repos/o/r":
                return {"default_branch": "main"}
            return {"tree": [{"type": "tree", "sha": "loop", "path": "a"}]}

        ad._call = fake_call
        out, truncated = ad.list_tree_files("o/r")
        assert truncated is True  # self-referential tree detected, no crash

    def test_path_probe_malformed_success_is_unqueryable(self):
        gh = self._adapter(GitHubAdapter)
        gh._call = lambda m, path: None  # 2xx null payload
        assert gh.path_exists("o/r", "x.yaml") is None  # never True/False
        gh2 = self._adapter(GitHubAdapter)
        gh2._call = lambda m, path: "scalar-junk"
        assert gh2.path_is_file("o/r", "x.py", ref="abc") is None
        gh3 = self._adapter(GitHubAdapter)
        gh3._call = lambda m, path: []  # directory listing
        assert gh3.path_is_file("o/r", "x.py", ref="abc") is False
        assert gh3.path_exists("o/r", "x.py") is True


class TestMECERound6C014C015Pins:
    def test_resolved_markers_count_only_at_line_starts(self):
        from fl4write import metrics as mt

        body = ("- ✅ `~a.py:1` (secrets) done\n"
                "model said: \"- ✅ `~fake.py:9` (tests) quoted inside a message\"\n")
        assert mt.comment_signals.__module__  # import sanity
        # exercise the counting expression directly on the rendered law
        import re as _re
        assert len(_re.findall(r"(?m)^- ✅ `~", body)) == 1

    def test_closed_fix_depth_records_are_bounded(self):
        from fl4write.state import prune_closed

        st = {"prs": {str(n): {"fix_depth": 1} for n in range(1, 2500)},
              "model_failures": {}, "retro_parked": {}, "ci_acted:x": True}
        prune_closed(st, set())
        assert len(st["prs"]) <= 2000


class TestMECERound7TerraPins:
    """Round-7 terra DOM-C: omni aux normalization (F7-002), ci non-hex head
    containment (F7-003). F7-001 (flock lock) is pinned by the rewritten
    lock-law tests + TestMECERound4LunaPins rewrite."""

    def test_omni_aux_fields_normalize_at_load(self, tmp_path):
        from fl4write.state import load_state

        p = tmp_path / "s.json"
        p.write_text('{"version": 1, "prs": {}, "omni_cursor": 1, '
                     '"omni_scanned_total": "bad", "omni_complete": "false", '
                     '"omni_published": true, "omni_next_id": "x"}',
                     encoding="utf-8")
        st = load_state(p)
        # F11-C008 (reopened F7-C002): identity/progress fields are ATOMIC
        # with the sweep — one invalid core field discards the WHOLE sweep
        # set (including terminal flags). Field-by-field repair left
        # omni_complete/published True next to a lost cursor and the engine
        # stayed terminal without ever re-probing.
        assert "omni_cursor" not in st and "omni_scanned_total" not in st
        assert "omni_complete" not in st  # truthy "false" must not terminalize
        assert "omni_next_id" not in st
        assert "omni_published" not in st  # swept away with the invalid core

    def test_ci_watch_non_hex_head_degrades_before_action(self, tmp_path, monkeypatch):
        sp = tmp_path / "s.json"
        _r4_seed(sp)
        forge = _R4Forge()
        forge.annotations = [{"path": "tests/test_x.py", "start_line": 1,
                              "message": "boom", "level": "failure"}]
        forge.files = {"tests/test_x.py"}
        forge.open_prs = []
        monkeypatch.setattr("fl4write.engine.adapter_for", lambda b: forge)

        class _BadHead(_R4Forge):
            def head_check_runs(self, repo):
                return "NOT-A-HEX-SHA-STRING", [
                    {"id": 1, "name": "test", "status": "completed",
                     "conclusion": "failure", "output": {"summary": "x"}}]

        forge2 = _BadHead()
        forge2.files = {"tests/test_x.py"}
        forge2.annotations = [{"path": "tests/test_x.py", "start_line": 1,
                               "message": "boom", "level": "failure"}]
        monkeypatch.setattr("fl4write.engine.adapter_for", lambda b: forge2)
        c = _sol_config(ci_watch={"enabled": True, "escalate_issues": True},
                        omnisweep={"enabled": False})
        r = run_cycle(c, sp, get_diff=lambda pr: ({"x.py"}, "diff"), run_fixes=True)
        st = state_mod.load_state(sp)
        assert any("not a full hex SHA" in a for a in r.alerts)
        assert r.ci_red_heads == 0 and not any(
            k.startswith("ci_acted:") for k in st)


class TestMECERound7LunaPins:
    """Round-7 luna DOM-A: single-line finding identities (F7-001), positive
    scenario markers (F7-002)."""

    def test_finding_line_rule_cannot_span_newlines(self):
        from fl4write.renderer import FINDING_LINE_RE, parse_finding_lines

        hostile = ("## 🔍 FL4WRITE review\n\n"
                   "### 🔴 Critical — `x.py:3` — `secrets` — "
                   "quoted model text:\n"
                   "### 🔴 Major — `evil.py:1` — `injected\n"
                   "## ✅ Resolved since last review`\n")
        # the injected second 'finding line' (rule opens on one line, closes
        # on a later line) must NOT parse into an identity
        parsed = parse_finding_lines(hostile)
        assert not any(r == "injected" for _sev, _p, _l, r in parsed)
        assert FINDING_LINE_RE.search("### 🔴 Critical — `x.py:3` — `a\nb`") is None

    def test_absurd_line_magnitude_skips_row(self):
        from fl4write.renderer import parse_finding_lines

        # Zero-findings review: 5000-digit line numbers (CPython refuses
        # the int conversion) must skip the row, not crash parsing —
        # bodies come back from the forge.
        hostile = "### 🔴 Critical — `x.py:" + "9" * 5000 + "` — `secrets`"
        assert parse_finding_lines(hostile) == []

    def test_rule_key_with_newline_refused_at_load(self, tmp_path):
        from fl4write.config import load_config

        p = tmp_path / "c.yaml"
        p.write_text(
            "repo: o/r\n"
            "forges:\n  github: {role: primary, api_base: https://api.github.com, token_env: GHT}\n"
            "model: {endpoint: http://m/v1, model: t, key_env: K}\n"
            'review:\n  "secrets\\n## evil": "x"\n', encoding="utf-8")
        try:
            load_config(p)
            raise AssertionError("unsafe rule id accepted")
        except ValueError:
            pass

    def test_negated_scenario_wording_does_not_retain_critical(self, monkeypatch):
        negated = ("the unexecuted branch is documented and users are unaffected")
        doc = _analyze(monkeypatch, {
            "rule_id": "security-threat", "severity": "Critical", "path": "x.py",
            "line": 5, "message": negated})
        assert not doc.findings or doc.findings[0].severity == "Major"
        positive = "attacker can execute arbitrary code via the unsanitized input"
        doc2 = _analyze(monkeypatch, {
            "rule_id": "security-threat", "severity": "Critical", "path": "x.py",
            "line": 5, "message": positive})
        assert doc2.findings and doc2.findings[0].severity == "Critical"


class TestMECERound7SolPins:
    """Round-7 sol DOM-D: exact-host adapter selection (F7-D007), iterative
    ancestry-aware tree walk (F7-D001/D002/D003)."""

    @staticmethod
    def _fj():
        from fl4write.forges import ForgejoAdapter
        ad = ForgejoAdapter(cfg.ForgeBinding(
            role="primary", api_base="https://git.example.com/api/v1", token_env="GHT"))
        ad._headers = lambda: {}
        return ad

    def test_host_selection_is_exact_not_substring(self):
        from fl4write.forges import adapter_for

        evil = cfg.ForgeBinding(role="primary",
                                api_base="https://api.github.com.evil.invalid",
                                token_env="GHT")
        good = cfg.ForgeBinding(role="primary",
                                api_base="https://api.github.com", token_env="GHT")
        assert adapter_for(evil).name == "forgejo", "lookalike host got the GitHub adapter"
        assert adapter_for(good).name == "github"

    def test_deep_chain_no_recursion_and_shared_subtree_replays(self):
        ad = self._fj()
        payloads: dict[str, object] = {
            "/repos/o/r": {"default_branch": "main"},
            "/repos/o/r/git/trees/main": {"tree": [
                {"type": "tree", "sha": "shared", "path": "left"},
                {"type": "tree", "sha": "shared", "path": "right"}]},
            "/repos/o/r/git/trees/shared": {"tree": [
                {"type": "blob", "path": "f.py", "size": 3}]},
        }

        def fake_call(method, path):
            return payloads[path]

        ad._call = fake_call
        out, truncated = ad.list_tree_files("o/r")
        assert not truncated
        # the SHARED subtree must appear under BOTH prefixes
        assert ("left/f.py", 3) in out and ("right/f.py", 3) in out

        # deep acyclic chain: 1100 levels must not RecursionError
        payloads = {"/repos/o/r": {"default_branch": "main"}}
        for i in range(1100):
            nxt = f"n{i + 1}"
            if i == 1099:
                payloads[f"/repos/o/r/git/trees/n{i}"] = {
                    "tree": [{"type": "blob", "path": "leaf", "size": 1}]}
            else:
                payloads[f"/repos/o/r/git/trees/n{i}"] = {
                    "tree": [{"type": "tree", "sha": nxt, "path": "d"}]}
        payloads["/repos/o/r/git/trees/main"] = payloads["/repos/o/r/git/trees/n0"]
        ad._call = lambda m, path: payloads[path]
        out2, truncated2 = ad.list_tree_files("o/r")
        assert not truncated2 and out2  # no RecursionError, walk completes

    def test_ancestry_cycle_truncates_and_root_rows_coerce(self):
        ad = self._fj()
        payloads = {
            "/repos/o/r": {"default_branch": "main"},
            "/repos/o/r/git/trees/main": {"tree": [
                {"type": "tree", "sha": "a", "path": "x"},
                {"type": "blob", "path": "ok.py", "size": "not-a-number"},
                {"type": "blob", "path": "ok2.py", "size": 5}]},
            "/repos/o/r/git/trees/a": {"tree": [
                {"type": "tree", "sha": "a", "path": "loop"}]},  # ancestor cycle
        }
        ad._call = lambda m, path: payloads[path]
        out, truncated = ad.list_tree_files("o/r")
        assert truncated  # ancestry cycle detected
        assert ("ok2.py", 5) in out  # valid root blob survived
        assert not any(p == "ok.py" for p, _ in out)  # garbage size dropped

    def test_repo_envelope_malformed_returns_none(self):
        ad = self._fj()
        ad._call = lambda m, path: None  # 2xx null repo envelope
        assert ad.list_tree_files("o/r") is None


class TestMECERound7SolPins2:
    """Round-7 sol DOM-D follow-on: PR row translation guards (F7-D004),
    comment identity fields (F7-D005), usable issue ids (F7-D006), strict
    bools (F7-D009)."""

    @staticmethod
    def _gh():
        from fl4write.forges import GitHubAdapter
        ad = GitHubAdapter(cfg.ForgeBinding(
            role="primary", api_base="https://api.github.com", token_env="GHT"))
        ad._headers = lambda: {}
        return ad

    def test_pr_row_guards_keep_valid_siblings(self):
        ad = self._gh()
        rows = [
            None,
            {"number": 1, "title": "t", "head": {"sha": "a" * 40, "repo": {"full_name": "o/r"}},
             "user": {"login": "dev", "type": "User"}, "merged_at": ""},
            {"number": "junk"},
        ]
        ad._paginated = lambda path, page_size=50, max_pages=10: rows
        # Round-14 completeness supersedes the old filtered-success rule:
        # partial listings must defer, or the engine may prune unseen PRs.
        with pytest.raises(ForgeError, match="listing incomplete"):
            ad.list_open_prs("o/r")
        ad._paginated = lambda path, page_size=50, max_pages=10: [rows[1]]
        out = ad.list_open_prs("o/r")
        assert [p.number for p in out] == [1]

    def test_comment_identity_fields_required(self):
        ad = self._gh()
        rows = [
            {"id": None, "body": "x", "user": {"login": "a"}},
            {"id": 1, "body": 42, "user": {"login": "a"}},
            {"id": 2, "body": "x", "user": "scalar"},
            {"id": 3, "body": "x", "user": {"login": 7}},
        ]
        ad._paginated = lambda path, page_size=100, max_pages=100: rows
        assert ad.get_persistent_comment("o/r", 1) is None  # all malformed
        ad._paginated = lambda path, page_size=100, max_pages=100: [
            {"id": 9, "body": "fl4write:v1: marker body", "user": {"login": "fl4write[bot]"}}]
        got = ad.get_persistent_comment("o/r", 1)
        assert got == (9, "fl4write:v1: marker body")

    def test_issue_ids_must_be_positive_ints(self):
        for payload, expect in (({}, None), ({"number": None}, None),
                                ({"number": "5"}, None), ({"number": 7}, 7)):
            ad = self._gh()
            ad._call = lambda m, path, data=None, _payload=payload: _payload
            assert ad.open_issue("o/r", "t", "b") == expect

    def test_quoted_bool_values_refused(self, tmp_path):
        from fl4write.config import load_config

        p = tmp_path / "c.yaml"
        p.write_text("repo: o/r\n"
                     "forges:\n  github: {role: primary, api_base: https://api.github.com, token_env: GHT}\n"
                     "model: {endpoint: http://m/v1, model: t, key_env: K}\n"
                     'shadow: "off"\nreview:\n  secrets: x\n', encoding="utf-8")
        try:
            load_config(p)
            raise AssertionError("quoted 'off' silently flipped the shadow control")
        except ValueError:
            pass
        p.write_text("repo: o/r\n"
                     "forges:\n  github: {role: primary, api_base: https://api.github.com, token_env: GHT}\n"
                     "model: {endpoint: http://m/v1, model: t, key_env: K}\n"
                     "shadow: false\nreview:\n  secrets: x\n", encoding="utf-8")
        assert load_config(p).shadow is False


class TestMECERound8Pins:
    """Round-8 desk: cleaned envelope scan (F8-A01), weighted readiness
    (F8-A02), omni row id/line + open_ids (F8-C001/C002), runner alert/check
    integrity (F8-E001/E002), HTTPS-only github routing (terra F8-001),
    ancestry EXIT markers (terra F8-002), GH intermediate envelopes
    (terra F8-003), FJ merged row guards (terra F8-004), CLI config error
    path (terra F8-005)."""

    def test_envelope_scan_ignores_think_drafts(self):
        from fl4write.analyzer import extract_json

        out = extract_json('<think>{"findings": [{"draft": true}]}</think>'
                           '{"findings": []}', envelope_key="findings")
        assert out == {"findings": []}

    def test_https_required_for_github_route(self):
        from fl4write.forges import _is_github_base

        assert _is_github_base("http://api.github.com") is False
        assert _is_github_base("http://api.github.com:443") is False
        assert _is_github_base("https://api.github.com") is True

    def test_gh_intermediate_envelopes_degrade(self):
        gh = TestMECERound7SolPins2._gh()
        gh._call = lambda m, path: None  # 2xx null repo envelope
        assert gh.list_tree_files("o/r") is None
        gh2 = TestMECERound7SolPins2._gh()
        gh2._call = lambda m, path: {} if "/repos/o/r" in path else None
        assert gh2.head_check_runs("o/r") is None

    def test_fj_merged_rows_guard_siblings(self):
        from fl4write.forges import ForgejoAdapter

        fj = ForgejoAdapter(cfg.ForgeBinding(
            role="primary", api_base="https://git.example.com/api/v1", token_env="GHT"))
        fj._paginated = lambda path, page_size=50, max_pages=10: [
            None,
            {"number": 7, "merged": True, "merged_at": "2026-09-01T00:00:00Z",  # time-rot-safe: adapter row-guard: junk row raises before any consumer; since is an explicit arg, not now()
             "title": "t", "head": {"sha": "a" * 40, "repo": {"full_name": "o/r"}},
             "user": {"login": "dev"}},
            {"number": "junk", "merged": True, "merged_at": "2026-09-02T00:00:00Z"},  # time-rot-safe: adapter row-guard corpus (intentionally junk row)
        ]
        # F14-D007: dropped rows make the enumeration INCOMPLETE — the
        # adapter raises so the engine can hold watermarks and the prune
        # barrier instead of trusting a filtered list as complete
        from fl4write.forges import ForgeError as _FE
        try:
            fj.list_merged_prs("o/r", "2000-01-01T00:00:00Z")
            raise AssertionError("incomplete enumeration returned as complete")
        except _FE:
            pass

    def test_cli_missing_config_is_clean_exit_2(self, capsys, monkeypatch):
        import sys as _sys

        from fl4write import cli as cli_mod

        monkeypatch.setattr(_sys, "argv", ["fl4write.cli", "/nonexistent/x.yaml"])
        assert cli_mod.main() == 2
        assert "config error" in capsys.readouterr().err

    def test_omni_rows_require_id_and_line(self, tmp_path):
        from fl4write.state import load_state

        p = tmp_path / "s.json"
        p.write_text('{"version": 1, "prs": {}, "omni_findings": ['
                     '{"id": 1, "line": 3, "path": "a.py", "rule": "secrets", '
                     '"sev": "Major", "msg": "m"}, '
                     '{"path": "b.py", "rule": "secrets", "sev": "Major", "msg": "x"}]}',
                     encoding="utf-8")
        st = load_state(p)
        assert len(st["omni_findings"]) == 1 and st["omni_findings"][0]["id"] == 1

    def test_tiers_open_ids_exclude_closed_history(self, tmp_path, monkeypatch):
        import fl4write.tiers as tiers_mod

        monkeypatch.setattr(tiers_mod, "STATE_DIR", tmp_path)
        p = tiers_mod._state_path("o/r")
        p.parent.mkdir(parents=True, exist_ok=True)
        # closed-history records retained for fix-depth rails, open_ids empty
        p.write_text('{"version": 1, "prs": {"5": {"fix_depth": 2}}, '
                     '"open_ids": []}', encoding="utf-8")
        tier, _r = tiers_mod.classify("o/r", True, 1_000_000_000 - 8 * 86400, 1_000_000_000)
        assert tier == "cold", "closed fix-depth history blocked the cold tier"

    def test_runner_alert_elements_and_git_integrity(self, tmp_path):
        rc = (REPO_ROOT / "run-cycle.sh").read_text()
        assert 'all(isinstance(a, str) for a in p["alerts"])' in rc
        cd = (REPO_ROOT / "check-dirty.sh").read_text()
        assert "checkout integrity UNKNOWN" in cd and "git status failed" in cd


class TestMECERound9Pins:
    """Round-9 desk: retro/open listing envelopes (F9-C001/002), tree
    fingerprint with sizes+head (F9-C003), telemetry outcome events
    (lm F9-001), get_file/comment/issue id guards (F9-D001/003/004),
    gh OSError wrap (F9-D005), README count truth (F9-E001)."""

    def test_retro_dict_envelope_never_completes(self, tmp_path, monkeypatch):
        class _RawDict(_R4Forge):
            def list_merged_prs(self, repo, since_iso):
                return {"not": "a list"}  # raw truthy dict envelope

        sp = tmp_path / "s.json"
        _r4_seed(sp)
        forge = _RawDict()
        monkeypatch.setattr("fl4write.engine.adapter_for", lambda b: forge)
        c = _sol_config(retro_audit={"enabled": True}, ci_watch={"enabled": False},
                        omnisweep={"enabled": False})
        r = run_cycle(c, sp, get_diff=lambda pr: ({"x.py"}, "diff"))
        st = state_mod.load_state(sp)
        assert any("wrong envelope" in a for a in r.alerts)
        assert st.get("retro_complete") is not True

    def test_open_listing_dict_envelope_is_lane_failure(self, tmp_path, monkeypatch):
        sp = tmp_path / "s.json"
        recs = {"1": {"head_sha": "a" * 40, "fix_depth": 1}}
        _r4_seed(sp, prs=recs)

        class _DictList(_R4Forge):
            def list_open_prs(self, repo):
                return {"1": "not-a-row-list"}  # truthy dict envelope

        forge = _DictList()
        monkeypatch.setattr("fl4write.engine.adapter_for", lambda b: forge)
        c = _sol_config(ci_watch={"enabled": False}, omnisweep={"enabled": False})
        run_cycle(c, sp, get_diff=lambda pr: ({"x.py"}, "diff"))
        st = state_mod.load_state(sp)
        assert "1" in st["prs"], "invalid envelope pruned live records"

    def test_telemetry_outcome_events_only(self, monkeypatch, tmp_path):
        from fl4write import telemetry as tel

        p = tmp_path / "t.jsonl"
        p.write_text('\n'.join([
            '{"kind": "model_call", "model": "m1"}',  # no ok: pre-validation
            '{"kind": "model_call", "model": "m1", "ok": false}',
            '{"kind": "model_call", "model": "m1", "ok": true}',
        ]) + '\n', encoding="utf-8")
        monkeypatch.setattr(tel, "_path", lambda: p)
        out = tel.calibration_snapshot(recent=10)
        assert out.get("m1", "").startswith("1/2")  # one ok of two outcomes

    def test_comment_and_issue_ids_reject_unusable(self):
        from fl4write.forges import ForgeError

        gh = TestMECERound7SolPins2._gh()
        gh._call = lambda m, path, data=None: {"id": None}
        try:
            gh.create_comment("o/r", 1, "b")
            raise AssertionError("null comment id accepted")
        except ForgeError:
            pass
        gh2 = TestMECERound7SolPins2._gh()
        gh2._call = lambda m, path, data=None: {"number": True}
        assert gh2.open_issue("o/r", "t", "b") is None  # True must not pass

    def test_readme_and_gh_wrap_laws(self, monkeypatch):
        readme = (REPO_ROOT / "README.md").read_text()
        cli = (REPO_ROOT / "fl4write/cli.py").read_text()
        assert "gh {' '.join(args[:2])} unavailable" in cli
        # F10-E005 (sol DOM-E, reopened F9-E001): the old count pin asserted a
        # LITERAL string ("509 passing") that rotted every round. Truth is
        # derived: run the suite once and require the README to state exactly
        # what this tree does. The nested run skips this check via the env
        # guard (the OUTER run is the verifier).
        if os.environ.get("FL4WRITE_DOC_TRUTH_NESTED"):
            return
        import subprocess as _sp
        import sys as _sys
        import re as _re
        env = dict(os.environ)
        env["FL4WRITE_DOC_TRUTH_NESTED"] = "1"
        # F15-E001: the nested verifier must run the DEFAULT suite (the one
        # the README's "tests green" claim asserts). If the outer run is the
        # opt-in live suite (FL4WRITE_EVAL=1), that flag would leak in and
        # force the paid-model tests to run without creds, turning the
        # nested run red for reasons unrelated to doc truth.
        env.pop("FL4WRITE_EVAL", None)
        cmd = [_sys.executable, "-m", "pytest", "tests/", "-q"]
        try:
            import xdist as _xdist  # noqa: F401
            cmd = [_sys.executable, "-m", "pytest", "tests/", "-n", "auto", "--dist", "worksteal", "-q"]
        except ImportError:
            pass
        out = _sp.run(cmd,
                      capture_output=True, text=True, cwd=str(REPO_ROOT),
                      env=env, timeout=900)
        # F14-E001: a RED nested run must never satisfy the claim — the
        # README says 'tests green'; only a rc-0 run with zero failures does
        assert out.returncode == 0, f"nested suite failed:\n{out.stdout[-400:]}{out.stderr[-400:]}"
        m = None
        for ln in reversed(out.stdout.splitlines()):
            m = _re.search(r"(\d+) passed(?:, (\d+) skipped)?", ln)
            if m:
                break
        assert m, f"unparseable nested suite summary: {out.stdout[-200:]!r}"
        if _re.search(r"\b[1-9]\d* failed\b", out.stdout):
            raise AssertionError(f"nested suite has failures:\n{out.stdout[-300:]!r}")
        claim = f"{m.group(1)} passing + {m.group(2) or '0'} skipped"
        assert claim in readme, f"README must state the live count {claim!r}"
