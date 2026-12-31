"""Split from test_gauntlet_fixes.py (structure ceiling: <=800 significant lines per file).

UltraQA round-1 fixes (2026-09-03, readiness gauntlet): ADV-01 contradiction-
"""
from __future__ import annotations

import os
import time
from pathlib import Path
import pytest
from fl4write import config as cfg
from fl4write import state as state_mod
from fl4write.engine import run_cycle
from fl4write.forges import ForgeAdapter, ForgeError, GitHubAdapter
from fl4write.models import Finding, PullRequest, ReviewDoc
from test_gauntlet_fixes import (
    _executor_family_src,
    REPO_ROOT,
    make_config,
    _R4Forge,
    _r4_seed,
    _SolForge,
    _sol_config,
)


class TestMECERound7BE:
    """Round-7 luna-max2 DOM-B + luna-max DOM-E: merge-scan row containment
    (F7-B001), issues watermark normalization (F7-B002), configured-command
    shlex argv (F7-B003), NUL-delimited runner dispatch (F7-E001)."""

    def test_merge_scan_malformed_rows_skip(self, monkeypatch):
        from fl4write import executor as ex

        calls = {"n": 0}

        def fake_api(method, path, data=None):
            calls["n"] += 1
            if path.startswith("/repos/o/r/pulls?state=open"):
                return [{}, {}]  # both malformed: must skip, never raise
            return {}

        monkeypatch.setattr(ex, "_gh_api", fake_api)
        import fl4write.config as cfg_mod
        c = cfg_mod.RepoConfig.model_validate({
            "repo": "o/r",
            "forges": {"github": {"role": "primary", "api_base": "https://api.github.com",
                                  "token_env": "GHT"}},
            "model": {"endpoint": "http://m/v1", "model": "t", "key_env": "K"},
            "fix": {"enabled": True, "merge_own_prs": True},
        })
        out = ex.check_and_merge_own_prs(c, "fl4write[bot]")
        assert out == []  # scan completed; malformed rows were skipped

    def test_merge_scan_names_non_list_envelope(self, monkeypatch, caplog):
        import logging

        from fl4write import executor as ex

        def fake_api(method, path, data=None):
            return {"total_count": 1}  # shape drift, not a PR list

        monkeypatch.setattr(ex, "_gh_api", fake_api)
        import fl4write.config as cfg_mod
        c = cfg_mod.RepoConfig.model_validate({
            "repo": "o/r",
            "forges": {"github": {"role": "primary", "api_base": "https://api.github.com",
                                  "token_env": "GHT"}},
            "model": {"endpoint": "http://m/v1", "model": "t", "key_env": "K"},
            "fix": {"enabled": True, "merge_own_prs": True},
        })
        with caplog.at_level(logging.WARNING, logger="fl4write.executor"):
            assert ex.check_and_merge_own_prs(c, "fl4write[bot]") == []
        assert "non-list envelope" in caplog.text

    def test_merge_scan_stops_at_deadline(self, monkeypatch):

        from fl4write import executor as ex

        def fake_api(method, path, data=None):
            pytest.fail("no API reads past an expired deadline")

        monkeypatch.setattr(ex, "_gh_api", fake_api)
        import fl4write.config as cfg_mod
        c = cfg_mod.RepoConfig.model_validate({
            "repo": "o/r",
            "forges": {"github": {"role": "primary", "api_base": "https://api.github.com",
                                  "token_env": "GHT"}},
            "model": {"endpoint": "http://m/v1", "model": "t", "key_env": "K"},
            "fix": {"enabled": True, "merge_own_prs": True},
        })
        assert ex.check_and_merge_own_prs(c, "fl4write[bot]",
                                          deadline=time.monotonic() - 1) == []

    def test_gh_api_refuses_oversize_body(self, monkeypatch):
        """Round-4 hunt: same unbounded-read class as the forge lanes."""
        from fl4write import executor as ex
        from fl4write.forges import MAX_BODY

        class _Big:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self, n=-1): return b"x" * (MAX_BODY + 1)

        monkeypatch.setattr(ex.urllib.request, "urlopen", lambda req, timeout=30: _Big())
        with pytest.raises(ForgeError, match="exceeds"):
            ex._gh_api("GET", "/repos/o/r")

    def test_commit_green_returns_none_past_deadline(self, monkeypatch):

        from fl4write import executor as ex

        def fail_api(*a, **k):
            pytest.fail("no API reads past an expired deadline")

        monkeypatch.setattr(ex, "_gh_api", fail_api)
        import fl4write.config as cfg_mod
        c = cfg_mod.RepoConfig.model_validate({
            "repo": "o/r",
            "forges": {"github": {"role": "primary", "api_base": "https://api.github.com",
                                  "token_env": "GHT"}},
            "model": {"endpoint": "http://m/v1", "model": "t", "key_env": "K"},
            "fix": {"enabled": True, "merge_own_prs": True},
        })
        assert ex._commit_ci_green(c, "a" * 40, 3,
                                   deadline=time.monotonic() - 1) is None

    def test_issues_watermark_normalized_at_lane_boundary(self, monkeypatch):
        import fl4write.issues as issues_mod

        class _F(ForgeAdapter):
            name = "github"

            def __init__(self):
                super().__init__(cfg.ForgeBinding(
                    role="primary", api_base="https://api.github.com", token_env="GHT"))
                self.posted = []

            def _paginated(self, path, page_size=50, max_pages=10):
                if "/comments" in path:
                    return []
                return [{"number": 3, "title": "t", "body": "b"}]

            def create_comment(self, repo, number, body):
                self.posted.append(number)
                return 1

            def update_comment(self, repo, number, cid, body):
                pass

        monkeypatch.setattr(issues_mod, "triage_issue",
                            lambda issue, config: {"urgency": "low", "labels": [],
                                                   "duplicate_hint": "", "is_duplicate": False,
                                                   "is_regression": False, "draft_reply": "ok"})
        forge = _F()
        st = {"last_triaged_number": "bad", "issues_retry": "junk"}
        summary = issues_mod.run_issues_cycle(
            cfg.RepoConfig.model_validate({
                "repo": "o/r",
                "forges": {"github": {"role": "primary", "api_base": "https://api.github.com",
                                      "token_env": "GHT"}},
                "model": {"endpoint": "http://m/v1", "model": "t", "key_env": "K"},
                "review": {"secrets": "x"}, "issues_enabled": True}),
            st, forge)
        assert summary["triaged"] == 1 and forge.posted == [3]

    def test_run_tests_shlex_argv_preserves_quoted_paths(self, monkeypatch, tmp_path):
        from fl4write import executor as ex

        captured: list = []

        def fake_evidence(argv, cwd, timeout, env, junit):
            captured.append(list(argv))
            return True, None

        monkeypatch.setattr(ex, "_pytest_evidence", fake_evidence)
        monkeypatch.setattr(ex, "_sandbox_env", lambda: {})
        c = cfg.RepoConfig.model_validate({
            "repo": "o/r",
            "forges": {"github": {"role": "primary", "api_base": "https://api.github.com",
                                  "token_env": "GHT"}},
            "model": {"endpoint": "http://m/v1", "model": "t", "key_env": "K"},
            "test_cmd": 'python3 -m pytest "tests/test changed.py" -q',
        })
        assert ex._run_tests(tmp_path, c) is True
        argv = captured[0]
        assert "tests/test changed.py" in argv  # ONE argv element w/ space

    def test_runner_dispatch_is_nul_delimited(self):
        rc = (REPO_ROOT / "run-cycle.sh").read_text()
        assert "mapfile -d ''" in rc and "end='\\0'" in rc

    def test_bashrc_export_strips_one_wrapping_layer(self, tmp_path):
        import re as _re
        import subprocess as _sp

        rc = (REPO_ROOT / "run-cycle.sh").read_text()
        assert "_bashrc_export()" in rc and "| tr -d" not in rc
        # Execute the REAL helper (extracted, never sourcing the runner).
        m = _re.search(r"(?ms)^_bashrc_export\(\) \{.*?^\}", rc)
        assert m, "helper body not found"
        (tmp_path / ".bashrc").write_text(
            "export CODESITTER_DEEPSEEK_KEY='sq'\n"
            'export CODESITTER_FORGEJO_TOKEN="dq" \n'
            "export PADDED=bare # comment\n"
            'export INNER=\'a"b\'\n'
            "export HASHED='a # b'\n")
        helper = tmp_path / "helper.sh"
        helper.write_text(m.group(0) + "\n_bashrc_export \"$1\"\n")
        home = {"HOME": str(tmp_path)}

        def val(var):
            out = _sp.run(["bash", str(helper), var], capture_output=True,
                          text=True, env={**os.environ, **home})
            assert out.returncode == 0, out.stderr
            return out.stdout.strip()

        assert val("CODESITTER_DEEPSEEK_KEY") == "sq"
        assert val("CODESITTER_FORGEJO_TOKEN") == "dq"  # trailing space tolerated
        assert val("PADDED") == "bare"  # trailing comment stripped
        assert val("INNER") == 'a"b'  # interior quotes survive
        assert val("HASHED") == "a # b"  # quoted hashes survive
        assert val("MISSING") == ""

    def test_runner_fails_fast_on_invalid_gh_token(self):
        rc = (REPO_ROOT / "run-cycle.sh").read_text()
        assert "gh auth status --hostname github.com" in rc


class TestMECERound8SolB:
    """Round-8 sol DOM-B remainder: foreign-marker quarantine (F8-009),
    label escaping (F8-010), calibration window semantics (F8-011), merge
    sha binding/status gate (F8-004/005), executor integrity markers
    (F8-001/002/003/006/007/008 source laws)."""

    def test_foreign_marker_quarantines_without_advancing(self, monkeypatch, tmp_path):
        import fl4write.issues as issues_mod

        class _F(ForgeAdapter):
            name = "github"

            def __init__(self):
                super().__init__(cfg.ForgeBinding(
                    role="primary", api_base="https://api.github.com", token_env="GHT"))

            def _paginated(self, path, page_size=50, max_pages=10):
                if "/comments" in path:
                    return [{"id": 1, "body": "fl4write-triage:v1 attacker",
                             "user": {"login": "attacker"}}]
                return [{"number": 4, "title": "t", "body": "b"}]

            def create_comment(self, repo, number, body):
                return 1

            def update_comment(self, repo, number, cid, body):
                pass

        monkeypatch.setattr(issues_mod, "triage_issue",
                            lambda issue, config: {"urgency": "low", "labels": [],
                                                   "duplicate_hint": "", "is_duplicate": False,
                                                   "is_regression": False, "draft_reply": "ok"})
        forge = _F()
        st = {"last_triaged_number": 0}
        issues_mod.run_issues_cycle(
            cfg.RepoConfig.model_validate({
                "repo": "o/r",
                "forges": {"github": {"role": "primary", "api_base": "https://api.github.com",
                                      "token_env": "GHT"}},
                "model": {"endpoint": "http://m/v1", "model": "t", "key_env": "K"},
                "review": {"secrets": "x"}, "issues_enabled": True}),
            st, forge)
        assert st.get("last_triaged_number", 0) == 0, "watermark advanced over a foreign marker"
        assert 4 in st.get("issues_foreign_quarantined", [])

    def test_triage_labels_escape_embedded_backticks(self):
        from fl4write.issues import render_triage_comment

        hostile = {"urgency": "high", "labels": ["bug` [click](https://evil.invalid)"],
                   "duplicate_hint": None, "is_duplicate": False,
                   "is_regression": False, "draft_reply": ""}
        body = render_triage_comment(7, hostile, make_config())
        # embedded backticks are replaced (never close the code span), and
        # every remaining code span is balanced — markdown inside a code span
        # is inert, an UNCLOSED span is not
        assert "bug'" in body  # the embedded backtick became a safe char
        assert body.count("`") % 2 == 0
        assert "`bug`" not in body

    def test_calibration_window_counts_model_calls_not_lines(self, monkeypatch, tmp_path):
        from fl4write import telemetry as tel

        p = tmp_path / "telemetry.jsonl"
        lines = ['{"kind": "model_call", "model": "m1", "ok": true}']
        for _i in range(1501):
            lines.append('{"kind": "review", "model": "m1"}')
        p.write_text("\n".join(lines) + "\n", encoding="utf-8")
        monkeypatch.setattr(tel, "_path", lambda: p)
        out = tel.calibration_snapshot(recent=500)
        assert "m1" in out  # model calls beyond the 3N raw-line window survive

    def test_merge_gate_source_laws(self):
        src = _executor_family_src()
        assert '"sha": pr_data["head"]["sha"]' in src  # F8-004 precondition
        assert "/status" in src and "_combined_status" in src  # F8-005
        assert "fl4write-fix-test-" in src  # F8-002 isolation copy
        assert "compact = \"\".join(data[\"content\"].split())" in src  # F8-001
        # F8-006/F10-B001/E002: arity is modeled explicitly and anything
        # outside the model fails closed to UNVERIFIED (no hand table rot)
        assert "_pytest_verify_argv" in src and "_LONG_VALUE" in src
        # F8-008 infra class: an install/setup failure must never mint a
        # deterministic Critical. Since F10-E003 chained (install+suite) and
        # non-pytest test_cmds are refused as policy-UNVERIFIED before any run,
        # and the run step fails closed if that invariant ever breaks.
        assert "chained test_cmd cannot isolate the diff's tests\", \"policy\"" in src
        assert "internal: unisolated runner reached the run step" in src
        assert "_tag = _hl.blake2b" in src  # F8-003 branch identity


class TestMECERound9SolA:
    """Round-9 sol DOM-A: think-only refusal + owner-decode (F9-A02/A03),
    file-mode anchor caps (F9-A04), secrets family (F9-A06), clause-level
    negation (F9-A07), redacted diagnostics (F9-A01)."""

    def test_think_only_never_certifies_clean(self):
        from fl4write.analyzer import extract_json

        try:
            extract_json('<think>{"findings": []}</think>', envelope_key="findings")
            raise AssertionError("a reasoning-only draft was certified clean")
        except ValueError:
            pass

    def test_nested_draft_envelope_never_wins(self):
        from fl4write.analyzer import extract_json

        out = extract_json('{"draft":{"findings":[]},"findings":[{"real":true}]}',
                           envelope_key="findings")
        assert out["findings"] == [{"real": True}]

    def test_file_mode_rejects_impossible_anchors(self, monkeypatch):
        import json as _json

        from fl4write.analyzer import analyze as _an
        from fl4write.models import PullRequest as _PR

        raw = {
            "repo": "o/r",
            "forges": {"github": {"role": "primary",
                                  "api_base": "https://api.github.com",
                                  "token_env": "GHT"}},
            "model": {"endpoint": "http://m/v1", "model": "t", "key_env": "K"},
            "review": {"secrets-config": "never commit secrets"},
            "severity_vocab": ["Critical", "Major", "Minor", "Nit"],
        }
        import fl4write.config as _cfg
        c = _cfg.RepoConfig.model_validate(raw)
        monkeypatch.setattr(
            "fl4write.analyzer._call_model",
            lambda route, prompt, mode="pr", system=None, **kw: _json.dumps(
                {"findings": [{"rule_id": "secrets-config", "severity": "Critical",
                               "path": "one.py", "line": 999999,
                               "message": "leak"}]}))
        pr = _PR(forge="github", number=1, repo="o/r", head_sha="a" * 40)
        doc = _an(pr, {"one.py"}, "one.py\nx = 1\n", c, mode="file")
        assert not doc.findings, "impossible file-mode anchor survived"

    def test_negated_risk_clauses_are_not_evidence(self, monkeypatch):
        import json as _json

        from fl4write.analyzer import analyze as _an, _self_contradicting
        from fl4write.models import PullRequest as _PR

        assert _self_contradicting(
            "The guard does not fail or crash. This is fine.") is True
        monkeypatch.setattr(
            "fl4write.analyzer._call_model",
            lambda route, prompt, mode="pr", system=None, **kw: _json.dumps(
                {"findings": [{"rule_id": "security-threat", "severity": "Critical",
                               "path": "x.py", "line": 1,
                               "message": "There is no credible scenario in which "
                                          "this can lead to remote exploitation."}]}))
        pr = _PR(forge="github", number=1, repo="o/r", head_sha="a" * 40)
        doc = _an(pr, {"x.py"}, "x.py\n" * 10, make_config(), mode="file")
        assert doc.findings and doc.findings[0].severity == "Major"


class TestMECERound9SolA2:
    """Round-9 sol DOM-A remainder: whole-file credential source (F9-A05),
    render scrub belt + html validation (F9-A10), heading escape breadth
    (F9-A11), gatekeeper keep-schema (F9-A12)."""

    def test_file_mode_credential_evidence_from_source(self, monkeypatch):
        import json as _json

        from fl4write.analyzer import analyze as _an
        from fl4write.models import PullRequest as _PR

        cred = "ghp_" + "C" * 20  # split literal
        raw = {"repo": "o/r",
               "forges": {"github": {"role": "primary",
                                     "api_base": "https://api.github.com",
                                     "token_env": "GHT"}},
               "model": {"endpoint": "http://m/v1", "model": "t", "key_env": "K"},
               "review": {"secrets-config": "never commit secrets"},
               "severity_vocab": ["Critical", "Major", "Minor", "Nit"]}
        import fl4write.config as _cfg
        c = _cfg.RepoConfig.model_validate(raw)
        monkeypatch.setattr(
            "fl4write.analyzer._call_model",
            lambda route, prompt, mode="pr", system=None, **kw: _json.dumps(
                {"findings": [{"rule_id": "secrets-config", "severity": "Critical",
                               "path": "one.py", "line": 1,
                               "message": "credential found in file"}]}))
        pr = _PR(forge="github", number=1, repo="o/r", head_sha="a" * 40)
        doc = _an(pr, {"one.py"}, "one.py\nkey = " + cred + "\n", c, mode="file")
        # the literal exists in the FILE SOURCE: a credential proven in the
        # anchored source stays Critical whatever the model's wording (the
        # L1-B1 scenario-marker cap used to drop it to Major)
        assert doc.findings and doc.findings[0].severity == "Critical"

    def test_render_scrub_strips_html_comments(self):
        from fl4write import renderer
        from fl4write.models import Finding

        f = Finding(rule_id="general", severity="Major", path="x.py", line=1,
                    message="fixed <!-- attacker hides the rest",
                    proposal="", category="CI")
        body = renderer.render_review(
            PullRequest(forge="github", number=1, repo="o/r", head_sha="a" * 40),
            [f], make_config(), review_hash="abc")
        assert "<!-- attacker" not in body  # model comment stripped

    def test_md_escape_covers_indented_and_quote_headings(self):
        from fl4write.renderer import _md_escape_block

        import re as _re

        out = _md_escape_block("   ### fake heading\n> ## quoted heading\n> text")
        lines = out.splitlines()
        assert all(not _re.match(r"^ {0,3}(#|>)", line) for line in lines)

    def test_gatekeeper_keep_schema_carries_rule_id(self):
        src = (REPO_ROOT / "fl4write/gatekeeper.py").read_text()
        assert '"keep": [{"path": str, "line": int, "rule_id": str, "reason": str}]' in src


class TestMECERound10Pins:
    """Round-10 desk: non-string model content (A01), fused negations (A02),
    boolean anchors (A03), retro malformed completion (C001), completed-sweep
    HEAD freshness (C002), omni malformed rows (C003)."""

    def test_non_string_model_content_refused(self, monkeypatch):
        import urllib.request as _ur

        from fl4write.analyzer import _call_model
        from fl4write import config as cfg2

        monkeypatch.setenv("MK", "test-key")

        class _FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, n=-1):
                return (b'{"choices": [{"message": {"content": 5}, "finish_reason": '
                        b'"stop"}], "usage": {}}')

        monkeypatch.setattr(_ur, "urlopen", lambda *a, **k: _FakeResp())
        route = cfg2.ModelRoute(endpoint="http://model/v1", model="t",
                                key_env="MK", temperature=0.1, max_tokens=1024)
        with pytest.raises(RuntimeError, match="payload-assert"):
            _call_model(route, "prompt")

    def test_contracted_negations_strip(self):
        from fl4write.analyzer import _self_contradicting

        assert _self_contradicting("The code cannot fail or crash. Tests pass.") is True
        assert _self_contradicting("The guard doesn't fail or crash. This is fine.") is True

    def test_bool_anchor_rejected(self, monkeypatch):
        import json as _json

        from fl4write.analyzer import analyze as _an
        from fl4write.models import PullRequest as _PR

        monkeypatch.setattr(
            "fl4write.analyzer._call_model",
            lambda route, prompt, mode="pr", system=None, **kw: _json.dumps(
                {"findings": [{"rule_id": "secrets", "severity": "Critical",
                               "path": "x.py", "line": True, "message": "m"}]}))
        pr = _PR(forge="github", number=1, repo="o/r", head_sha="a" * 40)
        doc = _an(pr, {"x.py"}, "diff x.py\n+ line\n", make_config())
        assert not doc.findings, "boolean anchor fabricated a finding"

    def test_retro_malformed_listing_blocks_completion(self, tmp_path, monkeypatch):
        class _BadRow(_R4Forge):
            def list_merged_prs(self, repo, since_iso):
                return [None]

        sp = tmp_path / "s.json"
        _r4_seed(sp)
        forge = _BadRow()
        monkeypatch.setattr("fl4write.engine.adapter_for", lambda b: forge)
        c = _sol_config(retro_audit={"enabled": True}, ci_watch={"enabled": False},
                        omnisweep={"enabled": False})
        r = run_cycle(c, sp, get_diff=lambda pr: ({"x.py"}, "diff"))
        st = state_mod.load_state(sp)
        assert any("malformed merged rows" in a for a in r.alerts)
        assert st.get("retro_complete") is not True

    def test_completed_omni_restarts_on_head_change(self, tmp_path, monkeypatch):
        sp = tmp_path / "s.json"
        _r4_seed(sp, omni_complete=True, omni_published=True, omni_issue=1,
                 omni_total=1, omni_head="a" * 40,
                 omni_findings=[{"id": 1, "line": 1, "path": "a.py",
                                 "rule": "secrets", "sev": "Major", "msg": "m"}])
        forge = _SolForge()
        monkeypatch.setattr("fl4write.engine.adapter_for", lambda b: forge)

        class _NewHead(_SolForge):
            def head_check_runs(self, repo):
                return "b" * 40, []

        forge2 = _NewHead()
        forge2.tree = ([("a.py", 10)], False)
        monkeypatch.setattr("fl4write.engine.adapter_for", lambda b: forge2)


        def fake_analyze(pr, files, text, config, mode="file"):
            return ReviewDoc(pr=pr, findings=[])

        monkeypatch.setattr("fl4write.analyzer.analyze", fake_analyze)
        c = _sol_config(omnisweep={"enabled": True, "fix": False},
                        ci_watch={"enabled": False})
        r = run_cycle(c, sp, get_diff=lambda pr: ({"a.py"}, "diff"))
        st = state_mod.load_state(sp)
        assert any("HEAD changed after completion" in a for a in r.alerts)
        assert st.get("omni_complete") is True  # re-audited under the new head

    def test_omni_malformed_tree_rows_block_completion(self, tmp_path, monkeypatch):

        def fake_analyze(pr, files, text, config, mode="file"):
            return ReviewDoc(pr=pr, findings=[])

        monkeypatch.setattr("fl4write.analyzer.analyze", fake_analyze)
        sp = tmp_path / "s.json"
        _r4_seed(sp)
        forge = _SolForge(tree=([None, ("a.py", 10)], False))
        monkeypatch.setattr("fl4write.engine.adapter_for", lambda b: forge)
        c = _sol_config(omnisweep={"enabled": True, "fix": False},
                        ci_watch={"enabled": False})
        r = run_cycle(c, sp, get_diff=lambda pr: ({"a.py"}, "diff"))
        st = state_mod.load_state(sp)
        assert any("malformed tree rows" in a for a in r.alerts)
        assert st.get("omni_complete") is not True


class TestMECERound10Exec:
    """Round-10 luna-max2 DOM-B + sol DOM-E executor cluster: pytest option
    arity model (F10-B001/E002), chain/custom-runner UNVERIFIED (F10-E003),
    exact-byte fix integrity (F10-E001), terminal fix_attempt telemetry
    (F10-B002), bool-number rails (F10-B004)."""

    def test_pytest_arity_model_probes(self):
        # B001/E002 recomputations: '-q tests/' must NOT eat the suite path;
        # -k/--maxfail keep values; positionals drop; unmodeled grammar
        # fails closed (None) instead of mis-parsing
        from fl4write.executor import _pytest_verify_argv as va

        assert va(["python3", "-m", "pytest", "-q", "tests/"]) == \
            ["python3", "-m", "pytest", "-q"]
        assert va(["pytest", "-k", "smoke", "tests/"]) == \
            ["pytest", "-k", "smoke"]
        assert va(["pytest", "--maxfail", "1", "tests/a.py", "tests/b.py"]) == \
            ["pytest", "--maxfail", "1"]
        assert va(["pytest", "--maxfail=1", "tests/a.py"]) == \
            ["pytest", "--maxfail=1"]
        assert va(["pytest", "-kexpr", "tests/"]) == ["pytest", "-kexpr"]
        assert va(["pytest", "-xq", "tests/"]) == ["pytest", "-xq"]
        assert va(["pytest", "-c", "pyproject.toml", "tests/"]) == \
            ["pytest", "-c", "pyproject.toml"]
        # attached-value + separate-value long forms survive together
        assert va(["pytest", "-q", "--tb=line", "--maxfail", "3", "tests/"]) == \
            ["pytest", "-q", "--tb=line", "--maxfail", "3"]
        # fail closed: unmodeled grammar and unknown plugin options
        assert va(["pytest", "-n", "auto", "tests/"]) is None
        assert va(["pytest", "--unknown-flag", "tests/"]) is None
        assert va(["pytest", "-k"]) is None  # value missing

    def test_chained_test_cmd_unverified_never_runs(self, monkeypatch):
        # E003: a chained test_cmd (DialectOS class) must NOT run a whole-suite
        # chain and attribute its outcome to the changed test file. Pre-fix the
        # chain RAN and a failing chain minted a deterministic Critical.
        import subprocess
        from fl4write.executor import verify_diff_tests

        bash_calls = []

        def fake_run(cmd, cwd=None, timeout=120, env=None, new_session=False):
            if cmd[0] == "bash":
                bash_calls.append(cmd)
                # a FAILING whole-suite chain (unrelated baseline red)
                return subprocess.CompletedProcess(
                    cmd, 1, stdout="2 failed, 30 passed", stderr="")
            out = "a" * 40 if "rev-parse" in cmd else ""
            return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")
        monkeypatch.setattr("fl4write.executor._run", fake_run)
        pr = PullRequest(forge="github", number=1, repo="o/r", head_sha="a" * 40)
        c = make_config(test_cmd="corepack pnpm install --silent && corepack pnpm test --silent")
        assert verify_diff_tests(pr, c, ["tests/test_x.py"]) is None
        assert bash_calls == [], "the chain must never run for diff attribution"

    def test_issues_bool_number_rows_excluded(self):
        import fl4write.issues as iss

        class _Rows(_R4Forge):
            def __init__(self, rows):
                super().__init__()
                self.rows = rows

            def _paginated(self, path, page_size=50, max_pages=10):
                return list(self.rows)

        rows = [{"number": True, "title": "bool row"},
                {"number": 2, "title": "real"}]
        fresh = iss.collect_new_issues(_Rows(rows), "o/r", last_number=0)
        assert [i["number"] for i in fresh] == [2]

    def test_own_pr_merge_scan_rejects_bool_numbers(self, monkeypatch):
        from fl4write import executor as ex

        calls = []

        def fake_gh(method, path, data=None):
            calls.append((method, path))
            if method == "GET":
                return [{"number": True, "head": {"ref": "fl4write/fix-1",
                                                  "sha": "a" * 40},
                         "user": {"login": "fl4write[bot]"}}]
            raise AssertionError("bool-number row must never reach a write")
        monkeypatch.setattr(ex, "_gh_api", fake_gh)
        merged = ex.check_and_merge_own_prs(_sol_config(), "fl4write[bot]")
        assert merged == []
        # the forged boolean row must be refused at the LIST — pre-fix the
        # scan consumed the row (check-runs + status probes) before giving up
        assert len(calls) == 1 and calls[0][0] == "GET"


class TestMECERound10ForgeDesk:
    """Round-10 luna-max DOM-D: typed PR-row translation (D001/D002),
    comment-id bools (D003), typed default_branch (D004), file envelope
    (D005), appauth envelopes (D006), CLI positional contract (D007)."""

    def test_row_pr_typed_scalars_never_coerce(self):
        forge = _SolForge()  # name = github, inherits _row_pr
        good = {"number": 2, "head": {"sha": "a" * 40,
                                      "repo": {"full_name": "o/r"}},
                "title": "t", "body": None, "user": {"login": "x"}}
        pr = forge._row_pr("o/r", good)
        assert pr is not None and pr.number == 2 and pr.head_sha == "a" * 40
        # boolean number, numeric head.sha, numeric title/body, numeric author
        for bad in (
                {"number": True, "head": {"sha": "a" * 40}},
                {"number": 2, "head": {"sha": 123}},
                {"number": 2, "head": {"sha": "a" * 40}, "title": 5},
                {"number": 2, "head": {"sha": "a" * 40}, "body": 5},
                {"number": 2, "head": {"sha": "a" * 40},
                 "user": {"login": 7}},
                {"number": "2", "head": {"sha": "a" * 40}},
        ):
            assert forge._row_pr("o/r", bad) is None, bad

    def test_get_file_list_envelope_degrades(self):

        ad = GitHubAdapter(cfg.ForgeBinding(
            role="primary", api_base="https://api.github.com", token_env="GHT"))
        ad._call = lambda m, path, data=None: [1, 2]
        assert ad.get_file("o/r", "a.py", "ref") is None  # no AttributeError

    def test_default_branch_non_string_degrades(self, monkeypatch):

        def _gh():
            ad = GitHubAdapter(cfg.ForgeBinding(
                role="primary", api_base="https://api.github.com",
                token_env="GHT"))
            ad._headers = lambda: {}
            return ad

        ad = _gh()
        responses = iter([{"default_branch": 5},
                          {"sha": "b" * 40},
                          {"tree": [{"path": "a.py", "type": "blob", "size": 1}],
                           "truncated": False}])
        ad._call = lambda m, path, data=None: next(responses)
        files, truncated = ad.list_tree_files("o/r")
        assert [p for (p, _s) in files] == ["a.py"] and truncated is False

        ad2 = _gh()
        responses2 = iter([{"default_branch": True},
                           {"sha": "c" * 40},
                           {"check_runs": []}])
        ad2._call = lambda m, path, data=None: next(responses2)
        sha, runs = ad2.head_check_runs("o/r")
        assert sha == "c" * 40 and runs == []

    def test_appauth_envelope_and_token_validation(self, monkeypatch):
        import fl4write.appauth as ap

        monkeypatch.setattr(ap, "_TOKEN_CACHE", {})
        # CI has no app key: the token mint path must never read the key file
        # in this pin (the transport is fully faked)
        monkeypatch.setattr(ap, "_make_jwt", lambda: "jwt")
        # malformed envelopes refused
        monkeypatch.setattr(ap, "_api", lambda *a, **k: [1, 2])
        try:
            ap.resolve_installation_id("o/r")
            raise AssertionError("list envelope accepted")
        except RuntimeError:
            pass
        monkeypatch.setattr(ap, "_api", lambda *a, **k: {"id": True})
        try:
            ap.resolve_installation_id("o/r")
            raise AssertionError("boolean installation id accepted")
        except RuntimeError:
            pass
        # empty/non-string tokens never cached or exported
        monkeypatch.setattr(ap, "_api", lambda *a, **k: {"id": 5})

        class _Resp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, n=-1):
                return b'{"token": ""}'

        monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: _Resp())
        try:
            ap.get_installation_token("o/r")
            raise AssertionError("empty token accepted")
        except RuntimeError:
            pass
        assert ap._TOKEN_CACHE == {}

    def test_cli_rejects_extra_positionals(self, monkeypatch, capsys):
        import fl4write.cli as cli

        monkeypatch.setattr("sys.argv", ["fl4write.cli", "cfg.yaml", "extra.yaml"])
        assert cli.main() == 2
        assert "exactly ONE" in capsys.readouterr().err


class TestMECERound10FixIntegrity:
    """Round-10 sol DOM-E fix-lane byte integrity (F10-E001) + terminal
    outcome telemetry (F10-B002), driven through the real attempt_fix."""

    def _attempt(self, monkeypatch, patch, content="orig", write=None,
                 boom=None, tel=None):
        import json as _j
        from fl4write import executor as ex

        monkeypatch.setattr(
            "fl4write.executor._call_model",
            lambda route, prompt, mode="pr", system=None, **kw:
                (_ for _ in ()).throw(boom) if boom else _j.dumps(
                    {"fixed_content": patch}))
        monkeypatch.setattr(
            "fl4write.executor._get_file_content", lambda r, p, ref: content)
        monkeypatch.setattr(
            "fl4write.executor._run",
            lambda cmd, cwd=None, timeout=120, env=None:
                type("R", (), {"returncode": 0, "stdout": "a" * 40,
                               "stderr": ""})())
        if write is None:
            monkeypatch.setattr(
                "fl4write.executor._write_contained", lambda w, p, c: None)
        else:
            monkeypatch.setattr(
                "fl4write.executor._write_contained",
                lambda w, p, c: (Path(w) / p).write_text(write(c)) and None)
        monkeypatch.setattr("fl4write.executor._run_tests", lambda w, c: True)
        monkeypatch.setattr(
            "fl4write.executor._gh_api",
            lambda m, p, d=None: {"number": 9, "html_url": "u"})
        if tel is not None:
            monkeypatch.setattr("fl4write.telemetry.emit",
                                lambda kind, **kw: tel.append((kind, kw)))
        pr = PullRequest(forge="github", number=1, repo="o/r", head_sha="a" * 40)
        f = Finding(rule_id="secrets", severity="Critical", path="x.py",
                    line=1, message="m")
        c = _sol_config(fix={"enabled": True, "merge_own_prs": False})
        return ex.attempt_fix(pr, f, c)

    def test_indentation_only_fix_is_a_real_fix(self, monkeypatch):
        # E001: a whitespace-only (indentation) change is a REAL patch — the
        # old .strip() compare discarded it as a no-op
        r = self._attempt(monkeypatch, patch="    x = 1\n", content="x = 1\n",
                          write=lambda c: c)
        assert r["status"] == "pr_opened", r

    def test_identical_patch_is_noop(self, monkeypatch):
        r = self._attempt(monkeypatch, patch="x = 1\n", content="x = 1\n")
        assert r["status"] == "nofix" and "no-op" in r["reason"]

    def test_unreadable_target_fails_closed_before_staging(self, monkeypatch):
        r = self._attempt(monkeypatch, patch="fixed\n", content="orig",
                          write=None)  # file never written to the workdir
        assert r["status"] == "error" and "unreadable" in r["reason"]

    def test_whitespace_tamper_after_tests_refused(self, monkeypatch):
        r = self._attempt(monkeypatch, patch="fixed\n", content="orig",
                          write=lambda c: c + "\n")  # staged bytes differ
        assert r["status"] == "error" and "changed after tests" in r["reason"]

    def test_infra_failure_emits_terminal_telemetry_once(self, monkeypatch):
        # B002: a model/API failure return used to carry NO fix_attempt event
        tel = []
        r = self._attempt(monkeypatch, patch="x", content="orig",
                          boom=RuntimeError("boom"), tel=tel)
        assert r["status"] == "error" and "model unavailable" in r["reason"]
        events = [e for (k, e) in tel if k == "fix_attempt"]
        assert len(events) == 1, events
        assert events[0]["status"] == "error"
        assert "boom" in events[0]["reason"]
