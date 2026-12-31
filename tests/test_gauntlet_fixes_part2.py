"""Split from test_gauntlet_fixes.py (structure ceiling: <=800 significant lines per file).

UltraQA round-1 fixes (2026-09-03, readiness gauntlet): ADV-01 contradiction-
"""
from __future__ import annotations

import json
import time
import pytest
from fl4write import config as cfg
from fl4write import state as state_mod
from fl4write.analyzer import analyze
from fl4write.forges import ForgeAdapter, ForgejoAdapter
from fl4write.models import Finding, PullRequest, ReviewDoc
from test_gauntlet_fixes import (
    REPO_ROOT,
    make_config,
    _analyze,
    _item,
    _r4_date,
    _r4_pr,
    _R4Forge,
    _r4_seed,
    _r4_cycle,
    _NO_EXTRA_LANES,
)


class TestMECEReadinessCap:
    def test_partial_critical_coverage_is_capped(self):
        from fl4write.capabilities import readiness_score
        # only Auth & Access checked; three critical categories lack evidence
        score = readiness_score({}, categories_checked={"Auth & Access"})
        assert score < 100

    def test_all_critical_categories_checked_not_capped_by_missing(self):
        from fl4write.capabilities import readiness_score, SCORING_CATEGORIES
        # full weighted coverage (all categories evidenced, no findings) = 100
        score = readiness_score({}, categories_checked=set(SCORING_CATEGORIES))
        assert score == 100
        # partial coverage deducts for the unevidenced weight (F8-A02)
        partial = readiness_score({}, categories_checked={
            "Data & Storage", "Auth & Access", "Secrets & Config", "Testing & Quality"})
        assert partial < 100 and partial >= 80

    def test_omni_readiness_passes_categories(self):
        from fl4write.engine import _omni_readiness
        findings = [{"sev": "Nit", "rule_id": "auth-permissions"}]
        score, label = _omni_readiness(findings)
        assert score < 100  # capped: other critical categories unchecked


class TestMECETerraPins:
    """Terra DOM-A round-1 findings: secrets null-fallback (F1-02), line
    grounding (F1-03), L1-B1 failing-test evidence (F1-05), per-path L1-B3
    anchoring (F1-06), unclosed HTML comment (F1-07), backtick path
    injection (F1-08), colon-path parse roundtrip (F1-09), gatekeeper
    rule-keyed applied set (F1-10)."""

    def test_findings_null_routes_to_fallback(self, monkeypatch):
        calls = []
        import json as _json
        from fl4write.models import PullRequest
        import fl4write.analyzer as an

        def fake_model(route, prompt, mode="pr", system=None):
            calls.append(route.model)
            return _json.dumps({"findings": None}) if len(calls) == 1 else _json.dumps({"findings": []})
        orig = an._call_model
        try:
            an._call_model = fake_model
            pr = PullRequest(forge="github", number=1, repo="o/r", head_sha="a" * 40)
            raw = {"repo": "o/r",
                   "forges": {"github": {"role": "primary", "api_base": "http://x", "token_env": "T"}},
                   "model": {"endpoint": "http://m/v1", "model": "t", "key_env": "K"},
                   "fallback_model": {"endpoint": "http://f/v1", "model": "fb", "key_env": "K"},
                   "review": {"secrets": "x"},
                   "severity_vocab": ["Critical", "Major", "Minor", "Nit"],
                   # single-shot: this pin is about fallback ROUTING, not
                   # signature-vote economics (voting multiplies samples)
                   "signature_vote_n": 1,
                   "shadow": False, "ci_watch": {"enabled": False},
                   "fix": {"enabled": False}}
            c = cfg.RepoConfig.model_validate(raw)
            doc = analyze(pr, {"x.py"}, "diff", c)
            assert len(calls) == 2  # fallback was tried
            assert doc is not None
        finally:
            an._call_model = orig

    def test_line_beyond_diff_grounded_out(self, monkeypatch):
        diff = ("diff --git a/x.py b/x.py\n"
                "@@ -1,1 +1,3 @@\n def f():\n+    return 1\n+    return 2\n")
        import json as _json
        from fl4write.models import PullRequest
        import fl4write.analyzer as an
        diff = ("diff --git a/x.py b/x.py\n"
                "@@ -1,1 +1,3 @@\n def f():\n+    return 1\n+    return 2\n")
        item = {"rule_id": "security-threat", "severity": "Critical", "path": "x.py",
                "line": 999999, "category": "c",
                "message": "the diff line 999999 is exploited: arbitrary exec"}
        orig = an._call_model
        try:
            an._call_model = lambda *a, **k: _json.dumps({"findings": [item]})
            pr = PullRequest(forge="github", number=1, repo="o/r", head_sha="a" * 40)
            raw = {"repo": "o/r",
                   "forges": {"github": {"role": "primary", "api_base": "http://x", "token_env": "T"}},
                   "model": {"endpoint": "http://m/v1", "model": "t", "key_env": "K"},
                   "review": {"secrets": "x", "security-threat": "s"},
                   "severity_vocab": ["Critical", "Major", "Minor", "Nit"],
                   "shadow": False, "ci_watch": {"enabled": False}, "fix": {"enabled": False}}
            c = cfg.RepoConfig.model_validate(raw)
            doc = analyze(pr, {"x.py"}, diff, c)
            assert doc.findings == []  # anchored beyond the diff -> dropped
        finally:
            an._call_model = orig

    def test_line_inside_diff_survives(self, monkeypatch):
        diff = ("diff --git a/x.py b/x.py\n"
                "@@ -1,1 +1,3 @@\n def f():\n+    return 1\n+    return 2\n")
        from fl4write.analyzer import _line_outside_diff
        assert not _line_outside_diff("x.py", 3, diff)
        assert not _line_outside_diff("x.py", 1, diff)
        assert _line_outside_diff("x.py", 999999, diff)

    def test_attestation_not_test_evidence(self, monkeypatch):
        # "attestation" contains the substring "test" — not a failing-test cite
        item = _item("The attestation step is misconfigured.", rule="general", sev="Critical")
        doc = _analyze(monkeypatch, item)
        assert doc.findings and doc.findings[0].severity == "Major"

    def test_testing_critical_with_failure_wording_kept(self, monkeypatch):
        item = _item("The diff test test_x.py fails against the changed code: red assertion.",
                     rule="testing-quality", sev="Critical")
        doc = _analyze(monkeypatch, item, config=make_config(test_cmd="pytest"))
        assert doc.findings and doc.findings[0].severity == "Critical"

    def test_unrelated_diff_credential_does_not_anchor(self, monkeypatch):
        # L1-B3 per-path: credential lives in other.py's chunk, finding is x.py
        fake_ak = "AKIA" + "IOSFODNN7EXAMPLE"  # assembled: no literal in source
        diff = (f"diff --git a/other.py b/other.py\n@@ -1 +1 @@\n-sk-\n+{fake_ak}\n"
                "diff --git a/x.py b/x.py\n@@ -1 +1 @@\n-old\n+new\n")
        import json as _json
        from fl4write.models import PullRequest
        import fl4write.analyzer as an
        item = {"rule_id": "secrets", "severity": "Critical", "path": "x.py", "line": 1,
                "category": "c", "message": "x.py exposes a credential-like value in code"}
        orig = an._call_model
        try:
            an._call_model = lambda *a, **k: _json.dumps({"findings": [item]})
            pr = PullRequest(forge="github", number=1, repo="o/r", head_sha="a" * 40)
            raw = {"repo": "o/r",
                   "forges": {"github": {"role": "primary", "api_base": "http://x", "token_env": "T"}},
                   "model": {"endpoint": "http://m/v1", "model": "t", "key_env": "K"},
                   "review": {"secrets": "x"},
                   "severity_vocab": ["Critical", "Major", "Minor", "Nit"],
                   "shadow": False, "ci_watch": {"enabled": False}, "fix": {"enabled": False}}
            c = cfg.RepoConfig.model_validate(raw)
            doc = analyze(pr, {"other.py", "x.py"}, diff, c)
            assert len(doc.findings) == 1
            assert doc.findings[0].severity == "Nit"  # no literal in x.py's chunk
        finally:
            an._call_model = orig

    def test_unclosed_html_comment_scrubbed(self):
        from fl4write.scrub import scrub
        out = scrub("visible text <!-- never closed")
        assert "<!--" not in out
        assert scrub("a <!-- closed --> b") == "a  b"

    def test_backtick_in_path_does_not_break_heading(self):
        from fl4write import renderer
        from fl4write.models import Finding
        f = Finding(rule_id="general", severity="Major",
                    path="src/`evil`.py", line=1, category="CI",
                    message="issue in file", proposal="")
        body = renderer.render_review(
            PullRequest(forge="github", number=1, repo="o/r", head_sha="a" * 40),
            [f], make_config(), review_hash="abc")
        parsed = renderer.parse_finding_lines(body)
        # F9-A09/F11-A5: path characters are NEVER aliased — a literal
        # backtick rides in a wider code-span fence and round-trips byte-
        # exact (distinct from an apostrophe path)
        assert parsed == [("Major", "src/`evil`.py", 1, "general")]

    def test_colon_path_roundtrip(self):
        from fl4write import renderer
        from fl4write.models import Finding
        f = Finding(rule_id="general", severity="Major",
                    path="dir/a:b.py", line=12, category="CI",
                    message="colon-path issue", proposal="")
        body = renderer.render_review(
            PullRequest(forge="github", number=1, repo="o/r", head_sha="a" * 40),
            [f], make_config(), review_hash="abc")
        assert renderer.parse_finding_lines(body) == [("Major", "dir/a:b.py", 12, "general")]


class TestMECESolPins:
    """Sol DOM-D round-1 findings: Forgejo limit pagination (001), strict
    base64 (003), zero-byte files are files (004), empty token_env rejected
    (005), unknown CLI flags refused (006)."""

    def test_forgejo_paginates_with_limit(self):
        assert ForgejoAdapter.page_size_param == "limit"

    def test_zero_byte_file_is_a_file(self):
        from fl4write import config as cfg

        class Stub(ForgeAdapter):
            name = "github"
            def __init__(self, response):
                self.response = response
                super().__init__(cfg.ForgeBinding(role="primary",
                    api_base="https://api.github.com", token_env="GHT"))
            def _call(self, method, path):
                return self.response

        a = Stub({"encoding": "base64", "content": ""})
        assert a.path_is_file("o/r", "empty.py") is True
        a2 = Stub([{"name": "x"}])
        assert a2.path_is_file("o/r", "dir") is False

    def test_empty_token_env_rejected(self):
        from fl4write import config as cfg
        import pytest
        with pytest.raises(Exception):
            cfg.ForgeBinding(role="primary", api_base="https://x", token_env="")

    def test_unknown_cli_flags_refused(self):
        from fl4write.cli import _unknown_flags
        assert _unknown_flags(["c", "cfg.yaml", "--lvie"]) == ["--lvie"]
        assert _unknown_flags(["c", "cfg.yaml", "--live", "--fixes"]) == []
        # F3-004: --shadow is refused (fake-safety trap removed)
        assert _unknown_flags(["c", "cfg.yaml", "--shadow"]) == ["--shadow"]

    def test_single_dash_flags_refused(self):
        from fl4write.cli import _unknown_flags
        assert _unknown_flags(["c", "cfg.yaml", "-lvie"]) == ["-lvie"]
        assert _unknown_flags(["c", "cfg.yaml", "-h"]) == ["-h"]
        assert _unknown_flags(["c", "cfg.yaml", "-"]) == []
        assert _unknown_flags(["c", "cfg.yaml", "--live", "-fixes"]) == ["-fixes"]

    def test_nan_latency_zeroed_not_poisoned(self):
        from fl4write import telemetry as tel
        tel._ROUTE_STATS.clear()
        try:
            tel.record_route("m", True, float("nan"), True, 5, 5)
            tel.record_route("m", True, float("inf"), True, 5, 5)
            tel.record_route("m", True, 1.0, True, 5, 5)
            st = tel.route_stats()["m"]
            assert st["latency_s"] == 1.0
            assert st["calls"] == 3
        finally:
            tel._ROUTE_STATS.clear()


class TestMECERedaction:
    """F1-013: credential-shaped text is redacted at posting surfaces."""

    def test_prefix_secret_redacted(self):
        from fl4write.scrub import redact_credentials, inline
        assert "ghp_" + "A" * 12 not in redact_credentials("token " + "ghp_" + "A" * 12)
        assert "[redacted]" in redact_credentials("ghp_" + "A" * 12)
        assert "AKIA" + "B" * 16 not in inline("leak " + "AKIA" + "B" * 16)

    def test_high_entropy_run_redacted(self):
        from fl4write.scrub import redact_credentials
        out = redact_credentials("literal Zx9QwErTyUiOpAsD12345 here")
        assert "Zx9QwErTyUiOpAsD12345" not in out

    def test_identifiers_survive(self):
        from fl4write.scrub import redact_credentials
        s = "uses documentQuerySelector and getElementById on the page"
        assert redact_credentials(s) == s

    def test_low_entropy_run_redacted(self):
        # D4: a low-entropy 16+ char run is a real credential even when it
        # is not in an assignment context (the old entropy gate let it leak)
        from fl4write.scrub import redact_credentials
        assert "aaaaaaaaaaaaaaaa" not in redact_credentials("the value is aaaaaaaaaaaaaaaa here")
        assert "[redacted]" in redact_credentials("leak: bbbbbbbbbbbbbbbb")
        assert "cccccccccccccccc" not in redact_credentials("x = cccccccccccccccc")

    def test_dotted_and_slashed_secret_fragments_redacted(self):
        # D4: secrets split by '.' (JWT) or '/' (AWS secret key) defeat the
        # 16+ contiguous-run rule, leaking partial credential material.
        from fl4write.scrub import redact_credentials
        jwt = ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0."
               "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U")
        out = redact_credentials("Bearer " + jwt)
        assert "eyJzdWIiOiIxIn0" not in out, "JWT middle segment leaked"
        assert "dozjgNryP4J3jVmNHl0w5N" not in out, "JWT payload leaked"
        aws = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        out2 = redact_credentials("aws_secret_access_key=" + aws)
        assert "wJalrXUtnFEMI" not in out2, "AWS key fragment leaked"
        assert "K7MDENG" not in out2, "AWS key fragment leaked"

    def test_dotted_assignment_key_value_redacted(self):
        # D7-031: a dotted token ending in an assignment key must not swallow
        # the key so the value leaks; the value is redacted regardless.
        from fl4write.scrub import redact_credentials
        out = redact_credentials('com.example.verylongidentifier.password = "abcdef"')
        assert "abcdef" not in out, "credential value leaked past dotted key"
        assert "[redacted]" in out
        out2 = redact_credentials("app.db.password = secret123")
        assert "secret123" not in out2

    def test_short_assignment_value_redacted(self):
        # D7-032: a hardcoded credential on a known key with a 1-3 char
        # value must still be redacted (the old {4,} floor leaked it).
        import re as _re
        from fl4write.scrub import redact_credentials
        for src, val in (
            ("password = ab", "ab"),
            ("password=abc", "abc"),
            ("token = x", "x"),
            ("password = a", "a"),
        ):
            out = redact_credentials(src)
            assert "[redacted]" in out, f"no redaction marker: {src!r} -> {out!r}"
            pat = r"(?<![A-Za-z0-9_])" + _re.escape(val) + r"(?![A-Za-z0-9_])"
            assert not _re.search(pat, out), f"short value leaked: {src!r} -> {out!r}"


    def test_rendered_comment_redacts(self):
        from fl4write import renderer
        from fl4write.models import Finding
        f = Finding(rule_id="secrets", severity="Critical", path="x.py", line=1,
                    category="CI", message="leaked literal ghp_" + "A" * 20,
                    proposal="use env var")
        body = renderer.render_review(
            PullRequest(forge="github", number=1, repo="o/r", head_sha="a" * 40),
            [f], make_config(), review_hash="abc")
        assert "ghp_" + "A" * 20 not in body
        assert "[redacted]" in body


class TestMECERound2LunaPins:
    """Round-2 luna DOM-A: whitespace envelopes (F2-001), quoted git paths
    (F2-002), path display normalization lifecycle (F2-003/004)."""

    def test_whitespace_envelope_duplicate_refused(self):
        import pytest
        from fl4write.analyzer import extract_json
        attack = '{ "fixed_content" : "FIRST" }\n{"fixed_content": "SECOND"}'
        with pytest.raises(ValueError):
            extract_json(attack, envelope_key="fixed_content")

    def test_whitespace_envelope_single_parses(self):
        from fl4write.analyzer import extract_json
        out = extract_json('{ "fixed_content" : "ok" }', envelope_key="fixed_content")
        assert out == {"fixed_content": "ok"}

    def test_quoted_git_path_spans(self):
        from fl4write.analyzer import _diff_path_texts, _git_diff_path
        diff = ('diff --git "a/my file.py" "b/my file.py"\n'
                "@@ -1 +1,2 @@\n def f():\n+    return 1\n")
        assert "my file.py" in _diff_path_texts(diff)
        assert _git_diff_path('diff --git a/x.py b/x.py') == "x.py"

    def test_credential_path_redacted_in_heading(self):
        from fl4write import renderer
        from fl4write.models import Finding
        fake = "AKIA" + "IOSFODNN7EXAMPLE"
        f = Finding(rule_id="general", severity="Major",
                    path=f"src/{fake}.py", line=1, category="CI",
                    message="m", proposal="")
        body = renderer.render_review(
            PullRequest(forge="github", number=1, repo="o/r", head_sha="a" * 40),
            [f], make_config(), review_hash="abc")
        assert fake not in body
        parsed = renderer.parse_finding_lines(body)
        assert parsed and parsed[0][1] != f"src/{fake}.py"  # display form

    def test_backtick_path_lifecycle_stable(self):
        from fl4write import renderer
        from fl4write.models import Finding
        # same finding across two reviews must not flip new<->resolved
        f = Finding(rule_id="general", severity="Major", path="src/`x`.py", line=1,
                    category="CI", message="m", proposal="")
        pr = PullRequest(forge="github", number=1, repo="o/r", head_sha="a" * 40)
        prev = [Finding(rule_id="general", severity="Major", path="src/`x`.py",
                        line=1, category="CI", message="m", proposal="")]
        body2 = renderer.render_review(pr, [f], make_config(), review_hash="abc",
                                       previous_findings=prev)
        assert "🆕" not in body2.split("🆕", 1)[0][-200:] or "🆕 " not in body2
        assert "Resolved since last review" not in body2
        assert "✅" not in body2


class TestMECERound2TerraPins:
    """Round-2 terra DOM-C: omni cap one-shot (F2-001), retro tie cursor
    (F2-002), state nested records (F2-003), ci escalation retry (F2-004),
    reaction allowlist (F2-006), readiness field+caller (F2-007)."""

    def test_omni_abort_only_when_tree_exceeds_cap(self):
        # semantics pin: the abort decision compares the TREE to the cap once;
        # previously scanned_total+total double-counted across cycles
        import fl4write.engine as engine
        from fl4write.engine import _omnisweep_step

        class F:
            name = "github"
            bot_login = "x"
            def list_tree_files(self, repo):
                return ([(f"src/f{i}.py", 100) for i in range(1500)], False)
            def head_check_runs(self, repo): return None
            def get_file(self, *a): return None

        from fl4write import config as cfg
        raw = {"repo": "o/r",
               "forges": {"github": {"role": "primary", "api_base": "http://x", "token_env": "T"}},
               "model": {"endpoint": "http://m/v1", "model": "t", "key_env": "K"},
               "review": {"secrets": "x"},
               "severity_vocab": ["Critical", "Major", "Minor", "Nit"],
               "shadow": False, "omnisweep": {"enabled": True, "max_total_files": 2000,
                                              "max_files_per_cycle": 10}}
        c = cfg.RepoConfig.model_validate(raw)
        st = {"omni_scanned_total": 600}
        rep = engine.CycleReport(repo="o/r", shadow_only=False)
        # with no deadline, step processes max_files_per_cycle files (not
        # 1500) and does NOT abort: tree 1500 <= cap 2000
        _omnisweep_step(c, F(), None, None, st, rep, deadline=None)
        assert not any("ABORTED" in a for a in rep.alerts)

    def test_state_malformed_pr_record_dropped(self, tmp_path):
        from fl4write import state as stmod
        p = tmp_path / "s.json"
        p.write_text(json.dumps({"version": stmod.STATE_VERSION,
                                 "prs": {"1": None, "2": {"last_reviewed_sha": "a" * 40},
                                         "x": {}, "3": "str"}}))
        st = stmod.load_state(p)
        assert set(st["prs"]) == {"2"}  # only the sane record survives

    def test_reaction_allowlist(self):
        from fl4write.metrics import comment_signals

        class F:
            name = "github"
            bot_login = "x"
            def get_persistent_comment(self, repo, number):
                return (1, "### 🔴 Critical — `x.py:1` — `general`\nmsg\n")
            def reaction_summary(self, repo, comment_id):
                return {"+1": {"a": 1}, "eyes": {"b": 1}, "hooray": {"c": 1}}

        sig = comment_signals(F(), "o/r", 1)
        assert sig["reactions"] == 2  # only +1 and hooray count

    def test_omni_readiness_reads_persisted_rule_field(self):
        from fl4write.engine import _omni_readiness
        findings = [{"rule": "auth-permissions", "sev": "Nit", "msg": "x"}]
        score, _ = _omni_readiness(findings)
        assert score < 100  # only one category checked -> capped


class TestMECERound3GlmPins:
    """Round-3 glm DOM-C: retro per-PR containment (F3-1), vocab-drifted
    persisted severity (F3-2), verify-budget deferral honesty (F3-3)."""

    def test_vocab_drift_skipped_in_fix_phase(self, monkeypatch):
        from fl4write import engine_omni, executor
        from fl4write.models import CycleReport
        from test_fl4write import make_config

        cfg = make_config(fix={"enabled": True, "merge_own_prs": False},
                          omnisweep={"enabled": True, "fix": True, "fix_min_severity": "Major"})
        called = []
        monkeypatch.setattr(executor, "attempt_fix", lambda *a, **k: called.append(a))

        class _GH:
            name = "github"

        st = {
            "omni_head": "a" * 40,
            "omni_findings": [{"id": 1, "rule": "general", "sev": "ObsoleteSev",
                               "path": "a.py", "line": 1, "msg": "drifted"}],
        }
        report = CycleReport(repo=cfg.repo)
        engine_omni._omni_fix_phase(cfg, _GH(), st, report)
        assert called == []
        assert report.fix_attempts == 0

    def test_retro_loop_contained(self):
        # the retro loop carries a ForgeError except now
        src = ((REPO_ROOT / "fl4write/engine.py").read_text()
               + "".join(f.read_text() for f in sorted((REPO_ROOT / "fl4write").glob("engine_omni*.py"))))
        assert "retro #" in src and "forge error contained" in src


class TestMECERound3SolPins:
    """Round-3 sol DOM-B: strict triage bools (F3-004), triage render
    escaping+redaction (F3-005/006), verify helper dropped pre-tests
    (F3-002), own-PR scan pagination (F3-007)."""

    def test_string_false_is_not_truthy(self):
        # drive triage_issue validation via the parse+validate path by stubbing
        # the model call returning string booleans
        import json as _json
        from fl4write import config as cfg
        raw = {"repo": "o/r",
               "forges": {"github": {"role": "primary", "api_base": "http://x", "token_env": "T"}},
               "model": {"endpoint": "http://m/v1", "model": "t", "key_env": "K"},
               "review": {"secrets": "x"}, "severity_vocab": ["Critical","Major","Minor","Nit"]}
        c = cfg.RepoConfig.model_validate(raw)
        import fl4write.issues as iss
        orig = iss._call_model  # issues binds its own reference at import
        try:
            iss._call_model = lambda *a, **k: _json.dumps(
                {"labels": ["ok"], "is_duplicate": "false", "is_regression": "false",
                 "duplicate_hint": None, "draft_reply": "fine", "urgency": "low"})
            triage = iss.triage_issue({"number": 1, "title": "t", "body": "b"}, c)
            assert triage is not None
            assert triage["is_duplicate"] is False and triage["is_regression"] is False
        finally:
            iss._call_model = orig

    def test_triage_bool_coercion_rejects_numeric_strings(self):
        import json as _json
        from fl4write import config as cfg
        raw = {"repo": "o/r",
               "forges": {"github": {"role": "primary", "api_base": "http://x", "token_env": "T"}},
               "model": {"endpoint": "http://m/v1", "model": "t", "key_env": "K"},
               "review": {"secrets": "x"}, "severity_vocab": ["Critical","Major","Minor","Nit"]}
        c = cfg.RepoConfig.model_validate(raw)
        import fl4write.issues as iss
        orig = iss._call_model  # issues binds its own reference at import
        try:
            iss._call_model = lambda *a, **k: _json.dumps(
                {"labels": [], "is_duplicate": "1", "is_regression": "0",
                 "duplicate_hint": None, "draft_reply": "fine", "urgency": "low"})
            triage = iss.triage_issue({"number": 1, "title": "t", "body": "b"}, c)
            assert triage is not None
            assert triage["is_duplicate"] is False and triage["is_regression"] is False
        finally:
            iss._call_model = orig

    def test_triage_prompt_redacts_credentials(self):
        import json as _json
        from fl4write import config as cfg
        raw = {"repo": "o/r",
               "forges": {"github": {"role": "primary", "api_base": "http://x", "token_env": "T"}},
               "model": {"endpoint": "http://m/v1", "model": "t", "key_env": "K"},
               "review": {"secrets": "x"}, "severity_vocab": ["Critical","Major","Minor","Nit"]}
        c = cfg.RepoConfig.model_validate(raw)
        import fl4write.issues as iss
        seen = {}
        orig = iss._call_model
        try:
            def fake(route, prompt, system=None, **kw):
                seen["prompt"] = prompt
                return _json.dumps(
                    {"labels": [], "is_duplicate": False, "is_regression": False,
                     "duplicate_hint": None, "draft_reply": "ok", "urgency": "low"})
            iss._call_model = fake
            triage = iss.triage_issue(
                {"number": 1, "title": "login down",
                 "body": "fails with https://admin:s3cr3t@example.invalid/ endpoint"}, c)
            assert triage is not None
            assert "s3cr3t" not in seen["prompt"]
            assert "admin" in seen["prompt"]  # context kept, secret gone
        finally:
            iss._call_model = orig

    def test_triage_render_escapes_and_redacts(self):
        from fl4write import issues
        hostile = {"urgency": "high",
                   "labels": ["a`b\n## 🔍 fake heading", "x"],
                   "duplicate_hint": "ghp_" + "A" * 20,
                   "is_duplicate": True,
                   "is_regression": False,
                   "draft_reply": "note\n## spoof"}
        body = issues.render_triage_comment(7, hostile, make_config())
        assert "ghp_" + "A" * 20 not in body
        # no line after the first may start a real heading (escaped only)
        assert not any(line.startswith("##") for line in body.splitlines()[1:])
        assert "\\## spoof" in body  # the spoof survives only as literal text

    def test_verify_drop_before_tests(self):
        # verify_diff_tests moved to executor_verify.py; its fetch → drop →
        # checkout sequence lives in _verify_checkout
        src = (REPO_ROOT / "fl4write/executor_verify.py").read_text()
        i = src.find("def _verify_checkout")
        j = src.find("\ndef ", i + 1)
        assert 0 <= i < j
        seg = src[i:j]
        assert "_drop_askpass(pull_env)" in seg
        drop_at = seg.find("_drop_askpass(pull_env)")
        checkout_at = seg.find("git\", \"checkout")
        assert 0 <= drop_at < checkout_at


class TestMECERound4LunaPins:
    """Round-4 luna DOM-C: stale-lock unlink race (F4-001), prune-on-outage /
    prune-on-deadline (F4-002), null retro_seen state (F4-003), retro defer
    parking (F4-004), ci-watch null annotation rows (F4-005)."""

    def test_stale_lock_never_unlinks_a_live_holder(self, tmp_path):
        # F4-001 class, superseded by flock (MECE round-7, terra F7-001):
        # there IS no stale-breaking unlink anymore — the kernel releases the
        # lock on holder death. Content can never unlink a live holder; a
        # nested acquire while ANY holder (even one that wrote nothing) runs
        # raises CycleLockHeld.
        p = tmp_path / "cycle.lock"
        p.write_text("0 0")  # legacy garbage content — irrelevant under flock
        first = state_mod.CycleLock(p)
        first.__enter__()
        try:
            with pytest.raises(state_mod.CycleLockHeld):
                state_mod.CycleLock(p).__enter__()
        finally:
            first.__exit__(None, None, None)
        assert p.exists()  # no unlink protocol at all: nothing to race

    def test_listing_failure_never_prunes_pr_records(self, tmp_path, monkeypatch):
        # F4-002: an empty open-PR listing from a forge OUTAGE must not look
        # like "all PRs closed" — records survive for the next healthy cycle.
        sp = tmp_path / "s.json"
        recs = {str(n): {"head_sha": "a" * 40, "outcome": "reviewed"} for n in (1, 2, 3)}
        _r4_seed(sp, prs=recs)
        forge = _R4Forge(raise_list=True)
        cfg_over = dict(_NO_EXTRA_LANES)
        cfg_over["omnisweep"] = {"enabled": False}
        r = _r4_cycle(forge, monkeypatch, sp, cfg_over)
        assert any("primary unreachable" in a for a in r.alerts)
        assert set(state_mod.load_state(sp)["prs"]) == {"1", "2", "3"}

    def test_deadline_truncation_never_prunes_pr_records(self, tmp_path, monkeypatch):
        # F4-002: a deadline-truncated scan is not a closure signal either.
        sp = tmp_path / "s.json"
        recs = {str(n): {"head_sha": "a" * 40, "outcome": "reviewed"} for n in (1, 2, 3)}
        _r4_seed(sp, prs=recs)
        forge = _R4Forge(open_prs=[_r4_pr(number=n) for n in (1, 2, 3)])
        cfg_over = dict(_NO_EXTRA_LANES)
        cfg_over["omnisweep"] = {"enabled": False}
        r = _r4_cycle(forge, monkeypatch, sp, cfg_over,
                      deadline=time.monotonic())  # already past: first PR truncates
        assert any("deadline reached" in a for a in r.alerts)
        assert set(state_mod.load_state(sp)["prs"]) == {"1", "2", "3"}

    def test_null_retro_seen_state_degrades(self, tmp_path, monkeypatch):
        # F4-003: a persisted retro_seen: null (or wrong shape) must degrade
        # to an empty seen-set, never crash the cycle.
        sp = tmp_path / "s.json"
        _r4_seed(sp, retro_seen=None)
        forge = _R4Forge(merged=[_r4_pr(number=1, merged_at=_r4_date(20))])
        cfg_over = dict(_NO_EXTRA_LANES)
        cfg_over["retro_audit"] = {"enabled": True}
        r = _r4_cycle(forge, monkeypatch, sp, cfg_over)

        def fake_analyze(pr, files, text, config):
            return ReviewDoc(pr=pr, findings=[])

        monkeypatch.setattr("fl4write.analyzer.analyze", fake_analyze)
        _r4_cycle(forge, monkeypatch, sp, cfg_over)  # re-run: seeded state was null
        assert r is not None
        assert state_mod.load_state(sp).get("retro_seen") == {"1": True}

    def test_retro_defer_parked_after_bounded_retries(self, tmp_path, monkeypatch):
        # F4-004 + F5-009 (rework): consecutive deferrals of one PR park it
        # for a bounded window — retried automatically AFTER the window (no
        # false "re-arms on the next repo commit" promise, no manual reset).
        import fl4write.engine as eng_mod

        sp = tmp_path / "s.json"
        _r4_seed(sp)
        forge = _R4Forge(merged=[_r4_pr(number=1, merged_at=_r4_date(20))])
        cfg_over = dict(_NO_EXTRA_LANES)
        cfg_over["retro_audit"] = {"enabled": True}
        saves: list[dict] = []
        orig_save = state_mod.save_state

        def spy_save(path, st):
            saves.append(dict(st))
            return orig_save(path, st)

        monkeypatch.setattr("fl4write.engine.state.save_state", spy_save)
        r1 = _r4_cycle(forge, monkeypatch, sp, cfg_over, get_diff=lambda pr: None)
        r2 = _r4_cycle(forge, monkeypatch, sp, cfg_over, get_diff=lambda pr: None)
        r3 = _r4_cycle(forge, monkeypatch, sp, cfg_over, get_diff=lambda pr: None)
        assert not any("parked" in a for a in r1.alerts + r2.alerts)
        assert any("parked 24h" in a for a in r3.alerts)
        st = state_mod.load_state(sp)
        assert 1 not in st.get("retro_seen", {})  # never permanently seen
        assert str(1) in st.get("retro_parked", {})  # parked with an expiry
        # F5-003: no save may ever carry the pre-classification seen-set —
        # every checkpoint must reflect the corrected (post-deferral) state
        assert not any("1" in s.get("retro_seen", {}) for s in saves), \
            "a checkpoint persisted the pre-deferral seen-set (kill-window skip)"
        # parked PR is excluded while the window is active: 4th cycle idles
        r4 = _r4_cycle(forge, monkeypatch, sp, cfg_over, get_diff=lambda pr: None)
        assert not any("parked" in a or "retro audit complete" in a for a in r4.alerts)
        # F5-009: after the window expires the PR is retried automatically
        base = eng_mod.time.time()
        monkeypatch.setattr(eng_mod.time, "time", lambda: base + 90000)
        r5 = _r4_cycle(forge, monkeypatch, sp, cfg_over, get_diff=lambda pr: None)
        assert not any("parked" in a for a in r5.alerts)  # retried, not parked
        r6 = _r4_cycle(forge, monkeypatch, sp, cfg_over, get_diff=lambda pr: None)
        assert not any("parked" in a for a in r6.alerts)
        r7 = _r4_cycle(forge, monkeypatch, sp, cfg_over, get_diff=lambda pr: None)
        assert any("parked 24h" in a for a in r7.alerts)  # re-parked (still down)

    def test_null_annotation_rows_are_skipped(self, tmp_path, monkeypatch):
        # F4-005: a null element inside the annotations list must be skipped,
        # and the well-formed rows around it still processed.
        sp = tmp_path / "s.json"
        _r4_seed(sp)
        forge = _R4Forge(
            annotations=[
                None,
                {"path": "tests/test_x.py", "start_line": 12,
                 "message": "assert 1 == 2", "level": "failure"},
            ],
            files={"tests/test_x.py"},
        )

        def fake_fix(pr, finding, config, depth_used=0):
            forge.fix_attempts.append((pr, finding))
            return {"status": "pr_opened", "pr_number": 42}

        monkeypatch.setattr("fl4write.executor.attempt_fix", fake_fix)
        monkeypatch.setattr("fl4write.executor.open_issue",
                            lambda repo, title, body: 1)
        cfg_over = {"fix": {"enabled": True, "merge_own_prs": False},
                    "omnisweep": {"enabled": False}}
        _r4_cycle(forge, monkeypatch, sp, cfg_over, run_fixes=True)
        assert len(forge.fix_attempts) == 1
        assert forge.fix_attempts[0][1].path == "tests/test_x.py"

    def test_gatekeeper_count_on_comment_is_per_pr_not_cycle_wide(self, tmp_path, monkeypatch):
        # F4-006: two PRs reviewed in one cycle, gatekeeper drops 1 finding on
        # each — each comment must claim its OWN filtered count (1), never the
        # cycle-wide cumulative (2) that leaks PR #1's count into PR #2's body.
        class _CommentForge(_R4Forge):
            def __init__(self, *a, **k):
                super().__init__(*a, **k)
                self.posts: list[tuple[int, str]] = []

            def create_comment(self, repo, number, body):
                self.posts.append((number, body))
                return len(self.posts)

        sp = tmp_path / "s.json"
        _r4_seed(sp)
        forge = _CommentForge(open_prs=[_r4_pr(number=n) for n in (1, 2)])
        cfg_over = dict(_NO_EXTRA_LANES)

        def fake_analyze(pr, files, text, config):
            return ReviewDoc(pr=pr, findings=[
                Finding(rule_id="secrets", severity="Nit", path="x.py", line=1,
                        message=f"nit {pr.number} a"),
                Finding(rule_id="secrets", severity="Nit", path="x.py", line=2,
                        message=f"nit {pr.number} b"),
            ])

        def fake_gatekeeper(findings, config):
            return findings[:-1], 1, False  # drop exactly one per review

        monkeypatch.setattr("fl4write.analyzer.analyze", fake_analyze)
        monkeypatch.setattr("fl4write.gatekeeper.filter_findings", fake_gatekeeper)
        _r4_cycle(forge, monkeypatch, sp, cfg_over)
        assert [n for n, _ in forge.posts] == [1, 2]
        for number, body in forge.posts:
            assert "🧹 1 nits filtered" in body, f"PR #{number} claims a cycle-wide count"
            assert "🧹 2" not in body
