"""Split from test_gauntlet_fixes.py (structure ceiling: <=800 significant lines per file).

UltraQA round-1 fixes (2026-09-03, readiness gauntlet): ADV-01 contradiction-
"""
from __future__ import annotations

import json
from fl4write.analyzer import analyze
from fl4write.models import Finding, PullRequest
from test_gauntlet_fixes import (
    _executor_family_src,
    REPO_ROOT,
    make_config,
    _sol_config,
    _fb_make_pr,
)


class TestMECERound12AnalyzerProbes:
    """Round-12 luna DOM-A behavioral probes (A1/A3/A5/A7) + sol DOM-B
    code-law pins (B1-B6/B9/B11/B12)."""

    def test_pretty_printed_final_envelope_after_think(self):
        from fl4write.analyzer import extract_json
        out = extract_json('<think>draft</think>\n{\n  "findings": []\n}',
                           envelope_key="findings")
        assert out == {"findings": []}

    def test_rce_marker_needs_whole_word(self):
        import re as _re
        # the scenario gate moved to analyzer_gates.py (structure split)
        src = (REPO_ROOT / "fl4write/analyzer_gates.py").read_text()
        # the analyzer word-scan is bounded for acronym markers...
        assert '"rce", "xss", "ssrf")' in src
        # ...and a word-boundary scan never matches 'source' via 'rce'
        low = "the code reads from an external source."
        pat = r"\brce\b"
        assert not _re.search(pat, low)
        assert _re.search(pat, "remote code execution (rce)") is not None

    def test_backtick_fence_roundtrip_wider_than_three(self):
        from fl4write import renderer
        from fl4write.models import Finding

        f = Finding(rule_id="general", severity="Major",
                    path="a/```.py", line=1, message="m")
        pr = PullRequest(forge="github", number=1, repo="o/r", head_sha="a" * 40)
        body = renderer.render_review(pr, [f], make_config(), review_hash="abc")
        assert renderer.parse_finding_lines(body) == [("Major", "a/```.py", 1, "general")]

    def test_curly_apostrophe_negation_refused(self):
        from fl4write.analyzer import _self_contradicting
        assert _self_contradicting("The code doesn\u2019t fail or crash. Tests pass.") is True

    def test_attempt_fix_git_hardening_laws(self):
        src = _executor_family_src()
        assert "_git_hardened_env" in src and "GIT_CONFIG_GLOBAL" in src
        assert "fl4write-test-home-" in src  # per-run disposable test HOME
        assert "write-tree" in src and "HEAD^{tree}" in src
        assert "--force-with-lease" in src  # B3 retry reconcile
        assert '"--pyargs"' in src  # B5 flag arity
        assert "unverified=True" in src  # B12 terminal telemetry
        tel = (REPO_ROOT / "fl4write/telemetry.py").read_text()
        assert "OverflowError" in tel  # B11

    def test_git_hardened_env_blocks_global_config(self):
        from fl4write import executor as ex

        env = ex._git_hardened_env({"HOME": "/tmp/h"})
        assert env["GIT_CONFIG_GLOBAL"] == "/dev/null"
        assert env["GIT_CONFIG_NOSYSTEM"] == "1"
        assert "GIT_TERMINAL_PROMPT" in env


class TestMECERound13OpsReal:
    """Round-13 DOM-E real-behavior pins: check-dirty under a failing git
    shim (E6) and privileged-git hardening against a hostile HOME .gitconfig
    (E7)."""

    def test_check_dirty_failing_git_never_certifies_clean(self, tmp_path):
        import subprocess
        # controlled checkout: clean repo
        repo = tmp_path / "repo"
        repo.mkdir()
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        (repo / "x.py").write_text("x = 1\n")
        shim = tmp_path / "bin"
        shim.mkdir()
        (shim / "git").write_text("#!/bin/sh\necho boom >&2\nexit 3\n")
        (shim / "git").chmod(0o755)
        env = {"PATH": f"{shim}:/usr/bin:/bin", "FL4WRITE_CHECKOUT": str(repo)}
        r = subprocess.run(["bash", str(REPO_ROOT / "check-dirty.sh")],
                           capture_output=True, text=True, env=env,
                           cwd=str(tmp_path))
        assert r.returncode != 0
        assert "integrity UNKNOWN" in r.stdout

    def test_check_dirty_clean_checkout_passes(self, tmp_path):
        import subprocess
        repo = tmp_path / "repo"
        repo.mkdir()
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        (repo / "x.py").write_text("x = 1\n")
        subprocess.run(["git", "-C", str(repo), "add", "x.py"], check=True)
        subprocess.run(["git", "-C", str(repo), "-c", "user.email=t@t",
                        "-c", "user.name=t", "-c", "commit.gpgsign=false",
                        "-c", "core.hooksPath=/dev/null", "commit", "-q", "-m", "c"], check=True)
        r = subprocess.run(["bash", str(REPO_ROOT / "check-dirty.sh")],
                           capture_output=True, text=True,
                           env={"PATH": "/usr/bin:/bin",
                                "FL4WRITE_CHECKOUT": str(repo)},
                           cwd=str(tmp_path))
        assert r.returncode == 0 and "clean" in r.stdout

    def test_hardened_git_ignores_hostile_home_gitconfig(self, tmp_path):
        """E7: a test-planted ~/.gitconfig (core.hooksPath) must never run
        hooks or steer the privileged commit."""
        import subprocess
        from fl4write import executor as ex

        repo = tmp_path / "repo"
        repo.mkdir()
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        (repo / "x.py").write_text("x = 1\n")
        subprocess.run(["git", "-C", str(repo), "add", "x.py"], check=True)

        hostile_home = tmp_path / "home"
        hook_dir = tmp_path / "hooks"
        hook_dir.mkdir()
        marker = tmp_path / "hook-ran"
        (hook_dir / "pre-commit").write_text(
            f"#!/bin/sh\ntouch {marker}\n")
        (hook_dir / "pre-commit").chmod(0o755)
        hostile_home.mkdir(parents=True, exist_ok=True)
        (hostile_home / ".gitconfig").write_text(
            f'[core]\n\thooksPath = {hook_dir}\n')

        env = ex._git_hardened_env(ex._sandbox_env_for(str(hostile_home)))
        env.update({"GIT_AUTHOR_NAME": "fl4write[bot]",
                    "GIT_AUTHOR_EMAIL": "fl4write@kyanitelabs.tech",
                    "GIT_COMMITTER_NAME": "fl4write[bot]",
                    "GIT_COMMITTER_EMAIL": "fl4write@kyanitelabs.tech"})
        r = ex._run(["git", "commit", "-q", "-m", "c"], cwd=repo, env=env)
        assert r.returncode == 0, r.stderr
        assert not marker.exists(), "hostile hook executed during privileged commit"


class TestMECERound13Pins:
    """Round-13 desk pins — DOM-A law probes (A1-A12/A15), B7 merge proof,
    D1 cross-forge env, E1 attached options."""

    def test_credential_assignment_redacted_and_anchored(self, monkeypatch):
        # A1 (critical): low-entropy assignment values are literals AND never
        # leak to the rendered body
        import json as _j
        from fl4write import renderer

        seen = {}

        def fake(route, prompt, mode="pr", system=None, **kw):
            seen["prompt"] = prompt
            return _j.dumps({"findings": [{"rule_id": "secrets",
                                           "severity": "Critical",
                                           "path": "conf.py", "line": 2,
                                           "message": "hardcoded password in conf.py"}]})
        monkeypatch.setattr("fl4write.analyzer._call_model", fake)
        pr = PullRequest(forge="github", number=1, repo="o/r", head_sha="a" * 40)
        cfg_obj = make_config()
        diff = ("diff --git a/conf.py b/conf.py\n"
                "index 000..111\n--- a/conf.py\n+++ b/conf.py\n"
                "@@ -0,0 +1,2 @@\n"
                "+password=aaaaaaaaaaaaaaaa\n+line2\n")
        # L1-B1 caps a BARE claim at Major (established law); the A1 fix is
        # the FLOOR: an anchored low-entropy assignment is never Nit, and the
        # value never leaks into the rendered body
        doc = analyze(pr, {"conf.py"}, diff, cfg_obj)
        assert len(doc.findings) == 1
        assert doc.findings[0].severity in ("Critical", "Major")
        body = renderer.render_review(pr, doc.findings, cfg_obj, review_hash="abc")
        assert "aaaaaaaaaaaaaaaa" not in body
        assert "aaaaaaaaaaaaaaaa" not in str(doc.digest)
        # with an explicit scenario the anchored literal keeps Critical
        seen.clear()
        monkeypatch.setattr(
            "fl4write.analyzer._call_model",
            lambda route, prompt, mode="pr", system=None, **kw: _j.dumps(
                {"findings": [{"rule_id": "secrets",
                               "severity": "Critical",
                               "path": "conf.py", "line": 2,
                               "message": "hardcoded password leaks credentials"}]}))
        doc2 = analyze(pr, {"conf.py"}, diff, cfg_obj)
        assert doc2.findings and doc2.findings[0].severity == "Critical"

    def test_escaped_key_ambiguity_and_single_object(self):
        from fl4write.analyzer import extract_json

        for hostile in ('{"\\u0066indings":[{"real":1}]} trailing {"findings":[]}',
                        '{"\\u0066indings":[]} {"findings":[{"real":1}]}'):
            try:
                extract_json(hostile, envelope_key="findings")
                raise AssertionError("distinct envelopes accepted")
            except ValueError:
                pass
        out = extract_json('{"\\u0066indings":[{"real": 1}]} tail',
                           envelope_key="findings")
        assert out == {"findings": [{"real": 1}]}

    def test_arrays_and_malformed_prefixes_refuse(self):
        from fl4write.analyzer import extract_json
        for hostile in ('[{"findings":[]}]', '{garbage {"findings":[]}'):
            try:
                extract_json(hostile, envelope_key="findings")
                raise AssertionError("nested draft certified clean")
            except ValueError:
                pass

    def test_bom_and_quote_prefixes_dont_dodge_refusal(self):
        from fl4write.analyzer import extract_json
        for hostile in ('\ufeff{garbage {"findings":[]}',
                        '> {garbage {"findings":[]}',
                        '\ufeff> {garbage {"findings":[]}'):
            try:
                extract_json(hostile, envelope_key="findings")
                raise AssertionError(f"prefixed draft certified: {hostile!r}")
            except ValueError:
                pass

    def test_think_close_whitespace_and_tabs(self):
        from fl4write.analyzer import extract_json
        for hostile in ("<think>{\"findings\": []}</think > done",
                        "<THINK>{\"findings\": []}</THINK >"):
            try:
                extract_json(hostile, envelope_key="findings")
                raise AssertionError("reasoning-only certified")
            except ValueError:
                pass

    def test_zero_width_refutation_caught(self):
        # A5: canonical controls BEFORE gates — a zero-width split refutation
        # must not survive; the posted message never carries the raw controls
        import json as _j

        def fake(route, prompt, mode="pr", system=None, **kw):
            return _j.dumps({"findings": [{"rule_id": "secrets-config",
                                           "severity": "Critical", "path": "a.py",
                                           "line": 1,
                                           "message": "No iss\\u200bues found."}]})
        # drive through analyze with a stubbed model call
        import fl4write.analyzer as an
        old = an._call_model
        an._call_model = fake
        try:
            pr = PullRequest(forge="github", number=1, repo="o/r", head_sha="a" * 40)
            doc = analyze(pr, {"a.py"}, "diff a.py\n+x\n", make_config())
        finally:
            an._call_model = old
        assert not doc.findings  # self-refuting message dropped

    def test_never_and_local_pass_claims(self):
        # A6: 'never fail' refutes nothing to claim; a real defect after a
        # never-clause survives the gates (see analyzer-gates suite pin)
        import json as _j
        import fl4write.analyzer as an
        old = an._call_model
        results = []

        def fake(route, prompt, mode="pr", system=None, **kw):
            return _j.dumps({"findings": results[0]})
        an._call_model = fake
        try:
            pr = PullRequest(forge="github", number=1, repo="o/r", head_sha="a" * 40)
            cfg_obj = make_config(test_cmd="python3 -m pytest tests/")
            results.append([{"rule_id": "testing-quality", "severity": "Critical",
                             "path": "t.py", "line": 5, "category": "c",
                             "message": "Tests never fail under this code."}])
            doc = analyze(pr, {"t.py"}, "diff content t.py", cfg_obj)
            assert not doc.findings or doc.findings[0].severity == "Major"
        finally:
            an._call_model = old

    def test_scrub_escaped_alt_svg_and_tilde_fence(self):
        from fl4write.scrub import scrub, assert_clean
        out = scrub("![a\\]](https://evil.invalid/pixel) <svg><path/></svg>")
        assert "evil" not in out
        assert_clean(out)
        from fl4write import renderer
        assert "\\~~~" in renderer._md_escape_block("~~~python\nx")

    def test_truncated_zero_findings_never_clean(self):
        from fl4write import renderer
        pr = PullRequest(forge="github", number=1, repo="o/r", head_sha="a" * 40)
        body = renderer.render_review(pr, [], make_config(), review_hash="abc",
                                      diff_truncated=True)
        assert "PARTIAL REVIEW" in body and "Go merge it" not in body

    def test_quoted_path_terminal_quote_decodes(self):
        from fl4write.analyzer import _git_diff_path
        assert _git_diff_path(r'diff --git "a/foo\"" "b/foo\""') == 'foo"'
        assert _git_diff_path(r'diff --git "a/caf\303\251.py" "b/caf\303\251.py"') == "café.py"

    def test_injective_path_identity(self):
        from fl4write import renderer
        pairs = [("ab.py", "a\u200db.py"), ("a b.py", "a\nb.py")]
        for a, b in pairs:
            da, db = renderer.path_display(a), renderer.path_display(b)
            assert da != db and "\n" not in da and "\n" not in db
        f = Finding(rule_id="general", severity="Major", path="a\nb.py", line=1,
                    message="m")
        pr = PullRequest(forge="github", number=1, repo="o/r", head_sha="a" * 40)
        body = renderer.render_review(pr, [f], make_config(), review_hash="abc")
        assert renderer.parse_finding_lines(body) == [("Major", "a\\nb.py", 1, "general")]

    def test_prompt_carries_exact_source_literals(self, monkeypatch):
        # A15: security-sensitive literals ride the prompt unrewritten
        import json as _j
        seen = {}

        def fake(route, prompt, mode="pr", system=None, **kw):
            seen["prompt"] = prompt
            return _j.dumps({"findings": []})
        monkeypatch.setattr("fl4write.analyzer._call_model", fake)
        pr = PullRequest(forge="github", number=1, repo="o/r", head_sha="a" * 40)
        src = 'const x = "data:text/html;base64,PHNjcmlwdD4"; // <table><tr>'
        analyze(pr, {"a.js"}, src, make_config())
        assert "data:text/html;base64,PHNjcmlwdD4" in seen["prompt"]
        assert "<table>" in seen["prompt"]

    def test_merge_response_must_prove_completion(self, monkeypatch):
        from fl4write import executor as ex

        calls = []

        def fake_gh(method, path, data=None):
            calls.append((method, path))
            if method == "GET" and "pulls?state=open" in path:
                return [{"number": 3, "head": {"ref": "fl4write/fix-1",
                                              "sha": "a" * 40},
                         "user": {"login": "fl4write[bot]"}}]
            if method == "GET" and "check-runs" in path:
                return {"check_runs": []}
            if method == "GET" and "status" in path:
                return {"state": "success"}
            return {"merged": False, "sha": "WRONG"}  # PUT does not prove
        monkeypatch.setattr(ex, "_gh_api", fake_gh)
        merged = ex.check_and_merge_own_prs(_sol_config(), "fl4write[bot]")
        assert merged == []  # B7: unproven merge never reported merged

    def test_status_flip_between_scan_and_put_defers_merge(self, monkeypatch):
        from fl4write import executor as ex

        calls = []

        def fake_gh(method, path, data=None):
            calls.append((method, path))
            if method == "GET" and "pulls?state=open" in path:
                return [{"number": 3, "head": {"ref": "fl4write/fix-1",
                                              "sha": "a" * 40},
                         "user": {"login": "fl4write[bot]"}}]
            if method == "GET" and "check-runs" in path:
                return {"check_runs": [{"status": "completed",
                                        "conclusion": "success"}]}
            if method == "GET" and path.endswith("/status"):
                # First read (scan) green, re-probe before PUT red.
                return {"state": "success"} if len(
                    [c for c in calls if c[0] == "GET" and c[1].endswith("/status")]) == 1 \
                    else {"state": "failure"}
            return {"merged": True, "sha": "b" * 40}

        monkeypatch.setattr(ex, "_gh_api", fake_gh)
        merged = ex.check_and_merge_own_prs(
            _sol_config(fix={"enabled": True, "merge_own_prs": True}),
            "fl4write[bot]")
        assert merged == []
        assert not any(m == "PUT" for m, _ in calls)

    def test_checkruns_flip_between_scan_and_put_defers_merge(self, monkeypatch):
        from fl4write import executor as ex

        calls = []

        def fake_gh(method, path, data=None):
            calls.append((method, path))
            if method == "GET" and "pulls?state=open" in path:
                return [{"number": 3, "head": {"ref": "fl4write/fix-1",
                                              "sha": "a" * 40},
                         "user": {"login": "fl4write[bot]"}}]
            if method == "GET" and "check-runs" in path:
                # First read (scan) green, full re-probe before PUT red.
                done = [c for c in calls if "check-runs" in c[1]]
                if len(done) == 1:
                    return {"check_runs": [{"status": "completed",
                                            "conclusion": "success"}]}
                return {"check_runs": [{"status": "completed",
                                        "conclusion": "failure"}]}
            if method == "GET" and path.endswith("/status"):
                return {"state": "success"}
            return {"merged": True, "sha": "b" * 40}

        monkeypatch.setattr(ex, "_gh_api", fake_gh)
        merged = ex.check_and_merge_own_prs(
            _sol_config(fix={"enabled": True, "merge_own_prs": True}),
            "fl4write[bot]")
        assert merged == []
        assert not any(m == "PUT" for m, _ in calls)


class TestFixLaneFallbackRoute:
    """2026-09-21: the fix path used the PRIMARY model route only — a
    deepinfra 402 payment-wall killed every fix attempt while reviews rode
    the local fallback. The fix path now loops distinct routes like analyze."""

    def test_fix_falls_back_when_primary_402s(self, monkeypatch, tmp_path):
        import fl4write.executor as ex
        from fl4write.models import Finding

        calls = []

        def fake_call(route, prompt, mode="pr", system=None, **kw):
            calls.append(route.model)
            if route.model == "deepseek-ai/DeepSeek-V4-Flash-0731":
                raise RuntimeError("HTTP Error 402: Payment Required")
            return json.dumps({"fixed_content": "def fixed():\n    return 1\n"})

        monkeypatch.setattr(ex, "_call_model", fake_call)
        monkeypatch.setattr(ex, "fix_allowed", lambda *a, **k: None)
        monkeypatch.setattr(ex, "dependency_depth", lambda *a, **k: "patch")
        monkeypatch.setattr(ex, "_get_file_content", lambda *a, **k: "def bug():\n    return 2\n")
        c = make_config(
            model={
                "endpoint": "https://api.deepinfra.com/v1/openai/chat/completions",
                "model": "deepseek-ai/DeepSeek-V4-Flash-0731",
                "key_env": "MK",
                "temperature": 0.2,
                "max_tokens": 4000,
            },
            fallback_model={
                "endpoint": "http://local:8908/v1/chat/completions",
                "model": "Qwen3.8-27B",
                "key_env": "",
                "temperature": 0.2,
                "max_tokens": 4000,
            }
        )
        pr = _fb_make_pr(number=9)
        f = Finding(rule_id="tests", severity="Major", path="x.py", line=1,
                    message="bug")
        out = ex.attempt_fix(pr, f, c)
        assert calls == ["deepseek-ai/DeepSeek-V4-Flash-0731", "Qwen3.8-27B"], \
            "primary must be tried first, fallback second"
        assert out.get("status") != "error" or "model unavailable" not in str(out.get("error", "")), out

    def test_fix_error_when_all_routes_down(self, monkeypatch):
        import fl4write.executor as ex
        from fl4write.models import Finding

        def fake_call(route, prompt, mode="pr", system=None, **kw):
            raise RuntimeError("HTTP Error 402: Payment Required")

        monkeypatch.setattr(ex, "_call_model", fake_call)
        monkeypatch.setattr(ex, "fix_allowed", lambda *a, **k: None)
        monkeypatch.setattr(ex, "dependency_depth", lambda *a, **k: "patch")
        monkeypatch.setattr(ex, "_get_file_content", lambda *a, **k: "def bug():\n    return 2\n")
        c = make_config(
            model={
                "endpoint": "https://api.deepinfra.com/v1/openai/chat/completions",
                "model": "deepseek-ai/DeepSeek-V4-Flash-0731",
                "key_env": "MK",
                "temperature": 0.2,
                "max_tokens": 4000,
            },
            fallback_model={
                "endpoint": "http://local:8908/v1/chat/completions",
                "model": "Qwen3.8-27B",
                "key_env": "",
                "temperature": 0.2,
                "max_tokens": 4000,
            }
        )
        out = ex.attempt_fix(_fb_make_pr(number=9),
                             Finding(rule_id="tests", severity="Major",
                                     path="x.py", line=1, message="bug"), c)
        assert "model unavailable" in out.get("reason", ""), out
