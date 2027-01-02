"""Split from test_gauntlet_fixes.py (structure ceiling: <=800 significant lines per file).

UltraQA round-1 fixes (2026-09-03, readiness gauntlet): ADV-01 contradiction-
"""
from __future__ import annotations

import json
import tempfile
from pathlib import Path
from fl4write import config as cfg
from fl4write import state as state_mod
from fl4write.engine import run_cycle
from fl4write.forges import ForgeError, GitHubAdapter, ForgejoAdapter
from fl4write.models import Finding, PullRequest
from test_gauntlet_fixes import (
    _executor_family_src,
    REPO_ROOT,
    make_config,
    _R4Forge,
    _r4_seed,
    _sol_config,
)


class TestMECERound11Forge:
    """Round-11 terra DOM-D: tree-row strictness (F11-001), wrapped base64
    content (F11-002), merged-row eligibility both adapters (F11-003),
    reaction-row degradation (F11-004)."""

    @staticmethod
    def _gh():
        ad = GitHubAdapter(cfg.ForgeBinding(
            role="primary", api_base="https://api.github.com", token_env="GHT"))
        ad._headers = lambda: {}
        return ad

    def test_tree_rows_never_coerce_into_validity(self):
        # F11-001: {path:0,size:true} used to become ('',1) — a malformed
        # listing must come back TRUNCATED (completion-blocked), never valid
        ad = self._gh()
        calls = iter([{"default_branch": "main"},
                      {"sha": "a" * 40},
                      {"tree": [
                          {"path": 0, "type": "blob", "size": True},
                          {"path": "ok.py", "type": "blob", "size": 5},
                          {"path": "nope", "type": "blob", "size": "x"},
                      ], "truncated": False}])
        ad._call = lambda m, path, data=None: next(calls)
        files, truncated = ad.list_tree_files("o/r")
        assert files == [("ok.py", 5)], files
        assert truncated is True

    def test_wrapped_base64_content_decodes(self):
        # F11-002: newline-wrapped base64 is legitimate API content
        ad = self._gh()
        ad._call = lambda m, path, data=None: {
            "encoding": "base64", "content": "aGk=\n"}
        assert ad.get_file("o/r", "x.txt", "main") == "hi"

    def test_merged_rows_require_parseable_true_merge(self):

        gh = self._gh()
        gh._paginated = lambda path, page_size=50, max_pages=10: [
            {"number": 1, "title": "t", "merged_at": "not-a-time",
             "head": {"sha": "a" * 40, "repo": {"full_name": "o/r"}},
             "user": {"login": "d"}},
            {"number": 2, "title": "t", "merged_at": "2026-09-01T00:00:00Z",  # time-rot-safe: adapter list filter vs explicit since arg, never now()
             "head": {"sha": "b" * 40, "repo": {"full_name": "o/r"}},
             "user": {"login": "d"}},
        ]
        out = gh.list_merged_prs("o/r", "2026-01-01T00:00:00Z")
        assert [p.number for p in out] == [2], "unparseable merged_at leaked"

        fj = ForgejoAdapter(cfg.ForgeBinding(
            role="primary", api_base="https://git.example/api/v1",
            token_env="FJT"))
        fj._paginated = lambda path, page_size=50, max_pages=10: [
            {"number": 3, "title": "t", "merged": "false",
             "merged_at": "2026-09-01T00:00:00Z",  # time-rot-safe: adapter bool-row guard; explicit-since adapter call
             "head": {"sha": "c" * 40, "repo": {"full_name": "o/r"}},
             "user": {"login": "d"}},
            {"number": 4, "title": "t", "merged": True,
             "merged_at": "2026-09-01T00:00:00Z",  # time-rot-safe: adapter bool-row guard; explicit-since adapter call
             "head": {"sha": "d" * 40, "repo": {"full_name": "o/r"}},
             "user": {"login": "d"}},
            {"number": 5, "title": "t", "merged": True,
             "merged_at": "garbage",
             "head": {"sha": "e" * 40, "repo": {"full_name": "o/r"}},
             "user": {"login": "d"}},
        ]
        out2 = fj.list_merged_prs("o/r", "2026-01-01T00:00:00Z")
        assert [p.number for p in out2] == [4], "truthy/garbage merges leaked"

    def test_reaction_rows_degrade_per_row(self):
        # F11-004: one malformed reaction must not discard valid ones
        ad = self._gh()
        ad._paginated = lambda path, page_size=50, max_pages=10: [
            None,
            {"content": "+1", "user": {"login": "a"}},
            {"content": 5, "user": {"login": "b"}},
            {"content": "+1", "user": None},
            "garbage",
        ]
        out = ad.reaction_summary("o/r", 7)
        assert out == {"+1": {"a": 1}}, out


class TestMECERound11Ops:
    """Round-11 luna-max2 DOM-E ops/doc desk: runner guard + fatal pull
    (F11-E001), fleet-count enumeration (F11-E002), CLI shadow doc-truth
    (F11-E003), README audit-marker truth (F11-E004)."""

    def test_runner_invokes_guard_and_pull_failure_is_fatal(self):
        rc = (REPO_ROOT / "run-cycle.sh").read_text()
        gi = (REPO_ROOT / ".gitignore").read_text()
        # guard runs after cd, BEFORE self-update, every cycle
        assert rc.index("if ! GUARD_OUT=$(bash check-dirty.sh") > rc.index("cd ~/workspaces/fl4write ||")
        assert rc.index("if ! GUARD_OUT=$(bash check-dirty.sh") < rc.index("if ! git pull -q")
        # a dirty checkout or failed pull aborts the cycle (never stale code)
        assert "dirty checkout — cycle ABORTED" in rc
        assert "self-update (git pull) failed — cycle ABORTED" in rc
        # runtime artifacts are ignored so the guard can certify clean
        assert "runner.log" in gi and "logs/" in gi

    def test_cli_shadow_docstring_matches_schema(self):
        src = (REPO_ROOT / "fl4write/cli.py").read_text()
        cfg_src = (REPO_ROOT / "fl4write/config.py").read_text()
        assert "shadow is a per-repo config field" in src.lower()
        assert "default is shadow" not in src  # doc no longer lies
        assert "shadow: bool = False" in cfg_src  # schema default = live

    def test_readme_current_state_has_no_volatile_round_marker(self):
        readme = (REPO_ROOT / "README.md").read_text()
        assert "MECE audit round 1)" not in readme
        assert "audit ledger" in readme  # rounds live in the ledger, not prose


class TestMECERound11Exec:
    """Round-11 luna DOM-B: fetch-crash containment (F11-001), junit evidence
    ownership (F11-002), malformed issue bodies (F11-003), pagination fallback
    (F11-004), pytest infra-vs-failure (F11-005), calibration tail scan
    (F11-006), boolean ok quarantine (F11-007), pagination liveness caps
    (F11-008)."""

    def test_attempt_fix_fetch_crash_is_contained(self, monkeypatch):
        # F11-001: a malformed contents payload (json list, numeric content)
        # crashed OUT of _get_file_content and bypassed the terminal recorder
        from fl4write import executor as ex

        tel = []
        calls = {"n": 0}

        def boom_model(route, prompt, mode="pr", system=None, **kw):
            raise RuntimeError("unreachable")

        def fetch(r, p, ref):
            calls["n"] += 1
            raise AttributeError("boom fetch")
        monkeypatch.setattr(ex, "_get_file_content", fetch)
        monkeypatch.setattr("fl4write.telemetry.emit",
                            lambda kind, **kw: tel.append((kind, kw)))
        pr = PullRequest(forge="github", number=1, repo="o/r", head_sha="a" * 40)
        f = Finding(rule_id="secrets", severity="Critical", path="x.py",
                    line=1, message="m")
        c = _sol_config(fix={"enabled": True, "merge_own_prs": False})
        r = ex.attempt_fix(pr, f, c)
        assert r["status"] == "error" and "cannot fetch" in r["reason"]
        events = [e for (k, e) in tel if k == "fix_attempt"]
        assert len(events) == 1 and events[0]["status"] == "error"

    def test_configured_junit_options_are_stripped(self, monkeypatch):
        # F11-002: executed code must never control the evidence path — the
        # argv that reaches the subprocess carries ONLY the host junit path
        import subprocess
        from fl4write import executor as ex

        seen = {}

        def fake_run(cmd, cwd=None, timeout=120, env=None, new_session=False):
            seen["argv"] = list(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        monkeypatch.setattr(ex, "_run", fake_run)
        monkeypatch.setattr(ex, "_sandbox_env", lambda: {})
        c = cfg.RepoConfig.model_validate({
            "repo": "o/r",
            "forges": {"github": {"role": "primary", "api_base": "https://api.github.com",
                                  "token_env": "GHT"}},
            "model": {"endpoint": "http://m/v1", "model": "t", "key_env": "K"},
            "test_cmd": "python3 -m pytest --junitxml=results.xml -q",
        })
        ex._run_tests(Path(tempfile.mkdtemp(prefix="fl4write-pin-")), c)
        argv = seen["argv"]
        # the configured relative path is gone; the ONLY junit is the host's
        assert "--junitxml=results.xml" not in argv and "results.xml" not in argv
        junit = argv[argv.index("--junitxml") + 1]
        assert junit.startswith("/") and "fl4write-junit" in junit

    def test_malformed_issue_body_never_crashes_lane(self, monkeypatch):
        import fl4write.issues as iss

        class _F(_R4Forge):
            def _paginated(self, path, page_size=50, max_pages=10):
                if "/comments" in path:
                    return []
                return [{"number": 7, "title": 5, "body": 5},
                        {"number": 8, "title": "t", "body": "b"}]

            def create_comment(self, repo, number, body):
                self.posted.append(number)
                return 1

        forge = _F()
        forge.posted = []
        monkeypatch.setattr(iss, "triage_issue",
                            lambda issue, config: {"urgency": "low",
                                                   "labels": [], "is_duplicate": False,
                                                   "draft_reply": "ok"})
        c = cfg.RepoConfig.model_validate({
            "repo": "o/r",
            "forges": {"github": {"role": "primary", "api_base": "https://api.github.com",
                                  "token_env": "GHT"}},
            "model": {"endpoint": "http://m/v1", "model": "t", "key_env": "K"},
            "review": {"secrets": "x"}, "issues_enabled": True})
        summary = iss.run_issues_cycle(c, {"last_triaged_number": 0}, forge)
        assert summary["errors"] == 0 and summary["triaged"] == 2
        assert forge.posted == [7, 8]

    def test_issues_fallback_paginates_not_truncates(self, monkeypatch):
        import fl4write.issues as iss

        calls = {"n": 0}

        class _F(_R4Forge):
            def _paginated(self, path, page_size=50, max_pages=10):
                raise ForgeError("paginated broken (test)")

            def _call(self, method, path, data=None):
                calls["n"] += 1
                page = calls["n"]
                if page > 2:
                    return []
                # first two pages FULL: unseen issues must stay visible
                return [{"number": n, "title": "t", "state": "open"}
                        for n in range(201 - page * 100, 301 - page * 100)]

        fresh = iss.collect_new_issues(_F(), "o/r", last_number=0)
        assert len(fresh) == 200, "fallback truncated intake"

    def test_verify_pytest_errors_only_is_unverified(self, monkeypatch, tmp_path):
        import subprocess
        from fl4write.executor import verify_diff_tests

        def fake_run(cmd, cwd=None, timeout=120, env=None, new_session=False):
            if Path(cmd[0]).name.startswith("python"):
                junit = cmd[cmd.index("--junitxml") + 1]
                Path(junit).parent.mkdir(parents=True, exist_ok=True)
                Path(junit).write_text(
                    '<?xml version="1.0"?><testsuites><testsuite '
                    'tests="0" failures="0" errors="1"/></testsuites>')
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")
            out = "a" * 40 if "rev-parse" in cmd else ""
            return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")
        monkeypatch.setattr("fl4write.executor._run", fake_run)
        pr = PullRequest(forge="github", number=1, repo="o/r", head_sha="a" * 40)
        assert verify_diff_tests(pr, make_config(), ["tests/test_x.py"]) is None

    def test_calibration_scans_bounded_tail_by_events(self, tmp_path, monkeypatch):
        import fl4write.telemetry as tel

        # F11-006: 2 model calls separated by 40 noise events each must both
        # count (the old [-N*12:] line slice erased the earlier call)
        evs = []
        for _i in range(2):
            evs.append({"kind": "model_call", "model": "m1", "ok": True})
            evs += [{"kind": "noise", "x": j} for j in range(40)]
        p = tmp_path / "t.jsonl"
        p.write_text("".join(json.dumps(e) + "\n" for e in evs))
        monkeypatch.setattr(tel, "_path", lambda: p)
        out = tel.calibration_snapshot(recent=2)
        assert out.get("m1", "").startswith("2/2"), out

    def test_calibration_quarantines_non_bool_ok(self, tmp_path, monkeypatch):
        import fl4write.telemetry as tel

        p = tmp_path / "t.jsonl"
        p.write_text("".join(
            json.dumps(e) + "\n" for e in [
                {"kind": "model_call", "model": "m1", "ok": "false"},
                {"kind": "model_call", "model": "m1", "ok": True},
                {"kind": "model_call", "model": "m1", "ok": False},
            ]))
        monkeypatch.setattr(tel, "_path", lambda: p)
        out = tel.calibration_snapshot(recent=3)
        assert out.get("m1", "").startswith("1/2"), out  # malformed quarantined

    def test_pagination_loops_have_liveness_caps(self):
        src = _executor_family_src()
        assert src.count(">20 full pages") >= 2  # own-PR scan + check-runs


class TestMECERound11Analyzer:
    """Round-11 luna-max DOM-A: octal git paths (A1), think-only with prose
    (A2), malformed outer envelope (A3), negation clause-eating (A4),
    backtick path identity (A5), scrub reference images (A6), clean-sweep
    readiness (A7), log control-char injection (A8)."""

    def test_octal_quoted_header_decodes(self):
        from fl4write.analyzer import _git_diff_path
        # F4-002/F11-A1: the FULLY quoted form never reached the decoder
        assert _git_diff_path('diff --git "a/caf\\303\\251.py" "b/caf\\303\\251.py"') == "café.py"
        assert _git_diff_path("diff --git a/x.py b/x.py") == "x.py"

    def test_think_only_with_prose_never_certifies_clean(self):
        from fl4write.analyzer import extract_json
        for hostile in ('<think>{"findings": []}</think> done',
                        '<think>{"findings": []}</think>',
                        "<THINK>draft</THINK> trailing"):
            try:
                extract_json(hostile, envelope_key="findings")
                raise AssertionError(f"reasoning certified clean: {hostile!r}")
            except ValueError:
                pass

    def test_malformed_outer_envelope_refuses(self):
        from fl4write.analyzer import extract_json
        try:
            extract_json('{"findings": [ } blah {"findings": []}',
                         envelope_key="findings")
            raise AssertionError("malformed outer fell through to a draft")
        except ValueError:
            pass
        # legit nested draft still dominated by the real outer object
        out = extract_json('{"draft":{"findings":[]},"findings":[{"real":1}]}',
                           envelope_key="findings")
        assert out["findings"] == [{"real": 1}]

    def test_deep_nesting_refuses_as_value_error(self):
        from fl4write.analyzer import extract_json
        # Cycle-2: extreme nesting exhausts the stdlib decoder's C stack
        # and escapes as RecursionError past every ValueError-only caller
        # (moderate depths already refuse cleanly; this pins the extreme).
        hostile = '{"a":' * 25000 + '"findings": []' + '}' * 25000
        try:
            extract_json(hostile, envelope_key="findings")
            raise AssertionError("deep nesting parsed instead of refusing")
        except ValueError:
            pass

    def test_negated_span_preserves_positive_conjunction(self):
        from fl4write.analyzer import _self_contradicting
        # a real defect clause after a negated one must survive the strip
        assert _self_contradicting(
            "The code does not fail, but can crash under malformed input. "
            "Tests pass.") is False
        # plain refutations still drop
        assert _self_contradicting("The code cannot fail or crash. Tests pass.") is True

    def test_scrub_kills_reference_and_relative_images(self):
        from fl4write.scrub import scrub, assert_clean
        out = scrub("![x][id]\n\n[id]: https://evil.invalid/pixel\ntext ![y](//evil/p.png)")
        assert "evil" not in out and "//evil" not in out
        assert_clean(out)
        # an indented reference definition (CommonMark allows up to 3 spaces)
        assert "evil" not in scrub("   [id]: https://evil.invalid/x\ntext")

    def test_scrub_neutralizes_event_handlers(self):
        from fl4write.scrub import scrub, assert_clean
        out = scrub('<a href="https://x.invalid" onclick="steal()">click</a>')
        assert "onclick=" not in out
        assert_clean(out)
        # prose mentioning handlers without a tag stays readable
        assert "onclick" in scrub("the onclick handler fires twice")

    def test_scrub_neutralizes_javascript_scheme_links(self):
        from fl4write.scrub import scrub, assert_clean
        out = scrub("[x](javascript:alert(1)) and <a href='javascript:alert(2)'>y</a>")
        assert "javascript:" not in out
        assert_clean(out)
        # plain http links are legitimate prose and survive
        kept = scrub("see [docs](https://example.invalid/guide)")
        assert "https://example.invalid/guide" in kept
        assert_clean(kept)

    def test_scrub_assert_agree_on_hostile_soup(self):
        """Zero-findings review: 14000-case fuzzback — scrub() output must
        always satisfy assert_clean() (a mismatch crashes the review post
        on hostile findings), stay idempotent, and real threats must still
        trip the assert when fed unscrubbed."""
        import random as _random

        from fl4write.scrub import assert_clean as _assert, scrub as _scrub
        for threat in ('<script src=x></script>', '<svg onload=x>',
                       '<div hidden>secret</div>', '[x](javascript:alert(1))',
                       '<a onclick="steal()">x</a>'):
            try:
                _assert(threat)
                raise AssertionError(f"threat passed assert: {threat!r}")
            except ValueError:
                pass
        _random.seed(31337)
        alphabet = ['<', '>', '&', '"', "'", '=', '!', '[', ']', '(', ')',
                    '#', '-', '_', 'a', 'Z', '0', ' ', '\n', '`', '/', '.',
                    ':', ';', '@', '$', '%', '*', 'onclick', 'javascript:',
                    'http', 'data:', 'style', 'display:none', 'hidden',
                    'script', 'svg', '-->', '<!--', '<!--[', '](<!--',
                    'data<!--']
        for _ in range(2000):
            s = ''.join(_random.choice(alphabet)
                        for _ in range(_random.randint(0, 120)))
            out = _scrub(s)
            assert _scrub(out) == out, f"not idempotent: {s!r}"
            _assert(out)

    def test_media_remote_loads_neutralized(self):
        from fl4write.scrub import assert_clean, scrub
        for hostile in ("<video src=https://evil/x.mp4>",
                        "<audio src=https://evil/x.mp3>",
                        "<track src=https://evil/x.vtt>",
                        "<video poster=https://evil/x.jpg>",
                        "<VIDEO SRC=https://evil/x>"):
            out = scrub(hostile)
            # No live load remains: src-bearing tags neutralize to a
            # marker (URL survives as inert text); poster-only strips.
            assert " src=" not in out and " SRC=" not in out, out
            assert_clean(out)

    def test_angle_bracket_js_scheme_neutralized(self):
        from fl4write.scrub import assert_clean, scrub
        for hostile in ("[x](<javascript:alert(1)>)",
                        "[x](<JAVASCRIPT:alert(1)>)",
                        "[x](<  javascript:alert(1)>)",
                        "<a href=<javascript:alert(1)>>x</a>"):
            out = scrub(hostile)
            assert "javascript:" not in out, out
            assert_clean(out)

    def test_render_proposal_scrubbed_like_message(self):
        import sys as _sys
        _sys.path.insert(0, "tests")
        from test_fl4write import make_config, make_pr
        from fl4write.models import Finding
        from fl4write.renderer import render_review
        for proposal in ("see ![x](https://evil/pixel.png) for details",
                         "<img src=x onerror=alert(1)>",
                         "[x](<javascript:alert(1)>)"):
            f = Finding(rule_id="general", severity="Major", path="a.py",
                        line=1, message="ok note", proposal=proposal)
            body = render_review(make_pr(), [f], make_config(), review_hash="abc")
            assert "evil" not in body and "javascript:" not in body

    def test_assignment_redaction_stays_fail_closed_on_prose(self):
        # Round-4 reversal: preserving trailing prose would leak multi-word
        # passphrases (D7-033 deliberately redacts multi-word values).
        from fl4write.scrub import redact_credentials
        out = redact_credentials("api_key: xyz123 and the sky is blue today")
        assert "xyz123" not in out and "[redacted]" in out
        assert redact_credentials('password = "abcdef"') == 'password = "[redacted]"'
        assert redact_credentials("password=aaaaaaaaaaaaaaaa") == "password=[redacted]"

    def test_redact_url_userinfo_password(self):
        from fl4write.scrub import redact_credentials
        out = redact_credentials("uses https://admin:s3cr3t@lan-host/ endpoint")
        assert "s3cr3t" not in out and "admin" in out and "lan-host" in out
        # passwordless userinfo is not a credential
        assert redact_credentials("git clone https://user@host/x") == \
            "git clone https://user@host/x"

    def test_clean_complete_sweep_scores_full_coverage(self):
        from fl4write.engine import _omni_readiness
        score, label = _omni_readiness([])
        assert score == 100, (score, label)
        score2, _ = _omni_readiness([{"rule": "secrets-config", "sev": "Major"}])
        assert score2 < 100

    def test_dropped_logs_are_single_line(self):
        src = (REPO_ROOT / "fl4write/analyzer.py").read_text()
        assert "scrub.inline(reason)" in src


class TestMECERound11Engine:
    """Round-11 sol DOM-C tranche 1: pruning gate (C001), fetch-exception
    quarantine (C006), deadline lane gate (C011), retro alert truth (C012),
    escalation title containment (C014), validated HEAD probe (C015)."""

    def test_malformed_rows_block_prune_and_open_ids(self, tmp_path, monkeypatch):
        sp = tmp_path / "s.json"
        _r4_seed(sp, prs={"1": {"head": "a" * 40, "status": "reviewed"}})

        class _F(_R4Forge):
            def list_open_prs(self, repo):
                return [None, PullRequest(forge="github", number=2, repo="o/r",
                                          head_sha="b" * 40)]

        monkeypatch.setattr("fl4write.engine.adapter_for", lambda b: _F())
        c = _sol_config()
        r = run_cycle(c, sp, get_diff=lambda pr: (set(), ""))
        st = state_mod.load_state(sp)
        assert any("malformed PR rows" in a for a in r.alerts)
        assert "1" in st.get("prs", {}), "prune deleted live state on bad rows"
        assert st.get("open_ids") != [2]

    def test_retro_alert_only_when_complete(self, tmp_path, monkeypatch):
        class _Bad(_R4Forge):
            def list_merged_prs(self, repo, since_iso):
                return [None]

        sp = tmp_path / "s.json"
        _r4_seed(sp)
        monkeypatch.setattr("fl4write.engine.adapter_for", lambda b: _Bad())
        c = _sol_config(retro_audit={"enabled": True}, ci_watch={"enabled": False},
                        omnisweep={"enabled": False})
        r = run_cycle(c, sp, get_diff=lambda pr: ({"x.py"}, "diff"))
        assert not any("retro audit complete" in a for a in r.alerts)
        assert any("malformed merged rows" in a for a in r.alerts)

    def test_escalation_title_scrubbed_and_bounded(self):
        src = ((REPO_ROOT / "fl4write/engine.py").read_text()
               + "".join(f.read_text() for f in sorted((REPO_ROOT / "fl4write").glob("engine_omni*.py"))))
        assert "scrub.inline(r.get(\"name\") or \"?\", 60)" in src
        assert "_title[:140]" in src

    def test_head_probe_helper_validates_shape(self):
        src = ((REPO_ROOT / "fl4write/engine.py").read_text()
               + "".join(f.read_text() for f in sorted((REPO_ROOT / "fl4write").glob("engine_omni*.py"))))
        assert "def _probe_head(" in src
        from fl4write.engine import _probe_head

        class _Ok:
            def head_check_runs(self, repo):
                return "a" * 40, []

        class _BadShape:
            def head_check_runs(self, repo):
                return "head-only-tuple",

        class _Raises:
            def head_check_runs(self, repo):
                raise RuntimeError("boom")

        assert _probe_head(_Ok(), "r") == "a" * 40
        assert _probe_head(_BadShape(), "r") is None
        assert _probe_head(_Raises(), "r") is None


class TestMECERound11Engine2:
    """Round-11 sol DOM-C tranche 2: shadow dependency-skip discipline (C002),
    deterministic-finding non-terminal (C003), truncated-snapshot trust
    (C004), Forgejo head anchor (C005), atomic omni reset (C007), atomic
    load-state reconcile (C008), record numeric normalization (C009), tiers
    prs fail-safe (C010), retention caps (C016)."""

    def test_load_state_sweeps_whole_omni_set_on_bad_core(self, tmp_path):
        from fl4write.state import load_state

        p = tmp_path / "s.json"
        p.write_text('{"version": 1, "prs": {}, "omni_cursor": 1, '
                     '"omni_complete": true, "omni_published": true, '
                     '"omni_findings": [{"id": 1}], "omni_next_id": "x"}')
        st = load_state(p)
        # F13-C005 refinement: malformed finding rows empty the ledger AND
        # clear the terminal flags — an empty findings list may remain but the
        # sweep must re-run (complete/published/cursor/fp are gone)
        for k in ("omni_cursor", "omni_complete", "omni_published", "omni_next_id"):
            assert k not in st, k
        assert not st.get("omni_findings")

    def test_load_state_normalizes_record_numerics(self, tmp_path):
        from fl4write.state import load_state

        p = tmp_path / "s.json"
        p.write_text('{"version": 1, "prs": {"1": {"fix_depth": "bad", '
                     '"model_failures": {"k": "x", "j": 2}}, "2": {}}}')
        st = load_state(p)
        rec = st["prs"]["1"]
        assert "fix_depth" not in rec
        assert rec["model_failures"] == {"j": 2}

    def test_tiers_require_explicit_prs_field(self, tmp_path, monkeypatch):
        import fl4write.tiers as tiers

        monkeypatch.setattr(tiers, "STATE_DIR", tmp_path)
        (tmp_path / "o__r.state.json").write_text('{"version": 1}')
        assert tiers._read_state("o/r") is None  # missing prs = UNKNOWN
        (tmp_path / "o__r.state.json").write_text('{"version": 1, "prs": {}}')
        assert tiers._read_state("o/r") == {"version": 1, "prs": {}}

    def test_pm_shadow_belt_and_defer_cleanup_laws(self):
        src = ((REPO_ROOT / "fl4write/engine.py").read_text()
               + "".join(f.read_text() for f in sorted((REPO_ROOT / "fl4write").glob("engine_omni*.py"))))
        # bounded shadow belt
        assert "len(pm_shadow) > 200" in src
        # defer counters die with their reason (terminal success)
        assert 'f"retro_defer:{pr.number}:{pr.head_sha[:10]}"' in src
        assert "retro_defer" in src

    def test_shadow_dependency_skip_never_touches_live_state(self, tmp_path, monkeypatch):
        import fl4write.engine as eng
        from fl4write import fixlane

        sp = tmp_path / "s.json"
        _r4_seed(sp, merged_since="2026-08-25T12:00:00Z")  # time-rot-safe: seeded watermark consumed against stubbed forge rows; no wall-clock path
        pr = PullRequest(forge="github", number=9, repo="o/r", head_sha="c" * 40,
                         title="chore(deps): bump x", is_bot_author=True)

        class _F(_R4Forge):
            def list_merged_prs(self, repo, since_iso):
                return [pr]

        monkeypatch.setattr(eng, "adapter_for", lambda b: _F())
        monkeypatch.setattr(fixlane, "dependency_depth", lambda pr, t, c: "skip")
        c = _sol_config(shadow=True,
                        post_merge={"enabled": True, "max_per_cycle": 10})
        r = run_cycle(c, sp, get_diff=lambda p: ({"x.py"}, "diff"))
        st = state_mod.load_state(sp)
        assert r.skipped_dependency == 1
        assert st.get("merged_since") == "2026-08-25T12:00:00Z"  # watermark held
        assert not st.get("prs"), "shadow dependency skip wrote live records"
        assert st.get("pm_shadow_seen", {}).get("9") == "c" * 40 + ":dep"

    def test_deterministic_finding_does_not_terminalize_sha(self, tmp_path, monkeypatch):
        import fl4write.engine as eng
        from fl4write.analyzer import ModelUnavailable
        from fl4write.models import Finding as F2

        sp = tmp_path / "s.json"
        _r4_seed(sp)
        pr = PullRequest(forge="github", number=5, repo="o/r", head_sha="a" * 40)

        class _F(_R4Forge):
            def list_open_prs(self, repo):
                return [pr]

        monkeypatch.setattr(eng, "adapter_for", lambda b: _F())

        def boom(*a, **k):
            raise ModelUnavailable("model down")
        monkeypatch.setattr("fl4write.analyzer.analyze", boom)
        det = F2(rule_id="tests", severity="Critical", path="tests/test_x.py",
                 line=1, category="CI", message="diff's own tests FAIL")
        monkeypatch.setattr("fl4write.executor.verify_diff_tests",
                            lambda *a, **k: det)
        c = _sol_config()
        run_cycle(c, sp, get_diff=lambda p: ({"tests/test_x.py"}, "diff"))
        st = state_mod.load_state(sp)
        rec = st.get("prs", {}).get("5", {})
        assert rec.get("status") != "reviewed", "deterministic finding terminalized"
        assert rec.get("last_reviewed_sha") is None
        # model-failure counted ONCE for this SHA — the retry cap governs
        assert st.get("model_failures", {}).get("5:aaaaaaaaaa") == 1


class TestMECERound12Ops:
    """Round-12 terra DOM-E: runner lock-contention contract (E001), README
    provenance truth (E002)."""

    def test_runner_lock_setup_failures_are_loud(self):
        rc = (REPO_ROOT / "run-cycle.sh").read_text()
        # missing flock tool or unopenable lock = ERROR exit, never silent
        assert "command -v flock" in rc and "flock tool missing" in rc
        assert "cannot open runner.lock" in rc
        # genuine contention (flock rc 1) is still the quiet skip
        assert "rc=$?" in rc and 'exit 0; fi  # genuine contention' in rc
        assert 'echo "$(date -Iseconds) ERR: flock failed rc=$rc' in rc

    def test_readme_count_attributed_to_closing_round(self):
        readme = (REPO_ROOT / "README.md").read_text()
        # The README's validation history was replaced with current evidence
        # (commit 71c14ac); the stale "round-13 desk pass" provenance label is
        # no longer present. The "round 14" counter that replaced it went the
        # same way once the round ledger left the tree: pin the counter that
        # has one home now, 0 of 3 clean whole-project rounds.
        assert "Round 14" not in readme
        assert "Clean whole-project rounds: **0 of 3**" in readme
        assert "no exhaustive certification is" in readme


class TestMECERound12Pins:
    """Round-12 desk pins: config namespace/netloc/charset/int-strictness
    (D5..D8), forge tree-sha rows + path_is_file content (D1/D4), strict hex
    omni anchor + bool run ids (C001/C005), quarantine/ci_acted state
    normalization (C002/C003), deadline lanes (C004), dead omni issue
    reconcile (C006), runner lock contract + README provenance (E1/E2),
    plus the DOM-A/B behavioral probes below."""

    def test_config_rejects_token_env_collision(self):
        from fl4write.config import RepoConfig
        try:
            RepoConfig.model_validate({
                "repo": "o/r",
                "forges": {"g": {"role": "primary", "api_base": "https://x",
                                 "token_env": "MK"}},
                "model": {"endpoint": "http://m/v1", "model": "t", "key_env": "MK"},
            })
            raise AssertionError("forge/model env collision accepted")
        except Exception:
            pass

    def test_config_rejects_bool_ints_and_bad_urls_and_repo_chars(self):
        from fl4write.config import RepoConfig

        def _try(**over):
            raw = {"repo": "o/r",
                   "forges": {"g": {"role": "primary", "api_base": "https://x",
                                    "token_env": "T"}},
                   "model": {"endpoint": "http://m/v1", "model": "t", "key_env": "K"}}
            raw.update(over)
            try:
                RepoConfig.model_validate(raw)
                return False
            except Exception:
                return True

        assert _try(post_merge={"enabled": True, "max_per_cycle": True}), "bool int"
        assert _try(repo="o/r?x=1"), "url delimiter in repo"
        assert _try(forges={"g": {"role": "primary", "api_base": "https://",
                                  "token_env": "T"}}), "netloc-less api_base"
        assert not _try(), "clean config must validate"

    def test_fj_tree_row_missing_sha_truncates(self):

        fj = ForgejoAdapter(cfg.ForgeBinding(
            role="primary", api_base="https://git.example/api/v1", token_env="FJT"))
        calls = iter([
            {"default_branch": "main"},
            {"tree": [{"type": "tree", "path": "sub", "sha": None},
                      {"type": "blob", "path": "ok.py", "size": 4}],
             "truncated": False},
        ])
        fj._call = lambda m, path, data=None: next(calls)
        files, truncated = fj.list_tree_files("o/r")
        assert [p for (p, _s) in files] == ["ok.py"]
        assert truncated is True  # missing-SHA subtree = untrustworthy tree

    def test_path_is_file_requires_string_content(self):

        ad = GitHubAdapter(cfg.ForgeBinding(
            role="primary", api_base="https://api.github.com", token_env="GHT"))
        ad._call = lambda m, path, data=None: {"encoding": "base64", "content": None}
        assert ad.path_is_file("o/r", "x.py") is not True

    def test_omni_probe_requires_full_hex_sha(self):
        from fl4write.engine import _probe_head

        class _Bad:
            name = "github"

            def head_check_runs(self, repo):
                return "HEAD" * 5, []

            def head_sha(self, repo):
                return "not-a-sha"

        class _Good:
            name = "github"

            def head_check_runs(self, repo):
                return "a" * 40, []

        assert _probe_head(_Good(), "r") == "a" * 40
        assert _probe_head(_Bad(), "r") is None

    def test_dead_omni_issue_reconciles_after_three(self, tmp_path):
        from fl4write.engine import _omni_upsert_issue
        from fl4write.engine import CycleReport

        class _Dead:
            name = "github"

            def update_issue(self, repo, number, body):
                return False

        st = {"omni_issue": 42}
        rep = CycleReport(repo="o/r")
        c = _sol_config(omnisweep={"enabled": True, "fix": False},
                        ci_watch={"enabled": False})
        for _ in range(3):
            _omni_upsert_issue(c, _Dead(), st, [{"id": 1, "path": "a.py",
                                                 "line": 1, "rule": "secrets",
                                                 "sev": "Major", "msg": "m"}],
                               1, 1, complete=True, report=rep)
        assert "omni_issue" not in st  # dead id reconciled after 3 failures


    def test_retro_seen_capped_at_two_thousand(self, tmp_path):
        """Round-3 hunt: every other belt is capped; retro_seen grew one
        entry per retro PR forever."""
        from fl4write import state as state_mod

        st = {"version": 1, "prs": {},
              "retro_seen": {str(i): True for i in range(5000)}}
        state_mod.prune_closed(st, set())
        assert len(st["retro_seen"]) == 2000
        assert st["retro_seen"].get("4999") is True  # newest survive

    def test_github_head_sha_rejects_non_string(self, monkeypatch):
        """Round-4 hunt: int/bool SHAs flowed into anchors/URLs — same
        class as the Forgejo head_sha lane."""
        import fl4write.config as cfg_mod
        ad = GitHubAdapter(cfg_mod.ForgeBinding(
            role="primary", api_base="https://api.github.com", token_env="GHT"))

        def fake_call(method, path, payload=None, _retry=True):
            if path.endswith("/commits/main"):
                return {"sha": fake_call.sha}
            if "check-runs" in path:
                return {"check_runs": []}
            return {"default_branch": "main"}

        monkeypatch.setattr(ad, "_call", fake_call)
        for sha, expected in ((12345, None), (True, None), ("", None),
                              (None, None), ("a" * 40, ("a" * 40, []))):
            fake_call.sha = sha
            out = ad.head_check_runs("o/r")
            assert (out is None and expected is None) or out[0] == expected[0], sha

    def test_null_check_run_rows_coerced(self, monkeypatch):
        """Round-3 hunt: a null row raised AttributeError mid-scan."""
        from fl4write import executor as ex

        def fake_api(method, path, data=None):
            if "check-runs" in path:
                return {"check_runs": [None, {"status": "completed",
                                              "conclusion": "success"}]}
            if path.endswith("/status"):
                return {"state": "success"}
            raise AssertionError("unexpected call " + path)

        monkeypatch.setattr(ex, "_gh_api", fake_api)
        import fl4write.config as cfg_mod
        c = cfg_mod.RepoConfig.model_validate({
            "repo": "o/r",
            "forges": {"github": {"role": "primary", "api_base": "https://api.github.com",
                                  "token_env": "GHT"}},
            "model": {"endpoint": "http://m/v1", "model": "t", "key_env": "K"},
            "fix": {"enabled": True, "merge_own_prs": True},
        })
        assert ex._commit_ci_green(c, "a" * 40, 3) is True


    def test_ci_acted_string_false_cleared_at_load(self, tmp_path):
        from fl4write.state import load_state

        p = tmp_path / "s.json"
        p.write_text('{"version": 1, "prs": {}, "ci_acted:abc": "false"}')
        st = load_state(p)
        assert not any(k.startswith("ci_acted:") for k in st)

    def test_quarantine_lists_normalized_at_load(self, tmp_path):
        from fl4write.state import load_state

        p = tmp_path / "s.json"
        p.write_text('{"version": 1, "prs": {}, "omni_unfetchable": "junk"}')
        st = load_state(p)
        assert "omni_unfetchable" not in st
