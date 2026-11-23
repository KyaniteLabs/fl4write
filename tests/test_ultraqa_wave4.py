"""UltraQA regression tests for Wave 4 (forges, executor, fixlane, failure_loop)."""

from __future__ import annotations

import ast
import os
import sys
from pathlib import Path

import pytest

from fl4write import (
    config,
    executor,
    failure_loop,
    fixlane,
    forges,
    mergepolicy,
    models,
    writeguard,
)


def _cfg(**overrides) -> config.RepoConfig:
    raw = {
        "repo": "KyaniteLabs/fl4write",
        "forges": {
            "gh": {"role": "primary", "api_base": "https://api.github.com", "token_env": "GH_TOKEN"}
        },
        "model": {"endpoint": "http://127.0.0.1:46399/v1/chat/completions", "model": "qwen27"},
    }
    raw.update(overrides)
    return config.RepoConfig.model_validate(raw)


class TestForgesWave4:
    def test_is_own_identity_fails_closed_on_empty_strings(self):
        assert not forges.is_own_identity("", "")
        assert not forges.is_own_identity("   ", "   ")
        assert forges.is_own_identity("Fl4Write[bot]", "fl4write[bot]")

    def test_row_pr_treats_deleted_or_missing_head_repo_as_fork(self):
        adapter = forges.GitHubAdapter(_cfg().forges["gh"])
        deleted_fork = {
            "number": 10,
            "title": "from deleted fork",
            "head": {"sha": "a" * 40, "repo": None},
            "user": {"login": "ext"},
        }
        pr = adapter._row_pr("KyaniteLabs/fl4write", deleted_fork)
        assert pr is not None and pr.is_fork is True

        same_repo_casefold = {
            "number": 11,
            "title": "internal",
            "head": {"sha": "b" * 40, "repo": {"full_name": "kyanitelabs/FL4WRITE"}},
            "user": {"login": "dev"},
        }
        pr2 = adapter._row_pr("KyaniteLabs/fl4write", same_repo_casefold)
        assert pr2 is not None and pr2.is_fork is False

    def test_list_merged_prs_skips_unparseable_merged_at_and_fails_on_non_dict_row(self, monkeypatch):
        adapter = forges.GitHubAdapter(_cfg().forges["gh"])
        monkeypatch.setattr(
            adapter,
            "_paginated",
            lambda *a, **kw: [
                {
                    "number": 1,
                    "merged_at": "not-a-timestamp",
                    "head": {"sha": "a" * 40, "repo": {"full_name": "KyaniteLabs/fl4write"}},
                    "user": {"login": "dev"},
                }
            ],
        )
        assert adapter.list_merged_prs("KyaniteLabs/fl4write", "2026-01-01T00:00:00Z") == []  # time-rot-safe: static unit-test filter cutoff

        monkeypatch.setattr(adapter, "_paginated", lambda *a, **kw: ["corrupt-row"])
        with pytest.raises(forges.ForgeError, match="malformed"):
            adapter.list_merged_prs("KyaniteLabs/fl4write", "2026-01-01T00:00:00Z")  # time-rot-safe: static unit-test filter cutoff


class TestExecutorAndFixlaneWave4:
    def test_write_contained_blocks_dot_git_and_parent_symlinks(self, tmp_path):
        (tmp_path / ".git").mkdir()
        assert executor._write_contained(tmp_path, ".git/config", "evil") is not None
        assert executor._write_contained(tmp_path, ".GIT/hooks/pre-commit", "evil") is not None

        link_dir = tmp_path / "sub"
        link_dir.symlink_to(tmp_path / ".git")
        assert executor._write_contained(tmp_path, "sub/config", "evil") is not None

        assert executor._write_contained(tmp_path, "src/ok.py", "x = 1\n") is None
        assert (tmp_path / "src" / "ok.py").read_text(encoding="utf-8") == "x = 1\n"

    def test_pytest_evidence_rejects_all_skipped_suite(self, tmp_path):
        test_file = tmp_path / "test_all_skipped.py"
        test_file.write_text(
            "import pytest\n\n@pytest.mark.skip('gaming')\ndef test_skip():\n    assert False\n",
            encoding="utf-8",
        )
        junit = tmp_path / "results.xml"
        green, res = executor._pytest_evidence(
            [sys.executable, "-m", "pytest", str(test_file), "-q"],
            tmp_path,
            30,
            executor._sandbox_env_for(str(tmp_path)),
            junit,
        )
        assert res.returncode == 0
        assert green is False

    def test_run_tests_rejects_shell_with_pytest_substring(self, tmp_path):
        cfg = _cfg(test_cmd="bash -c 'echo pytest'")
        assert executor._run_tests(tmp_path, cfg) is False

    def test_fixlane_rails_reject_bool_depth_nonbool_ci_and_scrub_escalation(self):
        pr = models.PullRequest(forge="github", number=1, repo="KyaniteLabs/fl4write", title="t", head_sha="a" * 40)
        cfg = _cfg(fix={"enabled": True})
        with pytest.raises(fixlane.FixLaneBlocked):
            fixlane.fix_allowed(pr, cfg, depth_used=True)
        with pytest.raises(fixlane.FixLaneBlocked):
            fixlane.fix_allowed(pr, cfg, depth_used=-1)
        with pytest.raises(fixlane.FixLaneBlocked):
            fixlane.merge_precheck("fl4write[bot]", "fl4write[bot]", "true", cfg)
        with pytest.raises(fixlane.FixLaneBlocked):
            fixlane.merge_own_pr("fl4write[bot]", "fl4write[bot]", True, cfg, merge_decision={"allowed": True})

        finding = models.Finding(rule_id="r", severity="Major", path="a.py", line=1, message="m")
        esc = fixlane.escalate(pr, [finding], "<script>x</script> ghp_1234567890abcdef")
        assert "<script>" not in esc
        assert "ghp_1234567890abcdef" not in esc

    def test_commit_ci_green_fails_closed_on_malformed_check_run_row(self, monkeypatch):
        monkeypatch.setattr(
            executor,
            "_gh_api",
            lambda method, path: {"check_runs": ["not-a-dict", {"status": "completed", "conclusion": "success"}]},
        )
        assert executor._commit_ci_green(_cfg(), "a" * 40, 1) is False

    def test_sandbox_env_includes_active_python_bin_on_path(self, tmp_path):
        env = executor._sandbox_env_for(str(tmp_path))
        assert str(Path(sys.executable).parent) in env["PATH"].split(os.pathsep)

    def test_executor_run_blocks_out_of_bounds_git_push_before_subprocess(self, tmp_path, monkeypatch):
        monkeypatch.setattr(writeguard.telemetry, "emit", lambda *a, **kw: None)
        calls = []
        monkeypatch.setattr(executor.subprocess, "run", lambda *a, **kw: calls.append(a))
        with pytest.raises(writeguard.OutOfBoundsWrite):
            executor._run(
                ["git", "push", "https://github.com/outsider/repo.git", "HEAD:refs/heads/fix"],
                cwd=tmp_path,
            )
        assert calls == []


class TestFailureLoopWave4:
    def test_regression_test_source_blocks_docstring_code_injection_and_uses_separator(self):
        ev = failure_loop.FailureEvent(
            event_id="0123456789abcdef",
            ts="2026-01-01T00:00:00Z",  # time-rot-safe: static event fixture timestamp, never compared against now()
            kind="test_failure",
            repo="KyaniteLabs/fl4write",
            head_sha="a" * 40,
            cmd='pytest """\nimport os; os.system("pwned")\n"""',
            node_id="-k evil::test_x",
            output=["FAILED"],
        )
        src = failure_loop.regression_test_source(ev)
        tree = ast.parse(src)
        # Only docstring + future import + EVENT assign + subprocess/sys/Path imports + REPO_ROOT + test def
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                assert node.func.attr != "system"
        assert '"--", EVENT["node_id"]' in src

    def test_commit_and_push_enforces_writeguard(self, tmp_path, monkeypatch):
        monkeypatch.setattr(writeguard.telemetry, "emit", lambda *a, **kw: None)
        with pytest.raises(writeguard.OutOfBoundsWrite):
            failure_loop._commit_and_push(
                tmp_path, ["a.py"], repo="outsider/repo", branch="fl4write/test", message="m"
            )

    def test_render_registry_row_widens_fence_and_run_loop_reports_fix_error(self, tmp_path, monkeypatch):
        ev = failure_loop.FailureEvent(
            event_id="0123456789abcdef",
            ts="2026-01-01T00:00:00Z",  # time-rot-safe: static event fixture timestamp, never compared against now()
            kind="test_failure",
            repo="KyaniteLabs/fl4write",
            head_sha="a" * 40,
            cmd="pytest",
            node_id="tests/test_x.py::test_a",
            output=["```", "injected outside block"],
        )
        row = failure_loop.render_registry_row(ev)
        assert "````text" in row

        monkeypatch.setattr(failure_loop, "run_command", lambda *a, **kw: (1, "FAILED tests/test_x.py::test_a"))
        monkeypatch.setattr(failure_loop, "_commit_and_push", lambda *a, **kw: "b" * 40)
        monkeypatch.setattr(
            failure_loop, "open_fix_pr", lambda *a, **kw: {"status": "error", "reason": "model down"}
        )
        monkeypatch.setattr(failure_loop.telemetry, "emit", lambda *a, **kw: None)
        res = failure_loop.run_loop(
            repo="KyaniteLabs/fl4write",
            head_sha="a" * 40,
            cmd="pytest",
            workdir=tmp_path,
            config=_cfg(),
            push=True,
        )
        assert res["ok"] is False

    def test_protected_path_respects_mergepolicy_when_configured(self, tmp_path, monkeypatch):
        pol = tmp_path / "pol.json"
        pol.write_text('{"protected_paths": ["fl4write/executor.py"]}', encoding="utf-8")
        monkeypatch.setenv(mergepolicy.POLICY_ENV, str(pol))
        assert failure_loop.protected_path("fl4write/executor.py") is True
        assert failure_loop.protected_path("tests/test_plain.py") is False
