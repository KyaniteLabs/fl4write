"""Split from test_lane1_transport_forgejo_docker.py (structure ceiling: <=800 significant lines per file).

Lane 1: shared transports, Forgejo fix-lane parity, opt-in Docker isolation.
"""
from __future__ import annotations

import subprocess
import sys
import pytest
from fl4write import (exhaustive_fix as ef, exhaustive_sandbox, executor, failure_loop)
from test_lane1_transport_forgejo_docker import (
    REPO_ROOT,
    IMAGE,
    _cfg,
    _junit_xml,
)
from test_lane1_transport_forgejo_docker import (  # noqa: F401 - pytest fixtures used by name
    redirect_server,
    quiet_guard,
    fj_env,
)


class TestDockerIsolationExecutor:
    def _cfg(self, **kw):
        return _cfg(test_cmd="python3 -m pytest tests/ -q", **kw)

    def test_unset_keeps_process_sandbox_and_legacy_call_shape(self, monkeypatch, tmp_path):
        monkeypatch.delenv("FL4WRITE_TEST_IMAGE", raising=False)
        captured = {}

        def fake_evidence(argv, cwd, timeout, env, junit, **kw):
            captured.update(kw=kw)
            return True, None

        monkeypatch.setattr(executor, "_pytest_evidence", fake_evidence)
        monkeypatch.setattr(exhaustive_sandbox, "run_isolated",
                            lambda *a, **k: pytest.fail("Docker used while unset"))
        assert executor._run_tests(tmp_path, self._cfg()) is True
        assert captured["kw"] == {}

    def test_blank_env_counts_as_unset(self, monkeypatch, tmp_path):
        monkeypatch.setenv("FL4WRITE_TEST_IMAGE", "   ")
        monkeypatch.setattr(executor, "_pytest_evidence", lambda *a, **k: (True, None) if not k else pytest.fail())
        assert executor._run_tests(tmp_path, self._cfg()) is True

    @pytest.mark.parametrize("via_env", [True, False])
    def test_image_routes_through_run_isolated(self, monkeypatch, tmp_path, via_env):
        seen = {}

        def fake_isolated(command, tree, evidence, timeout, image, **kw):
            seen.update(command=list(command), tree=tree, image=image, timeout=timeout)
            evidence.write_text(_junit_xml())
            return subprocess.CompletedProcess(command, 0, "", "")

        monkeypatch.setattr(exhaustive_sandbox, "run_isolated", fake_isolated)
        monkeypatch.setattr(executor, "_run", lambda *a, **k: pytest.fail("host run while isolated"))
        if via_env:
            monkeypatch.setenv("FL4WRITE_TEST_IMAGE", IMAGE)
            assert executor._run_tests(tmp_path, self._cfg()) is True
        else:
            monkeypatch.delenv("FL4WRITE_TEST_IMAGE", raising=False)
            assert executor._run_tests(tmp_path, self._cfg(), test_image=IMAGE) is True
        assert seen["image"] == IMAGE and seen["tree"] == tmp_path
        cmd = seen["command"]
        assert cmd.count("{junit}") == 1 and cmd[cmd.index("--junitxml") + 1] == "{junit}"

    def test_explicit_argument_beats_env(self, monkeypatch, tmp_path):
        monkeypatch.setenv("FL4WRITE_TEST_IMAGE", "sha256:" + "c" * 64)
        seen = []

        def fake_isolated(command, tree, evidence, timeout, image, **kw):
            seen.append(image)
            evidence.write_text(_junit_xml())
            return subprocess.CompletedProcess(command, 0, "", "")

        monkeypatch.setattr(exhaustive_sandbox, "run_isolated", fake_isolated)
        assert executor._run_tests(tmp_path, self._cfg(), test_image=IMAGE) is True
        assert seen == [IMAGE]

    def test_configured_junit_options_are_stripped_in_isolation(self, monkeypatch, tmp_path):
        monkeypatch.setenv("FL4WRITE_TEST_IMAGE", IMAGE)
        seen = {}

        def fake_isolated(command, tree, evidence, timeout, image, **kw):
            seen["cmd"] = list(command)
            evidence.write_text(_junit_xml())
            return subprocess.CompletedProcess(command, 0, "", "")

        monkeypatch.setattr(exhaustive_sandbox, "run_isolated", fake_isolated)
        cfg = _cfg(test_cmd="pytest --junitxml=evil.xml tests/ -q")
        assert executor._run_tests(tmp_path, cfg) is True
        assert not any("evil" in a for a in seen["cmd"]) and seen["cmd"].count("{junit}") == 1

    def test_unavailable_runtime_fails_closed_without_host_fallback(self, monkeypatch, tmp_path):
        monkeypatch.setenv("FL4WRITE_TEST_IMAGE", IMAGE)

        def unavailable(*a, **k):
            raise exhaustive_sandbox.SandboxUnavailable("no docker")

        monkeypatch.setattr(exhaustive_sandbox, "run_isolated", unavailable)
        monkeypatch.setattr(executor, "_run", lambda *a, **k: pytest.fail("fell back to the host"))
        assert executor._run_tests(tmp_path, self._cfg()) is False

    def test_invalid_image_fails_closed_with_the_real_sandbox_validation(self, monkeypatch, tmp_path):
        monkeypatch.setenv("FL4WRITE_TEST_IMAGE", "python:3.12")  # mutable tag, not sha256
        monkeypatch.setattr(executor, "_run", lambda *a, **k: pytest.fail("fell back to the host"))
        monkeypatch.setattr(exhaustive_sandbox, "_docker",
                            lambda *a, **k: pytest.fail("docker reached with an invalid image"))
        assert executor._run_tests(tmp_path, self._cfg()) is False

    def test_failing_junit_or_nonzero_rc_is_red(self, monkeypatch, tmp_path):
        monkeypatch.setenv("FL4WRITE_TEST_IMAGE", IMAGE)
        for rc, xml in ((0, _junit_xml(failures=1)), (1, _junit_xml()),
                        (0, _junit_xml(tests=2, skipped=2)), (0, None)):
            def fake_isolated(command, tree, evidence, timeout, image, _rc=rc, _xml=xml, **kw):
                if _xml is not None:
                    evidence.write_text(_xml)
                return subprocess.CompletedProcess(command, _rc, "", "")

            monkeypatch.setattr(exhaustive_sandbox, "run_isolated", fake_isolated)
            assert executor._run_tests(tmp_path, self._cfg()) is False, (rc, xml)

    def test_cleanup_pending_keeps_the_verdict(self, monkeypatch, tmp_path):
        monkeypatch.setenv("FL4WRITE_TEST_IMAGE", IMAGE)

        def pending(command, tree, evidence, timeout, image, **kw):
            evidence.write_text(_junit_xml())
            raise exhaustive_sandbox.SandboxCleanupPending(
                "cleanup unresolved", subprocess.CompletedProcess(command, 0, "", ""))

        monkeypatch.setattr(exhaustive_sandbox, "run_isolated", pending)
        assert executor._run_tests(tmp_path, self._cfg()) is True

    def test_non_pytest_still_fails_closed_under_isolation(self, monkeypatch, tmp_path):
        monkeypatch.setenv("FL4WRITE_TEST_IMAGE", IMAGE)
        monkeypatch.setattr(exhaustive_sandbox, "run_isolated",
                            lambda *a, **k: pytest.fail("non-pytest has no evidence mapping"))
        assert executor._run_tests(tmp_path, _cfg(test_cmd="make test")) is False

    def test_attempt_fix_test_gate_honors_env_image(self, monkeypatch, tmp_path):
        monkeypatch.setenv("FL4WRITE_TEST_IMAGE", IMAGE)
        monkeypatch.setattr(exhaustive_sandbox, "run_isolated",
                            lambda *a, **k: (_ for _ in ()).throw(
                                exhaustive_sandbox.SandboxUnavailable("down")))
        monkeypatch.setattr(executor, "_run", lambda *a, **k: pytest.fail("host"))
        assert executor._run_tests(tmp_path, _cfg()) is False  # default pytest cmd


class TestDockerIsolationFailureLoop:
    CMD = "python3 -m pytest tests/test_x.py -q --tb=line"

    def test_unset_uses_process_sandbox(self, monkeypatch, tmp_path):
        monkeypatch.delenv("FL4WRITE_TEST_IMAGE", raising=False)
        monkeypatch.setattr(exhaustive_sandbox, "run_isolated",
                            lambda *a, **k: pytest.fail("Docker used while unset"))
        rc, out = failure_loop.run_command(tmp_path, f"{sys.executable} -c 'print(7)'")
        assert rc == 0 and "7" in out

    def test_image_runs_isolated_and_reconstructs_failed_lines(self, monkeypatch, tmp_path):
        cases = ('<testcase classname="tests.test_x.TestA" name="test_a"><failure message="assert 1 == 2"/></testcase>'
                 '<testcase classname="tests.test_x" name="test_b"/>')
        seen = {}

        def fake_isolated(command, tree, evidence, timeout, image, **kw):
            seen.update(command=list(command), image=image, tree=tree)
            evidence.write_text(_junit_xml(tests=2, failures=1, cases=cases))
            return subprocess.CompletedProcess(command, 1, "", "")

        monkeypatch.setattr(exhaustive_sandbox, "run_isolated", fake_isolated)
        monkeypatch.setattr(executor, "_run", lambda *a, **k: pytest.fail("host run"))
        rc, out = failure_loop.run_command(tmp_path, self.CMD, test_image=IMAGE)
        assert rc == 1
        assert "FAILED tests/test_x.py::TestA::test_a - assert 1 == 2" in out
        assert seen["image"] == IMAGE and seen["command"].count("{junit}") == 1
        # the regression-registry node-id extraction works on the synthesized output
        assert failure_loop._FAILED_RE.search(out).group(1) == "tests/test_x.py::TestA::test_a"

    def test_env_var_enables_isolation(self, monkeypatch, tmp_path):
        monkeypatch.setenv("FL4WRITE_TEST_IMAGE", IMAGE)
        seen = []

        def fake_isolated(command, tree, evidence, timeout, image, **kw):
            seen.append(image)
            evidence.write_text(_junit_xml())
            return subprocess.CompletedProcess(command, 0, "", "")

        monkeypatch.setattr(exhaustive_sandbox, "run_isolated", fake_isolated)
        rc, _ = failure_loop.run_command(tmp_path, self.CMD)
        assert rc == 0 and seen == [IMAGE]

    def test_unavailable_fails_closed_rc_125(self, monkeypatch, tmp_path):
        monkeypatch.setattr(exhaustive_sandbox, "run_isolated",
                            lambda *a, **k: (_ for _ in ()).throw(
                                exhaustive_sandbox.SandboxUnavailable("no docker")))
        monkeypatch.setattr(executor, "_run", lambda *a, **k: pytest.fail("host run"))
        rc, out = failure_loop.run_command(tmp_path, self.CMD, test_image=IMAGE)
        assert rc == 125 and "isolation unavailable" in out

    def test_invalid_image_fails_closed_via_real_validation(self, monkeypatch, tmp_path):
        monkeypatch.setattr(exhaustive_sandbox, "_docker",
                            lambda *a, **k: pytest.fail("docker reached"))
        monkeypatch.setattr(executor, "_run", lambda *a, **k: pytest.fail("host run"))
        rc, out = failure_loop.run_command(tmp_path, self.CMD, test_image="latest")
        assert rc == 125

    def test_non_pytest_command_cannot_be_isolated(self, monkeypatch, tmp_path):
        monkeypatch.setattr(executor, "_run", lambda *a, **k: pytest.fail("host run"))
        rc, out = failure_loop.run_command(tmp_path, "make test", test_image=IMAGE)
        assert rc == 125 and "not a pytest" in out

    def test_missing_report_is_reported_not_crashed(self, monkeypatch, tmp_path):
        monkeypatch.setattr(exhaustive_sandbox, "run_isolated",
                            lambda command, tree, evidence, timeout, image, **k:
                            subprocess.CompletedProcess(command, 2, "", ""))
        rc, out = failure_loop.run_command(tmp_path, self.CMD, test_image=IMAGE)
        assert rc == 2 and "no readable junit report" in out


class TestCaseInsensitiveIdentity:
    def test_same_name(self):
        assert ef._same_name("KyaniteLabs/Widget", "kyanitelabs/widget")
        assert ef._same_name("FL4WRITE[BOT]", "fl4write[bot]")
        assert not ef._same_name("a/b", "a/c")
        assert not ef._same_name(None, "a/b")
        assert not ef._same_name("a/b", None)
        assert not ef._same_name(1, 1)

    def test_no_raw_inequality_left_on_identity_fields(self):
        src = (REPO_ROOT / "fl4write/exhaustive_fix.py").read_text()
        for needle in ('full_name != config.repo', 'author != config.bot_login',
                       'pr_author != author', 'head_repo != config.repo'):
            assert needle not in src, needle

    def test_full_flow_merges_with_case_variant_repo_and_login(self, tmp_path, monkeypatch):
        from test_exhaustive_fix import _FakeForge, _flow, tel  # noqa: F401

        class Variant(_FakeForge):
            identity = "FL4WRITE[BOT]"

            def repo(self, repo):
                return {"full_name": repo.upper(), "default_branch": "main", "fork": False}

            def find_pr(self, repo, branch):
                row = super().find_pr(repo, branch)
                if row:
                    row["head"]["repo"]["full_name"] = repo.upper()
                    row["base"]["repo"]["full_name"] = repo.swapcase()
                return row

        monkeypatch.setattr(ef.writeguard.telemetry, "emit", lambda *a, **k: None)
        result, forge = _flow(tmp_path, monkeypatch, forge=Variant)
        assert result["status"] == "merged", result["reason"]
        assert forge.merged_calls == 1

    def test_genuinely_different_login_is_still_blocked(self, tmp_path, monkeypatch):
        from test_exhaustive_fix import _FakeForge, _flow

        class Other(_FakeForge):
            identity = "someone-else"

        monkeypatch.setattr(ef.writeguard.telemetry, "emit", lambda *a, **k: None)
        result, forge = _flow(tmp_path, monkeypatch, forge=Other)
        assert result["status"] == "blocked" and forge.merged_calls == 0

    def test_genuinely_different_repo_is_still_blocked(self, tmp_path, monkeypatch):
        from test_exhaustive_fix import _FakeForge, _flow

        class Other(_FakeForge):
            def repo(self, repo):
                return {"full_name": "acme/other", "default_branch": "main", "fork": False}

        monkeypatch.setattr(ef.writeguard.telemetry, "emit", lambda *a, **k: None)
        result, _ = _flow(tmp_path, monkeypatch, forge=Other)
        assert result["status"] == "blocked"
