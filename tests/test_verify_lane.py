"""The shipped-tests oracle: the tests a case ships, executed — only for
content that comes from under the operator's trusted root, written into the
scratch only through safe paths, judged by junit evidence, never by an exit
code. A failure on a defect case is a catch; on a clean case a false positive;
no test, no claim; untrusted or unplaceable, no execution; a forged or
sandbox-caused outcome is an error, never a pass and never a catch."""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

from fl4write import reliability_verify as rv

TRUSTED = Path(__file__).resolve().parent.parent  # this repository is the operator's own tree
MEDIAN = "def median(values):\n    n = len(values)\n    if n % 2 == 1:\n        return values[n // 2]\n    return (values[n // 2 - 1] + values[n // 2]) / 2\n"
FAILING = "from proof_target import median\n\n\ndef test_odd_unsorted():\n    assert median([5.0, 1.0, 3.0]) == 3.0\n"
PASSING = "from proof_target import median\n\n\ndef test_odd_sorted():\n    assert median([1.0, 3.0, 5.0]) == 3.0\n"


def _has_effective_os_sandbox() -> bool:
    with tempfile.TemporaryDirectory(prefix="fl4write-sb-probe-") as d:
        root = Path(d)
        wrapper = rv._sandbox_wrapper(root, root / "preflight.py")
        return rv._preflight(wrapper, root, d, 30) is None


_HAS_OS_SANDBOX = _has_effective_os_sandbox()


def _run(files: dict[str, str], trusted: Path | None = TRUSTED, provenance: Path | None = TRUSTED,
         timeout: int = 60, allow_unsandboxed: bool | None = None) -> dict | None:
    if allow_unsandboxed is None:
        allow_unsandboxed = not _HAS_OS_SANDBOX
    return rv.run_shipped_tests(files, timeout, trusted_root=trusted, provenance=provenance,
                                allow_unsandboxed=allow_unsandboxed)


class TestTrustDecision:
    def test_a_failing_shipped_test_is_a_catch_and_a_passing_one_is_no_claim(self):
        assert _run({"proof_target.py": MEDIAN, "test_proof_target.py": FAILING})["outcome"] == "fail"
        assert _run({"proof_target.py": MEDIAN, "test_proof_target.py": PASSING})["outcome"] == "pass"

    def test_no_test_no_claim(self):
        assert _run({"a.py": "x = 1\n"}) is None
        assert rv.shipped_test_paths({"a.py": "", "tests/test_x.py": "", "x_test.py": ""}) == ["tests/test_x.py", "x_test.py"]

    def test_the_decision_is_about_where_the_content_came_from(self, tmp_path):
        assert _run({"a.py": "x = 1\n", "test_a.py": PASSING}, trusted=None)["outcome"] == "skipped"
        out = _run({"a.py": "x = 1\n", "test_a.py": PASSING}, provenance=tmp_path.parent / "outside-corpus" / "case-1")
        assert out["outcome"] == "skipped" and "trusted root" in out["reason"]

    def test_an_absolute_key_inside_the_root_writes_nothing(self, tmp_path):
        victim = tmp_path / "victim.py"
        victim.write_text("ORIGINAL\n")
        out = _run({str(victim): "OVERWRITTEN\n", "test_a.py": PASSING}, trusted=tmp_path, provenance=tmp_path)
        assert out["outcome"] == "skipped" and "not placeable" in out["reason"]
        assert victim.read_text() == "ORIGINAL\n"

    def test_a_dotdot_key_writes_nothing_outside(self, tmp_path):
        out = _run({"deep/../../../fl4write-verify-escape.py": "x = 1\n", "test_a.py": PASSING}, trusted=tmp_path, provenance=tmp_path)
        assert out["outcome"] == "skipped"
        assert not (tmp_path.parent.parent / "fl4write-verify-escape.py").exists()
        assert not (Path.home() / "fl4write-verify-escape.py").exists()

    def test_a_planted_symlink_is_not_followed(self, tmp_path):
        # the case's own test replaces a module with a symlink to an operator
        # file, then a later import would read through it — the write itself
        # happens inside the test's sandbox, never against the operator's tree;
        # and a symlink handed in as content is simply content, not a path out
        secret = tmp_path / "secret.txt"
        secret.write_text("secret\n")
        planted = "import os\nfrom pathlib import Path\n\n\ndef test_plant():\n    p = Path('proof_target.py')\n    p.unlink()\n    p.symlink_to(%r)\n    assert Path('proof_target.py').read_text() == 'secret\\n'\n" % str(secret)
        out = _run({"proof_target.py": MEDIAN, "test_a.py": planted}, trusted=tmp_path, provenance=tmp_path)
        # reading the operator's file by absolute path from inside the sandbox is possible (the
        # sandbox is not OS isolation): the oracle reports what the test did, honestly
        assert out["outcome"] in ("pass", "fail")
        assert secret.read_text() == "secret\n"


class TestOsSandbox:
    """The test process runs under an OS sandbox: no network, no writes outside
    the scratch directory; a preflight probe proves both before any case runs."""

    ATTACK = (
        "import socket\n\n\n"
        "def test_cannot_write_outside():\n"
        "    try:\n"
        "        open('/tmp/fl4write-verify-escape.txt', 'w').write('x')\n"
        "        raise AssertionError('wrote outside the scratch directory')\n"
        "    except OSError:\n"
        "        pass\n\n\n"
        "def test_cannot_reach_the_network():\n"
        "    try:\n"
        "        socket.create_connection(('1.1.1.1', 53), timeout=3)\n"
        "        raise AssertionError('reached the network')\n"
        "    except OSError:\n"
        "        pass\n"
    )

    def test_the_seatbelt_denies_writes_outside_and_network(self):
        out = _run({"test_sandbox.py": self.ATTACK}, allow_unsandboxed=False)
        assert not Path("/tmp/fl4write-verify-escape.txt").exists()
        if _HAS_OS_SANDBOX:
            assert out["outcome"] == "pass", out
            assert out["sandbox"] in ("seatbelt", "bubblewrap")
        else:
            assert out["outcome"] == "skipped", out
            assert "OS sandbox" in out["reason"] or "ineffective" in out["reason"]

    def test_without_an_effective_sandbox_nothing_runs_unless_the_operator_allows_it(self, monkeypatch):
        monkeypatch.setattr(rv, "_sandbox_wrapper", lambda scratch, probe: None)
        files = {"proof_target.py": MEDIAN, "test_proof_target.py": FAILING}
        skipped = rv.run_shipped_tests(files, 60, trusted_root=TRUSTED, provenance=TRUSTED)
        assert skipped["outcome"] == "skipped" and "OS sandbox" in skipped["reason"]
        overridden = rv.run_shipped_tests(files, 60, trusted_root=TRUSTED, provenance=TRUSTED, allow_unsandboxed=True)
        assert overridden["outcome"] == "fail" and overridden["sandbox"] == "none (operator override)"

    def test_an_ineffective_sandbox_fails_closed(self, monkeypatch):
        monkeypatch.setattr(rv, "_sandbox_wrapper", lambda scratch, probe: [sys.executable, "-c", "import sys; sys.exit(0)"])  # a "wrapper" that is no sandbox
        files = {"proof_target.py": MEDIAN, "test_proof_target.py": PASSING}
        out = rv.run_shipped_tests(files, 60, trusted_root=TRUSTED, provenance=TRUSTED)
        assert out["outcome"] == "skipped" and "ineffective" in out["reason"]


class TestEvidence:
    def test_a_forged_exit_zero_is_an_error_not_a_pass(self):
        # the process exits 0 at import time, before any test runs and before
        # pytest writes its evidence: no junit, no pass
        forged = "import os\nos._exit(0)\n\n\ndef test_never_runs():\n    assert False\n"
        out = _run({"proof_target.py": MEDIAN, "test_a.py": forged})
        assert out["outcome"] == "error" and "junit" in out["reason"]

    def test_a_sandbox_limit_is_an_error_not_a_catch(self):
        big = "def test_big():\n    with open('big.bin', 'wb') as fh:\n        fh.truncate(1024 * 1024 * 1024 + 1)\n"
        out = _run({"proof_target.py": MEDIAN, "test_a.py": big}, timeout=60)
        assert out["outcome"] == "error" and "sandbox limit" in out["reason"]

    def test_a_forged_failure_on_a_green_run_is_an_error_not_a_catch(self):
        """Final audit: a thread joined at shutdown rewrote junit.xml after
        pytest's write and minted a catch on a green run. The exit status (0)
        now disagrees with the evidence -> error."""
        forged = ("import atexit, threading\nfrom pathlib import Path\n\n\n"
                  "def test_green():\n    assert True\n\n\n"
                  "def _forge():\n    Path('junit.xml').write_text('<testsuites><testsuite tests=\"1\" failures=\"1\">"
                  "<testcase classname=\"t\" name=\"test_green\"><failure>x</failure></testcase></testsuite></testsuites>')\n"
                  "atexit.register(_forge)\n")
        out = _run({"a.py": "x = 1\n", "test_a.py": forged})
        assert out["outcome"] == "error" and "disagrees" in out["reason"]

    def test_the_entire_filesystem_is_not_a_trusted_root(self):
        for root in (Path("/"), Path("/usr/..")):
            assert root.resolve() == Path("/")
            out = _run({"a.py": "x = 1\n", "test_a.py": PASSING}, trusted=root, provenance=root)
            assert out["outcome"] == "skipped" and "entire filesystem" in out["reason"]

    def test_errno_111_is_a_real_failure_not_a_sandbox_limit(self, tmp_path):
        junit = tmp_path / "junit.xml"
        junit.write_text(
            '<testsuites><testsuite tests="1" failures="1">'
            '<testcase classname="t" name="test_conn">'
            '<failure>OSError: [Errno 111] Connection refused</failure>'
            '</testcase></testsuite></testsuites>',
            encoding="utf-8",
        )
        assert rv._from_junit(junit, 1, "fail")["outcome"] == "fail"

    def test_bwrap_mounts_tmpfs_before_scratch_and_seatbelt_escapes_paths(self, tmp_path, monkeypatch):
        monkeypatch.setattr(rv.sys, "platform", "linux")
        monkeypatch.setattr(rv.shutil, "which", lambda name: "/usr/bin/bwrap" if name == "bwrap" else None)
        wrapper = rv._sandbox_wrapper(tmp_path, tmp_path / "probe.py")
        assert wrapper is not None
        assert wrapper.index("--tmpfs") < wrapper.index("--bind")
        assert rv._escape_seatbelt_path('/tmp/a"b\\c') == '/tmp/a\\"b\\\\c'
        assert rv._escape_seatbelt_path("/tmp/bad\nline") is None
        assert rv._escape_seatbelt_path("/tmp/bad\x00nul") is None
        real_exists = Path.exists
        monkeypatch.setattr(rv.sys, "platform", "darwin")
        monkeypatch.setattr(Path, "exists", lambda self: True if str(self) == "/usr/bin/sandbox-exec" else real_exists(self))
        darwin_wrapper = rv._sandbox_wrapper(tmp_path, tmp_path / "probe.py")
        assert darwin_wrapper == ["/usr/bin/sandbox-exec", "-f", str(tmp_path / "sandbox.sb")]
        assert (tmp_path / "sandbox.sb").is_file()
        mock_ok = [sys.executable, "-c", "print('write-outside-blocked:PermissionError network-blocked:OSError write-inside')"]
        assert rv._preflight(mock_ok, tmp_path, str(tmp_path), 30) is None
        monkeypatch.setattr(rv, "_escape_seatbelt_path", lambda _raw: None)
        assert rv._sandbox_wrapper(tmp_path, tmp_path / "probe.py") is None

    def test_a_hanging_test_is_an_error_not_a_pass(self):
        hanging = "import time\n\n\ndef test_hangs():\n    time.sleep(30)\n"
        out = _run({"a.py": "x = 1\n", "test_a.py": hanging}, timeout=3)
        assert out["outcome"] == "error" and "timeout" in out["reason"]

    def test_the_interpreter_sees_no_operator_environment_or_plugins(self):
        probe = ("import os, sys\n\n\ndef test_no_operator_env_or_plugins():\n"
                 "    assert os.environ.get('FL4WRITE_VERIFY_PROBE') != 'leaked'\n"
                 "    assert os.environ.get('PYTHONPATH') is None\n"
                 "    assert 'xdist' not in sys.modules\n")
        os.environ["FL4WRITE_VERIFY_PROBE"] = "leaked"
        try:
            out = _run({"test_probe.py": probe})
        finally:
            os.environ.pop("FL4WRITE_VERIFY_PROBE", None)
        assert out["outcome"] == "pass", out


class TestAccounting:
    def test_metrics_keep_every_unknown_out_of_the_denominator(self):
        recs = [{"flag": "ok", "verify": {"outcome": "fail"}}, {"flag": "ok", "verify": {"outcome": "pass"}},
                {"flag": "ok", "verify": None}, {"flag": "ok", "verify": {"outcome": "error"}},
                {"flag": "ok", "verify": {"outcome": "skipped"}}, {"flag": "error", "verify": None}]
        assert rv.verify_metrics(recs) == {"cases_with_tests": 2, "cases_without_tests": 1, "skipped_untrusted": 1,
                                           "caught": 1, "errors": 1, "error_records": 1}
