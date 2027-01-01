"""The shipped-tests oracle: the tests a case ships, executed — only for
content that comes from under the operator's trusted root, written into the
scratch only through safe paths, judged by junit evidence, never by an exit
code. A failure on a defect case is a catch; on a clean case a false positive;
no test, no claim; untrusted or unplaceable, no execution; a forged or
sandbox-caused outcome is an error, never a pass and never a catch."""
from __future__ import annotations

import os
from pathlib import Path

from fl4write import reliability_verify as rv

TRUSTED = Path(__file__).resolve().parent.parent  # this repository is the operator's own tree
MEDIAN = "def median(values):\n    n = len(values)\n    if n % 2 == 1:\n        return values[n // 2]\n    return (values[n // 2 - 1] + values[n // 2]) / 2\n"
FAILING = "from proof_target import median\n\n\ndef test_odd_unsorted():\n    assert median([5.0, 1.0, 3.0]) == 3.0\n"
PASSING = "from proof_target import median\n\n\ndef test_odd_sorted():\n    assert median([1.0, 3.0, 5.0]) == 3.0\n"


def _run(files: dict[str, str], trusted: Path | None = TRUSTED, provenance: Path | None = TRUSTED, timeout: int = 60) -> dict | None:
    return rv.run_shipped_tests(files, timeout, trusted_root=trusted, provenance=provenance)


class TestTrustDecision:
    def test_a_failing_shipped_test_is_a_catch_and_a_passing_one_is_no_claim(self):
        assert _run({"proof_target.py": MEDIAN, "test_proof_target.py": FAILING})["outcome"] == "fail"
        assert _run({"proof_target.py": MEDIAN, "test_proof_target.py": PASSING})["outcome"] == "pass"

    def test_no_test_no_claim(self):
        assert _run({"a.py": "x = 1\n"}) is None
        assert rv.shipped_test_paths({"a.py": "", "tests/test_x.py": "", "x_test.py": ""}) == ["tests/test_x.py", "x_test.py"]

    def test_the_decision_is_about_where_the_content_came_from(self):
        assert _run({"a.py": "x = 1\n", "test_a.py": PASSING}, trusted=None)["outcome"] == "skipped"
        out = _run({"a.py": "x = 1\n", "test_a.py": PASSING}, provenance=Path("/Users/somewhere/else/corpus/case-1"))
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
        assert not Path("/Users/simongonzalezdecruz/fl4write-verify-escape.py").exists()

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
