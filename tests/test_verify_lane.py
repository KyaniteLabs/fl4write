"""The shipped-tests oracle: the tests a case ships, executed — only for
sources under the operator's trusted root. A failure on a defect case is a
catch; on a clean case a false positive; no test, no claim; untrusted, no
execution."""
from __future__ import annotations

import os
from pathlib import Path

from fl4write import reliability_verify as rv

TRUSTED = Path(__file__).resolve().parent.parent  # this repository is the operator's own tree


def _case(test_body: str) -> dict[str, str]:
    return {"proof_target.py": "def median(values):\n    n = len(values)\n    if n % 2 == 1:\n        return values[n // 2]\n    return (values[n // 2 - 1] + values[n // 2]) / 2\n",
            "test_proof_target.py": test_body}


FAILING = "from proof_target import median\n\n\ndef test_odd_unsorted():\n    assert median([5.0, 1.0, 3.0]) == 3.0\n"
PASSING = "from proof_target import median\n\n\ndef test_odd_sorted():\n    assert median([1.0, 3.0, 5.0]) == 3.0\n"


class TestShippedTests:
    def test_a_failing_shipped_test_is_a_catch(self):
        assert rv.run_shipped_tests(_case(FAILING), trusted_root=TRUSTED)["outcome"] == "fail"

    def test_a_passing_shipped_test_makes_no_claim_of_defect(self):
        assert rv.run_shipped_tests(_case(PASSING), trusted_root=TRUSTED)["outcome"] == "pass"

    def test_no_test_no_claim(self):
        assert rv.run_shipped_tests({"a.py": "x = 1\n"}, trusted_root=TRUSTED) is None
        assert rv.shipped_test_paths({"a.py": "", "tests/test_x.py": "", "x_test.py": ""}) == ["tests/test_x.py", "x_test.py"]

    def test_without_a_trusted_root_nothing_is_executed_and_nothing_passes(self, tmp_path):
        out = rv.run_shipped_tests(_case(FAILING))
        assert out["outcome"] == "skipped" and "trusted" in out["reason"]
        # a file that escapes the declared root (symlink or ..) is untrusted too
        (tmp_path / "link.py").symlink_to(TRUSTED / "fl4write" / "__init__.py")
        files = {**_case(FAILING), "proof_target.py": "x = 1\n"}
        out2 = rv.run_shipped_tests({**files, "test_proof_target.py": FAILING, "../escape.py": "x = 1\n"}, trusted_root=tmp_path)
        assert out2["outcome"] == "skipped"
        assert not (tmp_path.parent / "escape.py").exists()

    def test_the_interpreter_sees_no_operator_environment_or_site(self):
        # the operator's environment is not the test's environment: the subprocess
        # gets a minimal env and -I ignores PYTHON* variables even if one leaks in
        env_test = ("import os, sys\n\n\ndef test_no_operator_env_or_python_vars():\n"
                    "    assert os.environ.get('FL4WRITE_VERIFY_PROBE') != 'leaked'\n"
                    "    assert os.environ.get('PYTHONPATH') is None\n"
                    "    assert sys.flags.ignore_environment == 1\n")
        os.environ["FL4WRITE_VERIFY_PROBE"] = "leaked"
        try:
            out = rv.run_shipped_tests({"test_probe.py": env_test}, trusted_root=TRUSTED)
        finally:
            os.environ.pop("FL4WRITE_VERIFY_PROBE", None)
        assert out["outcome"] == "pass"

    def test_a_hanging_test_is_an_error_not_a_pass(self):
        hanging = "import time\n\n\ndef test_hangs():\n    time.sleep(30)\n"
        out = rv.run_shipped_tests({"a.py": "x = 1\n", "test_a.py": hanging}, timeout=3, trusted_root=TRUSTED)
        assert out["outcome"] == "error" and "timeout" in out["reason"]

    def test_metrics_count_only_cases_that_ship_tests_and_were_executed(self):
        recs = [{"flag": "ok", "verify": {"outcome": "fail"}}, {"flag": "ok", "verify": {"outcome": "pass"}},
                {"flag": "ok", "verify": None}, {"flag": "ok", "verify": {"outcome": "error"}},
                {"flag": "ok", "verify": {"outcome": "skipped"}}]
        m = rv.verify_metrics(recs)
        assert m == {"cases_with_tests": 2, "cases_without_tests": 1, "skipped_untrusted": 1, "caught": 1, "errors": 1}
