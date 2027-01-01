"""The shipped-tests oracle: the tests a case ships, executed. A failure on a
defect case is a catch; on a clean case a false positive; no test, no claim."""
from __future__ import annotations

from fl4write import reliability_verify as rv


def _case(test_body: str) -> dict[str, str]:
    return {"proof_target.py": "def median(values):\n    n = len(values)\n    if n % 2 == 1:\n        return values[n // 2]\n    return (values[n // 2 - 1] + values[n // 2]) / 2\n",
            "test_proof_target.py": test_body}


FAILING = "from proof_target import median\n\n\ndef test_odd_unsorted():\n    assert median([5.0, 1.0, 3.0]) == 3.0\n"
PASSING = "from proof_target import median\n\n\ndef test_odd_sorted():\n    assert median([1.0, 3.0, 5.0]) == 3.0\n"


class TestShippedTests:
    def test_a_failing_shipped_test_is_a_catch(self):
        assert rv.run_shipped_tests(_case(FAILING))["outcome"] == "fail"

    def test_a_passing_shipped_test_makes_no_claim_of_defect(self):
        assert rv.run_shipped_tests(_case(PASSING))["outcome"] == "pass"

    def test_no_test_no_claim(self):
        assert rv.run_shipped_tests({"a.py": "x = 1\n"}) is None
        assert rv.shipped_test_paths({"a.py": "", "tests/test_x.py": "", "x_test.py": ""}) == ["tests/test_x.py", "x_test.py"]

    def test_a_hanging_test_is_an_error_not_a_pass(self):
        hanging = "import time\n\n\ndef test_hangs():\n    time.sleep(30)\n"
        out = rv.run_shipped_tests({"a.py": "x = 1\n", "test_a.py": hanging}, timeout=3)
        assert out["outcome"] == "error" and "timeout" in out["reason"]

    def test_metrics_count_only_cases_that_ship_tests(self):
        recs = [{"flag": "ok", "verify": {"outcome": "fail"}}, {"flag": "ok", "verify": {"outcome": "pass"}},
                {"flag": "ok", "verify": None}, {"flag": "ok", "verify": {"outcome": "error"}}]
        m = rv.verify_metrics(recs)
        assert m == {"cases_with_tests": 2, "cases_without_tests": 1, "caught": 1, "errors": 1}
