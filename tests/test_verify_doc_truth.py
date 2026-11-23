"""Regression tests for tools/verify-doc-truth.py single-pass CI doc-truth verifier."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
_SPEC = importlib.util.spec_from_file_location("verify_doc_truth", ROOT / "tools" / "verify-doc-truth.py")
assert _SPEC and _SPEC.loader
vdt = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(vdt)


def _seed(tmp_path: Path, junit_xml: str, readme_body: str, cli_body: str | None = None):
    junit = tmp_path / "junit.xml"
    readme = tmp_path / "README.md"
    cli = tmp_path / "cli.py"
    junit.write_text(junit_xml, encoding="utf-8")
    readme.write_text(readme_body, encoding="utf-8")
    cli.write_text(cli_body if cli_body is not None else f'msg = "{vdt.GH_WRAP_LAW}"\n', encoding="utf-8")
    return junit, readme, cli


def test_verify_accepts_single_testsuite_matching_readme(tmp_path: Path):
    junit, readme, cli = _seed(
        tmp_path,
        '<testsuite name="pytest" tests="104" skipped="4" failures="0" errors="0"/>',
        "The merged suite is **100 passing + 4 skipped**.\n",
    )
    msg = vdt.verify(junit, readme, cli)
    assert "100 passing + 4 skipped" in msg


def test_verify_sums_multiple_testsuites_wrapper(tmp_path: Path):
    junit, readme, cli = _seed(
        tmp_path,
        (
            "<testsuites>"
            '<testsuite name="a" tests="60" skipped="1" failures="0" errors="0"/>'
            '<testsuite name="b" tests="44" skipped="3" failures="0" errors="0"/>'
            "</testsuites>"
        ),
        "Status: 100 passing + 4 skipped\n",
    )
    assert vdt.main(["--junit", str(junit), "--readme", str(readme), "--cli", str(cli)]) == 0


def test_verify_rejects_readme_count_mismatch(tmp_path: Path):
    junit, readme, cli = _seed(
        tmp_path,
        '<testsuite name="pytest" tests="104" skipped="4" failures="0" errors="0"/>',
        "The merged suite is **99 passing + 4 skipped**.\n",
    )
    with pytest.raises(ValueError, match="100 passing \\+ 4 skipped"):
        vdt.verify(junit, readme, cli)


def test_verify_rejects_failures_and_errors(tmp_path: Path):
    junit_f, readme, cli = _seed(
        tmp_path,
        '<testsuite name="pytest" tests="104" skipped="4" failures="1" errors="0"/>',
        "99 passing + 4 skipped\n",
    )
    with pytest.raises(ValueError, match="not green"):
        vdt.verify(junit_f, readme, cli)

    junit_e = tmp_path / "junit_err.xml"
    junit_e.write_text('<testsuite name="pytest" tests="104" skipped="4" failures="0" errors="1"/>')
    with pytest.raises(ValueError, match="not green"):
        vdt.verify(junit_e, readme, cli)


def test_verify_rejects_zero_passing_tests(tmp_path: Path):
    junit, readme, cli = _seed(
        tmp_path,
        '<testsuite name="pytest" tests="4" skipped="4" failures="0" errors="0"/>',
        "0 passing + 4 skipped\n",
    )
    with pytest.raises(ValueError, match="zero passing tests"):
        vdt.verify(junit, readme, cli)


def test_verify_rejects_missing_cli_gh_wrap_law(tmp_path: Path):
    junit, readme, cli = _seed(
        tmp_path,
        '<testsuite name="pytest" tests="10" skipped="0" failures="0" errors="0"/>',
        "10 passing + 0 skipped\n",
        cli_body="print('no wrap')\n",
    )
    with pytest.raises(ValueError, match="gh-wrap law missing"):
        vdt.verify(junit, readme, cli)


def test_verify_rejects_malformed_junit(tmp_path: Path):
    junit, readme, cli = _seed(
        tmp_path,
        "<not-valid-xml",
        "10 passing + 0 skipped\n",
    )
    assert vdt.main(["--junit", str(junit), "--readme", str(readme), "--cli", str(cli)]) == 1
