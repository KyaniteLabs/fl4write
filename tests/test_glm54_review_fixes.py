"""Regression tests for all GLM-5.4 review findings (M1-M6, m1-m5) and comorbidity guards."""

from __future__ import annotations

import argparse
import ast
import importlib.util
import io
import re
import sys
import tomllib
import urllib.error
import urllib.request
from pathlib import Path

import pytest
import yaml

from fl4write import (
    comorbidity,
    config,
    config_trust,
    exhaustive,
    exhaustive_cli,
    http_client,
    junit_parse,
    renderer,
    static_checks,
)
from fl4write.models import Finding, PullRequest

ROOT = Path(__file__).resolve().parent.parent


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


cov_r = _load("ci_coverage_ratchet_g", "tools/ci-coverage-ratchet.py")
diff_m = _load("ci_diff_mutmut_g", "tools/ci-diff-mutmut.py")


def _cfg() -> config.RepoConfig:
    return config.RepoConfig.model_validate({
        "repo": "KyaniteLabs/fl4write",
        "forges": {
            "forgejo": {
                "role": "primary",
                "api_base": "https://git.kyanitelabs.tech/api/v1",
                "token_env": "CODESITTER_FORGEJO_TOKEN",
            }
        },
        "model": {"endpoint": "http://127.0.0.1:8908/v1/chat/completions", "model": "m", "key_env": ""},
        "review": {"security": "s"},
        "static_checks": True,
    })


_HEREDOC_RE = re.compile(r"python3\s+-\s*<<['\"]?PY['\"]?\n(.*?)\n[ \t]*PY(?:\n|$)", re.S)


def _repo_workflows() -> list[tuple[str, dict]]:
    paths = sorted((ROOT / ".forgejo/workflows").glob("*.yml")) + sorted((ROOT / ".github/workflows").glob("*.yml"))
    return [(path.name, yaml.safe_load(path.read_text(encoding="utf-8"))) for path in paths]


def _count_workflow_heredocs(workflows: list[tuple[str, dict]]) -> int:
    """Parse every ``python3 - <<PY`` heredoc in the steps of ``workflows``
    (``(file name, parsed YAML)`` pairs) and return how many were parsed. A
    job that only calls a reusable workflow (``uses:``) has no steps of its
    own, so there is nothing of its own to read."""
    checked = 0
    for wf_name, data in workflows:
        for job in data["jobs"].values():
            for step in job.get("steps") or ():
                run_text = str(step.get("run") or "")
                for match in _HEREDOC_RE.finditer(run_text):
                    ast.parse(match.group(1), filename=f"{wf_name}:{step.get('name')}")
                    checked += 1
    return checked


def test_m1_all_workflow_and_shell_python_heredocs_parse_cleanly() -> None:
    checked = _count_workflow_heredocs(_repo_workflows())
    for sh_path in sorted((ROOT / "tools").glob("*.sh")):
        for match in _HEREDOC_RE.finditer(sh_path.read_text(encoding="utf-8")):
            ast.parse(match.group(1), filename=sh_path.name)
            checked += 1
    assert checked >= 2


def test_m1_reusable_workflow_job_without_steps_is_skipped_not_a_crash() -> None:
    """A caller of an org-wide reusable gate adds a job that is only
    ``uses:``. The lint must read the steps of the jobs that have them and
    still refuse a broken heredoc there."""
    calls_gate = {"jobs": {"claims": {"uses": "owner/repo/.forgejo/workflows/gate.yml@0123456789abcdef",
                                      "with": {"offline": True}}}}
    assert _count_workflow_heredocs([("inline.yml", calls_gate)]) == 0
    beside = {"jobs": {**calls_gate["jobs"], "test": {"steps": [
        {"name": "fine", "run": "python3 - <<'PY'\n1 + 1\nPY\n"},
        {"name": "broken", "run": "python3 - <<'PY'\ndef (:\nPY\n"}]}}}
    with pytest.raises(SyntaxError):
        _count_workflow_heredocs([("inline.yml", beside)])
    fine_only = {"jobs": {**calls_gate["jobs"], "test": {"steps": [beside["jobs"]["test"]["steps"][0]]}}}
    assert _count_workflow_heredocs([("inline.yml", fine_only)]) == 1


def test_m2_coverage_ratchet_fails_closed_on_missing_diff_base(tmp_path: Path) -> None:
    measured = tmp_path / "cov.json"
    baseline = tmp_path / "base.json"
    cov = {
        "totals": {"percent_covered": 90.0},
        "files": {m: {"summary": {"percent_covered": 90.0}, "executed_lines": [1], "missing_lines": []} for m in cov_r.PROTECTED_SECURITY_MODULES},
    }
    measured.write_text(__import__("json").dumps(cov), encoding="utf-8")
    baseline.write_text('{"overall_pct": 90.0, "security_min_pct": 90.0}\n', encoding="utf-8")
    assert cov_r.main(["--measured", str(measured), "--baseline", str(baseline), "--diff-base", "refs/heads/does-not-exist-xyz"]) == 1


def test_m3_diff_mutmut_uses_pyproject_only_mutate_single_source() -> None:
    proj = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    only_mutate = proj["tool"]["mutmut"]["only_mutate"]
    assert diff_m.load_only_mutate_patterns(ROOT / "pyproject.toml") == tuple(only_mutate)
    for mod in ("fl4write/http_client.py", "fl4write/config_trust.py", "fl4write/analyzer_gates.py", "fl4write/static_checks.py", "fl4write/static_checks_ast.py"):
        assert diff_m.changed_security_files([mod], pyproject_path=ROOT / "pyproject.toml") == [mod]
    for test_rel in proj["tool"]["mutmut"]["pytest_add_cli_args_test_selection"]:
        assert (ROOT / test_rel).is_file(), f"missing mutmut test file: {test_rel}"


def test_m4_scan_diff_fallback_preserves_midfile_and_indented_hunk_lines() -> None:
    diff = (
        "diff --git a/fl4write/sample.py b/fl4write/sample.py\n"
        "--- a/fl4write/sample.py\n"
        "+++ b/fl4write/sample.py\n"
        "@@ -40,4 +40,3 @@ def run(url, ref):\n"
        "     x = 0\n"
        "-    old_line = 1\n"
        "+    data = urllib.request.urlopen(url, timeout=5).read()\n"
        "     return data\n"
    )
    hits = comorbidity.scan_diff(diff, _cfg(), file_loader=None)
    assert any(h.line == 41 and "[MP2]" in h.message for h in hits), hits


def test_m5_mp2_rejects_stdlib_http_redirect_handler() -> None:
    bad = (
        "import urllib.request\n"
        "opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPRedirectHandler())\n"
    )
    good = (
        "import urllib.request\n"
        "class NoRedirectHandler(urllib.request.HTTPRedirectHandler): pass\n"
        "opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirectHandler())\n"
    )
    assert [f.pattern_id for f in static_checks.scan_text(bad, "x.py")] == ["MP2"]
    assert static_checks.scan_text(good, "x.py") == []


@pytest.mark.parametrize("snippet,expected", [
    ("try:\n    x()\nexcept:\n    pass\n", "MP1"),
    ("try:\n    x()\nexcept BaseException:\n    log.debug('e')\n", "MP1"),
    ("try:\n    x()\nexcept (Exception, ValueError):\n    log.debug('e')\n", "MP1"),
    ("from urllib.request import urlopen as u\nu('https://e.invalid')\n", "MP2"),
    ("from xml.etree import ElementTree as ET\nET.iterparse(p)\n", "MP3"),
    ("from xml.etree.ElementTree import fromstring\nfromstring(d)\n", "MP3"),
    ("from subprocess import run\nrun('ls', shell=1)\n", "MP4"),
    ("import os\nos.system('id')\n", "MP4"),
    ("from os import popen\npopen('id')\n", "MP4"),
    ("import yaml\nyaml.unsafe_load(s)\n", "MP6"),
    ("from yaml import full_load\nfull_load(s)\n", "MP6"),
    ("from yaml import load\nload(s)\n", "MP6"),
])
def test_m6_static_checks_catch_aliases_and_adjacent_spellings(snippet: str, expected: str) -> None:
    pids = [f.pattern_id for f in static_checks.scan_text(snippet, "mod.py")]
    assert expected in pids, (snippet, pids)


def test_m1_minor_mp9_scans_dotenv_conf_xml_and_extensionless(tmp_path: Path) -> None:
    synth_ip = "100.64." + "7.8"
    for name in (".env", ".env.example", "app.conf", "cfg.xml", "HOSTFILE"):
        (tmp_path / name).write_text(f"HOST={synth_ip}\n", encoding="utf-8")
    (tmp_path / "img.png").write_bytes(b"\x89PNG\r\n\x1a\n" + f"{synth_ip}".encode())
    found = {f.path for f in static_checks.scan_repo(tmp_path, patterns={"MP9"})}
    assert found == {".env", ".env.example", "app.conf", "cfg.xml", "HOSTFILE"}


def test_m2_minor_bounded_read_enforces_deadline_midstream(monkeypatch: pytest.MonkeyPatch) -> None:
    ticks = iter([0.0, 0.2, 0.4, 1.5])
    monkeypatch.setattr(http_client.time, "monotonic", lambda: next(ticks))

    class _SlowResp:
        def read(self, _n: int = -1) -> bytes:
            return b"x" * 10

    with pytest.raises(TimeoutError):
        http_client.bounded_read(_SlowResp(), limit=100, timeout=1.0)


def test_m2_minor_bounded_read_attached_timeout_and_chunked_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    ticks = iter([0.0, 0.2, 0.4, 1.5])
    monkeypatch.setattr(http_client.time, "monotonic", lambda: next(ticks))

    class _AttachedSlowResp:
        _fl4write_read_timeout = 1.0

        def read(self, _n: int = -1) -> bytes:
            return b"y" * 8

    with pytest.raises(TimeoutError):
        http_client.bounded_read(_AttachedSlowResp(), limit=100)

    monkeypatch.setattr(http_client.time, "monotonic", lambda: 0.0)

    class _OversizeResp:
        def __init__(self) -> None:
            self.calls = 0

        def read(self, _n: int = -1) -> bytes:
            self.calls += 1
            return b"z" * 16 if self.calls <= 2 else b""

    with pytest.raises(http_client.ResponseTooLarge):
        http_client.bounded_read(_OversizeResp(), limit=20, timeout=5.0)

    class _ZeroArgStrResp:
        def read(self) -> str:
            return "hello"

    assert http_client.bounded_read(_ZeroArgStrResp(), limit=10, timeout=5.0) == b"hello"
    with pytest.raises(http_client.ResponseTooLarge):
        http_client.bounded_read(_ZeroArgStrResp(), limit=4, timeout=5.0)

    class _ChunkedStrResp:
        def __init__(self) -> None:
            self._parts = iter(["ab", "cd", ""])

        def read(self, _n: int = -1) -> str:
            return next(self._parts)

    assert http_client.bounded_read(_ChunkedStrResp(), limit=10, timeout=5.0) == b"abcd"

    post_ticks = iter([0.0, 0.2, 2.0])
    monkeypatch.setattr(http_client.time, "monotonic", lambda: next(post_ticks))
    with pytest.raises(TimeoutError):
        http_client.bounded_read(_ZeroArgStrResp(), limit=10, timeout=1.0)

    class _OpenResp:
        pass

    monkeypatch.setattr(http_client._NO_REDIRECT_OPENER, "open", lambda _req, timeout=30: _OpenResp())
    import urllib.request
    opened = http_client.urlopen(
        urllib.request.Request("https://example.invalid/x"),
        timeout=7.5,
        module_urlopen=urllib.request.urlopen,
    )
    assert getattr(opened, "_fl4write_read_timeout", None) == 7.5

    assert cov_r._git_diff("-not-a-ref") is None
    assert cov_r._git_diff("HEAD") == ""


def test_m3_diff_mutmut_run_selector_clears_mutants_before_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    mutants_dir = tmp_path / "mutants"
    mutants_dir.mkdir()
    stale = mutants_dir / "stale.txt"
    stale.write_text("old", encoding="utf-8")
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], check: bool = False) -> None:
        assert check is True
        if cmd[:2] == ["mutmut", "run"]:
            assert not stale.exists(), "mutants/ must be cleared before mutmut run"
            mutants_dir.mkdir(exist_ok=True)
        elif cmd[:2] == ["mutmut", "export-cicd-stats"]:
            (mutants_dir / "mutmut-cicd-stats.json").write_text(
                '{"killed": 99, "survived": 1, "timeout": 0}\n', encoding="utf-8",
            )
        calls.append(cmd)

    monkeypatch.setattr(diff_m.subprocess, "run", fake_run)
    res = diff_m._run_selector("fl4write.gatekeeper.*", 99.0, "fl4write/gatekeeper.py")
    assert res["passed"] is True and res["score"] == 99.0
    assert calls == [
        ["mutmut", "run", "fl4write.gatekeeper.*"],
        ["mutmut", "export-cicd-stats"],
    ]

    all_targets = diff_m.all_security_files(pyproject_path=ROOT / "pyproject.toml", fl4write_dir=ROOT / "fl4write")
    assert len(all_targets) == 9
    assert "fl4write/gatekeeper.py" in all_targets
    assert "fl4write/static_checks_ast.py" in all_targets
    assert diff_m._floor_for("fl4write/gatekeeper.py", {"fl4write/gatekeeper.py": 95.0}) == 99.0
    assert diff_m._floor_for("fl4write/http_client.py", {"fl4write/http_client.py": 62.6}) == 61.6
    with pytest.raises(KeyError, match="missing mutation baseline"):
        diff_m._floor_for("fl4write/http_client.py", {})
    missing_base = tmp_path / "missing-mut.json"
    assert diff_m.main(["--all", "--baseline", str(missing_base)]) == 1


def test_m3_minor_forge_endpoint_rejects_unlisted_loopback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("FL4WRITE_FORGEJO_API_BASE", raising=False)
    monkeypatch.delenv("FL4WRITE_TRUSTED_MODEL_ENDPOINTS", raising=False)
    assert config_trust.forge_endpoint_trusted("http://127.0.0.1:9999/api/v1") is False
    assert config_trust.forge_endpoint_trusted("http://127.0.0.1:9999/api/v1", trusted="http://127.0.0.1:9999") is True
    assert config_trust.credential_endpoint_trusted("http://127.0.0.1:9999/v1/chat/completions") is True


def test_m4_minor_allow_comment_requires_reason_and_counts_suppressions(tmp_path: Path) -> None:
    synth_ip = "100.64." + "5.6"
    (tmp_path / "bare.yaml").write_text(f"host: {synth_ip}  # fl4write: allow-MP9\n", encoding="utf-8")
    (tmp_path / "reasoned.yaml").write_text(f"host: {synth_ip}  # fl4write: allow-MP9 — synthetic fixture\n", encoding="utf-8")
    sc = comorbidity.run_comorbidity_audit(tmp_path)
    assert [f["path"] for f in sc["findings"]] == ["bare.yaml"]
    assert sc["suppressed"] == 1
    assert sc["suppressed_by_pattern"] == {"MP9": 1}


def test_mp9_catches_extended_home_username_and_history_credential_re_matches_pem() -> None:
    import importlib.util

    user_prefix = "si" + "mon"
    ext_path = "/" + "Users/" + user_prefix + "extended/foo.py"
    hits = [f for f in static_checks.scan_text(f"p = '{ext_path}'\n", "sample.py") if f.pattern_id == "MP9"]
    assert any("home-path" in f.message for f in hits)

    spec = importlib.util.spec_from_file_location("build_history_corpus_test", ROOT / "tools" / "build-history-corpus.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    for kind in ("", "RSA ", "OPENSSH "):
        header = "-----BEGIN " + kind + "PRIVATE KEY-----"
        assert mod.CREDENTIAL_RE.search(header), header


def test_m5_minor_ci_tools_constrained_and_sarif_always_uploaded() -> None:
    ci_tools = (ROOT / "constraints/ci-tools.txt").read_text(encoding="utf-8")
    for pkg in ("build==", "pip-audit==", "mutmut==", "uv=="):
        assert pkg in ci_tools
    fg = (ROOT / ".forgejo/workflows/ci.yml").read_text(encoding="utf-8")
    assert fg.count("-c constraints/ci-tools.txt") >= 3
    wf = yaml.safe_load(fg)
    sarif_steps = [
        s for job in wf["jobs"].values() for s in job["steps"] if "SARIF" in str(s.get("name"))
    ]
    assert len(sarif_steps) == 1
    assert sarif_steps[0].get("if") == "${{ always() }}"


def test_renderer_cap_review_size_truncates_findings_and_resolved(monkeypatch: pytest.MonkeyPatch) -> None:
    pr = PullRequest(forge="forgejo", number=7, repo="KyaniteLabs/fl4write", head_sha="a" * 40)
    cfg = _cfg()
    findings = [
        Finding(rule_id="security", severity="Major", path=f"mod{i}.py", line=i + 1, message="bad code " * 20)
        for i in range(30)
    ]
    resolved = [
        Finding(rule_id="security", severity="Minor", path=f"old{i}.py", line=i + 1, message="fixed")
        for i in range(55)
    ]
    monkeypatch.setattr(renderer, "MAX_COMMENT_CHARS", 2800)
    out = renderer.render_review(pr, findings, cfg, "h1", previous_findings=resolved)
    assert len(out) <= renderer.MAX_COMMENT_CHARS
    assert "additional finding(s) omitted" in out
    assert "5 additional resolved omitted" in out

    monkeypatch.setattr(renderer, "MAX_COMMENT_CHARS", 120)
    tiny = renderer._cap_review_size("HEAD\n", findings[:1], resolved[:2], "quiet", False, "\nFOOT\n")
    assert "Truncated to stay within comment size limit." in tiny


def test_exhaustive_cli_validation_and_trusted_worker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(argparse.ArgumentTypeError):
        exhaustive_cli._split_command("")
    with pytest.raises(argparse.ArgumentTypeError):
        exhaustive_cli._split_command("'unterminated")
    assert exhaustive_cli._split_command("pytest -q") == ["pytest", "-q"]

    monkeypatch.setattr(exhaustive, "_worker", lambda _p: 0)
    monkeypatch.setattr(sys, "argv", ["fl4write-exhaustive", "--trusted-worker", str(tmp_path / "req.json")])
    assert exhaustive_cli.main() == 0

    def _boom(_p: Path) -> int:
        raise RuntimeError("worker failed")

    monkeypatch.setattr(exhaustive, "_worker", _boom)
    assert exhaustive_cli.main() == 2

    base = ["fl4write-exhaustive", "--repo", str(tmp_path), "--state-dir", str(tmp_path / "s"), "--test-command", "pytest"]
    monkeypatch.setattr(sys, "argv", [*base, "--max-rounds", "0"])
    with pytest.raises(SystemExit) as exc_info:
        exhaustive_cli.main()
    assert exc_info.value.code == 2

    monkeypatch.setattr(sys, "argv", [*base, "--ledger-issue", "0"])
    with pytest.raises(SystemExit) as exc_info:
        exhaustive_cli.main()
    assert exc_info.value.code == 2

    monkeypatch.setattr(exhaustive, "run", lambda _args: 0)
    monkeypatch.setattr(sys, "argv", [*base, "--max-rounds", "1", "--ledger-issue", "5"])
    assert exhaustive_cli.main() == 0


def test_comorbidity_cli_formats_thresholds_and_truncation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    assert comorbidity.main([str(tmp_path / "missing")]) == 2

    (tmp_path / "bad.py").write_text("import os\nos.system('id')\n", encoding="utf-8")
    assert comorbidity.main([str(tmp_path), "--format", "text", "--fail-on", "major"]) == 1
    assert "comorbidity audit:" in capsys.readouterr().out

    assert comorbidity.main([str(tmp_path), "--format", "json", "--fail-on", "none"]) == 0
    assert '"total_findings"' in capsys.readouterr().out

    assert comorbidity.main([str(tmp_path), "--format", "sarif", "--fail-on", "any"]) == 1
    assert '"2.1.0"' in capsys.readouterr().out

    many = {
        "root": "/tmp",
        "rounds": 1,
        "total_findings": 55,
        "suppressed": 0,
        "by_severity": {"Critical": 0, "Major": 55, "Minor": 0},
        "by_pattern": {"MP4": 55},
        "findings": [
            {"severity": "Major", "pattern_id": "MP4", "path": f"f{i}.py", "line": i + 1, "message": "m"}
            for i in range(55)
        ],
    }
    text = comorbidity._format_text(many)
    assert "... (5 more)" in text
    assert comorbidity._fails_threshold(many, "none") is False
    assert comorbidity._fails_threshold(many, "critical") is False
    assert comorbidity._fails_threshold(many, "major") is True
    assert comorbidity._fails_threshold(many, "any") is True


def test_junit_parse_encodings_guards_and_contradictions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    xml_text = '<testsuite tests="1"><testcase classname="c" name="t"/></testsuite>'
    for raw in (
        xml_text.encode("utf-32"),
        xml_text.encode("utf-16"),
        xml_text.encode("utf-8-sig"),
        xml_text.encode("utf-32-le"),
        xml_text.encode("utf-32-be"),
        xml_text.encode("utf-16-le"),
        xml_text.encode("utf-16-be"),
    ):
        assert junit_parse.decode_xml_text(raw) == xml_text
    with pytest.raises(junit_parse.JUnitParseError):
        junit_parse.decode_xml_text(b"\xff\xfe\x00")

    with pytest.raises(junit_parse.JUnitParseError):
        junit_parse.read_safe_xml_root(tmp_path / "missing.xml")

    real_file = tmp_path / "real.xml"
    real_file.write_text(xml_text, encoding="utf-8")
    link = tmp_path / "link.xml"
    link.symlink_to(real_file)
    with pytest.raises(junit_parse.JUnitParseError):
        junit_parse.read_safe_xml_root(link)

    monkeypatch.setattr(junit_parse, "MAX_JUNIT_BYTES", 10)
    with pytest.raises(junit_parse.JUnitParseError):
        junit_parse.read_safe_xml_root(real_file)
    monkeypatch.setattr(junit_parse, "MAX_JUNIT_BYTES", 16 * 1024 * 1024)

    bad_xml = tmp_path / "bad.xml"
    bad_xml.write_text("<testsuite><broken></testsuite>", encoding="utf-8")
    with pytest.raises(junit_parse.JUnitParseError):
        junit_parse.read_safe_xml_root(bad_xml)

    disabled_xml = tmp_path / "disabled.xml"
    disabled_xml.write_text('<testsuite tests="1" disabled="1" ignored="2"><testcase classname="c" name="t"/></testsuite>', encoding="utf-8")
    _ids, green, _sha, counts = junit_parse.parse_junit(disabled_xml)
    assert green is False and counts["disabled"] == 1 and counts["ignored"] == 2

    weird_child = tmp_path / "weird.xml"
    weird_child.write_text('<testsuite tests="1"><testcase classname="c" name="t"><mystery/></testcase></testsuite>', encoding="utf-8")
    with pytest.raises(junit_parse.JUnitParseError):
        junit_parse.parse_junit(weird_child)

    dual = tmp_path / "dual.xml"
    dual.write_text('<testsuite tests="1"><testcase classname="c" name="t"><failure/><skipped/></testcase></testsuite>', encoding="utf-8")
    with pytest.raises(junit_parse.JUnitParseError):
        junit_parse.parse_junit(dual)


# ---------------------------------------------------------------------------
# diff-mutmut pins for junit_parse.py (floor 45.6%). Its score moved between
# 45.5% and 46.8% across five runs on identical code: the deterministic tests
# above are thin, and random hypothesis inputs supplied the rest by luck.
# These explicit documents pin those kills.
# ---------------------------------------------------------------------------


def _junit(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "report.xml"
    path.write_text(text, encoding="utf-8")
    return path


def test_junit_parse_single_namespace_document_is_green_with_ids(tmp_path: Path) -> None:
    ids, green, sha, counts = junit_parse.parse_junit(_junit(tmp_path,
        '<testsuite xmlns="https://junit.invalid/v1" tests="1" failures="0" errors="0" skipped="0">'
        '<testcase classname="pkg.TestThing" name="it_works" status="passed"/></testsuite>'))
    assert ids == {"pkg.TestThing::it_works"}
    assert green is True
    assert len(sha) == 64
    assert counts == {"tests": 1, "failures": 0, "errors": 0, "skipped": 0, "disabled": 0, "ignored": 0}


def test_junit_parse_outcome_children_count_failures_errors_and_skips(tmp_path: Path) -> None:
    ids, green, _sha, counts = junit_parse.parse_junit(_junit(tmp_path,
        '<testsuite tests="3" failures="1" errors="1" skipped="1">'
        '<testcase classname="c" name="a"><failure message="boom">stack</failure></testcase>'
        '<testcase classname="c" name="b"><error message=" kaboom">trace</error></testcase>'
        '<testcase classname="c" name="c"><skipped/></testcase>'
        "</testsuite>"))
    assert ids == {"c::a", "c::b", "c::c"}
    assert green is False
    assert (counts["tests"], counts["failures"], counts["errors"], counts["skipped"]) == (3, 1, 1, 1)


def test_junit_parse_tolerates_properties_and_output_children(tmp_path: Path) -> None:
    path = _junit(tmp_path,
        '<testsuite tests="1"><properties><property name="p" value="v"/></properties>'
        "<testcase classname=\"c\" name=\"t\"><properties/><system-out>log</system-out>"
        "<system-err>err</system-err></testcase><system-out>out</system-out><system-err>err</system-err>"
        "</testsuite>")
    assert junit_parse.parse_junit(path)[1] is True


def test_junit_parse_nested_suites_aggregate_and_share_the_id_set(tmp_path: Path) -> None:
    path = _junit(tmp_path,
        '<testsuites tests="2" failures="1"><testsuite tests="1"><testcase classname="c" name="a"/></testsuite>'
        '<testsuites tests="1" failures="1"><testsuite tests="1" failures="1"><testcase classname="c" name="b">'
        "<failure/></testcase></testsuite></testsuites></testsuites>")
    ids, green, _sha, counts = junit_parse.parse_junit(path)
    assert ids == {"c::a", "c::b"}
    assert green is False
    assert (counts["tests"], counts["failures"]) == (2, 1)


def test_junit_parse_status_attribute_fails_and_empty_suite_is_rejected(tmp_path: Path) -> None:
    failed = _junit(tmp_path, '<testsuite tests="1"><testcase classname="c" name="t" status=" Failed "/></testsuite>')
    ids, green, _sha, counts = junit_parse.parse_junit(failed)
    assert ids == {"c::t"} and green is False and counts["failures"] == 0

    with pytest.raises(junit_parse.JUnitParseError, match="JUnit has no test cases"):
        junit_parse.parse_junit(_junit(tmp_path, '<testsuite tests="0"/>'))


def test_config_trust_forge_invalid_and_assert_rejects_untrusted_loopback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("FL4WRITE_FORGEJO_API_BASE", raising=False)
    monkeypatch.delenv("FL4WRITE_TRUSTED_MODEL_ENDPOINTS", raising=False)
    assert config_trust.forge_endpoint_trusted("not-a-url") is False
    cfg = config.RepoConfig.model_validate({
        "repo": "KyaniteLabs/fl4write",
        "forges": {
            "local": {
                "role": "primary",
                "api_base": "http://127.0.0.1:9999/api/v1",
                "token_env": "LOCAL_FORGE_TOKEN",
            }
        },
        "model": {"endpoint": "http://127.0.0.1:8908/v1/chat/completions", "model": "m", "key_env": ""},
        "review": {"security": "s"},
    })
    with pytest.raises(ValueError, match="untrusted forge api_base"):
        config_trust.assert_credential_endpoints_trusted(cfg, source="test")


# ---------------------------------------------------------------------------
# diff-mutmut pins for http_client.py (floor 61.6%). The HTTP-400 body-snippet
# lane and the leaf helpers had no asserting test in the mutation selection,
# so the module measured 60.2% after its stamp. Every test here is offline.
# ---------------------------------------------------------------------------


class _RaisingOpener:
    """Opener stand-in: records the timeout it was given, then raises."""

    def __init__(self, exc: Exception) -> None:
        self.exc = exc
        self.timeouts: list[float | None] = []

    def open(self, _req, timeout=None):
        self.timeouts.append(timeout)
        raise self.exc


def test_http_client_urlopen_400_captures_bounded_decoded_snippet_and_closes(monkeypatch: pytest.MonkeyPatch) -> None:
    body = b'{"error":"bad request"}' + b"\xff\xfe" * 300
    fp = io.BytesIO(body)
    err = urllib.error.HTTPError("https://example.invalid/api", 400, "Bad Request", {"h": "v"}, fp)
    monkeypatch.setattr(http_client, "_NO_REDIRECT_OPENER", _RaisingOpener(err))

    with pytest.raises(urllib.error.HTTPError) as info:
        http_client.urlopen(urllib.request.Request("https://example.invalid/api"))
    assert info.value is err
    snippet = err._fl4write_body_snippet
    assert snippet == body[:512].decode("utf-8", errors="replace")
    assert len(snippet) == 512 and "\ufffd" in snippet
    assert fp.closed


def test_http_client_urlopen_400_snippet_is_empty_when_body_unreadable(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Unreadable:
        closed = False

        def read(self, _n: int) -> bytes:
            raise OSError("body already consumed")

        def close(self) -> None:
            self.closed = True

    fp = _Unreadable()
    err = urllib.error.HTTPError("https://example.invalid/api", 400, "Bad Request", {}, fp)
    monkeypatch.setattr(http_client, "_NO_REDIRECT_OPENER", _RaisingOpener(err))

    with pytest.raises(urllib.error.HTTPError):
        http_client.urlopen(urllib.request.Request("https://example.invalid/api"))
    assert err._fl4write_body_snippet == ""
    assert fp.closed


@pytest.mark.parametrize("status", [301, 404, 500])
def test_http_client_urlopen_non_400_reraises_closed_without_snippet(
    status: int, monkeypatch: pytest.MonkeyPatch,
) -> None:
    fp = io.BytesIO(b"no snippet for this status")
    err = urllib.error.HTTPError("https://example.invalid/api", status, "x", {}, fp)
    monkeypatch.setattr(http_client, "_NO_REDIRECT_OPENER", _RaisingOpener(err))

    with pytest.raises(urllib.error.HTTPError) as info:
        http_client.urlopen(urllib.request.Request("https://example.invalid/api"))
    assert info.value is err and err.code == status
    assert not hasattr(err, "_fl4write_body_snippet")
    assert fp.closed


def test_http_client_redirect_refusal_keeps_status_target_and_headers() -> None:
    url = "https://api.example.invalid/resource"
    fp = io.BytesIO(b"")
    headers = {"Location": "https://other.example/steal"}
    with pytest.raises(urllib.error.HTTPError) as info:
        http_client.NoRedirectHandler().redirect_request(urllib.request.Request(url), fp, 302, "Found", headers,
                                                         "https://other.example/steal")
    err = info.value
    assert (err.url, err.code, err.msg) == (url, 302, "redirect refused (302)")
    assert err.headers == headers
    assert err.fp is fp


def test_http_client_safe_opener_installs_explicit_handlers_and_no_proxies(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.setenv(name, "http://127.0.0.1:9")
    opener = http_client._build_safe_opener()
    # ProxyHandler({}) registers no protocol hook, so it never joins the list;
    # with environment proxies present a real proxy handler would appear.
    assert sorted(type(h).__name__ for h in opener.handlers) == [
        "HTTPDefaultErrorHandler", "HTTPErrorProcessor", "HTTPHandler", "HTTPSHandler", "NoRedirectHandler",
    ]
    assert sorted(opener.handle_open) == ["http", "https"]
    assert all(len(hooks) == 1 for hooks in opener.handle_open.values())


@pytest.mark.parametrize(("url", "scheme"), [
    ("ftp://example.invalid/x", "ftp"),
    ("file:///etc/passwd", "file"),
    ("//example.invalid/x", ""),
])
def test_http_client_urlopen_refuses_non_http_string_url_before_transport(
    url: str, scheme: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _unreachable(*_args, **_kwargs):
        raise AssertionError("transport must not be reached")

    monkeypatch.setattr(http_client._NO_REDIRECT_OPENER, "open", _unreachable)
    monkeypatch.setattr(urllib.request, "urlopen", _unreachable)
    with pytest.raises(ValueError, match=rf"refused non-HTTP\(S\) URL scheme: '{scheme}'"):
        http_client.urlopen(url)


def test_http_client_urlopen_default_timeout_and_module_seam_use_safe_opener(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[float | None] = []

    class _Resp:
        pass

    class _Recorder:
        def open(self, _req, timeout=None):
            seen.append(timeout)
            return _Resp()

    def _unreachable(*_args, **_kwargs):
        raise AssertionError("neither the stdlib opener nor the seam may be called directly")

    monkeypatch.setattr(http_client, "_NO_REDIRECT_OPENER", _Recorder())
    monkeypatch.setattr(urllib.request.OpenerDirector, "open", _unreachable)
    req = urllib.request.Request("https://example.invalid/a")

    opened = http_client.urlopen(req)
    assert seen == [30] and opened._fl4write_read_timeout == 30.0

    class _Seam:
        def __call__(self, *_args, **_kwargs):
            raise AssertionError("a matching module_urlopen must route through the safe opener")

    seam = _Seam()
    monkeypatch.setattr(urllib.request, "urlopen", seam)
    opened = http_client.urlopen(req, timeout=7.5, module_urlopen=seam)
    assert seen == [30, 7.5] and opened._fl4write_read_timeout == 7.5
