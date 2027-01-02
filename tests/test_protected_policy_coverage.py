"""The protected-merge policy must keep covering the code it exists to protect.

Structure refactors split protected modules into siblings; a policy that names
exact files silently drops the moved guards out of protection (found in the
2026-11-23 structure pass: exhaustive_fix_patch.py). These pins locate each
security-critical function by DEFINITION (AST), wherever it lives now, and
require the documented policy to cover that file; they also require every CI
script the workflows execute to be covered, and the mergepolicy docstring to
match the documented policy exactly."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path

import pytest
import yaml

from fl4write import config, mergepolicy

ROOT = Path(__file__).resolve().parent.parent

# Functions whose weakening must never auto-merge. Located by definition.
CRITICAL = {
    "merge_own_pr": "own-PR merge gate",
    "merge_precheck": "merge rails",
    "decide": "protected-path classifier",
    "load_protected_paths": "policy loader (fail closed)",
    "verify_diff_tests": "deterministic test verifier",
    "_sandbox_env_for": "verifier sandbox env",
    "_drop_askpass": "token helper removal before untrusted code",
    "attempt_fix": "fix lane patch application",
    "check_and_merge_own_prs": "own-PR merge client",
    "attempt_fix_with_regression_pin": "exhaustive fix client",
    "_validate_patch": "exhaustive patch validation",
    "_safe_path": "exhaustive patch path guard",
    "_checked_tree_path": "exhaustive tree path guard",
    "checks_green": "exhaustive required-checks gate",
    "_recover_merge": "exhaustive merge recovery",
    "filter_findings": "gatekeeper filter",
    "credential_endpoint_trusted": "credential egress trust",
    "list_tree_files": "forge tree listing (fail-closed completeness)",
    "redirect_request": "redirect refusal for token-bearing requests",
    "urlopen": "shared redirect-refusing transport",
    "guard_git_push": "outbound git push guard",
    "hardened_git_env": "hardened git environment",
    "push_remote_target": "push target resolution for the guard",
    "parse_junit": "shared fail-closed JUnit parser",
    "protected_path": "failure loop protected-path guard",
    "run_isolated": "Docker sandbox runner",
    "run_cycle": "engine cycle orchestrator",
}


def _documented_patterns() -> list[str]:
    text = (ROOT / "docs" / "PROTECTED-MERGE-POLICY.md").read_text(encoding="utf-8")
    block = re.search(r"## Document shape\s+```json\n(.*?)```", text, re.S)
    assert block, "policy document shape block missing"
    pats = json.loads(block.group(1))["protected_paths"]
    assert pats and all(isinstance(p, str) for p in pats)
    return pats


def _covered(path: str, patterns: list[str]) -> bool:
    return any(mergepolicy._matches(path, p) for p in patterns)


def _definitions() -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for f in sorted((ROOT / "fl4write").glob("*.py")):
        tree = ast.parse(f.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in CRITICAL:
                found.setdefault(node.name, []).append(f"fl4write/{f.name}")
    return found


@pytest.mark.parametrize("name", sorted(CRITICAL))
def test_every_critical_function_lives_in_a_protected_file(name):
    defs = _definitions().get(name)
    assert defs, f"critical function {name} ({CRITICAL[name]}) not found — update CRITICAL"
    pats = _documented_patterns()
    for path in defs:
        assert _covered(path, pats), (
            f"{name} ({CRITICAL[name]}) is defined in {path}, which the protected-merge "
            f"policy does not cover; extend docs/PROTECTED-MERGE-POLICY.md + the deployed policy")


def _repo_workflows() -> list[tuple[str, dict]]:
    paths = sorted((ROOT / ".forgejo" / "workflows").glob("*.yml")) + \
        sorted((ROOT / ".github" / "workflows").glob("*.yml"))
    return [(path.name, yaml.safe_load(path.read_text(encoding="utf-8"))) for path in paths]


def _workflow_run_text(workflows: list[tuple[str, dict]]) -> str:
    """``run:`` text of every step in ``workflows`` (``(file name, parsed
    YAML)`` pairs). A job that only calls a reusable workflow (``uses:``) has
    no steps of its own and contributes nothing."""
    run_text = ""
    for _name, data in workflows:
        for job in data["jobs"].values():
            run_text += "\n".join(str(s.get("run", "")) for s in job.get("steps") or ())
    return run_text


_SCRIPT_RE = re.compile(r"(?:\./)?(tools/[\w./-]+)")


def test_ci_scripts_the_workflows_run_are_protected():
    pats = _documented_patterns()
    scripts = set(_SCRIPT_RE.findall(_workflow_run_text(_repo_workflows())))
    assert scripts, "no tools/ scripts found in workflows"
    for script in sorted(scripts):
        assert _covered(script, pats), f"workflow-executed {script} is not protected"
    for extra in ("tools/structure-baseline.json", "constraints/dev.txt"):
        assert _covered(extra, pats), extra


def test_reusable_workflow_job_without_steps_contributes_no_scripts():
    """A caller of an org-wide reusable gate adds a job that is only
    ``uses:``. The coverage walk must skip it and keep reading the steps of
    the jobs that have them."""
    calls_gate = {"jobs": {"claims": {"uses": "owner/repo/.forgejo/workflows/gate.yml@0123456789abcdef",
                                      "with": {"offline": True}}}}
    assert _workflow_run_text([("inline.yml", calls_gate)]) == ""
    beside = {"jobs": {**calls_gate["jobs"], "test": {"steps": [{"run": "./tools/ci-fast.sh"}]}}}
    assert set(_SCRIPT_RE.findall(_workflow_run_text([("inline.yml", beside)]))) == {"tools/ci-fast.sh"}


def test_guide_landing_section_names_the_configured_principals_in_their_roles():
    """The guide once said the second key merges a protected change. The
    ``gate:`` section of the repository config names two different principals,
    the approver (second key) and the merger, and the guide must describe each
    in its own role. The section records the names; this pin reads them and
    confers nothing."""
    gate = config.GatePolicy.model_validate(
        yaml.safe_load((ROOT / ".fl4write.yaml").read_text(encoding="utf-8"))["gate"])
    assert gate.approver != gate.merger
    text = (ROOT / "docs" / "PROTECTED-MERGE-POLICY.md").read_text(encoding="utf-8")
    landing = text[text.index("## Landing a protected change"):]
    assert f"merges it as `{gate.approver}`" not in landing
    assert f"second key (`{gate.approver}`) approves" in landing
    assert f"the merger (`{gate.merger}`) performs the protected merge" in landing


def test_module_patterns_are_prefix_globs():
    for p in _documented_patterns():
        if p.startswith("fl4write/") and p.endswith(".py"):
            assert p.endswith("*.py"), f"{p}: protected modules must use a prefix glob (split-safe)"


def test_mergepolicy_docstring_matches_documented_policy():
    doc = mergepolicy.__doc__ or ""
    block = doc[doc.index('{"protected_paths": ['):doc.index("]}") + 2]
    in_doc = re.findall(r'"([^"]+)"', block)[1:]  # drop the "protected_paths" key
    assert in_doc == _documented_patterns()
