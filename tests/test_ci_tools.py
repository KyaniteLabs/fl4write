"""Regression tests for the CI tooling: failure-issue notifier, structure
ratchet, doc-truth stamping, pinned constraints, and workflow invariants
(no advisory-only steps, every unattended lane reports failures)."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


cfi = _load("ci_failure_issue", "tools/ci-failure-issue.py")
ratchet = _load("structure_ratchet", "tools/structure-ratchet.py")
vdt = _load("verify_doc_truth_ci", "tools/verify-doc-truth.py")


class FakeForge:
    """In-memory issues API shared by GitHub and Forgejo shapes."""

    def __init__(self, issues=None, created_number=7):
        self.issues = list(issues or [])
        self.calls: list[tuple[str, str, dict | None]] = []
        self.created_number = created_number

    def __call__(self, method, url, data=None):
        self.calls.append((method, url, data))
        if method == "GET":
            page = int(re.search(r"[?&]page=(\d+)", url).group(1))
            return self.issues[(page - 1) * 50: page * 50]
        if method == "POST" and url.endswith("/issues"):
            return {"number": self.created_number}
        return {}


API = "https://forge.example/api/v1"


class TestFailureIssueNotifier:
    def test_fail_opens_issue_when_none_open(self):
        f = FakeForge()
        out = cfi.report(f, API, "o/r", "fail", "CI red", "run X")
        assert out == "opened issue #7"
        assert ("POST", f"{API}/repos/o/r/issues", {"title": "CI red", "body": "run X"}) in f.calls

    def test_fail_comments_instead_of_duplicating(self):
        f = FakeForge(issues=[{"number": 3, "title": "CI red"}])
        assert cfi.report(f, API, "o/r", "fail", "CI red", "again") == "commented on open issue #3"
        assert not any(m == "POST" and u.endswith("/issues") for m, u, _ in f.calls)
        assert ("POST", f"{API}/repos/o/r/issues/3/comments", {"body": "again"}) in f.calls

    def test_pull_requests_and_bool_numbers_never_match(self):
        f = FakeForge(issues=[{"number": 3, "title": "CI red", "pull_request": {}},
                              {"number": True, "title": "CI red"}])
        assert cfi.report(f, API, "o/r", "fail", "CI red", "b") == "opened issue #7"

    def test_finds_issue_on_a_later_page(self):
        filler = [{"number": i, "title": f"other {i}"} for i in range(100, 150)]
        f = FakeForge(issues=filler + [{"number": 9, "title": "CI red"}])
        assert cfi.report(f, API, "o/r", "fail", "CI red", "b") == "commented on open issue #9"

    def test_resolve_closes_open_issue_and_is_noop_otherwise(self):
        f = FakeForge(issues=[{"number": 5, "title": "CI red"}])
        assert cfi.report(f, API + "/", "o/r", "resolve", "CI red", "green") == "resolved and closed issue #5"
        assert ("PATCH", f"{API}/repos/o/r/issues/5", {"state": "closed"}) in f.calls
        assert cfi.report(FakeForge(), API, "o/r", "resolve", "CI red", "g") == "no open issue to resolve"

    def test_selftest_opens_then_closes(self):
        f = FakeForge(created_number=11)
        assert "opened and closed issue #11" in cfi.report(f, API, "o/r", "selftest", "t", "b")
        assert ("PATCH", f"{API}/repos/o/r/issues/11", {"state": "closed"}) in f.calls

    def test_creation_without_number_is_loud(self):
        def bad(method, url, data=None):
            return [] if method == "GET" else {"message": "forbidden"}
        rc = cfi.main(["fail", "--api", API, "--repo", "o/r", "--title", "t", "--body", "b"], transport=bad)
        assert rc == 1

    def test_unexpected_listing_payload_is_loud(self):
        rc = cfi.main(["fail", "--api", API, "--repo", "o/r", "--title", "t", "--body", "b"],
                      transport=lambda m, u, d=None: {"message": "not a list"})
        assert rc == 1

    def test_missing_token_fails(self, monkeypatch):
        monkeypatch.delenv("CI_ISSUE_TOKEN", raising=False)
        assert cfi.main(["fail", "--api", API, "--repo", "o/r", "--title", "t", "--body", "b"]) == 1

    def test_script_runs_without_installed_package(self):
        import sys
        proc = subprocess.run([sys.executable, "-S", str(ROOT / "tools" / "ci-failure-issue.py"), "--help"],
                              capture_output=True, text=True, check=False)
        assert proc.returncode == 0, proc.stderr


class TestStructureRatchet:
    BASE = {"python_complex_functions": 31, "large_files": 13, "duplicated_lines_pct": 3.68}

    def _run(self, tmp_path, measured, baseline=None):
        m = tmp_path / "m.json"
        b = tmp_path / "b.json"
        m.write_text(json.dumps(measured))
        b.write_text(json.dumps(baseline or self.BASE))
        return ratchet.main(["--measured", str(m), "--baseline", str(b)])

    def test_equal_passes(self, tmp_path):
        assert self._run(tmp_path, dict(self.BASE)) == 0

    def test_growth_fails(self, tmp_path):
        assert self._run(tmp_path, {**self.BASE, "python_complex_functions": 32}) == 1
        assert self._run(tmp_path, {**self.BASE, "duplicated_lines_pct": 3.80}) == 1

    def test_improvement_demands_lower_baseline(self, tmp_path, capsys):
        assert self._run(tmp_path, {**self.BASE, "large_files": 12}) == 1
        assert "lower tools/structure-baseline.json large_files to 12" in capsys.readouterr().err

    def test_pct_tolerance_absorbs_float_noise(self, tmp_path):
        assert self._run(tmp_path, {**self.BASE, "duplicated_lines_pct": 3.70}) == 0

    def test_pct_improvement_demands_lower_baseline(self, tmp_path, capsys):
        assert self._run(tmp_path, {**self.BASE, "duplicated_lines_pct": 3.50}) == 1
        assert "lower tools/structure-baseline.json duplicated_lines_pct to 3.5" in capsys.readouterr().err

    def test_missing_or_garbage_fails(self, tmp_path):
        assert self._run(tmp_path, {"large_files": 13}) == 1
        (tmp_path / "m.json").write_text("{not json")
        assert ratchet.main(["--measured", str(tmp_path / "m.json"),
                             "--baseline", str(tmp_path / "b.json")]) == 1

    def test_repo_baseline_is_well_formed(self):
        base = json.loads((ROOT / "tools" / "structure-baseline.json").read_text())
        for k in ratchet.COUNT_KEYS:
            assert isinstance(base[k], int) and base[k] >= 0
        assert isinstance(base[ratchet.PCT_KEY], float)

    def test_repo_tree_stays_under_large_file_ceiling(self):
        """Layer 6 runs LAST in CI, from shared tooling this repo cannot import,
        so an oversized file only surfaced as a red final step after every
        other gate had passed. Measure the tracked source tree here with the
        same rule (non-blank, not lone punctuation; 800 significant lines) so
        the fast gate names the offending path instead."""
        # Mirrors scripts/structure_signals.py in KyaniteLabs/.github.
        LARGE_FILE_LINES = 800
        SOURCE_SUFFIXES = {".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go", ".rs", ".java", ".kt", ".swift"}
        SKIP_PARTS = {"node_modules", "dist", "build", "vendor", "third_party", ".venv", "venv", "__pycache__",
                      "coverage", ".ci-results", ".ci-contract"}
        trivial = re.compile(r"^[\s{}()\[\];,:]*$")
        listed = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z"], capture_output=True, check=True).stdout
        sizes = []
        for name in sorted(n for n in listed.decode("utf-8").split("\0") if n):
            rel = Path(name)
            if rel.suffix not in SOURCE_SUFFIXES or ".min." in rel.name or SKIP_PARTS.intersection(rel.parts):
                continue
            path = ROOT / rel
            if not path.is_file() or path.is_symlink() or path.stat().st_size > 1_000_000:
                continue
            count = sum(1 for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
                        if not trivial.match(line))
            sizes.append((count, name))
        assert sizes, "git ls-files listed no source files"
        oversize = sorted((n, p) for n, p in sizes if n > LARGE_FILE_LINES)
        assert not oversize, f"files over {LARGE_FILE_LINES} significant lines: {oversize}"


class TestDocTruthStamp:
    GREEN = '<testsuite name="pytest" tests="104" skipped="4" failures="0" errors="0"/>'

    def _seed(self, tmp_path, junit, readme):
        j, r, c = tmp_path / "j.xml", tmp_path / "README.md", tmp_path / "cli.py"
        j.write_text(junit)
        r.write_text(readme)
        c.write_text(f'msg = "{vdt.GH_WRAP_LAW}"\n')
        return j, r, c

    def test_write_restamps_then_verifies(self, tmp_path):
        j, r, c = self._seed(tmp_path, self.GREEN, "Suite: **97 passing + 4 skipped** — stamped.\n")
        assert vdt.main(["--junit", str(j), "--readme", str(r), "--cli", str(c), "--write"]) == 0
        assert r.read_text() == "Suite: **100 passing + 4 skipped** — stamped.\n"

    def test_write_refuses_red_receipt(self, tmp_path):
        red = '<testsuite name="pytest" tests="104" skipped="4" failures="1" errors="0"/>'
        j, r, c = self._seed(tmp_path, red, "**97 passing + 4 skipped**\n")
        with pytest.raises(ValueError, match="non-green"):
            vdt.stamp(j, r)
        assert r.read_text() == "**97 passing + 4 skipped**\n"

    @pytest.mark.parametrize("readme", ["no stamp here\n", "**1 passing + 0 skipped** **2 passing + 0 skipped**\n"])
    def test_write_requires_exactly_one_stamp(self, tmp_path, readme):
        j, r, c = self._seed(tmp_path, self.GREEN, readme)
        with pytest.raises(ValueError, match="exactly one"):
            vdt.stamp(j, r)

    def test_repo_readme_has_exactly_one_stamp(self):
        assert len(vdt.STAMP.findall((ROOT / "README.md").read_text(encoding="utf-8"))) == 1


class TestRelativeLinks:
    """A relative link in a tracked top-level or docs/ markdown file must
    resolve to a tracked path. Three links pointed at reports that had been
    removed from the tree, and nothing noticed."""

    LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
    SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")

    @classmethod
    def broken_links(cls, tracked: set[str], rel: str, root: Path = ROOT) -> list[str]:
        found = []
        for raw in cls.LINK.findall((root / rel).read_text(encoding="utf-8")):
            target = raw.split("#", 1)[0]
            if not target or cls.SCHEME.match(target):
                continue
            resolved = os.path.normpath(os.path.join(os.path.dirname(rel), target)).rstrip("/")
            if resolved not in tracked and not any(p.startswith(resolved + "/") for p in tracked):
                found.append(target)
        return found

    def test_checker_reports_a_dangling_link_and_leaves_schemes_and_anchors_alone(self, tmp_path):
        (tmp_path / "a.md").write_text(
            "[gone](docs/gone.md) [url](https://example.invalid/x) [anchor](#x) "
            "[there](docs/there.md#top) [dir](docs) [mail](mailto:a@example.invalid)\n", encoding="utf-8")
        assert self.broken_links({"a.md", "docs/there.md"}, "a.md", tmp_path) == ["docs/gone.md"]

    def test_relative_links_resolve_to_tracked_paths(self):
        tracked = set(subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, text=True,
                                     check=True).stdout.split("\0")) - {""}
        current = sorted(p for p in tracked if p.endswith(".md") and ("/" not in p or p.startswith("docs/")))
        broken = {rel: self.broken_links(tracked, rel) for rel in current}
        assert {rel: targets for rel, targets in broken.items() if targets} == {}


def _req_name(spec: str) -> str:
    return re.split(r"[<>=!~\[; ]", spec, maxsplit=1)[0].strip().lower().replace("_", "-")


class TestPinnedConstraints:
    def test_every_declared_dependency_is_pinned_exactly(self):
        import tomllib

        proj = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
        declared = {_req_name(d) for d in proj["dependencies"] + proj["optional-dependencies"]["dev"]}
        pins: dict[str, str] = {}
        for line in (ROOT / "constraints" / "dev.txt").read_text().splitlines():
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            m = re.match(r"^([A-Za-z0-9_.\-]+)==([^\s;]+)", line)
            assert m, f"constraint is not an exact pin: {line!r}"
            pins[m.group(1).lower().replace("_", "-")] = m.group(2)
        missing = sorted(declared - set(pins))
        assert not missing, f"constraints/dev.txt lacks pins for {missing}; regenerate it"

    def test_ci_installs_use_the_constraints(self):
        for rel in (".forgejo/workflows/ci.yml", ".github/workflows/ci.yml", ".forgejo/workflows/mutation.yml"):
            text = (ROOT / rel).read_text()
            installs = re.findall(r"pip install[^\n]*-e \"\.\[dev\]\"[^\n]*", text)
            assert installs, rel
            assert all("-c constraints/dev.txt" in i for i in installs), (rel, installs)


def _wf(rel: str) -> dict:
    return yaml.safe_load((ROOT / rel).read_text(encoding="utf-8"))


def _steps(wf: dict):
    for job in wf["jobs"].values():
        yield from job["steps"]


class TestWorkflowInvariants:
    def test_only_cache_steps_may_continue_on_error(self):
        for rel in (".forgejo/workflows/ci.yml", ".github/workflows/ci.yml", ".forgejo/workflows/mutation.yml"):
            for step in _steps(_wf(rel)):
                if step.get("continue-on-error"):
                    assert "actions/cache/" in str(step.get("uses", "")), (rel, step.get("name"))

    @pytest.mark.parametrize("rel,event", [
        (".forgejo/workflows/ci.yml", "push"),
        (".forgejo/workflows/mutation.yml", "schedule"),
        (".github/workflows/ci.yml", "schedule"),
    ])
    def test_unattended_lanes_report_failures_and_recoveries(self, rel, event):
        wf = _wf(rel)
        notifier = [s for s in _steps(wf) if "ci-failure-issue.py" in str(s.get("run", ""))]
        fail = [s for s in notifier if " fail " in s["run"] and "failure()" in s["if"] and event in s["if"]]
        resolve = [s for s in notifier if " resolve " in s["run"] and "success()" in s["if"] and event in s["if"]]
        assert fail and resolve, rel
        for s in fail + resolve:
            assert s["env"]["CI_ISSUE_TOKEN"] == "${{ secrets.GITHUB_TOKEN }}"
        for job in wf["jobs"].values():
            if any("ci-failure-issue.py" in str(s.get("run", "")) for s in job["steps"]):
                perms = job.get("permissions") or wf.get("permissions")
                assert perms.get("issues") == "write", rel

    def test_ci_scripts_are_executable(self):
        for rel in ("tools/ci-fast.sh", "tools/ci-layers.sh", "tools/verify-doc-truth.py",
                    "tools/structure-ratchet.py", "tools/ci-failure-issue.py"):
            assert os.access(ROOT / rel, os.X_OK), rel

    def test_fast_gate_runs_mypy_blocking_and_never_stamps_in_ci(self):
        text = (ROOT / "tools" / "ci-fast.sh").read_text()
        assert "python3 -m mypy" in text and "set -euo pipefail" in text
        for rel in (".forgejo/workflows/ci.yml", ".github/workflows/ci.yml"):
            assert "FL4WRITE_STAMP" not in (ROOT / rel).read_text(), rel

    def test_pr_checkout_fetches_history_for_base_diff_gates(self):
        """The coverage ratchet and diff-mutmut diff against origin/<base>,
        which only exists when the PR checkout fetches every branch. A
        shallow PR checkout failed two hosted runs with "diff-base
        'origin/main' could not be resolved or diffed" after every test
        had passed."""
        def depth_for(event: str, expr: str) -> int:
            # act/JS truthiness: `cond && a || b` falls through to b when a is 0.
            m = re.fullmatch(r"\$\{\{\s*github\.event_name\s*(==|!=)\s*'([\w-]+)'\s*&&\s*(\d+)\s*\|\|\s*(\d+)\s*\}\}", expr)
            assert m, f"unexpected fetch-depth expression: {expr!r}"
            cond = (event == m[2]) if m[1] == "==" else (event != m[2])
            left = int(m[3]) if cond else 0
            return left or int(m[4])

        assert "origin/${GITHUB_BASE_REF}" in (ROOT / "tools" / "ci-fast.sh").read_text(encoding="utf-8")
        assert "origin/$BASE_REF" in (ROOT / ".forgejo/workflows/ci.yml").read_text(encoding="utf-8")
        # Both hosts run ci-fast.sh on pull_request, so both carry the expression.
        for ci_rel in (".forgejo/workflows/ci.yml", ".github/workflows/ci.yml"):
            checkout = [s for s in _steps(_wf(ci_rel)) if "actions/checkout@" in str(s.get("uses", ""))][0]
            expr = checkout["with"]["fetch-depth"]
            assert depth_for("pull_request", expr) == 0, ci_rel
            for other_event in ("push", "schedule", "workflow_dispatch"):
                assert depth_for(other_event, expr) == 1, (ci_rel, other_event)
