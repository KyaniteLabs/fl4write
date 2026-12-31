"""verify_diff_tests UNVERIFIED health: every unverified exit is classified
(policy vs infra), emitted to telemetry with a reason, reported to the caller,
and infra exits surface as cycle ALERTs (they used to only log a warning, so
the deterministic layer could stop running fleet-wide without anyone seeing)."""

from __future__ import annotations

import subprocess

import pytest

from fl4write import config as cfg
from fl4write import executor, telemetry
from fl4write.cli import format_cycle_line
from fl4write.engine import run_cycle
from fl4write.forges import ForgeAdapter
from fl4write.models import CycleReport, PullRequest, ReviewDoc
from test_fl4write import make_config


def _pr() -> PullRequest:
    return PullRequest(forge="github", number=4, repo="o/r", title="t", head_sha="b" * 40)


@pytest.fixture
def events(monkeypatch):
    got: list[tuple[str, dict]] = []
    monkeypatch.setattr(telemetry, "emit", lambda event, **fields: got.append((event, fields)))
    monkeypatch.setattr(executor, "_push_token_env", lambda *a: {})
    monkeypatch.setattr(executor, "_drop_askpass", lambda *a: None)
    # git steps succeed; anything else must never run on a policy exit
    def fake_run(argv, **kw):
        if argv[0] == "git":
            out = "b" * 40 if argv[:2] == ["git", "rev-parse"] else ""
            return subprocess.CompletedProcess(argv, 0, out, "")
        raise AssertionError(f"policy-unverified path ran a test command: {argv}")
    monkeypatch.setattr(executor, "_run", fake_run)
    return got


@pytest.mark.parametrize("test_cmd,files,reason_part", [
    ("npm test", ["tests/test_a.py"], "not pytest"),
    ("pytest -q && echo done", ["tests/test_a.py"], "chained"),
    ("pytest --some-unknown-flag=1", ["tests/test_a.py"], "option grammar"),
    ("pytest", ["tests/a.spec.ts"], "not python"),
])
def test_policy_exits_are_classified_emitted_and_reported(events, test_cmd, files, reason_part):
    out: dict[str, str] = {}
    c = make_config(test_cmd=test_cmd, verify_tests=True)
    assert executor.verify_diff_tests(_pr(), c, files, outcome=out) is None
    assert out["status"] == "unverified" and out["kind"] == "policy"
    assert reason_part in out["reason"]
    terminal = [f for e, f in events if e == "verify_tests"]
    assert len(terminal) == 1, terminal
    assert terminal[0]["unverified"] is True and terminal[0]["unverified_kind"] == "policy"
    assert reason_part in terminal[0]["reason"]


@pytest.mark.parametrize("step", ["fetch", "checkout"])
def test_infra_setup_exits_are_classified_infra(monkeypatch, events, step):
    monkeypatch.setattr(executor, "_run", lambda argv, **kw:
                        subprocess.CompletedProcess(argv, int(argv[:2] == ["git", step]), "", ""))
    out: dict[str, str] = {}
    assert executor.verify_diff_tests(_pr(), make_config(), ["tests/test_a.py"], outcome=out) is None
    assert out == {"status": "unverified", "kind": "infra", "reason": f"git {step} failed"}
    terminal = [f for e, f in events if e == "verify_tests"]
    assert len(terminal) == 1 and terminal[0]["unverified_kind"] == "infra"


def test_missing_junit_is_infra_and_single_event(monkeypatch, events):
    monkeypatch.setattr(executor, "_pytest_evidence",
                        lambda argv, wd, timeout, env, junit: (
                            False, subprocess.CompletedProcess(argv, 4, "", "ImportError")))
    out: dict[str, str] = {}
    assert executor.verify_diff_tests(_pr(), make_config(), ["tests/test_a.py"], outcome=out) is None
    assert out["kind"] == "infra" and "no junit evidence" in out["reason"]
    terminal = [f for e, f in events if e == "verify_tests"]
    assert len(terminal) == 1 and terminal[0]["unverified"] is True
    assert "latency_s" in terminal[0]


def test_passed_and_failed_outcomes_are_reported(monkeypatch, events):
    def evidence(green):
        def fake(argv, wd, timeout, env, junit):
            if not green:
                junit.write_text(
                    '<testsuite tests="1" failures="1" errors="0">'
                    '<testcase classname="t" name="t0"><failure message="fail"/></testcase>'
                    '</testsuite>'
                )
            return green, subprocess.CompletedProcess(argv, 0 if green else 1, "1 failed", "")
        return fake

    monkeypatch.setattr(executor, "_pytest_evidence", evidence(True))
    out: dict[str, str] = {}
    assert executor.verify_diff_tests(_pr(), make_config(), ["tests/test_a.py"], outcome=out) is None
    assert out["status"] == "passed"

    monkeypatch.setattr(executor, "_pytest_evidence", evidence(False))
    out = {}
    finding = executor.verify_diff_tests(_pr(), make_config(), ["tests/test_a.py"], outcome=out)
    assert finding is not None and finding.severity == "Critical"
    assert out["status"] == "failed"
    oks = [f["ok"] for e, f in events if e == "verify_tests"]
    assert oks == [True, False]  # exactly one terminal event per run


def test_cycle_line_reports_both_unverified_kinds():
    r = CycleReport(repo="o/r")
    r.verify_unverified_infra, r.verify_unverified_policy = 2, 5
    assert "verify_unv=2i/5p" in format_cycle_line(r, make_config())


class _Forge(ForgeAdapter):
    name = "github"

    def __init__(self):
        super().__init__(cfg.ForgeBinding(role="primary", api_base="https://api.github.com", token_env="GHT"))

    def list_open_prs(self, repo):
        return [PullRequest(forge="github", number=9, repo=repo, title="t", head_sha="a" * 40)]

    def get_persistent_comment(self, repo, number):
        return None

    def create_comment(self, repo, number, body):
        return 1

    def update_comment(self, repo, number, cid, body):
        pass

    def path_exists(self, repo, path):
        return True


@pytest.mark.parametrize("kind,alerted", [("infra", True), ("policy", False)])
def test_engine_counts_and_alerts_on_infra_unverified(tmp_path, monkeypatch, kind, alerted):
    def fake_verify(pr, config, test_files, deadline=None, outcome=None):
        assert outcome is not None, "engine must ask for the outcome"
        outcome.update({"status": "unverified", "kind": kind, "reason": "git fetch failed"})
        return None

    monkeypatch.setattr("fl4write.engine.adapter_for", lambda b: _Forge())
    monkeypatch.setattr("fl4write.analyzer.analyze",
                        lambda pr, files, text, config, mode="pr": ReviewDoc(pr=pr, findings=[]))
    monkeypatch.setattr("fl4write.executor.verify_diff_tests", fake_verify)
    report = run_cycle(make_config(shadow=False, verify_tests=True), tmp_path / "s.json",
                       get_diff=lambda pr: ({"tests/test_x.py", "x.py"}, "diff"))
    assert report.verify_unverified_infra == (1 if kind == "infra" else 0)
    assert report.verify_unverified_policy == (1 if kind == "policy" else 0)
    infra_alerts = [a for a in report.alerts if "UNVERIFIED (infra" in a]
    assert bool(infra_alerts) is alerted
    if alerted:
        assert "git fetch failed" in infra_alerts[0] and infra_alerts[0].startswith("#9:")
