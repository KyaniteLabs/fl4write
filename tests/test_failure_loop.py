"""Failure loop: failure -> telemetry -> registry row -> regression -> fix PR.

The fix PR itself is exercised live on a scratch branch (see the card
transcript); these tests pin every local stage and the guardrail rail.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

from fl4write import failure_loop, telemetry as telemetry_module

SHA = "5e4aeb8b8b786caa93c6fcb084da1eaa92a1df22"
REPO = "KyaniteLabs/fl4write"
CMD = "python3 -m pytest tests/test_selftest_failure_loop.py -q --tb=line"
NODE = "tests/test_selftest_failure_loop.py::test_injected_wrong_assertion"
FAKE_TOKEN = "ghp_" + "Ab3dE6gH9jK2mN5pQ8sT1vW4yZ7"  # noqa: S105 — deliberate fake
OUTPUT = (
    "tests/test_selftest_failure_loop.py:4: AssertionError\n"
    "E   assert 2 + 2 == 5\n"
    f"FAILED {NODE} - assert (2 + 2) == 5\n"
    f"GITHUB_TOKEN={FAKE_TOKEN}\n"
) + "".join(f"noise line {i}\n" for i in range(80))


@pytest.fixture(autouse=True)
def _telemetry_sink(tmp_path, monkeypatch):
    """One fresh CUSTODY-CAPABLE sink per test (F1, t_1030735e): the failure
    loop emits guard_refusal / merge_blocked custody records, which emit()
    now refuses on a plain file sink, so the sink must look like journald to
    emit(). Captured payloads land in a plain file read via _sink_text()."""
    capture = tmp_path / "telemetry.jsonl"

    def _send(ident, line):
        with capture.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")

    def _read(ident, max_lines=20000, timeout=30.0):
        return capture.read_text(encoding="utf-8") if capture.exists() else ""

    monkeypatch.setenv("FL4WRITE_TELEMETRY", "journald:fl4write-test")
    monkeypatch.setattr(telemetry_module, "_send_journald", _send)
    monkeypatch.setattr(telemetry_module, "_journal_lines", _read)
    telemetry_module._STREAM = None
    global CAPTURE
    CAPTURE = capture
    yield
    telemetry_module._STREAM = None


CAPTURE: Path = Path("/nonexistent-fl4write-test-sink")


def _sink_text() -> str:
    return CAPTURE.read_text(encoding="utf-8")


def _sink_events() -> list[dict]:
    return [json.loads(line) for line in _sink_text().splitlines()]


def _event(**overrides):
    kwargs = dict(kind="test_failure", repo=REPO, head_sha=SHA, cmd=CMD,
                  output=OUTPUT, registry_path=overrides.pop("registry_path", None))
    kwargs.update(overrides)
    return failure_loop.record_failure(**kwargs)


def test_secret_absent_from_telemetry_and_registry(tmp_path):
    registry = tmp_path / "BUG-SMELL-REGISTRY.md"
    event = _event(registry_path=registry)

    sink_text = _sink_text()
    row_text = registry.read_text(encoding="utf-8")
    assert FAKE_TOKEN not in sink_text
    assert FAKE_TOKEN not in row_text
    assert "ghp_" not in row_text
    assert "[redacted]" in row_text
    # the scrubbed output is what the sink carries — never the raw token
    assert event.output and all(FAKE_TOKEN not in line for line in event.output)


def test_row_and_regression_test_share_head_and_command(tmp_path):
    event = _event(registry_path=tmp_path / "REG.md")
    row = failure_loop.render_registry_row(event)
    source = failure_loop.regression_test_source(event)

    for rendered in (row, source):
        assert SHA in rendered
        assert CMD in rendered
        assert NODE in rendered
    assert event.node_id == NODE  # parsed from the FAILED line
    assert event.path == "tests/test_selftest_failure_loop.py"


def test_output_is_capped_at_40_lines(tmp_path):
    event = _event(registry_path=tmp_path / "REG.md")
    assert len(event.output) == failure_loop.OUTPUT_LINE_CAP
    row = failure_loop.render_registry_row(event)
    assert "noise line 35" in row
    assert "noise line 36" not in row


def test_registry_is_append_only_and_freezes_history(tmp_path):
    registry = tmp_path / "BUG-SMELL-REGISTRY.md"
    frozen = "# BUG-SMELL-REGISTRY — fl4write\n\n- 2026-09-01 hand-written row\n"
    registry.write_text(frozen, encoding="utf-8")

    _event(registry_path=registry)
    after_first = registry.read_text(encoding="utf-8")
    second = _event(registry_path=registry)
    after_second = registry.read_text(encoding="utf-8")

    assert after_second.startswith(frozen)  # history byte-for-byte intact
    assert after_first in after_second      # first row never rewritten
    assert after_second.count(failure_loop.GENERATED_MARKER) == 1
    assert failure_loop.render_registry_row(second) in after_second


def test_guardrail_row_never_opens_a_fix(tmp_path, monkeypatch):
    calls: list[tuple] = []
    monkeypatch.setattr("fl4write.executor.attempt_fix",
                        lambda *a, **k: calls.append((a, k)) or {"status": "pr_opened"})
    registry = tmp_path / "REG.md"
    event = _event(kind="guard_refusal", output="", registry_path=registry,
                   detail="write to simongonzalezdc/elsewhere refused by the outbound guard")

    assert event.guardrail is True
    allowed, reason = failure_loop.fix_allowed(event)
    assert allowed is False
    assert "guardrail" in reason
    result = failure_loop.open_fix_pr(event, config=None)  # refuses before touching config
    assert result == {"status": "blocked", "reason": reason, "pr_url": None, "pr_number": None}
    assert calls == []  # the fix lane was never entered

    row = registry.read_text(encoding="utf-8")
    assert "`guardrail`" in row and "`guard_refusal`" in row

    # the generated negative test asserts the same contract and passes
    source = failure_loop.regression_test_source(event)
    namespace: dict = {}
    exec(compile(source, "<generated-guardrail-test>", "exec"), namespace)
    namespace["test_guardrail_event_never_generates_a_fix"]()


def test_protected_path_is_refused(tmp_path):
    event = _event(registry_path=tmp_path / "REG.md",
                   node_id="fl4write/auth/guard.py::test_write_guard")
    allowed, reason = failure_loop.fix_allowed(event)
    assert allowed is False
    assert "protected path" in reason


def test_generated_test_fails_closed_when_recorded_node_is_red():
    event = failure_loop.FailureEvent(
        event_id="deadbeefdeadbeef",
        # time-rot-safe: fixed identity for a generated-source assertion, never a cycle stamp
        ts="2026-11-11T00:00:00Z", kind="test_failure",
        repo=REPO, head_sha=SHA, cmd=CMD, node_id="tests/test_does_not_exist.py::test_at_all",
        output=["boom"],
    )
    source = failure_loop.regression_test_source(event)
    namespace: dict = {"__file__": str(Path(__file__).resolve())}
    exec(compile(source, "<generated-test>", "exec"), namespace)
    with pytest.raises(AssertionError) as excinfo:
        namespace["test_recorded_failure_stays_fixed"]()
    assert SHA in str(excinfo.value)
    assert CMD in str(excinfo.value)


def test_local_loop_end_to_end(tmp_path, monkeypatch):
    root = tmp_path / "checkout"
    tests = root / "tests"
    tests.mkdir(parents=True)
    (tests / "test_selftest_failure_loop.py").write_text(
        "import os\n\n"
        "def test_injected_wrong_assertion():\n"
        "    print('GITHUB_TOKEN=' + os.environ.get('SELFTEST_FAKE_SECRET', ''))\n"
        "    assert 2 + 2 == 5\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("SELFTEST_FAKE_SECRET", FAKE_TOKEN)
    monkeypatch.setenv("PATH", f"{Path(sys.executable).parent}{os.pathsep}{os.environ.get('PATH', '')}")
    cmd = f"{Path(sys.executable).name} -m pytest tests/test_selftest_failure_loop.py -q --tb=line"

    result = failure_loop.run_loop(
        repo=REPO, head_sha=SHA, cmd=cmd, workdir=root, config=None,
        pass_env=["SELFTEST_FAKE_SECRET"], push=False,
        kind="test_failure",
    )

    assert result["ok"] is True
    assert result["fix_pr"] is None  # local mode never opens a PR
    names = [step["step"] for step in result["steps"]]
    assert names == ["failure_observed", "telemetry_and_registry", "regression_test_generated"]
    assert result["steps"][0]["rc"] != 0

    event = result["event"]
    assert event["node_id"] == (
        "tests/test_selftest_failure_loop.py::test_injected_wrong_assertion")
    assert event["head_sha"] == SHA and event["cmd"] == cmd

    registry_text = (root / "BUG-SMELL-REGISTRY.md").read_text(encoding="utf-8")
    sink_text = _sink_text()
    assert FAKE_TOKEN not in registry_text and FAKE_TOKEN not in sink_text
    assert str(Path.home()) not in registry_text  # throwaway HOME, no host path

    generated = root / "tests" / f"test_regression_failure_{event['event_id']}.py"
    assert generated.exists()
    source = generated.read_text(encoding="utf-8")
    assert SHA in source and cmd in source
    assert result["registry_row"] in registry_text

    events = _sink_events()
    assert len(events) == 1 and events[0]["kind"] == "test_failure"
    assert events[0]["head"] == SHA and events[0]["cmd"] == cmd
    assert all(FAKE_TOKEN not in json.dumps(ev) for ev in events)


def test_host_absolute_paths_are_collapsed(tmp_path):
    output = (
        "FAILED tests/x.py::test_a - boom\n"
        "/home/runneruser/.config/tests/x.py:3: assert 1 == 2\n"
        "C:\\Users\\runneruser\\repo\\tests\\x.py:1: boom\n"
    )
    event = _event(output=output, registry_path=tmp_path / "REG.md")
    joined = "\n".join(event.output)
    assert "/home/runneruser" not in joined
    assert "C:\\Users\\runneruser" not in joined
    assert "~" in joined


def test_malformed_metadata_is_rejected(tmp_path):
    with pytest.raises(ValueError):
        _event(registry_path=tmp_path / "REG.md", kind="not_a_kind")
    with pytest.raises(ValueError):
        _event(registry_path=tmp_path / "REG.md", repo="not-a-repo")
    with pytest.raises(ValueError):
        _event(registry_path=tmp_path / "REG.md", head_sha="deadbeef")
