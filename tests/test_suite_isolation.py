"""Suite pollution guard. A test that emits telemetry without touching its
environment must land in its own throwaway file, never in the telemetry file
or HOME of the account running pytest. Before the autouse fixture one suite
run appended several hundred metric events to that file."""
from __future__ import annotations

import json
import os
from pathlib import Path

from fl4write import telemetry

PROBE = "suite_isolation_probe"
# Captured at import, before any fixture swaps HOME: the home pytest was
# launched with. Nothing here reads inside it beyond the file size below.
_LAUNCH_HOME = os.environ.get("HOME")


def _launch_telemetry_file() -> Path | None:
    return Path(_LAUNCH_HOME) / ".fl4write" / "telemetry.jsonl" if _LAUNCH_HOME else None


def test_bare_test_gets_a_throwaway_home_and_telemetry_file(tmp_path):
    home = Path(os.environ["HOME"])
    assert home.is_dir()
    assert str(home) != _LAUNCH_HOME  # not the launching account's home
    assert home.parent == tmp_path
    sink = Path(os.environ["FL4WRITE_TELEMETRY"])
    assert sink.parent == tmp_path and not sink.exists()
    assert telemetry._path() == sink  # the default resolution lands there too


def test_emit_without_setup_lands_only_in_the_tests_own_file(tmp_path):
    launch_file = _launch_telemetry_file()
    size_before = launch_file.stat().st_size if launch_file and launch_file.exists() else None

    telemetry.emit(PROBE, repo="acme/widget", status="ok")

    lines = (tmp_path / "telemetry.jsonl").read_text(encoding="utf-8").splitlines()
    assert [json.loads(line)["kind"] for line in lines] == [PROBE]
    size_after = launch_file.stat().st_size if launch_file and launch_file.exists() else None
    assert size_after == size_before
