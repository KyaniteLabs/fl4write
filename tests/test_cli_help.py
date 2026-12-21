"""GH #55: `python3 -m fl4write.cli --help` / `-h` must print the usage and
exit 0. The typo guard used to refuse both (exit 2, no usage), while every
sibling entry point built on argparse answered --help normally."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from fl4write import cli

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("flag", ["-h", "--help"])
def test_help_prints_usage_to_stdout_and_exits_zero(capsys, monkeypatch, flag):
    monkeypatch.setattr(sys, "argv", ["fl4write.cli", flag])
    with pytest.raises(SystemExit) as info:
        cli.main()
    assert info.value.code == 0
    out, err = capsys.readouterr()
    assert out.startswith("usage: python3 -m fl4write.cli <config.yaml>")
    # every option the CLI acts on is described, with the flag spelled out
    for needle in ("--live", "--fixes", "--issues", "--omni", "-h, --help",
                   "FL4WRITE_CYCLE_BUDGET_S", "config.yaml"):
        assert needle in out, needle
    assert err == ""  # nothing was refused


def test_help_outranks_the_typo_guard(capsys, monkeypatch):
    # argparse semantics: `--help` answers even next to a typo'd flag
    monkeypatch.setattr(sys, "argv", ["fl4write.cli", "--help", "--lvie"])
    with pytest.raises(SystemExit) as info:
        cli.main()
    assert info.value.code == 0
    out, err = capsys.readouterr()
    assert out.startswith("usage:") and "unknown flag" not in err


def test_help_runs_no_cycle_and_loads_no_config(monkeypatch, flag="--help"):
    def _must_not_run(*_args, **_kwargs):
        raise AssertionError("a help request must not load a config or run a cycle")
    monkeypatch.setattr(sys, "argv", ["fl4write.cli", flag])
    monkeypatch.setattr(cli, "_load_config_or_report", _must_not_run)
    monkeypatch.setattr(cli, "run_cycle", _must_not_run)
    with pytest.raises(SystemExit) as info:
        cli.main()
    assert info.value.code == 0


def test_help_flags_are_known_but_their_typos_are_not():
    assert cli._unknown_flags(["c", "cfg.yaml", "-h", "--help"]) == []
    # a near-miss is still refused by the guard (single dash, wrong case)
    assert cli._unknown_flags(["c", "cfg.yaml", "-help"]) == ["-help"]
    assert cli._unknown_flags(["c", "cfg.yaml", "--Help"]) == ["--Help"]
    assert cli._unknown_flags(["c", "cfg.yaml", "-h", "--lvie"]) == ["--lvie"]


@pytest.mark.parametrize("flag", ["-h", "--help"])
def test_module_entry_point_help_exits_zero(flag):
    env = {k: v for k, v in os.environ.items() if k not in {"PYTHONPATH", "VIRTUAL_ENV"}}
    env["PYTHONPATH"] = str(REPO_ROOT)
    proc = subprocess.run([sys.executable, "-m", "fl4write.cli", flag],
                          capture_output=True, text=True, cwd=str(REPO_ROOT), env=env, timeout=60)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.startswith("usage: python3 -m fl4write.cli <config.yaml>")
    assert "refusing to run" not in proc.stderr


def test_no_arguments_is_still_a_refusal_with_the_short_usage(capsys, monkeypatch):
    # the no-argument contract is unchanged: usage on stderr, exit 2
    monkeypatch.setattr(sys, "argv", ["fl4write.cli"])
    assert cli.main() == 2
    out, err = capsys.readouterr()
    assert out == "" and err.startswith("usage: python3 -m fl4write.cli <config.yaml>")
