"""GH #55: `python3 -m fl4write.cli --help` / `-h` print the usage and exit 0.

The CLI is hand-parsed (no argparse) behind a typo guard that once refused
both flags with exit 2 and no usage. `main()` now answers help before the
guard; these tests pin that contract so a reorder cannot bring the refusal back.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from fl4write import cli

REPO_ROOT = Path(__file__).resolve().parents[1]
USAGE_HEAD = "usage: python3 -m fl4write.cli <config.yaml>"


@pytest.mark.parametrize("flag", ["-h", "--help"])
def test_help_prints_usage_to_stdout_and_exits_zero(capsys, monkeypatch, flag):
    monkeypatch.setattr(sys, "argv", ["fl4write.cli", flag])
    assert cli.main() == 0
    out, err = capsys.readouterr()
    assert out.startswith(USAGE_HEAD)
    # every option the CLI acts on is described, with the flag spelled out
    for needle in ("--live", "--fixes", "--issues", "--omni", "--static-only", "--pr <N>",
                   "-h, --help", "config.yaml"):
        assert needle in out, needle
    assert err == ""  # nothing was refused


def test_help_outranks_the_typo_guard(capsys, monkeypatch):
    # argparse semantics: `--help` answers even next to a typo'd flag
    monkeypatch.setattr(sys, "argv", ["fl4write.cli", "--help", "--lvie"])
    assert cli.main() == 0
    out, err = capsys.readouterr()
    assert out.startswith("usage:") and "unknown flag" not in err


@pytest.mark.parametrize("flag", ["-h", "--help"])
def test_help_runs_no_cycle_and_loads_no_config(monkeypatch, flag):
    def must_not_run(*_args, **_kwargs):
        raise AssertionError("a help request must not load a config or run a cycle")

    monkeypatch.setattr(sys, "argv", ["fl4write.cli", flag])
    monkeypatch.setattr(cli, "_load_config_or_report", must_not_run)
    monkeypatch.setattr(cli, "run_cycle", must_not_run)
    assert cli.main() == 0


def test_the_typo_guard_still_refuses_unknown_flags(capsys, monkeypatch):
    # unchanged contract beside help: a typo is refused with exit 2 and no cycle
    monkeypatch.setattr(sys, "argv", ["fl4write.cli", "cfg.yaml", "--lvie"])
    assert cli.main() == 2
    out, err = capsys.readouterr()
    assert out == "" and "unknown flag(s): --lvie" in err


def test_no_arguments_is_still_a_refusal_with_the_short_usage(capsys, monkeypatch):
    # the no-argument contract is unchanged: usage on stderr, exit 2
    monkeypatch.setattr(sys, "argv", ["fl4write.cli"])
    assert cli.main() == 2
    out, err = capsys.readouterr()
    assert out == "" and err.startswith(USAGE_HEAD)


@pytest.mark.parametrize("flag", ["-h", "--help"])
def test_module_entry_point_help_exits_zero(flag):
    env = {k: v for k, v in os.environ.items() if k not in {"PYTHONPATH", "VIRTUAL_ENV"}}
    env["PYTHONPATH"] = str(REPO_ROOT)
    proc = subprocess.run([sys.executable, "-m", "fl4write.cli", flag],
                          capture_output=True, text=True, cwd=str(REPO_ROOT), env=env, timeout=60)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.startswith(USAGE_HEAD)
    assert "refusing to run" not in proc.stderr
