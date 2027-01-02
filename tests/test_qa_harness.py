"""Catalog preflight and required-path status accounting."""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
RUN_PATHS = ROOT / "qa" / "run_paths.py"


def test_catalog_preflight(tmp_path: Path) -> None:
    spec = importlib.util.spec_from_file_location("qa_run_paths", RUN_PATHS)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    catalog = yaml.safe_load((ROOT / "qa" / "operator-paths.yaml").read_text())
    module.preflight(catalog, tmp_path)
    assert (tmp_path / "preflight.txt").is_file()


@pytest.mark.parametrize(
    "command, required_tool, status, exit_code",
    [("exit 0", "qa_nonexistent_tool_92871", "BLOCKED", 0),
     ("exit 1", None, "FAIL", 1), ("exit 0", None, "PASS", 0)],
)
def test_required_status(tmp_path: Path, command: str, required_tool: str | None,
                         status: str, exit_code: int) -> None:
    entry = {"id": "example", "surface": "test", "command": command,
             "expected": "exit zero", "expect_exit": 0, "required": True,
             "sources": [{"file": "example", "line": 1, "quote": "example"}]}
    if required_tool:
        entry["requires_cmd"] = required_tool
    catalog = {"schema_version": 1, "run_status": "NOT_EXECUTED", "paths": [entry]}
    catalog_path = tmp_path / "catalog.yaml"
    catalog_path.write_text(yaml.safe_dump(catalog))
    env = {**os.environ, "QA_CHECKOUT": str(ROOT), "QA_RUNLOG": str(tmp_path / "run.log")}
    result = subprocess.run([sys.executable, str(RUN_PATHS), str(catalog_path), str(tmp_path)],
                            env=env, capture_output=True, text=True, check=False)
    assert result.returncode == exit_code, result.stdout + result.stderr
    assert f"{status}  example" in result.stdout
    summary = (tmp_path / "evidence" / "catalog-run-summary.txt").read_text()
    assert f"{status}  example" in summary
    if status == "BLOCKED":
        assert "PASS  example" not in result.stdout and "FAIL  example" not in result.stdout
        assert "0 pass / 0 fail / 1 blocked" in summary


def test_run_sh_shell_syntax() -> None:
    result = subprocess.run(["bash", "-n", str(ROOT / "qa" / "run.sh")], capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr
