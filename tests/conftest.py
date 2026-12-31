"""Shared fixtures. ``isolated_home`` is the one autouse fixture: every test
gets a throwaway HOME and telemetry file, so no test can append metric events
to the telemetry file of the account running pytest. Everything else is
opt-in: a test that does not name a fixture is otherwise unaffected, so
existing modules keep their local helpers."""
from __future__ import annotations

import atexit
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from fl4write import telemetry
from fl4write.config import RepoConfig


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    """Throwaway HOME and telemetry file per test.

    ``telemetry._path()`` falls back to ``~/.fl4write/telemetry.jsonl``
    whenever ``FL4WRITE_TELEMETRY`` is unset, so an unguarded suite run
    appended its metric events to the operator's own file. Pointing both at
    ``tmp_path`` keeps that file out of every test's reach, in-process and in
    the subprocesses a test spawns. A test that sets either variable itself
    overrides this fixture, as before."""
    home = tmp_path / "home"
    home.mkdir()
    sink = tmp_path / "telemetry.jsonl"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("FL4WRITE_TELEMETRY", str(sink))
    # Drop any path cached for an earlier FL4WRITE_TELEMETRY value.
    monkeypatch.setattr(telemetry, "_STREAM", None)
    monkeypatch.setattr(telemetry, "_STREAM_ENV", None)
    return sink


class JournaldCapture:
    """Custody-capable telemetry sink whose payloads land in a plain file."""

    def __init__(self, path: Path):
        self.path = path

    def text(self) -> str:
        return self.path.read_text(encoding="utf-8") if self.path.exists() else ""

    def events(self) -> list[dict]:
        return [json.loads(line) for line in self.text().splitlines() if line.strip()]


@pytest.fixture
def journald_telemetry(tmp_path, monkeypatch):
    """Make ``telemetry.emit`` see a journald-shaped sink (custody records are
    refused on a file sink) while capturing every line in ``tmp_path``."""
    capture = JournaldCapture(tmp_path / "telemetry.jsonl")

    def _send(ident, line):
        with capture.path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")

    def _read(ident, max_lines=20000, timeout=30.0):
        return capture.text()

    monkeypatch.setenv("FL4WRITE_TELEMETRY", "journald:fl4write-test")
    monkeypatch.setattr(telemetry, "_send_journald", _send)
    monkeypatch.setattr(telemetry, "_journal_lines", _read)
    monkeypatch.setattr(telemetry, "_STREAM", None)
    return capture


@pytest.fixture
def sample_repo_config():
    """Factory for a minimal valid ``RepoConfig``; keyword overrides are merged
    over the defaults (top-level keys only)."""

    def build(**overrides) -> RepoConfig:
        data = {
            "repo": "acme/widget",
            "forges": {"origin": {"role": "primary", "api_base": "https://forge.example/api/v1",
                                  "token_env": "TEST_FORGE_TOKEN"}},
            "model": {"endpoint": "https://model.invalid/v1", "model": "test"},
            "bot_login": "fl4write[bot]",
        }
        data.update(overrides)
        return RepoConfig.model_validate(data)

    return build


_GIT_DIR_TEMPLATE: Path | None = None


def _ensure_git_dir_template() -> Path:
    global _GIT_DIR_TEMPLATE
    if _GIT_DIR_TEMPLATE is not None and _GIT_DIR_TEMPLATE.is_dir():
        return _GIT_DIR_TEMPLATE
    tdir = Path(tempfile.mkdtemp(prefix="fl4write-gitdir-tpl-"))
    atexit.register(shutil.rmtree, tdir, True)
    subprocess.run(["git", "init", "-q"], cwd=tdir, check=True, capture_output=True)
    for k, v in (
        ("user.name", "Test"),
        ("user.email", "test@example.invalid"),
        ("commit.gpgsign", "false"),
        ("core.hooksPath", "/dev/null"),
    ):
        subprocess.run(["git", "config", k, v], cwd=tdir, check=True, capture_output=True)
    _GIT_DIR_TEMPLATE = tdir / ".git"
    return _GIT_DIR_TEMPLATE


@pytest.fixture
def git_repo_factory(tmp_path):
    """Factory for isolated git repositories with hooks and signing disabled.

    ``make(files, name='repo')`` writes ``files`` ({relpath: text}), commits
    them, and returns the repo path; ``make.git(repo, *args)`` runs git there.
    """

    def git(repo: Path, *args: str) -> str:
        return subprocess.run(["git", *args], cwd=repo, text=True, capture_output=True,
                              check=True).stdout.strip()

    def make(files: dict[str, str] | None = None, name: str = "repo") -> Path:
        repo = tmp_path / name
        repo.mkdir()
        shutil.copytree(_ensure_git_dir_template(), repo / ".git")
        for rel, text in (files or {"README.md": "fixture\n"}).items():
            target = repo / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
        git(repo, "add", ".")
        git(repo, "commit", "-qm", "initial")
        return repo

    make.git = git
    return make
