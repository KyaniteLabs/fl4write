"""Regression checks that documented `python -m fl4write.<module>` entry points ship in the package.

Every Markdown file in the repository tree is scanned, at any depth, so a command documented
in a nested directory (``branding/``, ``parked-forks/``, ``.github/``, ...) can no longer
reference a module the package does not ship.
"""

from __future__ import annotations

import importlib.util
import os
import re
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PKG_ROOT = REPO_ROOT / "fl4write"
DOC_SUFFIXES = (".md", ".markdown")
# Directory trees that never hold repository documentation: version-control internals, local
# virtualenvs and build output, tool caches. Pruned so a virtualenv created inside a checkout
# cannot surface its own packaged docs as repository documentation.
SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", ".tox", ".venv", "venv", "node_modules", "__pycache__",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", "build", "dist",
})
MODULE_CMD_RE = re.compile(r"\bpython(?:3(?:\.\d+)?)?\s+-m\s+fl4write\.([A-Za-z_][A-Za-z0-9_.]*)")


def extract_documented_modules(text: str) -> list[str]:
    """Return unique `fl4write.<module>` names referenced via `python -m` in doc text."""
    seen: list[str] = []
    for match in MODULE_CMD_RE.finditer(text):
        mod = match.group(1)
        if mod not in seen:
            seen.append(mod)
    return seen


def resolve_module_entrypoint(module: str, pkg_root: Path = PKG_ROOT) -> Path | None:
    """Return the file backing `python -m fl4write.<module>` if it ships with a `__main__` entry point."""
    rel = Path(*module.split("."))
    file_mod = pkg_root / f"{rel}.py"
    pkg_main = pkg_root / rel / "__main__.py"
    if pkg_main.is_file():
        return pkg_main
    if file_mod.is_file():
        src = file_mod.read_text(encoding="utf-8")
        if re.search(r"""if\s+__name__\s*==\s*['"]__main__['"]\s*:""", src):
            return file_mod
    return None


def markdown_docs(root: Path) -> list[Path]:
    """Return every Markdown file under ``root``, at any depth, in a stable order."""
    docs: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        docs.extend(Path(dirpath, name) for name in sorted(filenames) if name.endswith(DOC_SUFFIXES))
    return docs


def documented_modules(root: Path) -> list[tuple[Path, str]]:
    """Return ``(doc, module)`` for every `python -m fl4write.<module>` command documented under ``root``."""
    pairs: list[tuple[Path, str]] = []
    for doc in markdown_docs(root):
        pairs.extend((doc, mod) for mod in extract_documented_modules(doc.read_text(encoding="utf-8")))
    return pairs


def documented_entrypoint_gaps(root: Path) -> list[str]:
    """Return ``"<doc>: fl4write.<module>"`` for each documented entry point that ``root``'s package cannot run."""
    pkg = root / "fl4write"
    return [
        f"{doc.relative_to(root).as_posix()}: fl4write.{mod}"
        for doc, mod in documented_modules(root)
        if resolve_module_entrypoint(mod, pkg) is None
    ]


def _git_tracked_markdown(root: Path) -> list[str] | None:
    """Return the Markdown paths git tracks under ``root``, or ``None`` when ``root`` is not a checkout."""
    if not (root / ".git").exists():
        return None
    listing = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z", "--", "*.md", "*.markdown"],
        capture_output=True, text=True, check=False,
    )
    return [path for path in listing.stdout.split("\0") if path] if listing.returncode == 0 else None


def test_readme_documented_entrypoints_ship_in_package():
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    modules = extract_documented_modules(readme)
    assert "cli" in modules, "README.md must document `python3 -m fl4write.cli`"
    for mod in modules:
        entry = resolve_module_entrypoint(mod)
        assert entry is not None, f"README.md documents `fl4write.{mod}`, but no runnable module exists"
        assert importlib.util.find_spec(f"fl4write.{mod}") is not None


def test_all_markdown_documented_entrypoints_ship_in_package():
    gaps = documented_entrypoint_gaps(REPO_ROOT)
    assert not gaps, "Documented `python -m fl4write.<module>` entry points missing from the package:\n" + "\n".join(gaps)
    documented = {mod for _, mod in documented_modules(REPO_ROOT)}
    assert documented, "no documented `python -m fl4write.<module>` command found in any Markdown file"
    not_importable = sorted(f"fl4write.{mod}" for mod in documented if importlib.util.find_spec(f"fl4write.{mod}") is None)
    assert not not_importable, f"Documented modules the installed package cannot import: {not_importable}"


def test_markdown_discovery_covers_every_tracked_file():
    """Ratchet: the tree walk must not lose a tracked Markdown file to a pruned directory.

    Outside a git checkout (an archive snapshot or an sdist) there is no tracked-file list to
    compare against; the walk then covers every Markdown file present and this test returns.
    """
    tracked = _git_tracked_markdown(REPO_ROOT)
    if tracked is None:
        return
    discovered = {doc.relative_to(REPO_ROOT).as_posix() for doc in markdown_docs(REPO_ROOT)}
    escaped = sorted(set(tracked) - discovered)
    assert not escaped, f"Tracked Markdown files the discovery walk skips (adjust SKIP_DIRS): {escaped}"


def test_regression_check_detects_missing_documented_module(tmp_path):
    """Unit proof of the two halves: command extraction, and resolution against a package on disk."""
    fake_pkg = tmp_path / "fl4write"
    fake_pkg.mkdir()
    (fake_pkg / "cli.py").write_text('if __name__ == "__main__":\n    raise SystemExit(0)\n', encoding="utf-8")
    (fake_pkg / "guardless.py").write_text("VALUE = 1\n", encoding="utf-8")
    (fake_pkg / "pkgcmd").mkdir()
    (fake_pkg / "pkgcmd" / "__main__.py").write_text("raise SystemExit(0)\n", encoding="utf-8")

    sample_readme = (
        "Usage: `python3 -m fl4write.cli config.yaml`\n"
        "Loop: `python3 -m fl4write.failure_loop --repo O/N --head abc`\n"
    )
    mods = extract_documented_modules(sample_readme)
    assert mods == ["cli", "failure_loop"]
    assert resolve_module_entrypoint("cli", fake_pkg) == fake_pkg / "cli.py"
    assert resolve_module_entrypoint("pkgcmd", fake_pkg) == fake_pkg / "pkgcmd" / "__main__.py"
    assert resolve_module_entrypoint("guardless", fake_pkg) is None  # ships, but `python -m` would do nothing
    assert resolve_module_entrypoint("failure_loop", fake_pkg) is None
    (fake_pkg / "parent").mkdir()
    (fake_pkg / "parent" / "__main__.py").write_text("raise SystemExit(0)\n", encoding="utf-8")
    assert resolve_module_entrypoint("parent.child", fake_pkg) is None  # the parent's guard does not cover the child


def test_regression_check_catches_absent_module_documented_in_nested_dir(tmp_path):
    """A command documented only in a nested directory is reported, and the report clears once it ships."""
    root = tmp_path / "repo"
    pkg = root / "fl4write"
    pkg.mkdir(parents=True)
    (pkg / "cli.py").write_text('if __name__ == "__main__":\n    raise SystemExit(0)\n', encoding="utf-8")
    (pkg / "guardless.py").write_text("VALUE = 1\n", encoding="utf-8")
    (root / "README.md").write_text("Usage: `python3 -m fl4write.cli config.yaml`\n", encoding="utf-8")
    assert documented_entrypoint_gaps(root) == []

    # Nesting shapes the first version of this check did not scan (it read only the repo root,
    # docs/ and tools/). A module file without a __main__ guard counts as not runnable.
    nested_docs = {
        root / "branding" / "BRANDING.md": "Brand kit: `python -m fl4write.brandkit`\n",
        root / "parked-forks" / "README.md": "Parked: `python3 -m fl4write.parked_tool`\n",
        root / "a" / "b" / "c" / "DEEP.md": "Deep: `python -m fl4write.deep_missing.sub`\n",
        root / "notes" / "GUARDLESS.md": "No-op: `python -m fl4write.guardless`\n",
    }
    for doc, text in nested_docs.items():
        doc.parent.mkdir(parents=True, exist_ok=True)
        doc.write_text(text, encoding="utf-8")
    # Tool trees inside the checkout are not documentation and must not be reported.
    for junk in (root / ".venv" / "lib" / "site-packages" / "dep" / "USAGE.md", root / ".pytest_cache" / "README.md"):
        junk.parent.mkdir(parents=True, exist_ok=True)
        junk.write_text("`python -m fl4write.venv_only`\n", encoding="utf-8")

    gaps = documented_entrypoint_gaps(root)
    assert set(gaps) == {
        "branding/BRANDING.md: fl4write.brandkit",
        "parked-forks/README.md: fl4write.parked_tool",
        "a/b/c/DEEP.md: fl4write.deep_missing.sub",
        "notes/GUARDLESS.md: fl4write.guardless",
    }
    assert len(gaps) == len(nested_docs)  # every documented command is reported exactly once

    # Positive control: a gap clears only once its module really ships with an entry point
    # (at the documented depth: `deep_missing.sub`, not its parent package).
    (pkg / "brandkit.py").write_text('if __name__ == "__main__":\n    raise SystemExit(0)\n', encoding="utf-8")
    (pkg / "deep_missing").mkdir()
    (pkg / "deep_missing" / "sub.py").write_text('if __name__ == "__main__":\n    raise SystemExit(0)\n', encoding="utf-8")
    (pkg / "guardless.py").write_text('if __name__ == "__main__":\n    raise SystemExit(0)\n', encoding="utf-8")
    assert documented_entrypoint_gaps(root) == ["parked-forks/README.md: fl4write.parked_tool"]
