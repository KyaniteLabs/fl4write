"""Regression checks that documented `python -m fl4write.<module>` entry points ship in the package."""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PKG_ROOT = REPO_ROOT / "fl4write"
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


def _doc_files() -> list[Path]:
    docs: list[Path] = []
    for base in (REPO_ROOT, REPO_ROOT / "docs", REPO_ROOT / "tools"):
        if not base.is_dir():
            continue
        pattern = "*.md" if base == REPO_ROOT else "**/*.md"
        for path in sorted(base.glob(pattern)):
            if path not in docs:
                docs.append(path)
    return docs


def test_readme_documented_entrypoints_ship_in_package():
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    modules = extract_documented_modules(readme)
    assert "cli" in modules, "README.md must document `python3 -m fl4write.cli`"
    for mod in modules:
        entry = resolve_module_entrypoint(mod)
        assert entry is not None, f"README.md documents `fl4write.{mod}`, but no runnable module exists"
        assert importlib.util.find_spec(f"fl4write.{mod}") is not None


def test_all_markdown_documented_entrypoints_ship_in_package():
    missing: list[str] = []
    for doc in _doc_files():
        text = doc.read_text(encoding="utf-8")
        for mod in extract_documented_modules(text):
            if resolve_module_entrypoint(mod) is None or importlib.util.find_spec(f"fl4write.{mod}") is None:
                missing.append(f"{doc.relative_to(REPO_ROOT)}: fl4write.{mod}")
    assert not missing, "Documented `python -m fl4write.<module>` entry points missing:\n" + "\n".join(missing)


def test_regression_check_detects_missing_documented_module(tmp_path):
    fake_pkg = tmp_path / "fl4write"
    fake_pkg.mkdir()
    (fake_pkg / "cli.py").write_text('if __name__ == "__main__":\n    raise SystemExit(0)\n', encoding="utf-8")

    sample_readme = (
        "Usage: `python3 -m fl4write.cli config.yaml`\n"
        "Loop: `python3 -m fl4write.failure_loop --repo O/N --head abc`\n"
    )
    mods = extract_documented_modules(sample_readme)
    assert mods == ["cli", "failure_loop"]
    assert resolve_module_entrypoint("cli", fake_pkg) == fake_pkg / "cli.py"
    assert resolve_module_entrypoint("failure_loop", fake_pkg) is None
