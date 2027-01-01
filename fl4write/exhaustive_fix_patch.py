"""Local half of the exhaustive fix lane: model patch -> validated, proved commit.

Everything here runs BEFORE any forge contact: it obtains the single bounded
model patch, validates it, proves it red-then-green in disposable clones and
commits exactly the tested tree. Publication, the protected-merge gate and the
merge itself stay in ``exhaustive_fix``.

Git, clone and model calls resolve through ``exhaustive_fix`` at call time
(``seams._git`` etc.): those are the lane's monkeypatched seams, and ``_git``
carries the E1 outbound push guard.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import re
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Callable

from .config import RepoConfig
from .telemetry import TelemetryCustodyError
from .writeguard import OutOfBoundsWrite

log = logging.getLogger("fl4write.exhaustive_fix_patch")

_MAX_PATCH_FILE_BYTES = 1_000_000


class FixError(RuntimeError):
    """A contained fix failure."""


def _git_paths(args: list[str], tree: Path) -> set[str]:
    """Read literal Git paths without display quoting or line/space loss."""
    from . import exhaustive_fix as seams

    return {path for path in seams._git([args[0], "-z", *args[1:]], tree).split("\0") if path}


def _changed_paths(tree: Path) -> set[str]:
    return (_git_paths(["diff", "--name-only", "HEAD", "--"], tree)
            | _git_paths(["ls-files", "--others", "--exclude-standard"], tree))


def _safe_path(raw: object) -> str:
    if not isinstance(raw, str) or not raw or raw.startswith(("/", "\\")) \
            or "\\" in raw or ".." in Path(raw).parts \
            or any(ord(c) < 0x20 for c in raw):
        raise FixError("model returned an unsafe patch path")
    if any(part.casefold().rstrip(" .") == ".git" for part in Path(raw).parts):
        raise FixError("repository metadata cannot be patched")
    return raw


def _checked_tree_path(tree: Path, rel: str, *, require_safe_path: bool = True) -> Path:
    """Resolve `rel` inside `tree`, rejecting any symlink component or `.git` target."""
    if require_safe_path:
        _safe_path(rel)
    elif not isinstance(rel, str) or not rel or rel.startswith(("/", "\\")) or ".." in Path(rel).parts:
        raise FixError(f"unsafe tree path: {rel!r}")
    root = tree.resolve()
    cur = tree
    for part in Path(rel).parts:
        cur = cur / part
        if cur.is_symlink():
            raise FixError(f"refusing symlink path component in {rel!r}")
    resolved = cur.resolve()
    try:
        rel_resolved = resolved.relative_to(root)
    except ValueError as exc:
        raise FixError(f"patch path escapes tree: {rel!r}") from exc
    if any(part.casefold().rstrip(" .") == ".git" for part in rel_resolved.parts):
        raise FixError(f"repository metadata cannot be accessed: {rel!r}")
    return resolved


def _write_file(tree: Path, rel: str, content: str) -> None:
    resolved = _checked_tree_path(tree, rel)
    resolved.parent.mkdir(parents=True, exist_ok=True)
    resolved.write_text(content, encoding="utf-8")


def _parse_patch(raw: str, sources: dict[str, str] | None = None) -> tuple[dict[str, str], set[str]]:
    def unique_keys(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"duplicate JSON key {key!r}")
            obj[key] = value
        return obj

    # Remove only explicit OUTER wrappers. Searching the entire response for
    # reasoning tags also edits literal source strings inside valid JSON.
    text = raw.strip()
    preamble = re.match(r"<think\b[^>]*>.*?</think\s*>", text, flags=re.DOTALL | re.IGNORECASE)
    if preamble:
        text = text[preamble.end():].strip()
    fence = re.fullmatch(r"```(?:json)?[ \t]*\r?\n(.*)\r?\n```[ \t]*",
                         text, flags=re.DOTALL | re.IGNORECASE)
    if fence:
        text = fence.group(1)
    # Complete decoding rejects trailing/multiple envelopes, incomplete
    # wrappers and arbitrary prose instead of guessing at embedded objects.
    obj = json.loads(text, object_pairs_hook=unique_keys)
    return _validate_patch(obj, sources)


def _apply_edit(content: str, edit: object) -> str:
    """Apply one exact replacement whose ``old`` fragment occurs exactly once."""
    if (not isinstance(edit, dict) or set(edit) != {"old", "new"}
            or not isinstance(edit["old"], str) or not edit["old"]
            or not isinstance(edit["new"], str)
            or content.find(edit["old"]) < 0
            or content.find(edit["old"]) != content.rfind(edit["old"])):
        raise FixError("model edit must match exactly one current source fragment")
    return content.replace(edit["old"], edit["new"], 1)


def _apply_edits(path: str, edits: object, sources: dict[str, str] | None) -> str:
    """Rebuild a supplied source from 1-64 sequential exact replacements."""
    if (sources is None or path not in sources or not isinstance(edits, list)
            or not 1 <= len(edits) <= 64):
        raise FixError("model edits require a supplied source and 1-64 replacements")
    content = sources[path]
    for edit in edits:
        content = _apply_edit(content, edit)
        if len(content.encode()) > _MAX_PATCH_FILE_BYTES:
            raise FixError(f"model patch file is too large: {path}")
    return content


def _validate_patch(obj: object, sources: dict[str, str] | None = None) -> tuple[dict[str, str], set[str]]:
    """Validate parsed patch data without treating source strings as model prose."""
    if not isinstance(obj, dict):
        raise FixError("model patch must be an object")
    rows = obj.get("files")
    if not isinstance(rows, list) or len(rows) < 2 or len(rows) > 24:
        raise FixError("model patch must contain 2-24 files")
    files: dict[str, str] = {}
    regressions: set[str] = set()
    for row in rows:
        if not isinstance(row, dict) or set(row) not in (
                {"path", "content", "regression"}, {"path", "edits", "regression"}):
            raise FixError("model patch row has an invalid shape")
        path = _safe_path(row["path"])
        content = _apply_edits(path, row["edits"], sources) if "edits" in row else row["content"]
        regression = row["regression"]
        if path in files or not isinstance(content, str) or not isinstance(regression, bool):
            raise FixError("model patch contains a duplicate or malformed file")
        if len(content.encode()) > _MAX_PATCH_FILE_BYTES:
            raise FixError(f"model patch file is too large: {path}")
        files[path] = content
        if regression:
            regressions.add(path)
    if not regressions or regressions == set(files):
        raise FixError("patch must contain regression and implementation files")
    return files, regressions


def _model_patch(config: RepoConfig, reviewed_head: str,
                 findings: list[dict], tree: Path) -> tuple[dict[str, str], set[str]]:
    from . import exhaustive_fix as seams
    from .analyzer import _call_model
    from .law import SYSTEM_PROMPT_ADDENDUM

    bounded = json.dumps(findings, sort_keys=True)
    if len(bounded.encode()) > 256_000:
        raise FixError("findings exceed the bounded model prompt")
    sources: dict[str, str] = {}
    source_bytes = 0
    paths = set()
    for finding in findings:
        if not isinstance(finding, dict) or "path" not in finding:
            raise FixError("every finding must name a source path")
        paths.add(_safe_path(finding["path"]))
    # README may contain machine-checked suite counts or execution instructions.
    readme = tree / "README.md"
    if readme.is_file() and not readme.is_symlink():
        paths.add("README.md")
    # Cycle-6: the model must see exactly the reviewed bytes — uncommitted
    # edits in a finding file at the reviewed HEAD used to flow into the
    # prompt while proofs ran against clean clones. Fail closed. Non-repo
    # trees (fixture dirs, tarball extractions) have no baseline to compare
    # against and keep the old behavior.
    try:
        dirty = seams._git(["status", "--porcelain", "--", *sorted(paths)], tree)
    except FixError as exc:
        if "not a git repository" not in str(exc):
            raise
        dirty = ""
    if dirty.strip():
        raise FixError("finding sources have uncommitted changes at the reviewed head")
    for path in sorted(paths):
        resolved = _checked_tree_path(tree, path)
        if not resolved.is_file():
            raise FixError(f"finding source is not a regular file: {path}")
        try:
            content = resolved.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise FixError(f"finding source is unreadable text: {path}") from exc
        source_bytes += len(content.encode())
        if source_bytes > 512_000:
            raise FixError("finding sources exceed the bounded model prompt")
        sources[path] = content
    prompt = json.dumps({
        "repo": config.repo,
        "reviewed_head": reviewed_head,
        "findings": findings,
        "sources": sources,
        "repository_laws": config.review,
        "instruction": "Use exact old/new replacements for supplied existing files; complete contents for new regression files.",
        "verification": "Preserve existing tests and their assertions. If adding tests changes machine-checked README counts, update those counts as part of the repair.",
    }, sort_keys=True)
    system = (
        "You are a bounded code repairer. Return JSON only: "
        '{"files":[{"path":"existing.py","edits":[{"old":"exact unique source fragment",'
        '"new":"replacement"}],"regression":false},'
        '{"path":"tests/test_fix.py","content":"complete new test file contents",'
        '"regression":true}]}. Each row has exactly three keys: path, regression, '
        'and either edits or content. Never add other keys or combine edits and content. '
        'Use edits for ALL supplied existing files, including README; use content only '
        'for new files. The regression value must be a JSON boolean. '
        'Edits apply sequentially and each old fragment must match exactly once. '
        'Include multiple files, at least one regression '
        "test and at least one implementation file. Never return commands, diffs, "
        "symlinks, binary data, deletions, or paths outside the repository.\n\n"
        + SYSTEM_PROMPT_ADDENDUM
    )
    return _parse_patch(_call_model(config.model, prompt, system=system), sources)


def _clone_at(source: Path, destination: Path, sha: str) -> None:
    from . import exhaustive_fix as seams

    seams._git(["clone", "--no-local", "--no-checkout", "--", str(source.resolve()),
                str(destination)])
    seams._git(["checkout", "--detach", sha], destination)
    if seams._git(["rev-parse", "HEAD"], destination) != sha:
        raise FixError("hardened clone did not resolve the reviewed SHA")


def _tree_hash(tree: Path) -> str:
    from . import exhaustive_fix as seams

    return seams._git(["write-tree"], tree)


def _assert_index_matches_worktree(tree: Path, paths: set[str]) -> None:
    from . import exhaustive_fix as seams

    for path in sorted(paths):
        raw_blob = seams._git(["hash-object", "--no-filters", "--", path], tree)
        staged_blob = seams._git(["rev-parse", ":" + path], tree)
        if raw_blob != staged_blob:
            raise FixError("staged source bytes differ from the tested worktree")


def _source_hashes(tree: Path, paths: set[str]) -> dict[str, str]:
    result = {}
    for path in sorted(paths):
        resolved = _checked_tree_path(tree, path, require_safe_path=False)
        if not resolved.is_file():
            raise FixError("tested source is missing or is a symlink")
        result[path] = hashlib.sha256(resolved.read_bytes()).hexdigest()
    return result


def _verify_unchanged(command, tree, junit, timeout, verify_suite, paths):
    before = _source_hashes(tree, paths)
    try:
        return verify_suite(command, tree, junit, timeout)
    finally:
        in_flight = sys.exception()
        try:
            mutated = _source_hashes(tree, paths) != before  # fl4write: allow-MP1: FixError/OSError caught immediately below without replacing an in-flight guard
        except (FixError, OSError) as exc:
            if in_flight is not None:
                log.warning("source integrity check failed while unwinding %s: %s", type(in_flight).__name__, exc)  # fl4write: allow-MP1: type().__name__ logging on caught in-flight exception cannot raise
            else:
                raise FixError(f"source integrity check failed after test execution: {exc}") from exc  # fl4write: allow-MP1: reached only when no exception is in flight (in_flight is None above)
        else:
            if mutated:
                if in_flight is not None:
                    log.warning("test execution mutated source or regression files while unwinding %s",
                                type(in_flight).__name__)  # fl4write: allow-MP1: type().__name__ logging on caught in-flight exception cannot raise
                else:
                    raise FixError("test execution mutated source or regression files")  # fl4write: allow-MP1: reached only when no exception is in flight (in_flight is None above)


def _assert_not_overwriting_existing_test(path: str, tracked: set[str], regressions: set[str]) -> None:
    if path not in regressions or path not in tracked:
        return
    if "tests" in [p.casefold() for p in Path(path).parts] or Path(path).name.casefold() == "conftest.py":
        raise FixError(f"refusing to overwrite existing test or conftest file: {path}")


def _verify_red_pin(test_command: list[str], pin_only: Path, red_path: Path,
                    test_timeout: int, verify_suite: Callable,
                    watched: set[str], baseline_ids: set[str]) -> set[str]:
    try:
        _verify_unchanged(test_command, pin_only, red_path, test_timeout, verify_suite, watched)
    except (OutOfBoundsWrite, TelemetryCustodyError):
        raise  # the law: these propagate as themselves, never wrapped into a FixError
    except Exception as exc:
        from .exhaustive_core import NonGreen, _junit
        from .junit_parse import read_safe_xml_root

        if not isinstance(exc, NonGreen):
            raise FixError("regression proof unavailable; runner failure is not a red pin") from exc
        red_ids, green, _ = _junit(red_path)
        root, _raw = read_safe_xml_root(red_path)
        has_fail, has_err, has_skip = _junit_outcome_flags(root)
        if green or not has_fail or has_err or has_skip or not baseline_ids.issubset(red_ids):
            raise FixError("regression proof needs assertion failures and the complete baseline") from exc
        return set(red_ids) - baseline_ids
    raise FixError("regression pins did not fail on the original source")


def _prove_patch(source: Path, reviewed_head: str, files: dict[str, str],
                 regressions: set[str], test_command: list[str], evidence_dir: Path,
                 verify_suite: Callable, test_timeout: int = 1800, *,
                 work_root: Path) -> tuple[Path, set[str], str, set[str]]:
    from . import exhaustive_fix as seams

    baseline, pin_only, fixed = (work_root / n for n in ("baseline", "pin-only", "fixed"))
    for tree in (baseline, pin_only, fixed):
        seams._clone_at(source, tree, reviewed_head)
    tracked = _git_paths(["ls-files"], baseline)
    evidence_dir.mkdir(parents=True, exist_ok=True)
    for stale_name in ("baseline.xml", "regression-red.xml", "fixed-green.xml"):
        (evidence_dir / stale_name).unlink(missing_ok=True)
    baseline_ids_raw, _ = _verify_unchanged(test_command, baseline,
                                            evidence_dir / "baseline.xml", test_timeout, verify_suite, tracked)
    baseline_ids = set(baseline_ids_raw)
    for path in regressions:
        _assert_not_overwriting_existing_test(path, tracked, regressions)
        _write_file(pin_only, path, files[path])
    new_pin_ids = _verify_red_pin(
        test_command, pin_only, evidence_dir / "regression-red.xml",
        test_timeout, verify_suite, tracked | regressions, baseline_ids,
    )
    for path, content in files.items():
        _assert_not_overwriting_existing_test(path, tracked, regressions)
        _write_file(fixed, path, content)
    test_ids_raw, junit_hash = _verify_unchanged(test_command, fixed,
                                                 evidence_dir / "fixed-green.xml", test_timeout,
                                                 verify_suite, tracked | set(files))
    test_ids = set(test_ids_raw)
    if not baseline_ids or not baseline_ids.issubset(test_ids):
        raise FixError("full test baseline was not preserved")
    if new_pin_ids and not new_pin_ids.issubset(test_ids):
        raise FixError("new regression test IDs missing from fixed green suite")
    return fixed, test_ids, junit_hash, baseline_ids


def _junit_outcome_flags(root: ET.Element) -> tuple[bool, bool, bool]:
    """Namespace-aware scan for testcase failure/error/skipped elements."""
    def _local(tag: str) -> str:
        return tag.rsplit("}", 1)[-1] if "}" in tag else tag

    has_fail = has_err = has_skip = False
    for el in root.iter():
        if _local(el.tag) != "testcase":
            continue
        for child in el:
            name = _local(child.tag)
            if name == "failure":
                has_fail = True
            elif name == "error":
                has_err = True
            elif name == "skipped":
                has_skip = True
    return has_fail, has_err, has_skip


def _commit_tested_patch(fixed: Path, files: dict[str, str], reviewed_head: str) -> tuple[set[str], str]:
    """Commit exactly the tested tree; return (changed paths, commit SHA)."""
    from . import exhaustive_fix as seams

    changed = _changed_paths(fixed)
    if changed != set(files):
        raise FixError(
            "tested patch paths differ from the structured model patch: "
            f"changed={sorted(changed)!r} expected={sorted(files)!r}")
    seams._git(["add", "--", *sorted(files)], fixed)
    _assert_index_matches_worktree(fixed, set(files))
    tested_tree = _tree_hash(fixed)
    commit_time = seams._git(["show", "-s", "--format=%ct", reviewed_head], fixed) + " +0000"
    seams._git(["-c", "user.name=fl4write bot", "-c", "user.email=fl4write@invalid",
                "-c", "commit.gpgsign=false",
                "commit", "-m", f"fix: exhaustive findings at {reviewed_head[:12]}"], fixed,
               env={"GIT_AUTHOR_DATE": commit_time, "GIT_COMMITTER_DATE": commit_time})
    commit_sha = seams._git(["rev-parse", "HEAD"], fixed)
    if seams._git(["rev-parse", "HEAD^{tree}"], fixed) != tested_tree:
        raise FixError("committed tree differs from the tested patch")
    return changed, commit_sha


def _patch_request_sha(config, reviewed_head, findings, test_command=None) -> str:
    request = {"head": reviewed_head, "findings": findings,
               "config": config.model_dump(mode="json"), "test_command": test_command or []}
    return hashlib.sha256(json.dumps(request, sort_keys=True).encode()).hexdigest()


def _save_prepared_patch(config, reviewed_head, findings, evidence_dir: Path,
                         test_command, files: dict[str, str], regressions: set[str]) -> None:
    request_sha = _patch_request_sha(config, reviewed_head, findings, test_command)
    patch: dict[str, Any] = {"files": [{"path": p, "content": text, "regression": p in regressions}
                                       for p, text in sorted(files.items())]}
    _validate_patch(patch)
    evidence_dir.mkdir(parents=True, exist_ok=True)
    path = evidence_dir / "prepared-patch.json"
    fd, tmp_name = tempfile.mkstemp(prefix=".prepared-patch-", suffix=".tmp", dir=evidence_dir)
    temporary = Path(tmp_name)
    try:
        os.fchmod(fd, 0o400)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump({"reviewed_head": reviewed_head, "request_sha256": request_sha,
                       "patch": patch}, stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(path)
    except BaseException:  # fl4write: allow-MP1: unlinks temp file (OSError suppressed) then bare re-raise preserves guard identity
        with contextlib.suppress(OSError):
            temporary.unlink(missing_ok=True)
        raise


def _prepared_patch(config, reviewed_head, findings, repo, evidence_dir,
                    test_command=None, *, persist: bool = True):
    """Reuse the exact model patch on pending-PR retries."""
    from . import exhaustive_fix as seams

    path = evidence_dir / "prepared-patch.json"
    request_sha = _patch_request_sha(config, reviewed_head, findings, test_command)
    if path.exists():
        saved = json.loads(path.read_bytes())
        if saved.get("reviewed_head") != reviewed_head or saved.get("request_sha256") != request_sha:
            raise FixError("prepared patch belongs to another repair request")
        return _validate_patch(saved["patch"])
    files, regressions = seams._model_patch(config, reviewed_head, findings, repo)
    if persist:
        _save_prepared_patch(config, reviewed_head, findings, evidence_dir, test_command, files, regressions)
    return files, regressions
