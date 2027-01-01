"""Failure loop — one failure in, one fix PR out, no human step between.

The mechanized chain this module owns:

    observed failure            run the failing command at the exact head
      -> telemetry event        append one JSONL line to FL4WRITE_TELEMETRY
      -> registry row           append one row to BUG-SMELL-REGISTRY.md
      -> regression test        generate a test pinned to head SHA + command
      -> fix PR                 hand the failing file to the existing fix lane

Design contracts (Product decision 2026-11-11, card E3):

- The registry is GENERATED and append-only from telemetry. The hand-written
  history above ``GENERATED_MARKER`` is frozen; rows are only ever appended
  below it. Rows are never rewritten or sorted.
- One row per event: timestamp, kind (``test_failure`` | ``guard_refusal`` |
  ``merge_blocked``), repo, full head SHA, command, node id, event id and the
  first 40 lines of scrubbed output.
- ``guard_refusal`` rows are record-only. They can never produce a fix; the
  guard/auth/merge classifier belongs to card E2 (``fix_allowed`` refuses
  here as a second belt).
- The fix itself is written by the EXISTING fix lane (``executor.attempt_fix``
  — model patch, sandboxed tests, bot-authored PR). This module only feeds it
  the failing file and the generated evidence.
- Secret scrubbing is the project scrubber (``scrub.redact_credentials``);
  it runs on the failure output before the output touches telemetry, the
  registry or the transcript. Structured metadata (repo, SHA, command) is
  validated, never free-form.

CLI (one command = the whole loop)::

    python3 -m fl4write.failure_loop \
        --repo KyaniteLabs/fl4write --head <sha> \
        --cmd "python3 -m pytest tests/test_x.py -q --tb=line" \
        --branch selftest/failure-loop --config fl4write.fl4write.yaml \
        --model-endpoint https://api.deepinfra.com/v1/openai/chat/completions \
        --model deepseek-ai/DeepSeek-V4-Flash-0731 \
        --model-key-env CODESITTER_DEEPSEEK_KEY \
        --transcript transcript.json

``--guard-refusal --detail "..."`` records a guardrail row and stops with no
fix PR. ``--no-push`` is the local/unit-test path: event + registry + test on
disk, no network writes.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Iterable

from . import mergepolicy, scrub, telemetry, writeguard
from .config import RepoConfig, load_config
from .models import Finding, PullRequest
import contextlib

EVENT_KINDS = ("test_failure", "guard_refusal", "merge_blocked")
OUTPUT_LINE_CAP = 40
GENERATED_MARKER = "<!-- fl4write:generated-rows:begin -->"
GENERATED_TITLE = "## Generated failure rows (append-only, from telemetry)"
HISTORY_NOTE = (
    "> **FROZEN HISTORY.** Everything above the generated-rows marker is the\n"
    "> hand-written record and is never edited again. New rows are generated\n"
    "> from telemetry by `fl4write/failure_loop.py`, one per failure event,\n"
    "> and appended below the marker. Only `failure_loop` writes here.\n"
)
PROTECTED_TOKENS = ("guard", "auth", "merge")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_FAILED_RE = re.compile(r"^FAILED\s+(\S+)", re.MULTILINE)
# Host absolute paths carry the runner's username/layout into a public
# registry row; collapse them to ~ before the row is written.
_HOST_PATH_RE = re.compile(r"(?<![\w/])/(?:home|Users)/[^/\s'\"<>]+")
_WIN_HOME_RE = re.compile(r'[A-Za-z]:\\Users\\[^\\\s"<>]+')


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def default_registry_path() -> Path:
    """The registry that ships next to the installed package (repo root)."""
    return Path(__file__).resolve().parent.parent / "BUG-SMELL-REGISTRY.md"


def scrub_output(output: str, exact_secrets: Iterable[str] = ()) -> list[str]:
    """First ``OUTPUT_LINE_CAP`` lines of the failure output, scrubbed.

    The project scrubber redacts credential-shaped runs; exact secret values
    forwarded into the failing command are additionally removed verbatim, so
    a value without a recognizable shape can never ride into the sink.
    """
    text = scrub.controls(output)
    text = scrub.redact_credentials(text)
    text = _HOST_PATH_RE.sub("~", text)
    text = _WIN_HOME_RE.sub("~", text)
    for value in exact_secrets:
        if value and len(value) >= 8:
            text = text.replace(value, "[scrubbed-secret]")
    return text.splitlines()[:OUTPUT_LINE_CAP]


def protected_path(path: str) -> bool:
    """True when a path's parts name a guard/auth/merge surface or match the configured merge policy.

    Fails closed when ``FL4WRITE_PROTECTED_PATHS`` is unset or unreadable.
    """
    parts = [p.lower() for p in Path(path).parts]
    if any(tok in part for part in parts for tok in PROTECTED_TOKENS):
        return True
    if not os.environ.get(mergepolicy.POLICY_ENV, "").strip():
        return True
    try:
        patterns = mergepolicy.load_protected_paths()
        if any(mergepolicy._matches(path, pat) for pat in patterns):
            return True
    except mergepolicy.PolicyUnavailable:
        return True
    return False


def _inline(value: str) -> str:
    """One-line, backtick-safe rendering for the registry row."""
    return " ".join(str(value).replace("`", "'").split())


def _doc_safe(value: str) -> str:
    """Single-line docstring-safe text: prevents triple-quote breakout code injection."""
    s = " ".join(scrub.controls(str(value)).split())
    return s.replace("\\", "\\\\").replace('"""', '\\"\\"\\"')


@dataclass
class FailureEvent:
    event_id: str
    ts: str
    kind: str
    repo: str
    head_sha: str
    cmd: str
    branch: str = ""
    node_id: str = ""
    detail: str = ""
    guardrail: bool = False
    output: list[str] | None = None

    @property
    def path(self) -> str:
        """The failing file, when the event carries a pytest node id."""
        if "::" in self.node_id:
            return self.node_id.split("::", 1)[0]
        return ""

    def as_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["output"] = list(self.output or [])
        return data

    def telemetry_fields(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "repo": self.repo,
            "head": self.head_sha,
            "cmd": self.cmd,
            "branch": self.branch,
            "node_id": self.node_id,
            "detail": self.detail,
            "guardrail": self.guardrail,
            "output": list(self.output or []),
        }


def _valid_node_id(node_id: str) -> bool:
    if not node_id:
        return True
    if not node_id.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in node_id):
        return False
    file_part = node_id.split("::", 1)[0]
    if file_part.startswith(("/", "\\")) or "\\" in file_part or ".." in Path(file_part).parts:
        return False
    return True


def record_failure(
    *,
    kind: str,
    repo: str,
    head_sha: str,
    cmd: str,
    output: str,
    branch: str = "",
    node_id: str = "",
    detail: str = "",
    exact_secrets: Iterable[str] = (),
    registry_path: Path | str | None = None,
    emit: Callable[..., None] | None = None,
) -> FailureEvent:
    """Append the telemetry event and the generated registry row.

    Raises on malformed structured metadata (kind/repo/SHA/node_id) — a row
    that cannot name its target is not evidence. Scrubbing happens before
    either sink sees the output.
    """
    if kind not in EVENT_KINDS:
        raise ValueError(f"unknown failure kind {kind!r}; expected one of {EVENT_KINDS}")
    if not writeguard._valid_repo_name(repo):
        raise ValueError(f"repo must be owner/name, got {repo!r}")
    if not _SHA_RE.fullmatch(head_sha or ""):
        raise ValueError(f"head_sha must be a full 40-hex commit SHA, got {head_sha!r}")
    node = node_id or ""
    if not node:
        match = _FAILED_RE.search(output or "")
        node = match.group(1) if match else ""
    if not _valid_node_id(node):
        raise ValueError(f"unsafe pytest node_id: {scrub.redact_credentials(node)!r}")
    node = scrub.redact_credentials(scrub.controls(node))
    for value in exact_secrets:
        if value and len(value) >= 8:
            node = node.replace(value, "[scrubbed-secret]")
    ts = _now()
    event_id = hashlib.sha256(
        f"{ts}|{kind}|{repo}|{head_sha}|{cmd}|{node}".encode("utf-8")
    ).hexdigest()[:16]
    event = FailureEvent(
        event_id=event_id,
        ts=ts,
        kind=kind,
        repo=repo,
        head_sha=head_sha,
        cmd=cmd,
        branch=branch,
        node_id=node,
        detail=_inline(scrub.redact_credentials(detail)) if detail else "",
        guardrail=kind == "guard_refusal",
        output=scrub_output(output or "", exact_secrets),
    )
    (emit or telemetry.emit)(kind, **event.telemetry_fields())
    append_registry_row(event, registry_path)
    return event


def render_registry_row(event: FailureEvent) -> str:
    """One append-only registry row, ending with a newline."""
    flags = " `guardrail`" if event.guardrail else ""
    line = (
        f"- {event.ts} `{event.kind}`{flags} {event.repo}@{event.head_sha}"
        f" — cmd `{_inline(event.cmd)}` — event `{event.event_id}`"
    )
    if event.node_id:
        line += f" — node `{_inline(event.node_id)}`"
    if event.detail:
        line += f" — {event.detail}"
    body = "\n".join(f"  {ln}" for ln in (event.output or []))
    max_ticks = max((len(run) for run in re.findall(r"`+", body)), default=0)
    fence = "`" * max(3, max_ticks + 1)
    return f"{line}\n\n  {fence}text\n{body}\n  {fence}\n"


def append_registry_row(event: FailureEvent, registry_path: Path | str | None = None) -> Path:
    """Append one row under an exclusive file lock. Creates the frozen header + marker once."""
    path = Path(registry_path) if registry_path is not None else default_registry_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+", encoding="utf-8") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            fh.seek(0)
            current = fh.read()
            if not current:
                fh.write(f"# BUG-SMELL-REGISTRY\n\n{HISTORY_NOTE}\n{GENERATED_MARKER}\n{GENERATED_TITLE}\n")
            elif GENERATED_MARKER not in current:
                fh.write(f"\n{HISTORY_NOTE}\n{GENERATED_MARKER}\n{GENERATED_TITLE}\n")
            fh.write(render_registry_row(event))
            fh.flush()
        finally:
            with contextlib.suppress(OSError):  # a cleanup must never replace the in-flight exception
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    return path


def fix_allowed(event: FailureEvent) -> tuple[bool, str]:
    """The loop's own rail: which events may ever produce a fix PR?

    Guardrail events are record-only by Product decision; guard/auth/merge
    paths are E2's classifier. This is a belt on top of E1/E2, not their code.
    """
    if event.kind == "guard_refusal":
        return False, "guardrail event — record-only; guard/auth/merge fixes belong to the E2 classifier"
    if event.kind != "test_failure":
        return False, f"{event.kind} events are recorded, never fixed by this loop"
    if not event.path:
        return False, "no failing file path in the event"
    if protected_path(event.path):
        return False, f"protected path {event.path!r} — guard/auth/merge changes need the E2 path"
    return True, ""


def regression_test_source(event: FailureEvent) -> str:
    """Generate the regression test pinned to this event's head SHA + command.

    ``test_failure``: a test that re-runs exactly the recorded failing node —
    red again means the failure came back at the same identity.
    ``guard_refusal``: a negative test proving the loop refuses to fix it.
    """
    header = (
        '"""Generated by fl4write.failure_loop — do not hand-edit.\n\n'
        f"event_id: {_doc_safe(event.event_id)}\n"
        f"kind: {_doc_safe(event.kind)}\n"
        f"repo: {_doc_safe(event.repo)}\n"
        f"head_sha: {_doc_safe(event.head_sha)}\n"
        f"failing_command: {_doc_safe(event.cmd)}\n"
        f"node_id: {_doc_safe(event.node_id)}\n"
        f"generated_at: {_doc_safe(event.ts)}\n"
        '"""\n\n'
        "from __future__ import annotations\n\n"
    )
    event_dict = {
        "event_id": event.event_id,
        "ts": event.ts,
        "kind": event.kind,
        "repo": event.repo,
        "head_sha": event.head_sha,
        "cmd": event.cmd,
        "branch": event.branch,
        "node_id": event.node_id,
        "detail": event.detail,
        "guardrail": event.guardrail,
        "output": list(event.output or []),
    }
    body = (
        f"EVENT = {event_dict!r}\n\n"
    )
    if event.kind == "guard_refusal":
        body += (
            "def test_guardrail_event_never_generates_a_fix():\n"
            '    """A guardrail refusal is a row, never a fix target."""\n'
            "    from fl4write import failure_loop\n\n"
            "    event = failure_loop.FailureEvent(**EVENT)\n"
            "    allowed, reason = failure_loop.fix_allowed(event)\n"
            "    assert allowed is False\n"
            '    assert "guardrail" in reason\n'
        )
    elif event.kind == "test_failure":
        if not event.node_id or not _valid_node_id(event.node_id):
            raise ValueError(
                "cannot generate a regression test: the event has no safe failing pytest node id")
        body += (
            "import subprocess\n"
            "import sys\n"
            "from pathlib import Path\n\n"
            "REPO_ROOT = Path(__file__).resolve().parents[1]\n\n\n"
            "def test_recorded_failure_stays_fixed():\n"
            '    """Re-run the exact node that failed at the recorded head."""\n'
            '    out = subprocess.run(\n'
            '        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--", EVENT["node_id"]],\n'
            "        cwd=REPO_ROOT, capture_output=True, text=True, timeout=900,\n"
            "    )\n"
            '    assert out.returncode == 0, (\n'
            '        f"previously failing node {EVENT[\'node_id\']} is red again "\n'
            '        f"({EVENT[\'kind\']} at {EVENT[\'head_sha\']}, cmd: {EVENT[\'cmd\']}):\\n"\n'
            "        f\"{out.stdout[-4000:]}\"\n"
            "    )\n"
        )
    else:
        body += (
            "def test_merge_blocked_is_recorded_not_fixed():\n"
            "    from fl4write import failure_loop\n\n"
            "    event = failure_loop.FailureEvent(**EVENT)\n"
            "    allowed, _reason = failure_loop.fix_allowed(event)\n"
            "    assert allowed is False\n"
        )
    return header + body


def write_regression_test(event: FailureEvent, root: Path | str) -> Path:
    """Write the generated test into ``root`` (a checkout) and return its path."""
    root = Path(root)
    dest = root / "tests" / f"test_regression_failure_{event.event_id}.py"
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(regression_test_source(event), encoding="utf-8")
    return dest


def open_fix_pr(event: FailureEvent, config: RepoConfig, *, base: str | None = None,
                head: str | None = None) -> dict[str, Any]:
    """Hand the failing file to the EXISTING fix lane and return its result."""
    allowed, reason = fix_allowed(event)
    if not allowed:
        return {"status": "blocked", "reason": reason, "pr_url": None, "pr_number": None}
    finding = Finding(
        rule_id="tests",
        severity="Critical",
        path=event.path,
        line=1,
        category="Tests",
        message=f"{event.kind}: the recorded failing test no longer reproduces",
        proposal="Make the recorded failing test pass without weakening it.",
    )
    from .executor import _binding_is_github, _primary_forge_binding

    # A Forgejo primary routes the fix lane through its own binding (git
    # remote, PR API, token_env) — the synthetic PR must name that forge.
    forge_name = "github" if _binding_is_github(_primary_forge_binding(config)) else "forgejo"
    pr = PullRequest(
        forge=forge_name,
        number=0,
        repo=event.repo,
        title=f"failure: {event.cmd}"[:120],
        head_sha=head or event.head_sha,
        author="selftest",
        is_bot_author=False,
    )
    from .executor import attempt_fix

    return attempt_fix(pr, finding, config, base=base)


TEST_IMAGE_ENV = "FL4WRITE_TEST_IMAGE"


def _junit_output(path: Path, rc: int) -> str:
    """Pytest-shaped text from an isolated run's junit report, so the registry
    row and `FAILED <node>` extraction work exactly as for a host run. The
    container returns only the report; classnames map back to paths by the
    dotted-module / `TestClass` convention."""
    from .junit_parse import JUnitParseError, read_safe_xml_root

    lines: list[str] = []
    try:
        root, _raw = read_safe_xml_root(path)
    except JUnitParseError as exc:
        return f"isolated run produced no readable junit report: {exc}"
    failed = total = 0
    for case in root.iter("testcase"):
        total += 1
        bad = case.find("failure")
        if bad is None:
            bad = case.find("error")
        if bad is None:
            continue
        failed += 1
        parts = [p for p in (case.get("classname") or "").split(".") if p]
        mod: list[str] = []
        while parts and not parts[0][:1].isupper():
            mod.append(parts.pop(0))
        node = "/".join(mod) + ".py" if mod else ""
        node = "::".join([x for x in [node, *parts, case.get("name") or ""] if x])
        msg = " ".join((bad.get("message") or "").split())[:200]
        lines.append(f"FAILED {node} - {msg}" if msg else f"FAILED {node}")
    lines.append(f"{failed} failed, {total - failed} passed (isolated run, rc={rc})")
    return "\n".join(lines)


def _run_command_isolated(workdir: Path, argv: list[str], timeout: int,
                          image: str, cmd: str) -> tuple[int, str]:
    """Docker-isolated failing-command run. FAIL CLOSED: an invalid or
    unavailable image/runtime is a rc 125 result with the reason — the
    command is never run on the host instead."""
    from . import exhaustive_sandbox as sbx

    is_pytest = Path(argv[0]).name == "pytest" or (
        len(argv) >= 3 and argv[1] == "-m" and argv[2] == "pytest")
    if not is_pytest:
        return 125, f"isolation unavailable: {cmd!r} is not a pytest command (no host-verifiable report)"
    cleaned: list[str] = []
    i = 0
    while i < len(argv):
        if argv[i] in ("--junitxml", "--junit-prefix"):
            i += 2
            continue
        if argv[i].startswith(("--junitxml=", "--junit-prefix=")):
            i += 1
            continue
        cleaned.append(argv[i])
        i += 1
    try:
        sep = cleaned.index("--")
    except ValueError:
        sep = len(cleaned)
    cleaned = cleaned[:sep] + ["--junitxml", "{junit}"] + cleaned[sep:]
    evidence_dir = Path(tempfile.mkdtemp(prefix="fl4write-loop-junit-"))
    evidence = evidence_dir / "results.xml"
    try:
        try:
            done = sbx.run_isolated(cleaned, workdir, evidence, timeout, image)
        except sbx.SandboxCleanupPending as exc:
            done = exc.result  # verdict is decided; only cleanup is pending
        except sbx.SandboxUnavailable as exc:
            return 125, f"isolation unavailable: {exc}"
        return done.returncode, _junit_output(evidence, done.returncode)
    finally:
        shutil.rmtree(evidence_dir, ignore_errors=True)


def run_command(workdir: Path | str, cmd: str, pass_env: Iterable[str] = (),
                timeout: int = 1800, test_image: str | None = None) -> tuple[int, str]:
    """Run the failing command with a minimal env + declared pass-through vars.

    HOME is a throwaway dir so a host username never rides into the scrubbed
    output that becomes a public registry row.

    Opt-in Docker isolation: with `test_image` (or FL4WRITE_TEST_IMAGE set) a
    pytest command runs through exhaustive_sandbox.run_isolated — no network,
    no pass-through env, read-only tree — and fails CLOSED (rc 125) when the
    image/runtime is invalid or unavailable. Unset keeps the process sandbox.
    """
    from .executor import _run

    try:
        argv = shlex.split(cmd)
    except ValueError as exc:
        return 2, f"unparseable command {cmd!r}: {exc}"
    if not argv:
        return 2, "empty command"
    image = (test_image if test_image is not None else os.environ.get(TEST_IMAGE_ENV, "")).strip()
    if image:
        return _run_command_isolated(Path(workdir), argv, timeout, image, cmd)
    home = tempfile.mkdtemp(prefix="fl4write-loop-home-")
    py_path = str(workdir)
    try:
        import importlib.util as _iu
        import site as _site

        _user_site = _site.getusersitepackages()
        _spec = _iu.find_spec("pytest")
        _need_user_site = _spec is None
        if not _need_user_site and isinstance(_user_site, str) and _spec is not None and _spec.origin:
            try:
                _need_user_site = Path(_spec.origin).resolve().is_relative_to(Path(_user_site).resolve())
            except (OSError, ValueError):
                _need_user_site = False
        if _need_user_site and isinstance(_user_site, str) and Path(_user_site).is_dir():
            py_path = f"{py_path}{os.pathsep}{_user_site}"
    except (ImportError, OSError, ValueError):
        pass
    env = {
        "PATH": os.environ.get("PATH", ""),
        "LANG": os.environ.get("LANG", "C.UTF-8"),
        "LC_ALL": os.environ.get("LC_ALL", "C.UTF-8"),
        "HOME": home,
        "PYTHONPATH": py_path,
    }
    for name in pass_env:
        if name in os.environ:
            env[name] = os.environ[name]
    try:
        out = _run(argv, cwd=Path(workdir), timeout=timeout, env=env, new_session=True)
    except subprocess.TimeoutExpired:
        return 124, f"timeout after {timeout}s: {cmd}"
    except OSError as exc:
        return 127, f"command failed to execute ({cmd}): {exc}"
    finally:
        shutil.rmtree(home, ignore_errors=True)
    return out.returncode, (out.stdout or "") + (out.stderr or "")


def _commit_and_push(workdir: Path, paths: list[str], *, repo: str, branch: str,
                     message: str, config: RepoConfig | None = None) -> str:
    """Commit evidence paths and push the branch with the bot token; return HEAD.

    With `config`, a Forgejo primary pushes to ITS git remote with ITS
    token_env; without one (or with a GitHub primary) the legacy GitHub URL
    and CODESITTER_GITHUB_TOKEN apply."""
    from .executor import (_drop_askpass, _forge_token, _forgejo_binding, _git_hardened_env,
                           _primary_forge_binding, _push_token_env, _remote_url, _run)

    if not isinstance(branch, str) or not branch or branch.startswith("-") \
            or ".." in branch or any(ord(c) < 0x20 or c.isspace() for c in branch):
        raise ValueError(f"unsafe evidence branch name: {branch!r}")
    binding = _primary_forge_binding(config) if config is not None else None
    push_url = _remote_url(binding, repo)
    writeguard.check_git_push(push_url, repo, caller="failure_loop._commit_and_push")
    token = _forge_token(binding)
    if not token:
        forgejo = _forgejo_binding(binding)
        token_name = ("CODESITTER_GITHUB_TOKEN" if forgejo is None
                      else forgejo.token_env)
        raise RuntimeError(f"{token_name} is not set — cannot publish evidence branch")
    git_env = _git_hardened_env({"PATH": os.environ.get("PATH", "")})
    for path in paths:
        add = _run(["git", "add", "--", path], cwd=workdir, env=git_env)
        if add.returncode != 0:
            raise RuntimeError(f"git add failed for {path}: {add.stderr[-120:]}")
    commit = _run(
        ["git", "-c", "user.name=fl4write[bot]", "-c", "user.email=fl4write@kyanitelabs.tech",
         "-c", "commit.gpgsign=false", "commit", "-q", "-m", message],
        cwd=workdir, env=git_env,
    )
    if commit.returncode != 0:
        raise RuntimeError(f"git commit failed: {commit.stderr[-200:]}")
    head = _run(["git", "rev-parse", "HEAD"], cwd=workdir, env=git_env)
    sha = head.stdout.strip()
    if not _SHA_RE.fullmatch(sha):
        raise RuntimeError(f"cannot resolve evidence head: {sha!r}")
    _run(["git", "branch", "-M", "--", branch], cwd=workdir, env=git_env)
    push_env = _git_hardened_env(_push_token_env(workdir, token))
    try:
        push = _run(["git", "push", "-q", "--", push_url,
                     f"HEAD:refs/heads/{branch}"],
                    cwd=workdir, timeout=120, env=push_env)
    finally:
        with contextlib.suppress(OSError):  # a cleanup must never replace the in-flight exception
            _drop_askpass(push_env)
    if push.returncode != 0:
        raise RuntimeError(f"git push failed: {push.stderr[-200:]}")
    return sha


def run_loop(
    *,
    repo: str,
    head_sha: str,
    cmd: str,
    workdir: Path | str,
    config: RepoConfig,
    kind: str = "test_failure",
    branch: str = "",
    node_id: str = "",
    detail: str = "",
    pass_env: Iterable[str] = (),
    registry_path: Path | str | None = None,
    base: str | None = None,
    push: bool = True,
    emit: Callable[..., None] | None = None,
) -> dict[str, Any]:
    """The whole loop: failure -> telemetry -> row -> test -> fix PR.

    ``push=False`` is the local/unit path: it stops after writing the row and
    the generated test, so no network write can happen from a test suite.
    """
    t0 = time.monotonic()
    workdir = Path(workdir)
    registry = Path(registry_path) if registry_path is not None else workdir / "BUG-SMELL-REGISTRY.md"
    steps: list[dict[str, Any]] = []

    def step(name: str, **fields: Any) -> None:
        steps.append({"step": name, "ts": _now(), **fields})

    rc = 0
    output = ""
    if kind == "test_failure":
        rc, output = run_command(workdir, cmd, pass_env)
        step("failure_observed", rc=rc, cmd=cmd)
        if rc == 0:
            return {"ok": True, "event": None, "registry_row": "", "regression_test": "",
                    "fix_pr": None, "steps": steps,
                    "elapsed_s": round(time.monotonic() - t0, 1),
                    "reason": "command is green — no failure event"}
    else:
        step("failure_observed", rc=None, cmd=cmd, injected=kind)

    exact = tuple(os.environ[n] for n in pass_env if os.environ.get(n))
    event = record_failure(
        kind=kind, repo=repo, head_sha=head_sha, cmd=cmd, output=output,
        branch=branch, node_id=node_id, detail=detail, exact_secrets=exact,
        registry_path=registry, emit=emit,
    )
    step("telemetry_and_registry", event_id=event.event_id, registry=str(registry),
         sink=os.environ.get("FL4WRITE_TELEMETRY", str(Path.home() / ".fl4write" / "telemetry.jsonl")))
    test_path = write_regression_test(event, workdir)
    step("regression_test_generated", path=str(test_path.relative_to(workdir)))
    row = render_registry_row(event)
    source = regression_test_source(event)
    if not push:
        return {"ok": True, "event": event.as_dict(), "registry_row": row,
                "regression_test": source, "fix_pr": None, "steps": steps,
                "elapsed_s": round(time.monotonic() - t0, 1),
                "reason": "local mode: no commit/push/fix PR"}

    evidence_branch = f"fl4write/failure-loop-{event.event_id}"
    registry_rel = str(registry.relative_to(workdir)) if registry.is_relative_to(workdir) else None
    paths = [str(test_path.relative_to(workdir))]
    if registry_rel:
        paths.append(registry_rel)
    evidence_head = _commit_and_push(
        workdir, paths, repo=repo, branch=evidence_branch,
        message=(f"failure({event.kind}): record {event.event_id}\n\n"
                 f"head: {head_sha}\ncmd: {cmd}\n"),
        config=config,
    )
    step("evidence_pushed", branch=evidence_branch, head=evidence_head)
    fix = open_fix_pr(event, config, base=base or branch or None, head=evidence_head)
    step("fix_pr", **{k: fix.get(k) for k in ("status", "reason", "pr_number", "pr_url", "branch")})
    fix_ok = fix.get("status") in ("pr_opened", "blocked", "skipped")
    return {"ok": fix_ok, "event": event.as_dict(), "registry_row": row,
            "regression_test": source, "fix_pr": fix, "steps": steps,
            "elapsed_s": round(time.monotonic() - t0, 1)}


def _cli(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="FL4WRITE failure loop: failure -> registry -> regression -> fix PR")
    ap.add_argument("--repo", required=True)
    ap.add_argument("--head", required=True, help="failing head SHA (40 hex)")
    ap.add_argument("--cmd", required=True, help="the failing command")
    ap.add_argument("--branch", default="", help="base branch for the fix PR")
    ap.add_argument("--node", default="", help="pytest node id (parsed from FAILED lines when omitted)")
    ap.add_argument("--detail", default="", help="guard-refusal detail")
    ap.add_argument("--guard-refusal", action="store_true", help="record a guardrail event; never fix")
    ap.add_argument("--pass-env", action="append", default=[], help="env var forwarded to the failing command (value scrubbed)")
    ap.add_argument("--config", required=True)
    ap.add_argument("--model-endpoint", default="", help="override the external model route endpoint")
    ap.add_argument("--model", default="", help="override the external model name")
    ap.add_argument("--model-key-env", default="", help="env var holding the model key")
    ap.add_argument("--workdir", default="", help="existing checkout at --head (default: fresh temp checkout)")
    ap.add_argument("--registry", default="", help="registry path (default: <workdir>/BUG-SMELL-REGISTRY.md)")
    ap.add_argument("--transcript", default="", help="write the JSON transcript here")
    ap.add_argument("--no-push", action="store_true", help="local only: no commit, push or fix PR")
    args = ap.parse_args(argv)

    if not _SHA_RE.fullmatch(args.head or ""):
        print(json.dumps({"ok": False, "error": f"head must be a full 40-hex commit SHA, got {args.head!r}"}))
        return 2
    config = load_config(args.config)
    if args.model_endpoint:
        from .config import ModelRoute
        route = ModelRoute(endpoint=args.model_endpoint, model=args.model,
                           key_env=args.model_key_env, max_tokens=8000)
        config = config.model_copy(update={"model": route, "fallback_model": route})
    temp_workdir: Path | None = None
    if args.workdir:
        workdir = Path(args.workdir)
    else:
        temp_workdir = Path(tempfile.mkdtemp(prefix="fl4write-loop-"))
        workdir = temp_workdir
    try:
        if temp_workdir is not None:
            from .executor import (_drop_askpass, _forge_token, _git_hardened_env,
                                   _primary_forge_binding, _push_token_env, _remote_url, _run)
            binding = _primary_forge_binding(config)
            token = _forge_token(binding)
            fetch_url = _remote_url(binding, args.repo)
            git_env = _git_hardened_env({"PATH": os.environ.get("PATH", "")})
            _run(["git", "init", "-q"], cwd=workdir, env=git_env)
            env = _git_hardened_env(_push_token_env(workdir, token))
            try:
                fetch = _run(["git", "fetch", "-q", "--depth", "1", "--", fetch_url, args.head],
                             cwd=workdir, timeout=300, env=env)
            finally:
                with contextlib.suppress(OSError):  # a cleanup must never replace the in-flight exception
                    _drop_askpass(env)
            if fetch.returncode != 0:
                print(json.dumps({"ok": False, "error": f"fetch failed: {scrub.redact_credentials(fetch.stderr[-300:])}"}))
                return 2
            if _run(["git", "checkout", "-q", "--detach", "FETCH_HEAD"], cwd=workdir, env=git_env).returncode != 0:
                print(json.dumps({"ok": False, "error": "checkout failed"}))
                return 2
        result = run_loop(
            repo=args.repo, head_sha=args.head, cmd=args.cmd, workdir=workdir,
            config=config, kind="guard_refusal" if args.guard_refusal else "test_failure",
            branch=args.branch, node_id=args.node, detail=args.detail,
            pass_env=args.pass_env, registry_path=args.registry or None,
            push=not args.no_push,
        )
        text = json.dumps(result, indent=2)
        if args.transcript:
            Path(args.transcript).write_text(text, encoding="utf-8")
        print(text)
        return 0 if result.get("ok") else 1
    finally:
        if temp_workdir is not None:
            shutil.rmtree(temp_workdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(_cli())
