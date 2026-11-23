"""Fix lane executor — the part that actually fixes the code.

Takes findings from the analyzer, creates a worktree AT THE PR HEAD, asks the
model for a concrete patch, applies it, runs the repo's test suite in a
scrubbed environment, opens a PR, and CI-gates the merge. Merges ONLY its own
PRs (asserted in code, not config).

Rails enforced at call sites:
- fork PRs: never touched (the engine never routes them here)
- bot PRs: never touched (dependency_policy filters them upstream)
- fix-depth cap: tracked per PR, escalates instead of looping
- merge: re-verifies authorship + CI green at the merge call site

Audit 2026-09-01 (lanes B/C) — the fix lane was 100% dead AND dangerous:
- `git clone -b HEAD` is not a valid ref (clone always failed); when it did
  not, the tree was the DEFAULT branch while patched content came from the
  PR head — a whole-file overwrite that silently reverts main. Now: init +
  authenticated fetch of the PR head SHA, verified checkout.
- The patch write follows symlinks — a PR symlink plus injection could write
  through to ANY user-writable file on the runner host (the classic CI
  symlink attack). Now: containment check, `..`/absolute rejected.
- Tests inherited the full secret environment (installation token, model
  keys, ~/:~/.sinter readable). Now: env whitelist.
- Contents fetch: >1MB files return empty content (encoding "none") — the
  model then fabricated a whole file. Now: require base64, refuse otherwise.
- URL injection via unencoded path/ref; `git add` without `--`; token in the
  push URL argv; merge scan's dead head-filter/hardcoded org/raise-outside-
  try/vacuous CI green — all fixed below.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
import re
import os
import shutil
import shlex
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from . import forge_urls, git_client, http_client, mergepolicy, scrub, writeguard
from .analyzer import _call_model
from .config import ForgeBinding, RepoConfig
from .fixlane import FixLaneBlocked, dependency_depth, escalate, fix_allowed, merge_own_pr, merge_precheck
from .forges import ForgeError
from .models import Finding, PullRequest
from .outcomes import FixStatus
from .telemetry import TelemetryCustodyError

log = logging.getLogger("fl4write.executor")
_ORIG_URLOPEN = urllib.request.urlopen
_NoRedirect = http_client.NoRedirectHandler  # back-compat alias
_NO_REDIRECT_OPENER = http_client._NO_REDIRECT_OPENER


def _urlopen(req: urllib.request.Request, timeout: float = 30):
    return http_client.urlopen(req, timeout=timeout, module_urlopen=_ORIG_URLOPEN)


PATCH_SYSTEM = (
    "You are a code-fixer. You receive a finding, the file's current content, "
    "and the repo's law. Reply ONLY with JSON: {\"fixed_content\": str} where "
    "fixed_content is the ENTIRE file with the fix applied. Do not add comments "
    "explaining what you did. Do not change anything except what the finding "
    'requires. If you cannot fix it, reply {"fixed_content": null}.'
)

# Test subprocesses see a MINIMAL environment — model-generated patches and
# organic-PR tests are EXECUTED CODE and must never reach tokens, keys, or the
# secret store (the lethal trifecta). MECE round-1 audit (luna F1-02): keeping
# the real HOME let executed code read ~/.sinter/config.json (all org keys) —
# HOME now points at a throwaway sandbox dir created per process.
_TEST_ENV_ALLOW = ("PATH", "LANG", "LC_ALL", "TMPDIR", "PYTHONPATH", "SYSTEMROOT")
_SANDBOX_HOME: str | None = None
_SECRET_ENV_KEYS = ("GITHUB_TOKEN", "CODESITTER", "MINIMAX", "ANTHROPIC", "OPENAI",
                    "AWS", "AZURE", "GOOGLE", "FL4WRITE_TELEMETRY", "GIT_ASKPASS")


def _run(cmd: list[str], cwd: Path | None = None, timeout: int = 120,
         env: dict[str, str] | None = None, new_session: bool = False) -> subprocess.CompletedProcess[str]:
    """Run a fixed-argv subprocess (no shell) with optional timeout and env.

    Cycle-5: new_session=True starts the child as a process-group leader
    and kills the whole group on return — a test that backgrounds a
    daemon (setsid writer outliving the suite) can no longer rewrite
    evidence or the workdir after the verdict was read. Timeout keeps the
    subprocess.TimeoutExpired contract. Git plumbing callers keep False.
    The outbound push guard runs here; the process mechanics are shared
    with exhaustive_fix via git_client.run_subprocess.
    """
    _guard_git_push(cmd, cwd, env)
    return git_client.run_subprocess(cmd, cwd=cwd, timeout=timeout, env=env,
                                     new_session=new_session)


def _guard_git_push(cmd: list[str], cwd: Path | None, env: dict[str, str] | None) -> None:
    """Enforce outbound writeguard before any real `git push` subprocess launches."""
    git_client.guard_git_push(cmd, cwd, env, caller="executor._run")


_kill_group = git_client.kill_group


def _sandbox_home() -> str:
    """One throwaway HOME per process for executed code. Residual boundary
    (documented, MECE round 1): a determined same-user process can still read
    ABSOLUTE paths (/Users/<runner>/.sinter/...) — true isolation needs OS
    privilege separation (dedicated runner user), tracked for the sandbox
    tranche. This closes every HOME-relative secret store (~/.sinter, ~/.ssh,
    ~/.aws, ~/.codex/auth.json) and the env-var secret surface."""
    global _SANDBOX_HOME
    if _SANDBOX_HOME is None:
        _SANDBOX_HOME = tempfile.mkdtemp(prefix="fl4write-sandbox-home-")
        # MECE round-4 (glm F4-8): one throwaway HOME per process leaked on
        # the runner host — remove it at exit
        import atexit as _atexit
        _atexit.register(shutil.rmtree, _SANDBOX_HOME, True)
    return _SANDBOX_HOME


def _sandbox_env_for(home: str) -> dict[str, str]:
    """Build a sandboxed env: allowlisted vars + isolated HOME, no secrets."""
    out = {k: os.environ[k] for k in _TEST_ENV_ALLOW if k in os.environ}
    # Prepend active interpreter's bin dir so bare `python3` resolves to the
    # active venv/runtime (including pytest) even when PATH was not activated.
    py_bin = str(Path(sys.executable).parent)
    cur_path = out.get("PATH", "")
    if py_bin and py_bin not in cur_path.split(os.pathsep):
        out["PATH"] = py_bin + (os.pathsep + cur_path if cur_path else "")
    out["HOME"] = home
    # user-site packages (e.g. pytest) live under the REAL home's .local —
    # re-expose ONLY that library dir (never the secret stores in ~/.sinter)
    try:
        import site as _site
        real_user = Path(_site.getusersitepackages())
        if real_user.is_dir():
            prev = out.get("PYTHONPATH")
            out["PYTHONPATH"] = str(real_user) + (os.pathsep + prev if prev else "")
    except Exception:
        pass
    for k in list(out):
        if any(s in k.upper() for s in _SECRET_ENV_KEYS):
            out.pop(k, None)
    return out


def _sandbox_env() -> dict[str, str]:
    """Sandbox env for the default sandbox home."""
    return _sandbox_env_for(_sandbox_home())


def _git_hardened_env(base: dict[str, str]) -> dict[str, str]:
    """F12-B001 (round 12, sol DOM-B, reopened F1-001/F8-002): PRIVILEGED git
    (commit/push) must be blind to anything executed test code could write —
    a test that polluted its HOME with ~/.gitconfig (core.hooksPath, url
    rewrites) used to steer the post-test commit/push in the REAL worktree.
    Global/system config (GIT_CONFIG_GLOBAL, GIT_CONFIG_SYSTEM) and hooks are
    disabled explicitly by the shared git_client.hardened_git_env."""
    return git_client.hardened_git_env(base=base, home=_sandbox_home())


def _gh_api(method: str, path: str, data: dict | None = None) -> Any:
    """One GitHub API call using the CODESITTER_GITHUB_TOKEN env var.

    Every mutating method passes the outbound write guard FIRST: a target
    outside KyaniteLabs raises OutOfBoundsWrite before the request object —
    and therefore any socket — exists.
    """
    writeguard.check_github_write(method, path, caller="executor._gh_api")
    token = os.environ.get("CODESITTER_GITHUB_TOKEN", "")
    req = urllib.request.Request(

        f"https://api.github.com{path}",
        data=json.dumps(data).encode() if data else None,
        method=method,
        headers={"Authorization": f"token {token}", "Content-Type": "application/json"},
    )
    with _urlopen(req, timeout=30) as resp:
        # Round-4 hunt: same unbounded-read class as the forge lanes and
        # appauth (both capped) — a compromised endpoint must not OOM us.
        # ForgeError matches the forge lanes: every _gh_api caller already
        # degrades it (row skip / None / error result / contained alert).
        from .forges import MAX_BODY as _MAX_BODY

        try:
            raw = http_client.bounded_read(resp, _MAX_BODY)
        except http_client.ResponseTooLarge:
            raise ForgeError(f"github api {method} {path}: response exceeds {_MAX_BODY} bytes") from None
        return json.loads(raw.decode())


# --- Forgejo primary parity ---------------------------------------------
# The fix lane was GitHub-only: every API call went through _gh_api against
# api.github.com with CODESITTER_GITHUB_TOKEN. A Forgejo-primary repo now
# routes the SAME lane through its configured binding (Forgejo v1 API paths,
# the binding's own token_env, the binding host's git remote). GitHub
# primaries keep calling _gh_api with the exact same arguments, so every
# existing monkeypatch seam on _gh_api is untouched.

def _primary_forge_binding(config: Any) -> ForgeBinding | None:
    """The config's primary ForgeBinding, or None when none can be read
    (callers treat None as the legacy GitHub default)."""
    forges = getattr(config, "forges", None)
    if not isinstance(forges, dict):
        return None
    for binding in forges.values():
        if getattr(binding, "role", None) == "primary":
            return binding
    return None


def _binding_is_github(binding: ForgeBinding | None) -> bool:
    """None (no readable binding) keeps the legacy GitHub behavior."""
    return binding is None or forge_urls.is_github_base(binding.api_base)


def _forgejo_binding(binding: ForgeBinding | None) -> ForgeBinding | None:
    """The binding when it routes to a non-GitHub forge; None means GitHub."""
    return None if _binding_is_github(binding) else binding


def _forge_api(binding: ForgeBinding, method: str, path: str,
               data: dict | None = None) -> Any:
    """One Forgejo/Gitea v1 API call with the binding's own token.

    Mutations pass the outbound write guard BEFORE the request exists."""
    base = binding.api_base.rstrip("/")
    writeguard.check_forge_write(base, method, path, caller="executor._forge_api")
    token = os.environ.get(binding.token_env, "")
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"token {token}"
    req = urllib.request.Request(
        f"{base}{path}",
        data=json.dumps(data).encode() if data is not None else None,
        method=method, headers=headers,
    )
    with _urlopen(req, timeout=30) as resp:
        from .forges import MAX_BODY as _MAX_BODY

        try:
            raw = http_client.bounded_read(resp, _MAX_BODY)
        except http_client.ResponseTooLarge:
            raise ForgeError(f"forgejo api {method} {path}: response exceeds {_MAX_BODY} bytes") from None
    if not raw:
        return {}  # Forgejo's merge endpoint answers 200 with an empty body
    try:
        return json.loads(raw.decode())
    except ValueError as exc:
        raise ForgeError(f"forgejo api {method} {path}: non-JSON response") from exc


def _call_api(binding: ForgeBinding | None, method: str, path: str,
              data: dict | None = None) -> Any:
    """Route one call to the binding's forge. GitHub keeps the legacy
    `_gh_api(method, path[, data])` arity (monkeypatch seam)."""
    forgejo = _forgejo_binding(binding)
    if forgejo is None:
        return _gh_api(method, path) if data is None else _gh_api(method, path, data)
    return _forge_api(forgejo, method, path, data)


def _remote_url(binding: ForgeBinding | None, repo: str) -> str:
    """Git clone/fetch/push URL for the primary forge."""
    forgejo = _forgejo_binding(binding)
    if forgejo is None:
        return f"https://github.com/{repo}.git"
    parsed = urllib.parse.urlsplit(forgejo.api_base)
    path = parsed.path.rstrip("/")
    if path.endswith("/api/v1"):
        path = path[:-7]
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, f"{path}/{repo}.git", "", ""))


def _forge_token(binding: ForgeBinding | None) -> str:
    """Credential for git over the primary forge (never logged, never argv)."""
    forgejo = _forgejo_binding(binding)
    if forgejo is None:
        return os.environ.get("CODESITTER_GITHUB_TOKEN", "")
    return os.environ.get(forgejo.token_env, "")


def _list_page_params(binding: ForgeBinding | None) -> tuple[str, int]:
    """(page-size query param, page size) — Forgejo clamps `limit` at 50."""
    return ("per_page", 100) if _binding_is_github(binding) else ("limit", 50)


def _get_file_content(repo: str, path: str, ref: str,
                      binding: ForgeBinding | None = None) -> str | None:
    """Fetch a file at an exact ref. Files >1MB come back with empty content
    and encoding 'none' — the model must never 'fix' an empty premise.
    `binding` selects a Forgejo primary (None = GitHub, the legacy path)."""
    qpath = urllib.parse.quote(path, safe="")
    qref = urllib.parse.quote(ref, safe="")
    try:
        data = _call_api(binding, "GET", f"/repos/{repo}/contents/{qpath}?ref={qref}")
        if not isinstance(data, dict):
            log.warning("contents API returned non-dict for %s@%s (dir match?)", path, ref[:8])
            return None
        if data.get("encoding") != "base64" or not data.get("content"):
            log.warning("contents API returned no base64 content for %s@%s (encoding=%s)",
                        path, ref[:8], data.get("encoding"))
            return None
        # MECE round-6 (luna F6-001, reopened F1-024): lenient b64decode made
        # an invalid payload ("!!!!") decode to b"" and return an EMPTY file —
        # the vacuous-premise law was bypassed and the model could fabricate a
        # whole-file fix from nothing. validate=True rejects garbage; empty
        # decodes return None, never "".
        try:
            # F8-001: the API line-wraps long payloads — strip ASCII
            # whitespace BEFORE strict validation or valid content is refused
            compact = "".join(data["content"].split())
            raw = base64.b64decode(compact, validate=True)
        except (binascii.Error, ValueError) as exc:
            log.warning("file fetch invalid base64 for %s@%s: %s", path, ref[:8], exc)
            return None
        if not raw:
            log.warning("file fetch empty payload for %s@%s (rejected)", path, ref[:8])
            return None
        return raw.decode("utf-8")
    except (urllib.error.HTTPError, urllib.error.URLError, UnicodeDecodeError,
            binascii.Error, ValueError, TypeError, AttributeError,
            ForgeError) as exc:
        # binascii: forged/invalid base64 payloads (MECE round-1, luna F1-10).
        # F11-B001: ValueError (malformed JSON), TypeError/AttributeError
        # (payload in an unexpected shape) used to escape this boundary and
        # bypass the fix lane's terminal outcome recorder
        log.warning("file fetch failed for %s@%s: %s", path, ref[:8], exc)
        return None


def _default_branch(repo: str, binding: ForgeBinding | None = None) -> str:
    """Fetch the default branch name for a repo via the primary forge API."""
    return _call_api(binding, "GET", f"/repos/{repo}").get("default_branch", "main")


def _write_contained(workdir: Path, rel_path: str, content: str) -> str | None:
    """Write `content` to workdir/rel_path, REFUSING symlinks (including parent
    components), .git paths, control bytes, and escapes. Returns an error
    reason, or None on success."""
    if (not isinstance(rel_path, str) or not rel_path
            or any(ord(c) < 0x20 or ord(c) == 0x7F for c in rel_path)
            or rel_path.startswith(("/", "\\"))
            or "\\" in rel_path):
        return f"refusing unsafe path {rel_path!r}"
    parts = Path(rel_path).parts
    if not parts or any(p in ("", ".", "..") or p.casefold() == ".git" for p in parts):
        return f"refusing unsafe path {rel_path!r}"
    root_resolved = workdir.resolve()
    cur = workdir
    for part in parts:
        cur = cur / part
        if cur.is_symlink():
            return f"refusing symlink path {rel_path!r}"
    resolved = cur.resolve()
    if not resolved.is_relative_to(root_resolved):
        return f"path escapes workdir: {rel_path!r}"
    rel_resolved = resolved.relative_to(root_resolved)
    if any(p.casefold() == ".git" for p in rel_resolved.parts):
        return f"refusing .git path {rel_path!r}"
    resolved.parent.mkdir(parents=True, exist_ok=True)
    resolved.write_text(content, encoding="utf-8")
    return None


def _push_token_env(workdir: Path, token: str) -> dict[str, str]:
    """Env for authenticated git that keeps the token OUT of argv AND out of
    the workdir (audit A1, live-critical: the helper used to live at
    workdir/.git/fl4write-askpass.sh where the diff's own tests run — one
    Path read exfiltrated the installation token). It now lives in a sibling
    temp dir; callers MUST call _drop_askpass() before running any tests."""
    askpass_dir = Path(tempfile.mkdtemp(prefix="fl4write-askpass-"))
    helper = askpass_dir / "askpass.sh"
    helper.write_text("#!/bin/sh\necho " + shlex.quote(token) + "\n")
    helper.chmod(stat.S_IRUSR | stat.S_IXUSR)
    env = _sandbox_env()
    env["GIT_ASKPASS"] = str(helper)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["_FL4WRITE_ASKPASS_DIR"] = str(askpass_dir)
    return env


def _drop_askpass(env: dict[str, str]) -> None:
    """Remove the token-bearing helper; call before untrusted code runs."""
    d = env.pop("_FL4WRITE_ASKPASS_DIR", None)
    if d:
        shutil.rmtree(d, ignore_errors=True)


TEST_IMAGE_ENV = "FL4WRITE_TEST_IMAGE"


def _test_image(explicit: str | None = None) -> str | None:
    """Opt-in Docker isolation image: an explicit argument wins, else the
    FL4WRITE_TEST_IMAGE env var. Unset/blank = the process sandbox (legacy)."""
    if explicit is not None:
        return explicit.strip() or None
    return os.environ.get(TEST_IMAGE_ENV, "").strip() or None


def _isolated_result(argv: list[str], cwd: Path, junit_path: Path, timeout: int,
                     image: str) -> subprocess.CompletedProcess[str]:
    """Run argv (carrying one `{junit}` token) in the Docker sandbox.

    FAIL CLOSED: an invalid/unavailable image or runtime returns a non-zero
    result — never falls back to running untrusted code on the host."""
    from . import exhaustive_sandbox as _sbx

    try:
        done = _sbx.run_isolated(argv, cwd, junit_path, timeout, image)
    except _sbx.SandboxCleanupPending as exc:
        # the report was written and the verdict is decided; only the
        # container cleanup is unresolved (retained record, next run consumes)
        log.warning("isolated test cleanup pending (verdict kept): %s", exc)
        done = exc.result
    except _sbx.SandboxUnavailable as exc:
        log.warning("fix-gate fail-closed: Docker test isolation unavailable (%s)", exc)
        return subprocess.CompletedProcess(argv, 125, "", f"isolation unavailable: {exc}")
    return subprocess.CompletedProcess(argv, done.returncode, done.stdout or "",
                                       done.stderr or "")


def _pytest_evidence(argv: list[str], cwd: Path, timeout: int,
                     env: dict[str, str], junit_path: Path,
                     test_image: str | None = None) -> tuple[bool, subprocess.CompletedProcess[str]]:
    """Run a pytest-style suite and require COMPLETION evidence: a --junitxml
    file, which pytest writes only when the session genuinely finishes — this
    defeats the accidental-kill and flush-then-exit classes (a killed process
    never writes junit). Honest boundary (MECE round 1, luna F1-01): the
    junit path is visible in argv to the same-user test process, so a
    DETERMINED adversary in the executed code can forge the artifact; closing
    that needs OS privilege separation (sandbox tranche), not argv secrets.
    Green = tests>0, failures=0, errors=0. Returns (green, result)."""
    xml_argv = list(argv)
    # F11-B002 (round 11, luna DOM-B, reopened F1-002): CONFIGURED junit
    # options are STRIPPED — executed code must never control the evidence
    # path (a config --junitxml=results.xml used to survive, letting the
    # tested code write the very file the host then trusted)
    cleaned: list[str] = []
    i = 0
    while i < len(xml_argv):
        tok = xml_argv[i]
        if tok in ("--junitxml", "--junit-prefix"):
            i += 2  # drop the option and its separate value
            continue
        if tok.startswith("--junitxml=") or tok.startswith("--junit-prefix="):
            i += 1
            continue
        cleaned.append(tok)
        i += 1
    xml_argv = cleaned
    # MECE round-6 (sol F6-E03): file paths may sit behind a '--' separator —
    # options appended at the end would be parsed as positional paths and
    # fail the run. Insert the junit flag before the separator (or at the end
    # when there is none).
    try:
        sep = xml_argv.index("--")
    except ValueError:
        sep = len(xml_argv)
    if test_image:
        # Docker isolation: the container writes its report to /evidence and
        # run_isolated copies it to junit_path ({junit} is substituted there)
        xml_argv = xml_argv[:sep] + ["--junitxml", "{junit}"] + xml_argv[sep:]
        result = _isolated_result(xml_argv, cwd, junit_path, timeout, test_image)
    else:
        xml_argv = xml_argv[:sep] + ["--junitxml", str(junit_path)] + xml_argv[sep:]
        result = _run(xml_argv, cwd=cwd, timeout=timeout, env=env,
                       new_session=True)
    if result.returncode != 0:
        return False, result
    try:
        import xml.etree.ElementTree as ET
        if not junit_path.exists():
            log.warning("pytest exited 0 but wrote no junit evidence — treating as "
                        "failure (killed-suite class, UltraQA P4)")
            return False, result
        root = ET.parse(junit_path).getroot()
        # pytest emits <testsuites><testsuite tests=.. failures=.. errors=..>
        suites = [root] if root.tag == "testsuite" else root.findall("testsuite")
        if not suites:
            log.warning("pytest junit evidence has no testsuite element — failure")
            return False, result
        # MECE round-4 (glm F4-1): aggregate every testsuite (some runners
        # emit several) — reading only the first could bless hidden failures
        tests = sum(int(s.get("tests", "0") or 0) for s in suites)
        failures = sum(int(s.get("failures", "0") or 0) for s in suites)
        errors = sum(int(s.get("errors", "0") or 0) for s in suites)
        skipped = sum(int(s.get("skipped", "0") or 0) for s in suites)
        executed = tests - skipped
        if executed <= 0 or failures or errors:
            log.warning("pytest junit evidence not green (tests=%s skipped=%s failures=%s errors=%s)",
                        tests, skipped, failures, errors)
            return False, result
        return True, result
    except Exception as exc:  # noqa: BLE001 — evidence failure is a gate failure
        log.warning("pytest junit evidence unreadable (%s) — treating as failure", exc)
        return False, result


def _run_tests(cwd: Path, config: RepoConfig, test_image: str | None = None) -> bool:
    """Run the repo's test suite in the sandbox env; True only on a genuine
    green with host-controlled evidence.

    UltraQA round 3 (P4 + Sol audit): rc 0 is a promise, output is forgeable —
    a hostile 'fix' can flush a fake summary then os._exit(0) at import time.
    pytest-style cmds therefore require a --junitxml completion artifact.
    NON-pytest runners (vitest/pnpm/make) have no completion evidence yet:
    the fix gate FAILS CLOSED for them with a clear reason until a per-runner
    evidence mapping lands (the fix lane is GitHub-only v1 and 0 fixes have
    landed — blocking is free).

    Opt-in Docker isolation: with `test_image` (or FL4WRITE_TEST_IMAGE set) the
    pytest run goes through exhaustive_sandbox.run_isolated (no network, no
    credentials, read-only tree) and fails CLOSED when the image/runtime is
    invalid or unavailable. Unset keeps the process sandbox.
    """
    default = os.environ.get("CODESITTER_TEST_CMD", "python3 -m pytest tests/ -x -q --tb=line")
    if config.test_cmd and any(m in config.test_cmd for m in ("&&", ";", "|")):
        log.warning("fix-gate fail-closed: chained test_cmd %r has no host-controlled "
                    "runner evidence (UltraQA P4)", config.test_cmd)
        return False
    cmd = config.test_cmd or default
    try:
        argv = shlex.split(cmd)  # F7-B003: quoted paths survive argv
    except ValueError as exc:
        log.warning("fix-gate fail-closed: unparseable test_cmd %r (%s)", cmd, exc)
        return False
    is_pytest = bool(argv) and (
        Path(argv[0]).name == "pytest"
        or (len(argv) >= 3 and argv[1] == "-m" and argv[2] == "pytest")
    )
    if is_pytest:
        for excl in config.known_env_failures:
            argv += ["--deselect", excl]
        junit = Path(tempfile.mkdtemp(prefix="fl4write-junit-")) / "results.xml"
        # F12-B001: a FRESH disposable HOME per test run — the process-wide
        # sandbox home was reusable and writable by executed code, which
        # could plant ~/.gitconfig for the post-test privileged git calls
        home = tempfile.mkdtemp(prefix="fl4write-test-home-")
        image = _test_image(test_image)
        # the kwarg rides ONLY when isolation is on — the unset path keeps the
        # exact legacy call shape (monkeypatch seam on _pytest_evidence)
        iso = {"test_image": image} if image else {}
        try:
            green, _ = _pytest_evidence(argv, cwd, config.test_timeout,
                                        _sandbox_env_for(home), junit, **iso)
            return green
        finally:
            shutil.rmtree(home, ignore_errors=True)
            shutil.rmtree(junit.parent, ignore_errors=True)
    # Non-pytest runner: no host-controlled evidence -> fail closed (see docstring)
    log.warning("fix-gate fail-closed: non-pytest test_cmd %r has no host-controlled "
                "runner evidence (UltraQA P4)", cmd)
    return False


def attempt_fix(pr: PullRequest, finding: Finding, config: RepoConfig,
                depth_used: int = 0, base: str | None = None) -> dict[str, Any]:
    """One fix attempt: rails → fetch file at PR head → model patch →
    worktree at PR head → sandboxed tests → PR. Returns a result dict.

    depth_used feeds the max_fix_depth rail — callers with a tracked depth
    MUST pass it (the fix lane does); one-shot synth callers without one
    pass the explicit default and stay bounded by their own caps.
    """
    from . import telemetry as _tel

    _t0 = time.monotonic()

    def _finish(status: FixStatus, reason: str = "", **extra) -> dict[str, Any]:
        status = FixStatus(status)  # only an enumerated outcome leaves this lane
        # F10-B002: ONE guarded terminal fix_attempt outcome event per attempt.
        # Infrastructure error returns used to omit the event entirely and
        # telemetry undercounted failures; every path records exactly once.
        try:
            _tel.emit("fix_attempt", repo=pr.repo, path=finding.path,
                      status=status.value, reason=reason[:80],
                      latency_s=round(time.monotonic() - _t0, 1))
        except TelemetryCustodyError:
            raise
        except Exception:  # noqa: BLE001 — telemetry never aborts the attempt
            pass
        out: dict[str, Any] = {"status": status, "reason": reason}
        out.update(extra)
        return out

    try:
        blocked_reason = fix_allowed(pr, config, depth_used)
    except (writeguard.OutOfBoundsWrite, TelemetryCustodyError):
        raise
    except Exception as exc:  # noqa: BLE001 — rail checks must not escape
        # (the fork_policy assert fires before any belt); fail as an error
        # result so the engine keeps the pending entry for retry.
        return _finish(FixStatus.ERROR, f"fix rail crashed: {type(exc).__name__}")
    if blocked_reason:
        return _finish(FixStatus.BLOCKED, blocked_reason,
                       escalation=escalate(pr, [finding], blocked_reason))

    if dependency_depth(pr, pr.title, config) == "skip":
        return _finish(FixStatus.SKIPPED, "dependency PR")

    binding = _primary_forge_binding(config)
    try:
        content = (_get_file_content(pr.repo, finding.path, pr.head_sha)
                   if _binding_is_github(binding)
                   else _get_file_content(pr.repo, finding.path, pr.head_sha, binding=binding))
    except (writeguard.OutOfBoundsWrite, TelemetryCustodyError):
        raise
    except Exception as exc:  # noqa: BLE001 - F11-B001: containment belt
        log.warning("file fetch crashed for %s@%s: %s", finding.path, pr.head_sha[:8], exc)
        return _finish(FixStatus.ERROR, f"cannot fetch {finding.path}@{pr.head_sha[:8]}: {type(exc).__name__}")
    if content is None:
        return _finish(FixStatus.ERROR, f"cannot fetch {finding.path}@{pr.head_sha[:8]}")

    from .renderer import path_display  # MECE round-5 (terra F5-002): raw
    # paths in the fix prompt can carry control/credential-shaped content —
    # render via the display transform
    # F12-B002 (reopened F1-012): the premise must be the file's EXACT
    # bytes — destructively scrubbed content made compliant fixes delete
    # legitimate HTML/comments/literals the model never saw. The widened
    # fence contains raw bytes structurally; PATCH_SYSTEM already declares
    # file content to be DATA, never instructions.
    _fence = "`" * (1 + max((len(run) for run in re.findall(r"`+", content)),
                            default=0))
    prompt = (
        f"FINDING: [{finding.severity}] {path_display(finding.path)}:{finding.line} — {finding.message}\n"
        f"PROPOSAL: {finding.proposal}\n"
        f"REPO LAW: {json.dumps(config.review, indent=1)}\n"
        f"FILE CONTENT ({path_display(finding.path)}):\n{_fence}\n{content}\n{_fence}"
    )
    from .law import SYSTEM_PROMPT_ADDENDUM

    # Fallback lane for the FIX path (2026-09-21): the review path loops
    # routes in analyzer.analyze, but this call site used the PRIMARY only —
    # a deepinfra 402 (payment wall) killed every fix attempt while reviews
    # sailed on the local fallback. Same rail here: distinct routes in order.
    _routes = [config.model]
    if config.fallback_model and (
        config.fallback_model.endpoint,
        config.fallback_model.model,
    ) != (config.model.endpoint, config.model.model):
        _routes.append(config.fallback_model)
    try:
        from .analyzer import extract_json

        parsed = None
        _last: Exception | None = None
        for _route in _routes:
            try:
                response = _call_model(
                    _route, prompt,
                    system=PATCH_SYSTEM + "\n\n" + SYSTEM_PROMPT_ADDENDUM,
                )
                parsed = extract_json(response, envelope_key="fixed_content")
                break
            except (writeguard.OutOfBoundsWrite, TelemetryCustodyError):
                raise
            except Exception as exc:  # transport OR parse failure on ONE route:
                # the next route gets the same prompt (mirror of analyze Sol#4)
                _last = exc
                continue
        if parsed is None:
            raise _last if _last is not None else RuntimeError("no model routes")
        fixed = parsed.get("fixed_content")
    except ValueError as exc:  # parse-level (UltraQA round 2): ambiguous or
        # unparseable model output is NOT a transport failure — label it so ops
        # triage doesn't chase the model route for a parse problem
        return _finish(FixStatus.ERROR, f"model output unparseable: {str(exc)[:120]}")
    except (writeguard.OutOfBoundsWrite, TelemetryCustodyError):
        raise
    except Exception as exc:  # audit A6: network/HTTP/RuntimeError classes
        # crashed whole cycles through the narrow tuple — fail-open means
        # except Exception or it isn't (LEARNINGS #25c)
        return _finish(FixStatus.ERROR, f"model unavailable: {str(exc)[:120]}")

    if fixed is None or not isinstance(fixed, str):
        return _finish(FixStatus.NOFIX, "model returned no fix")
    if fixed == content:
        # F10-E001: the no-op compare is EXACT bytes — a whitespace-only
        # (indentation) change is a REAL fix and must reach the tree. The old
        # .strip() compare discarded indentation-sensitive fixes as no-ops.
        # Live-caught (first real attempt, 2026-09-02): a no-op patch flowed
        # through worktree→commit→push→PR and died as an opaque 422. A patch
        # identical to the original is a nofix, caught BEFORE any writes.
        return _finish(FixStatus.NOFIX, "model patch identical to original (no-op)")

    token = _forge_token(binding)
    workdir = Path(tempfile.mkdtemp(prefix="fl4write-fix-"))
    askpass_envs: list[dict[str, str]] = []
    try:
        # Fetch the EXACT PR head into a fresh workdir (clone -b HEAD was an
        # invalid ref; cloning the default branch reverted main-side changes).
        fetch_url = _remote_url(binding, pr.repo)
        if _run(["git", "init", "-q"], cwd=workdir).returncode != 0:
            return _finish(FixStatus.ERROR, "git init failed")
        pull_env = _git_hardened_env(_push_token_env(workdir, token))
        askpass_envs.append(pull_env)
        fetch = _run(
            ["git", "fetch", "-q", "--depth", "1", fetch_url, pr.head_sha],
            cwd=workdir, timeout=180, env=pull_env,
        )
        _drop_askpass(pull_env)  # token helper gone before any code checkout
        if fetch.returncode != 0:
            return _finish(FixStatus.ERROR, f"fetch of PR head failed: {fetch.stderr[-100:]}")
        if _run(["git", "checkout", "-q", "--detach", "FETCH_HEAD"], cwd=workdir).returncode != 0:
            return _finish(FixStatus.ERROR, "checkout of PR head failed")
        head_verify = _run(["git", "rev-parse", "HEAD"], cwd=workdir)
        if head_verify.stdout.strip() != pr.head_sha:
            return _finish(FixStatus.ERROR, "checked-out SHA does not match PR head — refusing")

        err = _write_contained(workdir, finding.path, fixed)
        if err:
            return _finish(FixStatus.ERROR, err)

        # F8-002: untrusted test code must never run in the tree we commit
        # from — copy the tree (minus .git) and execute the suite there, so
        # hooks/target-file tampering cannot ride into the bot's commit
        testdir = Path(tempfile.mkdtemp(prefix="fl4write-fix-test-"))
        try:
            copy = _run(["cp", "-a", f"{workdir}/.", f"{testdir}/"], cwd=workdir)
            if copy.returncode != 0:
                return _finish(FixStatus.ERROR, "test-tree copy failed")
            import shutil as _sh
            _sh.rmtree(testdir / ".git", ignore_errors=True)
            tested = _run_tests(testdir, config)
        finally:
            shutil.rmtree(testdir, ignore_errors=True)
        if not tested:
            return _finish(FixStatus.TESTFAIL, "tests failed with fix applied")

        # F8-002 + F10-E001: the bytes about to be staged must still be the
        # model-tested patch, byte for byte (tests ran in an isolated copy;
        # this is the workdir belt against same-process interference). Reads
        # FAIL CLOSED — a deleted/unreadable target must never ride into the
        # fix PR, and whitespace tampering is caught by exact comparison.
        try:
            staged_now = (workdir / finding.path).read_bytes().decode("utf-8")
        except OSError:
            return _finish(FixStatus.ERROR, "target unreadable before staging (integrity) — refused")
        if staged_now != fixed:
            return _finish(FixStatus.ERROR, "target changed after tests (integrity) — refused")
        staged = _run(["git", "add", "--", finding.path], cwd=workdir)
        if staged.returncode != 0:
            return _finish(FixStatus.ERROR, f"git add failed: {staged.stderr[-80:]}")
        # F12-B001: privileged git ignores global/system config and hooks
        # (test-polluted HOME .gitconfig must never steer the real commit)
        commit_env = _git_hardened_env(_sandbox_env())
        # MECE round-3 (sol F3-003): the sandbox strips git identity vars and
        # HOME (~/.gitconfig) — every automated commit silently failed
        # "Please tell me who you are" (0 landed fixes explained). Identity is
        # explicit and bot-scoped.
        commit_env.update({
            "GIT_AUTHOR_NAME": "fl4write[bot]",
            "GIT_AUTHOR_EMAIL": "fl4write@kyanitelabs.tech",
            "GIT_COMMITTER_NAME": "fl4write[bot]",
            "GIT_COMMITTER_EMAIL": "fl4write@kyanitelabs.tech",
        })
        # the index tree is captured BEFORE the commit — post-commit the
        # committed tree must equal it (hook/race belt: untested bytes must
        # never ride into the commit)
        tree_before = _run(["git", "write-tree"], cwd=workdir, env=commit_env)
        if tree_before.returncode != 0 or not tree_before.stdout.strip():
            return _finish(FixStatus.ERROR, "cannot capture pre-commit tree (integrity) — refused")
        commit = _run(
            ["git", "commit", "-q", "-m",
             f"fix({finding.rule_id}): {scrub.inline(finding.message, 60)}\n\n"
             "Co-authored-by: fl4write <fl4write@kyanitelabs.tech>"],
            cwd=workdir, env=commit_env,
        )
        if commit.returncode != 0:
            # empty commit vs environmental failure must be told apart (A8):
            # nofix would misroute ops triage and the ci-watch break heuristic
            if "nothing to commit" in (commit.stderr or ""):
                return _finish(FixStatus.NOFIX, "nothing to commit (patch was a no-op)")
            return _finish(FixStatus.ERROR, f"git commit failed: {commit.stderr[-80:]}")
        tree_after = _run(["git", "rev-parse", "HEAD^{tree}"], cwd=workdir, env=commit_env)
        if tree_after.returncode != 0 or tree_after.stdout.strip() != tree_before.stdout.strip():
            # F12-B001: committed tree != the tree whose bytes were tested —
            # something modified content between staging and commit
            return _finish(FixStatus.ERROR, "committed tree differs from staged tree (integrity) — refused")
        # F8-003: a stable hash of head/rule/path/line — plain rule-id
        # branches collided across fix rounds and findings (non-fast-forward
        # pushes failed silently)
        import hashlib as _hl
        _tag = _hl.blake2b(
            f"{pr.head_sha}:{finding.rule_id}:{finding.path}:{finding.line}".encode(),
            digest_size=6).hexdigest()
        branch = f"fl4write/fix-{pr.number}-{_tag}"
        _run(["git", "branch", "-M", branch], cwd=workdir)
        # F13-B001: privileged push env is hardened (global/system git config
        # can never steer an authenticated push).
        push_env = _git_hardened_env(_push_token_env(workdir, token))
        askpass_envs.append(push_env)
        push = _run(
            ["git", "push", "-q", fetch_url, f"HEAD:refs/heads/{branch}"],
            cwd=workdir, timeout=120, env=push_env,
        )
        _drop_askpass(push_env)
        if push.returncode != 0:
            # F12-B003 (reopened F8-003): a retry after a failed PR creation
            # re-created the same branch from the same parent (a NEW sibling
            # commit) and the plain push rejected forever as non-fast-forward.
            # The branch is bot-owned under the own-PR rail: one force-with-
            # lease retry reconciles it; anything else is a real error.
            # F13-B002: the retry needs a FRESH askpass helper — the first
            # helper is already dropped (GIT_ASKPASS would point at a deleted
            # file and the retry would fail authentication)
            push2_env = _git_hardened_env(_push_token_env(workdir, token))
            askpass_envs.append(push2_env)
            push2 = _run(
                ["git", "push", "-q", "--force-with-lease", fetch_url,
                 f"HEAD:refs/heads/{branch}"],
                cwd=workdir, timeout=120, env=push2_env,
            )
            _drop_askpass(push2_env)
            if push2.returncode != 0:
                return _finish(FixStatus.ERROR, f"push failed: {push2.stderr[-100:]}")

        base = base or (_default_branch(pr.repo) if _binding_is_github(binding)
                        else _default_branch(pr.repo, binding=binding))
        from .renderer import _md_escape_block, path_plain  # heading-safe
        # model prose; display-form paths (MECE round-5, terra F5-002)

        safe_proposal = _md_escape_block(scrub.redact_credentials(scrub.scrub(finding.proposal or "")))
        pr_body = (
            "Automated fix by FL4WRITE.\n\n"
            f"Finding: [{scrub.inline(finding.severity, 24)}] {path_plain(finding.path)}:{finding.line} — {scrub.inline(finding.message)}\n"
            f"Proposal: {safe_proposal}\n\nTests pass. Review and merge."
        )
        scrub.assert_clean(pr_body)
        new_pr = _call_api(binding, "POST", f"/repos/{pr.repo}/pulls", {
            "title": f"fix({scrub.inline(finding.rule_id, 60)}): {scrub.inline(finding.message, 60)}",
            "head": branch,
            "base": base,
            "body": pr_body,
        })
        if not isinstance(new_pr, dict) or not isinstance(new_pr.get("number"), int) \
                or isinstance(new_pr.get("number"), bool) or not isinstance(new_pr.get("html_url"), str):
            return _finish(FixStatus.ERROR, "PR creation returned malformed envelope")
        return _finish(FixStatus.PR_OPENED, "", pr_number=new_pr["number"],
                       pr_url=new_pr["html_url"], branch=branch)
    except (writeguard.OutOfBoundsWrite, TelemetryCustodyError):
        raise
    except Exception as exc:  # contained into a result dict
        return _finish(FixStatus.ERROR, str(exc)[:200])
    finally:
        # MECE round-1 (luna F1-04): token-bearing askpass helpers lived in
        # sibling temp dirs and survived EXCEPTION paths (timeouts etc.) —
        # always drop every helper created this attempt, then the workdir.
        for e in askpass_envs:
            _drop_askpass(e)
        shutil.rmtree(workdir, ignore_errors=True)


def _pytest_verify_argv(parts: list[str]) -> list[str] | None:
    """Model the pytest part of a configured test_cmd for the DIFF-OWN-TESTS
    run. Options ride through with EXPLICIT arity; anything outside the model
    returns None — the caller degrades to UNVERIFIED instead of mis-parsing
    (F10-B001/E002, reopened F8-006: '-q tests/' used to swallow the suite
    path as -q's 'value'; value-taking options like -k lost their values).

    Model: long attached (--opt=val) kept; single-dash tokens are short-flag
    bundles (-q, -xv) OR short-with-attached-value (-kexpr) OR known separate
    forms; positional tokens are DROPPED (replaced by the diff's own files).
    """
    # short flags (no value) and short options that take a separate value
    _SHORT_FLAGS = frozenset("qvxsl")
    _SHORT_VALUE = frozenset("ckmoprW")
    # long flags (no value) with the pytest core grammar fl4write knows
    _LONG_FLAGS = frozenset({
        "--verbose", "--quiet", "--exitfirst", "--lf", "--ff", "--collect-only",
        "--no-header", "--disable-warnings", "--strict", "--strict-markers",
        "--continue-on-collection-errors", "--no-summary", "--keep-duplicates",
        "--no-cov", "--pdb", "--tb-native", "--pyargs",
    })
    # long options (and short options) that take a separate value
    _LONG_VALUE = frozenset({
        "-c", "-k", "-m", "-o", "-p", "-r", "-W",
        "--maxfail", "--tb", "--rootdir", "--basetemp", "--deselect",
        "--ignore", "--ignore-glob", "--confcutdir", "--override-ini",
        "--junitxml", "--junit-prefix", "--color", "--log-level", "--timeout",
        "--durations", "--durations-min", "--cov", "--cov-report",
    })
    try:
        i = parts.index("pytest")
    except ValueError:
        return None
    out = list(parts[: i + 1])
    j = i + 1
    while j < len(parts):
        tok = parts[j]
        if tok == "--":
            break  # everything after the separator is pytest's own paths
        if not tok.startswith("-"):
            j += 1  # positional path — replaced by the diff's own files
            continue
        if tok.startswith("--") and "=" in tok:
            # F13-E001 (reopened F10-E002): attached forms ride through ONLY
            # when the option name is allowlisted — '--unknown-flag=payload'
            # used to bypass the fail-closed contract entirely
            _name = tok.split("=", 1)[0]
            if _name not in _LONG_FLAGS and _name not in _LONG_VALUE:
                return None  # unmodeled attached option — fail closed
            out.append(tok)
            j += 1
            continue
        if tok.startswith("--"):
            if tok in _LONG_FLAGS:
                out.append(tok)
                j += 1
            elif tok in _LONG_VALUE and j + 1 < len(parts):
                out += [tok, parts[j + 1]]
                j += 2
            else:
                return None  # unmodeled long grammar — fail closed
            continue
        # single-dash: bundle of short flags, short+attached value, or known
        # short option with a separate value
        if len(tok) == 2:
            if tok in _LONG_VALUE and j + 1 < len(parts):
                out += [tok, parts[j + 1]]
                j += 2
            elif tok in _LONG_VALUE:
                return None  # value missing — pytest itself would refuse
            elif all(c in _SHORT_FLAGS for c in tok[1:]):
                out.append(tok)
                j += 1
            else:
                return None
            continue
        body = tok[1:]
        if body[0] in _SHORT_VALUE:
            out.append(tok)  # -kexpr / -mexpr attached form
            j += 1
        elif all(c in _SHORT_FLAGS for c in body):
            out.append(tok)  # -qx bundled flags
            j += 1
        else:
            return None
    return out


def verify_diff_tests(pr: PullRequest, config: RepoConfig, test_files: list[str],
                        deadline: float | None = None,
                        outcome: dict[str, str] | None = None) -> "Finding | None":
    """Deterministic spec check: check out the PR head in a sandbox worktree
    and run the repo's test command. If the diff's own tests FAIL, return a
    Critical Finding carrying the failure tail — no model in the loop for
    this class (both M3 and deepseek gave a planted, self-failing diff a
    clean review twice each; live-caught on the first-real-fix E2E).
    Returns None on any infrastructure trouble (never a false finding).
    Cycle-6: deadline-aware — the engine reserves budget at entry, but the
    fetch (180s) plus suite (test_timeout) never observed expiry mid-run.

    ``outcome`` (optional, filled in place) tells the caller WHY a None came
    back: status "passed" / "failed" / "unverified", and for unverified a
    ``kind`` — "policy" (the repo's test_cmd/test files cannot be isolated:
    expected, permanent) or "infra" (fetch/checkout/env/junit/deadline
    trouble: the deterministic layer silently did not run and must alert)."""
    from .models import Finding as _Finding

    def _set_outcome(status: str, kind: str = "", reason: str = "") -> None:
        if outcome is not None:
            outcome.clear()
            outcome.update({"status": status, "kind": kind, "reason": reason[:120]})

    token = _forge_token(_primary_forge_binding(config))
    workdir = Path(tempfile.mkdtemp(prefix="fl4write-verify-"))
    import time as _clock

    def _expired() -> bool:
        return deadline is not None and _clock.monotonic() >= deadline

    try:
        def _v_unverified(reason: str, kind: str = "infra", cmd: str = "setup",
                          **extra: object) -> None:
            # F13-B006 (reopened F12-B012): EVERY unverified exit emits its
            # outcome with a reason and kind — policy exits used to only log,
            # so a repo whose verifier never ran was invisible in telemetry
            _set_outcome("unverified", kind, str(reason))
            try:
                from . import telemetry as _tel
                _tel.emit("verify_tests", repo=pr.repo, head=pr.head_sha[:10],
                          cmd=cmd, files=test_files, ok=False,
                          unverified=True, unverified_kind=kind, reason=str(reason)[:80], **extra)
            except Exception:  # noqa: BLE001 - telemetry never blocks
                pass

        verify_askpass: list[dict[str, str]] = []
        if _expired():
            _v_unverified('cycle deadline already reached — UNVERIFIED')
            return None
        fetch_url = _remote_url(_primary_forge_binding(config), pr.repo)
        git_env = _git_hardened_env(_sandbox_env())
        if _run(["git", "init", "-q"], cwd=workdir, env=git_env).returncode != 0:
            _v_unverified("git init failed")
            return None
        pull_env = _git_hardened_env(_push_token_env(workdir, token))
        verify_askpass.append(pull_env)
        if _expired():
            _v_unverified('cycle deadline reached before fetch — UNVERIFIED')
            return None
        if _run(["git", "fetch", "-q", "--depth", "1", fetch_url, pr.head_sha],
                cwd=workdir, timeout=180, env=pull_env).returncode != 0:
            _v_unverified('git fetch failed')
            return None
        _drop_askpass(pull_env)  # MECE round-3 (sol F3-002): the token helper
        # must be gone BEFORE untrusted test code executes — it used to live
        # until finally, readable by same-user tests during the run
        if _run(["git", "checkout", "-q", "--detach", "FETCH_HEAD"], cwd=workdir, env=git_env).returncode != 0:
            _v_unverified('git checkout failed')
            return None
        # ONLY the diff's own test files — the whole-suite default would
        # attribute MAIN's pre-existing red to this diff (audit A3: a
        # false-Critical machine wearing the word 'deterministic').
        import shlex

        py_tests = [f for f in test_files if f.endswith(".py")]
        chain = bool(config.test_cmd and any(m in config.test_cmd for m in ("&&", ";", "|")))
        if config.test_cmd and "pytest" not in config.test_cmd.split():
            # F10-E003 (sol DOM-E, reopened F8-007): chained test_cmds
            # (DialectOS class: install+suite) and custom runners CANNOT run
            # THE DIFF'S OWN tests with host-controlled evidence — a whole-
            # suite chain run would attribute unrelated baseline red to the
            # changed file as a deterministic Critical. UNVERIFIED, no run.
            log.warning("verify_diff_tests: test_cmd %r cannot isolate the "
                        "diff's own tests — UNVERIFIED (no run, no finding)",
                        config.test_cmd)
            _v_unverified("test_cmd is not pytest and cannot isolate the diff's tests", "policy")
            return None
        if chain:
            # reached only when test_cmd mentions pytest in a chain word
            # (e.g. 'pytest x && ...'): same UNVERIFIED contract
            log.warning("verify_diff_tests: chained test_cmd %r cannot isolate "
                        "the diff's own tests — UNVERIFIED (no run, no finding)",
                        config.test_cmd)
            _v_unverified("chained test_cmd cannot isolate the diff's tests", "policy")
            return None
        else:
            # MECE round-6 (sol F6-E02/E03): the verify gate runs THE DIFF'S
            # OWN TESTS ONLY (audit A3) — an explicit pytest test_cmd must not
            # silently replace the changed-test paths with the whole suite
            # (unrelated baseline red minted false deterministic Criticals),
            # filenames stay LIST ELEMENTS (never joined then split — spaces
            # and option-like names corrupt), and paths ride behind '--' so
            # pytest never parses a 'test_-x.py' as an option.
            if config.test_cmd:
                parts = shlex.split(config.test_cmd)
                cmd = config.test_cmd
                if "pytest" in parts:
                    # F10-B001/E002 (reopened F8-006): option arity is modeled
                    # explicitly (_pytest_verify_argv); unmodeled grammar
                    # degrades to UNVERIFIED — never a mis-parsed argv
                    argv = _pytest_verify_argv(parts)
                    if argv is None:
                        log.warning("verify_diff_tests: pytest test_cmd %r uses "
                                    "option grammar outside the modeled "
                                    "allowlist — UNVERIFIED (no run, no finding)",
                                    config.test_cmd)
                        _v_unverified("pytest test_cmd option grammar outside the modeled allowlist",
                                      "policy")
                        return None
                else:
                    log.warning("verify_diff_tests: test_cmd %r is not pytest — "
                                "UNVERIFIED (no run, no finding)", config.test_cmd)
                    _v_unverified("test_cmd is not pytest", "policy")
                    return None
            else:
                argv = ["python3", "-m", "pytest"]
                cmd = "python3 -m pytest"
            if py_tests:
                argv += ["--"] + py_tests
            elif test_files:
                # F8-007: changed tests pytest cannot target (non-.py files
                # under an explicit pytest runner) must never fall back to a
                # whole-suite run — UNVERIFIED, never a misattributed
                # deterministic Critical
                log.warning("verify_diff_tests: changed tests are not python "
                            "under a pytest runner — UNVERIFIED")
                _v_unverified("changed tests are not python under a pytest runner", "policy")
                return None
            else:
                argv += ["tests/"]  # no changed python tests: repo default
            # options ride BEFORE the '--' separator (never after the file
            # paths): default quiet/line output + configured deselects.
            # F12-B006: known_env_failures used to apply ONLY to explicit
            # test_cmds — the default pytest path silently ran a changed
            # known-broken test and minted a false deterministic Critical
            extra: list[str] = ["-q", "--tb=line"] if not config.test_cmd else []
            seen_deselects: set[str] = set()
            for excl in config.known_env_failures:
                if excl not in seen_deselects:
                    seen_deselects.add(excl)
                    extra += ["--deselect", excl]
            if extra:
                try:
                    sep = argv.index("--")
                except ValueError:
                    sep = len(argv)
                argv = argv[:sep] + extra + argv[sep:]
        # F13-B001 (round 13, CRITICAL, reopened F12-B001): verifier tests are
        # EXECUTED untrusted code — they used to run with the REAL HOME (the
        # token helper was dropped but ~/.sinter stayed readable) and could
        # plant ~/.gitconfig that later privileged git honored. Fresh
        # disposable HOME per run, sandbox env; cleaned in the function
        # finally alongside the workdir.
        _vhome = tempfile.mkdtemp(prefix="fl4write-verify-home-")
        env = _sandbox_env_for(_vhome)
        _t0 = time.monotonic()
        if _expired():
            _v_unverified('cycle deadline reached before test run — UNVERIFIED')
            return None
        from . import telemetry as _tel
        # Every non-pytest or chained test_cmd returned policy-UNVERIFIED above,
        # so only junit-gated pytest runs reach here. Fail closed (and loud) if
        # that invariant is ever broken instead of running an unevidenced suite.
        if "pytest" not in cmd or chain:
            _v_unverified("internal: unisolated runner reached the run step", "infra", cmd)
            return None
        # host-controlled evidence (UltraQA P4/Sol): junit is written only
        # by a suite that genuinely completed; os._exit(0) at import can
        # fake rc and text, never the junit artifact.
        junit_dir = Path(tempfile.mkdtemp(prefix="fl4write-verify-junit-"))
        junit = junit_dir / "results.xml"
        try:
            green, result = _pytest_evidence(argv, workdir, config.test_timeout, env, junit)
            if not green:
                # F11-B005 (round 11, luna DOM-B, reopened F8-008): a
                # non-green junit run is a REAL test failure only when the
                # suite COMPLETED and wrote failures. Missing evidence with
                # a NONZERO exit (import/collection/env failures) and
                # errors-only junit are infrastructure trouble = UNVERIFIED,
                # never a deterministic Critical. A zero-exit with NO junit
                # stays the hostile killed-suite class (a finding).
                import xml.etree.ElementTree as _ET
                if not junit.exists() and result.returncode != 0:
                    log.warning("verify_diff_tests: pytest exited %s with no "
                                "junit evidence — infra UNVERIFIED, no finding",
                                result.returncode)
                    # F12-B012: infra paths emit their terminal outcome too
                    _v_unverified(f"pytest exited {result.returncode} with no junit evidence",
                                  "infra", cmd, latency_s=round(time.monotonic() - _t0, 1))
                    return None
                if junit.exists():
                    try:
                        _root = _ET.parse(junit).getroot()
                        _suites = [_root] if _root.tag == "testsuite" \
                            else _root.findall("testsuite")
                        _fails = sum(int(s.get("failures", "0") or 0) for s in _suites)
                        _errs = sum(int(s.get("errors", "0") or 0) for s in _suites)
                        if _fails == 0 and _errs > 0:
                            log.warning("verify_diff_tests: junit shows errors-only "
                                        "(%s) — infra UNVERIFIED, no finding", _errs)
                            _v_unverified(f"junit shows errors only ({_errs})", "infra", cmd,
                                          latency_s=round(time.monotonic() - _t0, 1))
                            return None
                    except Exception as exc:  # noqa: BLE001
                        log.warning("verify_diff_tests: junit unreadable (%s) — "
                                    "infra UNVERIFIED, no finding", exc)
                        _v_unverified(f"junit unreadable: {type(exc).__name__}", "infra", cmd,
                                      latency_s=round(time.monotonic() - _t0, 1))
                        return None
        finally:
            shutil.rmtree(junit_dir, ignore_errors=True)
        if green:
            _tel.emit("verify_tests", repo=pr.repo, head=pr.head_sha[:10], cmd=cmd,
                      files=test_files, ok=True, latency_s=round(time.monotonic() - _t0, 1))
            _set_outcome("passed")
            return None
        # junit-gated pytest failures ARE test failures
        _tel.emit("verify_tests", repo=pr.repo, head=pr.head_sha[:10], cmd=cmd,
                  files=test_files, ok=False, latency_s=round(time.monotonic() - _t0, 1))
        _set_outcome("failed")
        tail = (result.stdout + "\n" + result.stderr).strip().splitlines()
        # Sol-B2: the verifier records the EXACT evidence it ran — command,
        # files, head SHA — so the claim is auditable, not asserted
        return _Finding(
            rule_id="tests",
            severity="Critical",
            path=test_files[0] if test_files else "tests",
            line=1,
            category="CI",
            message=(
                f"The diff's own tests FAIL or did not run (verified: cmd={cmd!r}; "
                f"files={test_files!r}; head={pr.head_sha[:10]}): "
                + " | ".join(tail[-3:])[:240]
            ),
        )
    except (writeguard.OutOfBoundsWrite, TelemetryCustodyError):
        raise
    except Exception as exc:  # noqa: BLE001 — infrastructure trouble is never a finding
        log.warning("verify_diff_tests infra failure for %s#%s: %s", pr.repo, pr.number, exc)
        try:
            _v_unverified(f"infra: {type(exc).__name__}")
        except TelemetryCustodyError:
            raise
        except Exception:  # noqa: BLE001
            pass
        return None
    finally:
        for e in verify_askpass:  # MECE round-1 (luna F1-04): drop on every path
            _drop_askpass(e)
        shutil.rmtree(workdir, ignore_errors=True)
        # F13-B001: the per-run disposable test HOME dies with the attempt
        try:
            shutil.rmtree(_vhome, ignore_errors=True)
        except NameError:
            pass


def open_issue(repo: str, title: str, body: str,
               config: RepoConfig | None = None) -> int:
    """Open an issue as the bot (CI-watch escalation surface). The issues LANE
    stays comment-only; this is the one bounded exception, config-gated by
    ci_watch.escalate_issues. `config` routes a Forgejo primary through its
    own binding; omitted = GitHub (legacy)."""
    binding = _primary_forge_binding(config) if config is not None else None
    resp = _call_api(binding, "POST", f"/repos/{repo}/issues", {"title": title, "body": body})
    num = resp.get("number") if isinstance(resp, dict) else None
    if isinstance(num, bool) or not isinstance(num, int) or num <= 0:
        raise ForgeError(f"github open_issue {repo}: malformed response envelope")
    return num


def _commit_ci_green(config: RepoConfig, sha: str, number: int,
                     deadline: float | None = None) -> bool | None:
    """Full green evaluation for one head SHA: paginated check-runs plus
    legacy combined commit status. False on any red/pending/vacuous/capped
    evidence — callers treat False as do-not-merge. None on deadline
    expiry (fail-safe: callers defer rather than merge blind). _gh_api
    failures propagate to the row-level containment belt (skip)."""
    import time as _time

    forgejo = _forgejo_binding(_primary_forge_binding(config))
    if forgejo is not None:
        return _forgejo_ci_green(config, forgejo, sha, number, deadline)
    page = 1
    check_runs: list[dict] = []
    while True:
        if deadline is not None and _time.monotonic() >= deadline:
            log.warning("check-runs scan on %s#%s: deadline reached — deferring",
                        config.repo, number)
            return None
        if page > 20:
            # F11-B008/F12-B004: capped evidence is INCOMPLETE — never merges.
            log.warning("check-runs scan on %s#%s: >20 full pages — capped "
                        "(ci_green forced false)", config.repo, number)
            return False
        checks = _gh_api(
            "GET",
            f"/repos/{config.repo}/commits/{sha}/check-runs"
            f"?per_page=100&page={page}")
        if not isinstance(checks, dict) or not isinstance(checks.get("check_runs"), list):
            log.warning("check-runs scan on %s#%s: malformed envelope — ci_green forced false",
                        config.repo, number)
            return False
        raw_batch = checks["check_runs"]
        if any(c is not None and not isinstance(c, dict) for c in raw_batch):
            log.warning("check-runs scan on %s#%s: malformed check-run row — ci_green forced false",
                        config.repo, number)
            return False
        batch = [c for c in raw_batch if isinstance(c, dict)]
        check_runs += batch
        if len(raw_batch) < 100:
            break
        page += 1
    runs = [c for c in check_runs if c.get("status") == "completed"]
    pending = [c for c in check_runs if c.get("status") != "completed"]
    # Non-vacuous gate: no checks at all is NOT green; pending runs
    # are NOT green (all([]) used to bless both).
    if not (bool(runs) and not pending
            and all(c.get("conclusion") == "success" for c in runs)):
        return False
    # F8-005: legacy commit STATUSES also gate.
    return _combined_status(config, sha) == "success"


def _forgejo_ci_green(config: RepoConfig, binding: ForgeBinding, sha: str,
                      number: int, deadline: float | None = None) -> bool | None:
    """Forgejo has no check-runs: green = commit STATUSES, latest per context,
    non-empty, all `success`. Same fail-closed shape as the GitHub scan —
    malformed/capped/pending/vacuous evidence is False, deadline expiry None."""
    import time as _time

    latest: dict[str, dict] = {}
    page = 1
    while True:
        if deadline is not None and _time.monotonic() >= deadline:
            log.warning("status scan on %s#%s: deadline reached — deferring",
                        config.repo, number)
            return None
        if page > 20:
            log.warning("status scan on %s#%s: >20 full pages — capped "
                        "(ci_green forced false)", config.repo, number)
            return False
        rows = _forge_api(binding, "GET",
                          f"/repos/{config.repo}/commits/{sha}/statuses?limit=50&page={page}")
        if not isinstance(rows, list) or any(not isinstance(r, dict) for r in rows):
            log.warning("status scan on %s#%s: malformed envelope — ci_green forced false",
                        config.repo, number)
            return False
        for row in rows:
            context, ident = row.get("context"), row.get("id")
            if not isinstance(context, str) or not context \
                    or isinstance(ident, bool) or not isinstance(ident, int):
                log.warning("status scan on %s#%s: malformed status row — ci_green forced false",
                            config.repo, number)
                return False
            if context not in latest or ident > latest[context]["id"]:
                latest[context] = row
        if len(rows) < 50:
            break
        page += 1
    # Non-vacuous: no statuses at all is NOT green; pending is NOT green.
    return bool(latest) and all(r.get("status") == "success" for r in latest.values())


def _combined_status(config: RepoConfig, sha: str) -> str | None:
    """Combined commit-status state for one SHA, or None when unqueryable
    (probe failure reads as not-green at every call site)."""
    try:
        combined = _gh_api("GET", f"/repos/{config.repo}/commits/{sha}/status")
    except (writeguard.OutOfBoundsWrite, TelemetryCustodyError):
        raise
    except Exception:  # noqa: BLE001 - status probe failure = not green
        return None
    return (combined or {}).get("state") if isinstance(combined, dict) else None


def _pr_changed_files(repo: str, number: int,
                      binding: ForgeBinding | None = None) -> list[dict] | None:
    """The PR's changed-file list — the ONLY input to protected-path classification.

    Returns None when the list cannot be read COMPLETELY (transport error,
    non-list payload, or the 20-page cap). The classifier treats None as
    "every merge is protected" (fail closed): partial evidence must never
    authorize a merge.
    """
    files: list[dict] = []
    page = 1
    param, size = _list_page_params(binding)
    while True:
        if page > 20:  # same liveness bound as the check-run scan
            log.warning("changed-file scan on %s#%s: >20 full pages — capped "
                        "(merge forced closed)", repo, number)
            return None
        try:
            batch = _call_api(binding, "GET",
                              f"/repos/{repo}/pulls/{number}/files?{param}={size}&page={page}")
        except (writeguard.OutOfBoundsWrite, TelemetryCustodyError):
            raise
        except Exception as exc:  # noqa: BLE001 — unreadable evidence = fail closed
            log.warning("changed-file scan failed for %s#%s: %s", repo, number, exc)
            return None
        if not isinstance(batch, list):
            log.warning("changed-file scan for %s#%s returned %s — merge forced closed",
                        repo, number, type(batch).__name__)
            return None
        files += batch
        if len(batch) < size:
            return files
        page += 1


def _forgejo_merge(binding: ForgeBinding, repo: str, number: int,
                   head_sha: str) -> dict[str, Any]:
    """Squash-merge on Forgejo with the head-sha precondition, then PROVE it.

    Forgejo answers a successful merge with an EMPTY 200, so the response
    proves nothing: read the PR back and require merged:true, the same head
    sha, and a real merge-commit sha. Anything else returns {} (not proven)."""
    _forge_api(binding, "POST", f"/repos/{repo}/pulls/{number}/merge",
               {"Do": "squash", "head_commit_id": head_sha})
    observed = _forge_api(binding, "GET", f"/repos/{repo}/pulls/{number}")
    if (not isinstance(observed, dict) or observed.get("merged") is not True
            or not isinstance(observed.get("head"), dict)
            or observed["head"].get("sha") != head_sha):
        return {}
    merge_sha = observed.get("merge_commit_sha")
    if not isinstance(merge_sha, str) or not merge_sha:
        return {}
    return {"merged": True, "sha": merge_sha}


def check_and_merge_own_prs(config: RepoConfig, bot_identity: str,
                               deadline: float | None = None) -> list[dict]:
    """Check our own open fix PRs; merge those with ALL checks completed green.

    Per-PR containment: a blocked/not-green PR skips; it never aborts the scan
    (the gate used to raise outside the try that was written to catch it).
    Cycle-3: deadline-aware — each page and each PR rechecks, so a CI-heavy
    repo cannot stall the cycle after the engine's one gate passed.
    """
    import time as _time

    def _expired() -> bool:
        return deadline is not None and _time.monotonic() >= deadline

    merged: list[dict] = []
    owner = config.repo.split("/")[0]
    binding = _primary_forge_binding(config)
    forgejo = _forgejo_binding(binding)
    is_github = forgejo is None
    page_param, page_size = _list_page_params(binding)
    prs: list = []
    try:
        page = 1
        while True:  # MECE round-3 (sol F3-007): paginate — fix PRs past the
            # first page were never evaluated or merged
            if _expired():
                log.warning("own-PR scan on %s: deadline reached — deferring remainder",
                            config.repo)
                return merged
            if page > 20:
                # F11-B008: a liveness bound — a forge that keeps returning
                # full pages must not block the cycle forever
                log.warning("own-PR scan on %s: >20 full pages — capped "
                            "(rows past the cap invisible to this scan)", config.repo)
                break
            batch = _call_api(binding, "GET",
                              f"/repos/{config.repo}/pulls?state=open&{page_param}={page_size}&page={page}")
            if not isinstance(batch, list):
                # Round-3 hunt: a shape-drifted envelope used to end the
                # scan silently (zero merges, no signal). Name it loudly;
                # rows collected so far still get evaluated below.
                log.warning("own-PR scan on %s: non-list envelope on page %s (%s) — "
                            "stopping scan, collected rows still evaluated",
                            config.repo, page, type(batch).__name__)
                break
            prs += batch
            if len(batch) < page_size:
                break
            page += 1
    except (writeguard.OutOfBoundsWrite, TelemetryCustodyError):
        raise
    except Exception as exc:

        log.warning("own-PR scan failed for %s: %s", config.repo, exc)
        return merged
    for pr_data in prs:
        number = None  # F7-B001: excepts below must never NameError
        if _expired():
            log.warning("own-PR scan on %s: deadline reached — deferring remainder",
                        config.repo)
            return merged
        try:  # F7-B001: row-level containment starts BEFORE field access —
            # a malformed row must skip, never kill the scan for later PRs
            if not isinstance(pr_data, dict):
                log.warning("own-PR scan: malformed row skipped: %s", str(pr_data)[:120])
                continue
            # F10-B004: booleans are not numbers — int(True) == 1 would make a
            # forged boolean row target PR #1
            number = pr_data.get("number")
            if isinstance(number, bool) or not isinstance(number, int) or number <= 0:
                log.warning("own-PR scan: unusable row number %r skipped", number)
                continue
            head_obj = pr_data.get("head")
            if not isinstance(head_obj, dict):
                continue
            head_ref = head_obj.get("ref")
            if not isinstance(head_ref, str) or not head_ref.startswith("fl4write/"):
                continue
            head_sha = head_obj.get("sha")
            if not isinstance(head_sha, str) or not re.fullmatch(r"[0-9a-fA-F]{40}", head_sha):
                log.warning("own-PR scan: unusable head sha on #%s skipped", number)
                continue
            if "repo" in head_obj:
                hr = head_obj.get("repo")
                hr_name = hr.get("full_name") if isinstance(hr, dict) else None
                if not isinstance(hr_name, str) or hr_name.casefold() != config.repo.casefold():
                    log.warning("own-PR scan: refusing fork/deleted-fork PR #%s", number)
                    continue
            author = (pr_data.get("user") or {}).get("login", "")
            # MECE round-1 (luna F1-05): check-runs must be PAGINATED — the
            # default page (~100) hid failing runs on CI-heavy repos, which
            # would let the merge gate bless a red PR as green.
            ci_green = _commit_ci_green(config, head_sha, number,
                                        deadline=deadline)
            if ci_green is None:
                return merged  # scan hit the deadline: defer the remainder
            # Cycle-5 review: re-evaluate IMMEDIATELY before the PUT — the
            # scan above can be minutes old on CI-heavy repos. Same full
            # predicate (check-runs + statuses), so a flip in either lane
            # defers. Narrows, not closes: no atomic primitive exists.
            if ci_green:
                if _expired():
                    log.warning("merge of %s#%s deferred: deadline reached "
                                "before final re-probe", config.repo, number)
                    return merged
                fresh = _commit_ci_green(config, head_sha, number,
                                         deadline=deadline)
                if not fresh:
                    log.warning("merge of %s#%s deferred: CI flipped since scan",
                                config.repo, number)
                    ci_green = False
            # The gate re-verifies authorship + CI IN CODE. is_own_identity
            # accepts the current + legacy bot slugs across renames.
            # E2 (t_5a7e1b77): guard/auth/merge changes NEVER auto-merge. The
            # cheap gate checks run first (no API call for a PR that cannot
            # merge anyway); the classifier then decides from the PR's
            # changed-file list ONLY — never from title, commit message or
            # author. merge_own_pr re-checks the decision at the gate itself.
            merge_precheck(author=author, bot_identity=bot_identity,
                           ci_green=ci_green, config=config)
            merge_decision = mergepolicy.decide(
                repo=config.repo, pr=number, head=head_sha,
                changed_files=(_pr_changed_files(config.repo, number) if is_github
                               else _pr_changed_files(config.repo, number, binding=binding)),
                gate_policy=config.gate)
            merge_own_pr(author=author, bot_identity=bot_identity, ci_green=ci_green,
                         config=config, merge_decision=merge_decision)
            if forgejo is None:
                _resp = _gh_api("PUT", f"/repos/{config.repo}/pulls/{number}/merge", {
                    "merge_method": "squash",
                    "sha": pr_data["head"]["sha"],  # F8-004: precondition
                })
            else:
                _resp = _forgejo_merge(forgejo, config.repo, number, head_sha)
            # F13-B007: a merge is real only when the API PROVES it — the
            # response used to be discarded and every non-exception outcome
            # reported as merged
            # F14-B003: a squash merge returns the NEW merge-commit sha —
            # the head-sha precondition stays on the REQUEST; the response
            # proves completion via merged:true plus a real returned sha
            if not isinstance(_resp, dict) or _resp.get("merged") is not True \
                    or not isinstance(_resp.get("sha"), str) \
                    or not _resp.get("sha"):
                log.warning("merge of %s#%s did not prove completion: %s",
                            config.repo, number, str(_resp)[:160])
                continue
            merged.append({"pr": number, "status": "merged"})
            log.info("merged own fix PR #%s on %s (owner=%s)", number, config.repo, owner)
        except (writeguard.OutOfBoundsWrite, TelemetryCustodyError):
            raise
        except FixLaneBlocked as exc:
            log.info("PR #%s not mergeable yet: %s", number, exc)  # per-PR skip, scan continues
        except Exception as exc:

            log.warning("merge failed for #%s: %s", number, exc)
    return merged
