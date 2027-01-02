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

Layout: this module keeps the sandbox/env, git, forge-routing and test-runner
seams; the fix attempt (executor_fix), the diff-own-tests verifier
(executor_verify) and the own-PR merge lane (executor_merge) live in sibling
modules that call these seams through this module and are re-exported here.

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
import os
import shutil
import shlex
import stat
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from .writeguard import OutOfBoundsWrite
from .telemetry import TelemetryCustodyError
from . import forge_urls, git_client, http_client, writeguard
from .config import ForgeBinding, RepoConfig
from .forges import ForgeError

# Call-time seams for the split modules (executor_fix / executor_merge): they
# call these as `executor.<name>` so tests can monkeypatch them here.
from .analyzer import _call_model  # noqa: F401
from .fixlane import dependency_depth, escalate, fix_allowed, merge_own_pr, merge_precheck  # noqa: F401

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
    "requires. Preserve existing passing behavior (when patching tests, keep "
    "preservation assertions alongside the regression check for the defect). "
    'If you cannot fix it, reply {"fixed_content": null}.'
)

# Test subprocesses see a MINIMAL environment — model-generated patches and
# organic-PR tests are EXECUTED CODE and must never reach tokens, keys, or the
# secret store (the lethal trifecta). MECE round-1 audit (luna F1-02): keeping
# the real HOME let executed code read ~/.config secret stores (all org keys) —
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
    ABSOLUTE paths (/Users/<runner>/.config/...) — true isolation needs OS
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
    # user-site packages (e.g. pytest) live under the REAL home's .local /
    # Library/Python — re-expose that dir when pytest is missing or resolves
    # inside user site-packages, since HOME is redirected to the sandbox dir.
    try:
        import importlib.util as _iu
        import site as _site
        _user_site = _site.getusersitepackages()
        real_user = Path(_user_site) if isinstance(_user_site, str) else None
        _spec = _iu.find_spec("pytest")
        _need_user_site = _spec is None
        if not _need_user_site and real_user is not None and _spec is not None and _spec.origin:
            try:
                _need_user_site = Path(_spec.origin).resolve().is_relative_to(real_user.resolve())
            except (OSError, ValueError):
                _need_user_site = False
        if _need_user_site and real_user is not None and real_user.is_dir():
            prev = out.get("PYTHONPATH")
            out["PYTHONPATH"] = str(real_user) + (os.pathsep + prev if prev else "")
    except (OutOfBoundsWrite, TelemetryCustodyError):
        raise
    except Exception as exc:  # noqa: BLE001 — sandbox user-site probe never blocks
        log.debug("user-site pytest probe skipped: %s", type(exc).__name__)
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
    try:
        helper.write_text("#!/bin/sh\nprintf '%s\\n' " + shlex.quote(token) + "\n")
        helper.chmod(stat.S_IRUSR | stat.S_IXUSR)
    except BaseException:  # fl4write: allow-MP1: removes temp askpass dir (ignore_errors=True) then bare re-raise preserves guard identity
        shutil.rmtree(askpass_dir, ignore_errors=True)
        raise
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
        if tok in ("--junitxml", "--junit-xml", "--junit-prefix"):
            i += 2  # drop the option and its separate value
            continue
        if tok.startswith(("--junitxml=", "--junit-xml=", "--junit-prefix=")):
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
        from .junit_parse import JUnitParseError, parse_junit

        if not junit_path.exists():
            log.warning("pytest exited 0 but wrote no junit evidence — treating as "
                        "failure (killed-suite class, UltraQA P4)")
            return False, result
        _ids, green, _digest, counts = parse_junit(junit_path)
        executed = counts["tests"] - counts["skipped"]
        if executed <= 0 or counts["failures"] or counts["errors"] \
                or counts["disabled"] or counts["ignored"]:
            log.warning("pytest junit evidence not green (tests=%s skipped=%s failures=%s errors=%s disabled=%s ignored=%s)",
                        counts["tests"], counts["skipped"], counts["failures"],
                        counts["errors"], counts["disabled"], counts["ignored"])
            return False, result
        return green, result
    except (OutOfBoundsWrite, TelemetryCustodyError):
        raise
    except (JUnitParseError, Exception) as exc:  # noqa: BLE001 — evidence failure is a gate failure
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
    default = os.environ.get("CODESITTER_TEST_CMD", f"{sys.executable} -m pytest tests/ -x -q --tb=line")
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
        or (len(argv) >= 3 and Path(argv[0]).name.startswith("python")
            and argv[1] == "-m" and argv[2] == "pytest")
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


# --- split modules (re-exported) -----------------------------------------
# The fix attempt, the diff-own-tests verifier and the own-PR merge lane live
# in sibling modules. They resolve every seam above (and the fixlane rails /
# model call imported at the top) through this module at CALL time, so
# `monkeypatch.setattr(executor, "<name>", ...)` keeps reaching them, and
# `from fl4write.executor import <name>` keeps working for every moved name.
from .executor_fix import attempt_fix  # noqa: E402,F401
from .executor_merge import (  # noqa: E402,F401
    _combined_status,
    _commit_ci_green,
    _forgejo_ci_green,
    _forgejo_merge,
    _pr_changed_files,
    check_and_merge_own_prs,
)
from .executor_verify import _pytest_verify_argv, verify_diff_tests  # noqa: E402,F401
