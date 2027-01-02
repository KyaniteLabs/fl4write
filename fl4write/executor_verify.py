"""Deterministic diff-own-tests verifier (split out of executor.py).

``verify_diff_tests`` checks out the PR head in a sandbox worktree and runs
THE DIFF'S OWN tests with host-controlled junit evidence. A completed red run
is a Critical finding; every other exit is UNVERIFIED with a recorded reason
and kind ("policy" or "infra"), never a false finding.

Seams the suite monkeypatches (``_run``, ``_push_token_env``,
``_drop_askpass``, ``_pytest_evidence``, ``_sandbox_env_for``, ...) live on
``fl4write.executor`` and are resolved through it at CALL time, so a patch on
the executor module still reaches this code. ``fl4write.executor`` re-exports
the public names below.
"""

from __future__ import annotations

import contextlib
import logging
import shlex
import shutil
import sys
import tempfile
import time
from pathlib import Path

from .writeguard import OutOfBoundsWrite
from . import writeguard
from .config import RepoConfig
from .models import Finding, PullRequest
from .telemetry import TelemetryCustodyError

log = logging.getLogger("fl4write.executor")

_CHAIN_MARKERS = ("&&", ";", "|")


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
        if tok.startswith("--"):
            taken = _long_option_tokens(parts, j)
        elif len(tok) == 2:
            taken = _short_option_tokens(parts, j)
        else:
            taken = _short_bundle_tokens(tok)
        if taken is None:
            return None  # unmodeled grammar — fail closed
        out += taken
        j += len(taken)
    return out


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


def _long_option_tokens(parts: list[str], j: int) -> list[str] | None:
    """Tokens consumed by the '--' option at parts[j], or None when the
    option is outside the modeled grammar."""
    tok = parts[j]
    if "=" in tok:
        # F13-E001 (reopened F10-E002): attached forms ride through ONLY
        # when the option name is allowlisted — '--unknown-flag=payload'
        # used to bypass the fail-closed contract entirely
        _name = tok.split("=", 1)[0]
        if _name not in _LONG_FLAGS and _name not in _LONG_VALUE:
            return None  # unmodeled attached option — fail closed
        return [tok]
    if tok in _LONG_FLAGS:
        return [tok]
    if tok in _LONG_VALUE and j + 1 < len(parts):
        return [tok, parts[j + 1]]
    return None  # unmodeled long grammar — fail closed


def _short_option_tokens(parts: list[str], j: int) -> list[str] | None:
    """Tokens consumed by a two-character single-dash token: a known short
    option with a separate value, or a short flag."""
    tok = parts[j]
    if tok in _LONG_VALUE and j + 1 < len(parts):
        return [tok, parts[j + 1]]
    if tok in _LONG_VALUE:
        return None  # value missing — pytest itself would refuse
    if all(c in _SHORT_FLAGS for c in tok[1:]):
        return [tok]
    return None


def _short_bundle_tokens(tok: str) -> list[str] | None:
    """A longer single-dash token: short option with an attached value
    (-kexpr) or a bundle of short flags (-qx)."""
    body = tok[1:]
    if body[0] in _SHORT_VALUE:
        return [tok]  # -kexpr / -mexpr attached form
    if all(c in _SHORT_FLAGS for c in body):
        return [tok]  # -qx bundled flags
    return None


class _VerifyRecorder:
    """Fills the caller's ``outcome`` dict and emits the verify_tests event
    for every UNVERIFIED exit."""

    def __init__(self, pr: PullRequest, test_files: list[str],
                 outcome: dict[str, str] | None) -> None:
        self.pr = pr
        self.test_files = test_files
        self.outcome = outcome

    def set(self, status: str, kind: str = "", reason: str = "") -> None:
        if self.outcome is not None:
            self.outcome.clear()
            self.outcome.update({"status": status, "kind": kind, "reason": reason[:120]})

    def unverified(self, reason: str, kind: str = "infra", cmd: str = "setup",
                   **extra: object) -> None:
        # F13-B006 (reopened F12-B012): EVERY unverified exit emits its
        # outcome with a reason and kind — policy exits used to only log,
        # so a repo whose verifier never ran was invisible in telemetry
        self.set("unverified", kind, str(reason))
        try:
            from . import telemetry as _tel
            _tel.emit("verify_tests", repo=self.pr.repo, head=self.pr.head_sha[:10],
                      cmd=cmd, files=self.test_files, ok=False,
                      unverified=True, unverified_kind=kind, reason=str(reason)[:80], **extra)
        except TelemetryCustodyError:
            raise
        except OutOfBoundsWrite:
            raise
        except Exception as exc:  # noqa: BLE001 — telemetry never blocks
            log.debug("verify_tests telemetry emit failed: %s", type(exc).__name__)


def _expired(deadline: float | None) -> bool:
    return deadline is not None and time.monotonic() >= deadline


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
    rec = _VerifyRecorder(pr, test_files, outcome)
    token = _ex._forge_token(_ex._primary_forge_binding(config))
    workdir = Path(tempfile.mkdtemp(prefix="fl4write-verify-"))
    verify_askpass: list[dict[str, str]] = []
    vhome: str | None = None
    try:
        plan = _verify_argv(config, test_files, rec)
        if plan is None:
            return None
        if not _verify_checkout(pr, config, token, workdir, deadline, rec, verify_askpass):
            return None
        argv, cmd, chain = plan
        # F13-B001 (round 13, CRITICAL, reopened F12-B001): verifier tests are
        # EXECUTED untrusted code — they used to run with the REAL HOME (the
        # token helper was dropped but ~/.sinter stayed readable) and could
        # plant ~/.gitconfig that later privileged git honored. Fresh
        # disposable HOME per run, sandbox env; cleaned in the function
        # finally alongside the workdir.
        vhome = tempfile.mkdtemp(prefix="fl4write-verify-home-")
        env = _ex._sandbox_env_for(vhome)
        t0 = time.monotonic()
        if _expired(deadline):
            rec.unverified('cycle deadline reached before test run — UNVERIFIED')
            return None
        # Every non-pytest or chained test_cmd returned policy-UNVERIFIED above,
        # so only junit-gated pytest runs reach here. Fail closed (and loud) if
        # that invariant is ever broken instead of running an unevidenced suite.
        if "pytest" not in cmd or chain:
            rec.unverified("internal: unisolated runner reached the run step", "infra", cmd)
            return None
        return _run_verify_suite(pr, config, test_files, argv, cmd, workdir, env, t0, rec)
    except (writeguard.OutOfBoundsWrite, TelemetryCustodyError):
        raise
    except Exception as exc:  # noqa: BLE001 — infrastructure trouble is never a finding
        log.warning("verify_diff_tests infra failure for %s#%s: %s", pr.repo, pr.number, exc)
        try:
            rec.unverified(f"infra: {type(exc).__name__}")
        except TelemetryCustodyError:
            raise
        except OutOfBoundsWrite:
            raise
        except Exception as exc:  # noqa: BLE001 — telemetry never blocks
            log.debug("verify_tests infra telemetry emit failed: %s", type(exc).__name__)
        return None
    finally:
        for e in verify_askpass:  # MECE round-1 (luna F1-04): drop on every path
            with contextlib.suppress(OSError):  # a cleanup must never replace the in-flight exception
                _ex._drop_askpass(e)
        shutil.rmtree(workdir, ignore_errors=True)
        # F13-B001: the per-run disposable test HOME dies with the attempt
        if vhome is not None:
            shutil.rmtree(vhome, ignore_errors=True)


def _verify_checkout(pr: PullRequest, config: RepoConfig, token: str, workdir: Path,
                     deadline: float | None, rec: _VerifyRecorder,
                     verify_askpass: list[dict[str, str]]) -> bool:
    """Fetch the exact PR head into ``workdir`` and detach onto it. False
    (after recording the UNVERIFIED reason) on deadline or git trouble.

    Every askpass env created here is appended to ``verify_askpass`` so the
    caller's finally drops it on every path."""
    if _expired(deadline):
        rec.unverified('cycle deadline already reached — UNVERIFIED')
        return False
    fetch_url = _ex._remote_url(_ex._primary_forge_binding(config), pr.repo)
    git_env = _ex._git_hardened_env(_ex._sandbox_env())
    if _ex._run(["git", "init", "-q"], cwd=workdir, env=git_env).returncode != 0:
        rec.unverified("git init failed")
        return False
    pull_env = _ex._git_hardened_env(_ex._push_token_env(workdir, token))
    verify_askpass.append(pull_env)
    if _expired(deadline):
        rec.unverified('cycle deadline reached before fetch — UNVERIFIED')
        return False
    if _ex._run(["git", "fetch", "-q", "--depth", "1", "--", fetch_url, pr.head_sha],
                cwd=workdir, timeout=180, env=pull_env).returncode != 0:
        rec.unverified('git fetch failed')
        return False
    _ex._drop_askpass(pull_env)  # MECE round-3 (sol F3-002): the token helper
    # must be gone BEFORE untrusted test code executes — it used to live
    # until finally, readable by same-user tests during the run
    if _ex._run(["git", "checkout", "-q", "--detach", "FETCH_HEAD"], cwd=workdir, env=git_env).returncode != 0:
        rec.unverified('git checkout failed')
        return False
    head_verify = _ex._run(["git", "rev-parse", "HEAD"], cwd=workdir, env=git_env)
    if head_verify.returncode != 0 or head_verify.stdout.strip() != pr.head_sha:
        rec.unverified("checked-out HEAD does not match PR head")
        return False
    return True


def _verify_argv(config: RepoConfig, test_files: list[str],
                 rec: _VerifyRecorder) -> tuple[list[str], str, bool] | None:
    """(argv, cmd, chain) for the diff-own-tests run, or None after a
    policy-UNVERIFIED record when the configured runner cannot isolate them.

    ONLY the diff's own test files — the whole-suite default would
    attribute MAIN's pre-existing red to this diff (audit A3: a
    false-Critical machine wearing the word 'deterministic')."""
    py_tests = [f for f in test_files if f.endswith(".py")]
    chain = bool(config.test_cmd and any(m in config.test_cmd for m in _CHAIN_MARKERS))
    if config.test_cmd and "pytest" not in config.test_cmd.split():
        # F10-E003 (sol DOM-E, reopened F8-007): chained test_cmds
        # (DialectOS class: install+suite) and custom runners CANNOT run
        # THE DIFF'S OWN tests with host-controlled evidence — a whole-
        # suite chain run would attribute unrelated baseline red to the
        # changed file as a deterministic Critical. UNVERIFIED, no run.
        log.warning("verify_diff_tests: test_cmd %r cannot isolate the "
                    "diff's own tests — UNVERIFIED (no run, no finding)",
                    config.test_cmd)
        rec.unverified("test_cmd is not pytest and cannot isolate the diff's tests", "policy")
        return None
    if chain:
        # reached only when test_cmd mentions pytest in a chain word
        # (e.g. 'pytest x && ...'): same UNVERIFIED contract
        log.warning("verify_diff_tests: chained test_cmd %r cannot isolate "
                    "the diff's own tests — UNVERIFIED (no run, no finding)",
                    config.test_cmd)
        rec.unverified("chained test_cmd cannot isolate the diff's tests", "policy")
        return None
    base = _verify_base_argv(config, rec)
    if base is None:
        return None
    argv, cmd = base
    if py_tests:
        argv += ["--"] + py_tests
    elif test_files:
        # F8-007: changed tests pytest cannot target (non-.py files
        # under an explicit pytest runner) must never fall back to a
        # whole-suite run — UNVERIFIED, never a misattributed
        # deterministic Critical
        log.warning("verify_diff_tests: changed tests are not python "
                    "under a pytest runner — UNVERIFIED")
        rec.unverified("changed tests are not python under a pytest runner", "policy")
        return None
    else:
        argv += ["tests/"]  # no changed python tests: repo default
    return _with_verify_options(argv, config), cmd, chain


def _verify_base_argv(config: RepoConfig,
                      rec: _VerifyRecorder) -> tuple[list[str], str] | None:
    """The pytest argv (without test paths) and its display cmd.

    MECE round-6 (sol F6-E02/E03): the verify gate runs THE DIFF'S
    OWN TESTS ONLY (audit A3) — an explicit pytest test_cmd must not
    silently replace the changed-test paths with the whole suite
    (unrelated baseline red minted false deterministic Criticals),
    filenames stay LIST ELEMENTS (never joined then split — spaces
    and option-like names corrupt), and paths ride behind '--' so
    pytest never parses a 'test_-x.py' as an option."""
    if not config.test_cmd:
        return [sys.executable, "-m", "pytest"], f"{sys.executable} -m pytest"
    parts = shlex.split(config.test_cmd)
    cmd = config.test_cmd
    if "pytest" not in parts:
        log.warning("verify_diff_tests: test_cmd %r is not pytest — "
                    "UNVERIFIED (no run, no finding)", config.test_cmd)
        rec.unverified("test_cmd is not pytest", "policy")
        return None
    # F10-B001/E002 (reopened F8-006): option arity is modeled
    # explicitly (_pytest_verify_argv); unmodeled grammar
    # degrades to UNVERIFIED — never a mis-parsed argv
    argv = _pytest_verify_argv(parts)
    if argv is None:
        log.warning("verify_diff_tests: pytest test_cmd %r uses "
                    "option grammar outside the modeled "
                    "allowlist — UNVERIFIED (no run, no finding)",
                    config.test_cmd)
        rec.unverified("pytest test_cmd option grammar outside the modeled allowlist",
                       "policy")
        return None
    return argv, cmd


def _with_verify_options(argv: list[str], config: RepoConfig) -> list[str]:
    """Options ride BEFORE the '--' separator (never after the file
    paths): default quiet/line output + configured deselects.
    F12-B006: known_env_failures used to apply ONLY to explicit
    test_cmds — the default pytest path silently ran a changed
    known-broken test and minted a false deterministic Critical."""
    extra: list[str] = ["-q", "--tb=line"] if not config.test_cmd else []
    seen_deselects: set[str] = set()
    for excl in config.known_env_failures:
        if excl not in seen_deselects:
            seen_deselects.add(excl)
            extra += ["--deselect", excl]
    if not extra:
        return argv
    try:
        sep = argv.index("--")
    except ValueError:
        sep = len(argv)
    return argv[:sep] + extra + argv[sep:]


def _run_verify_suite(pr: PullRequest, config: RepoConfig, test_files: list[str],
                      argv: list[str], cmd: str, workdir: Path, env: dict[str, str],
                      t0: float, rec: _VerifyRecorder) -> Finding | None:
    """Run the junit-gated suite and turn its evidence into the verdict:
    green -> None ("passed"), infra-shaped red -> None (UNVERIFIED),
    completed red -> a Critical finding ("failed")."""
    from . import telemetry as _tel

    # host-controlled evidence (UltraQA P4/Sol): junit is written only
    # by a suite that genuinely completed; os._exit(0) at import can
    # fake rc and text, never the junit artifact.
    junit_dir = Path(tempfile.mkdtemp(prefix="fl4write-verify-junit-"))
    junit = junit_dir / "results.xml"
    image = _ex._test_image(None)
    iso = {"test_image": image} if image else {}
    try:
        green, result = _ex._pytest_evidence(argv, workdir, config.test_timeout, env, junit, **iso)
        if not green and _red_is_infra(junit, result.returncode, cmd, t0, rec):
            return None
    finally:
        shutil.rmtree(junit_dir, ignore_errors=True)
    if green:
        _tel.emit("verify_tests", repo=pr.repo, head=pr.head_sha[:10], cmd=cmd,
                  files=test_files, ok=True, latency_s=round(time.monotonic() - t0, 1))
        rec.set("passed")
        return None
    # junit-gated pytest failures ARE test failures
    _tel.emit("verify_tests", repo=pr.repo, head=pr.head_sha[:10], cmd=cmd,
              files=test_files, ok=False, latency_s=round(time.monotonic() - t0, 1))
    rec.set("failed")
    tail = (result.stdout + "\n" + result.stderr).strip().splitlines()
    # Sol-B2: the verifier records the EXACT evidence it ran — command,
    # files, head SHA — so the claim is auditable, not asserted
    return Finding(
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


def _red_is_infra(junit: Path, returncode: int, cmd: str, t0: float,
                  rec: _VerifyRecorder) -> bool:
    """True (after recording an infra UNVERIFIED) when a non-green run is
    infrastructure trouble rather than a real test failure.

    F11-B005 (round 11, luna DOM-B, reopened F8-008): a non-green junit run
    is a REAL test failure only when the suite COMPLETED and wrote failures.
    Missing evidence with a NONZERO exit (import/collection/env failures)
    and errors-only junit are infrastructure trouble = UNVERIFIED, never a
    deterministic Critical. A zero-exit with NO junit stays the hostile
    killed-suite class (a finding)."""
    from .junit_parse import JUnitParseError, parse_junit

    if not junit.exists() and returncode != 0:
        log.warning("verify_diff_tests: pytest exited %s with no "
                    "junit evidence — infra UNVERIFIED, no finding",
                    returncode)
        # F12-B012: infra paths emit their terminal outcome too
        rec.unverified(f"pytest exited {returncode} with no junit evidence",
                       "infra", cmd, latency_s=round(time.monotonic() - t0, 1))
        return True
    if not junit.exists():
        return False
    try:
        _ids, _green, _digest, _counts = parse_junit(junit)
        _fails = _counts["failures"]
        _errs = _counts["errors"]
        _executed = _counts["tests"] - _counts["skipped"]
        if _executed <= 0 and _fails == 0 and _errs == 0:
            log.warning("verify_diff_tests: junit executed 0 tests (all skipped) "
                        "— infra UNVERIFIED, no finding")
            rec.unverified("junit executed 0 tests (all skipped)", "infra", cmd,
                           latency_s=round(time.monotonic() - t0, 1))
            return True
        if _fails == 0 and _errs > 0:
            log.warning("verify_diff_tests: junit shows errors-only "
                        "(%s) — infra UNVERIFIED, no finding", _errs)
            rec.unverified(f"junit shows errors only ({_errs})", "infra", cmd,
                           latency_s=round(time.monotonic() - t0, 1))
            return True
    except (writeguard.OutOfBoundsWrite, TelemetryCustodyError):
        raise
    except (JUnitParseError, Exception) as exc:  # noqa: BLE001 — unreadable JUnit degrades to infra UNVERIFIED
        log.warning("verify_diff_tests: junit unreadable (%s) — "
                    "infra UNVERIFIED, no finding", exc)
        rec.unverified(f"junit unreadable: {type(exc).__name__}", "infra", cmd,
                       latency_s=round(time.monotonic() - t0, 1))
        return True
    return False


# Bound LAST (import-order safe in both directions): executor re-exports this
# module's names at its own end, and every seam above resolves through it at
# call time so monkeypatches on fl4write.executor keep applying.
from . import executor as _ex  # noqa: E402
