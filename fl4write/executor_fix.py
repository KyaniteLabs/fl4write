"""One fix attempt end to end (split out of executor.py).

rails → fetch file at PR head → model patch → worktree at PR head →
sandboxed tests → integrity-checked commit → push → PR. Every exit returns
the result dict built by ``_FixAttempt.finish``, which records exactly one
``fix_attempt`` telemetry outcome.

Seams the suite monkeypatches (``_run``, ``_push_token_env``,
``_drop_askpass``, ``_run_tests``, ``_call_model``, ``_get_file_content``,
``fix_allowed``, ...) live on ``fl4write.executor`` and are resolved through
it at CALL time, so a patch on the executor module still reaches this code.
``fl4write.executor`` re-exports ``attempt_fix``.
"""

from __future__ import annotations

import contextlib
import json
import logging
import re
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any

from .writeguard import OutOfBoundsWrite
from . import scrub, writeguard
from .config import ForgeBinding, RepoConfig
from .fixlane import FixLaneBlocked
from .models import Finding, PullRequest
from .outcomes import FixStatus
from .telemetry import TelemetryCustodyError

log = logging.getLogger("fl4write.executor")

_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_FIX_PROTECTED_NAMES = frozenset({"conftest.py", "pyproject.toml", "pytest.ini"})


def _is_fix_protected_path(rel_path: str) -> bool:
    """Block autonomous patches to tests, test runner config, and mergepolicy."""
    parts = Path(rel_path).parts
    if not parts:
        return True
    lower_parts = [p.casefold() for p in parts]
    if "tests" in lower_parts or any("mergepolicy" in p for p in lower_parts):
        return True
    name = lower_parts[-1]
    if name in _FIX_PROTECTED_NAMES:
        return True
    if name.startswith("test_") and name.endswith(".py"):
        return True
    if name.endswith("_test.py"):
        return True
    return False

_BOT_IDENTITY = {
    "GIT_AUTHOR_NAME": "fl4write[bot]",
    "GIT_AUTHOR_EMAIL": "fl4write@kyanitelabs.tech",
    "GIT_COMMITTER_NAME": "fl4write[bot]",
    "GIT_COMMITTER_EMAIL": "fl4write@kyanitelabs.tech",
}


def attempt_fix(pr: PullRequest, finding: Finding, config: RepoConfig,
                depth_used: int = 0, base: str | None = None) -> dict[str, Any]:
    """One fix attempt: rails → fetch file at PR head → model patch →
    worktree at PR head → sandboxed tests → PR. Returns a result dict.

    depth_used feeds the max_fix_depth rail — callers with a tracked depth
    MUST pass it (the fix lane does); one-shot synth callers without one
    pass the explicit default and stay bounded by their own caps.
    """
    return _FixAttempt(pr, finding, config).run(depth_used, base)


class _FixAttempt:
    """State for one attempt. Every phase method returns None to continue
    or the terminal result dict (always built by ``finish``)."""

    def __init__(self, pr: PullRequest, finding: Finding, config: RepoConfig) -> None:
        self.pr = pr
        self.finding = finding
        self.config = config
        self._t0 = time.monotonic()
        self.binding: ForgeBinding | None = None
        self.content = ""
        self.fixed = ""
        self.fetch_url = ""
        self.askpass_envs: list[dict[str, str]] = []

    def finish(self, status: FixStatus, reason: str = "", **extra: Any) -> dict[str, Any]:
        from . import telemetry as _tel

        status = FixStatus(status)  # only an enumerated outcome leaves this lane
        # F10-B002: ONE guarded terminal fix_attempt outcome event per attempt.
        # Infrastructure error returns used to omit the event entirely and
        # telemetry undercounted failures; every path records exactly once.
        try:
            _tel.emit("fix_attempt", repo=self.pr.repo, path=self.finding.path,
                      status=status.value, reason=reason[:80],
                      latency_s=round(time.monotonic() - self._t0, 1))
        except TelemetryCustodyError:
            raise
        except OutOfBoundsWrite:
            raise
        except Exception as exc:  # noqa: BLE001 — telemetry never aborts the attempt
            log.debug("fix_attempt telemetry emit failed: %s", type(exc).__name__)
        out: dict[str, Any] = {"status": status, "reason": reason}
        out.update(extra)
        return out

    def run(self, depth_used: int, base: str | None) -> dict[str, Any]:
        stop = self._rails(depth_used)
        if stop is not None:
            return stop
        self.binding = _ex._primary_forge_binding(self.config)
        stop = self._fetch_premise()
        if stop is not None:
            return stop
        stop = self._model_patch()
        if stop is not None:
            return stop
        return self._apply_and_open_pr(base)

    # -- before any write -----------------------------------------------------

    def _rails(self, depth_used: int) -> dict[str, Any] | None:
        pr, config = self.pr, self.config
        try:
            blocked_reason = _ex.fix_allowed(pr, config, depth_used)
        except FixLaneBlocked as exc:
            return self.finish(FixStatus.BLOCKED, str(exc))
        except (writeguard.OutOfBoundsWrite, TelemetryCustodyError):
            raise
        except Exception as exc:  # noqa: BLE001 — rail checks must not escape
            # (the fork_policy assert fires before any belt); fail as an error
            # result so the engine keeps the pending entry for retry.
            return self.finish(FixStatus.ERROR, f"fix rail crashed: {type(exc).__name__}")
        if blocked_reason:
            return self.finish(FixStatus.BLOCKED, blocked_reason,
                               escalation=_ex.escalate(pr, [self.finding], blocked_reason))
        if _ex.dependency_depth(pr, pr.title, config) == "skip":
            return self.finish(FixStatus.SKIPPED, "dependency PR")
        return None

    def _fetch_premise(self) -> dict[str, Any] | None:
        pr, finding, binding = self.pr, self.finding, self.binding
        try:
            content = (_ex._get_file_content(pr.repo, finding.path, pr.head_sha)
                       if _ex._binding_is_github(binding)
                       else _ex._get_file_content(pr.repo, finding.path, pr.head_sha, binding=binding))
        except (writeguard.OutOfBoundsWrite, TelemetryCustodyError):
            raise
        except Exception as exc:  # noqa: BLE001 - F11-B001: containment belt
            log.warning("file fetch crashed for %s@%s: %s", finding.path, pr.head_sha[:8], exc)
            return self.finish(FixStatus.ERROR, f"cannot fetch {finding.path}@{pr.head_sha[:8]}: {type(exc).__name__}")
        if content is None:
            return self.finish(FixStatus.ERROR, f"cannot fetch {finding.path}@{pr.head_sha[:8]}")
        self.content = content
        return None

    def _prompt(self) -> str:
        from .renderer import path_display  # MECE round-5 (terra F5-002): raw
        # paths in the fix prompt can carry control/credential-shaped content —
        # render via the display transform
        finding, content = self.finding, self.content
        # F12-B002 (reopened F1-012): the premise must be the file's EXACT
        # bytes — destructively scrubbed content made compliant fixes delete
        # legitimate HTML/comments/literals the model never saw. The widened
        # fence contains raw bytes structurally; PATCH_SYSTEM already declares
        # file content to be DATA, never instructions.
        _fence = "`" * (1 + max((len(run) for run in re.findall(r"`+", content)),
                                default=0))
        return (
            f"FINDING: [{finding.severity}] {path_display(finding.path)}:{finding.line} — {finding.message}\n"
            f"PROPOSAL: {finding.proposal}\n"
            f"REPO LAW: {json.dumps(self.config.review, indent=1)}\n"
            f"FILE CONTENT ({path_display(finding.path)}):\n{_fence}\n{content}\n{_fence}"
        )

    def _routes(self) -> list[Any]:
        # Fallback lane for the FIX path (2026-09-21): the review path loops
        # routes in analyzer.analyze, but this call site used the PRIMARY only —
        # a deepinfra 402 (payment wall) killed every fix attempt while reviews
        # sailed on the local fallback. Same rail here: distinct routes in order.
        config = self.config
        routes: list[Any] = [config.model]
        if config.fallback_model and (
            config.fallback_model.endpoint,
            config.fallback_model.model,
        ) != (config.model.endpoint, config.model.model):
            routes.append(config.fallback_model)
        return routes

    def _model_patch(self) -> dict[str, Any] | None:
        prompt = self._prompt()
        from .law import SYSTEM_PROMPT_ADDENDUM

        routes = self._routes()
        try:
            fixed = _patch_from_routes(routes, prompt, SYSTEM_PROMPT_ADDENDUM)
        except ValueError as exc:  # parse-level (UltraQA round 2): ambiguous or
            # unparseable model output is NOT a transport failure — label it so ops
            # triage doesn't chase the model route for a parse problem
            return self.finish(FixStatus.ERROR, f"model output unparseable: {str(exc)[:120]}")
        except (writeguard.OutOfBoundsWrite, TelemetryCustodyError):
            raise
        except Exception as exc:  # noqa: BLE001 — audit A6: network/HTTP/RuntimeError classes
            # crashed whole cycles through the narrow tuple — fail-open means
            # except Exception or it isn't (LEARNINGS #25c)
            return self.finish(FixStatus.ERROR, f"model unavailable: {str(exc)[:120]}")

        if fixed is None or not isinstance(fixed, str):
            return self.finish(FixStatus.NOFIX, "model returned no fix")
        if fixed == self.content:
            # F10-E001: the no-op compare is EXACT bytes — a whitespace-only
            # (indentation) change is a REAL fix and must reach the tree. The old
            # .strip() compare discarded indentation-sensitive fixes as no-ops.
            # Live-caught (first real attempt, 2026-09-02): a no-op patch flowed
            # through worktree→commit→push→PR and died as an opaque 422. A patch
            # identical to the original is a nofix, caught BEFORE any writes.
            return self.finish(FixStatus.NOFIX, "model patch identical to original (no-op)")
        self.fixed = fixed
        return None

    # -- worktree, tests, commit, push, PR -----------------------------------

    def _apply_and_open_pr(self, base: str | None) -> dict[str, Any]:
        token = _ex._forge_token(self.binding)
        workdir = Path(tempfile.mkdtemp(prefix="fl4write-fix-"))
        try:
            stop = (self._checkout_head(workdir, token)
                    or self._write_and_test(workdir)
                    or self._commit(workdir))
            if stop is not None:
                return stop
            branch = self._branch_name()
            stop = self._push(workdir, token, branch)
            if stop is not None:
                return stop
            return self._open_pr(branch, base)
        except (writeguard.OutOfBoundsWrite, TelemetryCustodyError):
            raise
        except Exception as exc:  # noqa: BLE001 — contained into a result dict
            return self.finish(FixStatus.ERROR, str(exc)[:200])
        finally:
            # MECE round-1 (luna F1-04): token-bearing askpass helpers lived in
            # sibling temp dirs and survived EXCEPTION paths (timeouts etc.) —
            # always drop every helper created this attempt, then the workdir.
            for e in self.askpass_envs:
                with contextlib.suppress(OSError):  # a cleanup must never replace the in-flight exception
                    _ex._drop_askpass(e)
            shutil.rmtree(workdir, ignore_errors=True)

    def _checkout_head(self, workdir: Path, token: str) -> dict[str, Any] | None:
        pr = self.pr
        # Fetch the EXACT PR head into a fresh workdir (clone -b HEAD was an
        # invalid ref; cloning the default branch reverted main-side changes).
        self.fetch_url = _ex._remote_url(self.binding, pr.repo)
        git_env = _ex._git_hardened_env(_ex._sandbox_env())
        if _ex._run(["git", "init", "-q"], cwd=workdir, env=git_env).returncode != 0:
            return self.finish(FixStatus.ERROR, "git init failed")
        pull_env = _ex._git_hardened_env(_ex._push_token_env(workdir, token))
        self.askpass_envs.append(pull_env)
        fetch = _ex._run(
            ["git", "fetch", "-q", "--depth", "1", "--", self.fetch_url, pr.head_sha],
            cwd=workdir, timeout=180, env=pull_env,
        )
        _ex._drop_askpass(pull_env)  # token helper gone before any code checkout
        if fetch.returncode != 0:
            return self.finish(FixStatus.ERROR, f"fetch of PR head failed: {scrub.redact_credentials(fetch.stderr[-100:])}")
        if _ex._run(["git", "checkout", "-q", "--detach", "FETCH_HEAD"], cwd=workdir, env=git_env).returncode != 0:
            return self.finish(FixStatus.ERROR, "checkout of PR head failed")
        head_verify = _ex._run(["git", "rev-parse", "HEAD"], cwd=workdir, env=git_env)
        if head_verify.stdout.strip() != pr.head_sha:
            return self.finish(FixStatus.ERROR, "checked-out SHA does not match PR head — refusing")
        return None

    def _write_and_test(self, workdir: Path) -> dict[str, Any] | None:
        if _is_fix_protected_path(self.finding.path):
            return self.finish(FixStatus.BLOCKED, f"refusing autonomous patch to protected/test path {self.finding.path!r}")
        err = _ex._write_contained(workdir, self.finding.path, self.fixed)
        if err:
            return self.finish(FixStatus.ERROR, err)

        # F8-002: untrusted test code must never run in the tree we commit
        # from — copy the tree (minus .git) and execute the suite there, so
        # hooks/target-file tampering cannot ride into the bot's commit
        testdir = Path(tempfile.mkdtemp(prefix="fl4write-fix-test-"))
        try:
            copy = _ex._run(["cp", "-a", f"{workdir}/.", f"{testdir}/"], cwd=workdir)
            if copy.returncode != 0:
                return self.finish(FixStatus.ERROR, "test-tree copy failed")
            shutil.rmtree(testdir / ".git", ignore_errors=True)
            tested = _ex._run_tests(testdir, self.config)
        finally:
            shutil.rmtree(testdir, ignore_errors=True)
        if not tested:
            return self.finish(FixStatus.TESTFAIL, "tests failed with fix applied")
        return None

    def _commit(self, workdir: Path) -> dict[str, Any] | None:
        finding = self.finding
        # F8-002 + F10-E001: the bytes about to be staged must still be the
        # model-tested patch, byte for byte (tests ran in an isolated copy;
        # this is the workdir belt against same-process interference). Reads
        # FAIL CLOSED — a deleted/unreadable target must never ride into the
        # fix PR, and whitespace tampering is caught by exact comparison.
        try:
            staged_now = (workdir / finding.path).read_bytes().decode("utf-8")
        except OSError:
            return self.finish(FixStatus.ERROR, "target unreadable before staging (integrity) — refused")
        if staged_now != self.fixed:
            return self.finish(FixStatus.ERROR, "target changed after tests (integrity) — refused")
        commit_env = _ex._git_hardened_env(_ex._sandbox_env())
        staged = _ex._run(["git", "add", "--", finding.path], cwd=workdir, env=commit_env)
        if staged.returncode != 0:
            return self.finish(FixStatus.ERROR, f"git add failed: {scrub.redact_credentials(staged.stderr[-80:])}")
        # F12-B001: privileged git ignores global/system config and hooks
        # (test-polluted HOME .gitconfig must never steer the real commit)
        # MECE round-3 (sol F3-003): the sandbox strips git identity vars and
        # HOME (~/.gitconfig) — every automated commit silently failed
        # "Please tell me who you are" (0 landed fixes explained). Identity is
        # explicit and bot-scoped.
        commit_env.update(_BOT_IDENTITY)
        # the index tree is captured BEFORE the commit — post-commit the
        # committed tree must equal it (hook/race belt: untested bytes must
        # never ride into the commit)
        tree_before = _ex._run(["git", "write-tree"], cwd=workdir, env=commit_env)
        if tree_before.returncode != 0 or not tree_before.stdout.strip():
            return self.finish(FixStatus.ERROR, "cannot capture pre-commit tree (integrity) — refused")
        commit = _ex._run(
            ["git", "-c", "commit.gpgsign=false", "commit", "-q", "-m",
             f"fix({finding.rule_id}): {scrub.inline(finding.message, 60)}\n\n"
             "Co-authored-by: fl4write <fl4write@kyanitelabs.tech>"],
            cwd=workdir, env=commit_env,
        )
        if commit.returncode != 0:
            # empty commit vs environmental failure must be told apart (A8):
            # nofix would misroute ops triage and the ci-watch break heuristic
            if "nothing to commit" in (commit.stderr or ""):
                return self.finish(FixStatus.NOFIX, "nothing to commit (patch was a no-op)")
            return self.finish(FixStatus.ERROR, f"git commit failed: {scrub.redact_credentials(commit.stderr[-80:])}")
        tree_after = _ex._run(["git", "rev-parse", "HEAD^{tree}"], cwd=workdir, env=commit_env)
        if tree_after.returncode != 0 or tree_after.stdout.strip() != tree_before.stdout.strip():
            # F12-B001: committed tree != the tree whose bytes were tested —
            # something modified content between staging and commit
            return self.finish(FixStatus.ERROR, "committed tree differs from staged tree (integrity) — refused")
        return None

    def _branch_name(self) -> str:
        pr, finding = self.pr, self.finding
        # F8-003: a stable hash of head/rule/path/line — plain rule-id
        # branches collided across fix rounds and findings (non-fast-forward
        # pushes failed silently)
        import hashlib as _hl
        _tag = _hl.blake2b(
            f"{pr.head_sha}:{finding.rule_id}:{finding.path}:{finding.line}".encode(),
            digest_size=6).hexdigest()
        return f"fl4write/fix-{pr.number}-{_tag}"

    def _push(self, workdir: Path, token: str, branch: str) -> dict[str, Any] | None:
        git_env = _ex._git_hardened_env(_ex._sandbox_env())
        _ex._run(["git", "branch", "-M", "--", branch], cwd=workdir, env=git_env)
        # F13-B001: privileged push env is hardened (global/system git config
        # can never steer an authenticated push).
        push_env = _ex._git_hardened_env(_ex._push_token_env(workdir, token))
        self.askpass_envs.append(push_env)
        push = _ex._run(
            ["git", "push", "-q", "--", self.fetch_url, f"HEAD:refs/heads/{branch}"],
            cwd=workdir, timeout=120, env=push_env,
        )
        _ex._drop_askpass(push_env)
        if push.returncode == 0:
            return None
        # F12-B003 (reopened F8-003): retry with an explicit ls-remote lease
        # SHA so we never force-overwrite a branch that moved concurrently.
        # F13-B002: fresh askpass helper because the first helper is dropped.
        push2_env = _ex._git_hardened_env(_ex._push_token_env(workdir, token))
        self.askpass_envs.append(push2_env)
        try:
            ls_res = _ex._run(
                ["git", "ls-remote", "--", self.fetch_url, f"refs/heads/{branch}"],
                cwd=workdir, timeout=60, env=push2_env,
            )
            if ls_res.returncode != 0:
                return self.finish(FixStatus.ERROR, f"push lease lookup failed: {scrub.redact_credentials(ls_res.stderr[-100:])}")
            first_line = ls_res.stdout.strip().splitlines()[0] if ls_res.stdout.strip() else ""
            old_sha = first_line.split()[0] if first_line else ""
            if old_sha and not _SHA_RE.fullmatch(old_sha):
                return self.finish(FixStatus.ERROR, "push lease lookup returned malformed SHA")
            if old_sha:
                push_cmd = [
                    "git", "push", "-q", f"--force-with-lease=refs/heads/{branch}:{old_sha}",
                    "--", self.fetch_url, f"HEAD:refs/heads/{branch}",
                ]
            else:
                push_cmd = ["git", "push", "-q", "--", self.fetch_url, f"HEAD:refs/heads/{branch}"]
            push2 = _ex._run(push_cmd, cwd=workdir, timeout=120, env=push2_env)
        finally:
            with contextlib.suppress(OSError):  # a cleanup must never replace the in-flight exception
                _ex._drop_askpass(push2_env)
        if push2.returncode != 0:
            return self.finish(FixStatus.ERROR, f"push failed: {scrub.redact_credentials(push2.stderr[-100:])}")
        return None

    def _open_pr(self, branch: str, base: str | None) -> dict[str, Any]:
        pr, finding, binding = self.pr, self.finding, self.binding
        if not base and pr.head_ref and not pr.head_ref.startswith("fl4write/"):
            base = pr.head_ref
        base = base or (_ex._default_branch(pr.repo) if _ex._binding_is_github(binding)
                        else _ex._default_branch(pr.repo, binding=binding))
        from .renderer import _md_escape_block, path_plain  # heading-safe
        # model prose; display-form paths (MECE round-5, terra F5-002)

        safe_proposal = _md_escape_block(scrub.redact_credentials(scrub.scrub(finding.proposal or "")))
        pr_body = (
            "Automated fix by FL4WRITE.\n\n"
            f"Finding: [{scrub.inline(finding.severity, 24)}] {path_plain(finding.path)}:{finding.line} — {scrub.inline(finding.message)}\n"
            f"Proposal: {safe_proposal}\n\nTests pass. Review and merge."
        )
        scrub.assert_clean(pr_body)
        new_pr = _ex._call_api(binding, "POST", f"/repos/{pr.repo}/pulls", {
            "title": f"fix({scrub.inline(finding.rule_id, 60)}): {scrub.inline(finding.message, 60)}",
            "head": branch,
            "base": base,
            "body": pr_body,
        })
        if not isinstance(new_pr, dict) or not isinstance(new_pr.get("number"), int) \
                or isinstance(new_pr.get("number"), bool) or not isinstance(new_pr.get("html_url"), str):
            return self.finish(FixStatus.ERROR, "PR creation returned malformed envelope")
        return self.finish(FixStatus.PR_OPENED, "", pr_number=new_pr["number"],
                           pr_url=new_pr["html_url"], branch=branch)


def _patch_from_routes(routes: list[Any], prompt: str, addendum: str) -> Any:
    """The model's ``fixed_content`` from the first route that answers with
    parseable output. A failure on one route (transport OR parse) hands the
    same prompt to the next; when every route fails the last error is
    re-raised (ValueError = parse-level, anything else = unavailable)."""
    from .analyzer import extract_json

    parsed = None
    _last: Exception | None = None
    for _route in routes:
        try:
            response = _ex._call_model(
                _route, prompt,
                system=_ex.PATCH_SYSTEM + "\n\n" + addendum,
            )
            parsed = extract_json(response, envelope_key="fixed_content")
            break
        except (writeguard.OutOfBoundsWrite, TelemetryCustodyError):
            raise
        except Exception as exc:  # noqa: BLE001 — transport or parse failure on one route
            # the next route gets the same prompt (mirror of analyze Sol#4)
            _last = exc
            continue
    if parsed is None:
        raise _last if _last is not None else RuntimeError("no model routes")
    return parsed.get("fixed_content")


# Bound LAST (import-order safe in both directions): executor re-exports this
# module's names at its own end, and every seam above resolves through it at
# call time so monkeypatches on fl4write.executor keep applying.
from . import executor as _ex  # noqa: E402
