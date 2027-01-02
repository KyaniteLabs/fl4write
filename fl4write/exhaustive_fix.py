"""Atomic exhaustive-loop fix executor.

The public entry point deliberately keeps model/test execution separate from
forge authentication.  It prepares and proves a multi-file patch in disposable
local clones, then publishes and merges only a bot-owned, non-fork PR whose
base and head still match the proved commit AND whose changed-file list the
platform-owned protected-merge policy allows (SEC-E2-1: this lane is a live
merge client, so it classifies before it merges).
"""

from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, Iterator

from .config import ForgeBinding, RepoConfig
from . import forge_urls, git_client, http_client, mergepolicy, writeguard
from .fixlane import FixLaneBlocked, merge_own_pr
from .telemetry import TelemetryCustodyError
# The local half (patch -> proved commit) lives in exhaustive_fix_patch; its
# names are re-exported here so callers, tests and monkeypatch seams keep
# resolving through this module.
from .exhaustive_fix_patch import (  # noqa: F401 — re-exports
    FixError as FixError,
    _assert_index_matches_worktree as _assert_index_matches_worktree,
    _changed_paths as _changed_paths,
    _checked_tree_path as _checked_tree_path,
    _clone_at as _clone_at,
    _commit_tested_patch as _commit_tested_patch,
    _git_paths as _git_paths,
    _model_patch as _model_patch,
    _parse_patch as _parse_patch,
    _prepared_patch as _prepared_patch,
    _prove_patch as _prove_patch,
    _safe_path as _safe_path,
    _source_hashes as _source_hashes,
    _tree_hash as _tree_hash,
    _validate_patch as _validate_patch,
    _verify_unchanged as _verify_unchanged,
    _write_file as _write_file,
)


log = logging.getLogger("fl4write.exhaustive_fix")
_NoRedirect = http_client.NoRedirectHandler  # back-compat alias
_STDLIB_URLOPEN = urllib.request.urlopen
_NO_REDIRECT_OPENER = http_client._NO_REDIRECT_OPENER
_MAX_FORGE_BODY = 16 * 1024 * 1024


def _urlopen(req, *, timeout: int):
    return http_client.urlopen(req, timeout=timeout, module_urlopen=_STDLIB_URLOPEN)


def _bounded_read(response, limit: int = _MAX_FORGE_BODY) -> bytes:
    try:
        return http_client.bounded_read(response, limit)
    except http_client.ResponseTooLarge:
        raise FixError("forge response exceeded size limit") from None


def _same_name(a: Any, b: Any) -> bool:
    """Forge logins and owner/name are case-insensitive: fold both sides
    (matches exhaustive_publication / forges.is_own_identity). Non-strings
    never match — an unresolved identity fails closed."""
    return isinstance(a, str) and isinstance(b, str) and a.casefold() == b.casefold()


_SHA = re.compile(r"^[0-9a-f]{40}$")
_BRANCH = "fl4write/exhaustive-fix-"
_RECEIPT = "exhaustive-fix.json"


def _result(status: str, reason: str, reviewed_head: str, **extra: Any) -> dict:
    out: dict[str, Any] = {
        "status": status,
        "reason": reason,
        "reviewed_head": reviewed_head,
        "merged_head": None,
        "pr_number": None,
        "pr_url": None,
        "author": None,
        "fork": None,
        "base_sha": None,
        "changed_paths": [],
        "regression_paths": [],
        "test_ids": [],
        "junit_sha256": None,
    }
    out.update(extra)
    return out


def _git(args: list[str], cwd: Path | None = None, env: dict[str, str] | None = None,
         timeout: int = 120) -> str:
    clean = git_client.hardened_git_env(env)
    # E1: pushes cross the outbound write guard BEFORE any subprocess exists
    git_client.guard_git_push(["git", *args], cwd, clean, caller="exhaustive_fix._git")
    p = git_client.run_subprocess([
        "git",
        "-c", "core.hooksPath=/dev/null",
        "-c", "credential.helper=",
        "-c", "http.extraHeader=",
        "-c", "http.followRedirects=false",
        *args,
    ], cwd=cwd, env=clean, timeout=timeout, new_session=True, text="-z" not in args)
    if p.returncode:
        raise FixError(f"git {args[0]} failed: {os.fsdecode(p.stderr or p.stdout)[:240]}")
    output = os.fsdecode(p.stdout)
    return output if "-z" in args else output.strip()



def _primary(config: RepoConfig) -> tuple[str, ForgeBinding]:
    return next((name, binding) for name, binding in config.forges.items()
                if binding.role == "primary")


def _is_github(binding: ForgeBinding) -> bool:
    return forge_urls.is_github_base(binding.api_base)


@contextlib.contextmanager
def _credential(config: RepoConfig, binding: ForgeBinding) -> Iterator[str]:
    """Acquire late and restore process state on every exit path."""
    if _is_github(binding):
        from .appauth import get_repository_token
        token = get_repository_token(config.repo, config.bot_login)
    else:
        token = os.environ.get(binding.token_env, "")
    if not token or token != token.strip() or any(ord(c) < 0x20 for c in token):
        raise FixError("configured forge credential is unavailable or unusable")
    old = os.environ.pop(binding.token_env, None)
    try:
        yield token
    finally:
        if old is not None:
            os.environ[binding.token_env] = old


class _Forge:
    def __init__(self, binding: ForgeBinding, token: str):
        self.binding, self.token = binding, token
        self.base = binding.api_base.rstrip("/")
        self.github = _is_github(binding)

    def call(self, method: str, path: str, data: dict | None = None) -> Any:
        # E1 residual closed (t_f883c4d0, Security review of PR #81): this is
        # the fifth write transport, and like the other four it must gate
        # BEFORE the Request object exists — no socket, no token on the wire.
        writeguard.check_forge_write(self.base, method, path,
                                     caller="exhaustive_fix._Forge.call")
        headers = {"Accept": "application/vnd.github+json" if self.github else "application/json",
                   "Authorization": ("Bearer " if self.github else "token ") + self.token,
                   "Content-Type": "application/json", "User-Agent": "fl4write-exhaustive-fix/1"}
        req = urllib.request.Request(self.base + path,
            data=json.dumps(data).encode() if data is not None else None,
            headers=headers, method=method)
        try:
            with _urlopen(req, timeout=30) as response:
                body = _bounded_read(response).decode()
                return json.loads(body) if body else {}
        except FixError:
            raise
        except urllib.error.HTTPError as exc:
            exc.close()  # release the failed response's connection (chained cause keeps exc alive)
            raise FixError(f"forge {method} {path}: HTTP {exc.code}") from exc
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            raise FixError(f"forge {method} {path}: unavailable") from exc

    def repo(self, repo: str) -> dict:
        row = self.call("GET", f"/repos/{repo}")
        if not isinstance(row, dict):
            raise FixError("forge repository response is malformed")
        return row

    def user(self) -> str:
        if self.github:
            from .appauth import verified_app_login

            return verified_app_login()
        row = self.call("GET", "/user")
        login = row.get("login") if isinstance(row, dict) else None
        if not isinstance(login, str) or not login:
            raise FixError("forge identity response is malformed")
        return login

    def head(self, repo: str, branch: str) -> str:
        quoted = urllib.parse.quote(branch, safe="")
        path = f"/repos/{repo}/commits/{quoted}" if self.github else f"/repos/{repo}/branches/{quoted}"
        row = self.call("GET", path)
        if self.github:
            sha = row.get("sha") if isinstance(row, dict) else None
        else:
            commit = row.get("commit") if isinstance(row, dict) and row.get("name") == branch else None
            sha = commit.get("id") if isinstance(commit, dict) else None
        if not isinstance(sha, str) or not _SHA.fullmatch(sha):
            raise FixError("forge branch head response is malformed")
        return sha

    def pages(self, path: str, field: str | None = None) -> list[dict]:
        rows = []
        for page in range(1, 101):
            param = "per_page" if self.github else "limit"
            value = self.call("GET", path + ("&" if "?" in path else "?")
                              + f"{param}=100&page={page}")
            batch = value.get(field) if field and isinstance(value, dict) else value
            if not isinstance(batch, list) or any(not isinstance(row, dict) for row in batch):
                raise FixError("forge paginated response is malformed")
            rows.extend(batch)
            if not batch or (self.github and len(batch) < 100):
                if field and value.get("total_count") != len(rows):
                    raise FixError("forge paginated enumeration changed or is incomplete")
                return rows
        raise FixError("forge pagination cap reached; enumeration is incomplete")

    def find_pr(self, repo: str, branch: str) -> dict | None:
        owner = repo.split("/", 1)[0]
        head = urllib.parse.quote(f"{owner}:{branch}" if self.github else branch, safe="")
        rows = self.pages(f"/repos/{repo}/pulls?state=open&head={head}")
        matches = [r for r in rows if isinstance(r, dict)
                   and isinstance(r.get("head"), dict)
                   and r["head"].get("ref") == branch]
        if len(matches) > 1:
            raise FixError("multiple open PRs exist for the stable bot branch")
        return matches[0] if matches else None

    def create_pr(self, repo: str, branch: str, base: str, title: str, body: str) -> dict:
        row = self.call("POST", f"/repos/{repo}/pulls",
                        {"head": branch, "base": base, "title": title, "body": body})
        if not isinstance(row, dict):
            raise FixError("forge PR creation response is malformed")
        return row

    def required_contexts(self, repo: str, branch: str) -> set[str]:
        quoted = urllib.parse.quote(branch, safe="")
        info = self.call("GET", f"/repos/{repo}/branches/{quoted}")
        if not isinstance(info, dict) or info.get("name") != branch or type(info.get("protected")) is not bool:
            raise FixError("branch protection policy is unqueryable")
        if not info["protected"]:
            return set()
        contexts: object
        if self.github:
            contexts = self._github_required_contexts(repo, quoted)
        else:
            if type(info.get("enable_status_check")) is not bool:
                raise FixError("Forgejo status-check policy is unqueryable")
            contexts = info.get("status_check_contexts") if info["enable_status_check"] else []
        if not isinstance(contexts, list) or any(not isinstance(c, str) or not c for c in contexts):
            raise FixError("required status contexts are malformed")
        return set(contexts)

    def _github_required_contexts(self, repo: str, quoted: str) -> list[object]:
        """Classic protection contexts plus every ruleset-required status context."""
        policy = self.call("GET", f"/repos/{repo}/branches/{quoted}/protection/required_status_checks")
        if not isinstance(policy, dict) or not isinstance(policy.get("contexts"), list):
            raise FixError("required status-check policy is unqueryable")
        if any(not isinstance(c, dict) or c.get("app_id") not in (None, -1)
               for c in policy.get("checks", [])):
            raise FixError("required App-bound checks need independently queryable check-run identity")
        rules = self.call("GET", f"/repos/{repo}/rules/branches/{quoted}")
        if not isinstance(rules, list):
            raise FixError("branch rules are unqueryable")
        contexts = list(policy["contexts"])
        for rule in rules:
            contexts.extend(_ruleset_contexts(rule))
        return contexts

    def checks_green(self, repo: str, sha: str, required: set[str] | None = None) -> bool | None:
        required = required or set()
        if self.github:
            return self._github_checks_green(repo, sha, required)
        return _forgejo_checks_green(self.pages(f"/repos/{repo}/commits/{sha}/statuses"), required)

    def _github_checks_green(self, repo: str, sha: str, required: set[str]) -> bool | None:
        runs = self.pages(f"/repos/{repo}/actions/runs?head_sha={sha}", "workflow_runs")
        status = self.call("GET", f"/repos/{repo}/commits/{sha}/status?per_page=100")
        contexts = status.get("statuses") if isinstance(status, dict) else None
        if not isinstance(contexts, list) or status.get("total_count") != len(contexts):
            return None
        if not runs and not contexts:
            return None
        if any(r.get("head_sha") != sha or r.get("status") != "completed" for r in runs):
            return None
        if contexts and status.get("state") == "pending":
            return None
        successful = {row.get("context") for row in contexts if isinstance(row, dict) and row.get("state") == "success"}
        if required - successful:
            jobs = self._successful_job_names(repo, runs)
            if jobs is None:
                return None
            successful.update(jobs)
        if required - successful:
            return None
        return ((not contexts or status.get("state") == "success")
                and all(r.get("conclusion") == "success" for r in runs))

    def _successful_job_names(self, repo: str, runs: list[dict]) -> set[object] | None:
        """Names of completed-successful jobs across `runs`; None if a run id is unusable."""
        names: set[object] = set()
        for run in runs:
            if type(run.get("id")) is not int:
                return None
            jobs = self.pages(f"/repos/{repo}/actions/runs/{run['id']}/jobs", "jobs")
            names.update(job.get("name") for job in jobs
                         if job.get("status") == "completed" and job.get("conclusion") == "success")
        return names

    def merge(self, repo: str, number: int, sha: str) -> dict:
        if self.github:
            return self.call("PUT", f"/repos/{repo}/pulls/{number}/merge",
                             {"merge_method": "squash", "sha": sha})
        self.call("POST", f"/repos/{repo}/pulls/{number}/merge",
                  {"Do": "squash", "head_commit_id": sha})
        # Forgejo's successful merge response is empty. Prove it through the PR.
        observed = self.call("GET", f"/repos/{repo}/pulls/{number}")
        if (not isinstance(observed, dict) or observed.get("merged") is not True
                or ((observed.get("head") or {}).get("sha") != sha)):
            return {}
        merge_sha = observed.get("merge_commit_sha")
        if not isinstance(merge_sha, str) or not _SHA.fullmatch(merge_sha):
            return {}
        return {"merged": True, "sha": merge_sha}

    def changed_files(self, repo: str, number: int) -> list[dict] | None:
        """The PR's changed-file list — the ONLY input to protected-path
        classification (SEC-E2-1). ``None`` means the list could not be read
        COMPLETELY (transport error, non-list page, 20-page cap): partial
        evidence never authorizes a merge, so the caller fails closed."""
        rows: list[dict] = []
        for page in range(1, 21):
            param = "per_page" if self.github else "limit"
            value = self.call(
                "GET", f"/repos/{repo}/pulls/{number}/files?{param}=100&page={page}")
            if not isinstance(value, list) or any(not isinstance(row, dict) for row in value):
                return None
            rows.extend(value)
            if not value:
                return rows
        return None


def _ruleset_contexts(rule: object) -> list[object]:
    """Status contexts one GitHub branch rule requires; refuse unprovable rule kinds."""
    if not isinstance(rule, dict):
        raise FixError("branch rule is malformed")
    if rule.get("type") == "required_workflows":
        raise FixError("required workflow policy cannot be established from status contexts")
    if rule.get("type") != "required_status_checks":
        return []
    required = (rule.get("parameters") or {}).get("required_status_checks")
    if not isinstance(required, list):
        raise FixError("required branch rule is malformed")
    contexts: list[object] = []
    for check in required:
        if not isinstance(check, dict) or check.get("integration_id") is not None:
            raise FixError("required integration-bound check identity is unqueryable")
        contexts.append(check.get("context"))
    return contexts


def _forgejo_checks_green(rows: list[dict], required: set[str]) -> bool | None:
    """Judge the latest status per context; None while pending or incomplete."""
    if not rows:
        return None
    latest: dict[str, dict] = {}
    for row in rows:
        context, identifier = row.get("context"), row.get("id")
        if not isinstance(context, str) or not context or type(identifier) is not int:
            return None
        if context not in latest or identifier > latest[context]["id"]:
            latest[context] = row
    states = [row.get("status") for row in latest.values()]
    if required - latest.keys():
        return None
    if any(s in ("pending", None) for s in states):
        return None
    return all(s == "success" for s in states)


def _remote_url(binding: ForgeBinding, repo: str) -> str:
    if _is_github(binding):
        return f"https://github.com/{repo}.git"
    parsed = urllib.parse.urlsplit(binding.api_base)
    path = parsed.path.rstrip("/")
    if path.endswith("/api/v1"):
        path = path[:-7]
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc,
                                    f"{path}/{repo}.git", "", ""))


@contextlib.contextmanager
def _askpass(token: str) -> Iterator[dict[str, str]]:
    directory = Path(tempfile.mkdtemp(prefix="fl4write-askpass-"))
    helper = directory / "askpass.sh"
    helper.write_text("#!/bin/sh\nprintf '%s\\n' \"$FL4WRITE_PUSH_TOKEN\"\n", encoding="utf-8")
    helper.chmod(0o500)
    try:
        yield {"GIT_ASKPASS": str(helper), "GIT_TERMINAL_PROMPT": "0",
               "FL4WRITE_PUSH_TOKEN": token}
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def fetch_merged_head(repo: Path, config: RepoConfig, merged_head: str) -> None:
    """Fetch a verified merge from the selected forge with scoped credentials."""
    if not isinstance(merged_head, str) or not _SHA.fullmatch(merged_head):
        raise FixError("verified merge identity is invalid")
    _, binding = _primary(config)
    try:
        with _credential(config, binding) as token, _askpass(token) as env:
            _git(["-c", "credential.helper=", "-c", "http.extraHeader=",
                  "-c", "http.followRedirects=false", "fetch", "--no-tags", "--",
                  _remote_url(binding, config.repo), merged_head], repo, env=env)
    except (FixError, OSError, subprocess.SubprocessError):
        raise FixError("authenticated merged-head fetch unavailable") from None


def _receipt(path: Path, result: dict) -> None:
    path.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix="." + _RECEIPT + ".", suffix=".tmp", dir=path)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(json.dumps(result, sort_keys=True, indent=2) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_name, path / _RECEIPT)
    except BaseException:  # fl4write: allow-MP1: unlinks temp file (OSError suppressed) then bare re-raise preserves guard identity
        with contextlib.suppress(OSError):
            Path(tmp_name).unlink(missing_ok=True)
        raise


def _protected_decision(forge, config: RepoConfig, number: int, head: str):
    """Classify one PR the exhaustive lane is about to merge (SEC-E2-1).

    This lane is a SECOND live merge client, so it reaches the same classifier
    as ``executor.check_and_merge_own_prs``. Its only input is the PR's
    changed-file list through the selected forge; any transport / parse
    failure is NO EVIDENCE and ``mergepolicy.decide`` fails closed
    (``files_unavailable``), exactly like the merge scan.
    """
    try:
        files = forge.changed_files(config.repo, number)
    except (writeguard.OutOfBoundsWrite, TelemetryCustodyError):
        raise
    except Exception as exc:  # noqa: BLE001 — unreadable changed-file list = fail closed
        # GH #56: the refusal is recorded downstream, but the CAUSE used to
        # vanish; a merge refused for no visible reason reads like a policy
        # decision rather than a transport failure
        log.warning("changed-file list unreadable for %s#%s (%s: %s) — merge treated as protected",
                    config.repo, number, type(exc).__name__, exc)
        files = None
    return mergepolicy.decide(repo=config.repo, pr=number, head=head,
                              changed_files=files, gate_policy=config.gate)


def _pr_rails_hold(pr: dict, *, author: str, commit_sha: str, default: str, repo: str,
                   base_sha: str | None = None) -> bool:
    """A bot-owned, same-repository PR from `commit_sha` onto `default` (and `base_sha`)."""
    head, base = pr.get("head") or {}, pr.get("base") or {}
    return (_same_name((pr.get("user") or {}).get("login"), author)
            and head.get("sha") == commit_sha
            and (base_sha is None or base.get("sha") == base_sha)
            and base.get("ref") == default
            and _same_name((base.get("repo") or {}).get("full_name"), repo)
            and _same_name((head.get("repo") or {}).get("full_name"), repo))


def _merge_phase_receipt(evidence_dir: Path) -> dict | None:
    """The saved receipt when a previous attempt reached the merge request."""
    receipt = evidence_dir / _RECEIPT
    if not receipt.exists():
        return None
    saved = json.loads(receipt.read_bytes())
    if saved.get("phase") not in {"merging", "merged"}:
        return None
    return saved


def _receipt_matches(saved: dict, reviewed_head: str, commit_sha: str, author: str, default: str) -> bool:
    return (saved.get("reviewed_head") == reviewed_head and saved.get("commit_sha") == commit_sha
            and _same_name(saved.get("author"), author)
            and saved.get("base_branch", saved.get("default_branch")) == default
            and type(saved.get("pr_number")) is int and saved["pr_number"] > 0)


def _default_contains(forge, repo: str, default: str, merged: str) -> str:
    """The default branch head, proved to contain `merged` and stable across the check."""
    current = forge.head(repo, default)
    if current != merged:
        comparison = forge.call("GET", f"/repos/{repo}/compare/{merged}...{current}")
        if forge.github:
            if (not isinstance(comparison, dict) or comparison.get("status") != "ahead"
                    or ((comparison.get("merge_base_commit") or {}).get("sha") != merged)):
                raise FixError("default branch no longer contains the proved merge")
        else:
            commits = comparison.get("commits") if isinstance(comparison, dict) else None
            if isinstance(comparison, dict) and comparison.get("status") == "ahead" \
                    and ((comparison.get("merge_base_commit") or {}).get("sha") == merged):
                pass
            elif isinstance(commits, list) and commits:
                rev = forge.call("GET", f"/repos/{repo}/compare/{current}...{merged}")
                rev_commits = rev.get("commits") if isinstance(rev, dict) else None
                if not isinstance(rev_commits, list) or rev_commits:
                    raise FixError("default branch no longer contains the proved merge")
            else:
                raise FixError("default branch no longer contains the proved merge")
    if forge.head(repo, default) != current:
        raise FixError("default branch changed during merge recovery")
    return current


def _recover_merge(forge, config, reviewed_head, commit_sha, author, default, evidence_dir):
    """Verify a merge a PREVIOUS attempt already requested — never initiate one.

    SEC-E2-1 note: this path only reads. It returns a MERGED result only when
    the forge itself reports the PR merged and the merge commit on the default
    branch; a receipt in the MERGING phase whose PR is still open returns None
    and the caller continues to the ordinary, classified merge path.
    """
    saved = _merge_phase_receipt(evidence_dir)
    if saved is None:
        return None
    if not _receipt_matches(saved, reviewed_head, commit_sha, author, default):
        raise FixError("merge recovery receipt does not match the proved transaction")
    pr = forge.call("GET", f"/repos/{config.repo}/pulls/{saved['pr_number']}")
    if not isinstance(pr, dict) or not _pr_rails_hold(pr, author=author, commit_sha=commit_sha,
                                                      default=default, repo=config.repo):
        raise FixError("merge recovery PR identity changed")
    if pr.get("merged") is not True:
        if pr.get("state") == "open":
            return None
        raise FixError("proved PR closed without a merge")
    merged = pr.get("merge_commit_sha")
    if not isinstance(merged, str) or not _SHA.fullmatch(merged):
        raise FixError("merge recovery has no verified merge commit")
    current = _default_contains(forge, config.repo, default, merged)
    result = {**saved, "status": "merged", "phase": "merged",
              "reason": "recovered verified bot-owned merge", "merge_commit_sha": merged,
              "merged_head": current}
    _receipt(evidence_dir, result)
    return result


def _receipt_merge_attempt(evidence_dir: Path, reviewed_head: str) -> dict | None:
    """P2a: the receipt of a prior attempt for this head that already reached
    the merge-request phase — the only state a retry can recover from."""
    receipt = evidence_dir / _RECEIPT
    if not receipt.exists():
        return None
    try:
        saved = json.loads(receipt.read_bytes())
    except (OSError, ValueError):
        return None
    if not isinstance(saved, dict) or saved.get("reviewed_head") != reviewed_head \
            or saved.get("phase") not in {"merging", "merged"}:
        return None
    commit_sha = saved.get("commit_sha")
    if not isinstance(commit_sha, str) or not _SHA.fullmatch(commit_sha):
        return None
    return saved


def _recover_prior_merge(config, binding, reviewed_head, evidence_dir, base_branch):
    """P2a: an already-requested merge is verified against the forge BEFORE the
    patch is re-proved — the three full verification suites must not be spent
    rediscovering a merge the receipt already recorded. Returns None when there
    is nothing proved to recover, so the caller keeps the ordinary path."""
    attempt = _receipt_merge_attempt(evidence_dir, reviewed_head)
    if attempt is None:
        return None
    with _credential(config, binding) as token:
        forge = _Forge(binding, token)
        info = forge.repo(config.repo)
        full_name = info.get("full_name") if isinstance(info, dict) else None
        default = info.get("default_branch") if isinstance(info, dict) else None
        fork = info.get("fork") if isinstance(info, dict) else None
        author = forge.user()
        if (not _same_name(full_name, config.repo) or fork is not False
                or not isinstance(default, str) or not default
                or not _same_name(author, config.bot_login)):
            return None  # identity rail unresolved: the ordinary path reports it
        return _recover_merge(forge, config, reviewed_head, attempt["commit_sha"],
                              author, base_branch or default, evidence_dir)


class _Outcome:
    """What the containment handler reports if a later step raises.

    Every recorded receipt updates it first, so an exception after the
    merging-phase receipt (e.g. from ``forge.merge``) still reports that phase.
    """

    def __init__(self, result: dict, evidence_dir: Path):
        self.result, self.evidence_dir = result, evidence_dir

    def record(self, result: dict) -> dict:
        self.result = result
        _receipt(self.evidence_dir, result)
        return result


@dataclasses.dataclass(frozen=True)
class _Proved:
    """A locally proved, committed repair ready for publication."""
    config: RepoConfig
    reviewed_head: str
    fixed: Path
    commit_sha: str
    branch: str
    evidence: dict[str, Any]  # changed/regression paths, test ids, junit hash


@dataclasses.dataclass(frozen=True)
class _Rails:
    """The identity the merge must still match: who, onto which branch, from which base."""
    author: str
    default: str
    base_sha: str


def _prior_merge_receipt(evidence_dir: Path, reviewed_head: str) -> dict | None:
    prior_path = evidence_dir / _RECEIPT
    if not prior_path.exists():
        return None
    prior = json.loads(prior_path.read_bytes())
    if (isinstance(prior, dict) and prior.get("reviewed_head") == reviewed_head
            and prior.get("phase") in {"merging", "merged"}):
        return prior
    return None


def _check_arguments(repo: Path, reviewed_head: str, max_model_calls: int, test_timeout: int,
                     base_branch: str | None) -> None:
    if not repo.is_dir() or not _SHA.fullmatch(reviewed_head):
        raise FixError("repo or reviewed_head is invalid")
    if max_model_calls != 1:
        raise FixError("exactly one bounded model call is supported")
    if type(test_timeout) is not int or test_timeout <= 0:
        raise FixError("test timeout must be a positive integer")
    if base_branch is not None:
        if (not isinstance(base_branch, str) or not base_branch or base_branch.startswith("-")
                or _git(["check-ref-format", "--branch", base_branch], repo) != base_branch):
            raise FixError("selected base branch is invalid")


def _preflight_refusal(repo: Path, config: RepoConfig, reviewed_head: str, findings: list[dict],
                       test_command: list[str]) -> dict | None:
    if config.shadow or not config.fix.enabled or not config.fix.merge_own_prs:
        return _result("blocked", "fix and own-PR merge capabilities must be enabled", reviewed_head)
    if not findings or not isinstance(test_command, list) or not test_command \
            or any(not isinstance(x, str) or not x or "\x00" in x for x in test_command):
        raise FixError("findings and fixed-argv test command are required")
    if _git(["rev-parse", "HEAD"], repo) != reviewed_head:
        return _result("pending", "local reviewed HEAD drifted", reviewed_head)
    return None


def _fix_branch(reviewed_head: str, base_branch: str | None) -> str:
    branch = _BRANCH + reviewed_head[:12]
    if base_branch is not None:
        branch += "-" + hashlib.sha256(base_branch.encode()).hexdigest()[:8]
    return branch


def _push_branch(proved: _Proved, binding: ForgeBinding, token: str) -> None:
    _git(["remote", "set-url", "origin", _remote_url(binding, proved.config.repo)], proved.fixed)
    with _askpass(token) as push_env:
        try:
            _git(["push", "origin", f"{proved.commit_sha}:refs/heads/{proved.branch}"], proved.fixed,
                 env=push_env)
        finally:
            push_env.clear()


def _dict_field(row: object, key: str) -> dict | None:
    value = row.get(key) if isinstance(row, dict) else None
    return value if isinstance(value, dict) else None


def _published_pr_refusal(pr: Any, proved: _Proved, rails: _Rails) -> dict | None:
    """Block unless the PR found/created for the push is ours, at our head and base."""
    repo = proved.config.repo
    number = pr.get("number") if isinstance(pr, dict) else None
    user, head, base = _dict_field(pr, "user"), _dict_field(pr, "head"), _dict_field(pr, "base")
    pr_author = user.get("login") if user is not None else None
    pr_head = head.get("sha") if head is not None else None
    pr_base = base.get("sha") if base is not None else None
    pr_url = pr.get("html_url") if isinstance(pr, dict) else None
    head_repo_row = _dict_field(head, "repo")
    head_repo = head_repo_row.get("full_name") if head_repo_row is not None else None
    if isinstance(number, bool) or not isinstance(number, int) or number <= 0 \
            or not _same_name(pr_author, rails.author) or pr_head != proved.commit_sha \
            or pr_base != rails.base_sha or not _same_name(head_repo, repo) \
            or ((pr.get("base") or {}).get("ref") != rails.default) \
            or not _same_name(((pr.get("base") or {}).get("repo") or {}).get("full_name"), repo):
        return _result("blocked", "PR ownership, head, or base rail failed", proved.reviewed_head,
                       pr_number=number, pr_url=pr_url, author=pr_author, fork=False,
                       base_sha=rails.base_sha, **proved.evidence)
    return None


def _check_evidence_refusal(forge: _Forge, proved: _Proved, rails: _Rails, required: set[str],
                            proof: dict, outcome: _Outcome) -> tuple[dict | None, bool]:
    """Required checks green, base unmoved and check evidence unchanged right before merge."""
    repo, reviewed_head = proved.config.repo, proved.reviewed_head
    ci = forge.checks_green(repo, proved.commit_sha, required)
    if ci is None:
        return outcome.record(_result("pending", "required checks are pending or unqueryable",
                                      reviewed_head, **proof)), False
    if ci is False:
        return outcome.record(_result("blocked", "required checks failed", reviewed_head, **proof)), False
    # Re-read every mutable authority field immediately before merge.
    if forge.head(repo, rails.default) != rails.base_sha:
        return outcome.record(_result("pending", "selected base branch drifted before merge",
                                      reviewed_head, **proof)), False
    fresh_ci = forge.checks_green(repo, proved.commit_sha, required)
    if forge.required_contexts(repo, rails.default) != required or fresh_ci is not True:
        return outcome.record(_result("pending", "required-check evidence changed before merge",
                                      reviewed_head, **proof)), False
    return None, fresh_ci is True


def _request_merge(forge: _Forge, proved: _Proved, rails: _Rails, number: int, proof: dict,
                   outcome: _Outcome) -> dict:
    """Record the merging phase, request the merge, then prove it on the default branch."""
    repo, reviewed_head = proved.config.repo, proved.reviewed_head
    proof["phase"] = "merging"
    outcome.record(_result("pending", "merge requested; outcome requires verification", reviewed_head, **proof))
    merged = forge.merge(repo, number, proved.commit_sha)
    merge_sha = merged.get("sha") if isinstance(merged, dict) else None
    if not isinstance(merged, dict) or merged.get("merged") is not True \
            or not isinstance(merge_sha, str) or not _SHA.fullmatch(merge_sha):
        return outcome.record(_result("pending", "merge outcome was not proven", reviewed_head, **proof))
    merged_head = forge.head(repo, rails.default)
    if merged_head != merge_sha or merged_head == rails.base_sha:
        return outcome.record(_result("pending", "remote default did not prove the merge SHA",
                                      reviewed_head, **proof))
    result = _result("merged", "verified bot-owned PR merge", reviewed_head,
                     merged_head=merged_head, **proof)
    result["phase"] = "merged"
    return outcome.record(result)


def _gate_and_merge(forge: _Forge, proved: _Proved, rails: _Rails, number: int, proof: dict,
                    outcome: _Outcome) -> dict:
    config, reviewed_head = proved.config, proved.reviewed_head
    required = forge.required_contexts(config.repo, rails.default)
    proof["required_contexts"] = sorted(required)
    refusal, ci_green = _check_evidence_refusal(forge, proved, rails, required, proof, outcome)
    if refusal is not None:
        return refusal
    current = forge.find_pr(config.repo, proved.branch)
    if not current or not _pr_rails_hold(current, author=rails.author, commit_sha=proved.commit_sha,
                                         default=rails.default, repo=config.repo, base_sha=rails.base_sha):
        return _result("blocked", "PR changed before merge", reviewed_head, **proof)
    # SEC-E2-1 (E2): the exhaustive lane is a live merge client too.
    # Classify the PR's changed-file list with the SAME classifier the
    # own-PR scan uses, then pass the decision through the SAME gate
    # (fixlane.merge_own_pr), which emits the single merge_blocked
    # event and refuses a protected / unevidenced decision. The refusal
    # happens BEFORE the merge-request receipt, so no forge write
    # follows it and a retry re-classifies from scratch.
    merge_decision = _protected_decision(forge, config, number, proved.commit_sha)
    try:
        merge_own_pr(author=rails.author, bot_identity=config.bot_login,
                     ci_green=ci_green, config=config,
                     merge_decision=merge_decision,
                     expected_head=proved.commit_sha, expected_repo=config.repo)
    except FixLaneBlocked as exc:
        return outcome.record(_result("blocked", f"protected-merge policy: {exc}", reviewed_head, **proof))
    return _request_merge(forge, proved, rails, number, proof, outcome)


def _publish_and_merge(forge: _Forge, token: str, binding: ForgeBinding, proved: _Proved,
                       base_branch: str | None, outcome: _Outcome) -> dict:
    """Identity rails, merge recovery, push and PR rails, then the gated merge."""
    config, reviewed_head = proved.config, proved.reviewed_head
    info = forge.repo(config.repo)
    full_name = info.get("full_name")
    default = info.get("default_branch")
    fork = info.get("fork")
    if not _same_name(full_name, config.repo) or fork is not False or not isinstance(default, str) or not default:
        return _result("blocked", "canonical repository identity or non-fork rail failed", reviewed_head,
                       fork=fork)
    default = base_branch or default
    author = forge.user()
    if not _same_name(author, config.bot_login):
        return _result("blocked", "authenticated identity is not the configured bot", reviewed_head,
                       author=author, fork=False)
    recovered = _recover_merge(forge, config, reviewed_head, proved.commit_sha, author, default,
                               outcome.evidence_dir)
    if recovered is not None:
        return recovered
    base_sha = forge.head(config.repo, default)
    if base_sha != reviewed_head:
        return _result("pending", "remote selected base HEAD drifted", reviewed_head,
                       author=author, fork=False, base_sha=base_sha, **proved.evidence)
    rails = _Rails(author=author, default=default, base_sha=base_sha)
    _push_branch(proved, binding, token)
    pr = forge.find_pr(config.repo, proved.branch)
    if pr is None:
        pr = forge.create_pr(config.repo, proved.branch, default,
            f"fix: exhaustive findings at {reviewed_head[:12]}",
            "Atomic fix with regression pins. Evidence is retained by the runner.")
    refusal = _published_pr_refusal(pr, proved, rails)
    if refusal is not None:
        return refusal
    proof = dict(pr_number=pr["number"], pr_url=pr.get("html_url"), author=author, fork=False,
                 commit_sha=proved.commit_sha, default_branch=info["default_branch"], base_branch=default,
                 base_sha=base_sha, **proved.evidence)
    return _gate_and_merge(forge, proved, rails, pr["number"], proof, outcome)


def attempt_fix_with_regression_pin(
    repo: Path,
    config: RepoConfig,
    reviewed_head: str,
    findings: list[dict],
    test_command: list[str],
    evidence_dir: Path,
    *,
    verify_suite: Callable,
    max_model_calls: int = 1,
    test_timeout: int = 1800,
    base_branch: str | None = None,
) -> dict:
    """Prove, publish, and merge one atomic multi-file repair.

    ``verify_suite(command, tree, junit_path, timeout)`` must return
    ``(set(test_ids), junit_sha256)`` for green or raise for red/unavailable.
    """
    outcome = _Outcome(_result("error", "uninitialized", reviewed_head), evidence_dir)
    workspace = None
    try:
        prior = _prior_merge_receipt(evidence_dir, reviewed_head)
        if prior is not None:
            outcome.result = prior
        _check_arguments(repo, reviewed_head, max_model_calls, test_timeout, base_branch)
        refusal = _preflight_refusal(repo, config, reviewed_head, findings, test_command)
        if refusal is not None:
            return refusal
        _, binding = _primary(config)
        evidence_dir.mkdir(parents=True, exist_ok=True)
        # P2a: a retry for this head consults the recorded merge before
        # re-running the three proof suites.
        recovered = _recover_prior_merge(config, binding, reviewed_head, evidence_dir, base_branch)
        if recovered is not None:
            return recovered
        files, regressions = _prepared_patch(config, reviewed_head, findings, repo, evidence_dir,
                                             test_command, persist=False)
        workspace = tempfile.TemporaryDirectory(prefix="fl4write-exhaustive-fix-", ignore_cleanup_errors=True)
        fixed, test_ids, junit_hash, _ = _prove_patch(
            repo, reviewed_head, files, regressions, test_command,
            evidence_dir, verify_suite, test_timeout, work_root=Path(workspace.name))
        from .exhaustive_fix_patch import _save_prepared_patch
        _save_prepared_patch(config, reviewed_head, findings, evidence_dir, test_command, files, regressions)
        changed, commit_sha = _commit_tested_patch(fixed, files, reviewed_head)
        proved = _Proved(config, reviewed_head, fixed, commit_sha, _fix_branch(reviewed_head, base_branch),
                         dict(changed_paths=sorted(changed), regression_paths=sorted(regressions),
                              test_ids=sorted(test_ids), junit_sha256=junit_hash))
        with _credential(config, binding) as token:
            return _publish_and_merge(_Forge(binding, token), token, binding, proved, base_branch, outcome)
    except (writeguard.OutOfBoundsWrite, TelemetryCustodyError):
        raise
    except Exception as exc:  # noqa: BLE001 — containment after credentials are already unwound
        result = outcome.result
        result = {**result, "status": "pending" if result.get("phase") == "merging" else "error",
                  "reason": str(exc)[:300]}
        try:
            _receipt(evidence_dir, result)
        except OSError:
            pass
        return result
    finally:
        if workspace is not None:
            workspace.cleanup()  # fl4write: allow-MP1: TemporaryDirectory(ignore_cleanup_errors=True): rmtree errors are ignored, so this cleanup cannot raise or replace an in-flight guard


__all__ = ["attempt_fix_with_regression_pin"]
