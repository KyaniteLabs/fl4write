"""Durable publication transactions for evidence-verified exhaustive rounds."""

from __future__ import annotations

import hashlib
import json
import re
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from .config import ForgeBinding
from .exhaustive_publication import PublicationError, inspect_owned, ledger_body, publish_owned
from .forges import GitHubAdapter
from .telemetry import TelemetryCustodyError
from .writeguard import OutOfBoundsWrite
import contextlib


_SAFE_HEX_PREFIX = re.compile(r"^[0-9a-f]{12,64}$")


class _AppTokenAdapter(GitHubAdapter):
    """GitHub adapter that authenticates with a late-bound App installation
    token while bound, and reverts to the ordinary env-token behavior once
    unbound. The token never enters the process environment."""

    def __init__(self, binding: ForgeBinding, bot_login: str, token: str) -> None:
        super().__init__(binding)
        self.bot_login = bot_login
        self._bound_headers: dict[str, str] | None = {
            **super()._headers(), "Authorization": "Bearer " + token}

    def unbind(self) -> None:
        if self._bound_headers is not None:
            self._bound_headers.clear()
        self._bound_headers = None

    def _headers(self) -> dict[str, str]:
        if self._bound_headers is None:
            return super()._headers()
        return dict(self._bound_headers)

    def _call(self, method: str, path: str, payload: dict[str, Any] | None = None,
              _retry: bool = True) -> Any:
        if self._bound_headers is not None and method == "GET" and path == "/user":
            # Installation tokens have no user endpoint. The signing App is
            # verified live, and this token was minted for that exact App.
            from .appauth import verified_app_login

            return {"login": verified_app_login()}
        return super()._call(method, path, payload, _retry)


@contextmanager
def _publication_adapter(adapter, config):
    """Bind a late, repository-scoped App token without changing process env."""
    from .forge_urls import is_github_base as _is_github_base

    binding = next(b for b in config.forges.values() if b.role == "primary")
    if not _is_github_base(binding.api_base):
        yield adapter
        return
    from .appauth import get_repository_token

    bound = _AppTokenAdapter(binding, config.bot_login,
                             get_repository_token(config.repo, config.bot_login))
    try:
        yield bound
    finally:
        with contextlib.suppress(OSError):  # a cleanup must never replace the in-flight exception
            bound.unbind()


def _digest(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def publish_round(repo: Path, state_path: Path, adapter, config, issue: int,
                  state: dict, certification: bool = False) -> None:
    """Persist an exact candidate and body before the first forge write."""
    from .exhaustive_core import Deferred, _atomic_json

    pending = state_path.parent / "publication-pending.json"
    if pending.exists():
        raise Deferred("an earlier publication must be replayed first")
    body = ledger_body(state, config.repo, certification)
    candidate = state_path.parent / "publication-candidate.json"
    _atomic_json(candidate, state)
    _atomic_json(pending, {
        "version": 1, "repo": config.repo, "issue": issue,
        "config_sha256": _digest(config.model_dump(mode="json")),
        "candidate_sha256": _digest(state), "certification": certification,
        "body": body, "body_sha256": hashlib.sha256(body.encode()).hexdigest(),
    })
    replay_publication(repo, state_path, adapter, config, issue)


def _archive_orphaned_pending(state_path: Path, pending: Path, request: Any) -> None:
    from .exhaustive_core import _atomic_json

    raw_sha = request.get("candidate_sha256") if isinstance(request, dict) else None
    safe_prefix = raw_sha[:12] if isinstance(raw_sha, str) and _SAFE_HEX_PREFIX.fullmatch(raw_sha) else "unknown"
    _atomic_json(state_path.parent / f"publication-orphaned-{safe_prefix}.json", request)
    pending.unlink()


def _validate_pending_request(request: Any, config: Any, issue: int, state: dict[str, Any]) -> None:
    from .exhaustive_core import Deferred

    expected = {
        "version", "repo", "issue", "config_sha256", "candidate_sha256",
        "certification", "body", "body_sha256",
    }
    if (set(request) != expected or request["version"] != 1
            or request["repo"] != config.repo or request["issue"] != issue
            or request["config_sha256"] != _digest(config.model_dump(mode="json"))
            or request["candidate_sha256"] != _digest(state)
            or not isinstance(request["certification"], bool)
            or request["body"] != ledger_body(state, config.repo, request["certification"])
            or request["body_sha256"] != hashlib.sha256(request["body"].encode()).hexdigest()):
        raise Deferred("publication transaction identity or evidence changed")


def _retire_moved_head(state_path: Path, pending: Path, candidate: Path,
                       adapter: Any, config: Any, issue: int,
                       request: dict[str, Any], state: dict[str, Any]) -> None:
    from .exhaustive_core import _atomic_json, _load_state

    with _publication_adapter(adapter, config) as authenticated:
        observed = inspect_owned(authenticated, config.repo, issue, config.bot_login)
    outcome = "old_body_observed" if observed["body"] == request["body"] else "old_body_not_observed"
    if outcome == "old_body_observed":
        _atomic_json(state_path, state)
    elif state_path.exists():
        # Clear stale pending_round from the retired head so the next invocation
        # can start a clean round on the new HEAD instead of aborting on replay.
        current = _load_state(state_path, state["repo_identity"])
        if current.get("pending_round"):
            current["pending_round"] = None
            _atomic_json(state_path, current)
    _atomic_json(state_path.parent / ("publication-obsolete-" + request["candidate_sha256"] + ".json"),
                 {"status": outcome, "previous_head": state["head"],
                  "body_sha256": request["body_sha256"], "issue": issue})
    _atomic_json(state_path.parent / "certification.json",
                 {"status": "invalidated", "previous_sha": state["head"], "reason": "HEAD moved"})
    pending.unlink()
    candidate.unlink(missing_ok=True)


def replay_publication(repo: Path, state_path: Path, adapter, config, issue: int | None) -> bool:
    """Retry precisely the staged write; advance canonical state only after proof.

    ``issue`` is None when no ledger issue is selected for this invocation: an
    orphaned transaction is still archived, but a live staged write is never
    replayed without its target issue — it defers with the write retained."""
    from .exhaustive_core import Deferred, _atomic_json, _git, _identity, _load_state

    pending = state_path.parent / "publication-pending.json"
    if not pending.exists():
        return False
    try:
        request = json.loads(pending.read_bytes())
        candidate = state_path.parent / "publication-candidate.json"
        if not candidate.exists():
            _archive_orphaned_pending(state_path, pending, request)
            return False
        if issue is None:
            raise Deferred("a staged ledger publication is pending but no ledger issue is "
                           "selected; rerun with the issue it was staged for")
        state = _load_state(candidate, _identity(repo)[1])
        _validate_pending_request(request, config, issue, state)
        if _git(repo, "rev-parse", "HEAD") != state["head"]:
            _retire_moved_head(state_path, pending, candidate, adapter, config, issue, request, state)
            raise Deferred("stale publication retired after HEAD moved; rerun for a fresh round")
        with _publication_adapter(adapter, config) as authenticated:
            publish_owned(authenticated, config.repo, issue, config.bot_login, request["body"])
        _atomic_json(state_path, state)
        if request["certification"]:
            cert_path = state_path.parent / "certification.json"
            isolation = "docker"
            if cert_path.exists():
                try:
                    existing = json.loads(cert_path.read_text(encoding="utf-8"))
                    if isinstance(existing, dict) and isinstance(existing.get("isolation"), str):
                        isolation = existing["isolation"]
                except (OSError, ValueError):
                    pass
            _atomic_json(cert_path, {
                "status": "forge_published", "isolation": isolation,
                "sha": state["certified_sha"], "ledger_issue": issue,
            })
        pending.unlink()
        candidate.unlink(missing_ok=True)
        return True
    except (Deferred, OutOfBoundsWrite, TelemetryCustodyError):
        raise
    except (PublicationError, OSError, ValueError, TypeError, KeyError, RuntimeError) as exc:
        raise Deferred("publication unresolved; exact staged write retained") from exc
