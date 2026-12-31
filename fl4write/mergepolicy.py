"""Protected-merge policy — guard/auth/merge changes never auto-merge.

Product decision (card t_5a7e1b77, 2026-11-11): a pull request that touches
FL4WRITE's guard, auth or merge code may NEVER be merged by FL4WRITE's own
auto-merge scan, even with every check completed green. Such a change needs
the second key (``kyanite-factory``) plus a Security exact-head review,
performed by the external merge gate — never by this process.

Authority is deliberately OUTSIDE this repository: the platform-owned JSON
file named by ``FL4WRITE_PROTECTED_PATHS``. FL4WRITE only READS that file and
never writes it, so a PR cannot widen its own protection. If the variable is
unset, the file is missing / unreadable / malformed, EVERY merge is refused
(fail closed). A policy with an empty or non-list ``protected_paths`` is
malformed for the same reason: an empty list would silently protect nothing.

Policy document (JSON):

    {"protected_paths": [
        "fl4write/appauth*.py",
        "fl4write/forges*.py",
        "fl4write/executor*.py",
        "fl4write/gatekeeper*.py",
        "fl4write/telemetry*.py",
        "fl4write/scrub*.py",
        "fl4write/writeguard*.py",          # E1's outbound guard
        "fl4write/config_trust*.py",        # credential-endpoint egress trust
        "fl4write/http_client*.py",         # redirect refusal for token-bearing calls
        "fl4write/git_client*.py",          # hardened git env + outbound push guard
        "fl4write/model_proxy*.py",         # model-key egress + its redirect refusal
        ".github/workflows/**",
        ".forgejo/workflows/**",            # the CI Forgejo actually runs
        "tools/ci-*",                       # CI gate scripts the workflows run
        "tools/verify-doc-truth.py",
        "tools/structure-*",                # Layer 6 ratchet + baseline
        "tools/fleet-config-audit.py",      # offline fleet config & MP9 leak gate
        "constraints/**",                   # pinned CI dependency tree
        "fl4write/mergepolicy*.py",         # this classifier
        "fl4write/fixlane*.py",             # merge_own_pr, THE gate
        "fl4write/exhaustive_fix*.py",      # second merge client (SEC-E2-1)
        "fl4write/failure_loop*.py",
        "fl4write/exhaustive*.py",
        "fl4write/config*.py",
        "fl4write/cli*.py",
        "fl4write/engine*.py",
        "fl4write/analyzer*.py",
        "fl4write/state*.py",
        "fl4write/renderer*.py",
        "fl4write/static_checks*.py",
        "fl4write/comorbidity*.py",
        "fl4write/junit_parse*.py",
        "tools/exhaustive-runtime/**",
        "run-cycle.sh",
        "check-dirty.sh",
        "tests/**",
        "pyproject.toml",
        ".fl4write.yaml"                    # the root gate config, wholesale
    ]}

Module entries are PREFIX globs so a protected module split into siblings
(``executor_verify.py``, ``exhaustive_fix_patch.py``) stays protected
(2026-11-23 structure pass; pinned by tests/test_protected_policy_coverage.py).

This 13-entry set is the agreed final set (2026-11-18, cards t_f54af277 +
t_065203bc): the 11 D5/E2 entries plus `.forgejo/workflows/**` (probe PR #77
proved the live hole — the CI file Forgejo executes could be changed through
the auto lane with a self-serving green check) and `.fl4write.yaml` (any edit
to the root gate config refuses; a gate-section-only edit with no ``repo:``
hunk was previously un-matched).

``protected_paths`` is a non-empty list of POSIX glob patterns matched against
each changed file name with case-sensitive ``fnmatch`` semantics. A changed
``*.fl4write.yaml`` (the per-repo configs — the wholesale rule above covers
only the root file) is protected when its diff adds or removes a GATE-KEY
binding: ``repo`` (the original target-repo rule), the forge/fix/merge lane
sections (``forges``, ``fix``, ``post_merge`` and their arming keys), or a
credential/routing binding at any depth (``token_env``, ``key_env``,
``api_base``). ``enabled`` is deliberately over-broad — it also matches
``ci_watch``/``issues`` toggles — because a patch-only predicate cannot know
the enclosing section, and refusing a harmless toggle costs one manual merge
while allowing a ``fix.enabled`` flip arms the auto-merge lane. Other edits in
a per-repo config (model parameters, review prompts) are unaffected. Adding,
deleting or renaming the config file itself is always protected (conservative:
the set of target repos can change without a visible binding diff).

The classifier decides ONLY from the PR's changed-file list — never from the
title, the commit message or the author (card AC, "not from the title, the
commit message or the author").
"""

from __future__ import annotations

import fnmatch
import json
import logging
import os
import re
from dataclasses import dataclass
from pathlib import Path

from . import telemetry
from .diff_texts import _split_lines

log = logging.getLogger("fl4write.mergepolicy")

POLICY_ENV = "FL4WRITE_PROTECTED_PATHS"
REPO_CONFIG_SUFFIX = ".fl4write.yaml"

# Gate-key bindings: a YAML line that adds or removes one of these keys (at
# any depth — indented and quoted forms included) re-routes writes, credentials
# or the merge lane, so it is a gate-config change. Conservative on purpose:
# refusing a harmless edit here is safe; allowing a gate swap is not. The
# underscore forms are canonical in this fleet; `[-_]` also catches a dashed
# spelling so a rename cannot slip a gate edit through.
_GATE_KEYS = (
    "repo",              # target-repo binding (the original E2 rule)
    "forges",            # forge routing block (hosts + token bindings)
    "fix",               # the fix/merge lane block
    "post_merge",        # the post-merge sweep lane block
    "enabled",           # lane arming; over-broad by design (see docstring)
    "merge_own_prs",
    "max_fix_depth",
    "fork_policy",
    "dependency_policy",
    "token_env",         # credential-name binding, any depth
    "key_env",
    "api_base",          # forge endpoint routing, any depth
    "endpoint",          # model endpoint routing
    "test_cmd",          # executed test command
    "shadow",            # arms/disarms live posting
    "verify_tests",
    "gatekeeper",
    "known_env_failures",
    "bot_login",
    "role",
    "gate",              # v3 gate policy block and its fields
    "merger",
    "approver",
    "repo_scope",
    "gates",
    "ci_contexts",
    "ci_producers",
    "required_paths",
    "old_required_paths",
    "visual_states",
    "freshness_seconds",
    "producers",
    "risk",
    "identities",
    "trusted_authors",
    "path_filters",
    "fallback_model",
    "screen_model",
    "exhaustive",
    "omnisweep",
    "ci_watch",
    "retro_audit",
    "signature_vote_n",
    "test_timeout",
    "reasoning_effort",
    "malformed_retries",
    "max_tokens",
)
_GATE_KEY_RE = re.compile(
    r"^\s*(?:-\s+)?[\"']?(?:" + "|".join(k.replace("_", "[-_]") for k in _GATE_KEYS) + r")[\"']?\s*:")
_YAML_COMPLEX_RE = re.compile(
    r"(?:^\s*\?(?:\s|$)|^\s*<<\s*:|[{}]|\\[xXuU][0-9a-fA-F]{2,}|(?:^|[\s:])[&*][A-Za-z0-9_.-]+|(?<=[:\s])!(?:![A-Za-z0-9_.-]+|<[^>]+>|[A-Za-z0-9_.-]+(?=\s|$)))"
)
# Non-ASCII/vertical line separators that Python str.splitlines() and/or PyYAML
# treat as line breaks (U+2028/U+2029/U+0085/VT/FF/FS/GS/RS). A YAML patch
# carrying any of these can hide a gate key after a harmless line prefix (e.g.
# `gate:\u2028  token_env: X` or `+\u2028token_env: X`), so fail closed.
_NON_ASCII_LINEBREAK_RE = re.compile(r"[\x0b\x0c\x1c-\x1e\u0085\u2028\u2029]")
_MAX_POLICY_BYTES = 1024 * 1024

# Reasons carried by a refusal. ``protected_path`` is the card's required
# reason for a protected changed file; the others are fail-closed conditions.
REASON_PROTECTED = "protected_path"
REASON_POLICY = "policy_unavailable"
REASON_FILES = "files_unavailable"


class PolicyUnavailable(RuntimeError):
    """The platform-owned policy cannot be read or trusted."""


@dataclass(frozen=True)
class MergeDecision:
    """One classifier verdict for one PR, bound to the exact head it judged."""

    allowed: bool
    reason: str
    repo: str
    pr: int
    head: str
    matched_paths: tuple[str, ...] = ()

    def describe(self) -> str:
        if self.allowed:
            return "allowed"
        paths = ", ".join(self.matched_paths) if self.matched_paths else "(no file evidence)"
        return f"{self.reason}: {paths}"


def _norm_path(raw: str) -> str | None:
    """Normalize a POSIX repo-relative path or glob; return None on unsafe traversal."""
    if not isinstance(raw, str) or not raw or raw.startswith("/") or "\x00" in raw or "\\" in raw:
        return None
    parts = [p for p in raw.split("/") if p and p != "."]
    if not parts or any(p == ".." for p in parts):
        return None
    return "/".join(parts)


def load_protected_paths() -> tuple[str, ...]:
    """Read the platform-owned policy. READ-ONLY: this function never writes,
    creates or chmods the file — FL4WRITE must not be able to widen its own
    list. Every failure raises ``PolicyUnavailable`` so the caller fails
    closed rather than guessing."""
    import stat

    raw = os.environ.get(POLICY_ENV, "").strip()
    if not raw:
        raise PolicyUnavailable(f"{POLICY_ENV} is not set")
    try:
        path = Path(raw)
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_POLICY_BYTES:
            raise PolicyUnavailable(f"policy {raw!r} is not a bounded regular file")
        with path.open("r", encoding="utf-8") as fh:  # read-only by construction
            doc = json.loads(fh.read(_MAX_POLICY_BYTES + 1))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PolicyUnavailable(f"cannot read policy {raw!r}: {exc}") from exc
    if not isinstance(doc, dict):
        raise PolicyUnavailable(f"policy {raw!r} is not a JSON object")
    patterns = doc.get("protected_paths")
    if not isinstance(patterns, list) or not patterns:
        raise PolicyUnavailable(f"policy {raw!r} has no non-empty protected_paths list")
    cleaned: list[str] = []
    for item in patterns:
        if not isinstance(item, str):
            raise PolicyUnavailable(f"policy {raw!r} has a non-string protected path: {item!r}")
        pattern = _norm_path(item.strip())
        if not pattern:
            raise PolicyUnavailable(f"policy {raw!r} has an empty/unsafe protected path")
        cleaned.append(pattern)
    return tuple(cleaned)


_GLOB_CHARS = frozenset("*?[")


def gate_protected_paths(gate_policy) -> tuple[str, ...]:
    """Extra protected patterns contributed by a v3 ``GatePolicy``:
    ``risk.paths.high`` and ``required_paths``. A bare directory-style entry
    (no glob characters, e.g. ``src``) also protects everything under it.
    Unsafe/blank entries are skipped (logged) — they can only ever ADD
    protection, so skipping one never weakens anything. ``None`` -> ()."""
    if gate_policy is None:
        return ()
    raw: list = []
    try:
        raw.extend(gate_policy.risk.paths.high)
        raw.extend(gate_policy.required_paths)
    except AttributeError:
        log.warning("gate_policy lacks risk.paths.high/required_paths — ignored")
        return ()
    out: list[str] = []
    for item in raw:
        pattern = _norm_path(item.strip()) if isinstance(item, str) else None
        if not pattern:
            log.warning("gate policy path %r is unsafe/blank — skipped", item)
            continue
        out.append(pattern)
        if not (_GLOB_CHARS & set(pattern)):
            out.append(pattern + "/**")  # directory entry covers its subtree
    return tuple(dict.fromkeys(out))


def effective_protected_paths(gate_policy=None) -> tuple[str, ...]:
    """Platform-owned list UNION the gate policy's paths. The platform file is
    always loaded (and may raise PolicyUnavailable) — a gate policy can only
    ADD patterns; it can never replace, shadow or weaken the platform list."""
    platform = load_protected_paths()
    if gate_policy is not None:
        try:
            _ = gate_policy.risk.paths.high
            _ = gate_policy.required_paths
        except AttributeError as exc:
            raise PolicyUnavailable(f"gate_policy lacks risk.paths.high/required_paths: {exc}") from exc
    return tuple(dict.fromkeys((*platform, *gate_protected_paths(gate_policy))))


def _matches(path: str, pattern: str) -> bool:
    """Case-sensitive glob match on normalized POSIX paths.

    ``*`` in fnmatch spans ``/``, so ``.github/workflows/**`` covers nested
    workflow files, and we also match the directory path itself so replacing
    ``.github/workflows`` with a symlink cannot slip past.
    """
    norm = _norm_path(path)
    if norm is None:
        return True  # unsafe/traversal filename fails closed as protected
    if fnmatch.fnmatchcase(norm, pattern):
        return True
    if pattern.endswith("/**") and norm == pattern[:-3]:
        return True
    return False


def _is_repo_config(path: str) -> bool:
    norm = _norm_path(path)
    if norm is None:
        return True
    return norm.rsplit("/", 1)[-1].endswith(REPO_CONFIG_SUFFIX)


def _line_touches_gate_block(prefix: str, body: str, state: list) -> bool:
    """Update [in_gate_block, saw_top_key] for one diff line; True when gate-relevant."""
    if prefix in " +-" and _NON_ASCII_LINEBREAK_RE.search(body):
        return True
    indent = len(body) - len(body.lstrip(" "))
    stripped = body.strip()
    in_gate_block, saw_top_key = state
    if prefix == " ":
        if _GATE_KEY_RE.match(body):
            state[0] = indent
        elif stripped and not stripped.startswith("#"):
            if indent == 0:
                state[1] = True
            if in_gate_block is not None and indent <= in_gate_block:
                state[0] = None
        return False
    if prefix not in "+-":
        return False
    if _GATE_KEY_RE.match(body) or _YAML_COMPLEX_RE.search(body):
        return True
    if stripped and not stripped.startswith("#"):
        if in_gate_block is not None and indent > in_gate_block:
            return True
        if indent == 0:
            state[1] = True
    return False


def _changes_gate_config(record: dict) -> bool:
    """True when this ``*.fl4write.yaml`` change edits a gate-key binding.

    Only plain ``modified`` diffs with a non-empty unified patch can be judged
    safe; adding, deleting, renaming, copying, or missing patches fail closed.
    Flow mappings, anchors/merge keys, explicit keys, escaped keys, and
    multiline continuations under gate keys also fail closed.
    """
    if record.get("status") != "modified":
        return True
    patch = record.get("patch")
    if not isinstance(patch, str) or not patch:
        return True
    state: list = [None, False]  # [in_gate_block, saw_top_key]
    for line in _split_lines(patch):
        if line.startswith(("+++", "---", "@@")):
            state = [None, False]
            continue
        if line and _line_touches_gate_block(line[0], line[1:], state):
            return True
    return False


def decide(*, repo: str, pr: int, head: str,
           changed_files: list[dict] | None, gate_policy=None) -> MergeDecision:
    """Classify one PR from its changed-file list.

    ``changed_files`` is the paginated ``GET /pulls/{n}/files`` payload, or
    ``None`` when the list could not be read completely. Both an unreadable
    list and an unreadable policy yield ``allowed=False`` (fail closed).

    ``gate_policy`` (a v3 ``config.GatePolicy``, optional) is an ADDITIVE
    union: its ``risk.paths.high`` and ``required_paths`` are protected ON TOP
    of the platform-owned list, which must still load and be valid.
    """
    if not isinstance(changed_files, list) or not changed_files:
        return MergeDecision(False, REASON_FILES, repo, pr, head)
    try:
        patterns = effective_protected_paths(gate_policy)
    except PolicyUnavailable as exc:
        log.warning("protected-merge policy unavailable — ALL merges refused: %s", exc)
        return MergeDecision(False, REASON_POLICY, repo, pr, head)
    matched: list[str] = []
    for record in changed_files:
        if not isinstance(record, dict):
            return MergeDecision(False, REASON_FILES, repo, pr, head)
        name = record.get("filename")
        if not isinstance(name, str) or not name:
            # Without every file name the list is not evidence — fail closed.
            return MergeDecision(False, REASON_FILES, repo, pr, head)
        previous = record.get("previous_filename")
        if previous is not None and not isinstance(previous, str):
            return MergeDecision(False, REASON_FILES, repo, pr, head)
        # A rename can move a protected module OUT of its protected path; the
        # old name is evidence too, so both ends of the rename are matched.
        names = [name]
        if previous:
            names.append(previous)
        hits = [candidate for candidate in names
                if any(_matches(candidate, pattern) for pattern in patterns)]
        if hits:
            matched.extend(hits)
        elif any(_is_repo_config(candidate) for candidate in names):
            if _changes_gate_config(record):
                matched.append(name)
    if matched:
        # dict.fromkeys preserves the PR's file order while de-duplicating.
        return MergeDecision(False, REASON_PROTECTED, repo, pr, head, tuple(dict.fromkeys(matched)))
    return MergeDecision(True, "", repo, pr, head)


def record_block(decision: MergeDecision) -> None:
    """Emit exactly ONE ``merge_blocked`` event for a refused merge.

    Called by the merge gate itself, so a refusal can never be silent and a
    single refusal never produces duplicate events.
    """
    telemetry.emit(
        "merge_blocked",
        repo=decision.repo,
        pr=decision.pr,
        head=decision.head,
        matched_paths=list(decision.matched_paths),
        reason=decision.reason,
    )
