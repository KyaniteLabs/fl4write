"""v3 `gate:` policy schema leaf (fleet t_6a5c0ffe @ 19d74a6; PR #79).

Split from config.py to keep schema modules under the 800-line ceiling;
fl4write.config re-exports GatePolicy and its sibling types.
"""

from __future__ import annotations

import math
import re
import typing

from pydantic import Field, field_validator, model_validator

from .config_base import _StrictModel

# AUTHORITY BOUNDARY: this is a LOADER surface, not a policy engine. The fleet's
# ops/fl4write/gate_schema.py owns policy semantics — all-seven-gates-required,
# scope↔repo consistency, ci_producers↔ci_contexts coupling, bot-identity law.
# Duplicating those here would mint a second authority that drifts. What the
# loader DOES refuse, fail-loud: unknown keys (extra="forbid" everywhere),
# wrong schema_version, malformed shape/types, duplicate or blank entries,
# traversal-shaped risk patterns, and the v3 headline invariant — identical
# merger/approver is the self-approval shape decision D2 forbids.
_GATE_SCHEMA_VERSION = 3
_GATE_REPO = re.compile(r"[A-Za-z0-9.-]+/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")
_GateIdentity = typing.Literal["human", "agent"]


def _valid_repo_segments(value: str, *, parts_expected: int) -> bool:
    parts = value.split("/")
    if len(parts) != parts_expected:
        return False
    return all(p not in ("", ".", "..") for p in parts)


def _gate_strings(v: list[str], *, what: str) -> list[str]:
    """fleet gate_schema.strings(): non-blank, deduped string lists."""
    if any(not isinstance(s, str) or not s.strip() for s in v):
        raise ValueError(f"gate {what}: entries must be non-blank strings")
    if len(v) != len(set(v)):
        raise ValueError(f"gate {what}: duplicate entries")
    return v


def _gate_path_ok(path: str) -> bool:
    # fleet gate_schema.path_ok(): risk patterns feed path classification —
    # absolute/backslash/'..' segments are the traversal class, refused here
    return (isinstance(path, str) and bool(path) and not path.startswith("/")
            and "\\" not in path and all(p not in ("", ".", "..") for p in path.split("/")))


class GateRepoScope(_StrictModel):
    """v3 `repo_scope`: org homes per forge host + explicitly added full repos."""

    organizations: dict[str, str] = Field(min_length=1)
    additional_repositories: list[str]

    @field_validator("organizations")
    @classmethod
    def _org_hosts_and_owners(cls, v: dict[str, str]) -> dict[str, str]:
        for host, owner in v.items():
            if not re.fullmatch(r"[A-Za-z0-9.-]+", host) or host in (".", ".."):
                raise ValueError(f"gate repo_scope host {host!r} is not a bare host")
            if not re.fullmatch(r"[A-Za-z0-9_.-]+", owner) or owner in (".", ".."):
                raise ValueError(f"gate repo_scope owner {owner!r} is not a bare owner")
        return v

    @field_validator("additional_repositories")
    @classmethod
    def _additional_are_full_repos(cls, v: list[str]) -> list[str]:
        _gate_strings(v, what="repo_scope.additional_repositories")
        for repo in v:
            if not _GATE_REPO.fullmatch(repo) or not _valid_repo_segments(repo, parts_expected=3):
                raise ValueError(f"gate repo_scope additional repository {repo!r} is not host/owner/name")
        return v


class GateRiskPaths(_StrictModel):
    """v3 risk path tiers; every entry is a path pattern, not a URL."""

    high: list[str]
    medium: list[str]
    low: list[str]
    additive_flagged: list[str]

    @field_validator("high", "medium", "low", "additive_flagged")
    @classmethod
    def _patterns_are_safe(cls, v: list[str]) -> list[str]:
        _gate_strings(v, what="risk.paths")
        for pattern in v:
            if not _gate_path_ok(pattern):
                raise ValueError(f"gate risk path pattern {pattern!r} is traversal-shaped")
        return v


class GateRisk(_StrictModel):
    """v3 `risk`: path tiers + the line/file budget laws (schema arithmetic)."""

    paths: GateRiskPaths
    documentation_paths: list[str]
    rendered_paths: list[str]
    low_max_lines: int = Field(gt=0)
    medium_max_lines: int = Field(gt=0)
    low_max_files: int = Field(gt=0)

    @field_validator("documentation_paths", "rendered_paths")
    @classmethod
    def _doc_and_rendered(cls, v: list[str]) -> list[str]:
        _gate_strings(v, what="risk paths")
        for pattern in v:
            if not _gate_path_ok(pattern):
                raise ValueError(f"gate risk path pattern {pattern!r} is traversal-shaped")
        return v

    @model_validator(mode="after")
    def _budget_ordering(self) -> "GateRisk":
        if self.low_max_lines > self.medium_max_lines:
            raise ValueError("gate risk: low_max_lines must not exceed medium_max_lines")
        return self


class GatePolicy(_StrictModel):
    """v3 `gate:` policy section — merger/approver principal split (fleet D2).

    Loads the section the fleet shadow census reads from `.fl4write.yaml`;
    all sixteen v3 fields are required (the fleet validator demands the exact
    set — a partial section must fail loud, not load half a policy)."""

    schema_version: int
    repo: str
    merger: str
    approver: str
    repo_scope: GateRepoScope
    gates: list[str] = Field(min_length=1)
    ci_contexts: list[str] = Field(min_length=1)
    ci_producers: dict[str, str] = Field(min_length=1)
    required_paths: list[str] = Field(min_length=1)
    old_required_paths: list[str]
    visual_states: list[str] = Field(min_length=1)
    freshness_seconds: float | int = Field(gt=0)
    producers: dict[str, str] = Field(min_length=1)
    risk: GateRisk
    identities: dict[str, _GateIdentity] = Field(min_length=1)
    trusted_authors: list[str]

    @field_validator("schema_version")
    @classmethod
    def _schema_pinned(cls, v: int) -> int:
        if v != _GATE_SCHEMA_VERSION:
            raise ValueError(
                f"gate schema_version must be {_GATE_SCHEMA_VERSION}, got {v!r} — "
                "the loader only ratifies the schema version it was built against "
                "(fleet ops/fl4write/gate_schema.py); re-pin on a fleet bump")
        return v

    @field_validator("repo")
    @classmethod
    def _repo_is_fully_qualified(cls, v: str) -> str:
        if not _GATE_REPO.fullmatch(v) or not _valid_repo_segments(v, parts_expected=3):
            raise ValueError(f"gate repo {v!r} must be host/owner/name (the census keys on all three)")
        return v

    @field_validator("merger", "approver")
    @classmethod
    def _principals_nonblank(cls, v: str) -> str:
        if not v or not v.strip() or v != v.strip():
            raise ValueError("gate principals must be non-blank login names without surrounding whitespace")
        return v

    @field_validator("gates", "ci_contexts", "required_paths", "visual_states",
                     "old_required_paths", "trusted_authors")
    @classmethod
    def _string_lists(cls, v: list[str], info) -> list[str]:
        _gate_strings(v, what=info.field_name)
        if info.field_name in ("required_paths", "old_required_paths"):
            for pattern in v:
                if not _gate_path_ok(pattern):
                    raise ValueError(f"gate {info.field_name} pattern {pattern!r} is traversal-shaped")
        return v

    @field_validator("ci_producers", "producers")
    @classmethod
    def _producer_maps(cls, v: dict[str, str], info) -> dict[str, str]:
        for gate, producer in v.items():
            if not isinstance(gate, str) or not gate.strip():
                raise ValueError(f"gate {info.field_name}: key must be a non-blank name")
            if not isinstance(producer, str) or not producer.strip():
                raise ValueError(f"gate {info.field_name}[{gate!r}]: producer must be a non-blank name")
        return v

    @field_validator("identities")
    @classmethod
    def _identity_keys_nonblank(cls, v: dict[str, str]) -> dict[str, str]:
        for login in v:
            if not login or not login.strip():
                raise ValueError("gate identities keys must be non-blank login names")
        return v

    @field_validator("freshness_seconds")
    @classmethod
    def _freshness_finite(cls, v: float | int) -> float | int:
        if not math.isfinite(v):
            raise ValueError("gate freshness_seconds must be finite (YAML .inf is not a budget)")
        return v

    @model_validator(mode="after")
    def _two_principals(self) -> "GatePolicy":
        # fleet D2: the single `actor` principal was split into merger (doer)
        # and approver (second key, approves only). Identical principals are
        # the self-approval shape v3 exists to forbid (case-insensitive logins).
        if self.merger.strip().casefold() == self.approver.strip().casefold():
            raise ValueError(
                f"gate merger and approver are both {self.merger!r} — the "
                "second key must be a different principal (fleet decision D2)")
        return self
