"""Per-repo config schema (.fl4write.yaml) — repo law as data.

The AGENTS.md pattern made machine-readable: review constraints, severity
mapping, fix-lane autonomy, model routing, per-forge bindings. Adding a repo
means adding one file (in-repo) plus forge bindings here or in org defaults.

Fail-loud doctrine (audit 2026-09-01): every model forbids unknown keys —
a typo like `shdow: true` must ABORT, not silently drop the safety flag.
YAML duplicate keys abort too (merge-conflict/regenerator corruption class).
"""

from __future__ import annotations

import logging
import math
import re
import shlex
import types as _types
import typing
from typing import Iterator
from pathlib import Path

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator

from .config_base import _StrictModel
from .config_gate import (  # noqa: F401
    _GATE_REPO,
    _GATE_SCHEMA_VERSION,
    GatePolicy,
    GateRepoScope,
    GateRisk,
    GateRiskPaths,
    _GateIdentity,
    _gate_path_ok,
    _gate_strings,
    _valid_repo_segments,
)
from .config_law import GuardLaw

# Credential-endpoint trust (Review P1) lives in config_trust.py; re-exported
# so `from fl4write.config import credential_endpoint_trusted` keeps working.
from .config_trust import (  # noqa: F401
    TRUSTED_MODEL_ENDPOINTS_ENV,
    _DEFAULT_PORTS,
    _endpoint_destination,
    _loopback_host,
    _trust_entry,
    assert_credential_endpoints_trusted,
    credential_endpoint_trusted,
)

log = logging.getLogger("fl4write.config")

_SEVERITY_ORDER = ["Critical", "Major", "Minor", "Nit"]
_TONE_PATTERN = "^(quiet|balanced|assertive|roast)$"
_FORK_TONE_PATTERN = "^(quiet|balanced|assertive)$"
_FORBIDDEN_TOKEN_ENVS = frozenset({"PATH", "PYTHONPATH", "HOME", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "SHELL", "IFS"})
_FORBIDDEN_TOKEN_PREFIXES = ("GIT_", "SSH_", "LD_", "DYLD_")
_RESERVED_MODEL_KEY_ENVS = frozenset({
    "GH_TOKEN", "CODESITTER_GITHUB_TOKEN", "CODESITTER_FORGEJO_TOKEN",
    "GITHUB_TOKEN", "FORGEJO_TOKEN", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
})
_VALID_PATH_FILTER_KEYS = frozenset({"include", "exclude", "ignore"})


class UntrustedConfigError(ValueError):
    """Raised when an untrusted repository config references host env vars or forbidden features."""


_INT_FIELDS_CACHE: set[str] | None = None


def _int_field_names() -> set[str]:
    """Lazy: model classes below this point register at import time."""
    global _INT_FIELDS_CACHE
    if _INT_FIELDS_CACHE is not None:
        return _INT_FIELDS_CACHE
    import fl4write.config as _self

    names: set[str] = set()
    for _v in vars(_self).values():
        if isinstance(_v, type) and issubclass(_v, BaseModel):
            for _n, _f in getattr(_v, "model_fields", {}).items():
                if _f.annotation in (int, float):
                    names.add(_n)
    _INT_FIELDS_CACHE = names
    return names


def _reject_bool_ints(raw, _int_names: set[str] | None = None, _seen: set[int] | None = None) -> object:
    """F12-D006: pydantic coerces YAML booleans to integers ('true' -> 1) —
    a typo'd boolean must fail load-loud, never silently change a limit.
    Deep-walks the raw config and refuses bools for any field declared int."""
    if _int_names is None:
        _int_names = _int_field_names()
    if _seen is None:
        _seen = set()
    if isinstance(raw, (dict, list)):
        obj_id = id(raw)
        if obj_id in _seen:
            return raw
        _seen.add(obj_id)
    if isinstance(raw, dict):
        for k, v in raw.items():
            if k in _int_names and isinstance(v, bool):
                raise ValueError(f"config field {k!r} must be an integer, got boolean {v!r}")
            if isinstance(v, (dict, list)):
                _reject_bool_ints(v, _int_names, _seen)
    elif isinstance(raw, list):
        for v in raw:
            _reject_bool_ints(v, _int_names, _seen)
    return raw


def _validate_http_url(v: str, *, field_name: str) -> str:
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in v):
        raise ValueError(f"{field_name} must not contain control characters, got {v!r}")
    parsed = __import__("urllib.parse").parse.urlsplit(v)
    if not parsed.hostname:
        raise ValueError(f"{field_name} must include a host, got {v!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"{field_name} must not embed credentials in URL, got {v!r}")
    _ = parsed.port
    return v


class ForgeBinding(_StrictModel):
    """One forge's view of a repo. Exactly one forge must be `primary`;
    others are `mirror` (polled for completeness, deduped by head SHA —
    mirrored PRs are never reviewed twice)."""

    role: str = Field(pattern="^(primary|mirror)$")
    api_base: str = Field(pattern=r"^https?://")  # http allowed: self-hosted forges

    @field_validator("api_base")
    @classmethod
    def _api_base_queryable(cls, v: str) -> str:
        # F12-D008: 'https://' (no netloc) passed the prefix pattern and
        # leaked raw transport ValueError through the adapters at runtime
        return _validate_http_url(v, field_name="api_base")

    token_env: str = Field(min_length=1)

    @field_validator("token_env")
    @classmethod
    def _token_env_nonblank(cls, v: str) -> str:
        if not v.strip() or any(c.isspace() or ord(c) < 0x20 for c in v):
            raise ValueError(f"token_env must be a non-blank env var name, got {v!r}")
        up = v.upper()
        if up in _FORBIDDEN_TOKEN_ENVS or up.startswith(_FORBIDDEN_TOKEN_PREFIXES):
            raise ValueError(f"token_env {v!r} targets a reserved process environment variable")
        return v
    # REQUIRED + NON-EMPTY: no default — a default or empty value silently
    # omits auth instead of failing (MECE round-1, sol F1-005); "" would make
    # unauthenticated calls look configured


def _default_screen_modes() -> list[typing.Literal["pr", "file"]]:
    return ["file"]


class ModelRoute(_StrictModel):
    endpoint: str = Field(pattern=r"^https?://")  # http allowed: BYO-LLM localhost routers

    @field_validator("endpoint")
    @classmethod
    def _endpoint_queryable(cls, v: str) -> str:
        return _validate_http_url(v, field_name="endpoint")

    model: str = Field(min_length=1)

    @field_validator("model")
    @classmethod
    def _model_nonblank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("model must be a non-blank model identifier")
        return v

    key_env: str = ""  # empty = no auth header

    @field_validator("key_env")
    @classmethod
    def _key_env_safe(cls, v: str) -> str:
        if v and (any(c.isspace() or ord(c) < 0x20 for c in v) or v != v.strip()):
            raise ValueError(f"key_env must not contain whitespace/control characters, got {v!r}")
        return v
    # MECE round-5 (luna F5-003): NaN/Infinity temperature serializes as
    # invalid JSON and <=0 max_tokens is an unusable request — bound both
    # (pydantic ge/le comparisons reject NaN by construction)
    temperature: float = Field(default=0.2, ge=0.0, le=2.0)
    max_tokens: int = Field(default=4000, ge=1, le=1_048_576)
    max_diff_chars: int | None = Field(default=None, ge=1000, le=500_000)
    seed: int | None = None  # reproducibility for regression triage
    thinking: typing.Literal["enabled", "disabled"] | None = None
    reasoning_effort: typing.Literal["none", "minimal", "low", "medium", "high", "xhigh", "max"] | None = None
    # GH #53: the OpenAI-compatible servers used for local thinking models
    # (vLLM, llama.cpp, SGLang) ignore `thinking` and `reasoning_effort`; they
    # take the controls through the chat template. Both are optional and stay
    # ABSENT from the request when unset.
    chat_template_kwargs: dict[str, bool | int | float | str | None] | None = None
    reasoning_budget: int | None = Field(default=None, ge=-1, le=1_048_576)

    @field_validator("chat_template_kwargs")
    @classmethod
    def _chat_template_kwargs_finite(cls, v: dict[str, bool | int | float | str | None] | None
                                     ) -> dict[str, bool | int | float | str | None] | None:
        # NaN / Infinity serialize as invalid JSON (same defect class as the
        # temperature bound above)
        if v and any(isinstance(x, float) and not math.isfinite(x) for x in v.values()):
            raise ValueError("chat_template_kwargs values must be finite JSON scalars")
        return v
    json_mode: bool = False
    malformed_retries: int = Field(default=0, ge=0, le=1)
    protocol: typing.Literal["chat", "systemone"] = "chat"
    screen_threshold: float = Field(default=0.15, ge=0.0, le=1.0)
    screen_modes: list[typing.Literal["pr", "file"]] = Field(default_factory=_default_screen_modes)
    screen_window_chars: int | None = Field(default=None, ge=256, le=32768)

    @field_validator("screen_modes")
    @classmethod
    def _screen_modes_valid(cls, v: list[typing.Literal["pr", "file"]]) -> list[typing.Literal["pr", "file"]]:
        if not v or len(v) != len(set(v)):
            raise ValueError("screen_modes must be a non-empty list of distinct modes ('pr', 'file')")
        return v


class FixLaneConfig(_StrictModel):
    enabled: bool = False
    merge_own_prs: bool = False  # explicit opt-in; asserted in code at merge call site too
    max_fix_depth: int = Field(default=2, ge=0, le=20)  # re-review x fix loop cap; escalate on exceed
    fork_policy: str = Field(default="comment-only", pattern="^comment-only$")
    dependency_policy: str = Field(
        default="skip-patch",
        pattern="^(skip-patch|skip-all|shallow-minor)$",
    )


class PostMergeConfig(_StrictModel):
    """Post-merge review mode (LEARNINGS #24): this org's PRs open and merge
    in ~60s, so an open-PR poller structurally never sees them. When enabled,
    each cycle additionally reviews PRs merged since the per-repo watermark;
    findings land as post-merge comments, fixes ride follow-up PRs."""

    enabled: bool = False  # opt-in per repo (central config only; in-repo
    # configs are adoption artifacts, the runner reads central configs)
    initial_lookback_h: int = Field(default=24, ge=1, le=168)  # bounded first-cycle catch-up
    max_per_cycle: int = Field(default=10, ge=1, le=50)  # model-spend + cycle-time bound


class CIWatchConfig(_StrictModel):
    """CI-failure trigger (CEO directive 2026-09-01): a CI failure on an OWN
    repo summons review + fix. Red default-branch HEAD (SHA-keyed — no
    timestamp watermark) yields findings from the failing checks' annotations
    (deterministic signal, no model in the finding itself); the fix lane
    attempts the patch; no-fix escalates to an issue. Forks/upstream
    submissions are structurally out: the fleet is originally-ours-only and
    the fix lane's fork rail stays hard."""

    enabled: bool = False
    escalate_issues: bool = True  # open an issue when no fix lands for a red head
    max_checks: int = Field(default=5, ge=1, le=20)  # failing checks considered per head
    max_annotations: int = Field(default=10, ge=1, le=50)  # findings per check


class RetroAuditConfig(_StrictModel):
    """Retro audit (CEO ask 2026-09-01: "catch any OLD mistakes"): walk merged
    PRs OLDER than the forward post-merge watermark, newest-first, capped and
    cursor-resumable across cycles. Freshness gate drops findings whose path
    no longer exists on HEAD (zombie findings on fixed/moved code post
    nothing). Direct-push commits with no PR are v2 — not covered here."""

    enabled: bool = False
    lookback_days: int = Field(default=90, ge=1, le=730)
    max_per_cycle: int = Field(default=5, ge=1, le=25)  # model-spend bound; drains over days
    freshness_gate: bool = True  # skip findings whose path is gone from HEAD


class OmniSweepConfig(_StrictModel):
    """Omnisweep (CEO charter 2026-09-01: "go to town — find and fix
    everything / scan the whole thing prelaunch"): full-tree scan at HEAD,
    findings land in ONE audit issue per repo (edited in place), an optional
    conservative fix phase drives the existing fix lane via stable-id
    synthetic PRs. Fix phase is SEPARATELY gated: cold-code findings lack the
    reviewed-diff premise the fix lane was built on, and merge_own_prs
    defaults True — so omni fixes are opt-in and Critical-only by default."""

    enabled: bool = False
    fix: bool = False  # separate gate; scan-only is the safe default
    fix_min_severity: str = Field(default="Critical", pattern="^(Critical|Major)$")
    max_files_per_cycle: int = Field(default=10, ge=1, le=50)
    max_total_files: int = Field(default=2000, ge=10, le=20000)  # sweep-wide abort bound
    max_findings_in_issue: int = Field(default=20, ge=5, le=100)  # body cap; rest in state
    exclude: list[str] = Field(default_factory=lambda: [
        "node_modules/*", "vendor/*", "dist/*", "build/*", ".git/*",
        "*.lock", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
        "*.png", "*.jpg", "*.jpeg", "*.gif", "*.ico", "*.webp", "*.svg",
        "*.woff", "*.woff2", "*.ttf", "*.eot", "*.pdf", "*.zip", "*.gz",
        "*.mp4", "*.mp3", "*.wav", "*.wasm", "*.bin",
    ])


class FidelityConfig(_StrictModel):
    """Per-repo PR-fidelity policy; disabled by default."""

    enabled: bool = False
    file_followups: bool = False
    max_request_chars: int = Field(default=20_000, ge=256, le=200_000)
    route: ModelRoute | None = None

    @field_validator("route")
    @classmethod
    def _route_is_chat(cls, v: ModelRoute | None) -> ModelRoute | None:
        if v is not None and v.protocol != "chat":
            raise ValueError(f"fidelity.route must use protocol='chat', got {v.protocol!r}")
        return v


class ExhaustiveConfig(_StrictModel):
    """Per-repo exhaustive-loop policy, requested by the repository owner.

    Defaults are the Product ruling of 2026-11-10: 12 rounds, 64 model calls
    and 100k reserved output tokens per round, a Critical fix floor. The CLI
    may override any value for one invocation; the config is the durable
    per-repo record. No automatic trigger reads this section.
    """

    round_cap: int = Field(default=12, ge=1, le=100)
    max_model_calls: int = Field(default=64, ge=1, le=10_000)
    max_output_tokens: int = Field(default=100_000, ge=1, le=100_000_000)
    severity_floor: typing.Literal["Critical", "Major"] = "Critical"
    audit_issue: int | None = Field(default=None, ge=1)
    test_command: str | None = None
    test_image: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")

    @field_validator("test_command")
    @classmethod
    def _test_command_valid(cls, v: str | None) -> str | None:
        if v is not None:
            argv = shlex.split(v)
            if not argv:
                raise ValueError("exhaustive.test_command must not be empty")
            if sum(tok.count("{junit}") for tok in argv) != 1:
                raise ValueError("exhaustive.test_command must contain {junit} exactly once")
        return v


def _fidelity_route(raw: object) -> object:
    if isinstance(raw, FidelityConfig):
        return raw.route
    return raw.get("route") if isinstance(raw, dict) else None


def _route_key_envs(routes: tuple[object, ...]) -> set[str]:
    keys: set[str] = set()
    for route in routes:
        if isinstance(route, ModelRoute):
            route = route.model_dump()
        if isinstance(route, dict):
            key = route.get("key_env")
            if isinstance(key, str) and key:
                keys.add(key)
    return keys


class RepoConfig(_StrictModel):
    """The full per-repo config. Validated fail-loud at startup."""

    repo: str = Field(pattern=r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")  # F12-D007: forge-safe owner/name (no URL delimiters)
    forges: dict[str, ForgeBinding]
    model: ModelRoute
    fallback_model: ModelRoute | None = None
    # Cascade recon (screen-then-deep): when set, a cheap first pass flags
    # suspect chunks and only flagged chunks reach `model`. Unset = the
    # single-model path, byte-for-byte.
    screen_model: ModelRoute | None = None
    review: dict[str, str] = Field(default_factory=dict)  # rule-id -> prose law
    # Renderer/engine are vocab-hardcoded until they are vocab-driven; a
    # custom vocab that renders wrong is worse than refusing it.
    severity_vocab: list[str] = Field(default_factory=lambda: list(_SEVERITY_ORDER))
    tone: str = Field(default="balanced", pattern=_TONE_PATTERN)
    tone_fork_override: str = Field(default="balanced", pattern=_FORK_TONE_PATTERN)
    path_filters: dict[str, list[str]] = Field(default_factory=dict)  # minimatch-lite
    fix: FixLaneConfig = Field(default_factory=FixLaneConfig)
    post_merge: PostMergeConfig = Field(default_factory=PostMergeConfig)
    ci_watch: CIWatchConfig = Field(default_factory=CIWatchConfig)
    retro_audit: RetroAuditConfig = Field(default_factory=RetroAuditConfig)
    omnisweep: OmniSweepConfig = Field(default_factory=OmniSweepConfig)
    exhaustive: ExhaustiveConfig = Field(default_factory=ExhaustiveConfig)
    fidelity: FidelityConfig = Field(default_factory=FidelityConfig)
    # v3 gate policy (fleet t_6a5c0ffe schema @ 19d74a6; installed by PR #79):
    # load-only — the fleet shadow census owns policy semantics; the loader
    # just refuses what it cannot ratify (unknown keys, wrong version, bad
    # shape). Optional: absence loads exactly as before (the census, not the
    # loader, decides whether a repo must carry a gate).
    gate: GatePolicy | None = None
    known_env_failures: list[str] = Field(default_factory=list)  # test ids to ignore
    test_cmd: str | None = None  # per-repo test command; the pytest default
    # misfires on non-Python repos (DialectOS 09-03: Critical "no tests ran"
    # against a pnpm/vitest monorepo whose CI was green on the same tree)
    test_timeout: int = Field(default=240, ge=30, le=1800)  # monorepo
    # install+test chains need more than the 240s single-suite default
    concurrency: int = Field(default=1, ge=1, le=8)  # parallel recon model
    # calls; 1 = exactly the serial behavior. Capped at the model proxy's
    # MAX_CONNECTIONS admissions semaphore (model_proxy.py) — a higher value
    # would be refused mid-round at the socket, so it fails loud at load.
    # the measurement harness executes a case's shipped tests only when every
    # file lies under this root; None = never (the lane reports skipped)
    trusted_test_root: str | None = None
    # execute shipped tests even where no OS sandbox (seatbelt/bubblewrap) is
    # available; recorded on every result as `sandbox: none`. Default False:
    # the lane is skipped instead (unknown, never a pass).
    allow_unsandboxed_tests: bool = False
    verify_tests: bool = True  # run the diff's own tests sandboxed; a failing
    # diff is a deterministic Critical (prompt-only tracing missed planted bugs)
    signature_vote_n: int = Field(default=3, ge=1, le=9)
    # Posted-findings signature-vote (best-of-N modal; reliability queue item
    # 1, kills the measured anchor-flip class): analyze() takes N independent
    # samples and posts the MODAL verdict signature (rule+severity+path+line),
    # deterministic tie-break = lexicographically smallest signature. N=1
    # disables voting (byte-for-byte single-shot). Odd N avoids ties; each
    # sample is a real model call (N x cost per reviewed PR).
    shadow: bool = False  # True = log findings, post nothing
    gatekeeper: bool = True  # nit-filter second pass (fail-open)
    issues_enabled: bool = False  # issues-lane triage (comment-only)
    static_checks: bool = False  # opt-in deterministic MP1-MP9 static checks
    # project law: exceptions a broad handler must re-raise (MP1, Major); empty for a
    # universal reviewer — validated by config_law.GuardLaw (no broad names)
    static_guard_exceptions: GuardLaw = ()
    # classes that catch a guard by ancestry (both guards derive from RuntimeError
    # here); a handler naming one is judged like a handler naming the guards
    static_guard_bases: GuardLaw = ()
    static_only: bool = False  # deterministic-only mode: zero LLM calls
    comorbidity_sweep: bool = False  # opt-in recursive comorbidity twin-hunting sweep
    bot_login: str = Field(default="fl4write[bot]", min_length=1)  # the account comments post AS; the
    # hijack-defense author check must match this or we reject our own
    # persistent comment and double-post (inaugural finding)

    @field_validator("repo")
    @classmethod
    def _repo_no_dot_segments(cls, v: str) -> str:
        if not _valid_repo_segments(v, parts_expected=2):
            raise ValueError(f"repo must be owner/name without dot segments, got {v!r}")
        return v

    @field_validator("bot_login")
    @classmethod
    def _bot_login_nonblank(cls, v: str) -> str:
        if not v.strip() or any(ord(c) < 0x20 for c in v):
            raise ValueError(f"bot_login must be a non-blank login name, got {v!r}")
        return v

    @field_validator("forges")
    @classmethod
    def _exactly_one_primary(cls, v: dict[str, ForgeBinding]) -> dict[str, ForgeBinding]:
        primaries = [k for k, b in v.items() if b.role == "primary"]
        if len(primaries) != 1:
            raise ValueError(f"exactly one forge must be 'primary', got {primaries}")
        return v

    @model_validator(mode="before")
    @classmethod
    def _no_env_namespace_collisions(cls, raw) -> object:
        # F12-D005 (CRITICAL): a forge binding's token_env must never equal a
        # model route's key_env — the app-installation token was mirrored into
        # the binding's env name, and a collision sent the FORGE credential as
        # the model endpoint's Bearer token
        from .forge_urls import is_github_base as _is_github_base

        _reject_bool_ints(raw)
        if not isinstance(raw, dict):
            return raw
        _fid_route = _fidelity_route(raw.get("fidelity"))
        _key_envs = _route_key_envs((raw.get("model"), raw.get("fallback_model"),
                                    raw.get("screen_model"), _fid_route))
        # F14-D001 (CRITICAL, reopened F12-D005/F13-D001): the GitHub App
        # auth implicitly exports the forge credential as GH_TOKEN and
        # CODESITTER_GITHUB_TOKEN — a model key_env using either name would
        # receive the App token as the model endpoint's Bearer
        for _reserved in _RESERVED_MODEL_KEY_ENVS:
            if _reserved in _key_envs:
                raise ValueError(
                    f"model key_env {_reserved!r} is reserved and cannot be sent to a model endpoint")
        _forges = raw.get("forges")
        if isinstance(_forges, dict):
            _seen_envs: dict[str, str] = {}
            for _name, _b in _forges.items():
                if isinstance(_b, ForgeBinding):
                    _b = _b.model_dump()
                if isinstance(_b, dict):
                    _te = _b.get("token_env")
                    _ab = _b.get("api_base")
                    if not isinstance(_te, str):
                        continue  # normal field validation reports malformed values
                    if (isinstance(_ab, str) and not _is_github_base(_ab)
                            and _te in ("GH_TOKEN", "CODESITTER_GITHUB_TOKEN")):
                        raise ValueError(
                            f"non-GitHub forge {_name!r} token_env {_te!r} is reserved for GitHub App auth")
                    if isinstance(_te, str) and _te in _key_envs:
                        raise ValueError(
                            f"forge {_name!r} token_env {_te!r} collides with a model "
                            "key_env — credentials would cross authentication "
                            "namespaces")
                    # F13-D001 (CRITICAL, reopened F12-D005): two forges on
                    # DIFFERENT hosts sharing one token_env made the CLI mirror
                    # the GitHub App token into the Forgejo binding's env name
                    # — the GH credential would ride as Forgejo's Authorization
                    if _te in _seen_envs:
                        raise ValueError(
                            f"forge {_name!r} token_env {_te!r} duplicates forge "
                            f"{_seen_envs[_te]!r} — one env name must not carry "
                            "credentials across differently routed hosts")
                    _seen_envs[_te] = _name
        return raw

    @field_validator("review")
    @classmethod
    def _rules_exist(cls, v: dict[str, str]) -> dict[str, str]:
        for rule_id in v:
            if not rule_id or rule_id.strip() != rule_id:
                raise ValueError(f"invalid rule id: {rule_id!r}")
            if len(rule_id) > 80 or any(ord(c) < 0x20 or c.isspace() or c == "\x00" for c in rule_id):
                raise ValueError(f"review rule id {rule_id!r} contains unsafe characters")
        return v

    @field_validator("path_filters")
    @classmethod
    def _path_filter_keys_valid(cls, v: dict[str, list[str]]) -> dict[str, list[str]]:
        bad = sorted(set(v) - _VALID_PATH_FILTER_KEYS)
        if bad:
            raise ValueError(f"unknown path_filters key(s): {bad}; expected {sorted(_VALID_PATH_FILTER_KEYS)}")
        return v

    @field_validator("known_env_failures")
    @classmethod
    def _known_env_failures_clean(cls, v: list[str]) -> list[str]:
        for item in v:
            if not item.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in item):
                raise ValueError(f"known_env_failures entry must be non-blank without control chars: {item!r}")
        return v

    @field_validator("signature_vote_n")
    @classmethod
    def _vote_n_odd(cls, v: int) -> int:
        if v % 2 == 0:
            raise ValueError(f"signature_vote_n must be odd to avoid ties, got {v}")
        return v

    @field_validator("severity_vocab")
    @classmethod
    def _vocab_supported(cls, v: list[str]) -> list[str]:
        if v != _SEVERITY_ORDER:
            raise ValueError(f"severity_vocab must be {_SEVERITY_ORDER} (renderer is vocab-hardcoded)")
        return v

    @field_validator("model")
    @classmethod
    def _primary_is_chat(cls, v: ModelRoute) -> ModelRoute:
        if v.protocol != "chat":
            raise ValueError(
                f"model route must use protocol='chat', got {v.protocol!r} "
                "(protocol='systemone' is only valid for screen_model)"
            )
        return v

    @field_validator("fallback_model")
    @classmethod
    def _fallback_differs(cls, v: ModelRoute | None, info) -> ModelRoute | None:
        if v is not None and v.protocol != "chat":
            raise ValueError(
                f"fallback_model route must use protocol='chat', got {v.protocol!r} "
                "(protocol='systemone' is only valid for screen_model)"
            )
        primary = info.data.get("model")
        if v is not None and primary is not None and (v.endpoint, v.model) == (primary.endpoint, primary.model):
            log.warning(
                "fallback_model is identical to model (%s @ %s) — the fallback "
                "lane provides no resilience against that provider's outage",
                v.model, v.endpoint,
            )
        return v

    @field_validator("screen_model")
    @classmethod
    def _screen_differs(cls, v: ModelRoute | None, info) -> ModelRoute | None:
        primary = info.data.get("model")
        if v is not None and primary is not None and (v.endpoint, v.model) == (primary.endpoint, primary.model):
            log.warning(
                "screen_model is identical to model (%s @ %s) — the cascade "
                "screens with the primary model and saves no calls",
                v.model, v.endpoint,
            )
        return v


class _UniqueKeyLoader(yaml.SafeLoader):
    """PyYAML silently keeps the LAST duplicate mapping key; a merge-conflicted
    or regenerated config must abort instead (corruption class, LEARNINGS #16).
    YAML aliases are also refused to prevent billion-laughs OOM expansion."""

    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            raise ValueError("YAML aliases are forbidden in config")
        return super().compose_node(parent, index)


def _no_dupes(loader, node, deep: bool = False) -> dict[str, object]:
    mapping = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=True)
        try:
            present = key in mapping
        except TypeError as exc:
            raise ValueError(f"unhashable YAML key: {key!r}") from exc
        if present:
            raise ValueError(f"duplicate YAML key: {key!r}")
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _no_dupes
)


def check_model_keys(config: RepoConfig) -> None:
    """Warn (not abort) when a route's key_env is unset in this environment —
    the failure would otherwise surface as an opaque per-cycle 401."""
    import os

    for name, route in (("model", config.model), ("fallback_model", config.fallback_model),
                        ("screen_model", config.screen_model), ("fidelity.route", config.fidelity.route)):
        if route is not None and route.key_env and not os.environ.get(route.key_env):
            log.warning("%s.key_env %s is not set in the environment (expect 401s)", name, route.key_env)


def _iter_model_fields(obj) -> Iterator[tuple[str, object]]:
    """Yield (attribute-name, value) for bool-annotated fields of a pydantic
    model, descending into nested models."""
    import types as _types

    for name, field in obj.model_fields.items():
        ann = field.annotation
        # unwrap Optional[bool]
        origin = typing.get_origin(ann)
        if origin is typing.Union or origin is _types.UnionType:
            args = [a for a in typing.get_args(ann) if a is not type(None)]
            ann = args[0] if len(args) == 1 and args[0] is bool else ann
        if ann is bool:
            yield name, getattr(obj, name)
    for name, _field in obj.model_fields.items():
        val = getattr(obj, name)
        if hasattr(val, "model_fields"):  # nested model
            yield from _iter_model_fields(val)


def _assert_strict_bools(raw: dict, model_cls) -> None:
    """MECE round-7 (sol F7-D009): pydantic COERCES string booleans ('off' ->
    False) before validation ever sees them — 'strict' models only forbid
    extra keys. Pre-check the RAW mapping so a templating/quoting mistake
    refuses at load instead of silently enabling posting or fixes."""
    if not isinstance(raw, dict):
        raise ValueError(f"config must be a YAML mapping, got {type(raw).__name__}")
    for name, field in model_cls.model_fields.items():
        ann = field.annotation
        origin = typing.get_origin(ann)
        if origin is typing.Union or origin is _types.UnionType:
            args = [a for a in typing.get_args(ann) if a is not type(None)]
            ann = args[0] if len(args) == 1 else ann
        if ann is bool and name in raw:
            v = raw[name]
            if v is not None and not isinstance(v, bool):
                raise ValueError(
                    f"boolean field {name!r} must be a real true/false, got "
                    f"{v!r} ({type(v).__name__}) — quote or type error")
        if hasattr(ann, "model_fields") and isinstance(raw.get(name), dict):
            # nested model configs (fix/omnisweep/...) carry bools too
            _assert_strict_bools(raw[name], ann)


def _warn_missing_forge_credentials(config) -> None:
    """MECE round-7 (sol F7-D010): every NON-GitHub forge binding needs its
    own credential env (the CLI mirrors the GH token only to GitHub hosts) —
    warn at load so an authless Forgejo binding never silently 401s forever."""
    import os

    from .forge_urls import is_github_base as _is_github_base

    for bname, binding in config.forges.items():
        if not _is_github_base(binding.api_base) and binding.token_env \
                and not os.environ.get(binding.token_env):
            log.warning("forge binding %s (%s): token_env %s is not set in the "
                        "environment (expect 401s)", bname, binding.api_base,
                        binding.token_env)


_ENV_REFERENCE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _expand_env(value, source: str, *, allow_expand: bool = True):
    """Minimal ${VAR} expansion over the raw config tree (Lever 3b, 2026-09-27):
    a tracked config can carry a placeholder for host-specific values — the
    LAN model endpoint — and take the real value from the launcher environment,
    the same pattern as FL4WRITE_TRUSTED_MODEL_ENDPOINTS. Only the explicit
    ${VAR} form expands (never a bare $VAR); an unset variable aborts the load
    naming the variable and the config. When allow_expand=False (configs read
    from an untrusted reviewed tree), ANY ${VAR} reference raises
    UntrustedConfigError so a repo cannot exfiltrate host environment secrets."""
    import os

    if isinstance(value, dict):
        return {key: _expand_env(item, source, allow_expand=allow_expand) for key, item in value.items()}
    if isinstance(value, list):
        return [_expand_env(item, source, allow_expand=allow_expand) for item in value]
    if not isinstance(value, str) or "${" not in value:
        return value

    def substitute(match):
        name = match.group(1)
        if not allow_expand:
            raise UntrustedConfigError(
                f"untrusted config references host environment variable {name!r} ({source})"
            )
        if name not in os.environ:
            raise ValueError(
                f"config references unset environment variable {name!r} ({source}) — "
                "set it or inline the value"
            )
        return os.environ[name]

    return _ENV_REFERENCE.sub(substitute, value)


def load_config(path: str | Path, *, expand_env: bool = True) -> RepoConfig:
    """Fail-loud loader: config errors abort the cycle, never silently skip."""
    raw = yaml.load(Path(path).read_text(encoding="utf-8"), Loader=_UniqueKeyLoader)  # noqa: S506 — subclasses yaml.SafeLoader
    if not isinstance(raw, dict):
        raise ValueError(f"config {path!s} must be a YAML mapping, got {type(raw).__name__}")
    raw = _expand_env(raw, source=str(path), allow_expand=expand_env)
    _assert_strict_bools(raw, RepoConfig)  # F7-D009: pre-validation
    config = RepoConfig.model_validate(raw)
    for rid in config.review:
        # MECE round-7 (luna F7-001): rule ids ride into comment backticks
        # and parsed identities — newline/control riddled keys must refuse at
        # load, never inject at render
        if len(rid) > 80 or any(ch in rid for ch in ("\n", "\r", "`", "\x00")):
            raise ValueError(f"review rule id {rid!r} contains unsafe characters")
    _warn_missing_forge_credentials(config)  # F7-D010
    from .capabilities import default_review_rules
    merged = {**default_review_rules(), **config.review}
    config = config.model_copy(update={"review": merged})
    check_model_keys(config)
    return config
