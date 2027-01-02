"""Normalized entities — the engine speaks only these; forges are adapters."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, Field, field_validator


class PullRequest(BaseModel):
    forge: str
    number: int
    repo: str  # owner/name as the forge sees it
    title: str = ""
    body: str = ""
    head_sha: str
    is_fork: bool = False
    author: str = ""
    is_bot_author: bool = False
    state: str = "open"
    merged_at: str = ""  # ISO timestamp; "" = not merged (post-merge sweep key)
    head_ref: str = ""
    base_ref: str = ""

    @field_validator("number", mode="before")
    @classmethod
    def _reject_bool_number(cls, v):
        if isinstance(v, bool):
            raise ValueError("PR number must be an integer, not bool")
        return v


# A credential the analyzer proved in the anchored source. Owner decision
# (2026-11-10): such a finding is always Critical, so the model nit-filter
# (gatekeeper) may neither drop nor demote it. Only the analyzer sets this
# category, and it strips it from any finding the source does not prove.
VERIFIED_SECRET_CATEGORY = "secret (verified in source)"


class Finding(BaseModel):
    """A review finding. Severity/tone are renderer concerns; this is data."""

    rule_id: str  # must exist in config.review (grounding) or "general"
    severity: str  # must exist in config.severity_vocab (grounding)
    path: str
    line: int
    category: str = "General"
    message: str
    proposal: str = ""  # suggested fix, tone-invariant
    # Honest-uncertainty surface (reliability queue 2026-09-17): the model's
    # own probability [0,1] that this finding is a real defect. OPTIONAL —
    # absent means "the model did not claim calibrated confidence", never 0.5
    # or any invented default. Invalid values are stripped upstream (never
    # coerced), so an out-of-range or non-numeric claim degrades to "absent".
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)

    @field_validator("line", mode="before")
    @classmethod
    def _reject_bool_line(cls, v):
        if isinstance(v, bool):
            raise ValueError("finding line must be an integer, not bool")
        return v

    @field_validator("confidence", mode="before")
    @classmethod
    def _reject_bool_confidence(cls, v):
        if isinstance(v, bool):
            raise ValueError("finding confidence must be a number in [0, 1], not bool")
        return v


class ReviewDoc(BaseModel):
    pr: PullRequest
    findings: list[Finding] = Field(default_factory=list)
    digest: dict[str, int] = Field(default_factory=dict)  # severity -> count



@dataclass
class CycleReport:
    repo: str
    scanned: int = 0
    reviewed: int = 0
    mirror_degraded: int = 0
    skipped_dependency: int = 0
    already_done: int = 0
    mirror_dedup: int = 0
    fix_escalations: int = 0
    model_unavailable: int = 0
    model_truncated: int = 0  # GH #53: answered but cut off at the token budget — NOT model-down
    model_parked: int = 0  # t_0a2166a1: reviews parked by a dead model plane
    _plane_down: bool = False  # t_0a2166a1: cycle latch set on first ModelPlaneDown
    shadow_only: bool = False
    gatekeeper_dropped: int = 0
    fix_prs_opened: int = 0
    fix_prs_merged: int = 0
    issues_triaged: int = 0
    acceptance: dict[str, Any] = field(default_factory=dict)
    skipped_diff_unavailable: int = 0
    postmerge_reviewed: int = 0
    retro_reviewed: int = 0
    retro_zombies: int = 0
    ci_red_heads: int = 0
    ci_fix_prs_opened: int = 0
    ci_escalations: int = 0
    omni_scanned: int = 0
    omni_findings: int = 0
    findings_total: int = 0
    gatekeeper_failed: int = 0
    # verify_diff_tests returned UNVERIFIED: "policy" = the repo's test setup
    # cannot be isolated (expected); "infra" = the deterministic layer did not
    # run for an operational reason (alerted — it used to fail silently)
    verify_unverified_policy: int = 0
    verify_unverified_infra: int = 0
    fix_attempts: int = 0
    fix_failures: int = 0
    _fix_failure_notes: list = field(default_factory=list)
    _merged_listing_incomplete: bool = False
    listing_failures: int = 0  # t_0a2166a1: primary-forge listing calls that failed
    alerts: list[str] = field(default_factory=list)

    def note_listing_failure(self) -> None:
        """Count one failed primary-forge listing call (t_0a2166a1). Call
        sites keep their specific ALERT lines; this maintains only the
        counter the cycle line and the CLI exit code read — a cycle that
        could not list what it was asked to review must never aggregate as
        "ok" (live 2026-11-20 17:00/18:00: 56 x HTTP 403 listing failures,
        cycle summary "16 ok / 0 errors")."""
        self.listing_failures += 1
