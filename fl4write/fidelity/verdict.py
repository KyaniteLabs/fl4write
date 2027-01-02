"""One weighted score, a missed list, and the evidence behind each verdict.

Verdicts are informational only: nothing here blocks, files, or feeds the
gate, the fix lane or merge policy (QUALITY-LOOP §3.3–§3.5).
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import PurePosixPath
from typing import Any, Callable

from .. import telemetry
from .diff import SeenDiff
from .request import INFERRED, LINKED, MUST, NEGATIVE, POSITIVE, SHOULD, Request, Requirement
from .request import anchor_pattern, keyword_pattern, mark_claimed

SCHEMA = "fl4write.fidelity-verdict/v1"
SCORED, UNSCORED, EXCLUDED = "scored", "unscored", "excluded"
MET, PARTIAL, DROPPED, UNVERIFIABLE = "met", "partial", "dropped", "unverifiable"
CLAIMED, ALL = "claimed", "all"
WEIGHT = {MUST: 2, SHOULD: 1}
VALUE = {MET: 1.0, PARTIAL: 0.5, DROPPED: 0.0}
# Uncalibrated priors by footing: a quoted checklist beats prose beats inference.
CONFIDENCE_BASE = {(LINKED, True): 0.9, (LINKED, False): 0.6, (INFERRED, False): 0.4}

LIMITS = (
    "Lexical evidence only: a term match in added lines shows the requirement's words appeared, "
    "not that the behaviour works.",
    "Prose and inferred requirements are extracted by sentence heuristics, never by a model here; "
    "the extraction method is reported per verdict.",
    "Confidence is an uncalibrated prior from source and coverage, not a measured probability.",
    "Scope creep is a list, never a penalty; it does not change the score.",
    "Never blocks, never files issues, never feeds the gate, the fix lane or merge policy.",
)

_LOCKFILE_RE = re.compile(r"(^|/)(?:[\w.-]+\.lock|go\.sum)$")
_GENERATED_RE = re.compile(r"(^|/)(?:dist|build|vendor|node_modules|\.venv|generated)/|\.(?:min\.js|pb\.go|pyc)$|_pb2\.py$")
_CI_RE = re.compile(r"(^|/)\.github/workflows/|(^|/)\.forgejo/workflows/|(^|/)\.circleci/|(^|/)\.gitlab-ci\.yml$|"
                    r"(^|/)(?:Jenkinsfile|\.gitlab-ci\.yml)$")
_TEST_RE = re.compile(r"(^|/)(?:tests?|spec|__tests__|testdata)/|(^|/)test_[^/]*\.py$|_test\.(?:py|go|rb|js|ts)$|"
                      r"\.(?:test|spec)\.(?:js|ts|tsx|jsx)$|(^|/)(?:conftest|tests?)\.py$")
_REMOVAL_RE = re.compile(r"\b(?:remove|removes|removed|removing|delete|deletes|deleted|deleting|"
                         r"drop|drops|dropping|strip|strips|stripped|retire|retires|retired|"
                         r"eliminate|eliminates)\b", re.I)
_COMPANION_RE = re.compile(r"(?:^|/)(?:\.gitignore|\.dockerignore|Dockerfile|renovate\.json|"
                           r"\.renovaterc(?:\.json)?|llms\.txt)$|\.(?:md|rst)$", re.I)
_BOT_AUTHOR_RE = re.compile(r"\[bot\]\Z|\A(?:dependabot|renovate|greenkeeper|depfu)\b", re.IGNORECASE)
_CONFIG_ONLY_RE = re.compile(r"\.(?:ya?ml|toml|ini|cfg|conf)\Z")

Emit = Callable[..., None]


def is_mechanical(path: str) -> bool:
    """Lockfiles, generated or vendored files and CI configuration never count as creep."""
    return bool(_LOCKFILE_RE.search(path) or _GENERATED_RE.search(path) or _CI_RE.search(path))


def exclusion(author: str, fork: bool, paths: tuple[str, ...]) -> str | None:
    """Why fidelity does not run on this PR at all (QUALITY-LOOP §3.5), or None."""
    if fork:
        return "fork"
    if author and _BOT_AUTHOR_RE.search(author.strip()):
        return "dependency-bot"
    if paths and all(_CONFIG_ONLY_RE.search(p) or _CI_RE.search(p) for p in paths):
        return "config-only"
    return None


def _droppable(req: Requirement, seen: SeenDiff) -> bool:
    """An absence claim needs the whole diff, or every path the requirement names inside the seen slice."""
    return not seen.truncated or (bool(req.paths) and all(p in seen.fully_seen_paths for p in req.paths))


def _judge_negative(found: list[str], anchors: int, keywords: int, a_hit: int, k_hit: int,
                    seen: SeenDiff) -> tuple[str, list[str], str]:
    forbidden = (anchors > 0 and a_hit == anchors and (keywords == 0 or k_hit * 2 >= keywords)) or (
        anchors == 0 and keywords > 0 and k_hit == keywords)
    if forbidden:
        return DROPPED, found, "the forbidden change is present in the seen diff"
    if seen.truncated:
        return UNVERIFIABLE, [], "absence cannot be claimed over a truncated diff"
    return MET, [], f"absence over the full seen diff ({len(seen.files)} paths)"


def _judge_positive(req: Requirement, seen: SeenDiff, named: list[Any], found: list[str],
                    anchors: int, keywords: int, a_hit: int, k_hit: int) -> tuple[str, list[str], str]:
    all_found = list(dict.fromkeys(found + [f"{file.path}@hunk-1" for file in named if file.hunks]))
    tally = f"{a_hit}/{anchors} anchors and {k_hit}/{keywords} keywords in added lines"
    all_named = bool(named) and all(any(_path_matches(p, f.path) for f in named) for p in req.paths)
    strong = (anchors > 0 and a_hit == anchors and (keywords == 0 or k_hit * 2 >= keywords)) or (
        anchors == 0 and ((k_hit == keywords and (keywords > 0 or bool(named)))
                          or (all_named and (keywords == 0 or k_hit * 2 >= keywords))))
    if strong:
        return MET, all_found, tally
    if (all_found and ((a_hit + k_hit) * 2 >= anchors + keywords or a_hit > 0)) or (anchors == 0 and named):
        return PARTIAL, all_found, tally
    if _droppable(req, seen):
        return DROPPED, [], "no added line carries any of its terms"
    return UNVERIFIABLE, [], "diff truncated and the requirement cannot be placed in the seen slice"


def _judge(req: Requirement, seen: SeenDiff) -> tuple[str, list[str], str]:
    if not seen.files:
        return UNVERIFIABLE, [], "no diff to score against: an absence cannot be claimed over nothing"
    named = [file for file in seen.files if any(_path_matches(p, file.path) for p in req.paths)]
    if req.terms == 0 and not (req.kind == POSITIVE and named):
        return UNVERIFIABLE, [], "no distinctive term to look for"
    removed = req.kind == POSITIVE and bool(_REMOVAL_RE.search(req.quote))
    anchor_hits = [seen.find(anchor_pattern(t), include_removed=removed) for t in req.anchors]
    keyword_hits = [seen.find(keyword_pattern(t), include_removed=removed) for t in req.keywords]
    found = list(dict.fromkeys(loc for hits in (*anchor_hits, *keyword_hits) for loc in hits))
    a_hit = sum(1 for hits in anchor_hits if hits)
    k_hit = sum(1 for hits in keyword_hits if hits)
    if req.kind == NEGATIVE:
        return _judge_negative(found, len(req.anchors), len(req.keywords), a_hit, k_hit, seen)
    return _judge_positive(req, seen, named, found, len(req.anchors), len(req.keywords), a_hit, k_hit)


def _path_matches(named: str, actual: str) -> bool:
    return actual == named or actual.endswith("/" + named)


def _stem(path: str) -> str:
    stem = PurePosixPath(path).stem
    stem = re.sub(r"^test_", "", stem)
    return re.sub(r"(?:_test|\.test|\.spec)$", "", stem)


def _scope_creep(seen: SeenDiff, judged: list[tuple[Requirement, dict]], cited: set[str]) -> list[str]:
    positive = [(req, row) for req, row in judged if req.kind == POSITIVE]
    test_terms = [term for req, row in positive if row["verdict"] in (MET, PARTIAL)
                  for term in (*req.anchors, *req.keywords)]
    companion_terms = [term for req, _ in positive for term in (*req.anchors, *req.keywords)]
    stems = {_stem(path) for path in cited if not _TEST_RE.search(path)}

    def matches(terms: list[str], text: str) -> bool:
        return any(anchor_pattern(t).search(text) or keyword_pattern(t).search(text) for t in terms)

    creep: list[str] = []
    for file in seen.files:
        if file.path in cited or is_mechanical(file.path) or file.formatting_only:
            continue
        if _TEST_RE.search(file.path) and (_stem(file.path) in stems or matches(test_terms, file.added_text)):
            continue
        if _COMPANION_RE.search(file.path) and matches(companion_terms, file.added_text):
            continue
        creep.append(file.path)
    return creep


def _signature(result: dict[str, Any]) -> str:
    payload = {k: result[k] for k in ("status", "source", "score", "coverage", "confidence", "missed",
                                      "not_claimed_here", "scope_creep")}
    payload["verdicts"] = [[r["id"], r["verdict"], r["evidence"]] for r in result["requirements"]]
    return "sha256:" + hashlib.sha256(json.dumps(payload, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def _slice(requirements: tuple[Requirement, ...], slice_mode: str) -> tuple[list[Requirement], bool]:
    """The requirements this PR is scored on, and whether that is the slice its body claims."""
    claimed = {req.id for req in requirements if req.claimed}
    on_claimed_slice = slice_mode == CLAIMED and bool(claimed)
    in_slice = [req for req in requirements if not on_claimed_slice or req.id in claimed]
    return in_slice, on_claimed_slice


def _judge_all(in_slice: list[Requirement], seen: SeenDiff) -> tuple[list[tuple[Requirement, dict]], list[dict],
                                                                     float, float, list[str], set[str]]:
    """Judge every requirement on the slice: (judged, rows, numerator, denominator, missed)."""
    judged: list[tuple[Requirement, dict]] = []
    rows: list[dict] = []
    numerator = denominator = 0.0
    missed: list[str] = []
    cited: set[str] = set()
    for req in in_slice:
        verdict, evidence, note = _judge(req, seen)
        row = {"id": req.id, "quote": req.quote, "weight": req.weight, "claimed": req.claimed, "kind": req.kind,
               "verdict": verdict, "evidence": evidence[:4], "note": note}
        if verdict in (MET, PARTIAL):
            cited.update(loc.split("@", 1)[0] for loc in evidence)
            if req.kind == POSITIVE:
                cited.update(f.path for f in seen.files if any(_path_matches(p, f.path) for p in req.paths))
        judged.append((req, row))
        rows.append(row)
        if verdict in VALUE:
            numerator += WEIGHT[req.weight] * VALUE[verdict]
            denominator += WEIGHT[req.weight]
            if verdict == DROPPED:
                missed.append(req.id)
    return judged, rows, numerator, denominator, missed, cited


def _coverage(judged: list[tuple[Requirement, dict]]) -> float | None:
    """Scored requirements ÷ requirements on the slice."""
    if not judged:
        return None
    return round(sum(1 for _, row in judged if row["verdict"] in VALUE) / len(judged), 2)


def _confidence(request: Request, coverage: float | None, truncated: bool) -> float:
    """The prior for this footing, lowered by coverage and by a truncated diff."""
    base = CONFIDENCE_BASE.get((request.source or INFERRED, request.checklist), CONFIDENCE_BASE[(INFERRED, False)])
    return round(base * (0.5 + 0.5 * (coverage or 0.0)) * (0.9 if truncated else 1.0), 2)


def score_pr(request: Request, seen: SeenDiff, pr_body: str = "", *, group: str | None = None,
             slice_mode: str = CLAIMED, emit: Emit | None = telemetry.emit) -> dict[str, Any]:
    """Score one (request, PR) pair on the slice the PR claims."""
    requirements = mark_claimed(request.requirements, pr_body)
    in_slice, on_claimed_slice = _slice(requirements, slice_mode)
    judged, rows, numerator, denominator, missed, cited = _judge_all(in_slice, seen)
    scored = denominator > 0
    reason = request.unscored_reason or (
        None if scored else ("diff_unavailable" if not seen.files else "no_scored_requirement"))
    coverage = _coverage(judged)
    on_slice = {r.id for r in in_slice}
    result: dict[str, Any] = {
        "schema": SCHEMA,
        "status": SCORED if scored else UNSCORED,
        "reason": reason,
        "source": request.source,
        "confidence": _confidence(request, coverage, seen.truncated) if scored else None,
        "score": round(100 * numerator / denominator) if scored else None,
        "coverage": coverage,
        "checklist": request.checklist,
        "extraction": request.extraction,
        "requirements": rows,
        "missed": missed,
        "not_claimed_here": [req.id for req in requirements if req.id not in on_slice],
        "scope_creep": _scope_creep(seen, judged, cited) if (scored and request.source == LINKED) else [],
        "diff": {"truncated": seen.truncated, "paths_seen": len(seen.files), "chars_seen": seen.chars_seen,
                 "chars_total": seen.chars_total},
        "request": {"truncated": request.truncated, "chars": len(request.text)},
        "group": {"id": group, "slice": CLAIMED if on_claimed_slice else ALL,
                  "requirements_total": len(requirements)} if group else None,
        "limits": list(LIMITS),
    }
    if request.extraction == "model":
        result["limits"][1] = ("Model-extracted requirements are checked for verbatim quotes, "
                               "but may omit or misinterpret requested work.")
    result["signature"] = _signature(result)
    if reason == "request_unavailable" and emit is not None:
        emit("fidelity_unscored", status=UNSCORED, reason=reason)
    return result
