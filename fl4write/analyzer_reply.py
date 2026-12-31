"""Model-reply leaf: what an answered completion is allowed to look like.

Holds the payload asserts, the truncation classification and the reply
extractor — split from analyzer.py at the Layer 6 large-file ceiling, like
analyzer_json and analyzer_gates. No dependency on analyzer itself;
analyzer.py re-imports every name, so ``analyzer._extract_model_output``,
``analyzer._ModelBadPayload`` and ``analyzer._ModelTruncated`` keep resolving
for siblings and tests.
"""
from __future__ import annotations

from .config import ModelRoute

_MAX_MODEL_RESPONSE_BYTES = 4 * 1024 * 1024

_TRUNCATION_BUDGET_CAP = 1_048_576  # ModelRoute.max_tokens upper bound; a retry never exceeds it


class _ModelBadPayload(RuntimeError):
    """The model endpoint physically answered, but returned an unusable payload."""


class _ModelTruncated(_ModelBadPayload):
    """The endpoint answered HTTP 200 but the completion was cut off by the
    token budget (GH #53): a reasoning model spends the whole max_tokens on
    message.reasoning_content and finishes with empty final content. The route
    is alive, so this is never model-down: _call_model retries once with a
    raised budget, and analyze() surfaces a surviving truncation as
    ModelTruncated."""


def _raised_budget(budget: int) -> int:
    """The one retry budget: doubled, never past the config ceiling."""
    return min(max(budget * 2, budget + 1024), _TRUNCATION_BUDGET_CAP)


def _extract_model_output(route: ModelRoute, data: dict, max_tokens: int | None = None) -> tuple[str, dict]:
    if route.protocol == "systemone":
        from .systemone import decode_flag_response

        try:
            return decode_flag_response(data, route.screen_threshold)
        except ValueError as exc:
            raise _ModelBadPayload(f"route {route.model}: {exc} (payload-assert failed)") from exc
    choices = data.get("choices")
    choice = choices[0] if isinstance(choices, list) and choices and isinstance(choices[0], dict) else {}
    msg = choice.get("message")
    content = msg.get("content", "") if isinstance(msg, dict) else ""
    if content is None:
        # JSON null is a provider's spelling of "no final content" (common on
        # reasoning models) — classify it by finish_reason, not as a bad type.
        content = ""
    usage = data.get("usage")
    if not isinstance(usage, dict):
        usage = {}
    # The reasoning draft is never parsed as final content (F11-A2), but its
    # presence is what tells a budget truncation from a provider outage.
    reasoning = msg.get("reasoning_content") if isinstance(msg, dict) else None
    reasoning_chars = len(reasoning) if isinstance(reasoning, str) else 0
    budget = route.max_tokens if max_tokens is None else max_tokens
    if not isinstance(content, str):
        # F10-A01: truthy non-string content (numbers, dicts) crashed the
        # JSON scan with an uncaught TypeError and skipped the fallback
        raise _ModelBadPayload("model returned non-string content (payload-assert failed)")
    if choice.get("finish_reason") == "length":
        # GH #53: this check MUST precede the empty-content assert. A
        # reasoning-heavy truncated completion has empty content; the
        # empty-content error fired first and made this one unreachable, so
        # the lane booked a live HTTP 200 as model-down.
        raise _ModelTruncated(
            f"route {route.model}: completion truncated at max_tokens={budget} "
            f"(finish_reason=length; completion_tokens={usage.get('completion_tokens')!r}, "
            f"reasoning_content={reasoning_chars} chars) — raise max_tokens or split the diff")
    if not content:
        if reasoning_chars:
            # Answered with reasoning but no final content: still not a dead
            # model — the same retryable class.
            raise _ModelTruncated(
                f"route {route.model}: reasoning-only answer — empty final content with "
                f"reasoning_content={reasoning_chars} chars "
                f"(finish_reason={choice.get('finish_reason')!r})")
        # F9-001: outcome events must carry ok — the caller emits ok=False;
        # an inconclusive event used to default 'healthy' in calibration
        raise _ModelBadPayload("model returned empty content (payload-assert failed)")
    return content, usage
