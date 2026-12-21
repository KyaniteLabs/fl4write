"""Model-reply leaf: what an answered completion is allowed to look like.

Split out of analyzer.py when the truncation work (GH #53) pushed that file
past the 800-significant-line ceiling (Layer 6 structure ratchet). Holds the
payload asserts, the truncation classification and the reply extractor; no
dependency on analyzer itself. analyzer.py re-imports every name, so
`analyzer._extract_model_output`, `analyzer._ModelBadPayload`,
`analyzer._ModelTruncated`, `analyzer._TRUNCATION_BUDGET_CAP` and
`analyzer._MAX_MODEL_RESPONSE_BYTES` keep resolving for callers and tests.
"""
from __future__ import annotations

from .config import ModelRoute

_MAX_MODEL_RESPONSE_BYTES = 4 * 1024 * 1024


class _ModelBadPayload(RuntimeError):
    """The model endpoint physically answered, but returned an unusable payload."""


_TRUNCATION_BUDGET_CAP = 1_048_576  # config.max_tokens upper bound; a retry never exceeds it


class _ModelTruncated(_ModelBadPayload):
    """The endpoint answered HTTP 200 but the completion was cut off by the
    token budget (audit ledger row 50): reasoning models spend the whole
    max_tokens on message.reasoning_content and finish with empty FINAL
    content + finish_reason=length. Truncation is an ANSWERED completion, not
    a dead model: _call_model retries it once with a raised budget, and
    analyze() surfaces a surviving truncation as ModelTruncated instead of
    classifying the route as unavailable ("model down")."""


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
        # JSON null is the provider's spelling of "no final content" (common on
        # reasoning models) — treat it as empty, not as a non-string payload.
        content = ""
    # Row 50: reasoning models report their internal draft in
    # message.reasoning_content. A completion can spend the entire budget
    # there and still finish with empty FINAL content. The reasoning text is
    # never parsed as final content (F11-A2), but its presence is what
    # distinguishes a budget truncation from a provider outage.
    _reasoning = msg.get("reasoning_content") if isinstance(msg, dict) else None
    _reasoning_chars = len(_reasoning) if isinstance(_reasoning, str) else 0
    _budget = route.max_tokens if max_tokens is None else max_tokens
    usage = data.get("usage")
    if not isinstance(usage, dict):
        usage = {}
    if not isinstance(content, str):
        # F10-A01: truthy non-string content (numbers, dicts) crashed the
        # JSON scan with an uncaught TypeError and skipped the fallback
        raise _ModelBadPayload("model returned non-string content (payload-assert failed)")
    if choice.get("finish_reason") == "length":
        # Row 50: this check MUST precede the empty-content assert. A
        # reasoning-heavy truncated completion has empty content; the old
        # empty-content error fired first and made this truncation error
        # unreachable, so the lane classified a live 200 as model-down.
        raise _ModelTruncated(
            f"route {route.model}: completion truncated at max_tokens={_budget} "
            f"(finish_reason=length; completion_tokens={usage.get('completion_tokens')!r}, "
            f"reasoning_content={_reasoning_chars} chars) — raise max_tokens or split the diff"
        )
    if not content:
        if _reasoning_chars:
            # Row 50: the route answered with reasoning but no final content.
            # Still not a dead model — surface it as the same retryable class.
            raise _ModelTruncated(
                f"route {route.model}: reasoning-only answer — empty final content with "
                f"reasoning_content={_reasoning_chars} chars "
                f"(finish_reason={choice.get('finish_reason')!r})"
            )
        # F9-001: outcome events must carry ok — the caller emits ok=False;
        # an inconclusive event used to default 'healthy' in calibration
        raise _ModelBadPayload("model returned empty content (payload-assert failed)")
    return content, usage
