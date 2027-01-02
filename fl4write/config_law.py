"""The MP1 guard law as a type: a tuple of specific exception class names a
broad handler must re-raise. Validation lives here so config.py stays under
the repository's 800-line ceiling and the rule is reusable."""
from __future__ import annotations

from typing import Annotated

from pydantic import AfterValidator, BeforeValidator

BROAD_EXC_NAMES = frozenset({"Exception", "BaseException", "BaseExceptionGroup", "ExceptionGroup"})


def _as_tuple(value: object) -> object:
    return tuple(value) if isinstance(value, (list, tuple)) else value


def _names_real_guards(value: tuple[str, ...]) -> tuple[str, ...]:
    """A guard law names specific exception classes. ``Exception`` or
    ``BaseException`` would exempt every broad handler from MP1 — a
    repository's config cannot switch the rule off (audit E)."""
    for name in value:
        if name.split(".")[-1] in BROAD_EXC_NAMES or not name.isidentifier() or len(value) > 8:
            raise ValueError(f"static_guard_exceptions must name specific exception classes (<= 8), got {value!r}")
    return tuple(value)


GuardLaw = Annotated[tuple[str, ...], BeforeValidator(_as_tuple), AfterValidator(_names_real_guards)]
