"""Strict Pydantic base model shared by config schema leaves."""

from __future__ import annotations

from typing import get_args, get_origin

from pydantic import BaseModel, ConfigDict, model_validator


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    @model_validator(mode="before")
    @classmethod
    def _strict_bools_and_numbers(cls, raw) -> object:
        """F14-D004 (reopened F7-D009/F13-D006): strictness lives IN the
        model, not only in load_config preprocessing — public
        RepoConfig.model_validate must refuse 'shadow: "false"' (used to
        coerce to live False), 'enabled: "yes"', and boolean numerics."""
        if not isinstance(raw, dict):
            return raw
        for _k, _v in raw.items():
            _f = cls.model_fields.get(_k)
            if _f is None:
                continue
            _ann = _f.annotation
            _has_bool = _ann is bool
            _has_num = False
            if get_origin(_ann) is not None:
                for _a in get_args(_ann):
                    if _a is bool:
                        _has_bool = True
                    if _a in (int, float):
                        _has_num = True
            elif _ann in (int, float):
                _has_num = True
            if _v is None:
                continue
            if _has_bool and not isinstance(_v, bool):
                raise ValueError(f"config field {_k!r} must be a boolean, got {_v!r}")
            if _has_num and isinstance(_v, bool):
                raise ValueError(f"config field {_k!r} must be a number, got boolean")
        return raw
