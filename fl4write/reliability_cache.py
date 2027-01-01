"""Honest response cache for the reliability harness.

ResponseCache is a disk cache of RAW model content keyed by route + prompt;
install_cached_call wires it under analyzer._call_model/_call_sample so parse
and grounding gates always re-run locally. Split out of
fl4write/reliability.py (structure ceiling: 800 significant lines per
file), which re-exports both names.
"""

from __future__ import annotations

import hashlib
import os
import tempfile
from pathlib import Path
from typing import Callable

from .analyzer import _system_prompt
from .config import ModelRoute


class ResponseCache:
    """Disk cache of RAW model content. Key = endpoint|model|temperature|
    seed|max_tokens|thinking|system-hash|prompt-hash, plus the GH #53 thinking
    controls when the route sets them. A hit returns the recorded content —
    parse + grounding gates re-run in-process, so gate or parser changes
    always re-measure from cached content without new spend."""

    def __init__(self, dirpath: Path | None):
        self.dir = dirpath
        # call accounting; reset by install_cached_call for each run
        self.real_calls = 0
        self.hits = 0
        self.misses = 0
        if self.dir is not None:
            self.dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def key(route: ModelRoute, system: str, prompt: str) -> str:
        parts = [route.endpoint, route.model, repr(route.temperature),
                 repr(route.seed), repr(route.max_tokens), repr(route.thinking),
                 hashlib.sha256(system.encode()).hexdigest(),
                 hashlib.sha256(prompt.encode()).hexdigest()]
        # GH #53: the template-driven controls change the reply, so they change
        # the key — otherwise the harness serves one control's recorded replies
        # to the other. Appended only when set: a default route keeps its key
        # and no recorded response on disk is invalidated.
        if route.chat_template_kwargs is not None:
            parts.append(repr(sorted(route.chat_template_kwargs.items())))
        if route.reasoning_budget is not None:
            parts.append(f"reasoning_budget={route.reasoning_budget!r}")
        h = hashlib.sha256()
        for part in parts:
            raw = part.encode() if isinstance(part, str) else repr(part).encode()
            h.update(f"{len(raw)}:".encode() + raw + b"\x00")
        return h.hexdigest()

    def get(self, key: str) -> str | None:
        if self.dir is None:
            return None
        p = self.dir / f"{key}.txt"
        try:
            return p.read_text(encoding="utf-8")
        except OSError:
            return None

    def put(self, key: str, content: str) -> None:
        if self.dir is None:
            return
        tmp: Path | None = None
        try:
            fd, tmp_name = tempfile.mkstemp(prefix=".cache-", suffix=".tmp", dir=str(self.dir))
            tmp = Path(tmp_name)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(content)
            os.replace(tmp, self.dir / f"{key}.txt")
        except OSError:
            if tmp is not None:
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    pass


def install_cached_call(cache: ResponseCache | None) -> Callable[[], None]:
    """Wrap analyzer._call_model/_call_sample with the cache (None =
    pass-through). Returns an uninstall callable. Real-call accounting is
    exposed via cache.real_calls for budget receipts.

    Signature-vote samples key by ``key#slot``: N vote samples are N
    INDEPENDENT recorded responses. Slot-blind caching would serve sample
    1's content N times and fabricate a unanimous vote (the same defect as
    a cached determinism repeat)."""
    from . import analyzer as _an
    from . import gatekeeper as _gk

    real = _an._call_model
    real_sample = _an._call_sample
    real_gate = _gk._call_model  # the gatekeeper binds its own copy at import
    if cache is None:
        cache = ResponseCache(None)
    cache.real_calls = 0
    cache.hits = 0
    cache.misses = 0

    def _fetch(key: str, produce) -> str:
        hit = cache.get(key)
        if hit is not None:
            cache.hits += 1
            return hit
        cache.misses += 1
        cache.real_calls += 1
        content = produce()
        cache.put(key, content)
        return content

    def _produce(fn, route: ModelRoute, prompt: str, mode: str, system: str | None,
                 retry_truncation: bool = True):
        # arity guard: 3-arg monkeypatched stubs must keep working, so the
        # GH #53 keyword only rides when it leaves the default
        if retry_truncation:
            if system is None:
                return fn(route, prompt, mode)
            return fn(route, prompt, mode, system)
        if system is None:
            return fn(route, prompt, mode, retry_truncation=False)
        return fn(route, prompt, mode, system, retry_truncation=False)

    def _cached(fn):
        def call(route: ModelRoute, prompt: str, mode: str = "pr",
                 system: str | None = None, *, retry_truncation: bool = True) -> str:
            sys_prompt = system if system is not None else _system_prompt(mode)
            key = ResponseCache.key(route, sys_prompt, prompt)
            return _fetch(key, lambda: _produce(fn, route, prompt, mode, system, retry_truncation))
        return call

    cached = _cached(real)
    cached_gate = _cached(real_gate)  # the gate's own contract, its own key

    def cached_sample(route: ModelRoute, prompt: str, mode: str = "pr",
                      system: str | None = None, slot: int = 0) -> str:
        sys_prompt = system if system is not None else _system_prompt(mode)
        key = ResponseCache.key(route, sys_prompt, prompt) + f"#{slot}"
        return _fetch(key, lambda: _produce(real, route, prompt, mode, system))

    _an._call_model = cached
    _an._call_sample = cached_sample
    _gk._call_model = cached_gate  # gate calls are real calls: cached AND counted

    def uninstall() -> None:
        _an._call_model = real
        _an._call_sample = real_sample
        _gk._call_model = real_gate

    return uninstall
