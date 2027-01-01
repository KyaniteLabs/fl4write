"""Durable, identity-bound progress for one exhaustive recon round."""

from __future__ import annotations

import hashlib
import json
import threading
from concurrent.futures import Future
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Literal
from .writeguard import OutOfBoundsWrite
from .telemetry import TelemetryCustodyError

if TYPE_CHECKING:
    from .config import ModelRoute


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class ReconProgress:
    """Retain successful chunk responses and charge every attempted call before dispatch."""

    def __init__(self, request, sources, ledger):
        from .config import ModelRoute
        from .exhaustive_core import Deferred

        # One lock covers EVERY mutation of self.value — attempt charges and
        # entry accepts alike — so the concurrent dispatch windows can never
        # interleave a check-then-increment or an append-then-save with
        # another thread's.
        self.lock = threading.Lock()
        self.path = Path(request["checkpoint"]) if request.get("checkpoint") else None
        identity = {
            "version": 1,
            "request": {k: v for k, v in request.items()
                        if k not in {"tree", "ledger", "result", "checkpoint", "fake_responses"}},
            "ledger": ledger,
            "sources": [(path, digest) for path, _, digest in sources],
            "implementation": {
                p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                for p in sorted(Path(__file__).parent.glob("*.py"))
            },
            "fake": hashlib.sha256(Path(request["fake_responses"]).read_bytes()).hexdigest()
            if request.get("fake_responses") else None,
        }
        self.identity = _digest(identity)
        # Cascade budget rule: every attempted call — screen or deep — reserves
        # the largest configured output window, so the checkpoint invariant
        # (attempts * reservation <= max_tokens) stays exact for both stages.
        # With no screen route this equals the primary route's max_tokens.
        self.attempt_tokens = max(
            ModelRoute.model_validate(request[name]).max_tokens
            for name in ("route", "screen_route") if request.get(name)
        )
        self.value = {"identity": self.identity, "attempts": 0, "entries": []}
        if self.path and self.path.exists():
            try:
                saved = json.loads(self.path.read_bytes())
                value = saved["value"]
                valid = (
                    set(saved) == {"value", "sha256"} and saved["sha256"] == _digest(value)
                    and set(value) == {"identity", "attempts", "entries"}
                    and value["identity"] == self.identity
                    and type(value["attempts"]) is int and value["attempts"] >= 0
                    and isinstance(value["entries"], list)
                    and len(value["entries"]) <= value["attempts"] <= request["max_calls"]
                    and value["attempts"] * self.attempt_tokens <= request["max_tokens"]
                )
                if not valid:
                    raise ValueError("invalid checkpoint")
                self.value = value
            except (OSError, ValueError, KeyError, TypeError) as exc:
                raise Deferred("recon checkpoint invalid or identity changed; retained for recovery") from exc

    def save(self):
        from .exhaustive_core import _atomic_json

        if self.path:
            _atomic_json(self.path, {"value": self.value, "sha256": _digest(self.value)})

    def cached(self, index, prompt, screened):
        """Return the checkpointed entry covering chunk `index`, else None.
        `screened` selects the required entry shape (cascade vs plain recon);
        any mismatch raises the same Deferred a serial resume would."""
        from .exhaustive_core import Deferred

        key = _digest(prompt)
        if index < len(self.value["entries"]):
            entry = self.value["entries"][index]
            shape = {"prompt_sha256", "flagged", "response"} if screened else {"prompt_sha256", "response"}
            if not isinstance(entry, dict) or set(entry) != shape or entry["prompt_sha256"] != key:
                raise Deferred("recon checkpoint chunk differs from current request")
            if screened and (not isinstance(entry["flagged"], bool)
                             or (entry["flagged"] and not isinstance(entry["response"], dict))
                             or (not entry["flagged"] and entry["response"] is not None)):
                raise Deferred("recon checkpoint chunk differs from current request")
            return entry
        return None

    def admits(self, request, route, attempt):
        """Would a call charged as the (attempt+1)-th pass both ceilings?
        Shared by the serial loop and the concurrent windows so the two
        paths refuse at exactly the same charges. Cascade arithmetic: the
        reservation per attempt is attempt_tokens (the largest configured
        route window), not the deep route's alone."""
        return not (attempt >= request["max_calls"]
                    or (attempt + 1) * self.attempt_tokens > request["max_tokens"])

    def charge(self):
        """Persist one attempted call BEFORE its dispatch (crash-exact spend)."""
        with self.lock:
            self.value["attempts"] += 1
            self.save()

    def _charged_call(self, request, route, prompt, call, system, envelope):
        """Charge one attempt (call slot + reserved output tokens) before dispatch.

        When ``route.malformed_retries > 0`` on a findings pass, a malformed-JSON
        ValueError triggers at most one additional charged retry (never free).
        """
        from .analyzer import _ModelTruncated, extract_json
        from .exhaustive_core import Deferred

        retries = int(getattr(route, "malformed_retries", 0)) if envelope == "findings" else 0
        for attempt in range(1 + retries):
            with self.lock:
                if (self.value["attempts"] >= request["max_calls"]
                        or (self.value["attempts"] + 1) * self.attempt_tokens > request["max_tokens"]):
                    raise Deferred("model call or reserved output-token budget exhausted before full coverage")
                self.value["attempts"] += 1
                self.save()
            try:
                return extract_json(call(route, prompt, "file", system), envelope_key=envelope)
            except (OutOfBoundsWrite, TelemetryCustodyError):
                raise
            except Exception as exc:
                if isinstance(exc, (OutOfBoundsWrite, TelemetryCustodyError)):
                    raise
                if isinstance(exc, _ModelTruncated):
                    # GH #53: the model ANSWERED and spent its budget on
                    # reasoning — not an outage. Name the actionable cause
                    # instead of sending the operator after a dead model
                    # that is not dead.
                    raise Deferred(
                        f"model completion truncated at the token budget (not a model outage; "
                        f"raise the route's max_tokens within --max-output-tokens or lower "
                        f"--chunk-chars): {exc}") from exc
                if isinstance(exc, ValueError) and attempt < retries:
                    continue
                raise Deferred(f"model unavailable or returned unusable output: {exc}") from exc

    def response(self, index, prompt, request, route, call, system):
        from .exhaustive_core import Deferred

        key = _digest(prompt)
        if index < len(self.value["entries"]):
            entry = self.value["entries"][index]
            if not isinstance(entry, dict) or set(entry) != {"prompt_sha256", "response"} or entry["prompt_sha256"] != key:
                raise Deferred("recon checkpoint chunk differs from current request")
            return entry["response"], True
        return self._charged_call(request, route, prompt, call, system, "findings"), False

    def cascade(self, index, prompt, request, route, screen_route, call):
        """Screen-then-deep dispatch for one chunk: the cheap route flags
        suspect chunks and only flagged chunks reach the primary route. Both
        passes are charged — screening never rides free on the call budget.
        System-1 screen routes split oversized chunk content via window_lines
        and OR the window verdicts."""
        from .exhaustive_core import Deferred, _RECON_SYSTEM, _SCREEN_SYSTEM

        key = _digest(prompt)
        if index < len(self.value["entries"]):
            entry = self.value["entries"][index]
            if (not isinstance(entry, dict)
                    or set(entry) != {"prompt_sha256", "flagged", "response"}
                    or entry["prompt_sha256"] != key
                    or not isinstance(entry["flagged"], bool)
                    or (entry["flagged"] and not isinstance(entry["response"], dict))
                    or (not entry["flagged"] and entry["response"] is not None)):
                raise Deferred("recon checkpoint chunk differs from current request")
            return entry["flagged"], (entry["response"] if entry["flagged"] else None), True
        flagged = False
        for sub_prompt in _screen_prompts(prompt, screen_route):
            verdict = self._charged_call(request, screen_route, sub_prompt, call, _SCREEN_SYSTEM, "flag")
            if set(verdict) != {"flag"} or not isinstance(verdict["flag"], bool):
                raise Deferred("model unavailable or returned unusable output: screen verdict is not a boolean flag")
            if verdict["flag"]:
                flagged = True
                break
        if not flagged:
            return False, None, False
        return True, self._charged_call(request, route, prompt, call, _RECON_SYSTEM, "findings"), False

    def accept(self, prompt, response):
        with self.lock:
            self.value["entries"].append({"prompt_sha256": _digest(prompt), "response": response})
            self.save()

    def accept_screened(self, prompt, flagged, response):
        with self.lock:
            self.value["entries"].append(
                {"prompt_sha256": _digest(prompt), "flagged": flagged, "response": response}
            )
            self.save()


def _screen_prompts(prompt: str, screen_route: ModelRoute) -> list[str]:
    """Apply systemone.window_lines to the JSON envelope's content field when
    the screen route uses the /v1/systemone protocol."""
    if getattr(screen_route, "protocol", "chat") != "systemone":
        return [prompt]
    from .systemone import window_lines

    try:
        payload = json.loads(prompt)
    except (ValueError, TypeError):
        return [prompt]
    if not isinstance(payload, dict) or not isinstance(payload.get("content"), str):
        return [prompt]
    max_chars = getattr(screen_route, "screen_window_chars", 1400) or 1400
    wins = window_lines(payload["content"], max_chars=max_chars)
    if len(wins) <= 1:
        return [prompt]
    return [json.dumps({**payload, "content": w}, sort_keys=True) for w in wins]


def _fake_call(queue, ordinal):
    """Deterministic per-task fake caller: the n-th fresh call of this run
    consumes the n-th queued fixture — thread dispatch order must not pick
    which response a chunk sees."""
    def call(*_args):
        if ordinal >= len(queue):
            raise RuntimeError("fake response queue exhausted")
        return json.dumps(queue[ordinal])
    return call


def _invoke(call: Callable[..., str], route: ModelRoute, prompt: str, system: str, envelope: str) -> dict[Any, Any]:
    """Run one model call + envelope parse inside the pool thread. Kept at
    module level (not a closure) so submit() binds its arguments eagerly and
    the transport call itself executes in the worker thread."""
    from .analyzer import extract_json

    return extract_json(call(route, prompt, "file", system), envelope_key=envelope)


def _coverage_row(path: str, source: str, digest: str, start: int, end: int) -> dict[str, Any]:
    return {"path": path, "sha256": digest, "bytes": len(source.encode()),
            "start_line": start, "end_line": end}


def _await_leg(future: Future[dict[Any, Any]], *, keep_deferred: bool) -> dict[Any, Any]:
    """Resolve one dispatched leg; transport failures surface as the serial
    loop's Deferred. ``keep_deferred`` lets an in-leg Deferred pass through
    unwrapped (the cascade legs); the plain legs wrap it like any failure."""
    from .exhaustive_core import Deferred

    try:
        return future.result()
    except (OutOfBoundsWrite, TelemetryCustodyError):
        raise
    except Exception as exc:
        if keep_deferred and isinstance(exc, Deferred):
            raise
        if isinstance(exc, (OutOfBoundsWrite, TelemetryCustodyError)):
            raise
        raise Deferred(f"model unavailable or returned unusable output: {exc}") from exc


_Task = tuple[str, str, str, int, int, str]


class _ConcurrentPass:
    """Per-pass accumulators and dispatch for ``_concurrent_pass`` windows."""

    def __init__(self, request, route, screen_route, progress, caller, fake_queue) -> None:
        self.request, self.route, self.screen_route = request, route, screen_route
        self.progress, self.caller, self.fake_queue = progress, caller, fake_queue
        self.pool: Any = None  # bound once the prefix replays (no pool for a replay failure)
        self.findings: list[Any] = []
        self.coverage: list[dict[str, Any]] = []
        self.fresh_dispatched = 0

    def replay_prefix(self, tasks: list[_Task], screened: bool) -> None:
        """Covered prefix replays exactly like the serial loop: no calls, no charges."""
        from .exhaustive_core import _validated

        for index, (path, source, digest, start, end, prompt) in enumerate(tasks):
            entry = self.progress.cached(index, prompt, screened)
            if entry is None:
                break
            if not screened or entry["flagged"]:
                self.findings += _validated(entry["response"], path, start, end, source)
            self.coverage.append(_coverage_row(path, source, digest, start, end))

    def admissible(self, window: list[_Task]) -> int:
        """How many of this window's calls pass both ceilings, in order."""
        admissible = 0
        base = self.progress.value["attempts"]
        for offset in range(len(window)):
            if not self.progress.admits(self.request, self.route, base + offset):
                break
            admissible += 1
        return admissible

    def _call_for(self, ordinal: int):
        return _fake_call(self.fake_queue, ordinal) if self.fake_queue is not None else self.caller

    def _await_findings_leg(self, future: Future[dict[Any, Any]], prompt: str, *, keep_deferred: bool) -> dict[Any, Any]:
        """Resolve a deep findings leg, applying at most one charged retry on malformed JSON."""
        from .exhaustive_core import Deferred, _RECON_SYSTEM

        try:
            return future.result()
        except (OutOfBoundsWrite, TelemetryCustodyError):
            raise
        except Exception as exc:
            if isinstance(exc, ValueError) and int(getattr(self.route, "malformed_retries", 0)) > 0:
                retry_call = self._call_for(self.fresh_dispatched)
                self.fresh_dispatched += 1
                one_shot = self.route.model_copy(update={"malformed_retries": 0})
                return self.progress._charged_call(
                    self.request, one_shot, prompt, retry_call, _RECON_SYSTEM, "findings",
                )
            if keep_deferred and isinstance(exc, Deferred):
                raise
            if isinstance(exc, (OutOfBoundsWrite, TelemetryCustodyError)):
                raise
            raise Deferred(f"model unavailable or returned unusable output: {exc}") from exc

    def plain_window(self, window: list[_Task], admissible: int) -> None:
        from .exhaustive_core import Deferred, _RECON_SYSTEM, _validated

        futures = []
        for offset in range(admissible):
            # Reserve-then-dispatch per task, in coverage order — the same
            # charge-before-call contract as the serial loop and the model
            # proxy (reservations are not refunded on failure).
            self.progress.charge()
            path, source, digest, start, end, prompt = window[offset]
            futures.append(self.pool.submit(
                _invoke, self._call_for(self.fresh_dispatched + offset), self.route, prompt,
                _RECON_SYSTEM, "findings"))
        self.fresh_dispatched += admissible
        for offset, future in enumerate(futures):
            path, source, digest, start, end, prompt = window[offset]
            value = self._await_findings_leg(future, prompt, keep_deferred=False)
            self.findings += _validated(value, path, start, end, source)
            self.progress.accept(prompt, value)
            self.coverage.append(_coverage_row(path, source, digest, start, end))
        if admissible < len(window):
            # The window clipped on a ceiling: the admissible chunks above
            # completed and accepted, the remainder is refused — the same
            # point the serial loop would raise.
            raise Deferred("model call or reserved output-token budget exhausted before full coverage")

    def cascade_window(self, window: list[_Task], admissible: int) -> None:
        from .exhaustive_core import Deferred, _RECON_SYSTEM, _SCREEN_SYSTEM, _validated

        progress = self.progress
        # Cascade window, phase one: dispatch every admissible screen leg
        # (systemone routes split oversized content into windows and OR verdicts).
        screen_groups: list[list[Future[dict[Any, Any]]]] = []
        for offset in range(admissible):
            path, source, digest, start, end, prompt = window[offset]
            group: list[Future[dict[Any, Any]]] = []
            for sub_prompt in _screen_prompts(prompt, self.screen_route):
                if not progress.admits(self.request, self.screen_route, progress.value["attempts"]):
                    raise Deferred("model call or reserved output-token budget exhausted before full coverage")
                progress.charge()
                group.append(self.pool.submit(
                    _invoke, self._call_for(self.fresh_dispatched), self.screen_route, sub_prompt,
                    _SCREEN_SYSTEM, "flag"))
                self.fresh_dispatched += 1
            screen_groups.append(group)
        # Phase two: consume the screens in coverage order. Clean verdicts
        # ahead of the first flagged chunk accept immediately (nothing can
        # precede them); flagged ones reserve-then-dispatch their deep leg
        # into the same pool.
        deeps: list[tuple[int, Future[dict[Any, Any]]]] = []
        rows: list[dict[Any, Any] | Literal[True] | None] = [None] * admissible
        resolved_clean: list[bool] = [False] * admissible
        for offset, group in enumerate(screen_groups):
            path, source, digest, start, end, prompt = window[offset]
            flagged = False
            for future in group:
                verdict = _await_leg(future, keep_deferred=True)
                if set(verdict) != {"flag"} or not isinstance(verdict["flag"], bool):
                    raise Deferred("model unavailable or returned unusable output: screen verdict is not a boolean flag")
                if verdict["flag"]:
                    flagged = True
            if not flagged:
                resolved_clean[offset] = True
                if not deeps:
                    rows[offset] = True
                    progress.accept_screened(prompt, False, None)
                    self.coverage.append(_coverage_row(path, source, digest, start, end))
                continue
            if not progress.admits(self.request, self.route, progress.value["attempts"]):
                raise Deferred("model call or reserved output-token budget exhausted before full coverage")
            progress.charge()
            deeps.append((offset, self.pool.submit(
                _invoke, self._call_for(self.fresh_dispatched), self.route, prompt, _RECON_SYSTEM, "findings")))
            self.fresh_dispatched += 1
        # Phase three: consume the deep legs in coverage order and flush each
        # contiguous completed prefix to the checkpoint immediately.
        commit_cursor = 0
        while commit_cursor < admissible and rows[commit_cursor] is True:
            commit_cursor += 1
        for offset, future in deeps:
            rows[offset] = self._await_findings_leg(future, window[offset][5], keep_deferred=True)
            while commit_cursor < admissible:
                cur_row = rows[commit_cursor]
                if cur_row is True:
                    commit_cursor += 1
                    continue
                if cur_row is not None:
                    cpath, csrc, cdig, cstart, cend, cprompt = window[commit_cursor]
                    self.findings += _validated(cur_row, cpath, cstart, cend, csrc)
                    progress.accept_screened(cprompt, True, cur_row)
                    self.coverage.append(_coverage_row(cpath, csrc, cdig, cstart, cend))
                    rows[commit_cursor] = True
                    commit_cursor += 1
                    continue
                if resolved_clean[commit_cursor]:
                    cpath, csrc, cdig, cstart, cend, cprompt = window[commit_cursor]
                    progress.accept_screened(cprompt, False, None)
                    self.coverage.append(_coverage_row(cpath, csrc, cdig, cstart, cend))
                    rows[commit_cursor] = True
                    commit_cursor += 1
                    continue
                break
        self._accept_cascade_rows(window, rows)

    def _accept_cascade_rows(self, window: list[_Task],
                             rows: list[dict[Any, Any] | Literal[True] | None]) -> None:
        from .exhaustive_core import _validated

        for offset in range(len(rows)):
            path, source, digest, start, end, prompt = window[offset]
            row = rows[offset]
            if row is True:
                continue  # already accepted ahead of the first flagged chunk
            if row is not None:
                self.findings += _validated(row, path, start, end, source)
                self.progress.accept_screened(prompt, True, row)
            else:
                self.progress.accept_screened(prompt, False, None)
            self.coverage.append(_coverage_row(path, source, digest, start, end))


def _concurrent_pass(sources, request, route, screen_route, ledger, progress, caller, fake_queue):
    """Parallel recon with serial semantics: prompts dispatch concurrently,
    but every charge persists before its dispatch, entries accept strictly in
    coverage order (an entry at index i must answer chunk i), and the first
    failing chunk in that order surfaces the same Deferred as the serial loop.
    With a screen route each window is two-phase — every chunk's cheap screen
    leg dispatches first, then flagged chunks' deep legs join the same pool in
    coverage order — so both legs keep the charge-before-dispatch contract.
    Fake-fixture ordinals are deterministic within a fixed (concurrency,
    screened) configuration only: screened concurrent dispatch assigns all
    screen legs before deep legs, unlike serial chunk-major order, so the
    same fixture queue plays differently across settings. Cross-setting
    replay is rejected by checkpoint identity — fixtures are a same-setting
    instrument, never portable evidence."""
    from concurrent.futures import ThreadPoolExecutor

    from .exhaustive_core import Deferred, _recon_prompts

    screened = screen_route is not None
    tasks = [
        (path, source, digest, start, end, prompt)
        for path, source, digest in sources
        for start, end, prompt in _recon_prompts(source, request["chunk_chars"], ledger, path, route, screen_route)
    ]
    run = _ConcurrentPass(request, route, screen_route, progress, caller, fake_queue)
    run.replay_prefix(tasks, screened)
    pool = ThreadPoolExecutor(max_workers=request["concurrency"])
    try:
        run.pool = pool
        window_start = len(run.coverage)
        while window_start < len(tasks):
            window = tasks[window_start:window_start + request["concurrency"]]
            admissible = run.admissible(window)
            if admissible == 0:
                raise Deferred("model call or reserved output-token budget exhausted before full coverage")
            if screened:
                run.cascade_window(window, admissible)
            else:
                run.plain_window(window, admissible)
            window_start += admissible
    except (OutOfBoundsWrite, TelemetryCustodyError):
        raise
    except BaseException:
        pool.shutdown(wait=True, cancel_futures=True)
        raise
    else:
        pool.shutdown(wait=True)
    return run.findings, run.coverage


def worker(request_path, caller=None):
    from .config import ModelRoute
    from .exhaustive_core import Deferred, _RECON_SYSTEM, _atomic_json, _recon_prompts, _text_sources, _validated

    request = json.loads(request_path.read_text(encoding="utf-8"))
    if not isinstance(request, dict):
        raise Deferred("recon worker request must be a JSON object")
    for field in ("max_calls", "max_tokens", "chunk_chars"):
        val = request.get(field)
        if type(val) is not int or val <= 0:
            raise Deferred(f"recon worker parameter {field} must be a positive integer")
    concurrency = request.get("concurrency", 1)
    if type(concurrency) is not int or concurrency <= 0:
        raise Deferred("recon worker parameter concurrency must be a positive integer")
    route = ModelRoute.model_validate(request["route"])
    screen_route = ModelRoute.model_validate(request["screen_route"]) if request.get("screen_route") else None
    sources = list(_text_sources(Path(request["tree"])))
    ledger = json.loads(Path(request["ledger"]).read_bytes())
    progress = ReconProgress(request, sources, ledger)
    fake_queue = None
    if request.get("fake_responses"):
        fake_queue = list(json.loads(Path(request["fake_responses"]).read_bytes()))[progress.value["attempts"]:]

        def call(*_args):
            if not fake_queue:
                raise RuntimeError("fake response queue exhausted")
            return json.dumps(fake_queue.pop(0))
    else:
        if caller is None:
            from functools import partial

            from .analyzer import _call_model

            # GH #53: every recon call is charged against a reservation sized
            # on the route's configured window, so the analyzer's raised-budget
            # truncation retry must not run inside a charged call — a
            # truncation defers the round with the cause instead
            # (see ReconProgress._charged_call).
            caller = partial(_call_model, retry_truncation=False)
        call = caller
    if request.get("concurrency", 1) > 1:
        findings, coverage = _concurrent_pass(
            sources, request, route, screen_route, ledger, progress,
            None if fake_queue is not None else call,
            fake_queue)
    else:
        findings, coverage = [], []
        for path, source, digest in sources:
            for start, end, prompt in _recon_prompts(source, request["chunk_chars"], ledger, path, route, screen_route):
                if screen_route is None:
                    value, cached = progress.response(len(coverage), prompt, request, route, call, _RECON_SYSTEM)
                    findings += _validated(value, path, start, end, source)
                    if not cached:
                        progress.accept(prompt, value)
                else:
                    flagged, value, cached = progress.cascade(len(coverage), prompt, request, route, screen_route, call)
                    if flagged:
                        findings += _validated(value, path, start, end, source)
                    if not cached:
                        progress.accept_screened(prompt, flagged, value)
                coverage.append({"path": path, "sha256": digest, "bytes": len(source.encode()),
                                 "start_line": start, "end_line": end})
    if len(coverage) != len(progress.value["entries"]):
        raise Deferred("recon checkpoint contains excess coverage")
    from .exhaustive_adjudication import apply_endpoint_carveout

    findings, carved = apply_endpoint_carveout(findings)
    _atomic_json(Path(request["result"]), {
        "findings": findings, "coverage": coverage, "calls": progress.value["attempts"],
        # attempt_tokens (the largest configured route window) — not
        # route.max_tokens — so a screen model with a larger window is not
        # under-reported in the result artifact; carved_findings records the
        # standing carve-out rows (log-what-you-dropped).
        "reserved_output_tokens": progress.value["attempts"] * progress.attempt_tokens,
        "carved_findings": carved,
    })
    return 0
