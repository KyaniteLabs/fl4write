"""Transport observation for the reliability harness.

TransportCollector records one evidence row per REAL HTTP exchange made
during a measurement run (never fabricated post-hoc). Split out of
fl4write/reliability.py, which re-exports it.
"""

from __future__ import annotations

import datetime
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Callable
from .writeguard import OutOfBoundsWrite
from .telemetry import TelemetryCustodyError
import contextlib


class TransportCollector:
    """Collects per-request transport observations from actual HTTP calls.

    Each record represents one real HTTP exchange that actually happened
    during the measurement run.  Records are never fabricated or
    synthesized post-hoc.  The collector intercepts urllib.request.urlopen
    to capture HTTP-level observables (status code, response Date header)
    alongside timing data.

    Usage::

        collector = TransportCollector()
        with collector:
            # ... run measurement (any urllib HTTP calls are captured) ...
        print(len(collector.records))  # one per actual HTTP exchange
    """

    def __init__(self) -> None:
        self.records: list[dict] = []
        self._seq: int = 0
        self._lock = threading.Lock()
        self._original_urlopen: Callable[..., Any] | None = None

    def __enter__(self) -> TransportCollector:
        self._original_urlopen = urllib.request.urlopen
        urllib.request.urlopen = self._intercept
        return self

    def __exit__(self, *exc_info: object) -> None:
        if self._original_urlopen is not None:
            urllib.request.urlopen = self._original_urlopen
            self._original_urlopen = None

    def _intercept(self, url: str | urllib.request.Request, *args: Any, **kwargs: Any) -> Any:
        """Intercept urllib.request.urlopen to capture transport evidence.

        The first parameter is named ``url`` like urlopen's own, so a caller
        passing ``urlopen(url=...)`` by keyword still reaches the original."""
        import uuid

        with self._lock:
            self._seq += 1
            call_seq = self._seq
        trace_id = str(uuid.uuid4())
        request_ts = (datetime.datetime.now(datetime.timezone.utc)
                      .isoformat())
        t0 = time.monotonic()
        endpoint = getattr(url, 'full_url', str(url))

        record: dict[str, Any] = {
            "trace_id": trace_id,
            "call_seq": call_seq,
            "request_ts": request_ts,
            "endpoint": endpoint,
        }

        try:
            original = self._original_urlopen
            if original is None:
                raise RuntimeError("TransportCollector not entered")
            resp = original(url, *args, **kwargs)
            record["http_status"] = resp.status
            # Capture a small set of response headers for evidence.
            # Date proves server-observed time; others are useful context.
            _EVIDENCE_HEADERS = {'date', 'server', 'content-type',
                                 'x-request-id', 'x-trace-id'}
            record["response_headers"] = {
                k: v for k, v in resp.headers.items()
                if k.lower() in _EVIDENCE_HEADERS
            }
            record["success"] = True
            record["error"] = ""
            return resp
        except (OutOfBoundsWrite, TelemetryCustodyError):
            raise
        except Exception as exc:
            if isinstance(exc, urllib.error.HTTPError):
                record["http_status"] = exc.code
            record["success"] = False
            record["error"] = f"{type(exc).__name__}: {str(exc)[:200]}"
            raise
        finally:
            with contextlib.suppress(OSError):  # a cleanup must never replace the in-flight exception
                record["response_ts"] = (datetime.datetime.now(
                    datetime.timezone.utc).isoformat())
            record["latency_s"] = round(time.monotonic() - t0, 4)
            with self._lock:
                self.records.append(record)
