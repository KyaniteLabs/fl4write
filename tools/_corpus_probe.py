"""Shared plumbing for the SWE-bench measurement probes (type evidence,
expert engines): the same row loading, spec selection and fetching, so the
probes differ only in the engine they run."""
from __future__ import annotations

import importlib.util
import json
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent


def builder():
    spec = importlib.util.spec_from_file_location("b", HERE / "build-history-corpus.py")
    b = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(b)
    return b


def load_specs(limit: int) -> tuple[list[dict], object]:
    """(specs with their BEFORE file fetched, the builder module)."""
    b = builder()
    rows = [json.loads(ln) for ln in (Path.home() / ".local/state/fl4write-corpora/swebench-rows.jsonl")
            .read_text().splitlines() if ln.strip()]
    specs, _ = b.specs_from_swebench(rows)
    specs = specs[:limit]
    with ThreadPoolExecutor(max_workers=8) as pool:
        specs = list(pool.map(b.fetch_before, specs))
    return [s for s in specs if s.get("before") is not None], b


def atomic_write(path: Path, text: str) -> None:
    """Receipts and manifests are written through a temporary file and renamed
    (MP5): a half-written receipt is worse than none."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text)
    os.replace(tmp, path)
