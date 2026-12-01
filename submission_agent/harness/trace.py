"""Append-only structured JSONL investigation trace recorder.

Inspired by DeepSeek Harness's event-sourced session log: records every stage,
tool call, pruned output, LLM request/response, token cost, and final decision
for fast post-mortem debugging. Disabled (no-op) in container mode so
``ANSWER_PATH`` stays strictly limited to ``predict.json`` and ``done.txt``.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any


class TraceRecorder:
    """Append-only JSONL trace writer (safe no-op when ``path`` is None)."""

    def __init__(self, path: Path | None = None, *, scenario_name: str = "") -> None:
        self.path = path
        self.scenario_name = scenario_name
        self._t0 = time.monotonic()
        self._handle = None
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._handle = self.path.open("w", encoding="utf-8")

    def record(
        self,
        event_type: str,
        payload: dict[str, Any] | None = None,
        *,
        step: int | None = None,
    ) -> None:
        if self._handle is None:
            return
        entry: dict[str, Any] = {
            "event": event_type,
            "scenario": self.scenario_name,
            "elapsed_s": round(time.monotonic() - self._t0, 3),
        }
        if step is not None:
            entry["step"] = step
        if payload:
            entry["data"] = payload
        self._handle.write(json.dumps(entry, ensure_ascii=False, default=str) + "\n")
        self._handle.flush()

    def close(self) -> None:
        if self._handle is not None:
            self._handle.close()
            self._handle = None

    def __enter__(self) -> TraceRecorder:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()
