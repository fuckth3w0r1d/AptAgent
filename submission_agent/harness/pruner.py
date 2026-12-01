"""Model-free deterministic tool result pruner.

Inspired by DeepSeek Harness's ``ctx.toolResultPruner``: bounds every tool
response in rows and characters using deduplication and head+tail preservation
so multi-step agent loops stay strictly within the 3 CNY budget without losing
beginning/end anchor events.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from submission_agent.schema import NormalizedEvent


@dataclass(slots=True)
class PrunedToolResult:
    text: str
    total_items: int
    kept_items: int
    observed_ids: list[str]
    truncated: bool


class ToolResultPruner:
    """Deterministic, zero-token-cost pruner for forensic tool outputs."""

    def __init__(
        self,
        *,
        max_rows: int = 24,
        max_line_chars: int = 280,
        max_total_chars: int = 5000,
    ) -> None:
        self.max_rows = max(4, int(max_rows))
        self.max_line_chars = max(80, int(max_line_chars))
        self.max_total_chars = max(500, int(max_total_chars))

    def prune_events(self, events: list[NormalizedEvent]) -> PrunedToolResult:
        """Deduplicate and head+tail bound a list of ``NormalizedEvent`` objects."""
        unique: list[NormalizedEvent] = []
        seen: set[str] = set()
        for evt in events:
            if evt.physical_id not in seen:
                seen.add(evt.physical_id)
                unique.append(evt)

        total = len(unique)
        if total == 0:
            return PrunedToolResult(
                text="(no matching events)",
                total_items=0,
                kept_items=0,
                observed_ids=[],
                truncated=False,
            )

        truncated = False
        if total > self.max_rows:
            head_n = self.max_rows // 2 + (self.max_rows % 2)
            tail_n = self.max_rows - head_n
            selected = unique[:head_n] + unique[-tail_n:]
            truncated = True
            split_idx = head_n
        else:
            selected = unique
            split_idx = -1

        lines: list[str] = []
        observed_ids: list[str] = []
        char_count = 0
        for idx, evt in enumerate(selected):
            if idx == split_idx:
                omitted = total - len(selected)
                marker = f"... [{omitted} intermediate events omitted; narrow query to inspect] ..."
                lines.append(marker)
                char_count += len(marker) + 1
            line = evt.to_prompt_line(max_len=self.max_line_chars)
            if char_count + len(line) + 1 > self.max_total_chars and lines:
                truncated = True
                break
            lines.append(line)
            observed_ids.append(evt.physical_id)
            char_count += len(line) + 1

        if truncated:
            lines.append(f"[pruned: showing {len(observed_ids)} of {total} total events]")

        return PrunedToolResult(
            text="\n".join(lines),
            total_items=total,
            kept_items=len(observed_ids),
            observed_ids=observed_ids,
            truncated=truncated,
        )

    def prune_text(self, text: str) -> PrunedToolResult:
        if len(text) <= self.max_total_chars:
            return PrunedToolResult(
                text=text,
                total_items=1,
                kept_items=1,
                observed_ids=[],
                truncated=False,
            )
        head = self.max_total_chars * 2 // 3
        tail = self.max_total_chars - head - 40
        trimmed = text[:head] + "\n... [truncated] ...\n" + text[-max(0, tail) :]
        return PrunedToolResult(
            text=trimmed,
            total_items=1,
            kept_items=1,
            observed_ids=[],
            truncated=True,
        )

    def prune_json(self, data: dict[str, Any]) -> PrunedToolResult:
        rendered = json.dumps(data, ensure_ascii=False, indent=1)
        return self.prune_text(rendered)
