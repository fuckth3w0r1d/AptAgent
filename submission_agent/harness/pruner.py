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

        rendered = [evt.to_prompt_line(max_len=self.max_line_chars) for evt in unique]
        total_chars = sum(len(line) + 1 for line in rendered)

        if total <= self.max_rows and total_chars <= self.max_total_chars:
            return PrunedToolResult(
                text="\n".join(rendered),
                total_items=total,
                kept_items=total,
                observed_ids=[evt.physical_id for evt in unique],
                truncated=False,
            )

        head_limit = self.max_rows // 2 + (self.max_rows % 2)
        tail_limit = self.max_rows - head_limit
        marker_reserve = 140
        avail_chars = max(200, self.max_total_chars - marker_reserve)
        head_char_budget = avail_chars // 2

        head_indices: list[int] = []
        head_chars = 0
        for idx in range(min(head_limit, total)):
            cost = len(rendered[idx]) + 1
            if head_indices and head_chars + cost > head_char_budget:
                break
            head_indices.append(idx)
            head_chars += cost

        tail_char_budget = max(100, avail_chars - head_chars)
        tail_start_min = head_indices[-1] + 1 if head_indices else 0
        tail_indices_rev: list[int] = []
        tail_chars = 0
        for idx in range(total - 1, tail_start_min - 1, -1):
            if len(tail_indices_rev) >= tail_limit:
                break
            cost = len(rendered[idx]) + 1
            if tail_indices_rev and tail_chars + cost > tail_char_budget:
                break
            tail_indices_rev.append(idx)
            tail_chars += cost
        tail_indices = list(reversed(tail_indices_rev))

        omitted = total - len(head_indices) - len(tail_indices)
        lines: list[str] = [rendered[i] for i in head_indices]
        if omitted > 0:
            lines.append(
                f"... [{omitted} intermediate events omitted; narrow query to inspect] ..."
            )
        lines.extend(rendered[i] for i in tail_indices)
        kept_indices = head_indices + tail_indices
        observed_ids = [unique[i].physical_id for i in kept_indices]
        truncated = omitted > 0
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
