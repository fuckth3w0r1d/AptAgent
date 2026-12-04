from __future__ import annotations

import re
from typing import Protocol


class _LedgerView(Protocol):
    def cited_aliases(self) -> set[str]: ...
    def render_compact_summary(self, *, max_items: int = 12) -> str: ...

_ALIAS_IN_LINE_RE = re.compile(r"\bE\d+\b")
_PRIORITY_MARKERS = ("RULE:", "NEW_BIN", "[GRAPH_LINK]", "[SLOW_BRIDGE]", "PERIODIC_BG", "inspect_cluster(", "get_entity_baseline(", "read_event_detail(")


def _compact_tool_message(text: str, cited_aliases: set[str], max_block_chars: int) -> str:
    if len(text) <= max_block_chars:
        return text
    kept: list[str] = []
    omitted = 0
    used = 0
    for line in text.splitlines():
        is_header = line.startswith(("[Call ", "<TOOL_OUTPUT>", "</TOOL_OUTPUT>", "Ledger "))
        has_cited = bool(cited_aliases and any(tok in cited_aliases for tok in _ALIAS_IN_LINE_RE.findall(line)))
        has_marker = any(m in line for m in _PRIORITY_MARKERS)
        if is_header or has_cited or has_marker:
            if used + len(line) + 1 <= max_block_chars:
                kept.append(line)
                used += len(line) + 1
            else:
                omitted += 1
        else:
            omitted += 1
    if omitted > 0:
        kept.append(f"  ... [compacted {omitted} lower-priority tool lines; cited E# aliases and rule lines preserved]")
    return "\n".join(kept)


def compact_messages(
    messages: list[dict[str, str]],
    *,
    ledger: _LedgerView | None = None,
    max_total_chars: int = 34000,
) -> list[dict[str, str]]:
    total = sum(len(str(m.get("content", ""))) for m in messages)
    if total <= max_total_chars or len(messages) <= 4:
        return list(messages)

    cited = ledger.cited_aliases() if ledger is not None else set()
    head = list(messages[:2])
    tail = list(messages[-2:])
    middle = list(messages[2:-2])

    fixed_chars = sum(len(str(m.get("content", ""))) for m in head) + sum(
        len(str(m.get("content", ""))) for m in tail
    )
    mid_budget = max(2400, max_total_chars - fixed_chars)
    per_msg = max(600, mid_budget // max(1, len(middle)))

    compacted_mid: list[dict[str, str]] = []
    for m in middle:
        role = m.get("role", "user")
        content = str(m.get("content", ""))
        if role == "assistant":
            compacted_mid.append({"role": role, "content": content[: min(len(content), 700)]})
        else:
            compacted_mid.append({"role": role, "content": _compact_tool_message(content, cited, per_msg)})

    ledger_summary = ledger.render_compact_summary() if ledger is not None else ""
    if ledger_summary:
        compacted_mid.append(
            {
                "role": "user",
                "content": f"<LEDGER_MEMORY>\n{ledger_summary}\n</LEDGER_MEMORY>",
            }
        )

    return head + compacted_mid + tail
