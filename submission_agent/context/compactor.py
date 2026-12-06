from __future__ import annotations

import re
from typing import Protocol


class _LedgerView(Protocol):
    def cited_aliases(self) -> set[str]: ...
    def render_compact_summary(self, *, max_items: int = 12) -> str: ...


_ALIAS_IN_LINE_RE = re.compile(r"\bE\d+\b")
_LEDGER_MEMORY_RE = re.compile(r"<LEDGER_MEMORY>.*?</LEDGER_MEMORY>", re.DOTALL)
_LEAD_BLOCK_RE = re.compile(r"<INITIAL_LEAD_EVIDENCE>.*?</INITIAL_LEAD_EVIDENCE>", re.DOTALL)
_PRIORITY_MARKERS = (
    "RULE:",
    "NEW_BIN",
    "[GRAPH_LINK]",
    "[SLOW_BRIDGE]",
    "PERIODIC_BG",
    "inspect_cluster(",
    "get_entity_baseline(",
    "read_event_detail(",
    "=== LEAD ",
)


def _collapse_card_region(content: str, cited_aliases: set[str], max_chars: int) -> str:
    if len(content) <= max_chars:
        return content
    lines = content.splitlines()
    kept: list[str] = []
    used = 0
    card_count = 0
    omitted = 0
    has_closing_telemetry = False
    for line in lines:
        if line.strip() == "</TELEMETRY_DATA>":
            has_closing_telemetry = True
            continue
        is_card = line.startswith("[C")
        if not is_card:
            if used + len(line) + 1 <= max_chars - 160 or line.startswith(("Scenario:", "<TELEMETRY_DATA>")):
                kept.append(line)
                used += len(line) + 1
            else:
                omitted += 1
            continue
        card_count += 1
        has_cited = bool(cited_aliases and any(tok in cited_aliases for tok in _ALIAS_IN_LINE_RE.findall(line)))
        is_priority = card_count <= 12 or has_cited or "NEW_BIN" in line or "rules=" in line
        if is_priority and used + len(line) + 1 <= max_chars - 140:
            kept.append(line)
            used += len(line) + 1
        else:
            omitted += 1
    if omitted > 0:
        kept.append(
            f"... [collapsed {omitted} lower-priority initial cards after Turn 1; use list_clusters/inspect_cluster if needed]"
        )
    if has_closing_telemetry:
        kept.append("</TELEMETRY_DATA>")
    return "\n".join(kept)


def _collapse_initial_cards(content: str, cited_aliases: set[str], max_chars: int = 6000) -> str:
    if len(content) <= max_chars:
        return content
    lead_match = _LEAD_BLOCK_RE.search(content)
    if lead_match is None:
        return _collapse_card_region(content, cited_aliases, max_chars)
    before = content[: lead_match.start()].rstrip("\n")
    lead_block = lead_match.group(0)
    after = content[lead_match.end() :].lstrip("\n")
    sep_len = 2 + (2 if after else 0)
    rem_budget = max_chars - len(lead_block) - len(after) - sep_len
    card_budget = max(min(max_chars, 2400), rem_budget)
    collapsed_before = _collapse_card_region(before, cited_aliases, card_budget)
    parts = [part for part in (collapsed_before, lead_block, after) if part]
    return "\n\n".join(parts)


def _strip_ledger_memory(text: str) -> str:
    if "<LEDGER_MEMORY>" not in text:
        return text
    cleaned = _LEDGER_MEMORY_RE.sub("", text)
    return re.sub(r"\n{3,}", "\n\n", cleaned).strip()


def _compact_tool_message(text: str, cited_aliases: set[str], max_block_chars: int) -> str:
    if len(text) <= max_block_chars:
        return text
    lines = text.splitlines()
    selected_indices: set[int] = set()
    normal_indices: list[int] = []
    used = 0
    eff_cap = max(200, max_block_chars - 104)
    for idx, line in enumerate(lines):
        is_header = line.startswith(
            (
                "[Call ",
                "<TOOL_OUTPUT>",
                "</TOOL_OUTPUT>",
                "<INITIAL_LEAD_EVIDENCE>",
                "</INITIAL_LEAD_EVIDENCE>",
                "Ledger ",
            )
        )
        has_cited = bool(cited_aliases and any(tok in cited_aliases for tok in _ALIAS_IN_LINE_RE.findall(line)))
        has_marker = any(m in line for m in _PRIORITY_MARKERS)
        if is_header or has_cited or has_marker:
            if used + len(line) + 1 <= eff_cap:
                selected_indices.add(idx)
                used += len(line) + 1
        else:
            normal_indices.append(idx)
    for idx in normal_indices:
        if eff_cap - used < 40:
            break
        line = lines[idx]
        if used + len(line) + 1 <= eff_cap:
            selected_indices.add(idx)
            used += len(line) + 1
    kept = [lines[idx] for idx in range(len(lines)) if idx in selected_indices]
    omitted = len(lines) - len(selected_indices)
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
    head: list[dict[str, str]] = []
    for idx, m in enumerate(messages[:2]):
        cleaned_h = _strip_ledger_memory(str(m.get("content", "")))
        if idx == 1 and len(messages) > 4 and len(cleaned_h) > 6500:
            cleaned_h = _collapse_initial_cards(cleaned_h, cited, max_chars=6000)
        head.append({"role": m.get("role", "user"), "content": cleaned_h})
    tail = [
        {"role": m.get("role", "user"), "content": _strip_ledger_memory(str(m.get("content", "")))}
        for m in messages[-2:]
    ]
    middle: list[dict[str, str]] = []
    for m in messages[2:-2]:
        role = m.get("role", "user")
        raw_content = str(m.get("content", ""))
        cleaned = _strip_ledger_memory(raw_content)
        if role == "user" and not cleaned and "<LEDGER_MEMORY>" in raw_content:
            continue
        middle.append({"role": role, "content": cleaned})

    ledger_summary = ledger.render_compact_summary() if ledger is not None else ""
    memory_block = f"<LEDGER_MEMORY>\n{ledger_summary}\n</LEDGER_MEMORY>" if ledger_summary else ""
    fixed_chars = (
        sum(len(m["content"]) for m in head)
        + sum(len(m["content"]) for m in tail)
        + sum(min(len(m["content"]), 700) for m in middle if m["role"] == "assistant")
        + len(memory_block)
    )
    user_mid_count = sum(1 for m in middle if m["role"] != "assistant")
    mid_budget = max(4500, max_total_chars - fixed_chars)
    per_msg = max(800, mid_budget // max(1, user_mid_count))

    compacted_mid: list[dict[str, str]] = []
    for m in middle:
        role = m["role"]
        content = m["content"]
        if role == "assistant":
            compacted_mid.append({"role": role, "content": content[: min(len(content), 700)]})
        else:
            compacted_mid.append({"role": role, "content": _compact_tool_message(content, cited, per_msg)})

    if memory_block:
        if compacted_mid and compacted_mid[-1]["role"] == "user":
            prev = compacted_mid[-1]["content"]
            compacted_mid[-1] = {
                "role": "user",
                "content": f"{prev}\n\n{memory_block}" if prev else memory_block,
            }
        elif len(tail) >= 2 and tail[1]["role"] == "user":
            prev = tail[1]["content"]
            tail[1] = {
                "role": "user",
                "content": f"{memory_block}\n\n{prev}" if prev else memory_block,
            }
        elif tail and tail[-1]["role"] == "user":
            prev = tail[-1]["content"]
            tail[-1] = {
                "role": "user",
                "content": f"{memory_block}\n\n{prev}" if prev else memory_block,
            }

    return head + compacted_mid + tail
