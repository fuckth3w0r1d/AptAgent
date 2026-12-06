from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from submission_agent.tools.basket import EvidenceBasket

_SHOWN_ALIAS_RE = re.compile(
    r"^[ \t]*(?:\[E([0-9]+)\]|E([0-9]+)[ \t]*\|"
    r"|read_event_detail\([ \t]*E([0-9]+)[ \t]*\)[ \t]*\|[ \t]*chars=[1-9][0-9]*)",
    re.MULTILINE | re.IGNORECASE,
)
_CLUSTER_LIST = r"C[0-9]+(?:[ \t]*,[ \t]*C[0-9]+)*"
_SHOWN_CLUSTER_RE = re.compile(
    rf"\[({_CLUSTER_LIST})(?:[ \t]+[^\]\r\n]*)?\]"
    r"|\binspect_cluster\([ \t]*(C[0-9]+)\b"
    r"|\[GRAPH_LINK\][ \t]*(C[0-9]+)[ \t]*<->[ \t]*(C[0-9]+)\b"
    rf"|\b(?:related_clusters|clusters?|cluster_ids?|cids?)(?:[ \t]*[:=][ \t]*|[ \t]+)({_CLUSTER_LIST})\b",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class ToolSpec:
    name: str
    signature: str
    description: str
    handler: Callable[[dict[str, Any]], tuple[str, int, int]]
    required_args: tuple[str, ...] = ()
    key_normalizer: Callable[[dict[str, Any]], dict[str, Any]] | None = None


@dataclass(slots=True)
class ToolBatchResult:
    rendered_text: str
    executed_calls: int
    cached_calls: int
    errors: list[str] = field(default_factory=list)
    shown_aliases: set[str] = field(default_factory=set)


class ToolRegistry:
    def __init__(self, basket: EvidenceBasket) -> None:
        self.basket = basket
        self._specs: dict[str, ToolSpec] = {}
        self.default_cache: dict[str, str] = {}

    def register(self, spec: ToolSpec) -> None:
        self._specs[spec.name.strip().lower()] = spec

    def tool_names(self) -> list[str]:
        return list(self._specs.keys())

    def _canonical_cache_key(self, spec: ToolSpec, raw_args: dict[str, Any]) -> str:
        if spec.key_normalizer is not None:
            norm = spec.key_normalizer(raw_args)
        else:
            norm = {
                str(k).strip().lower(): (v.strip().lower() if isinstance(v, str) else v)
                for k, v in raw_args.items()
            }
        return f"{spec.name}:{json.dumps(norm, sort_keys=True, ensure_ascii=False, default=str)}"

    def execute_batch(
        self,
        calls: Any,
        *,
        allowed_tools: set[str] | None = None,
        max_calls: int = 4,
        max_total_chars: int = 16000,
        query_cache: dict[str, str] | None = None,
    ) -> ToolBatchResult:
        if not isinstance(calls, list) or not calls:
            return ToolBatchResult("No valid tool calls provided.", 0, 0)

        capped_calls = calls[:max_calls]
        total_batch_calls = len(capped_calls)
        cache = self.default_cache if query_cache is None else query_cache
        blocks: list[str] = []
        errors: list[str] = []
        batch_aliases: set[str] = set()
        total_chars = 0
        executed = 0
        cached = 0

        for idx, raw_call in enumerate(capped_calls, start=1):
            if not isinstance(raw_call, dict):
                continue
            tool_name = str(raw_call.get("tool") or raw_call.get("name") or "").strip().lower()
            raw_args = raw_call.get("args") if isinstance(raw_call.get("args"), dict) else {}
            if not raw_args:
                raw_args = {k: v for k, v in raw_call.items() if k not in {"tool", "name", "args"}}

            if allowed_tools is not None and tool_name not in allowed_tools:
                msg = f"[Call {idx}: {tool_name}] error: tool not permitted in this stage."
                blocks.append(msg)
                errors.append(msg)
                continue

            spec = self._specs.get(tool_name)
            if spec is None:
                avail = ", ".join(self._specs.keys())
                msg = f"[Call {idx}: {tool_name}] error: unknown tool. Available tools: {avail}."
                blocks.append(msg)
                errors.append(msg)
                continue

            missing = [req for req in spec.required_args if not raw_args.get(req)]
            if missing:
                msg = f"[Call {idx}: {tool_name}] error: missing required arg(s): {', '.join(missing)}."
                blocks.append(msg)
                errors.append(msg)
                continue

            remaining_budget = max_total_chars - total_chars
            if remaining_budget <= 120:
                blocks.append(f"[Call {idx}: {tool_name}] omitted due to turn output budget ({max_total_chars} chars).")
                break
            remaining_calls = max(1, total_batch_calls - (idx - 1))
            per_call_cap = max(3000, remaining_budget // remaining_calls)
            call_limit = min(remaining_budget, per_call_cap)

            cache_key = self._canonical_cache_key(spec, raw_args)
            if cache_key in cache:
                cached += 1
                blocks.append(f"[Call {idx}: {tool_name}] DUPLICATE QUERY SKIPPED (already returned earlier).")
                continue

            prev_disc_c = set(self.basket.discovered_cluster_ids)
            prev_disc_e = set(self.basket.discovered_event_ids)
            prev_vis_c = set(self.basket.visible_cluster_ids)
            prev_insp_c = set(self.basket.inspected_cluster_ids)
            prev_pids = set(self.basket.pid_to_alias.keys())

            handler_failed = False
            try:
                out_text, _, _ = spec.handler(raw_args)
            except Exception as err:
                handler_failed = True
                out_text = f"{tool_name} error: {err}"
                errors.append(out_text)

            executed += 1
            truncated = len(out_text) > call_limit
            shown_prefix = out_text
            if truncated:
                cut_limit = max(40, call_limit - 44)
                nl_pos = out_text.rfind("\n", 0, cut_limit)
                shown_prefix = out_text[:nl_pos] if nl_pos > 40 else out_text[:cut_limit]
            alias_text = shown_prefix
            if tool_name == "read_event_detail":
                # The body is the original log. Only its tool-generated header
                # identifies the record, and a header alone shows no evidence.
                header, _, body = shown_prefix.partition("\n")
                alias_text = header if body.strip() else ""
            shown_aliases = set()
            if not handler_failed:
                for groups in _SHOWN_ALIAS_RE.findall(alias_text):
                    digits = next(g for g in groups if g)
                    alias = "E" + (digits.lstrip("0") or "0")
                    if alias in self.basket.alias_to_pid:
                        shown_aliases.add(alias)
                batch_aliases.update(shown_aliases)
            if truncated:
                shown_pids = {
                    self.basket.alias_to_pid[a]
                    for a in shown_aliases
                    if a in self.basket.alias_to_pid
                }
                shown_cids: set[str] = set()
                for match in _SHOWN_CLUSTER_RE.finditer(shown_prefix):
                    for field in match.groups():
                        if field:
                            shown_cids.update("C" + tok.strip()[1:].lstrip("0").zfill(3) for tok in field.split(","))
                for pid in list(self.basket.pid_to_alias.keys()):
                    if pid not in prev_pids and pid not in shown_pids:
                        alias = self.basket.pid_to_alias.pop(pid, None)
                        if alias is not None:
                            self.basket.alias_to_pid.pop(alias, None)
                        self.basket.discovered_event_ids.discard(pid)
                for pid in list(self.basket.discovered_event_ids - prev_disc_e):
                    if pid not in shown_pids:
                        self.basket.discovered_event_ids.discard(pid)
                for cid in list(self.basket.discovered_cluster_ids - prev_disc_c):
                    if cid not in shown_cids:
                        self.basket.discovered_cluster_ids.discard(cid)
                        if cid not in prev_vis_c:
                            self.basket.visible_cluster_ids.discard(cid)
                for cid in list(self.basket.inspected_cluster_ids - prev_insp_c):
                    c_obj = self.basket.graph.get_cluster(cid)
                    if c_obj is None:
                        self.basket.inspected_cluster_ids.discard(cid)
                        continue
                    shown_cnt = len(shown_pids & set(c_obj.event_ids))
                    min_needed = min(6, len(c_obj.event_ids))
                    if c_obj.event_ids and shown_cnt < min_needed:
                        self.basket.inspected_cluster_ids.discard(cid)
                out_text = shown_prefix + "\n  ... [truncated at batch char limit]"
            elif not handler_failed:
                cache[cache_key] = out_text

            blocks.append(f"[Call {idx}]\n{out_text}")
            total_chars += len(out_text)

        return ToolBatchResult(
            rendered_text="\n\n".join(blocks) if blocks else "No valid tool calls executed.",
            executed_calls=executed,
            cached_calls=cached,
            errors=errors,
            shown_aliases=batch_aliases,
        )
