"""Read-only DFIR tool registry backed by ``ForensicStore``."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from submission_agent.harness.pruner import PrunedToolResult, ToolResultPruner
from submission_agent.schema import NormalizedEvent
from submission_agent.store import ForensicStore

ToolHandler = Callable[[dict[str, Any]], list[NormalizedEvent] | dict[str, Any] | str]


@dataclass(frozen=True, slots=True)
class ToolSpec:
    name: str
    signature: str
    description: str
    handler: ToolHandler


class ForensicToolRegistry:
    """Compact registry of read-only forensic tools for bounded agent investigation."""

    def __init__(
        self,
        store: ForensicStore,
        pruner: ToolResultPruner | None = None,
    ) -> None:
        self.store = store
        self.pruner = pruner or ToolResultPruner()
        self._tools: dict[str, ToolSpec] = {}
        self._register_defaults()

    def register(self, spec: ToolSpec) -> None:
        self._tools[spec.name] = spec

    def tool_names(self) -> list[str]:
        return sorted(self._tools)

    def describe_for_prompt(self) -> str:
        lines = ["Available read-only forensic tools:"]
        for name in sorted(self._tools):
            spec = self._tools[name]
            lines.append(f"- {spec.name}({spec.signature}): {spec.description}")
        return "\n".join(lines)

    def execute(self, name: str, args: dict[str, Any] | None = None) -> PrunedToolResult:
        spec = self._tools.get(name)
        if spec is None:
            return PrunedToolResult(
                text=f"[error] unknown tool {name!r}; available={self.tool_names()}",
                total_items=0,
                kept_items=0,
                observed_ids=[],
                truncated=False,
            )
        safe_args = args if isinstance(args, dict) else {}
        try:
            raw_result = spec.handler(safe_args)
        except Exception as exc:
            return PrunedToolResult(
                text=f"[error] tool {name} failed: {type(exc).__name__}: {exc}",
                total_items=0,
                kept_items=0,
                observed_ids=[],
                truncated=False,
            )
        if isinstance(raw_result, str):
            return self.pruner.prune_text(raw_result)
        if isinstance(raw_result, dict):
            return self.pruner.prune_json(raw_result)
        return self.pruner.prune_events(raw_result)

    def _register_defaults(self) -> None:
        self.register(
            ToolSpec(
                name="get_scenario_overview",
                signature="",
                description="Return compact summary of hosts, log source counts, rare process images, and rare external IPs.",
                handler=lambda _args: self.store.get_scenario_overview_text(),
            )
        )
        self.register(
            ToolSpec(
                name="query_file_activity",
                signature="host: str, path_substr: str, after_ts?: float",
                description="Trace subsequent module loads, executions, or reads of a dropped binary/DLL/script across PIDs.",
                handler=self._handle_file_activity,
            )
        )
        self.register(
            ToolSpec(
                name="query_process_tree",
                signature='host: str, pid: str, anchor_ts?: float, max_depth?: int',
                description="Trace parent/descendant PIDs and all lifecycle events (create, module load, file, flow, terminate) on a host.",
                handler=self._handle_process_tree,
            )
        )
        self.register(
            ToolSpec(
                name="query_cross_source_siblings",
                signature="physical_ids: list[str], window_seconds?: float",
                description="Find matching records of the same action across eCAR, Sysmon, WinSec, Syslog, and Zeek.",
                handler=self._handle_cross_source,
            )
        )
        self.register(
            ToolSpec(
                name="query_host_timeline",
                signature="host: str, center_ts: float, window_seconds?: float, user?: str, event_type_prefix?: str",
                description="Inspect surrounding host activity (e.g., preceding logins, follow-up commands) within a time window.",
                handler=self._handle_host_timeline,
            )
        )
        self.register(
            ToolSpec(
                name="query_network_flow",
                signature="ip?: str, uid?: str, port?: str, center_ts?: float, window_seconds?: float",
                description="Correlate host outbound flows with Zeek conn/dns/http/ssl/files/x509 logs.",
                handler=self._handle_network_flow,
            )
        )
        self.register(
            ToolSpec(
                name="search_events",
                signature="query: str, host?: str, source_type?: str, limit?: int",
                description="Substring search across command_line, image_path, target_path, domain, url, user, and summary.",
                handler=self._handle_search_events,
            )
        )

    def _handle_file_activity(self, args: dict[str, Any]) -> list[NormalizedEvent]:
        host = str(args.get("host", "")).strip()
        path_substr = str(args.get("path_substr", "")).strip()
        after_ts = _opt_float(args.get("after_ts"))
        limit = max(5, min(50, int(args.get("limit", 30))))
        return self.store.query_file_activity(host, path_substr, after_ts=after_ts, limit=limit)

    def _handle_process_tree(self, args: dict[str, Any]) -> list[NormalizedEvent]:
        host = str(args.get("host", "")).strip()
        pid = str(args.get("pid", "")).strip()
        anchor = _opt_float(args.get("anchor_ts"))
        depth = max(1, min(4, int(args.get("max_depth", 3))))
        return self.store.query_process_tree(host, pid, anchor_ts=anchor, max_depth=depth)

    def _handle_cross_source(self, args: dict[str, Any]) -> list[NormalizedEvent]:
        raw_ids = args.get("physical_ids", [])
        if isinstance(raw_ids, str):
            raw_ids = [raw_ids]
        ids = [str(i) for i in raw_ids[:10] if i]
        window = max(1.0, min(60.0, float(args.get("window_seconds", 5.0))))
        seeds = self.store.get_events_by_ids(ids)
        combined: list[NormalizedEvent] = []
        for pid in ids:
            evt = seeds.get(pid)
            if evt is not None:
                combined.append(evt)
                combined.extend(
                    self.store.query_cross_source_siblings(evt, window_seconds=window, limit=10)
                )
        return combined

    def _handle_host_timeline(self, args: dict[str, Any]) -> list[NormalizedEvent]:
        host = str(args.get("host", "")).strip()
        center_ts = _opt_float(args.get("center_ts"))
        if not host or center_ts is None:
            return []
        window = max(5.0, min(1800.0, float(args.get("window_seconds", 120.0))))
        user = str(args.get("user", "")).strip()
        et_prefix = str(args.get("event_type_prefix", "")).strip()
        return self.store.query_host_timeline(
            host,
            center_ts,
            window_seconds=window,
            user=user,
            event_type_prefix=et_prefix,
            limit=50,
        )

    def _handle_network_flow(self, args: dict[str, Any]) -> list[NormalizedEvent]:
        ip = str(args.get("ip", "")).strip()
        uid = str(args.get("uid", "")).strip()
        port = str(args.get("port", "")).strip()
        center_ts = _opt_float(args.get("center_ts"))
        window = max(5.0, min(1800.0, float(args.get("window_seconds", 60.0))))
        return self.store.query_network_flow(
            ip=ip,
            uid=uid,
            port=port,
            center_ts=center_ts,
            window_seconds=window,
            limit=40,
        )

    def _handle_search_events(self, args: dict[str, Any]) -> list[NormalizedEvent]:
        query = str(args.get("query", "")).strip()
        host = str(args.get("host", "")).strip()
        source_type = str(args.get("source_type", "")).strip()
        limit = max(5, min(60, int(args.get("limit", 30))))
        return self.store.search_events(query, host=host, source_type=source_type, limit=limit)


def _opt_float(val: Any) -> float | None:
    if val is None or val == "":
        return None
    try:
        return float(val)
    except (TypeError, ValueError):
        return None
