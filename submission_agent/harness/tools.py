from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from submission_agent.harness.pruner import PrunedToolResult, ToolResultPruner
from submission_agent.parsers.common import normalize_host, parse_iso_timestamp
from submission_agent.schema import NormalizedEvent
from submission_agent.store import ForensicStore

ToolHandler = Callable[
    [dict[str, Any]],
    list[NormalizedEvent] | dict[str, Any] | str | PrunedToolResult,
]


@dataclass(frozen=True, slots=True)
class ToolSpec:
    name: str
    signature: str
    description: str
    handler: ToolHandler


class ForensicToolRegistry:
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
        if isinstance(raw_result, PrunedToolResult):
            return raw_result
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
                description="Return compact summary of hosts (with private IPs), log source counts, rare process images, and rare external IPs.",
                handler=lambda _args: self.store.get_scenario_overview_text(),
            )
        )
        self.register(
            ToolSpec(
                name="inspect_modality",
                signature="modality: 'web'|'smtp'|'security'|'persistence'|'auth'|'network'|'bash', host?: str, limit?: int",
                description="Inspect notable anomalies in a specific log modality across the scenario (or one host): web exploits/webshells, SMTP phishing, high-value WinSec/Sysmon security events, persistence artifacts, external/explicit-cred logins, unusual network/SMB/DCE-RPC/Kerberos flows, or non-trivial bash/sudo commands.",
                handler=self._handle_inspect_modality,
            )
        )
        self.register(
            ToolSpec(
                name="get_entity_baseline",
                signature="image_path?: str, target_path?: str, dst_ip?: str, domain?: str, host?: str",
                description="Check scenario-wide frequency, host spread, time span, and periodicity of a binary, DLL/file, IP, or domain to separate rare attacks from routine admin noise.",
                handler=self._handle_entity_baseline,
            )
        )
        self.register(
            ToolSpec(
                name="query_lateral_links",
                signature="host: str, after_ts?: str|float, before_ts?: str|float, user?: str",
                description="Inspect outbound/inbound internal lateral connections (SMB/WinRM/WMI/RDP/SSH) and non-machine remote authentications involving a host.",
                handler=self._handle_lateral_links,
            )
        )
        self.register(
            ToolSpec(
                name="query_file_activity",
                signature="host: str, path_substr: str, after_ts?: str|float",
                description="Trace subsequent module loads, executions, or reads of a dropped binary/DLL/script across PIDs (after_ts accepts ISO-8601 or epoch).",
                handler=self._handle_file_activity,
            )
        )
        self.register(
            ToolSpec(
                name="query_process_tree",
                signature="host: str, pid: str, anchor_ts?: str|float, max_depth?: int",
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
                signature="host: str, center_ts: str|float, window_seconds?: float, user?: str, event_type_prefix?: str",
                description="Inspect surrounding host activity (preceding logins, follow-up commands) around an ISO-8601 or epoch timestamp.",
                handler=self._handle_host_timeline,
            )
        )
        self.register(
            ToolSpec(
                name="query_network_flow",
                signature="ip?: str, uid?: str, port?: str, center_ts?: str|float, window_seconds?: float",
                description="Correlate host outbound flows with Zeek conn/dns/http/ssl/files/x509 logs (center_ts optional, accepts ISO-8601 or epoch).",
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
        self.register(
            ToolSpec(
                name="run_sql",
                signature="query: str, limit?: int",
                description=(
                    "Execute a read-only SELECT/WITH SQL query on table 'events' "
                    "(cols: physical_id, source_type, ts [Unix epoch float; use unixepoch('ISO') for time filters], "
                    "host, event_type, action, user, pid, ppid, image_path, parent_image, command_line, "
                    "target_path, src_ip, src_port, dst_ip, dst_port, domain, url, uid, logon_type, "
                    "granted_access, details, summary)."
                ),
                handler=self._handle_run_sql,
            )
        )

    def _handle_inspect_modality(self, args: dict[str, Any]) -> list[NormalizedEvent] | PrunedToolResult:
        modality = str(args.get("modality", "")).strip().lower()
        host = normalize_host(str(args.get("host", ""))) if args.get("host") else ""
        limit = max(5, min(40, int(args.get("limit", 25))))
        valid = {"web", "smtp", "security", "persistence", "auth", "network", "bash"}
        if modality not in valid:
            return PrunedToolResult(
                text=f"[error] invalid modality={modality!r}; choose one of {sorted(valid)}",
                total_items=0,
                kept_items=0,
                observed_ids=[],
                truncated=False,
            )
        events = self.store.query_modality(modality, host=host, limit=limit)
        if not events and host:
            return PrunedToolResult(
                text=f"(no notable {modality} events on host={host}; omit host to inspect scenario-wide)",
                total_items=0,
                kept_items=0,
                observed_ids=[],
                truncated=False,
            )
        if not events:
            return PrunedToolResult(
                text=f"(no notable {modality} events found in this scenario)",
                total_items=0,
                kept_items=0,
                observed_ids=[],
                truncated=False,
            )
        return events

    def _handle_entity_baseline(self, args: dict[str, Any]) -> dict[str, Any]:
        return self.store.query_entity_baseline(
            host=normalize_host(str(args.get("host", ""))),
            image_path=str(args.get("image_path", "")).strip(),
            target_path=str(args.get("target_path", "")).strip(),
            dst_ip=str(args.get("dst_ip", "")).strip(),
            domain=str(args.get("domain", "")).strip(),
        )

    def _handle_lateral_links(self, args: dict[str, Any]) -> list[NormalizedEvent] | PrunedToolResult:
        host = normalize_host(str(args.get("host", "")))
        after_ts = _opt_timestamp(args.get("after_ts"))
        before_ts = _opt_timestamp(args.get("before_ts"))
        user = str(args.get("user", "")).strip()
        limit = max(5, min(20, int(args.get("limit", 16))))
        events = self.store.query_lateral_links(
            host, after_ts=after_ts, before_ts=before_ts, user=user, limit=limit
        )
        if not events and (after_ts is not None or before_ts is not None):
            events = self.store.query_lateral_links(host, user=user, limit=limit)
        if not events:
            return PrunedToolResult(
                text=f"(no lateral links matched for host={host}; empty result does not rule out single-host compromise or non-standard ports)",
                total_items=0,
                kept_items=0,
                observed_ids=[],
                truncated=False,
            )
        return events

    def _handle_file_activity(self, args: dict[str, Any]) -> list[NormalizedEvent] | PrunedToolResult:
        host = normalize_host(str(args.get("host", "")))
        path_substr = str(args.get("path_substr", "")).strip()
        after_ts = _opt_timestamp(args.get("after_ts"))
        limit = max(5, min(50, int(args.get("limit", 30))))
        events = self.store.query_file_activity(host, path_substr, after_ts=after_ts, limit=limit)
        if not events and ("\\" in path_substr or "/" in path_substr):
            basename = path_substr.replace("\\", "/").rsplit("/", 1)[-1]
            if len(basename) >= 4:
                events = self.store.query_file_activity(host, basename, after_ts=after_ts, limit=limit)
        if not events and after_ts is not None:
            events = self.store.query_file_activity(host, path_substr, after_ts=None, limit=limit)
        if not events:
            return PrunedToolResult(
                text=f"(no file activity matched path_substr={path_substr!r} on host={host}; try a shorter filename stem or omit after_ts before assuming absent)",
                total_items=0,
                kept_items=0,
                observed_ids=[],
                truncated=False,
            )
        return events

    def _handle_process_tree(self, args: dict[str, Any]) -> list[NormalizedEvent]:
        host = normalize_host(str(args.get("host", "")))
        pid = str(args.get("pid", "")).strip()
        anchor = _opt_timestamp(args.get("anchor_ts"))
        depth = max(1, min(4, int(args.get("max_depth", 3))))
        events = self.store.query_process_tree(host, pid, anchor_ts=anchor, max_depth=depth)
        if not events and anchor is not None:
            events = self.store.query_process_tree(host, pid, anchor_ts=None, max_depth=depth)
        return events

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

    def _handle_host_timeline(self, args: dict[str, Any]) -> list[NormalizedEvent] | PrunedToolResult:
        host = normalize_host(str(args.get("host", "")))
        center_ts = _opt_timestamp(args.get("center_ts"))
        if not host or center_ts is None:
            return []
        window = max(5.0, min(1800.0, float(args.get("window_seconds", 120.0))))
        user = str(args.get("user", "")).strip()
        et_prefix = str(args.get("event_type_prefix", "")).strip()
        events = self.store.query_host_timeline(
            host,
            center_ts,
            window_seconds=window,
            user=user,
            event_type_prefix=et_prefix,
            limit=50,
        )
        if not events and user and ("\\" in user or "/" in user):
            short_user = user.replace("\\", "/").rsplit("/", 1)[-1]
            events = self.store.query_host_timeline(
                host,
                center_ts,
                window_seconds=window,
                user=short_user,
                event_type_prefix=et_prefix,
                limit=50,
            )
        if not events:
            cnt, min_ts, max_ts = self.store.query_host_time_range(host)
            span = (
                f"{_fmt_ts(min_ts)}..{_fmt_ts(max_ts)}"
                if (min_ts is not None and max_ts is not None)
                else "none"
            )
            return PrunedToolResult(
                text=(
                    f"(no events in window on host={host} [total_host_events={cnt}, range={span}]; "
                    "broaden window_seconds or omit user/event_type_prefix before treating absence as benign)"
                ),
                total_items=0,
                kept_items=0,
                observed_ids=[],
                truncated=False,
            )
        return events

    def _handle_network_flow(self, args: dict[str, Any]) -> list[NormalizedEvent]:
        ip = str(args.get("ip", "")).strip()
        uid = str(args.get("uid", "")).strip()
        port = str(args.get("port", "")).strip()
        center_ts = _opt_timestamp(args.get("center_ts"))
        window = max(5.0, min(1800.0, float(args.get("window_seconds", 60.0))))
        return self.store.query_network_flow(
            ip=ip,
            uid=uid,
            port=port,
            center_ts=center_ts,
            window_seconds=window,
            limit=40,
        )

    def _handle_search_events(self, args: dict[str, Any]) -> list[NormalizedEvent] | PrunedToolResult:
        query = str(args.get("query", "")).strip()
        host = normalize_host(str(args.get("host", ""))) if args.get("host") else ""
        source_type = str(args.get("source_type", "")).strip()
        limit = max(5, min(60, int(args.get("limit", 30))))
        events = self.store.search_events(query, host=host, source_type=source_type, limit=limit)
        if not events and (host or source_type):
            return PrunedToolResult(
                text=(
                    f"(no events matched query={query!r} with host={host!r} source_type={source_type!r}; "
                    "retry with fewer filters or shorter token before assuming absent)"
                ),
                total_items=0,
                kept_items=0,
                observed_ids=[],
                truncated=False,
            )
        return events

    def _handle_run_sql(self, args: dict[str, Any]) -> PrunedToolResult:
        query = str(args.get("query", "")).strip()
        limit = max(1, min(self.pruner.max_rows, int(args.get("limit", self.pruner.max_rows))))
        cols, rows, sql_truncated = self.store.run_readonly_sql(query, limit=limit)
        if not rows:
            return PrunedToolResult(
                text="(no matching rows; verify column names/time bounds before assuming absence)",
                total_items=0,
                kept_items=0,
                observed_ids=[],
                truncated=False,
            )

        pid_col_idx = next(
            (i for i, col in enumerate(cols) if col.lower() == "physical_id"),
            None,
        )
        lines: list[str] = []
        observed_ids: list[str] = []
        seen_ids: set[str] = set()
        char_count = 0
        truncated = sql_truncated

        for row in rows:
            parts = [
                f"{col}={val}"
                for col, val in zip(cols, row, strict=False)
                if val is not None and val != ""
            ]
            line = " | ".join(parts)
            if len(line) > self.pruner.max_line_chars:
                line = line[: self.pruner.max_line_chars - 3] + "..."
            if lines and char_count + len(line) + 1 > self.pruner.max_total_chars:
                truncated = True
                break
            lines.append(line)
            char_count += len(line) + 1
            if pid_col_idx is not None:
                val = row[pid_col_idx]
                if isinstance(val, str) and val and val not in seen_ids:
                    seen_ids.add(val)
                    observed_ids.append(val)

        if truncated:
            lines.append(f"[truncated: showing {len(lines)} rows]")

        return PrunedToolResult(
            text="\n".join(lines),
            total_items=len(rows) + (1 if sql_truncated else 0),
            kept_items=len(lines) - (1 if truncated else 0),
            observed_ids=observed_ids,
            truncated=truncated,
        )


def _fmt_ts(ts: float) -> str:
    try:
        return datetime.fromtimestamp(ts, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return str(ts)


def _opt_timestamp(val: Any) -> float | None:
    if val is None or val == "" or isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        num = float(val)
        return num / 1000.0 if abs(num) > 1e12 else num
    text = str(val).strip()
    if not text:
        return None
    try:
        num = float(text)
        return num / 1000.0 if abs(num) > 1e12 else num
    except ValueError:
        return parse_iso_timestamp(text)
