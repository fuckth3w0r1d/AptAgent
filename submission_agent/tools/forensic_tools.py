from __future__ import annotations

import bisect
from collections import Counter, defaultdict
from datetime import UTC, datetime
from typing import Any

from submission_agent.env.baseline import classify_cadence, source_family
from submission_agent.env.graph_builder import ScenarioEntityGraph
from submission_agent.env.models import CONTAINER_BASENAMES
from submission_agent.env.templates import (
    build_entity_key,
    build_image_key,
    build_template_key,
    hash_template,
)
from submission_agent.env.witness_extractor import classify_process_events, cluster_core_ids
from submission_agent.schema import (
    LATERAL_PORTS,
    decode_ps_encoded_command,
    ip_class,
    normalize_alias_token,
    normalize_cluster_id,
    path_basename,
)
from submission_agent.tools.basket import EvidenceBasket
from submission_agent.tools.protocol import ToolBatchResult, ToolRegistry, ToolSpec

_SYS_FILE_PREFIXES = (
    "c:/windows/system32/",
    "c:/windows/syswow64/",
    "c:/windows/winsxs/",
    "/usr/lib/",
    "/lib/",
    "/usr/bin/",
    "/bin/",
)
_HIGH_VALUE_TIMELINE_TYPES = frozenset(
    {
        "eCAR:PROCESS:CREATE",
        "eCAR:USER_SESSION:LOGIN",
        "eCAR:FLOW:CONNECT",
        "eCAR:THREAD:REMOTE_CREATE",
        "eCAR:PROCESS:OPEN",
        "Sysmon:1",
        "Sysmon:3",
        "Sysmon:8",
        "Sysmon:10",
        "Sysmon:11",
        "Sysmon:19",
        "Sysmon:20",
        "Sysmon:21",
        "WinSec:4624",
        "WinSec:4625",
        "WinSec:4648",
        "WinSec:4662",
        "WinSec:4688",
        "WinSec:4697",
        "WinSec:4698",
        "WinSec:4720",
        "WinSec:4728",
        "WinSec:4732",
        "WinSec:4756",
        "WinSec:4769",
        "WinSec:1102",
        "WinSys:7045",
        "WinPS:4104",
        "WinWMI:5861",
        "WinApp:1040",
        "WinApp:1042",
        "WinBits:59",
        "bash_history",
        "auditd:SYSCALL",
        "auditd:EXECVE",
    }
)
_EXTRA_SEARCH_KEYS = (
    "TaskContent",
    "ScriptBlockText",
    "mailfrom",
    "subject",
    "rcptto",
    "certificate.subject",
    "OriginalFileName",
    "Details",
)


def _parse_ts(value: float | int | str | None) -> float | None:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        v = float(value)
        return v / 1000.0 if v > 1e11 else v
    raw = str(value).strip()
    if not raw:
        return None
    try:
        v = float(raw)
        return v / 1000.0 if v > 1e11 else v
    except ValueError:
        pass
    norm = raw.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(norm)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.timestamp()
    except ValueError:
        return None


def _cline_matches_path(field_prefix: str, need: str, cline: str) -> bool:
    if need in cline:
        return True
    if len(cline) < 355:
        return False
    pos = cline.find(field_prefix)
    if pos >= 0:
        seg = cline[pos + len(field_prefix) :]
        return " | " not in seg and len(seg) >= 6 and need.startswith(seg)
    base = need.rsplit("/", 1)[-1]
    return bool(base and len(base) >= 3 and base in cline)


def _format_match_facets(graph: ScenarioEntityGraph, pids: list[str]) -> str:
    host_c: Counter[str] = Counter()
    src_c: Counter[str] = Counter()
    min_ts: float | None = None
    max_ts: float | None = None
    for pid in pids:
        ev = graph.events.get(pid)
        if ev is not None:
            if ev.host:
                host_c[ev.host] += 1
            if ev.source_type:
                src_c[ev.source_type] += 1
            if ev.timestamp is not None:
                if min_ts is None or ev.timestamp < min_ts:
                    min_ts = ev.timestamp
                if max_ts is None or ev.timestamp > max_ts:
                    max_ts = ev.timestamp
            continue
        slot = graph.store.pid_to_slot.get(pid)
        if slot is not None:
            h = graph.store.hosts[graph.store.host_ids[slot]]
            s = graph.store.sources[graph.store.source_ids[slot]]
            ts = graph.store.timestamps[slot]
            if h:
                host_c[h] += 1
            if s:
                src_c[s] += 1
            if ts > 0.0:
                if min_ts is None or ts < min_ts:
                    min_ts = ts
                if max_ts is None or ts > max_ts:
                    max_ts = ts
    parts: list[str] = []
    if host_c:
        parts.append("hosts=" + ",".join(f"{h}:{n}" for h, n in host_c.most_common(5)))
    if src_c:
        parts.append("sources=" + ",".join(f"{s}:{n}" for s, n in src_c.most_common(5)))
    if min_ts is not None and max_ts is not None:
        try:
            t0 = datetime.fromtimestamp(min_ts, tz=UTC).strftime("%H:%M:%S")
            t1 = datetime.fromtimestamp(max_ts, tz=UTC).strftime("%H:%M:%S")
            parts.append(f"span={t0}..{t1}")
        except (OverflowError, OSError, ValueError):
            pass
    return " | ".join(parts)


class ForensicToolbox:
    def __init__(self, graph: ScenarioEntityGraph, basket: EvidenceBasket) -> None:
        self.graph = graph
        self.basket = basket
        self.registry = ToolRegistry(basket)
        self.query_cache = self.registry.default_cache
        self.events_by_host: dict[str, list[tuple[float, str]]] = defaultdict(list)
        self.host_timestamps: dict[str, list[float]] = {}
        self.pid_to_clusters: dict[str, list[str]] = defaultdict(list)
        self.pid_to_proc_key: dict[str, str] = {}
        self.lateral_by_host: dict[str, list[tuple[float, str]]] = defaultdict(list)
        self._build_indexes()
        self._register_tools()

    def _build_indexes(self) -> None:
        for c in self.graph.clusters:
            for pid in c.event_ids:
                self.pid_to_clusters[pid].append(c.cluster_id)

        for pkey, node in self.graph.procs.items():
            for pid in (*node.create_ids, *node.term_ids, *node.action_ids, *node.aux_ids):
                self.pid_to_proc_key[pid] = pkey
            for mev in node.module_events:
                self.pid_to_proc_key[mev.physical_id] = pkey
            for fev in node.flow_events:
                self.pid_to_proc_key[fev.physical_id] = pkey

        for pid, ev in self.graph.events.items():
            ts = ev.timestamp if ev.timestamp is not None else 0.0
            h = (ev.host or "").lower()
            if h:
                self.events_by_host[h].append((ts, pid))
            if self._is_lateral_event(ev):
                if h:
                    self.lateral_by_host[h].append((ts, pid))
                if ev.dst_ip and ip_class(ev.dst_ip) == "int":
                    dst_h = self.graph.resolve_ip_host(ev.dst_ip, ev.timestamp).lower()
                    if dst_h and dst_h != h:
                        self.lateral_by_host[dst_h].append((ts, pid))
                if ev.src_ip and ip_class(ev.src_ip) == "int":
                    src_h = self.graph.resolve_ip_host(ev.src_ip, ev.timestamp).lower()
                    if src_h and src_h != h:
                        self.lateral_by_host[src_h].append((ts, pid))

        for h, rows in self.events_by_host.items():
            rows.sort(key=lambda item: (item[0], item[1]))
            self.host_timestamps[h] = [item[0] for item in rows]

        for rows in self.lateral_by_host.values():
            rows.sort(key=lambda item: (item[0], item[1]))

    def _register_tools(self) -> None:
        self.registry.register(
            ToolSpec(
                name="inspect_cluster",
                signature='inspect_cluster(cluster_id, offset=0, limit=40, include_ambient=false)',
                description="Inspect core witness events inside any candidate cluster C### (set include_ambient=true to view ambient DLL/flow background).",
                handler=lambda a: self.inspect_cluster(
                    cluster_id=str(a.get("cluster_id") or a.get("id") or ""),
                    offset=int(a.get("offset", 0) or 0),
                    limit=int(a.get("limit", 40) or 40),
                    include_ambient=bool(a.get("include_ambient", False)),
                ),
                key_normalizer=lambda a: {
                    "cluster_id": normalize_cluster_id(a.get("cluster_id") or a.get("id") or ""),
                    "offset": int(a.get("offset", 0) or 0),
                    "limit": int(a.get("limit", 40) or 40),
                    "include_ambient": bool(a.get("include_ambient", False)),
                },
            )
        )
        self.registry.register(
            ToolSpec(
                name="list_clusters",
                signature='list_clusters(host="", modality="", keyword="", limit=25)',
                description="Filter all candidate clusters (including those outside top cards) by host, modality, or keyword.",
                handler=lambda a: self.list_clusters(
                    host=str(a.get("host") or ""),
                    modality=str(a.get("modality") or ""),
                    keyword=str(a.get("keyword") or ""),
                    limit=int(a.get("limit", 25) or 25),
                ),
                key_normalizer=lambda a: {
                    "host": self._resolve_host_key(str(a.get("host") or "")),
                    "modality": str(a.get("modality") or "").strip().lower(),
                    "keyword": str(a.get("keyword") or "").strip().lower(),
                    "limit": int(a.get("limit", 25) or 25),
                },
            )
        )
        self.registry.register(
            ToolSpec(
                name="search_indicator",
                signature='search_indicator(indicator, host="", max_results=30)',
                description="Search across the FULL scenario raw telemetry store and graph for an IP, domain, filename, command token, user, or URL.",
                handler=lambda a: self.search_indicator(
                    indicator=str(a.get("indicator") or a.get("query") or ""),
                    host=str(a.get("host") or ""),
                    max_results=int(a.get("max_results", a.get("limit", 30)) or 30),
                ),
                key_normalizer=lambda a: {
                    "indicator": str(a.get("indicator") or a.get("query") or "").strip().lower(),
                    "host": self._resolve_host_key(str(a.get("host") or "")),
                    "max_results": int(a.get("max_results", a.get("limit", 30)) or 30),
                },
            )
        )
        self.registry.register(
            ToolSpec(
                name="search_host_timeline",
                signature='search_host_timeline(host, center_ts, window_seconds=600, keyword="", source_type="", limit=35)',
                description="Retrieve chronological events on a host around a timestamp from both graph and full zero-loss telemetry store.",
                handler=lambda a: self.search_host_timeline(
                    host=str(a.get("host") or ""),
                    center_ts=a.get("center_ts", a.get("timestamp")),
                    window_seconds=int(a.get("window_seconds", 600) or 600),
                    keyword=str(a.get("keyword") or ""),
                    source_type=str(a.get("source_type") or ""),
                    limit=int(a.get("limit", 35) or 35),
                ),
                key_normalizer=lambda a: {
                    "host": self._resolve_host_key(str(a.get("host") or "")),
                    "center_ts": str(a.get("center_ts", a.get("timestamp")) or "").strip().lower(),
                    "window_seconds": max(10, min(1800, int(a.get("window_seconds", 600) or 600))),
                    "keyword": str(a.get("keyword") or "").strip().lower(),
                    "source_type": str(a.get("source_type") or "").strip().lower(),
                    "limit": max(1, min(35, int(a.get("limit", 35) or 35))),
                },
            )
        )
        self.registry.register(
            ToolSpec(
                name="trace_lateral_links",
                signature='trace_lateral_links(host, start_ts=null, end_ts=null, limit=35)',
                description="Trace logins, SSH/WinRM/SMB/RDP/RPC connections, and cross-host causal bridges touching a host.",
                handler=lambda a: self.trace_lateral_links(
                    host=str(a.get("host") or ""),
                    start_ts=a.get("start_ts"),
                    end_ts=a.get("end_ts"),
                    limit=int(a.get("limit", 35) or 35),
                ),
                key_normalizer=lambda a: {
                    "host": self._resolve_host_key(str(a.get("host") or "")),
                    "start_ts": str(a.get("start_ts") or "").strip().lower(),
                    "end_ts": str(a.get("end_ts") or "").strip().lower(),
                    "limit": int(a.get("limit", 35) or 35),
                },
            )
        )
        self.registry.register(
            ToolSpec(
                name="expand_event_context",
                signature='expand_event_context(alias, limit=30)',
                description="Expand a registered E# event to its parent/child process lineage, Zeek uid/fuid siblings, and file writer provenance.",
                handler=lambda a: self.expand_event_context(
                    alias=str(a.get("alias") or a.get("event_alias") or ""),
                    limit=int(a.get("limit", 30) or 30),
                ),
                key_normalizer=lambda a: {
                    "alias": normalize_alias_token(a.get("alias") or a.get("event_alias") or ""),
                    "limit": int(a.get("limit", 30) or 30),
                },
            )
        )
        self.registry.register(
            ToolSpec(
                name="get_entity_baseline",
                signature='get_entity_baseline(image_path="", target_path="", dst_ip="", domain="", host="")',
                description="Query host/process prevalence, cadence (PERIODIC_BG vs ad-hoc), full-store frequency, and cross-scenario DF to distinguish routine admin ops from real attacks.",
                handler=lambda a: self.get_entity_baseline(
                    image_path=str(a.get("image_path") or ""),
                    target_path=str(a.get("target_path") or ""),
                    dst_ip=str(a.get("dst_ip") or ""),
                    domain=str(a.get("domain") or ""),
                    host=str(a.get("host") or ""),
                ),
                key_normalizer=lambda a: {
                    "image_path": str(a.get("image_path") or "").strip().lower(),
                    "target_path": str(a.get("target_path") or "").strip().lower(),
                    "dst_ip": str(a.get("dst_ip") or "").strip().lower(),
                    "domain": str(a.get("domain") or "").strip().lower(),
                    "host": self._resolve_host_key(str(a.get("host") or "")),
                },
            )
        )
        self.registry.register(
            ToolSpec(
                name="read_event_detail",
                signature='read_event_detail(alias, max_chars=2400)',
                description="Read the full un-truncated raw log record for a registered E# alias (essential for long PowerShell 4104 blocks, 4698 TaskContent XML, or full auditd/Wazuh payloads).",
                handler=lambda a: self.read_event_detail(
                    alias=str(a.get("alias") or a.get("event_alias") or ""),
                    max_chars=int(a.get("max_chars", 2400) or 2400),
                ),
                key_normalizer=lambda a: {
                    "alias": normalize_alias_token(a.get("alias") or a.get("event_alias") or ""),
                    "max_chars": int(a.get("max_chars", 2400) or 2400),
                },
            )
        )

    def _is_lateral_event(self, ev: Any) -> bool:
        et = ev.event_type
        if et in {"eCAR:FLOW:CONNECT", "Sysmon:3"} and ev.dst_port in LATERAL_PORTS and ip_class(ev.dst_ip) == "int":
            return True
        if et in {"WinSec:4624", "WinSec:4625", "WinSec:4648", "WinSec:5140", "WinSec:5145", "eCAR:USER_SESSION:LOGIN"} and ip_class(ev.src_ip) in {"int", "ext"}:
            return True
        if ev.source_type == "syslog" and ev.action.lower() == "sshd":
            return True
        if (
            ev.source_type in {"zeek_conn", "zeek_smb_files", "zeek_smb_mapping", "zeek_dce_rpc", "zeek_ssh", "zeek_rdp"}
            and (ev.dst_port in LATERAL_PORTS or ev.source_type != "zeek_conn")
        ):
            return True
        return any(
            h.rule_id in {"LATERAL_REMOTE_EXEC", "LATERAL_WINRM_SESSION", "LATERAL_SMB_ADMIN_SHARE", "CRED_PTH_SECLOGO"}
            for h in self.graph.rule_hits_by_id.get(ev.physical_id, ())
        )

    def _resolve_host_key(self, raw_host: str) -> str:
        q = self.graph.resolve_host_name(raw_host)
        if not q:
            return ""
        if q in self.events_by_host:
            return q
        is_ipv4 = "." in q and q.replace(".", "").isdigit()
        if is_ipv4:
            ip_host = self.graph.resolve_ip_host(q).strip().lower()
            if ip_host:
                q = self.graph.resolve_host_name(ip_host) or ip_host
                if q in self.events_by_host:
                    return q
                is_ipv4 = "." in q and q.replace(".", "").isdigit()
        if is_ipv4:
            for h in self.graph.store.hosts:
                if h == q:
                    return h
            return q
        short = q.split(".", 1)[0]
        if short in self.events_by_host:
            return short
        for h in self.events_by_host:
            if h.startswith(short) or short in h:
                return h
        for h in self.graph.store.hosts:
            if h == short or short in h:
                return h
        return q

    def _host_matches(self, h_q: str, cand_host: str) -> bool:
        if not h_q:
            return True
        ch = (cand_host or "").strip().lower()
        if not ch:
            return False
        if "." in h_q and h_q.replace(".", "").isdigit():
            return ch == h_q or self.graph.resolve_host_name(ch) == h_q
        return h_q in ch or self.graph.resolve_host_name(ch) == h_q

    def inspect_cluster(
        self,
        *,
        cluster_id: str,
        offset: int = 0,
        limit: int = 40,
        include_ambient: bool = False,
    ) -> tuple[str, int, int]:
        cid = normalize_cluster_id(cluster_id)
        cluster = self.graph.get_cluster(cid)
        if cluster is None:
            return f"inspect_cluster({cluster_id!r}): cluster not found (total clusters={len(self.graph.clusters)}).", 0, 0

        is_hidden = cluster.cluster_id not in self.basket.initial_cluster_ids
        new_c = self.basket.register_visible_clusters([cluster.cluster_id], is_initial=False)

        off = max(0, int(offset))
        lim = max(1, min(40, int(limit)))
        source_ids = cluster.event_ids if include_ambient else cluster_core_ids(cluster)
        total = len(source_ids)
        sliced = source_ids[off : off + lim]
        if total == 0 or off + len(sliced) >= total or (len(sliced) / total) >= 0.70:
            self.basket.mark_inspected(cluster.cluster_id)
        before_ev = len(self.basket.alias_to_pid)
        rule_tags = sorted({h.rule_id for h in cluster.rule_hits})
        amb_note = f" | ambient_omitted={len(cluster.ambient_ids)}" if (not include_ambient and cluster.ambient_ids) else ""
        cad_note = f" | cadence={cluster.cadence_tag}" if cluster.cadence_tag else ""
        header = (
            f"inspect_cluster({cluster.cluster_id}, offset={off}, limit={lim}) | "
            f"hosts={','.join(cluster.hosts)} | showing {off + 1 if sliced else 0}-{off + len(sliced)} of {total} core events{amb_note}{cad_note}"
            + (f" | rules={','.join(rule_tags)}" if rule_tags else "")
            + (" | NEW_BIN" if cluster.has_novel_image else "")
        )
        lines = [header]
        for pid in sliced:
            line = self.basket.format_event_line(
                pid,
                max_len=400,
                is_discovery=is_hidden,
                pid_to_clusters=self.pid_to_clusters,
            )
            if line:
                lines.append("  " + line)
        if off + len(sliced) < total:
            lines.append(f"  ... ({total - (off + len(sliced))} more events; pass offset={off + len(sliced)} to view next page)")
        new_ev = len(self.basket.alias_to_pid) - before_ev
        return "\n".join(lines), new_c, new_ev

    def list_clusters(
        self,
        *,
        host: str = "",
        modality: str = "",
        keyword: str = "",
        limit: int = 25,
    ) -> tuple[str, int, int]:
        h_q = self._resolve_host_key(host)
        m_q = (modality or "").strip().lower()
        k_q = (keyword or "").strip().lower()
        lim = max(1, min(25, int(limit)))

        matched = []
        for c in self.graph.clusters:
            if h_q and not any(self._host_matches(h_q, ch) for ch in c.hosts):
                continue
            if m_q and not any(m_q in cm.lower() for cm in c.modalities):
                continue
            if k_q and k_q not in c.card_summary.lower():
                if c.search_text:
                    if k_q not in c.search_text:
                        continue
                elif not any(
                    k_q in self.graph.events[pid].searchable_text()
                    for pid in c.event_ids
                    if pid in self.graph.events
                ):
                    continue
            matched.append(c)

        shown = matched[:lim]
        new_c = self.basket.register_visible_clusters([c.cluster_id for c in shown], is_initial=False)
        header = (
            f"list_clusters(host={host!r}, modality={modality!r}, keyword={keyword!r}) | "
            f"matched {len(matched)} clusters (showing {len(shown)}):"
        )
        lines = [header] + [f"  {c.card_summary}" for c in shown]
        if len(matched) > len(shown):
            lines.append(f"  ... ({len(matched) - len(shown)} more clusters; refine filters with host/modality/keyword)")
        return "\n".join(lines), new_c, 0

    def search_indicator(
        self,
        *,
        indicator: str,
        host: str = "",
        max_results: int = 30,
    ) -> tuple[str, int, int]:
        ind = (indicator or "").strip()
        if len(ind) < 3:
            return "search_indicator error: indicator must be at least 3 characters.", 0, 0
        q = ind.lower()
        h_q = self._resolve_host_key(host)
        lim = max(1, min(35, int(max_results)))

        hits: list[tuple[float, float, str]] = []
        store_hits: list[tuple[float, float, str]] = []
        seen_pids: set[str] = set()
        for pid, ev in self.graph.events.items():
            if h_q and not self._host_matches(h_q, ev.host):
                continue
            matched_field = (
                q in ev.src_ip.lower()
                or q in ev.dst_ip.lower()
                or q in ev.domain.lower()
                or q in ev.url.lower()
                or q in ev.image_path.lower()
                or q in ev.target_path.lower()
                or q in ev.command_line.lower()
                or q in ev.user.lower()
                or q in ev.summary.lower()
            )
            if not matched_field and ev.extra:
                matched_field = any(
                    q in str(ev.extra[ek]).lower()
                    for ek in _EXTRA_SEARCH_KEYS
                    if ek in ev.extra and ev.extra[ek]
                )
            if not matched_field and ev.command_line and "powershell" in ev.command_line.lower():
                decoded_ps = decode_ps_encoded_command(ev.command_line)
                if decoded_ps and q in decoded_ps.lower():
                    matched_field = True
            if matched_field:
                seen_pids.add(pid)
                rscore = max((h.score for h in self.graph.rule_hits_by_id.get(pid, ())), default=0.0)
                nscore = self.graph.novelty_scores.get(pid, 0.0)
                img_bonus = 0.5 if pid in self.graph.novel_image_ids else 0.0
                prio = rscore * 2.0 + nscore + img_bonus + 0.1
                hits.append((-prio, ev.timestamp if ev.timestamp is not None else 0.0, pid))

        store_total = 0
        if len(self.graph.store) > 0:
            s_slots, store_total = self.graph.store.search_indicator(ind, host=h_q, limit=lim * 2)
            for slot in s_slots:
                spid = self.graph.store.pids[slot]
                if spid in seen_pids:
                    continue
                seen_pids.add(spid)
                store_hits.append((0.0, self.graph.store.timestamps[slot], spid))

        hits.sort(key=lambda item: (item[0], item[1], item[2]))
        store_quota = max(1, (lim * 35 + 99) // 100) if store_hits else 0
        picked_store = store_hits[:store_quota]
        picked_graph = hits[: max(0, lim - len(picked_store))]
        chosen_raw = picked_graph + picked_store
        if len(chosen_raw) < lim and len(store_hits) > len(picked_store):
            chosen_raw.extend(store_hits[len(picked_store) : len(picked_store) + (lim - len(chosen_raw))])
        if len(chosen_raw) < lim and len(hits) > len(picked_graph):
            chosen_raw.extend(hits[len(picked_graph) : len(picked_graph) + (lim - len(chosen_raw))])
        all_hits = hits + store_hits
        total = max(len(all_hits), store_total)
        chosen = sorted(chosen_raw, key=lambda item: (item[1], item[2]))

        related_cids: list[str] = []
        before_ev = len(self.basket.alias_to_pid)
        lines = [
            f"search_indicator(indicator={ind!r}, host={host!r}) | matched {total} events (showing {len(chosen)}):"
        ]
        for _, _, pid in chosen:
            related_cids.extend(self.pid_to_clusters.get(pid, ()))
            line = self.basket.format_event_line(pid, max_len=400, is_discovery=True, pid_to_clusters=self.pid_to_clusters)
            if line:
                lines.append("  " + line)
        if total > len(chosen):
            facets = _format_match_facets(self.graph, [item[2] for item in all_hits])
            facet_note = f" [{facets}]" if facets else ""
            lines.append(f"  ... ({total - len(chosen)} more matches{facet_note}; narrow with host=... or a more specific indicator)")
        new_c = self.basket.register_visible_clusters(related_cids, is_initial=False)
        new_ev = len(self.basket.alias_to_pid) - before_ev
        return "\n".join(lines), new_c, new_ev

    def search_host_timeline(
        self,
        *,
        host: str,
        center_ts: float | int | str,
        window_seconds: int = 600,
        keyword: str = "",
        source_type: str = "",
        limit: int = 35,
    ) -> tuple[str, int, int]:
        h_key = self._resolve_host_key(host)
        ts_val = _parse_ts(center_ts)
        if ts_val is None:
            return f"search_host_timeline error: invalid center_ts={center_ts!r}.", 0, 0

        win = max(10, min(1800, int(window_seconds)))
        lim = max(1, min(35, int(limit)))
        k_q = (keyword or "").strip().lower()
        s_q = (source_type or "").strip().lower()

        scored: list[tuple[float, float, str]] = []
        seen_pids: set[str] = set()
        rows = self.events_by_host.get(h_key)
        if rows:
            ts_list = self.host_timestamps[h_key]
            lo = bisect.bisect_left(ts_list, ts_val - win)
            hi = bisect.bisect_right(ts_list, ts_val + win)
            for idx in range(lo, hi):
                ev_ts, pid = rows[idx]
                ev = self.graph.events[pid]
                if s_q and s_q not in ev.source_type.lower():
                    continue
                if k_q and k_q not in ev.searchable_text():
                    continue
                seen_pids.add(pid)
                rscore = max((h.score for h in self.graph.rule_hits_by_id.get(pid, ())), default=0.0)
                nscore = self.graph.novelty_scores.get(pid, 0.0)
                hv = 0.35 if ev.event_type in _HIGH_VALUE_TIMELINE_TYPES else 0.0
                img_b = 0.5 if pid in self.graph.novel_image_ids else 0.0
                prox = max(0.0, 0.3 * (1.0 - abs(ev_ts - ts_val) / max(1.0, float(win))))
                prio = rscore * 2.5 + nscore + hv + img_b + prox
                scored.append((-prio, ev_ts, pid))

        store_total = 0
        if len(self.graph.store) > 0:
            s_slots, store_total = self.graph.store.search_host_timeline(
                host=h_key or host,
                center_ts=ts_val,
                window_seconds=win,
                keyword=k_q,
                source_type=s_q,
                limit=lim * 2,
            )
            for slot in s_slots:
                spid = self.graph.store.pids[slot]
                if spid in seen_pids:
                    continue
                seen_pids.add(spid)
                ev_ts = self.graph.store.timestamps[slot]
                et = self.graph.store.etypes[self.graph.store.etype_ids[slot]]
                hv = 0.25 if et in _HIGH_VALUE_TIMELINE_TYPES else 0.0
                prox = max(0.0, 0.2 * (1.0 - abs(ev_ts - ts_val) / max(1.0, float(win))))
                scored.append((-(hv + prox), ev_ts, spid))

        if not scored:
            return f"search_host_timeline(host={host!r}): no events matched in +/-{win}s window.", 0, 0

        scored.sort(key=lambda item: (item[0], item[1], item[2]))
        total = max(len(scored), store_total)
        dedup_picked: list[tuple[float, float, str]] = []
        deferred: list[tuple[float, float, str]] = []
        pat_counts: Counter[tuple[str, str, str]] = Counter()
        for item in scored:
            if len(dedup_picked) >= lim:
                break
            _, _, pid = item
            ev = self.graph.events.get(pid)
            is_strong = max((h.score for h in self.graph.rule_hits_by_id.get(pid, ())), default=0.0) >= 0.85
            if ev is not None and not is_strong:
                pk = (
                    ev.event_type,
                    path_basename(ev.image_path),
                    (ev.command_line or ev.target_path or ev.summary)[:48].lower(),
                )
                if pat_counts[pk] >= 2:
                    deferred.append(item)
                    continue
                pat_counts[pk] += 1
            dedup_picked.append(item)
        if len(dedup_picked) < lim and deferred:
            dedup_picked.extend(deferred[: lim - len(dedup_picked)])
        chosen = sorted(dedup_picked[:lim], key=lambda item: (item[1], item[2]))

        related_cids: list[str] = []
        before_ev = len(self.basket.alias_to_pid)
        lines = [
            f"search_host_timeline(host={h_key or host}, window=+/-{win}s, keyword={keyword!r}, source={source_type!r}) | "
            f"matched {total} events (showing {len(chosen)}):"
        ]
        for _, _, pid in chosen:
            related_cids.extend(self.pid_to_clusters.get(pid, ()))
            line = self.basket.format_event_line(pid, max_len=400, is_discovery=True, pid_to_clusters=self.pid_to_clusters)
            if line:
                lines.append("  " + line)
        if total > len(chosen):
            facets = _format_match_facets(self.graph, [item[2] for item in scored])
            facet_note = f" [{facets}]" if facets else ""
            lines.append(f"  ... ({total - len(chosen)} more events in window{facet_note}; refine with keyword/source_type or smaller window)")
        new_c = self.basket.register_visible_clusters(related_cids, is_initial=False)
        new_ev = len(self.basket.alias_to_pid) - before_ev
        return "\n".join(lines), new_c, new_ev

    def trace_lateral_links(
        self,
        *,
        host: str,
        start_ts: float | int | str | None = None,
        end_ts: float | int | str | None = None,
        limit: int = 35,
    ) -> tuple[str, int, int]:
        h_key = self._resolve_host_key(host)
        rows = self.lateral_by_host.get(h_key, [])
        t_start = _parse_ts(start_ts)
        t_end = _parse_ts(end_ts)
        lim = max(1, min(35, int(limit)))

        scored: list[tuple[float, float, str]] = []
        seen_pids: set[str] = set()
        for ev_ts, pid in rows:
            if pid in seen_pids:
                continue
            if t_start is not None and ev_ts < t_start:
                continue
            if t_end is not None and ev_ts > t_end:
                continue
            seen_pids.add(pid)
            rscore = max((h.score for h in self.graph.rule_hits_by_id.get(pid, ())), default=0.0)
            nscore = self.graph.novelty_scores.get(pid, 0.0)
            in_cluster = 0.4 if pid in self.pid_to_clusters else 0.0
            scored.append((-(rscore * 2.5 + nscore + in_cluster), ev_ts, pid))

        scored.sort(key=lambda item: (item[0], item[1], item[2]))
        total = len(scored)
        chosen = sorted(scored[:lim], key=lambda item: (item[1], item[2]))

        alert_hosts = {
            h.lower()
            for c in self.graph.clusters
            if c.cadence_tag != "PERIODIC_BG" and (c.max_rule_score >= 0.75 or c.has_novel_image)
            for h in c.hosts
            if h and not self.graph.is_sensor_host(h)
        }
        related_cids: list[str] = []
        before_ev = len(self.basket.alias_to_pid)
        ips = sorted(self.graph.host_to_ips.get(h_key, ()))
        lines = [
            f"trace_lateral_links(host={h_key}, ips={','.join(ips[:3]) or '-'}) | "
            f"matched {total} lateral/auth events (showing {len(chosen)}; routine flows to dst_host with no_alert are background unless corroborated on target):"
        ]
        for _, _, pid in chosen:
            ev = self.graph.events[pid]
            related_cids.extend(self.pid_to_clusters.get(pid, ()))
            peer_parts: list[str] = []
            if ev.src_ip:
                src_h = self.graph.resolve_ip_host(ev.src_ip, ev.timestamp)
                if src_h:
                    peer_parts.append(f"src_host={src_h}")
            if ev.dst_ip:
                dst_h = self.graph.resolve_ip_host(ev.dst_ip, ev.timestamp)
                if dst_h:
                    tag = "has_alert" if dst_h.lower() in alert_hosts else "no_alert"
                    peer_parts.append(f"dst_host={dst_h}[{tag}]")
            peer_note = f" ({', '.join(peer_parts)})" if peer_parts else ""
            line = self.basket.format_event_line(pid, max_len=380, is_discovery=True, pid_to_clusters=self.pid_to_clusters)
            if line:
                lines.append("  " + line + peer_note)
        for lk in self.graph.cross_cluster_links:
            if h_key in str(lk.get("indicator", "")).lower():
                lines.append(f"  [GRAPH_LINK] {lk['src']}<->{lk['dst']} ({lk['type']}: {lk['indicator']})")
                related_cids.extend([lk["src"], lk["dst"]])
        for lk in self.graph.slow_causal_host_links:
            if h_key in (lk.get("src_host", ""), lk.get("dst_host", "")):
                lines.append(f"  [SLOW_BRIDGE] {lk['src_host']}->{lk['dst_host']} ({lk['type']}: {lk['indicator']})")
        new_c = self.basket.register_visible_clusters(related_cids, is_initial=False)
        new_ev = len(self.basket.alias_to_pid) - before_ev
        return "\n".join(lines), new_c, new_ev

    def expand_event_context(
        self,
        *,
        alias: str,
        limit: int = 30,
    ) -> tuple[str, int, int]:
        pid = self.basket.resolve_alias(alias)
        if not pid:
            return f"expand_event_context({alias!r}): unknown alias.", 0, 0
        ev = self.graph.get_event_or_hydrate(pid)
        if ev is None:
            return f"expand_event_context({alias!r}): event unavailable.", 0, 0

        lim = max(1, min(35, int(limit)))
        related_pids: list[str] = [pid]
        seen: set[str] = {pid}

        def _add(item_pid: str) -> None:
            if item_pid and item_pid not in seen and (item_pid in self.graph.events or self.graph.store.has_pid(item_pid)):
                seen.add(item_pid)
                related_pids.append(item_pid)

        pkey = self.pid_to_proc_key.get(pid)
        proc_notes: list[str] = []
        if pkey and pkey in self.graph.procs:
            node = self.graph.procs[pkey]
            proc_notes.append(f"proc={node.image} (pid={node.pid}, user={node.user or '-'})")
            node_is_container = path_basename(node.image) in CONTAINER_BASENAMES
            core_pids, _ = classify_process_events(self.graph, node, is_container=node_is_container)
            for xpid in core_pids:
                _add(xpid)
            if node.parent_key and node.parent_key in self.graph.procs:
                pnode = self.graph.procs[node.parent_key]
                proc_notes.append(f"parent={pnode.image} (pid={pnode.pid})")
                for xpid in pnode.create_ids[:2]:
                    _add(xpid)
            ranked_children = sorted(
                (ck for ck in node.child_keys if ck in self.graph.procs),
                key=lambda ck: (
                    -max((h.score for h in self.graph.procs[ck].rule_hits), default=0.0),
                    -(1 if self.graph.procs[ck].has_novel_image else 0),
                    -self.graph.procs[ck].max_novelty,
                    self.graph.procs[ck].create_ts or 0.0,
                    ck,
                ),
            )
            for ckey in ranked_children[:8]:
                cnode = self.graph.procs[ckey]
                for xpid in cnode.create_ids[:2]:
                    _add(xpid)
            anc, logs = self.graph._collect_session_ancestors_and_logins([pkey])
            for xpid in (*logs[:4], *anc[:4]):
                _add(xpid)

        if ev.source_type.startswith("zeek_") and ev.uid:
            for zpid in self.graph._expand_zeek_uid(ev.uid):
                _add(zpid)

        file_writer_notes: list[str] = []
        if ev.host:
            cand_paths: list[str] = []
            for raw_p in (ev.image_path, ev.target_path):
                np = (raw_p or "").strip().replace("\\", "/").lower()
                if np and not np.startswith(_SYS_FILE_PREFIXES) and np not in cand_paths:
                    cand_paths.append(np)
            for np in cand_paths:
                writers = self.graph.file_write_events_by_path.get((ev.host, np))
                if not writers:
                    continue
                prior_writes = [
                    (wts if wts is not None else 0.0, wpid)
                    for wts, wpid in writers
                    if wpid != pid and (wts is None or ev.timestamp is None or wts <= ev.timestamp + 2.0)
                ]
                if not prior_writes:
                    continue
                prior_writes.sort(key=lambda item: (-item[0], item[1]))
                for _, wpid in prior_writes[:4]:
                    _add(wpid)
                    wpk = self.pid_to_proc_key.get(wpid)
                    if wpk and wpk in self.graph.procs:
                        wnode = self.graph.procs[wpk]
                        for cid_w in wnode.create_ids[:1]:
                            _add(cid_w)
                        w_img = (wnode.image or "").replace("\\", "/").rsplit("/", 1)[-1]
                        if w_img and w_img not in file_writer_notes:
                            file_writer_notes.append(w_img)
        if file_writer_notes:
            proc_notes.append(f"file_writers={','.join(file_writer_notes[:4])}")

        cids = self.pid_to_clusters.get(pid, [])
        related_cids = list(cids)
        for rpid in related_pids:
            related_cids.extend(self.pid_to_clusters.get(rpid, ()))

        def _ev_ts(x: str) -> float:
            e = self.graph.events.get(x)
            if e is not None and e.timestamp is not None:
                return e.timestamp
            slot = self.graph.store.pid_to_slot.get(x)
            return self.graph.store.timestamps[slot] if slot is not None else 0.0

        related_pids.sort(key=lambda x: (_ev_ts(x), x))
        shown = related_pids[:lim]
        before_ev = len(self.basket.alias_to_pid)
        lines = [
            f"expand_event_context({alias}) | clusters={','.join(cids) or 'none'} | "
            + ("; ".join(proc_notes) if proc_notes else f"src={ev.source_type}")
            + f" | showing {len(shown)} of {len(related_pids)} linked events:"
        ]
        for rpid in shown:
            line = self.basket.format_event_line(rpid, max_len=400, is_discovery=True, pid_to_clusters=self.pid_to_clusters)
            if line:
                lines.append("  " + line)
        new_c = self.basket.register_visible_clusters(related_cids, is_initial=False)
        new_ev = len(self.basket.alias_to_pid) - before_ev
        return "\n".join(lines), new_c, new_ev

    def get_entity_baseline(
        self,
        *,
        image_path: str = "",
        target_path: str = "",
        dst_ip: str = "",
        domain: str = "",
        host: str = "",
    ) -> tuple[str, int, int]:
        img_q = (image_path or "").strip().replace("\\", "/").lower()
        tgt_q = (target_path or "").strip().replace("\\", "/").lower()
        ip_q = (dst_ip or "").strip().lower()
        dom_q = (domain or "").strip().lower().rstrip(".")
        h_q = self._resolve_host_key(host)
        if not (img_q or tgt_q or ip_q or dom_q):
            return (
                "get_entity_baseline error: provide at least one of image_path, target_path, dst_ip, or domain.",
                0,
                0,
            )

        host_counts: Counter[str] = Counter()
        proc_counts: Counter[str] = Counter()
        src_counts: Counter[str] = Counter()
        rule_counts: Counter[str] = Counter()
        users: set[str] = set()
        timestamps: list[float] = []
        related_cids: list[str] = []
        seen_cids: set[str] = set()
        img_hashes: Counter[str] = Counter()
        tpl_hashes: Counter[str] = Counter()
        ent_hashes: Counter[str] = Counter()
        families: set[str] = set()
        seen_baseline_pids: set[str] = set()
        matched_count = 0

        if h_q:
            matched_hosts = [h for h in self.events_by_host if self._host_matches(h_q, h)]
            ev_iter = (
                (pid, self.graph.events[pid])
                for mh in matched_hosts
                for _, pid in self.events_by_host[mh]
                if pid in self.graph.events
            )
        else:
            ev_iter = self.graph.events.items()

        for pid, ev in ev_iter:
            ev_img = (ev.image_path or "").replace("\\", "/").lower()
            ev_tgt = (ev.target_path or "").replace("\\", "/").lower()
            ev_dom = (ev.domain or "").strip().lower().rstrip(".")
            if img_q and img_q not in ev_img:
                continue
            if tgt_q and tgt_q not in ev_tgt:
                continue
            if ip_q and ip_q != (ev.dst_ip or "").strip().lower() and ip_q != (ev.src_ip or "").strip().lower():
                continue
            if dom_q and dom_q not in ev_dom:
                continue
            matched_count += 1
            seen_baseline_pids.add(pid)
            if ev.host:
                host_counts[ev.host] += 1
            if ev_img:
                proc_counts[ev_img.rsplit("/", 1)[-1]] += 1
            if ev.source_type:
                src_counts[ev.source_type] += 1
                families.add(source_family(ev.source_type))
            if ev.user:
                users.add(ev.user.lower())
            if ev.timestamp is not None:
                timestamps.append(ev.timestamp)
            for h in self.graph.rule_hits_by_id.get(pid, ()):
                rule_counts[h.rule_id] += 1
            for cid in self.pid_to_clusters.get(pid, ()):
                if cid not in seen_cids:
                    seen_cids.add(cid)
                    related_cids.append(cid)
            if self.graph.baseline is not None and matched_count <= 200:
                if img_q:
                    ik = build_image_key(ev, host_pattern=self.graph.host_pattern)
                    if ik:
                        img_hashes[hash_template(ik)] += 1
                tk = build_template_key(ev, host_pattern=self.graph.host_pattern)
                if tk:
                    tpl_hashes[hash_template(tk)] += 1
                ek = build_entity_key(ev)
                if ek:
                    ent_hashes[hash_template(ek)] += 1

        store_inv = self.graph.store.inverted
        if ip_q:
            primary_tok = ip_q
        elif dom_q:
            primary_tok = dom_q
        elif img_q and img_q in store_inv:
            primary_tok = img_q
        elif tgt_q and tgt_q in store_inv:
            primary_tok = tgt_q
        else:
            primary_tok = (img_q.rsplit("/", 1)[-1] if img_q else "") or (tgt_q.rsplit("/", 1)[-1] if tgt_q else "")
        needs_strict_store_filter = (
            ("/" in img_q and primary_tok != img_q)
            or ("/" in tgt_q and primary_tok != tgt_q)
            or (sum(bool(x) for x in (img_q, tgt_q, ip_q, dom_q)) > 1)
        )
        store_matches = 0
        if primary_tok and len(primary_tok) >= 3 and len(self.graph.store) > 0:
            fetch_lim = min(max(250, len(self.graph.store)), 1500) if needs_strict_store_filter else 250
            s_slots, raw_store_matches = self.graph.store.search_indicator(primary_tok, host=h_q, limit=fetch_lim)
            if needs_strict_store_filter:
                img_need = img_q[:100]
                tgt_need = tgt_q[:120]
                filtered_slots: list[int] = []
                for slot in s_slots:
                    spid = self.graph.store.pids[slot]
                    if spid in self.graph.events:
                        if spid in seen_baseline_pids:
                            filtered_slots.append(slot)
                        continue
                    cline = self.graph.store.compact_lines[slot].replace("\\", "/").lower()
                    if img_need and not _cline_matches_path("img=", img_need, cline):
                        continue
                    if tgt_need and not _cline_matches_path("tgt=", tgt_need, cline):
                        continue
                    if ip_q and ip_q not in cline:
                        continue
                    if dom_q and dom_q not in cline:
                        continue
                    filtered_slots.append(slot)
                store_matches = len(filtered_slots)
                s_slots = filtered_slots[:250]
            else:
                store_matches = raw_store_matches
            if s_slots:
                for slot in s_slots:
                    spid = self.graph.store.pids[slot]
                    if spid in seen_baseline_pids:
                        continue
                    seen_baseline_pids.add(spid)
                    h = self.graph.store.hosts[self.graph.store.host_ids[slot]]
                    s = self.graph.store.sources[self.graph.store.source_ids[slot]]
                    if h:
                        host_counts[h] += 1
                    if s:
                        src_counts[s] += 1
                    ts = self.graph.store.timestamps[slot]
                    if ts > 0.0:
                        timestamps.append(ts)

        q_desc = ", ".join(
            f"{k}={v!r}"
            for k, v in (
                ("image_path", image_path),
                ("target_path", target_path),
                ("dst_ip", dst_ip),
                ("domain", domain),
                ("host", host),
            )
            if v
        )
        lines = [
            f"get_entity_baseline({q_desc}) | graph_matches={matched_count}, full_store_matches={max(matched_count, store_matches, len(seen_baseline_pids))}"
        ]
        if host_counts:
            lines.append("  hosts: " + ", ".join(f"{h}:{n}" for h, n in host_counts.most_common(6)))
        if proc_counts:
            lines.append("  processes: " + ", ".join(f"{p}:{n}" for p, n in proc_counts.most_common(6)))
        lines.append(
            f"  distinct_users={len(users)} | sources={','.join(f'{s}:{n}' for s, n in src_counts.most_common(5)) or '-'}"
        )
        if timestamps:
            timestamps.sort()
            t0 = datetime.fromtimestamp(timestamps[0], tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            t1 = datetime.fromtimestamp(timestamps[-1], tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            span_s = max(0.0, timestamps[-1] - timestamps[0])
            cad, med_gap, cv = classify_cadence(timestamps)
            cadence_str = (
                f"median_gap={med_gap:.1f}s, cv={cv:.2f} ({cad})"
                if len(timestamps) >= 2
                else "single_event"
            )
            lines.append(f"  time_span: {t0} .. {t1} ({span_s:.0f}s) | {cadence_str}")

        if ip_q:
            raw_hits = self.graph.ext_ip_total_hits.get(ip_q, 0)
            ep_hosts = len(self.graph.ext_ip_hosts.get(ip_q, ()))
            ep_procs = len(self.graph.ext_ip_procs.get(ip_q, ()))
            rare_flag = self.graph.is_rare_ext_ip(ip_q)
            lines.append(
                f"  external_ip_stats: raw_hits={raw_hits}, endpoint_hosts={ep_hosts}, endpoint_procs={ep_procs}, rare_external={rare_flag}"
            )
        if dom_q:
            raw_dom_hits = self.graph.ext_dom_total_hits.get(dom_q, 0)
            ep_d_hosts = len(self.graph.ext_dom_hosts.get(dom_q, ()))
            ep_d_procs = len(self.graph.ext_dom_procs.get(dom_q, ()))
            rare_dom_flag = bool(self.graph.is_rare_ext_domain(dom_q))
            lines.append(
                f"  domain_stats: raw_hits={raw_dom_hits}, endpoint_hosts={ep_d_hosts}, endpoint_procs={ep_d_procs}, rare_external={rare_dom_flag}"
            )

        baseline = self.graph.baseline
        if baseline is not None:
            sc_name = self.graph.scenario_name
            b_parts = [f"online_scenarios={baseline.num_online_scenarios}"]
            if img_hashes:
                top_ih = img_hashes.most_common(1)[0][0]
                b_parts.append(
                    f"image_online_df={baseline.online_image_df.get(top_ih, 0)}/{baseline.num_online_scenarios}"
                )
                b_parts.append(f"image_prior_df={baseline.prior_image_df.get(top_ih, 0)}")
                fam_hint = next(iter(families), "")
                b_parts.append(
                    f"is_novel_image={baseline.is_novel_image(sc_name, top_ih, source_family=fam_hint, image_path=image_path)}"
                )
            elif tpl_hashes:
                top_th = tpl_hashes.most_common(1)[0][0]
                a_df, b_other = baseline.other_scenario_df(sc_name, top_th)
                b_parts.append(f"top_template_other_online_df={b_other}/{max(0, baseline.num_online_scenarios - 1)}")
                b_parts.append(f"top_template_prior_df={a_df}")
            if ent_hashes:
                top_eh = ent_hashes.most_common(1)[0][0]
                e_other = baseline.entity_other_df(sc_name, top_eh)
                b_parts.append(f"entity_other_online_df={e_other}/{max(0, baseline.num_online_scenarios - 1)}")
            lines.append("  cross_scenario_baseline: " + ", ".join(b_parts))

        if rule_counts:
            lines.append("  rule_hits: " + ", ".join(f"{r}:{n}" for r, n in rule_counts.most_common(6)))
        if related_cids:
            lines.append("  related_clusters: " + ", ".join(related_cids[:8]))

        new_c = self.basket.register_visible_clusters(related_cids[:6], is_initial=False)
        return "\n".join(lines), new_c, 0

    def read_event_detail(
        self,
        *,
        alias: str,
        max_chars: int = 2400,
    ) -> tuple[str, int, int]:
        pid = self.basket.resolve_alias(alias)
        if not pid:
            return f"read_event_detail({alias!r}): unknown alias.", 0, 0
        cap = max(400, min(4000, int(max_chars)))
        raw_text = self.graph.store.read_raw_record(pid, max_chars=cap)
        ev = self.graph.get_event_or_hydrate(pid)
        field_lines: list[str] = []
        if ev is not None:
            meta_parts = [
                f"type={ev.event_type or ev.source_type}",
                f"host={ev.host or '-'}",
                f"ts={ev.ts_iso()}",
            ]
            if ev.user:
                meta_parts.append(f"user={ev.user}")
            if ev.pid:
                meta_parts.append(f"pid={ev.pid}")
            if ev.ppid:
                meta_parts.append(f"ppid={ev.ppid}")
            field_lines.append("  fields: " + " | ".join(meta_parts))
            if ev.image_path:
                field_lines.append(f"  image: {ev.image_path[:260]}")
            if ev.parent_image:
                field_lines.append(f"  parent: {ev.parent_image[:260]}")
            if ev.target_path:
                field_lines.append(f"  target: {ev.target_path[:300]}")
            if ev.src_ip or ev.dst_ip or ev.domain or ev.url:
                net_parts: list[str] = []
                if ev.src_ip or ev.dst_ip:
                    endpoint = f"{ev.src_ip or '-'}->{ev.dst_ip or '-'}"
                    if ev.dst_port:
                        endpoint += f":{ev.dst_port}"
                    net_parts.append(endpoint)
                if ev.domain:
                    net_parts.append(f"domain={ev.domain[:160]}")
                if ev.url:
                    net_parts.append(f"url={ev.url[:260]}")
                field_lines.append("  network: " + " | ".join(net_parts))
            if ev.command_line:
                cmd_cap = min(cap, 1800)
                field_lines.append(f"  command_line: {' '.join(ev.command_line.split())[:cmd_cap]}")
                dec = decode_ps_encoded_command(ev.command_line)
                if dec:
                    field_lines.append(f"  decoded_powershell: {dec[:1000]}")
            for ek in (
                "ScriptBlockText",
                "TaskName",
                "TaskContent",
                "ServiceName",
                "Details",
                "OriginalFileName",
                "LogonType",
                "AuthenticationPackageName",
                "Status",
                "mailfrom",
                "rcptto",
                "subject",
                "certificate.subject",
                "certificate.issuer",
            ):
                val = ev.extra.get(ek)
                if val is None:
                    continue
                sval = " ".join(str(val).split())
                if sval:
                    field_lines.append(f"  {ek}: {sval[:600]}")
        if not raw_text and ev is not None:
            raw_text = ev.to_prompt_line(max_len=cap, alias=alias)
        compact_raw = " ".join(raw_text.split()) if raw_text else ""
        used_fields = sum(len(ln) + 1 for ln in field_lines)
        raw_budget = max(240, cap - used_fields) if field_lines else cap
        parts = [f"read_event_detail({alias}) | chars={len(raw_text)}"]
        parts.extend(field_lines)
        if compact_raw:
            raw_covered = bool(ev is not None and ev.command_line and compact_raw in "\n".join(field_lines))
            if not raw_covered:
                parts.append(f"  raw: {compact_raw[:raw_budget]}")
        return "\n".join(parts), 0, 0

    def execute_batch(
        self,
        calls: Any,
        *,
        allowed_tools: set[str] | None = None,
        max_calls: int = 4,
        max_total_chars: int = 12000,
        query_cache: dict[str, str] | None = None,
    ) -> ToolBatchResult:
        return self.registry.execute_batch(
            calls,
            allowed_tools=allowed_tools,
            max_calls=max_calls,
            max_total_chars=max_total_chars,
            query_cache=query_cache,
        )
