from __future__ import annotations

import bisect
import json
import re
import statistics
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from submission_agent.graph.entity_graph import ScenarioEntityGraph
from submission_agent.harness.evidence_basket import EvidenceBasket
from submission_agent.novelty.baseline import source_family
from submission_agent.novelty.templates import (
    build_image_key,
    build_template_key,
    hash_template,
    ip_class,
)
from submission_agent.schema import decode_ps_encoded_command

_LATERAL_PORTS = frozenset({"22", "135", "139", "445", "3389", "5985", "5986"})
_CLUSTER_NUM_RE = re.compile(r"C0*(\d+)", re.IGNORECASE)
_ALIAS_NUM_RE = re.compile(r"^\s*\[?\s*E0*(\d+)\s*\]?\s*$", re.IGNORECASE)
_SHOWN_ALIAS_RE = re.compile(r"(?:\[E(\d+)\]|(?:^|\n)\s*E(\d+)\s*\|)")
_SHOWN_CLUSTER_RE = re.compile(
    r"(?:\[C0*(\d+)\]|inspect_cluster\(C0*(\d+)\b|\[GRAPH_LINK\]\s*C0*(\d+)<->C0*(\d+)|clusters=[A-Z0-9,]*\bC0*(\d+)\b)"
)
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
        "bash_history",
    }
)


@dataclass(slots=True)
class ToolBatchResult:
    rendered_text: str
    executed_calls: int
    cached_calls: int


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


def _normalize_cluster_id(raw: Any) -> str:
    s = str(raw or "").strip().upper()
    if not s:
        return ""
    m = _CLUSTER_NUM_RE.search(s)
    if m:
        return f"C{int(m.group(1)):03d}"
    return s


def _format_match_facets(graph: ScenarioEntityGraph, pids: list[str]) -> str:
    host_c: Counter[str] = Counter()
    src_c: Counter[str] = Counter()
    min_ts: float | None = None
    max_ts: float | None = None
    for pid in pids:
        ev = graph.events.get(pid)
        if ev is None:
            continue
        if ev.host:
            host_c[ev.host] += 1
        if ev.source_type:
            src_c[ev.source_type] += 1
        if ev.timestamp is not None:
            if min_ts is None or ev.timestamp < min_ts:
                min_ts = ev.timestamp
            if max_ts is None or ev.timestamp > max_ts:
                max_ts = ev.timestamp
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


class ForensicToolbox:
    def __init__(self, graph: ScenarioEntityGraph, basket: EvidenceBasket) -> None:
        self.graph = graph
        self.basket = basket
        self.query_cache: dict[str, str] = {}
        self.events_by_host: dict[str, list[tuple[float, str]]] = defaultdict(list)
        self.host_timestamps: dict[str, list[float]] = {}
        self.pid_to_clusters: dict[str, list[str]] = defaultdict(list)
        self.pid_to_proc_key: dict[str, str] = {}
        self.lateral_by_host: dict[str, list[tuple[float, str]]] = defaultdict(list)
        self._build_indexes()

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

    def _is_lateral_event(self, ev: Any) -> bool:
        et = ev.event_type
        if et in {"eCAR:FLOW:CONNECT", "Sysmon:3"} and ev.dst_port in _LATERAL_PORTS and ip_class(ev.dst_ip) == "int":
            return True
        if et in {"WinSec:4624", "WinSec:4625", "WinSec:4648", "eCAR:USER_SESSION:LOGIN"} and ip_class(ev.src_ip) in {"int", "ext"}:
            return True
        if ev.source_type == "syslog" and ev.action.lower() == "sshd":
            return True
        if (
            ev.source_type in {"zeek_conn", "zeek_smb_files", "zeek_smb_mapping", "zeek_dce_rpc", "zeek_ssh", "zeek_rdp"}
            and (ev.dst_port in _LATERAL_PORTS or ev.source_type != "zeek_conn")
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
        short = q.split(".", 1)[0]
        if short in self.events_by_host:
            return short
        for h in self.events_by_host:
            if h.startswith(short) or short in h:
                return h
        return q

    def inspect_cluster(
        self,
        *,
        cluster_id: str,
        offset: int = 0,
        limit: int = 40,
    ) -> tuple[str, int, int]:
        cid = _normalize_cluster_id(cluster_id)
        cluster = self.graph.get_cluster(cid)
        if cluster is None:
            return f"inspect_cluster({cluster_id!r}): cluster not found (total clusters={len(self.graph.clusters)}).", 0, 0

        is_hidden = cluster.cluster_id not in self.basket.initial_cluster_ids
        new_c = self.basket.register_visible_clusters([cluster.cluster_id], is_initial=False)
        self.basket.mark_inspected(cluster.cluster_id)

        off = max(0, int(offset))
        lim = max(1, min(40, int(limit)))
        total = len(cluster.event_ids)
        sliced = cluster.event_ids[off : off + lim]
        before_ev = len(self.basket.alias_to_pid)
        rule_tags = sorted({h.rule_id for h in cluster.rule_hits})
        header = (
            f"inspect_cluster({cluster.cluster_id}, offset={off}, limit={lim}) | "
            f"hosts={','.join(cluster.hosts)} | showing {off + 1 if sliced else 0}-{off + len(sliced)} of {total} events"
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
        h_q = (host or "").strip().lower().split(".", 1)[0]
        m_q = (modality or "").strip().lower()
        k_q = (keyword or "").strip().lower()
        lim = max(1, min(25, int(limit)))

        matched = []
        for c in self.graph.clusters:
            if h_q and not any(h_q in ch.lower() for ch in c.hosts):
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
        h_q = (host or "").strip().lower().split(".", 1)[0]
        lim = max(1, min(35, int(max_results)))

        hits: list[tuple[float, float, str]] = []
        for pid, ev in self.graph.events.items():
            if h_q and h_q not in ev.host.lower():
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
                rscore = max((h.score for h in self.graph.rule_hits_by_id.get(pid, ())), default=0.0)
                nscore = self.graph.novelty_scores.get(pid, 0.0)
                img_bonus = 0.5 if pid in self.graph.novel_image_ids else 0.0
                prio = rscore * 2.0 + nscore + img_bonus
                hits.append((-prio, ev.timestamp if ev.timestamp is not None else 0.0, pid))

        hits.sort(key=lambda item: (item[0], item[1], item[2]))
        total = len(hits)
        chosen = sorted(hits[:lim], key=lambda item: (item[1], item[2]))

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
            facets = _format_match_facets(self.graph, [item[2] for item in hits])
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
        rows = self.events_by_host.get(h_key)
        if not rows:
            return f"search_host_timeline(host={host!r}): host not found in retained telemetry.", 0, 0
        ts_val = _parse_ts(center_ts)
        if ts_val is None:
            return f"search_host_timeline error: invalid center_ts={center_ts!r}.", 0, 0

        win = max(10, min(1800, int(window_seconds)))
        lim = max(1, min(35, int(limit)))
        k_q = (keyword or "").strip().lower()
        s_q = (source_type or "").strip().lower()

        ts_list = self.host_timestamps[h_key]
        lo = bisect.bisect_left(ts_list, ts_val - win)
        hi = bisect.bisect_right(ts_list, ts_val + win)

        scored: list[tuple[float, float, str]] = []
        for idx in range(lo, hi):
            ev_ts, pid = rows[idx]
            ev = self.graph.events[pid]
            if s_q and s_q not in ev.source_type.lower():
                continue
            if k_q and k_q not in ev.searchable_text():
                continue
            rscore = max((h.score for h in self.graph.rule_hits_by_id.get(pid, ())), default=0.0)
            nscore = self.graph.novelty_scores.get(pid, 0.0)
            hv = 0.35 if ev.event_type in _HIGH_VALUE_TIMELINE_TYPES else 0.0
            img_b = 0.5 if pid in self.graph.novel_image_ids else 0.0
            prox = max(0.0, 0.3 * (1.0 - abs(ev_ts - ts_val) / max(1.0, float(win))))
            prio = rscore * 2.5 + nscore + hv + img_b + prox
            scored.append((-prio, ev_ts, pid))

        scored.sort(key=lambda item: (item[0], item[1], item[2]))
        total = len(scored)
        chosen = sorted(scored[:lim], key=lambda item: (item[1], item[2]))

        related_cids: list[str] = []
        before_ev = len(self.basket.alias_to_pid)
        lines = [
            f"search_host_timeline(host={h_key}, window=+/-{win}s, keyword={keyword!r}, source={source_type!r}) | "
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

        related_cids: list[str] = []
        before_ev = len(self.basket.alias_to_pid)
        ips = sorted(self.graph.host_to_ips.get(h_key, ()))
        lines = [
            f"trace_lateral_links(host={h_key}, ips={','.join(ips[:3]) or '-'}) | "
            f"matched {total} lateral/auth events (showing {len(chosen)}):"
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
                    peer_parts.append(f"dst_host={dst_h}")
            peer_note = f" ({', '.join(peer_parts)})" if peer_parts else ""
            line = self.basket.format_event_line(pid, max_len=380, is_discovery=True, pid_to_clusters=self.pid_to_clusters)
            if line:
                lines.append("  " + line + peer_note)
        for lk in self.graph.cross_cluster_links:
            if h_key in str(lk.get("indicator", "")).lower():
                lines.append(f"  [GRAPH_LINK] {lk['src']}<->{lk['dst']} ({lk['type']}: {lk['indicator']})")
                related_cids.extend([lk["src"], lk["dst"]])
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
        if not pid or pid not in self.graph.events:
            return f"expand_event_context({alias!r}): unknown alias.", 0, 0

        lim = max(1, min(35, int(limit)))
        ev = self.graph.events[pid]
        related_pids: list[str] = [pid]
        seen: set[str] = {pid}

        def _add(item_pid: str) -> None:
            if item_pid and item_pid not in seen and item_pid in self.graph.events:
                seen.add(item_pid)
                related_pids.append(item_pid)

        pkey = self.pid_to_proc_key.get(pid)
        proc_notes: list[str] = []
        if pkey and pkey in self.graph.procs:
            node = self.graph.procs[pkey]
            proc_notes.append(f"proc={node.image} (pid={node.pid}, user={node.user or '-'})")
            for xpid in self.graph._collect_process_events(node):
                _add(xpid)
            if node.parent_key and node.parent_key in self.graph.procs:
                pnode = self.graph.procs[node.parent_key]
                proc_notes.append(f"parent={pnode.image} (pid={pnode.pid})")
                for xpid in pnode.create_ids[:2]:
                    _add(xpid)
            for ckey in node.child_keys[:4]:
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

        related_pids.sort(key=lambda x: (self.graph.events[x].timestamp or 0.0, x))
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
        h_q = (host or "").strip().lower().split(".", 1)[0]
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
        families: set[str] = set()
        matched_count = 0

        for pid, ev in self.graph.events.items():
            if h_q and h_q not in (ev.host or "").lower():
                continue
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
        lines = [f"get_entity_baseline({q_desc}) | retained_matches={matched_count}"]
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
            cadence_str = "single_event"
            if len(timestamps) >= 2:
                gaps = [timestamps[i + 1] - timestamps[i] for i in range(len(timestamps) - 1)]
                med_gap = statistics.median(gaps)
                if len(timestamps) >= 4 and med_gap >= 30.0:
                    near_med = sum(1 for g in gaps if 0.5 * med_gap <= g <= 1.5 * med_gap)
                    cadence = "periodic/scheduled-like" if (near_med / len(gaps)) >= 0.6 else "irregular/ad-hoc"
                elif span_s <= 120.0:
                    cadence = "short_burst"
                else:
                    cadence = "ad-hoc"
                cadence_str = f"median_gap={med_gap:.1f}s ({cadence})"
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
                    f"is_novel_image={baseline.is_novel_image(sc_name, top_ih, source_family=fam_hint)}"
                )
            elif tpl_hashes:
                top_th = tpl_hashes.most_common(1)[0][0]
                a_df, b_other = baseline.other_scenario_df(sc_name, top_th)
                b_parts.append(f"top_template_other_online_df={b_other}/{max(0, baseline.num_online_scenarios - 1)}")
                b_parts.append(f"top_template_prior_df={a_df}")
            lines.append("  cross_scenario_baseline: " + ", ".join(b_parts))

        if rule_counts:
            lines.append("  rule_hits: " + ", ".join(f"{r}:{n}" for r, n in rule_counts.most_common(6)))
        if related_cids:
            lines.append("  related_clusters: " + ", ".join(related_cids[:8]))

        new_c = self.basket.register_visible_clusters(related_cids[:6], is_initial=False)
        return "\n".join(lines), new_c, 0

    def _canonical_cache_key(self, tool_name: str, raw_args: dict[str, Any]) -> str:
        norm_args: dict[str, Any] = {}
        for k, v in raw_args.items():
            key = str(k).strip().lower()
            if tool_name == "inspect_cluster" and key in {"cluster_id", "id"}:
                norm_args["cluster_id"] = _normalize_cluster_id(v)
            elif tool_name == "expand_event_context" and key in {"alias", "event_alias"}:
                raw_a = str(v or "").strip()
                m_a = _ALIAS_NUM_RE.fullmatch(raw_a)
                norm_args["alias"] = f"E{int(m_a.group(1))}" if m_a else raw_a.upper()
            elif tool_name == "search_indicator" and key in {"indicator", "query"}:
                norm_args["indicator"] = str(v or "").strip().lower()
            elif tool_name == "search_host_timeline" and key in {"center_ts", "timestamp"}:
                norm_args["center_ts"] = str(v or "").strip().lower()
            elif key == "host" and isinstance(v, str):
                norm_args["host"] = self._resolve_host_key(v)
            elif isinstance(v, str):
                norm_args[key] = v.strip().lower()
            else:
                norm_args[key] = v
        return f"{tool_name}:{json.dumps(norm_args, sort_keys=True, ensure_ascii=False, default=str)}"

    def execute_batch(
        self,
        calls: Any,
        *,
        allowed_tools: set[str] | None = None,
        max_calls: int = 4,
        max_total_chars: int = 12000,
        query_cache: dict[str, str] | None = None,
    ) -> ToolBatchResult:
        if not isinstance(calls, list) or not calls:
            return ToolBatchResult("No valid tool calls provided.", 0, 0)

        cache = self.query_cache if query_cache is None else query_cache
        blocks: list[str] = []
        total_chars = 0
        executed = 0
        cached = 0

        for idx, raw_call in enumerate(calls[:max_calls], start=1):
            if not isinstance(raw_call, dict):
                continue
            tool_name = str(raw_call.get("tool") or raw_call.get("name") or "").strip().lower()
            raw_args = raw_call.get("args") if isinstance(raw_call.get("args"), dict) else {}
            if not raw_args:
                raw_args = {k: v for k, v in raw_call.items() if k not in {"tool", "name", "args"}}

            if allowed_tools is not None and tool_name not in allowed_tools:
                blocks.append(f"[Call {idx}: {tool_name}] error: tool not permitted in this stage.")
                continue

            remaining_budget = max_total_chars - total_chars
            if remaining_budget <= 120:
                blocks.append(f"[Call {idx}: {tool_name}] omitted due to turn output budget ({max_total_chars} chars).")
                break

            cache_key = self._canonical_cache_key(tool_name, raw_args)
            if cache_key in cache:
                cached += 1
                blocks.append(f"[Call {idx}: {tool_name}] DUPLICATE QUERY SKIPPED (already returned earlier).")
                continue

            prev_disc_c = set(self.basket.discovered_cluster_ids)
            prev_disc_e = set(self.basket.discovered_event_ids)
            prev_vis_c = set(self.basket.visible_cluster_ids)
            prev_insp_c = set(self.basket.inspected_cluster_ids)
            prev_pids = set(self.basket.pid_to_alias.keys())

            try:
                out_text, _, _ = self._dispatch(tool_name, raw_args)
            except Exception as err:
                out_text = f"{tool_name} error: {err}"

            executed += 1
            if len(out_text) > remaining_budget:
                cut_limit = max(40, remaining_budget - 44)
                nl_pos = out_text.rfind("\n", 0, cut_limit)
                shown_prefix = out_text[:nl_pos] if nl_pos > 40 else out_text[:cut_limit]
                shown_aliases = {
                    f"E{int(g1 or g2)}"
                    for g1, g2 in _SHOWN_ALIAS_RE.findall(shown_prefix)
                    if g1 or g2
                }
                shown_pids = {
                    self.basket.alias_to_pid[a]
                    for a in shown_aliases
                    if a in self.basket.alias_to_pid
                }
                shown_cids: set[str] = set()
                for groups in _SHOWN_CLUSTER_RE.findall(shown_prefix):
                    for g in groups:
                        if g:
                            cand_cid = f"C{int(g):03d}"
                            if cand_cid in self.graph.cluster_by_id:
                                shown_cids.add(cand_cid)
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
                    c_obj = self.graph.get_cluster(cid)
                    if c_obj is None:
                        self.basket.inspected_cluster_ids.discard(cid)
                        continue
                    shown_cnt = len(shown_pids & set(c_obj.event_ids))
                    min_needed = min(6, len(c_obj.event_ids))
                    if c_obj.event_ids and shown_cnt < min_needed:
                        self.basket.inspected_cluster_ids.discard(cid)
                out_text = shown_prefix + "\n  ... [truncated at batch char limit]"
            else:
                cache[cache_key] = out_text

            blocks.append(f"[Call {idx}]\n{out_text}")
            total_chars += len(out_text)

        return ToolBatchResult(
            rendered_text="\n\n".join(blocks) if blocks else "No valid tool calls executed.",
            executed_calls=executed,
            cached_calls=cached,
        )

    def _dispatch(self, tool_name: str, args: dict[str, Any]) -> tuple[str, int, int]:
        if tool_name == "inspect_cluster":
            return self.inspect_cluster(
                cluster_id=str(args.get("cluster_id") or args.get("id") or ""),
                offset=int(args.get("offset", 0) or 0),
                limit=int(args.get("limit", 40) or 40),
            )
        if tool_name == "list_clusters":
            return self.list_clusters(
                host=str(args.get("host") or ""),
                modality=str(args.get("modality") or ""),
                keyword=str(args.get("keyword") or ""),
                limit=int(args.get("limit", 25) or 25),
            )
        if tool_name == "search_indicator":
            return self.search_indicator(
                indicator=str(args.get("indicator") or args.get("query") or ""),
                host=str(args.get("host") or ""),
                max_results=int(args.get("max_results", args.get("limit", 30)) or 30),
            )
        if tool_name == "search_host_timeline":
            return self.search_host_timeline(
                host=str(args.get("host") or ""),
                center_ts=args.get("center_ts", args.get("timestamp")),
                window_seconds=int(args.get("window_seconds", 600) or 600),
                keyword=str(args.get("keyword") or ""),
                source_type=str(args.get("source_type") or ""),
                limit=int(args.get("limit", 35) or 35),
            )
        if tool_name == "trace_lateral_links":
            return self.trace_lateral_links(
                host=str(args.get("host") or ""),
                start_ts=args.get("start_ts"),
                end_ts=args.get("end_ts"),
                limit=int(args.get("limit", 35) or 35),
            )
        if tool_name == "expand_event_context":
            return self.expand_event_context(
                alias=str(args.get("alias") or args.get("event_alias") or ""),
                limit=int(args.get("limit", 30) or 30),
            )
        if tool_name == "get_entity_baseline":
            return self.get_entity_baseline(
                image_path=str(args.get("image_path") or ""),
                target_path=str(args.get("target_path") or ""),
                dst_ip=str(args.get("dst_ip") or ""),
                domain=str(args.get("domain") or ""),
                host=str(args.get("host") or ""),
            )
        return (
            f"Unknown tool {tool_name!r}. Available tools: inspect_cluster, list_clusters, "
            "search_indicator, search_host_timeline, trace_lateral_links, expand_event_context, get_entity_baseline.",
            0,
            0,
        )
