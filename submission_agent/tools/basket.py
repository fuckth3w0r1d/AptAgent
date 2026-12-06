from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from submission_agent.env.graph_builder import EntityCluster, ScenarioEntityGraph
from submission_agent.env.models import CONTAINER_BASENAMES
from submission_agent.env.witness_extractor import is_security_sensitive_registry
from submission_agent.schema import normalize_alias_token, normalize_cluster_id, path_basename

_HIGH_SIGNAL_LINEAGE_ACTIONS = frozenset(
    {
        "Sysmon:8",
        "eCAR:THREAD:REMOTE_CREATE",
        "WinSec:4697",
        "WinSec:4698",
        "WinSys:7045",
    }
)


class EvidenceBasket:
    def __init__(self, graph: ScenarioEntityGraph) -> None:
        self.graph = graph
        self.alias_to_pid: dict[str, str] = {}
        self.pid_to_alias: dict[str, str] = {}
        self.visible_cluster_ids: set[str] = set()
        self.initial_cluster_ids: set[str] = set()
        self.inspected_cluster_ids: set[str] = set()
        self.discovered_cluster_ids: set[str] = set()
        self.discovered_event_ids: set[str] = set()
        self._counter = 0

    def register_visible_clusters(
        self,
        cluster_ids: Iterable[str],
        *,
        is_initial: bool = False,
    ) -> int:
        added_new = 0
        for raw_cid in cluster_ids:
            cid = str(raw_cid).strip().upper()
            if not cid or self.graph.get_cluster(cid) is None:
                continue
            if is_initial:
                self.initial_cluster_ids.add(cid)
            elif cid not in self.visible_cluster_ids:
                self.discovered_cluster_ids.add(cid)
                added_new += 1
            self.visible_cluster_ids.add(cid)
        return added_new

    def mark_inspected(self, cluster_id: str) -> None:
        cid = str(cluster_id).strip().upper()
        if cid and self.graph.get_cluster(cid) is not None:
            self.visible_cluster_ids.add(cid)
            self.inspected_cluster_ids.add(cid)

    def register_event(self, pid: str, *, is_discovery: bool = False) -> str:
        existing = self.pid_to_alias.get(pid)
        if existing is not None:
            return existing
        self._counter += 1
        alias = f"E{self._counter}"
        self.alias_to_pid[alias] = pid
        self.pid_to_alias[pid] = alias
        if is_discovery:
            self.discovered_event_ids.add(pid)
        return alias

    def resolve_alias(self, token: Any) -> str | None:
        raw = str(token or "").strip()
        if not raw:
            return None
        direct = self.alias_to_pid.get(raw) or self.alias_to_pid.get(raw.upper())
        if direct is not None:
            return direct
        norm = normalize_alias_token(raw)
        return self.alias_to_pid.get(norm) if norm else None

    def resolve_aliases(self, raw_tokens: Any, *, exclude: set[str] | None = None) -> list[str]:
        if not isinstance(raw_tokens, list):
            return []
        excl = exclude or set()
        out: list[str] = []
        seen: set[str] = set()
        for tok in raw_tokens:
            pid = self.resolve_alias(tok)
            if pid and pid not in excl and pid not in seen:
                seen.add(pid)
                out.append(pid)
        return out

    def resolve_clusters(
        self,
        raw_ids: Any,
        *,
        allowed_ids: set[str] | None = None,
        exclude: set[str] | None = None,
    ) -> tuple[list[EntityCluster], list[str]]:
        if not isinstance(raw_ids, list):
            return [], []
        allowed = allowed_ids if allowed_ids is not None else self.visible_cluster_ids
        excl = exclude or set()
        out: list[EntityCluster] = []
        rejected: list[str] = []
        seen: set[str] = set()
        for tok in raw_ids:
            raw_str = str(tok).strip()
            if not raw_str:
                continue
            norm_cid = normalize_cluster_id(raw_str)
            candidates = [norm_cid, raw_str.upper()] if norm_cid != raw_str.upper() else [raw_str.upper()]
            cluster: EntityCluster | None = None
            matched_excluded = False
            for cid in candidates:
                if cid in excl or cid in seen:
                    matched_excluded = True
                    break
                if cid not in allowed:
                    continue
                found = self.graph.get_cluster(cid)
                if found is not None:
                    cluster = found
                    break
            if cluster is not None and cluster.cluster_id not in excl and cluster.cluster_id not in seen:
                seen.add(cluster.cluster_id)
                out.append(cluster)
            elif not matched_excluded:
                rejected.append(raw_str)
        return out, rejected

    def format_event_line(
        self,
        pid: str,
        *,
        max_len: int = 400,
        is_discovery: bool = False,
        pid_to_clusters: dict[str, list[str]] | None = None,
    ) -> str:
        next_alias = self.pid_to_alias.get(pid) or f"E{self._counter + 1}"
        if max_len < len(next_alias) + 6:
            return ""
        ev = self.graph.events.get(pid)
        if ev is not None:
            alias = self.register_event(pid, is_discovery=is_discovery)
            tags: list[str] = []
            if pid_to_clusters is not None:
                cids = pid_to_clusters.get(pid)
                if cids:
                    tags.append(",".join(cids[:2]))
            if pid in self.graph.novel_image_ids:
                tags.append("NEW_BIN")
            rh = self.graph.rule_hits_by_id.get(pid, [])
            if rh:
                tags.append(f"RULE:{','.join(h.rule_id for h in rh[:2])}")
            tag_str = f" [{' '.join(tags)}]" if tags else ""
            if len(tag_str) + len(alias) + 6 > max_len:
                tag_str = ""
            line = ev.to_prompt_line(max_len=max(3, max_len - len(tag_str)), alias=alias)
            return (" ".join(line.splitlines()) + tag_str)[:max_len]

        slot = self.graph.store.pid_to_slot.get(pid)
        if slot is None:
            return ""
        alias = self.register_event(pid, is_discovery=is_discovery)
        line = self.graph.store.format_slot_line(slot, alias=alias)
        tag = " [RAW_STORE]" if max_len >= len(alias) + 16 else ""
        return " ".join(line.splitlines())[:max_len - len(tag)] + tag

    def expand_exact_lineage(
        self,
        pids: list[str],
        *,
        pid_to_proc_key: dict[str, str],
        max_expand_per_pid: int = 24,
    ) -> list[str]:
        expanded: list[str] = []
        seen: set[str] = set()

        def _is_known(item_pid: str) -> bool:
            return item_pid in self.graph.events or self.graph.store.has_pid(item_pid)

        def _add(item_pid: str) -> None:
            if item_pid and item_pid not in seen and _is_known(item_pid):
                seen.add(item_pid)
                expanded.append(item_pid)

        for pid in pids:
            _add(pid)
            ev = self.graph.events.get(pid)
            if ev is None:
                ev = self.graph.get_event_or_hydrate(pid)
            if ev is None:
                continue
            added_here = 0
            pkey = pid_to_proc_key.get(pid)
            if pkey and pkey in self.graph.procs:
                node = self.graph.procs[pkey]
                for sibling_pid in (*node.create_ids, *node.term_ids):
                    if added_here >= max_expand_per_pid:
                        break
                    if sibling_pid not in seen:
                        _add(sibling_pid)
                        added_here += 1
                if added_here < max_expand_per_pid and path_basename(node.image) not in CONTAINER_BASENAMES:
                    for action_pid in node.action_ids:
                        if added_here >= max_expand_per_pid:
                            break
                        if action_pid in seen:
                            continue
                        aev = self.graph.events.get(action_pid)
                        if aev is None:
                            continue
                        is_high_sig = (
                            action_pid in self.graph.rule_hits_by_id
                            or aev.event_type in _HIGH_SIGNAL_LINEAGE_ACTIONS
                            or (aev.event_type == "Sysmon:13" and is_security_sensitive_registry(aev.target_path))
                        )
                        if is_high_sig:
                            _add(action_pid)
                            added_here += 1
            if ev.source_type.startswith("zeek_") and ev.uid:
                for zpid in self.graph._expand_zeek_uid(ev.uid):
                    if added_here >= max_expand_per_pid:
                        break
                    if zpid not in seen:
                        _add(zpid)
                        added_here += 1
        return expanded
