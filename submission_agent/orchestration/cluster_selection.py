from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING

from submission_agent.context.assembler import build_auto_baseline_summary
from submission_agent.env.graph_builder import EntityCluster, ScenarioEntityGraph
from submission_agent.env.models import cluster_core_ids

if TYPE_CHECKING:
    from submission_agent.orchestration.state import InvestigationState


def select_deterministic_clusters(graph: ScenarioEntityGraph) -> list[EntityCluster]:
    chosen: list[EntityCluster] = []
    deferred_same_host_rule: list[EntityCluster] = []
    deferred_sensor_recon: list[EntityCluster] = []
    deferred_novel: list[EntityCluster] = []
    for c in graph.clusters[:16]:
        core_ids = cluster_core_ids(c)
        if not core_ids:
            continue
        core_len = len(core_ids)
        if core_len > 250 and not c.has_novel_image:
            continue
        if c.cadence_tag == "PERIODIC_BG" and c.max_rule_score < 0.90:
            continue
        if c.repeat_count >= 2 and c.max_rule_score < 0.88 and not c.has_novel_image:
            continue
        if c.repeat_count >= 4 and c.max_rule_score < 0.92:
            continue
        distinct_rules = len({h.rule_id for h in c.rule_hits})
        has_second_signal = (
            c.has_novel_image
            or distinct_rules >= 2
            or len(c.modalities) >= 2
            or len(c.hosts) >= 2
        )
        if (
            c.max_rule_score >= 0.90
            or (c.max_rule_score >= 0.85 and has_second_signal)
            or (c.has_novel_image and c.max_rule_score >= 0.78)
        ):
            chosen.append(c)
        elif (
            c.max_rule_score >= 0.85
            and c.repeat_count < 2
            and core_len <= 60
        ):
            deferred_same_host_rule.append(c)
        elif (
            c.max_rule_score >= 0.83
            and core_len <= 30
            and c.hosts
            and all(graph.is_sensor_host(h) for h in c.hosts)
            and any(h.rule_id == "RECON_NET_SCAN_BURST" for h in c.rule_hits)
        ):
            deferred_sensor_recon.append(c)
        elif (
            c.has_novel_image
            and len(c.process_keys) >= 2
            and c.score >= 4.0
            and core_len <= 60
        ):
            deferred_novel.append(c)
    if chosen:
        compromised_hosts = {h for c in chosen for h in c.hosts if h and not graph.is_sensor_host(h)}
        for c in deferred_same_host_rule:
            if any(h in compromised_hosts for h in c.hosts):
                chosen.append(c)
        for c in deferred_sensor_recon:
            chosen.append(c)
        for c in deferred_novel:
            if any(h in compromised_hosts for h in c.hosts):
                chosen.append(c)
    return chosen[:6]


def find_companion_clusters(
    graph: ScenarioEntityGraph | None,
    selected_clusters: list[EntityCluster],
) -> list[EntityCluster]:
    if graph is None:
        return []
    compromised_hosts = {
        h for c in selected_clusters for h in c.hosts if h and not graph.is_sensor_host(h)
    }
    if not compromised_hosts:
        return []
    used_cids = {c.cluster_id for c in selected_clusters}
    companions: list[EntityCluster] = []
    for cand in graph.clusters[:60]:
        if cand.cluster_id in used_cids:
            continue
        if cand.cadence_tag == "PERIODIC_BG" and cand.max_rule_score < 0.90:
            continue
        cand_core = cluster_core_ids(cand)
        if not cand_core or len(cand_core) > 60:
            continue
        if not any(h in compromised_hosts for h in cand.hosts):
            continue
        if (
            cand.max_rule_score >= 0.82
            or (
                cand.has_novel_image
                and (len(cand.process_keys) >= 2 or len(cand.modalities) >= 2 or cand.score >= 3.5)
            )
        ):
            companions.append(cand)
            used_cids.add(cand.cluster_id)
            if len(companions) >= 2:
                break
    return companions


def is_overlapping_same_host_newbin_stage(
    graph: ScenarioEntityGraph,
    cand: EntityCluster,
    anchors: list[EntityCluster],
) -> bool:
    cand_core = cluster_core_ids(cand)
    if (
        not cand.has_novel_image
        or cand.cadence_tag == "PERIODIC_BG"
        or len(cand.process_keys) < 2
        or cand.score < 4.0
        or not cand_core
        or len(cand_core) > 60
    ):
        return False
    cand_hosts = {h for h in cand.hosts if h and not graph.is_sensor_host(h)}
    if not cand_hosts:
        return False
    for anc in anchors:
        if anc.max_rule_score < 0.85:
            continue
        anc_hosts = {h for h in anc.hosts if h and not graph.is_sensor_host(h)}
        if not (cand_hosts & anc_hosts):
            continue
        if (
            cand.start_ts is None
            or cand.end_ts is None
            or anc.start_ts is None
            or anc.end_ts is None
            or (cand.start_ts <= anc.end_ts + 3600.0 and cand.end_ts >= anc.start_ts - 3600.0)
        ):
            return True
    return False


def is_corroborated_deterministic_stage(
    graph: ScenarioEntityGraph,
    cand: EntityCluster,
    anchors: list[EntityCluster],
) -> bool:
    cand_core = cluster_core_ids(cand)
    is_sensor_only = bool(cand.hosts) and all(graph.is_sensor_host(h) for h in cand.hosts)
    is_sensor_recon = (
        is_sensor_only
        and cand.max_rule_score >= 0.83
        and len(cand_core) <= 30
        and any(h.rule_id == "RECON_NET_SCAN_BURST" for h in cand.rule_hits)
    )
    has_strong_corroboration = (
        (cand.max_rule_score >= 0.85 and len({h.rule_id for h in cand.rule_hits}) >= 2)
        or (cand.max_rule_score >= 0.88 and not is_sensor_only)
        or is_sensor_recon
    )
    if (
        cand.cadence_tag == "PERIODIC_BG"
        or not has_strong_corroboration
        or not cand_core
        or len(cand_core) > 60
    ):
        return False
    cand_hosts = {h for h in cand.hosts if h and not graph.is_sensor_host(h)}
    for anc in anchors:
        if anc.max_rule_score < 0.85:
            continue
        anc_hosts = {h for h in anc.hosts if h and not graph.is_sensor_host(h)}
        if not is_sensor_only and not (cand_hosts & anc_hosts):
            continue
        if (
            cand.start_ts is None
            or cand.end_ts is None
            or anc.start_ts is None
            or anc.end_ts is None
            or (cand.start_ts <= anc.end_ts + 7200.0 and cand.end_ts >= anc.start_ts - 7200.0)
        ):
            return True
    return False


def collect_audit_clusters(
    state: InvestigationState,
    primary_clusters: list[EntityCluster],
    excluded_pids: set[str],
) -> tuple[list[EntityCluster], set[str], set[str], set[str]]:
    graph = state.graph
    basket = state.basket
    if graph is None or basket is None:
        return list(primary_clusters), set(), set(), set(excluded_pids)
    comp_cids: set[str] = set()
    det_anchor_cids: set[str] = set()
    extra_audit_clusters: list[EntityCluster] = []
    existing_cids = {c.cluster_id for c in primary_clusters}
    if any(c.max_rule_score >= 0.85 for c in primary_clusters):
        for c in find_companion_clusters(graph, primary_clusters):
            if c.cluster_id not in existing_cids:
                existing_cids.add(c.cluster_id)
                extra_audit_clusters.append(c)
                comp_cids.add(c.cluster_id)
    for dc in state.deterministic_clusters:
        if dc.cadence_tag == "PERIODIC_BG":
            continue
        distinct_rules = len({h.rule_id for h in dc.rule_hits})
        is_sensor_recon = (
            dc.max_rule_score >= 0.83
            and bool(dc.hosts)
            and all(graph.is_sensor_host(h) for h in dc.hosts)
            and any(h.rule_id == "RECON_NET_SCAN_BURST" for h in dc.rule_hits)
        )
        if dc.max_rule_score >= 0.85 or distinct_rules >= 2 or is_sensor_recon:
            det_anchor_cids.add(dc.cluster_id)
            if dc.cluster_id not in existing_cids:
                existing_cids.add(dc.cluster_id)
                extra_audit_clusters.append(dc)
                comp_cids.add(dc.cluster_id)
    target_clusters = list(primary_clusters)
    adjusted_excl = set(excluded_pids)
    if extra_audit_clusters:
        basket.register_visible_clusters([c.cluster_id for c in extra_audit_clusters], is_initial=False)
        comp_pids = {pid for c in extra_audit_clusters for pid in c.event_ids}
        adjusted_excl = adjusted_excl - comp_pids
        target_clusters.extend(extra_audit_clusters)
    return target_clusters, comp_cids, det_anchor_cids, adjusted_excl


def get_or_build_baseline_stats(
    state: InvestigationState,
    target_clusters: list[EntityCluster],
    target_extra: list[str],
    *,
    max_entities: int = 8,
) -> str:
    graph = state.graph
    toolbox = state.toolbox
    if graph is None or toolbox is None:
        return ""
    cache_key = tuple(sorted(c.cluster_id for c in target_clusters)) + tuple(sorted(target_extra[:24]))
    if cache_key and state.cached_baseline_key == cache_key:
        return state.cached_baseline_stats
    stats = build_auto_baseline_summary(
        graph=graph,
        toolbox=toolbox,
        confirmed_clusters=target_clusters,
        extra_pids=target_extra,
        max_entities=max_entities,
    )
    if cache_key:
        state.cached_baseline_key = cache_key
        state.cached_baseline_stats = stats
    return stats


def run_parallel_slots[T](
    count: int,
    worker: Callable[[int], T],
    *,
    default_on_error: T,
) -> list[T]:
    if count <= 0:
        return []
    if count == 1:
        try:
            return [worker(0)]
        except Exception:
            return [default_on_error]
    results: list[T] = []
    with ThreadPoolExecutor(max_workers=count) as pool:
        futs = [pool.submit(worker, i) for i in range(count)]
        for fut in futs:
            try:
                results.append(fut.result())
            except Exception:
                results.append(default_on_error)
    return results
