from __future__ import annotations

import time

from submission_agent.env.baseline import CrossScenarioBaseline
from submission_agent.env.graph_builder import EntityCluster, ScenarioEntityGraph
from submission_agent.env.models import cluster_core_ids
from submission_agent.env.witness_extractor import cap_physical_ids
from submission_agent.llm.router import ModelRouter
from submission_agent.orchestration.cluster_selection import select_deterministic_clusters
from submission_agent.orchestration.state import InvestigationState
from submission_agent.orchestration.ta_calibrator import build_deterministic_tactics
from submission_agent.schema import ScenarioPrediction
from submission_agent.tools.basket import EvidenceBasket
from submission_agent.tools.forensic_tools import ForensicToolbox
from submission_agent.utils.logging_utils import get_logger

logger = get_logger("aptagent.orchestration.build_env")


def emit_deterministic_prediction(
    *,
    graph: ScenarioEntityGraph,
    ta_limit: int,
    max_physical_ids: int,
    note: str = "deterministic_fallback",
    deterministic_clusters: list[EntityCluster] | None = None,
) -> ScenarioPrediction:
    chosen = deterministic_clusters if deterministic_clusters is not None else select_deterministic_clusters(graph)
    if not chosen:
        return ScenarioPrediction(
            ta_physical_ids={},
            physical_id_set=[],
            metadata={"mode": "deterministic_empty"},
        )
    pid_to_cluster: dict[str, str] = {}
    for c in chosen:
        for pid in cluster_core_ids(c):
            if pid not in pid_to_cluster:
                pid_to_cluster[pid] = c.cluster_id
    supported, _ = graph.host_cohesion_filter([pid for pid in pid_to_cluster if pid in graph.events])
    final_ids = cap_physical_ids(
        graph=graph,
        clusters=chosen,
        excluded_pids=pid_to_cluster.keys() - set(supported),
        extra_ids=[],
        must_keep_ids=[],
        max_physical_ids=max_physical_ids,
        use_core_witness_only=True,
        apply_cohesion=False,
    )
    ta_map = build_deterministic_tactics(
        supported if final_ids else [],
        events_by_id=graph.events,
        rule_hits_by_id=graph.rule_hits_by_id,
        ta_evidence_limit=min(3, ta_limit),
        pid_to_cluster=pid_to_cluster,
    )
    return ScenarioPrediction(
        ta_physical_ids=ta_map,
        physical_id_set=final_ids,
        metadata={"mode": note, "confirmed_clusters": [c.cluster_id for c in chosen]},
    )


def _select_initial_clusters_and_strong(
    graph: ScenarioEntityGraph,
    *,
    max_clusters: int,
    max_events: int,
) -> tuple[bool, list[EntityCluster], list[EntityCluster]]:
    total_core = sum(len(cluster_core_ids(c)) for c in graph.clusters)
    is_compact = 0 < len(graph.clusters) <= 4 and total_core <= max_events
    initial_clusters = (
        list(graph.clusters)
        if is_compact
        else graph.select_stratified_clusters(max_clusters=max_clusters)
    )
    linked_cids = {str(lk[k]) for lk in graph.cross_cluster_links for k in ("src", "dst")}
    strong_signal = [
        c
        for c in graph.clusters
        if cluster_core_ids(c)
        and c.cadence_tag != "PERIODIC_BG"
        and (
            c.max_rule_score >= 0.90
            or (
                c.max_rule_score >= 0.84
                and (c.has_novel_image or len(c.modalities) >= 2 or len(c.hosts) >= 2 or c.cluster_id in linked_cids)
            )
            or (
                c.has_novel_image
                and c.max_rule_score >= 0.78
                and (len(c.modalities) >= 2 or len(c.hosts) >= 2 or c.cluster_id in linked_cids)
            )
        )
    ]
    strong_signal.sort(
        key=lambda c: (
            0 if c.max_rule_score >= 0.90 else 1,
            -c.max_rule_score,
            -c.score,
            c.cluster_id,
        )
    )
    if not is_compact and strong_signal:
        init_id_set = {c.cluster_id for c in initial_clusters}
        strong_id_set = {c.cluster_id for c in strong_signal}
        missing_strong = [c for c in strong_signal if c.cluster_id not in init_id_set]
        for ms in missing_strong:
            if len(initial_clusters) < max_clusters:
                initial_clusters.append(ms)
                init_id_set.add(ms.cluster_id)
            else:
                n_init = len(initial_clusters)
                if n_init > 50:
                    probe_order = (
                        list(range(min(49, n_init - 1), 34, -1))
                        + list(range(min(34, n_init - 1), -1, -1))
                        + list(range(n_init - 1, 49, -1))
                    )
                else:
                    mid_hi = min(n_init - 1, max(0, (n_init * 2) // 3 - 1))
                    mid_lo = min(mid_hi, n_init // 2)
                    probe_order = (
                        list(range(mid_hi, mid_lo - 1, -1))
                        + list(range(mid_lo - 1, -1, -1))
                        + list(range(n_init - 1, mid_hi, -1))
                    )
                for repl_idx in probe_order:
                    if initial_clusters[repl_idx].cluster_id not in strong_id_set:
                        init_id_set.discard(initial_clusters[repl_idx].cluster_id)
                        initial_clusters[repl_idx] = ms
                        init_id_set.add(ms.cluster_id)
                        break
    return is_compact, initial_clusters, strong_signal


def build_env_node(state: InvestigationState) -> InvestigationState:
    ctx = state.ctx
    t0 = time.monotonic()
    out_cfg = ctx.config.output
    state.ta_limit = min(3, int(out_cfg.get("ta_evidence_limit", 3)))
    state.max_physical_ids = int(out_cfg.get("max_physical_ids", 260))
    state.max_clusters = int(ctx.config.harness.get("max_clusters_in_prompt", 75))
    state.max_events = min(140, int(ctx.config.harness.get("max_events_in_adjudicator", 140)))
    state.checkpoint_prediction = ctx.checkpoint_prediction
    state.rem_budget = max(0.0, float(ctx.scenario_budget_cny))
    state.scenario_deadline = (
        float(ctx.scenario_deadline)
        if ctx.scenario_deadline is not None
        else (
            state.start_monotonic + ctx.scenario_time_limit_seconds
            if ctx.scenario_time_limit_seconds is not None
            else None
        )
    )

    rem_s = ctx.budget.remaining_seconds
    if ctx.prebuilt_graph is None and rem_s <= max(5.0, 2.0 * max(1, ctx.remaining_scenarios)):
        state.mode = "time_guard_empty"
        state.node_outcomes["build_env"] = "timed_out"
        state.final_prediction = state.checkpoint_prediction
        return state

    baseline = ctx.cross_scenario_baseline
    if baseline is None and ctx.prebuilt_graph is None:
        use_prior = bool(ctx.config.detectors.get("use_a_board_prior", True))
        baseline = CrossScenarioBaseline.build(
            [(ctx.scenario_name, ctx.index_path, ctx.data_dir)],
            use_prior=use_prior,
            max_workers=1,
        )

    graph_budget_s = max(15.0, min(rem_s - 5.0, (ctx.scenario_time_limit_seconds or rem_s) * 0.65))
    try:
        graph = (
            ctx.prebuilt_graph
            if ctx.prebuilt_graph is not None
            else ScenarioEntityGraph.build(
                scenario_name=ctx.scenario_name,
                index_path=ctx.index_path,
                data_dir=ctx.data_dir,
                baseline=baseline,
                deadline=time.monotonic() + graph_budget_s,
            )
        )
    except Exception as err:
        logger.error("[%s] 场景构图失败: %s", ctx.scenario_name, err)
        state.graph_failed = True
        state.graph_error = f"{type(err).__name__}: {err}"
        state.mode = "graph_build_failed"
        state.node_outcomes["build_env"] = "timed_out" if isinstance(err, TimeoutError) else "unsupported"
        state.final_prediction = state.checkpoint_prediction
        return state

    state.graph = graph
    state.graph_seconds = (
        ctx.prebuilt_graph_seconds if ctx.prebuilt_graph is not None else (time.monotonic() - t0)
    )
    logger.info(
        "[%s] scanned=%d store=%d clusters=%d graph_s=%.2f",
        ctx.scenario_name,
        graph.total_events,
        len(graph.store),
        len(graph.clusters),
        state.graph_seconds,
    )

    state.basket = EvidenceBasket(graph)
    state.toolbox = ForensicToolbox(graph, state.basket)

    state.deterministic_clusters = select_deterministic_clusters(graph)
    if ctx.checkpoint_prediction is not None:
        state.checkpoint_prediction = ctx.checkpoint_prediction
    else:
        state.checkpoint_prediction = emit_deterministic_prediction(
            graph=graph,
            ta_limit=state.ta_limit,
            max_physical_ids=state.max_physical_ids,
            deterministic_clusters=state.deterministic_clusters,
        )
        ctx.checkpoint_prediction = state.checkpoint_prediction

    workers = max(1, int(ctx.config.scenario_workers))
    state.tier = ctx.budget.execution_tier(ctx.remaining_scenarios, scenario_workers=workers)
    state.min_time_for_llm = max(20.0, (8.0 * max(1, ctx.remaining_scenarios)) / workers)
    state.can_use_llm = (
        ctx.config.enable_llm
        and ctx.llm_client is not None
        and state.rem_budget > 0.0
        and state.remaining_seconds() >= state.min_time_for_llm
        and state.tier < 4
    )

    if state.can_use_llm and ctx.llm_client is not None:
        state.router = ModelRouter(
            client=ctx.llm_client,
            config=ctx.config,
            available_models=ctx.runtime_env.openai_models,
        )

    is_compact, initial_clusters, strong_signal = _select_initial_clusters_and_strong(
        graph,
        max_clusters=state.max_clusters,
        max_events=min(state.max_events, 120),
    )
    state.is_compact = is_compact
    state.initial_clusters = initial_clusters
    state.strong_signal_clusters = strong_signal
    hint_ids = [str(lk[k]) for lk in graph.cross_cluster_links[:10] for k in ("src", "dst")]
    state.basket.register_visible_clusters([c.cluster_id for c in initial_clusters] + hint_ids, is_initial=True)

    if not state.can_use_llm:
        state.final_prediction = state.checkpoint_prediction
        state.mode = str(state.checkpoint_prediction.metadata.get("mode", "deterministic_fallback"))
    return state
