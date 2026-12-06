from __future__ import annotations

import time
from collections.abc import Iterable
from copy import copy
from dataclasses import replace

from submission_agent.context.assembler import build_ta_specialist_messages
from submission_agent.env.models import cluster_core_ids
from submission_agent.llm.catalog import get_model_spec
from submission_agent.llm.router import FAMILY_DEEPSEEK, FAMILY_GLM, FAMILY_HY4, StructuredCallResult, model_family
from submission_agent.orchestration.cluster_selection import run_parallel_slots
from submission_agent.orchestration.state import InvestigationState, call_failure_status
from submission_agent.orchestration.ta_calibrator import aggregate_voted_tactics, needs_ta_tiebreak
from submission_agent.parsers.index_loader import load_valid_id_set
from submission_agent.schema import normalize_cluster_id
from submission_agent.utils.logging_utils import get_logger
from submission_agent.validation import DEFAULT_TA_EVIDENCE_LIMIT, VALID_ATTACK_V19_TACTICS

logger = get_logger("aptagent.orchestration.ta_attribute")

_DS_SLOT = ("deepseek-v4.1-flash", "hy4-flash", "glm-5.3-flash", "hy4")
_STRONG_GLM_SLOT = ("glm-5.3", "hy4", "deepseek-v4.1-flash")
_TA_SLOTS = (_DS_SLOT, _STRONG_GLM_SLOT, ("hy4", "hy4-flash"), _DS_SLOT, _DS_SLOT)


def grounded_ta_ids(state: InvestigationState, candidates: Iterable[str]) -> list[str]:
    """Validate physical IDs against the scenario index and hydrate their events."""
    graph = state.graph
    if graph is None:
        return []
    # A standalone, in-memory graph has no file-backed index. At runtime the
    # scenario index is authoritative, including when a prebuilt graph is used.
    index_path = state.ctx.index_path if state.ctx.index_path.is_file() else graph.index_path
    indexed: set[str] | None = None
    if index_path is not None:
        try:
            indexed = load_valid_id_set(index_path)
        except (OSError, ValueError) as err:
            logger.warning("[%s] Unable to validate TA evidence against the scenario index: %s", graph.scenario_name, err)
            return []
    eligible = [pid for pid in candidates if pid and (indexed is None or pid in indexed)]
    missing = [pid for pid in eligible if pid not in graph.events and graph.store.has_pid(pid)]
    if missing:
        graph.events.update(graph.store.hydrate_events(missing))
    return [pid for pid in eligible if (ev := graph.events.get(pid)) is not None and ev.physical_id == pid]


def build_ta_candidate_pool(state: InvestigationState) -> list[str]:
    """Collect adjudicated episode witnesses before the physical submission cap."""
    graph = state.graph
    if (
        graph is None
        or not state.final_confirmed_ids
        or state.node_outcomes.get("adjudicate") == "verified_benign"
        or (state.final_prediction is not None and not state.final_prediction.physical_id_set)
    ):
        return []

    clusters = [
        c for selected in state.final_clusters
        if (c := graph.get_cluster(selected.cluster_id)) is not None
    ]
    accepted_cids = {c.cluster_id for c in clusters}
    cited_pids: set[str] = set()
    if state.basket is not None:
        citations = [
            alias for hypothesis in state.ledger.hypotheses
            if any(normalize_cluster_id(cid) in accepted_cids for cid in hypothesis.cluster_ids)
            for alias in hypothesis.core_aliases
        ]
        citations.extend(link.evidence_alias for link in state.ledger.causal_links)
        cited_pids = {pid for alias in citations if (pid := state.basket.resolve_alias(alias))}

    ordered = dict.fromkeys(state.final_confirmed_ids + state.expanded_extra)
    for cluster in clusters:
        ordered.update(dict.fromkeys(cluster_core_ids(cluster)))
        ambient = set(cluster.ambient_ids)
        for pid in cluster.event_ids:
            if (
                pid not in ambient
                or pid in cited_pids
                or any(hit.score >= 0.88 and hit.primary_tactic for hit in graph.rule_hits_by_id.get(pid, ()))
            ):
                ordered[pid] = None

    eligible = grounded_ta_ids(state, (pid for pid in ordered if pid not in state.excluded_pids))
    pruned_hosts = {graph.resolve_host_name(host) for host in state.cohesion_pruned_hosts}
    grounded: list[str] = []
    for pid in eligible:
        ev = graph.events[pid]
        if pruned_hosts:
            if graph.resolve_host_name(ev.host) in pruned_hosts:
                continue
            if graph.is_sensor_host(ev.host):
                touched = {graph.resolve_host_name(h) for h in graph._sensor_event_endpoint_hosts(ev)}
                if touched and touched <= pruned_hosts:
                    continue
        grounded.append(pid)
    return grounded if set(state.final_confirmed_ids).intersection(grounded) else []


def _run_ta_panel(
    state: InvestigationState,
    candidate_ids: list[str],
    thresholds: dict[str, float],
) -> tuple[list[StructuredCallResult], int, bool]:
    graph, router, basket, toolbox = state.graph, state.router, state.basket, state.toolbox
    if (
        graph is None or router is None or basket is None or toolbox is None
        or not state.can_use_llm or state.remaining_seconds() < 10.0
    ):
        return [], 0, False

    count = {1: 5, 2: 3, 3: 2, 4: 1}[state.tier]
    strong = state.tier <= 2
    slots = _TA_SLOTS if strong else (_DS_SLOT, ("hy4-flash", "glm-5.3-flash"))
    panel = router.pick_diverse_panel("ta_specialist", count=count, strong_tier=strong, slot_preferences=slots)
    if not panel:
        return [], count, False
    slot_routers = {}
    if strong and len(panel) > 1:
        # Share provider health and usage accounting while constraining every
        # model switch for this slot, including budget and provider retries.
        strong_router = copy(router)
        strong_router.available_models = [
            model for model in router.available_models if get_model_spec(model).name in _STRONG_GLM_SLOT
        ]
        slot_routers[1] = strong_router
        panel[1] = strong_router.pick_model("ta_specialist", preferred_order=_STRONG_GLM_SLOT) or ""

    prop = state.proposal
    objective_summary = state.ledger.render_objective_summary()
    views: dict[bool, tuple[list[dict[str, str]], set[str]]] = {}
    for include_draft in ((True, False) if len(panel) > 1 else (True,)):
        aliases: set[str] = set()
        messages = build_ta_specialist_messages(
            graph=graph,
            basket=basket,
            confirmed_ids=candidate_ids,
            attack_summary=prop.attack_summary if prop else "",
            draft_tactics=prop.draft_tactics if prop else [],
            include_draft=include_draft,
            pid_to_clusters=toolbox.pid_to_clusters,
            ledger_summary=objective_summary,
            max_events=120,
            shown_aliases=aliases,
        )
        views[include_draft] = messages, aliases

    def estimate(idx: int, model: str) -> float:
        messages, _ = views[idx % 2 == 0]
        effort, tokens = router.resolve_effort_and_tokens("ta_specialist", model, effort_override="low")
        return router.estimate_call_cost(model, messages, effort=effort, max_tokens=tokens)

    def call(
        idx: int, model: str, budget: float, role: str, deadline: float, other_families: set[str]
    ) -> StructuredCallResult:
        messages, aliases = views[idx % 2 == 0]
        result = state.call_model(
            router=slot_routers.get(idx, router),
            role="ta_specialist",
            log_role=role,
            model=model,
            messages=messages,
            effort_override="low",
            scenario_budget_remaining_cny=budget,
            max_wait_seconds=65.0,
            deadline=deadline,
            scenario_name=graph.scenario_name,
            valid_aliases=aliases,
            allow_fallback=True,
            allow_repair=True,
            exclude_families=other_families or None,
            strong_tier=strong,
        )
        if not result.model:
            result = replace(result, model=(result.response.model if result.response else "") or model)
        logger.info(
            "[%s] %s slot=%d model=%s effort=low draft=%s cap=%.4f cost=%.4f outcome=%s",
            graph.scenario_name, role, idx + 1, model, idx % 2 == 0, budget, result.cost_cny,
            "ok" if result.ok else call_failure_status(result),
        )
        return result

    admitted = state.plan_model_panel(
        "ta_specialist", panel, estimate, core_slots=min(count, 3), slot_routers=slot_routers,
    )
    active_families = {model_family(model) for _, model, _ in admitted} - {"other"}
    deadline = time.monotonic() + min(100.0, state.remaining_seconds())

    def primary(slot: int) -> StructuredCallResult:
        idx, model, cap = admitted[slot]
        return call(idx, model, cap, "ta_specialist", deadline, active_families - {model_family(model)})

    results = run_parallel_slots(
        len(admitted), primary, default_on_error=StructuredCallResult(ok=False, error="TA panel call failed")
    )
    valid = [r for r in results if r.ok and r.data.get("tactics") is not None]
    families = [model_family(r.model) for r in valid]
    actual_families = set(families) - {"other"}
    if len(admitted) >= 3:
        need_tiebreak = len(valid) < 2 or len(actual_families) < 2
    else:
        need_tiebreak = len(admitted) == 2 and needs_ta_tiebreak(
            [r.data["tactics"] for r in valid],
            sample_families=families,
            alias_to_pid=basket.alias_to_pid,
            confirmed_ids=candidate_ids,
            events_by_id=graph.events,
            rule_hits_by_id=graph.rule_hits_by_id,
            **thresholds,
        )
    if not need_tiebreak or state.remaining_seconds() < 25.0:
        return results, count, False

    family_order = [FAMILY_HY4, FAMILY_GLM, FAMILY_DEEPSEEK]
    family_order.sort(key=lambda family: family in actual_families)
    missing_families = set(family_order) - actual_families
    tie_panel = router.pick_diverse_panel(
        "ta_specialist", count=1, strong_tier=strong, family_sequence=family_order,
        exclude_families=actual_families if missing_families else None,
    )
    if tie_panel:
        idx, model = len(panel), tie_panel[0]
        if model.lower().rsplit("/", 1)[-1] == "glm-5.3" and any(
            primary_model.lower().rsplit("/", 1)[-1] == "glm-5.3" for _, primary_model, _ in admitted
        ):
            model = router.pick_fallback_model("ta_specialist", model, strong_tier=False)
            if not model:
                return results, count, False
        if len(valid) >= 2 and len(actual_families) == 1 and model_family(model) in actual_families:
            return results, count, False
        budget, = state.plan_panel_budgets([estimate(idx, model)])
        if budget > 0.0:
            deadline = time.monotonic() + min(65.0, state.remaining_seconds())
            results.append(call(idx, model, budget, "ta_tiebreak", deadline, actual_families - {model_family(model)}))
            return results, count, True
    return results, count, False


def ta_attribute_node(state: InvestigationState) -> InvestigationState:
    state.refresh_tier()
    candidate_ids = build_ta_candidate_pool(state)
    graph = state.graph
    if not candidate_ids or graph is None:
        state.ta_map = {}
        benign = state.node_outcomes.get("adjudicate") == "verified_benign"
        state.node_outcomes["ta_attribute"] = "verified_benign" if benign else "unsupported"
        state.ta_meta = {"ta_source": "empty", "ta_candidate_count": 0}
        return state

    cfg = state.ctx.config.output
    thresholds = {
        "min_high_prior_conf": float(cfg.get("min_high_prior_ta_confidence", 0.60)),
        "min_general_conf": float(cfg.get("min_general_ta_confidence", 0.72)),
        "min_unanchored_conf": float(cfg.get("min_unanchored_ta_confidence", 0.80)),
    }
    results, requested, tiebreak = _run_ta_panel(state, candidate_ids, thresholds)
    valid = [r for r in results if r.ok and r.data.get("tactics") is not None]
    evidence_clusters = {c.cluster_id for c in state.final_clusters}
    pid_to_cluster = {}
    if state.toolbox is not None:
        for pid in candidate_ids:
            cids = state.toolbox.pid_to_clusters.get(pid, [])
            if cids:
                pid_to_cluster[pid] = next((cid for cid in cids if cid in evidence_clusters), cids[0])
    state.ta_map = aggregate_voted_tactics(
        [r.data["tactics"] for r in valid],
        sample_families=[model_family(r.model) for r in valid],
        alias_to_pid=state.basket.alias_to_pid if state.basket is not None else {},
        confirmed_ids=candidate_ids,
        events_by_id=graph.events,
        rule_hits_by_id=graph.rule_hits_by_id,
        ta_evidence_limit=state.ta_limit,
        pid_to_cluster=pid_to_cluster,
        **thresholds,
    )
    source = f"panel_{len(valid)}of{len(results)}" if valid else "deterministic_fallback"
    outcome = "attack" if state.ta_map else "unsupported"
    if results and not valid:
        failures = {call_failure_status(r) for r in results}
        outcome = next((s for s in ("provider_failed", "timed_out") if s in failures), "unsupported")
    elif state.can_use_llm and not results:
        outcome = "timed_out" if state.remaining_seconds() < 10.0 else "unsupported"
    if outcome in {"provider_failed", "timed_out"} and state.checkpoint_prediction is not None:
        eligible = set(candidate_ids)
        limit = min(state.ta_limit, DEFAULT_TA_EVIDENCE_LIMIT)
        for ta, prior_ids in state.checkpoint_prediction.ta_physical_ids.items():
            if ta not in VALID_ATTACK_V19_TACTICS or limit <= 0:
                continue
            retained = [p for p in prior_ids if p in eligible]
            if retained:
                current = state.ta_map.get(ta, [])
                state.ta_map[ta] = list(dict.fromkeys(current + retained))[:limit]
    state.node_outcomes["ta_attribute"] = outcome
    state.ta_meta = {
        "ta_source": source, "ta_tiebreak": tiebreak, "ta_candidate_count": len(candidate_ids),
        "ta_panel_requested": requested, "ta_panel_admitted": len(results) - int(tiebreak),
    }
    logger.info("[%s] TAAttribute source=%s tactics=%s", graph.scenario_name, source, sorted(state.ta_map))
    return state
