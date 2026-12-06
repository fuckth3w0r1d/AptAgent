from __future__ import annotations

import time

from submission_agent.context.assembler import (
    build_auto_baseline_summary,
    build_challenge_messages,
)
from submission_agent.env.models import cluster_core_ids
from submission_agent.llm.router import is_flash_model
from submission_agent.llm.structured import normalize_verdict
from submission_agent.orchestration.cluster_selection import find_companion_clusters
from submission_agent.orchestration.ledger import CounterEvidence
from submission_agent.orchestration.state import ChallengeOutcome, InvestigationState
from submission_agent.utils.logging_utils import get_logger

logger = get_logger("aptagent.orchestration.challenge")


def _detect_challenge_trigger(state: InvestigationState) -> str:
    prop = state.proposal
    graph = state.graph
    if prop is None or graph is None:
        return ""
    reasons: list[str] = []
    if state.blindspot_escalated:
        reasons.append("blindspot_escalated")
    if 0 < state.triage.attack_votes < state.triage.total_valid:
        reasons.append("disputed_triage")
    if prop.verdict == "attack":
        if not any(c.max_rule_score >= 0.85 for c in prop.confirmed_clusters):
            reasons.append("zero_strong_rule_attack")
        hosts = {
            graph.resolve_host_name(h)
            for c in prop.confirmed_clusters
            for h in c.hosts
            if h and not graph.is_sensor_host(h)
        } - {""}
        if len(hosts) >= 2:
            reasons.append("multi_host_proposal")
        if any(
            c.cadence_tag == "PERIODIC_BG" or len(c.ambient_ids) > len(c.core_witness_ids)
            for c in prop.confirmed_clusters
        ):
            reasons.append("high_ambient_or_periodic")
    return ",".join(reasons)


def challenge_node(state: InvestigationState) -> InvestigationState:
    state.refresh_tier()
    graph = state.graph
    basket = state.basket
    toolbox = state.toolbox
    router = state.router
    prop = state.proposal
    if (
        graph is None
        or basket is None
        or toolbox is None
        or router is None
        or prop is None
        or not state.can_use_llm
    ):
        return state

    rem_b = state.remaining_budget()
    rem_s = state.remaining_seconds()
    if state.tier > 2 or rem_b < 0.08 or rem_s < 75.0:
        return state

    trigger = _detect_challenge_trigger(state)
    if not trigger:
        return state

    if prop.verdict == "attack":
        primary_clusters = list(prop.confirmed_clusters)
        target_extra = list(prop.extra_pids)
        target_excl = set(prop.excluded_pids)
        target_summary = prop.attack_summary
    else:
        primary_clusters = (
            list(state.triage.consensus_clusters)
            or list(state.strong_signal_clusters[:2])
            or [c for cid in state.triage.lead_cluster_ids[:2] if (c := graph.get_cluster(cid)) is not None]
        )
        target_extra = []
        target_excl = set()
        target_summary = state.triage.summary or prop.attack_summary

    if not primary_clusters and not target_extra:
        return state

    target_clusters = list(primary_clusters)
    companion_cids: set[str] = set()
    existing_cids = {c.cluster_id for c in target_clusters}
    if prop.verdict == "attack" and any(c.max_rule_score >= 0.85 for c in primary_clusters):
        comps = [
            c
            for c in find_companion_clusters(graph, primary_clusters)
            if c.cluster_id not in existing_cids and len(cluster_core_ids(c)) <= 60
        ]
        if comps:
            basket.register_visible_clusters([c.cluster_id for c in comps], is_initial=False)
            comp_pids = {pid for c in comps for pid in c.event_ids}
            target_excl = target_excl - comp_pids
            for c in comps:
                existing_cids.add(c.cluster_id)
                companion_cids.add(c.cluster_id)
                target_clusters.append(c)

    det_anchor_cids = {c.cluster_id for c in state.deterministic_clusters if c.cluster_id in existing_cids}
    baseline_stats = build_auto_baseline_summary(
        graph=graph,
        toolbox=toolbox,
        confirmed_clusters=target_clusters,
        extra_pids=target_extra,
        max_entities=8,
    )
    msgs = build_challenge_messages(
        graph=graph,
        basket=basket,
        confirmed_clusters=target_clusters,
        extra_pids=target_extra,
        excluded_pids=target_excl,
        attack_summary=target_summary,
        pid_to_clusters=toolbox.pid_to_clusters,
        companion_cids=companion_cids,
        det_anchor_cids=det_anchor_cids,
        ledger_summary=state.ledger.render_compact_summary(),
        baseline_stats=baseline_stats,
        trigger_reason=trigger,
        max_events=min(state.max_events, 75),
    )

    trigger_parts = {t.strip() for t in trigger.split(",") if t.strip()}
    high_uncertainty = bool(trigger_parts & {"blindspot_escalated", "disputed_triage", "zero_strong_rule_attack"})
    use_strong = high_uncertainty and state.tier == 1 and rem_b >= 0.25 and rem_s >= 120.0
    slot_prefs = (
        [["glm-5.3", "hy4", "glm-5.3-flash"]]
        if use_strong
        else [["deepseek-v4.1-flash", "glm-5.3-flash", "hy4-flash"]]
    )
    raw_panel = router.pick_diverse_panel(
        "challenge",
        count=1,
        strong_tier=use_strong,
        slot_preferences=slot_prefs,
    )
    if not raw_panel:
        return state
    fitted_panel, fitted_costs = router.fit_panel_to_budget(
        "challenge",
        raw_panel,
        [msgs],
        budget_cny=state.remaining_budget(),
    )
    mdl = fitted_panel[0] if fitted_panel else None
    if not mdl:
        return state

    slot_reserve = state.reserve_up_to(fitted_costs[0] if fitted_costs else 0.0)
    stage_deadline = (
        min(state.scenario_deadline, time.monotonic() + 65.0)
        if state.scenario_deadline is not None
        else time.monotonic() + 65.0
    )
    target_cids = {c.cluster_id for c in target_clusters}
    valid_aliases = set(basket.alias_to_pid.keys())
    try:
        res = router.call_structured(
            role="challenge",
            messages=msgs,
            model=mdl,
            effort_override=None,
            max_tokens_override=None,
            scenario_budget_remaining_cny=state.remaining_budget() + slot_reserve,
            max_wait_seconds=55.0,
            deadline=stage_deadline,
            scenario_name=graph.scenario_name,
            valid_clusters=target_cids,
            valid_aliases=valid_aliases,
            allow_fallback=True,
            allow_repair=True,
            strong_tier=use_strong and not is_flash_model(mdl),
        )
        state.record_llm_usage(
            res.cost_cny,
            calls=1 if res.response is not None else 0,
            released_reservation=slot_reserve,
        )
    except Exception:
        state.release_scenario_budget(slot_reserve)
        raise

    if not res.ok or not isinstance(res.data, dict):
        return state

    c_verdict = normalize_verdict(res.data.get("verdict"))
    if c_verdict not in {"attack", "benign"}:
        return state

    primary_cids = {c.cluster_id for c in primary_clusters}
    if c_verdict == "attack":
        conf_clusters, _ = basket.resolve_clusters(
            res.data.get("confirmed_clusters") or res.data.get("selected_clusters") or [],
            allowed_ids=target_cids,
        )
        confirmed_cids = [c.cluster_id for c in conf_clusters]
    else:
        confirmed_cids = []

    excl_pids = set(basket.resolve_aliases(res.data.get("exclude_event_aliases")))
    raw_objs = res.data.get("objections")
    objections = [str(o).strip() for o in (raw_objs if isinstance(raw_objs, list) else []) if str(o).strip()][:5]
    try:
        conf = float(res.data.get("confidence", 0.85))
    except (TypeError, ValueError):
        conf = 0.85

    conflict = (c_verdict != prop.verdict) or (
        prop.verdict == "attack" and bool(primary_cids - set(confirmed_cids))
    )
    used_model = res.model or mdl
    dropped_cids = sorted(target_cids - set(confirmed_cids)) if c_verdict == "attack" else sorted(target_cids)
    excl_aliases = [basket.pid_to_alias[p] for p in sorted(excl_pids) if p in basket.pid_to_alias][:12]

    summary_parts = [
        f"model={used_model}",
        f"verdict={c_verdict}",
        f"conflict={conflict}",
        f"trigger={trigger}",
    ]
    if confirmed_cids:
        summary_parts.append(f"confirmed_clusters={confirmed_cids}")
    if dropped_cids:
        summary_parts.append(f"rejected_clusters={dropped_cids}")
    if excl_aliases:
        summary_parts.append(f"suggested_exclude_aliases={excl_aliases}")
    if objections:
        summary_parts.append("objections=" + "; ".join(objections[:3]))
    summary_str = " | ".join(summary_parts)

    state.challenge = ChallengeOutcome(
        ran=True,
        verdict=c_verdict,
        conflict=conflict,
        confirmed_cids=confirmed_cids,
        exclude_pids=excl_pids,
        objections=objections,
        summary=summary_str,
        confidence=conf,
        model=used_model,
    )
    if conflict or objections or excl_aliases:
        state.ledger.add_counter_evidence(
            CounterEvidence(
                target=",".join(dropped_cids[:4]) or ",".join(c.cluster_id for c in target_clusters[:4]) or "proposal",
                verdict=c_verdict,
                reason="; ".join(objections[:3])[:220] or f"challenger ruled {c_verdict}",
                exclude_aliases=excl_aliases[:10],
            )
        )
    logger.info(
        "[%s] Challenge trigger=%s model=%s verdict=%s conflict=%s kept=%s excl=%d",
        graph.scenario_name,
        trigger,
        used_model,
        c_verdict,
        conflict,
        confirmed_cids,
        len(excl_pids),
    )
    return state
