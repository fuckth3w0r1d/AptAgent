from __future__ import annotations

import time

from submission_agent.context.assembler import build_challenge_messages
from submission_agent.llm.router import FAMILY_DEEPSEEK, FAMILY_GLM, FAMILY_HY4
from submission_agent.llm.structured import normalize_verdict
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
            h
            for c in prop.confirmed_clusters
            for h in c.hosts
            if h and not graph.is_sensor_host(h)
        }
        if len(hosts) >= 2:
            reasons.append("multi_host_proposal")
        if any(
            c.cadence_tag == "PERIODIC_BG"
            or (c.max_rule_score < 0.90 and len(c.ambient_ids) > 2 * max(1, len(c.core_witness_ids)))
            for c in prop.confirmed_clusters
        ):
            reasons.append("high_ambient_or_periodic")
    return ",".join(reasons)


def challenge_node(state: InvestigationState) -> InvestigationState:
    graph = state.graph
    basket = state.basket
    toolbox = state.toolbox
    router = state.router
    prop = state.proposal
    if graph is None or basket is None or toolbox is None or router is None or prop is None or not state.can_use_llm:
        return state

    trigger = _detect_challenge_trigger(state)
    if not trigger:
        return state
    if state.remaining_budget() < 0.06 or state.remaining_seconds() < 40.0 or state.tier >= 3:
        return state

    if prop.verdict == "attack":
        target_clusters = list(prop.confirmed_clusters)
        target_extra = list(prop.extra_pids)
        target_excl = set(prop.excluded_pids)
        target_summary = prop.attack_summary
    else:
        target_clusters = (
            list(state.triage.consensus_clusters)
            or list(state.strong_signal_clusters[:2])
            or [c for cid in state.triage.lead_cluster_ids[:2] if (c := graph.get_cluster(cid)) is not None]
        )
        target_extra = []
        target_excl = set()
        dispute_parts = [
            f"Triage attack summary ({state.triage.attack_votes}/{state.triage.total_valid} attack votes): {state.triage.summary or '-'}",
            f"Investigator benign assessment (tool_turns={prop.tool_turns}, conf={prop.confidence:.2f}): {(prop.attack_summary or '-')[:600]}",
        ]
        ledger_sum = state.ledger.render_compact_summary()
        if ledger_sum:
            dispute_parts.append(f"Investigation ledger:\n{ledger_sum[:1000]}")
        target_summary = "\n".join(dispute_parts)

    if not target_clusters and not target_extra:
        return state

    msgs = build_challenge_messages(
        graph=graph,
        basket=basket,
        toolbox=toolbox,
        confirmed_clusters=target_clusters,
        extra_pids=target_extra,
        excluded_pids=target_excl,
        attack_summary=target_summary,
        pid_to_clusters=toolbox.pid_to_clusters,
        trigger_reason=trigger,
    )
    use_strong_glm = state.tier == 1 and state.remaining_budget() >= 0.25
    panel = router.pick_diverse_panel(
        "challenge",
        count=1,
        strong_tier=use_strong_glm,
        family_sequence=[FAMILY_GLM, FAMILY_HY4, FAMILY_DEEPSEEK],
    )
    challenger_model = panel[0] if panel else None
    stage_deadline = min(
        state.scenario_deadline if state.scenario_deadline is not None else float("inf"),
        time.monotonic() + 70.0,
    )

    res = router.call_structured(
        role="challenge",
        messages=msgs,
        model=challenger_model,
        effort_override="low",
        max_tokens_override=6144,
        scenario_budget_remaining_cny=state.remaining_budget(),
        max_wait_seconds=60.0,
        deadline=stage_deadline,
        scenario_name=graph.scenario_name,
        valid_clusters={c.cluster_id for c in target_clusters},
        valid_aliases=set(basket.alias_to_pid.keys()),
        allow_fallback=True,
        allow_repair=True,
    )
    state.record_llm_usage(res.cost_cny, calls=1 if res.response is not None else 0)
    if not res.ok or not res.data:
        return state

    data = res.data
    c_verdict = normalize_verdict(data.get("verdict"))
    if c_verdict not in {"attack", "benign"}:
        return state
    raw_objs = data.get("objections")
    objections = [str(o).strip() for o in raw_objs if str(o).strip()] if isinstance(raw_objs, list) else []
    excl_pids = set(basket.resolve_aliases(data.get("exclude_event_aliases")))
    excl_aliases = sorted(basket.pid_to_alias[p] for p in excl_pids if p in basket.pid_to_alias)
    target_cid_set = {c.cluster_id for c in target_clusters}
    confirmed_cids: list[str] = []
    dropped_cids: list[str] = []
    if c_verdict == "attack" and isinstance(data.get("confirmed_clusters"), list):
        kept_cs, _ = basket.resolve_clusters(data.get("confirmed_clusters"), allowed_ids=target_cid_set)
        if kept_cs:
            confirmed_cids = [c.cluster_id for c in kept_cs]
            kept_cid_set = set(confirmed_cids)
            dropped_cids = [c.cluster_id for c in target_clusters if c.cluster_id not in kept_cid_set]
    conflict = c_verdict != prop.verdict
    summary_parts = [f"challenger_model={res.model}", f"verdict={c_verdict}", f"trigger={trigger}"]
    if objections:
        summary_parts.append("objections=" + "; ".join(objections[:3]))
    zero_rule_dropped = [
        cid
        for cid in dropped_cids
        if (dc := graph.get_cluster(cid)) is not None and dc.max_rule_score < 0.75 and not dc.has_novel_image
    ]
    if zero_rule_dropped:
        summary_parts.append(f"uncorroborated_bystander_clusters={zero_rule_dropped[:6]}")
    if excl_aliases:
        summary_parts.append(f"suggested_exclude_aliases={excl_aliases[:20]}")
    summary_str = " | ".join(summary_parts)

    state.challenge = ChallengeOutcome(
        ran=True,
        trigger_reason=trigger,
        verdict=c_verdict,
        objections=objections,
        exclude_pids=excl_pids,
        confirmed_cluster_ids=confirmed_cids,
        dropped_cluster_ids=dropped_cids,
        conflict=conflict,
        summary=summary_str,
    )
    state.ledger.add_counter_evidence(
        CounterEvidence(
            target=",".join(c.cluster_id for c in target_clusters) or "extra_events",
            verdict=c_verdict,
            reason="; ".join(objections[:3]) or f"challenger ruled {c_verdict}",
            exclude_aliases=[
                basket.pid_to_alias[p] for p in excl_pids if p in basket.pid_to_alias
            ][:10],
        )
    )
    logger.info(
        "[%s] Challenge trigger=%s model=%s verdict=%s conflict=%s excl=%d",
        graph.scenario_name,
        trigger,
        res.model,
        c_verdict,
        conflict,
        len(excl_pids),
    )
    return state
