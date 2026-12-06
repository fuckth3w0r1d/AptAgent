from __future__ import annotations

import math
import time
from collections import Counter

from submission_agent.context.assembler import build_triage_messages
from submission_agent.llm.structured import normalize_verdict
from submission_agent.orchestration.cluster_selection import run_parallel_slots
from submission_agent.orchestration.state import InvestigationState, TriageOutcome, call_failure_status, decision_reserve
from submission_agent.utils.logging_utils import get_logger

logger = get_logger("aptagent.orchestration.triage")


def _select_triage_k(state: InvestigationState) -> int:
    rem_s = state.remaining_seconds()
    rem_b = state.remaining_budget()
    if state.tier == 1 and rem_s > 75.0 and rem_b >= 0.14:
        return 4
    if state.tier <= 2 and rem_s > 45.0 and rem_b >= 0.05:
        return 3
    if state.tier <= 3 and rem_s > 30.0 and rem_b >= 0.025:
        return 2
    return 1


def triage_node(state: InvestigationState) -> InvestigationState:
    state.node_outcomes["triage"] = "unsupported"
    state.refresh_tier()
    graph = state.graph
    basket = state.basket
    toolbox = state.toolbox
    router = state.router
    if graph is None or basket is None or toolbox is None or router is None or not state.can_use_llm:
        return state
    if not state.initial_clusters:
        state.triage = TriageOutcome(status="empty_clusters")
        return state

    k = _select_triage_k(state)
    slot_messages = [
        build_triage_messages(
            graph=graph,
            basket=basket,
            initial_clusters=state.initial_clusters,
            is_compact=state.is_compact,
            pid_to_clusters=toolbox.pid_to_clusters,
            max_compact_events=min(state.max_events, 120),
            shuffle_tail_seed=17 + idx * 31,
            fixed_head=35,
            supplemental_focus=idx in (1, 2),
        )
        for idx in range(k)
    ]
    models = ["deepseek-v4.1-flash", "hy4-flash", "glm-5.3-flash"]
    if k == 4:
        models.insert(1, "deepseek-v4.1-flash")
    panel = router.pick_diverse_panel(
        "triage", count=k, strong_tier=False, slot_preferences=[[model] for model in models[:k]],
    )
    efforts = ["none" if k == 4 and idx == 1 else "low" for idx in range(len(panel))]
    token_caps = [3072 if effort == "none" else 4096 for effort in efforts]
    estimates = [
        router.estimate_call_cost(model, slot_messages[idx], effort=efforts[idx], max_tokens=token_caps[idx])
        for idx, model in enumerate(panel)
    ]
    cheapest = min((cost for cost in estimates if cost > 0), default=0.0)
    reserve = decision_reserve(state.remaining_budget(), cheapest_call=cheapest)
    budgets = state.plan_panel_budgets(estimates, reserve_for_later=reserve)
    admitted = [idx for idx, amount in enumerate(budgets) if amount]
    stage_deadline = min(
        state.scenario_deadline if state.scenario_deadline is not None else float("inf"),
        time.monotonic() + 65.0,
    )
    valid_cids = set(basket.visible_cluster_ids)

    def _run_slot(slot_idx: int):
        idx = admitted[slot_idx]
        res = state.call_model(
            role="triage",
            messages=slot_messages[idx],
            model=panel[idx],
            effort_override=efforts[idx],
            max_tokens_override=token_caps[idx],
            scenario_budget_remaining_cny=budgets[idx],
            max_wait_seconds=40.0 if efforts[idx] == "none" else 55.0,
            deadline=stage_deadline,
            scenario_name=graph.scenario_name,
            valid_clusters=valid_cids,
            allow_fallback=True,
            allow_repair=True,
        )
        return res.data if res.ok else {}, "unsupported" if res.ok else call_failure_status(res)

    raw_results = run_parallel_slots(len(admitted), _run_slot, default_on_error=({}, "provider_failed"))

    attack_votes = 0
    benign_votes = 0
    confirm_votes: Counter[str] = Counter()
    suspect_votes: Counter[str] = Counter()
    attack_summaries: list[tuple[float, str]] = []
    benign_confs: list[float] = []

    for data, _ in raw_results:
        if not data:
            continue
        verdict = normalize_verdict(data.get("verdict"))
        if verdict not in {"attack", "benign"}:
            continue
        try:
            conf = float(data.get("confidence", 0.85))
        except (TypeError, ValueError):
            conf = 0.85
        summary = str(data.get("attack_summary") or data.get("attack_chain_summary") or "").strip()
        if verdict == "benign":
            benign_votes += 1
            benign_confs.append(conf)
            continue
        raw_conf = data.get("confirmed_clusters") or data.get("selected_clusters") or []
        raw_susp = data.get("suspect_clusters") or data.get("borderline_clusters") or []
        conf_clusters, _ = basket.resolve_clusters(raw_conf)
        susp_clusters, _ = basket.resolve_clusters(raw_susp)
        if not conf_clusters and not susp_clusters:
            continue
        attack_votes += 1
        if summary:
            attack_summaries.append((conf, summary))
        for c in conf_clusters:
            confirm_votes[c.cluster_id] += 1
        for c in susp_clusters:
            suspect_votes[c.cluster_id] += 1

    total_valid = attack_votes + benign_votes
    if total_valid == 0:
        failures = {status for _, status in raw_results}
        status = "timed_out" if "timed_out" in failures else "provider_failed" if "provider_failed" in failures else "unsupported"
        state.node_outcomes["triage"] = status
        state.triage = TriageOutcome(status=status)
        return state

    is_attack = attack_votes >= 2 if total_valid >= 2 else attack_votes >= 1
    if not is_attack:
        all_leads = [
            cid
            for cid, _ in sorted(
                (confirm_votes + suspect_votes).items(),
                key=lambda item: (-item[1], item[0]),
            )
        ]
        avg_b = sum(benign_confs) / len(benign_confs) if benign_confs else 0.85
        min_valid_fast = min(k, 3)
        if state.strong_signal_clusters or attack_votes >= 1 or total_valid < min_valid_fast:
            state.triage = TriageOutcome(
                status="benign_strong_check",
                attack_votes=attack_votes,
                benign_votes=benign_votes,
                total_valid=total_valid,
                lead_cluster_ids=all_leads,
                confidence=avg_b,
            )
        else:
            state.node_outcomes["triage"] = "verified_benign"
            state.triage = TriageOutcome(
                status="benign",
                attack_votes=attack_votes,
                benign_votes=benign_votes,
                total_valid=total_valid,
                lead_cluster_ids=all_leads,
                confidence=avg_b,
            )
    else:
        state.node_outcomes["triage"] = "attack"
        cluster_thresh = max(2, math.ceil(attack_votes / 2)) if attack_votes >= 2 else 1
        ranked_confirm = sorted(confirm_votes.items(), key=lambda item: (-item[1], item[0]))
        consensus_ids = [cid for cid, cnt in ranked_confirm if cnt >= cluster_thresh]
        if not consensus_ids:
            ranked_any = sorted((confirm_votes + suspect_votes).items(), key=lambda item: (-item[1], item[0]))
            consensus_ids = [cid for cid, _ in ranked_any[:2]]
        consensus_set = set(consensus_ids)
        consensus_clusters = [c for cid in consensus_ids if (c := graph.get_cluster(cid)) is not None]
        lead_ids = [
            cid
            for cid, _ in sorted((confirm_votes + suspect_votes).items(), key=lambda item: (-item[1], item[0]))
            if cid not in consensus_set
        ]
        attack_summaries.sort(key=lambda item: -item[0])
        state.triage = TriageOutcome(
            status="attack",
            attack_votes=attack_votes,
            benign_votes=benign_votes,
            total_valid=total_valid,
            consensus_clusters=consensus_clusters,
            lead_cluster_ids=lead_ids,
            summary=attack_summaries[0][1] if attack_summaries else "",
            confidence=sum(c for c, _ in attack_summaries) / len(attack_summaries) if attack_summaries else 0.85,
        )

    logger.info(
        "[%s] Triage status=%s attack=%d/%d consensus=%s leads=%s",
        graph.scenario_name,
        state.triage.status,
        state.triage.attack_votes,
        state.triage.total_valid,
        [c.cluster_id for c in state.triage.consensus_clusters],
        state.triage.lead_cluster_ids[:6],
    )
    return state
