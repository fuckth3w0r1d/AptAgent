from __future__ import annotations

import math
import time
from collections import Counter

from submission_agent.context.assembler import build_triage_messages
from submission_agent.llm.structured import normalize_verdict
from submission_agent.orchestration.cluster_selection import run_parallel_slots
from submission_agent.orchestration.state import InvestigationState, TriageOutcome
from submission_agent.utils.logging_utils import get_logger

logger = get_logger("aptagent.orchestration.triage")


def _select_triage_k(state: InvestigationState) -> int:
    rem_s = state.remaining_seconds()
    rem_b = state.remaining_budget()
    is_tiny_compact = state.is_compact and state.graph is not None and len(state.graph.clusters) <= 4
    if state.tier == 1 and rem_s > 120.0 and rem_b >= 0.14 and not is_tiny_compact:
        return 4
    if state.tier <= 2 and rem_s > 45.0 and rem_b >= 0.05:
        return 3
    if state.tier <= 3 and rem_s > 30.0 and rem_b >= 0.025:
        return 2
    return 1


def triage_node(state: InvestigationState) -> InvestigationState:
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
    shared_msgs = build_triage_messages(
        graph=graph,
        basket=basket,
        initial_clusters=state.initial_clusters,
        is_compact=state.is_compact,
        pid_to_clusters=toolbox.pid_to_clusters,
        max_compact_events=min(state.max_events, 120),
        shuffle_tail_seed=None,
        fixed_head=35,
        supplemental_focus=False,
    )
    focus_msgs = (
        build_triage_messages(
            graph=graph,
            basket=basket,
            initial_clusters=state.initial_clusters,
            is_compact=state.is_compact,
            pid_to_clusters=toolbox.pid_to_clusters,
            max_compact_events=min(state.max_events, 120),
            shuffle_tail_seed=48,
            fixed_head=35,
            supplemental_focus=True,
        )
        if k >= 3 and not state.is_compact
        else shared_msgs
    )

    alt_msgs = (
        build_triage_messages(
            graph=graph,
            basket=basket,
            initial_clusters=state.initial_clusters,
            is_compact=state.is_compact,
            pid_to_clusters=toolbox.pid_to_clusters,
            max_compact_events=min(state.max_events, 120),
            shuffle_tail_seed=31,
            fixed_head=35,
            supplemental_focus=False,
        )
        if k >= 4 and not state.is_compact
        else shared_msgs
    )

    if k == 4:
        slot_prefs = [
            ["deepseek-v4.1-flash"],
            ["deepseek-v4.1-flash"],
            ["hy4-flash", "hy4"],
            ["glm-5.3-flash"],
        ]
        slot_messages = [shared_msgs, alt_msgs, focus_msgs, shared_msgs]
        base_efforts = ["none", "none", "low", "low"]
        slot_max_tokens = [2048, 2048, 3072, 3072]
        slot_waits = [40.0, 40.0, 48.0, 38.0]
        hy4_slot_idx = 2
    elif k == 3:
        slot_prefs = [
            ["deepseek-v4.1-flash"],
            ["hy4-flash", "hy4"],
            ["glm-5.3-flash"],
        ]
        slot_messages = [shared_msgs, focus_msgs, shared_msgs]
        base_efforts = ["none", "low", "low"]
        slot_max_tokens = [2048, 3072, 3072]
        slot_waits = [40.0, 50.0, 38.0]
        hy4_slot_idx = 1
    elif k == 2:
        slot_prefs = [
            ["deepseek-v4.1-flash"],
            ["hy4-flash", "hy4"],
        ]
        slot_messages = [shared_msgs, shared_msgs]
        base_efforts = ["none", "low"]
        slot_max_tokens = [2048, 3072]
        slot_waits = [40.0, 50.0]
        hy4_slot_idx = 1
    else:
        slot_prefs = [["deepseek-v4.1-flash"]]
        slot_messages = [shared_msgs]
        base_efforts = ["none"]
        slot_max_tokens = [2048]
        slot_waits = [40.0]
        hy4_slot_idx = -1

    raw_panel = router.pick_diverse_panel(
        "triage",
        count=k,
        strong_tier=False,
        slot_preferences=slot_prefs,
    )
    n_slots = len(raw_panel)
    slot_efforts: list[str] = []
    for idx in range(n_slots):
        mdl = raw_panel[idx]
        low_m = (mdl or "").lower()
        eff = base_efforts[idx]
        if idx == hy4_slot_idx and "hy4" in low_m and "flash" not in low_m:
            eff = "none"
        slot_efforts.append(eff)

    fitted_panel, fitted_costs = router.fit_panel_to_budget(
        "triage",
        raw_panel,
        slot_messages[:n_slots],
        budget_cny=state.remaining_budget(),
        effort_overrides=slot_efforts,
        max_tokens_overrides=slot_max_tokens[:n_slots],
    )
    active_slots: list[tuple[int, str, str, int, float, list[dict[str, str]], float]] = []
    for idx, (mdl, est_c) in enumerate(zip(fitted_panel, fitted_costs, strict=False)):
        if not mdl:
            continue
        low_m = mdl.lower()
        eff = slot_efforts[idx]
        if idx == hy4_slot_idx and "hy4" in low_m and "flash" not in low_m:
            eff = "none"
        max_toks = slot_max_tokens[idx]
        wait_cap = 38.0 if "glm" in low_m else slot_waits[idx]
        resv = state.reserve_up_to(est_c)
        active_slots.append((idx, mdl, eff, max_toks, wait_cap, slot_messages[idx], resv))

    stage_deadline = min(
        state.scenario_deadline if state.scenario_deadline is not None else float("inf"),
        time.monotonic() + 72.0,
    )
    valid_cids = set(basket.visible_cluster_ids)

    def _run_slot(slot_pos: int) -> tuple[bool, dict[str, object], float]:
        _, mdl, eff, max_toks, wait_cap, slot_msgs, slot_reserve = active_slots[slot_pos]
        try:
            res = router.call_structured(
                role="triage",
                messages=slot_msgs,
                model=mdl,
                effort_override=eff,
                max_tokens_override=max_toks,
                scenario_budget_remaining_cny=state.remaining_budget() + slot_reserve,
                max_wait_seconds=wait_cap,
                deadline=stage_deadline,
                scenario_name=graph.scenario_name,
                valid_clusters=valid_cids,
                allow_fallback=True,
                allow_repair=True,
            )
            state.record_llm_usage(
                res.cost_cny,
                calls=1 if res.response is not None else 0,
                released_reservation=slot_reserve,
            )
            return res.ok, res.data, res.cost_cny
        except Exception:
            state.release_scenario_budget(slot_reserve)
            raise

    raw_results = run_parallel_slots(len(active_slots), _run_slot, default_on_error=(False, {}, 0.0))

    attack_votes = 0
    benign_votes = 0
    confirm_votes: Counter[str] = Counter()
    suspect_votes: Counter[str] = Counter()
    attack_summaries: list[tuple[float, str]] = []
    benign_confs: list[float] = []

    for ok, data, _ in raw_results:
        if not ok or not isinstance(data, dict):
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
        state.triage = TriageOutcome(status="failed")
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
            state.triage = TriageOutcome(
                status="benign",
                attack_votes=attack_votes,
                benign_votes=benign_votes,
                total_valid=total_valid,
                lead_cluster_ids=all_leads,
                confidence=avg_b,
            )
    else:
        cluster_thresh = max(2, math.ceil(attack_votes * 0.6)) if attack_votes >= 2 else 1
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
