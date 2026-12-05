from __future__ import annotations

import math
import time
from collections import Counter

from submission_agent.context.assembler import build_triage_messages
from submission_agent.llm.router import FAMILY_DEEPSEEK, FAMILY_GLM, FAMILY_HY4, model_family
from submission_agent.llm.structured import normalize_verdict
from submission_agent.orchestration.cluster_selection import run_parallel_slots
from submission_agent.orchestration.state import InvestigationState, TriageOutcome
from submission_agent.utils.logging_utils import get_logger

logger = get_logger("aptagent.orchestration.triage")


def _select_triage_k(state: InvestigationState) -> int:
    rem_s = state.remaining_seconds()
    rem_b = state.remaining_budget()
    if state.tier == 1 and rem_s > 65.0 and rem_b >= 0.08:
        return 4
    if state.tier <= 2 and rem_s > 50.0 and rem_b >= 0.06:
        return 3
    if state.tier <= 3 and rem_s > 35.0 and rem_b >= 0.03:
        return 2
    return 1


def triage_node(state: InvestigationState) -> InvestigationState:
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
    slot_messages: list[list[dict[str, str]]] = []
    for idx in range(k):
        if idx < 2 or state.is_compact:
            slot_messages.append(shared_msgs)
        else:
            slot_messages.append(
                build_triage_messages(
                    graph=graph,
                    basket=basket,
                    initial_clusters=state.initial_clusters,
                    is_compact=False,
                    pid_to_clusters=toolbox.pid_to_clusters,
                    max_compact_events=min(state.max_events, 120),
                    shuffle_tail_seed=100 + idx,
                    fixed_head=35,
                    supplemental_focus=False,
                )
            )

    fam_seq = (
        [FAMILY_DEEPSEEK, FAMILY_DEEPSEEK, FAMILY_HY4, FAMILY_GLM]
        if k >= 4
        else [FAMILY_DEEPSEEK, FAMILY_HY4, FAMILY_GLM]
    )
    panel = router.pick_diverse_panel(
        "triage",
        count=k,
        strong_tier=False,
        family_sequence=fam_seq,
    )
    stage_deadline = min(
        state.scenario_deadline if state.scenario_deadline is not None else float("inf"),
        time.monotonic() + 75.0,
    )
    valid_cids = set(basket.visible_cluster_ids)

    def _run_slot(slot_idx: int) -> tuple[bool, dict[str, object], float]:
        mdl = panel[slot_idx] if slot_idx < len(panel) else None
        fam = model_family(mdl or "")
        if fam == FAMILY_DEEPSEEK:
            eff = "none"
            max_toks = 2048
        else:
            eff = "low"
            max_toks = 4096
        slot_msgs = slot_messages[slot_idx] if slot_idx < len(slot_messages) else shared_msgs
        wait_cap = 48.0 if "glm-5.3-flash" in (mdl or "").lower() else 58.0
        est_c = router.estimate_call_cost(mdl, slot_msgs, effort=eff, max_tokens=max_toks) if mdl else 0.02
        slot_reserve = state.reserve_up_to(est_c)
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

    raw_results = run_parallel_slots(k, _run_slot, default_on_error=(False, {}, 0.0))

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

    is_attack = attack_votes >= 2 if k >= 2 else attack_votes >= 1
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
