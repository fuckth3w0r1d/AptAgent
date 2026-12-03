from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from submission_agent.context.assembler import build_ta_specialist_messages
from submission_agent.llm.router import FAMILY_DEEPSEEK, FAMILY_GLM, FAMILY_HY4
from submission_agent.orchestration.state import InvestigationState
from submission_agent.orchestration.ta_calibrator import (
    aggregate_voted_tactics,
    calibrate_llm_tactics,
)
from submission_agent.utils.logging_utils import get_logger

logger = get_logger("aptagent.orchestration.ta_attribute")


def ta_attribute_node(state: InvestigationState) -> InvestigationState:
    graph = state.graph
    basket = state.basket
    toolbox = state.toolbox
    router = state.router
    if graph is None or basket is None or toolbox is None or not state.final_confirmed_ids:
        return state

    out_cfg = state.ctx.config.output
    min_hp = float(out_cfg.get("min_high_prior_ta_confidence", 0.60))
    min_gen = float(out_cfg.get("min_general_ta_confidence", 0.72))
    min_unanch = float(out_cfg.get("min_unanchored_ta_confidence", 0.80))

    attack_summary = state.proposal.attack_summary if state.proposal is not None else ""
    draft_tactics = state.proposal.draft_tactics if state.proposal is not None else []
    confirmed_ids = state.final_confirmed_ids

    rem_s = state.remaining_seconds()
    rem_b = state.remaining_budget()
    if router is None or not state.can_use_llm:
        t_count = 0
    elif rem_s > 90.0 and rem_b >= 0.14:
        t_count = 5
    elif rem_s > 45.0 and rem_b >= 0.05:
        t_count = 3
    elif rem_s >= 22.0 and rem_b >= 0.012:
        t_count = 1
    else:
        t_count = 0

    sample_outputs: list[Any] = []
    if t_count >= 1 and router is not None:
        msgs_with_draft = build_ta_specialist_messages(
            graph=graph,
            basket=basket,
            confirmed_ids=confirmed_ids,
            attack_summary=attack_summary,
            draft_tactics=draft_tactics,
            pid_to_clusters=toolbox.pid_to_clusters,
            max_events=120,
            include_draft=True,
        )
        if t_count == 1:
            batches = [msgs_with_draft]
        else:
            msgs_no_draft = build_ta_specialist_messages(
                graph=graph,
                basket=basket,
                confirmed_ids=confirmed_ids,
                attack_summary=attack_summary,
                draft_tactics=draft_tactics,
                pid_to_clusters=toolbox.pid_to_clusters,
                max_events=120,
                include_draft=False,
            )
            if t_count >= 5:
                batches = [msgs_no_draft, msgs_no_draft, msgs_with_draft, msgs_no_draft, msgs_with_draft]
            else:
                batches = [msgs_no_draft, msgs_with_draft, msgs_no_draft]

        fam_seq = (
            [FAMILY_DEEPSEEK, FAMILY_GLM, FAMILY_HY4, FAMILY_DEEPSEEK, FAMILY_GLM]
            if t_count >= 5
            else [FAMILY_DEEPSEEK, FAMILY_GLM, FAMILY_HY4]
        )
        panel = router.pick_diverse_panel(
            "ta_specialist",
            count=t_count,
            strong_tier=state.tier == 1 and rem_b >= 0.35 and rem_s >= 90.0,
            family_sequence=fam_seq,
        )
        stage_deadline = min(
            state.scenario_deadline if state.scenario_deadline is not None else float("inf"),
            time.monotonic() + 90.0,
        )

        def _ta_slot(idx: int) -> Any:
            mdl = panel[idx] if idx < len(panel) else None
            res = router.call_structured(
                role="ta_specialist",
                messages=batches[idx],
                model=mdl,
                effort_override="low",
                max_tokens_override=6144,
                scenario_budget_remaining_cny=state.remaining_budget(),
                max_wait_seconds=65.0,
                deadline=stage_deadline,
                scenario_name=graph.scenario_name,
                allow_fallback=True,
                allow_repair=True,
            )
            state.record_llm_usage(res.cost_cny, calls=1 if res.response is not None else 0)
            if res.ok and isinstance(res.data, dict) and res.data.get("tactics") is not None:
                return res.data.get("tactics")
            return None

        if len(batches) == 1:
            out0 = _ta_slot(0)
            if out0 is not None:
                sample_outputs.append(out0)
        else:
            with ThreadPoolExecutor(max_workers=len(batches)) as pool:
                futs = [pool.submit(_ta_slot, i) for i in range(len(batches))]
                for fut in futs:
                    try:
                        val = fut.result()
                        if val is not None:
                            sample_outputs.append(val)
                    except Exception:
                        continue

    pid_to_cluster = {
        pid: cids[0]
        for pid, cids in toolbox.pid_to_clusters.items()
        if cids
    }
    if sample_outputs:
        ta_map = aggregate_voted_tactics(
            sample_outputs,
            alias_to_pid=basket.alias_to_pid,
            confirmed_ids=confirmed_ids,
            events_by_id=graph.events,
            rule_hits_by_id=graph.rule_hits_by_id,
            ta_evidence_limit=state.ta_limit,
            min_high_prior_conf=min_hp,
            min_general_conf=min_gen,
            min_unanchored_conf=min_unanch,
            pid_to_cluster=pid_to_cluster,
        )
        ta_source = f"specialist_vote_{len(sample_outputs)}of{t_count}"
    else:
        ta_map = calibrate_llm_tactics(
            draft_tactics,
            alias_to_pid=basket.alias_to_pid,
            confirmed_ids=confirmed_ids,
            events_by_id=graph.events,
            rule_hits_by_id=graph.rule_hits_by_id,
            ta_evidence_limit=state.ta_limit,
            min_high_prior_conf=min_hp,
            min_general_conf=min_gen,
            min_unanchored_conf=min_unanch,
            pid_to_cluster=pid_to_cluster,
        )
        ta_source = "draft_fallback"

    final_set = set(confirmed_ids)
    ta_map = {ta: [pid for pid in pids if pid in final_set] for ta, pids in ta_map.items()}
    ta_map = {ta: pids for ta, pids in ta_map.items() if pids}

    state.ta_map = ta_map
    state.ta_meta = {"ta_source": ta_source}
    logger.info("[%s] TAAttribute source=%s tactics=%s", graph.scenario_name, ta_source, sorted(ta_map))
    return state
