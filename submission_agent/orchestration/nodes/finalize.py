from __future__ import annotations

import contextlib
import json
import time

from submission_agent.orchestration.nodes.adjudicate import _checkpoint_or_proposal
from submission_agent.orchestration.nodes.ta_attribute import build_ta_candidate_pool, grounded_ta_ids
from submission_agent.orchestration.state import InvestigationState
from submission_agent.orchestration.ta_calibrator import build_deterministic_tactics
from submission_agent.schema import ScenarioPrediction


def finalize_node(state: InvestigationState) -> InvestigationState:
    prop = state.proposal
    if (
        state.final_prediction is None and not state.final_confirmed_ids
        and prop and prop.verdict == "attack" and not prop.from_triage_fallback
    ):
        _checkpoint_or_proposal(state)
    pred = state.final_prediction
    if pred is None:
        if state.final_confirmed_ids:
            state.mode = state.mode or "agent_attack"
            pred = ScenarioPrediction(
                ta_physical_ids=state.ta_map,
                physical_id_set=list(state.final_confirmed_ids),
                metadata={
                    "mode": state.mode,
                    "triage": f"{state.triage.attack_votes}/{state.triage.total_valid}",
                    "tool_turns": state.proposal.tool_turns if state.proposal is not None else 0,
                    "confirmed_clusters": [c.cluster_id for c in state.final_clusters],
                    "extra_ids": state.final_extra_count,
                    "excluded_count": state.final_excluded_count,
                    "cohesion_pruned_hosts": list(state.cohesion_pruned_hosts),
                    **state.adjudicate_meta,
                    **state.ta_meta,
                },
            )
        elif state.checkpoint_prediction is not None:
            pred = state.checkpoint_prediction
        else:
            pred = ScenarioPrediction(ta_physical_ids={}, physical_id_set=[], metadata={"mode": state.mode or "empty_fallback"})

    pred = ScenarioPrediction(
        ta_physical_ids=dict(pred.ta_physical_ids) if pred.physical_id_set else {},
        physical_id_set=list(pred.physical_id_set),
        metadata={**pred.metadata, **state.adjudicate_meta},
    )
    if pred.physical_id_set and not pred.ta_physical_ids and state.graph is not None:
        candidate_ids = (
            build_ta_candidate_pool(state) if state.final_prediction is None and state.final_confirmed_ids
            else grounded_ta_ids(state, pred.physical_id_set)
        )
        pid_to_cluster = (
            {pid: cids[0] for pid, cids in state.toolbox.pid_to_clusters.items() if cids}
            if state.toolbox is not None else None
        )
        pred.ta_physical_ids = build_deterministic_tactics(
            candidate_ids, events_by_id=state.graph.events, rule_hits_by_id=state.graph.rule_hits_by_id,
            ta_evidence_limit=state.ta_limit, pid_to_cluster=pid_to_cluster,
        )
        if pred.ta_physical_ids:
            state.ta_map = pred.ta_physical_ids
            state.ta_meta["ta_source"] = pred.metadata["ta_source"] = "deterministic_fallback"
    verified_benign = any(
        state.node_outcomes.get(node) == "verified_benign" for node in ("adjudicate", "blindspot_audit")
    )
    if pred.physical_id_set:
        state.node_outcomes["finalize"] = "attack"
    else:
        state.node_outcomes["finalize"] = "verified_benign" if verified_benign else "unsupported"
    extra_graph_s = state.ctx.prebuilt_graph_seconds if state.ctx.prebuilt_graph is not None else 0.0
    pred.metadata.update(
        {
            "analyzer": state.ctx.config.analyzer,
            "tier": state.tier,
            "total_events": state.graph.total_events if state.graph is not None else 0,
            "store_events": len(state.graph.store) if state.graph is not None else 0,
            "clusters": len(state.graph.clusters) if state.graph is not None else 0,
            "llm_calls": state.llm_calls,
            "scenario_spent_cny": round(state.spent_cny, 6),
            "graph_seconds": round(state.graph_seconds, 2),
            "elapsed_seconds": round(time.monotonic() - state.start_monotonic + extra_graph_s, 2),
            "node_outcomes": dict(state.node_outcomes),
            "blindspot_audited": state.blindspot_audited,
            "blindspot_escalated": state.blindspot_escalated,
        }
    )
    if state.basket is not None:
        pred.metadata["discovered_clusters"] = len(state.basket.discovered_cluster_ids)
        pred.metadata["discovered_events"] = len(state.basket.discovered_event_ids)

    if state.ctx.trace_dir is not None:
        with contextlib.suppress(Exception):
            state.ctx.trace_dir.mkdir(parents=True, exist_ok=True)
            trace_payload = {
                "scenario": state.ctx.scenario_name,
                "metadata": pred.metadata,
                "ledger": state.ledger.to_trace_dict(),
                "submitted_ta": sorted(pred.ta_physical_ids.keys()),
                "submitted_ids_count": len(pred.physical_id_set),
            }
            (state.ctx.trace_dir / f"{state.ctx.scenario_name}.trace.json").write_text(
                json.dumps(trace_payload, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )

    state.final_prediction = pred
    return state
