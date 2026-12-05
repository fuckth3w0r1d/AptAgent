from __future__ import annotations

import contextlib
import json
import time

from submission_agent.orchestration.state import InvestigationState
from submission_agent.orchestration.ta_calibrator import build_deterministic_tactics
from submission_agent.schema import ScenarioPrediction


def finalize_node(state: InvestigationState) -> InvestigationState:
    pred = state.final_prediction
    if pred is None:
        if state.final_confirmed_ids:
            ta_map = dict(state.ta_map)
            if not ta_map and state.graph is not None:
                pid_to_cluster = (
                    {pid: cids[0] for pid, cids in state.toolbox.pid_to_clusters.items() if cids}
                    if state.toolbox is not None
                    else None
                )
                ta_map = build_deterministic_tactics(
                    state.final_confirmed_ids,
                    events_by_id=state.graph.events,
                    rule_hits_by_id=state.graph.rule_hits_by_id,
                    ta_evidence_limit=state.ta_limit,
                    pid_to_cluster=pid_to_cluster,
                )
            state.mode = state.mode or "agent_attack"
            triage_label = (
                "fast_skipped"
                if state.triage_fast_skipped
                else f"{state.triage.attack_votes}/{state.triage.total_valid}"
            )
            pred = ScenarioPrediction(
                ta_physical_ids=ta_map,
                physical_id_set=list(state.final_confirmed_ids),
                metadata={
                    "mode": state.mode,
                    "triage": triage_label,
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
            pred = ScenarioPrediction(ta_physical_ids={}, physical_id_set=[], metadata={"mode": "empty_fallback"})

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
            "triage_fast_skipped": state.triage_fast_skipped,
            "blindspot_audited": state.blindspot_audited,
            "blindspot_escalated": state.blindspot_escalated,
        }
    )
    if state.triage_fast_skipped and pred.metadata.get("triage") == "0/0":
        pred.metadata["triage"] = "fast_skipped"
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
