from __future__ import annotations

from submission_agent.orchestration.nodes import (
    adjudicate_node,
    blindspot_audit_node,
    build_env_node,
    finalize_node,
    investigate_node,
    ta_attribute_node,
    triage_node,
)
from submission_agent.orchestration.state import InvestigationState, ScenarioRunContext
from submission_agent.orchestration.state_graph import END, GraphRunResult, StateGraph
from submission_agent.schema import ScenarioPrediction


def _has_fast_path_anchor(state: InvestigationState) -> bool:
    graph = state.graph
    if graph is None or not state.strong_signal_clusters:
        return False
    linked_cids = {str(lk[k]) for lk in graph.cross_cluster_links for k in ("src", "dst")}
    for c in state.strong_signal_clusters:
        if c.cadence_tag == "PERIODIC_BG":
            continue
        if c.max_rule_score >= 0.90:
            return True
        if c.max_rule_score >= 0.85 and (
            c.has_novel_image or len(c.modalities) >= 2 or len(c.hosts) >= 2 or c.cluster_id in linked_cids
        ):
            return True
    return False


def _route_after_build_env(state: InvestigationState) -> str:
    if state.final_prediction is not None or not state.can_use_llm:
        return "finalize"
    if state.graph is not None and not state.graph.clusters:
        return "blindspot_audit"
    if _has_fast_path_anchor(state):
        state.triage_fast_skipped = True
        return "investigate"
    return "triage"


def _route_after_triage(state: InvestigationState) -> str:
    if state.triage.status in {"benign", "empty_clusters"}:
        return "blindspot_audit"
    if state.triage.status == "failed":
        return "finalize"
    return "investigate"


def _route_after_blindspot(state: InvestigationState) -> str:
    if state.blindspot_escalated:
        return "investigate"
    return "finalize"


def _route_after_investigate(state: InvestigationState) -> str:
    if state.proposal is None:
        return "finalize"
    if (
        state.proposal.verdict == "benign"
        and not state.blindspot_audited
        and state.triage.status != "attack"
        and not state.strong_signal_clusters
    ):
        return "blindspot_audit"
    return "adjudicate"


def _route_after_adjudicate(state: InvestigationState) -> str:
    if state.final_prediction is not None or not state.final_confirmed_ids:
        return "finalize"
    return "ta_attribute"


def _should_abort_to_finalize(state: InvestigationState, next_node: str) -> bool:
    if next_node in {"build_env", "finalize"}:
        return False
    if state.ctx.budget.is_hard_fused():
        return True
    return state.remaining_seconds() < 12.0


def build_investigation_graph() -> StateGraph[InvestigationState]:
    graph: StateGraph[InvestigationState] = StateGraph()
    graph.add_node("build_env", build_env_node)
    graph.add_node("triage", triage_node)
    graph.add_node("blindspot_audit", blindspot_audit_node)
    graph.add_node("investigate", investigate_node)
    graph.add_node("adjudicate", adjudicate_node)
    graph.add_node("ta_attribute", ta_attribute_node)
    graph.add_node("finalize", finalize_node)

    graph.set_entry_point("build_env")
    graph.set_fallback_node("finalize")

    graph.add_conditional_edges("build_env", _route_after_build_env)
    graph.add_conditional_edges("triage", _route_after_triage)
    graph.add_conditional_edges("blindspot_audit", _route_after_blindspot)
    graph.add_conditional_edges("investigate", _route_after_investigate)
    graph.add_conditional_edges("adjudicate", _route_after_adjudicate)
    graph.add_edge("ta_attribute", "finalize")
    graph.add_edge("finalize", END)
    return graph


def run_scenario_workflow(ctx: ScenarioRunContext) -> tuple[ScenarioPrediction, GraphRunResult[InvestigationState]]:
    state = InvestigationState(ctx=ctx)
    workflow = build_investigation_graph()
    result = workflow.run(state, max_steps=16, should_abort=_should_abort_to_finalize)
    pred = result.state.final_prediction
    if pred is None:
        pred = result.state.checkpoint_prediction or ScenarioPrediction(
            ta_physical_ids={},
            physical_id_set=[],
            metadata={"mode": "workflow_empty_fallback"},
        )
    return pred, result
