from __future__ import annotations

from submission_agent.orchestration.nodes import (
    adjudicate_node,
    blindspot_audit_node,
    build_env_node,
    challenge_node,
    finalize_node,
    investigate_node,
    ta_attribute_node,
    triage_node,
)
from submission_agent.orchestration.state import InvestigationState, ScenarioRunContext
from submission_agent.orchestration.state_graph import END, GraphRunResult, StateGraph
from submission_agent.schema import ScenarioPrediction


def _route_after_build_env(state: InvestigationState) -> str:
    if state.final_prediction is not None or not state.can_use_llm:
        return "finalize"
    if state.graph is not None and not state.graph.clusters:
        return "blindspot_audit"
    return "triage"


def _route_after_triage(state: InvestigationState) -> str:
    if state.triage.status in {"benign", "empty_clusters"}:
        return "blindspot_audit"
    if state.triage.status in {"provider_failed", "timed_out", "unsupported"}:
        if (
            not state.can_use_llm or state.remaining_seconds() <= 16.0 or state.budget_before_decision() < 0.01
            or state.router is None or state.router.pick_model("investigator") is None
        ):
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
    if state.proposal.verdict == "attack":
        return "challenge"
    return "adjudicate"


def _route_after_adjudicate(state: InvestigationState) -> str:
    if state.final_prediction is not None or not state.final_confirmed_ids:
        return "finalize"
    return "ta_attribute"


def _should_abort_to_finalize(state: InvestigationState, next_node: str) -> bool:
    if next_node in {"build_env", "finalize"}:
        return False
    if state.ctx.budget.is_hard_fused():
        state.node_outcomes[next_node] = "unsupported"
        return True
    if state.remaining_seconds() < 12.0:
        state.node_outcomes[next_node] = "timed_out"
        return True
    return False


def build_investigation_graph() -> StateGraph[InvestigationState]:
    graph: StateGraph[InvestigationState] = StateGraph()
    graph.add_node("build_env", build_env_node)
    graph.add_node("triage", triage_node)
    graph.add_node("blindspot_audit", blindspot_audit_node)
    graph.add_node("investigate", investigate_node)
    graph.add_node("challenge", challenge_node)
    graph.add_node("adjudicate", adjudicate_node)
    graph.add_node("ta_attribute", ta_attribute_node)
    graph.add_node("finalize", finalize_node)

    graph.set_entry_point("build_env")
    graph.set_fallback_node("finalize")

    graph.add_conditional_edges("build_env", _route_after_build_env)
    graph.add_conditional_edges("triage", _route_after_triage)
    graph.add_conditional_edges("blindspot_audit", _route_after_blindspot)
    graph.add_conditional_edges("investigate", _route_after_investigate)
    graph.add_edge("challenge", "adjudicate")
    graph.add_conditional_edges("adjudicate", _route_after_adjudicate)
    graph.add_edge("ta_attribute", "finalize")
    graph.add_edge("finalize", END)
    return graph


def run_scenario_workflow(ctx: ScenarioRunContext) -> tuple[ScenarioPrediction, GraphRunResult[InvestigationState]]:
    state = InvestigationState(ctx=ctx)
    workflow = build_investigation_graph()
    result = workflow.run(state, max_steps=20, should_abort=_should_abort_to_finalize, outcomes=state.node_outcomes)
    pred = result.state.final_prediction
    if pred is None:
        pred = result.state.checkpoint_prediction or ScenarioPrediction(
            ta_physical_ids={},
            physical_id_set=[],
            metadata={"mode": "workflow_empty_fallback"},
        )
    return pred, result
