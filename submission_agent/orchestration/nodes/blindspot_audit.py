from __future__ import annotations

import json
import time

from submission_agent.context.assembler import build_blindspot_audit_messages
from submission_agent.llm.structured import normalize_verdict
from submission_agent.orchestration.state import InvestigationState, call_failure_status
from submission_agent.schema import ScenarioPrediction
from submission_agent.utils.logging_utils import get_logger

logger = get_logger("aptagent.orchestration.blindspot_audit")

_AUDIT_ALLOWED_TOOLS = frozenset(
    {
        "search_indicator",
        "search_host_timeline",
        "get_entity_baseline",
        "read_event_detail",
        "list_clusters",
        "inspect_cluster",
        "expand_event_context",
        "trace_lateral_links",
    }
)


def blindspot_audit_node(state: InvestigationState) -> InvestigationState:
    state.refresh_tier()
    state.blindspot_audited = True
    state.node_outcomes["blindspot_audit"] = "unsupported"
    graph = state.graph
    basket = state.basket
    toolbox = state.toolbox
    router = state.router
    if graph is None or basket is None or toolbox is None or router is None or not state.can_use_llm:
        return state
    if state.remaining_seconds() < 30.0:
        state.node_outcomes["blindspot_audit"] = "timed_out"
        return state
    if state.budget_before_decision() < 0.03 or not len(graph.store):
        return state

    reason = (
        "zero_candidate_clusters"
        if not graph.clusters
        else f"pre_benign_audit (triage={state.triage.status})"
    )
    shown_aliases: set[str] = set()
    messages = build_blindspot_audit_messages(
        graph=graph,
        basket=basket,
        pid_to_clusters=toolbox.pid_to_clusters,
        reason=reason,
        shown_aliases=shown_aliases,
    )

    max_tool_turns = 2 if (state.tier == 1 and state.remaining_seconds() >= 65.0) else 1
    tool_turns = 0
    stage_deadline = min(
        state.scenario_deadline if state.scenario_deadline is not None else float("inf"),
        time.monotonic() + 75.0,
    )

    forced_finalize_sent = False
    for _ in range(max_tool_turns + 3):
        if state.budget_before_decision() < 0.01:
            return state
        res = state.call_model(
            role="blindspot_audit",
            messages=messages,
            effort_override=None,
            max_tokens_override=None,
            scenario_budget_remaining_cny=state.budget_before_decision(),
            max_wait_seconds=55.0,
            deadline=stage_deadline,
            scenario_name=graph.scenario_name,
            valid_clusters=set(basket.visible_cluster_ids),
            valid_aliases=set(shown_aliases),
            allow_fallback=True,
            allow_repair=True,
        )
        if not res.ok or not res.data:
            state.node_outcomes["blindspot_audit"] = call_failure_status(res) if not res.ok else "unsupported"
            return state

        data = res.data
        action = str(data.get("action") or "").strip().lower()
        calls = data.get("calls")
        if action == "query" and isinstance(calls, list) and calls:
            if tool_turns < max_tool_turns:
                batch = toolbox.execute_batch(
                    calls,
                    allowed_tools=_AUDIT_ALLOWED_TOOLS,
                    max_calls=4,
                    max_total_chars=16000,
                )
                tool_turns += 1
                shown_aliases.update(batch.shown_aliases)
                messages.append({"role": "assistant", "content": json.dumps(data, ensure_ascii=False)[:2400]})
                rem = max_tool_turns - tool_turns
                note = (
                    f'Remaining audit turns: {rem}. Verify baseline/cadence or submit action="finalize".'
                    if rem > 0
                    else 'Last audit turn complete. Submit action="finalize" with verdict "attack" (ONLY if unmistakable corroborated malice) or "benign".'
                )
                messages.append({"role": "user", "content": f"<TOOL_OUTPUT>\n{batch.rendered_text}\n</TOOL_OUTPUT>\n{note}"})
                continue
            if not forced_finalize_sent and state.remaining_seconds() >= 18.0 and state.budget_before_decision() >= 0.01:
                forced_finalize_sent = True
                messages.append({"role": "assistant", "content": json.dumps(data, ensure_ascii=False)[:2400]})
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            'Tool query budget exhausted. Do NOT issue further queries; submit your final JSON now with '
                            'action="finalize" and verdict="attack" (ONLY if unmistakable corroborated malice) or "benign".'
                        ),
                    }
                )
                continue
            break

        verdict = normalize_verdict(data.get("verdict"))
        if verdict == "attack":
            clusters, _ = basket.resolve_clusters(data.get("confirmed_clusters") or data.get("selected_clusters") or [])
            extra_pids = basket.resolve_aliases(
                data.get("include_event_aliases") or data.get("core_event_aliases") or []
            )
            try:
                conf = float(data.get("confidence", 0.85))
            except (TypeError, ValueError):
                conf = 0.85
            if (clusters or len(extra_pids) >= 2) and conf >= 0.78:
                summary = str(data.get("attack_summary") or data.get("attack_chain_summary") or "").strip()
                state.node_outcomes["blindspot_audit"] = "attack"
                state.blindspot_escalated = True
                state.blindspot_lead_clusters = clusters
                state.blindspot_lead_pids = extra_pids
                state.blindspot_summary = summary
                state.ledger.add_blindspot_finding(
                    f"escalated clusters={[c.cluster_id for c in clusters]} extra={len(extra_pids)} summary={summary[:160]}"
                )
                logger.info(
                    "[%s] BlindspotAudit ESCALATED clusters=%s extra=%d tools=%d",
                    graph.scenario_name,
                    [c.cluster_id for c in clusters],
                    len(extra_pids),
                    tool_turns,
                )
                return state
        if verdict == "benign" and action in {"finalize", "verdict"}:
            reviewed = {
                pid for pid in basket.resolve_aliases(data.get("exclude_event_aliases"))
                if basket.pid_to_alias[pid] in shown_aliases
            }
            if not state.counterevidence_covers_checkpoint(reviewed):
                return state
            state.node_outcomes["blindspot_audit"] = "verified_benign"
            state.mode = "blindspot_benign"
            state.final_prediction = ScenarioPrediction(
                ta_physical_ids={},
                physical_id_set=[],
                metadata={
                    "mode": state.mode,
                    "triage": f"{state.triage.attack_votes}/{state.triage.total_valid}",
                    "blindspot_tools": tool_turns,
                },
            )
        break
    return state
