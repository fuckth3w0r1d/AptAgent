from __future__ import annotations

import json
import time
from typing import Any

from submission_agent.context.assembler import build_blindspot_audit_messages
from submission_agent.llm.structured import normalize_verdict
from submission_agent.orchestration.state import InvestigationState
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


_RARE_CATEGORY_THRESHOLDS: tuple[tuple[str, float], ...] = (
    ("rare_commands", 3.6),
    ("rare_images", 4.2),
    ("rare_external", 3.5),
    ("persistence_and_auth", 3.8),
)


def _has_high_risk_rare_leads(rare: dict[str, list[dict[str, Any]]]) -> bool:
    for key, threshold in _RARE_CATEGORY_THRESHOLDS:
        items = rare.get(key) or []
        if not items:
            continue
        top_score = max(float(item.get("score", 0.0) or 0.0) for item in items)
        if top_score >= threshold:
            return True
    return False


def blindspot_audit_node(state: InvestigationState) -> InvestigationState:
    state.refresh_tier()
    state.blindspot_audited = True
    graph = state.graph
    basket = state.basket
    toolbox = state.toolbox
    router = state.router
    if graph is None or basket is None or toolbox is None or router is None or not state.can_use_llm:
        state.mode = "blindspot_benign_skip"
        state.final_prediction = ScenarioPrediction(
            ta_physical_ids={},
            physical_id_set=[],
            metadata={"mode": state.mode, "triage": f"{state.triage.attack_votes}/{state.triage.total_valid}"},
        )
        return state

    if state.remaining_budget() < 0.03 or state.remaining_seconds() < 30.0 or len(graph.store) == 0:
        state.mode = "triage_benign"
        state.final_prediction = ScenarioPrediction(
            ta_physical_ids={},
            physical_id_set=[],
            metadata={"mode": state.mode, "triage": f"{state.triage.attack_votes}/{state.triage.total_valid}"},
        )
        return state

    rare = graph.store.get_top_rare_entities(
        limit=24,
        baseline=graph.baseline,
        scenario_name=graph.scenario_name,
    )
    if (
        state.triage.status == "benign"
        and state.triage.attack_votes == 0
        and not state.strong_signal_clusters
        and not _has_high_risk_rare_leads(rare)
    ):
        logger.info("[%s] BlindspotAudit fast benign skip (low rare entity risk)", graph.scenario_name)
        state.mode = "triage_benign_fast"
        state.final_prediction = ScenarioPrediction(
            ta_physical_ids={},
            physical_id_set=[],
            metadata={
                "mode": state.mode,
                "triage": f"{state.triage.attack_votes}/{state.triage.total_valid}",
                "blindspot_tools": 0,
            },
        )
        return state

    reason = (
        "zero_candidate_clusters"
        if not graph.clusters
        else f"pre_benign_audit (triage={state.triage.status})"
    )
    messages = build_blindspot_audit_messages(
        graph=graph,
        basket=basket,
        pid_to_clusters=toolbox.pid_to_clusters,
        reason=reason,
        rare_entities=rare,
    )

    max_tool_turns = 2 if (state.tier == 1 and state.remaining_seconds() >= 65.0) else 1
    tool_turns = 0
    stage_deadline = min(
        state.scenario_deadline if state.scenario_deadline is not None else float("inf"),
        time.monotonic() + 75.0,
    )

    forced_finalize_sent = False
    for _ in range(max_tool_turns + 3):
        res = router.call_structured(
            role="blindspot_audit",
            messages=messages,
            effort_override=None,
            max_tokens_override=None,
            scenario_budget_remaining_cny=state.remaining_budget(),
            max_wait_seconds=55.0,
            deadline=stage_deadline,
            scenario_name=graph.scenario_name,
            valid_clusters=set(basket.visible_cluster_ids),
            valid_aliases=set(basket.alias_to_pid.keys()),
            allow_fallback=True,
            allow_repair=True,
        )
        state.record_llm_usage(res.cost_cny, calls=1 if res.response is not None else 0)
        if not res.ok or not res.data:
            break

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
                messages.append({"role": "assistant", "content": json.dumps(data, ensure_ascii=False)[:2400]})
                rem = max_tool_turns - tool_turns
                note = (
                    f'Remaining audit turns: {rem}. Verify baseline/cadence or submit action="finalize".'
                    if rem > 0
                    else 'Last audit turn complete. Submit action="finalize" with verdict "attack" (ONLY if unmistakable corroborated malice) or "benign".'
                )
                messages.append({"role": "user", "content": f"<TOOL_OUTPUT>\n{batch.rendered_text}\n</TOOL_OUTPUT>\n{note}"})
                continue
            if not forced_finalize_sent and state.remaining_seconds() >= 18.0 and state.remaining_budget() >= 0.01:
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
        break

    logger.info("[%s] BlindspotAudit confirmed benign (tools=%d)", graph.scenario_name, tool_turns)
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
    return state
