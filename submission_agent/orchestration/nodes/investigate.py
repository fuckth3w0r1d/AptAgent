from __future__ import annotations

import json
import re
from typing import Any

from submission_agent.context.assembler import build_investigator_initial_messages
from submission_agent.context.compactor import compact_messages
from submission_agent.env.models import cluster_core_ids
from submission_agent.llm.structured import normalize_verdict
from submission_agent.orchestration.cluster_selection import find_companion_clusters
from submission_agent.orchestration.ledger import CausalLinkClaim, StepHypothesis
from submission_agent.orchestration.state import InvestigationProposal, InvestigationState, call_failure_status
from submission_agent.utils.logging_utils import get_logger

logger = get_logger("aptagent.orchestration.investigate")

_CID_TEXT_RE = re.compile(r"\bC\d{3}\b", re.IGNORECASE)
_ALIAS_TEXT_RE = re.compile(r"\bE\d+\b", re.IGNORECASE)


def _draft_tactics(data: dict[str, Any]) -> list[dict[str, Any]]:
    raw = data.get("draft_tactics", data.get("tactics"))
    return [item for item in raw if isinstance(item, dict)] if isinstance(raw, list) else []


def _record_ledger_claims(state: InvestigationState, data: dict[str, Any]) -> None:
    graph, basket = state.graph, state.basket
    raw_links = data.get("causal_links")
    if isinstance(raw_links, list) and graph is not None and basket is not None:
        for item in raw_links:
            if not isinstance(item, dict):
                continue
            pid = basket.resolve_alias(item.get("evidence_alias"))
            if pid is None or (ev := graph.get_event_or_hydrate(pid)) is None:
                continue
            pair = graph.grounded_causal_host_pair(
                ev, str(item.get("src_host") or ""), str(item.get("dst_host") or ""),
            )
            if pair is None:
                continue
            state.ledger.add_causal_link(
                CausalLinkClaim(
                    src_host=pair[0],
                    dst_host=pair[1],
                    link_type=str(item.get("type") or item.get("link_type") or "causal"),
                    indicator=str(item.get("indicator") or ""),
                    evidence_alias=basket.pid_to_alias[pid],
                )
            )
    summary = str(
        data.get("attack_chain_summary")
        or data.get("attack_summary")
        or data.get("thought_summary")
        or ""
    ).strip()
    cids = [str(c).upper() for c in (data.get("confirmed_clusters") or []) if c]
    aliases = [str(a).upper() for a in (data.get("include_event_aliases") or []) if a]
    if not cids and summary:
        cids = list(dict.fromkeys(m.group(0).upper() for m in _CID_TEXT_RE.finditer(summary)))[:6]
    if not aliases and summary:
        aliases = list(dict.fromkeys(m.group(0).upper() for m in _ALIAS_TEXT_RE.finditer(summary)))[:8]
    if summary and (cids or aliases):
        state.ledger.add_hypothesis(
            StepHypothesis(
                step_id=f"H{len(state.ledger.hypotheses) + 1}",
                summary=summary[:240],
                core_aliases=aliases[:12],
                cluster_ids=cids[:8],
                tactics=[str(item["ta"]) for item in _draft_tactics(data) if item.get("ta")][:8],
            )
        )


def _record_baseline_outputs(state: InvestigationState, rendered_text: str) -> None:
    lines = rendered_text.splitlines()
    idx = 0
    while idx < len(lines):
        line = lines[idx].strip()
        if not line.startswith("get_entity_baseline(") or line.startswith("get_entity_baseline error"):
            idx += 1
            continue
        end_idx = line.find(")")
        block_parts = [line]
        idx += 1
        while idx < len(lines) and (lines[idx].startswith("  ") or lines[idx].startswith("\t")):
            detail = lines[idx].strip()
            if detail:
                block_parts.append(detail)
            idx += 1
        if end_idx > len("get_entity_baseline("):
            key = line[len("get_entity_baseline(") : end_idx].strip()
            if key:
                state.ledger.record_entity_baseline(key[:120], " | ".join(block_parts)[:420])


def _serialize_turn(data: dict[str, Any]) -> str:
    dumped = json.dumps(data, ensure_ascii=False)
    if len(dumped) <= 4000:
        return dumped
    compact: dict[str, Any] = {}
    for k in (
        "action",
        "verdict",
        "confirmed_clusters",
        "include_event_aliases",
        "exclude_event_aliases",
        "causal_links",
        "draft_tactics",
        "calls",
        "confidence",
    ):
        if k in data:
            compact[k] = data[k]
    for sk in ("attack_chain_summary", "attack_summary", "thought_summary"):
        if sk in data:
            compact[sk] = str(data[sk])[:500]
    return json.dumps(compact, ensure_ascii=False)


def investigate_node(state: InvestigationState) -> InvestigationState:
    state.node_outcomes["investigate"] = "unsupported"
    state.refresh_tier()
    graph = state.graph
    basket = state.basket
    toolbox = state.toolbox
    router = state.router
    if graph is None or basket is None or toolbox is None or router is None or not state.can_use_llm:
        return state

    vote_guidance = ""
    initial_best_attack: InvestigationProposal | None = None
    require_tool_before_benign = False

    if state.blindspot_escalated:
        for pid in state.blindspot_lead_pids[:24]:
            if pid not in graph.events and graph.store.has_pid(pid):
                graph.get_event_or_hydrate(pid)
            if pid not in basket.pid_to_alias and (pid in graph.events or graph.store.has_pid(pid)):
                basket.register_event(pid, is_discovery=True)
        lead_cids = [c.cluster_id for c in state.blindspot_lead_clusters]
        lead_aliases = [
            basket.pid_to_alias[pid]
            for pid in state.blindspot_lead_pids
            if pid in basket.pid_to_alias
        ]
        vote_guidance = (
            f"Raw-log blindspot audit escalated potential stealth/LOTL leads: clusters={lead_cids}, aliases={lead_aliases[:10]}. "
            f"Audit note: {state.blindspot_summary or '-'} "
            "Verify these leads thoroughly with tools (including get_entity_baseline and read_event_detail), "
            "expand any missing steps on the compromised host(s), or rule benign if they turn out to be routine enterprise ops."
        )
        if state.blindspot_lead_clusters or state.blindspot_lead_pids:
            initial_best_attack = InvestigationProposal(
                verdict="attack",
                confirmed_clusters=list(state.blindspot_lead_clusters),
                extra_pids=list(state.blindspot_lead_pids),
                attack_summary=state.blindspot_summary,
                confidence=0.75,
                from_triage_fallback=True,
            )
        require_tool_before_benign = True
    elif state.triage.status == "attack":
        consensus_ids = [c.cluster_id for c in state.triage.consensus_clusters]
        lead_note = (
            f" Secondary leads to inspect: {state.triage.lead_cluster_ids[:8]}."
            if state.triage.lead_cluster_ids
            else ""
        )
        vote_guidance = (
            f"First-pass triage ({state.triage.attack_votes}/{state.triage.total_valid} votes detected attack): "
            f"candidate clusters={consensus_ids}.{lead_note} "
            f"Summary: {state.triage.summary or '-'} "
            "Verify each candidate with forensic tools, drop routine admin/periodic noise or unrelated hosts, "
            "and uncover missing attack stages on compromised hosts."
        )
        if state.triage.consensus_clusters:
            initial_best_attack = InvestigationProposal(
                verdict="attack",
                confirmed_clusters=list(state.triage.consensus_clusters),
                attack_summary=state.triage.summary,
                confidence=min(0.75, state.triage.confidence),
                from_triage_fallback=True,
            )
        require_tool_before_benign = state.triage.attack_votes >= 2
    elif state.triage.status == "benign_strong_check":
        strong_ids = [c.cluster_id for c in state.strong_signal_clusters[:5]]
        extra_leads = [cid for cid in state.triage.lead_cluster_ids if cid not in strong_ids][:4]
        targets = strong_ids + extra_leads
        vote_guidance = (
            f"First-pass triage flagged cluster(s) requiring tool verification: {targets or ['none']}. "
            "Inspect their raw events and entity baselines objectively before deciding whether this is an attack or benign noise."
        )
        require_tool_before_benign = bool(targets)

    messages = build_investigator_initial_messages(
        graph=graph,
        basket=basket,
        initial_clusters=state.initial_clusters,
        is_compact=state.is_compact,
        pid_to_clusters=toolbox.pid_to_clusters,
        max_compact_events=min(state.max_events, 64),
        vote_guidance=vote_guidance,
        ledger=state.ledger,
    )

    if state.tier == 1:
        max_tool_turns = 3 if (state.remaining_seconds() >= 75.0 and state.budget_before_decision() >= 0.20) else 2
    elif state.tier == 2:
        max_tool_turns = 2
    elif state.tier == 3 and state.budget_before_decision() >= 0.03 and state.remaining_seconds() >= 35.0:
        max_tool_turns = 1
    else:
        max_tool_turns = 0
    tool_turns = 0
    did_benign_nudge = False
    did_sparse_followup = False
    did_companion_expand = False
    did_turn0_retry = False
    best_attack = initial_best_attack
    is_finalizing_turn = False

    for _ in range(max_tool_turns + 4):
        rem_s = state.remaining_seconds()
        if rem_s <= 16.0:
            state.node_outcomes["investigate"] = "timed_out"
            break
        if state.budget_before_decision() < 0.01:
            break
        effort = "none" if (tool_turns == 0 and did_turn0_retry) else "low"
        max_toks = 6144 if is_finalizing_turn else 4096
        timeout_s = 80.0 if is_finalizing_turn else 65.0

        res = state.call_model(
            role="investigator",
            messages=messages,
            model=router.pick_model("investigator"),
            effort_override=effort,
            max_tokens_override=max_toks,
            scenario_budget_remaining_cny=state.budget_before_decision(),
            max_wait_seconds=timeout_s,
            deadline=state.scenario_deadline,
            scenario_name=graph.scenario_name,
            valid_clusters=set(basket.visible_cluster_ids),
            valid_aliases=set(basket.alias_to_pid.keys()),
            allow_fallback=True,
            strong_tier=True,
            allow_repair=True,
        )
        if not res.ok or not res.data:
            state.node_outcomes["investigate"] = call_failure_status(res) if not res.ok else "unsupported"
            if (
                tool_turns == 0
                and not did_turn0_retry
                and state.remaining_seconds() >= 40.0
                and state.budget_before_decision() >= 0.05
            ):
                did_turn0_retry = True
                logger.warning("[%s] Investigator turn-0 failed (%s); retrying with effort=none.", graph.scenario_name, res.error)
                continue
            logger.warning("[%s] Investigator turn failed: %s", graph.scenario_name, res.error)
            break

        data = res.data
        action = str(data.get("action") or "").strip().lower()
        calls = data.get("calls")

        if action == "query" and isinstance(calls, list) and calls:
            tool_min_rem = min(115.0, max(75.0, (state.ctx.scenario_time_limit_seconds or 300.0) * 0.30))
            if (
                tool_turns >= max_tool_turns
                or state.remaining_seconds() < tool_min_rem
                or (tool_turns >= 2 and state.budget_before_decision() < 0.20)
            ):
                messages.append({"role": "assistant", "content": _serialize_turn(data)})
                messages.append(
                    {
                        "role": "user",
                        "content": 'Tool query budget reached. Submit your final grounded JSON with action="finalize" now.',
                    }
                )
                is_finalizing_turn = True
                continue

            batch = toolbox.execute_batch(calls, max_calls=4, max_total_chars=12000)
            _record_baseline_outputs(state, batch.rendered_text)
            _record_ledger_claims(state, data)
            tool_turns += 1
            messages.append({"role": "assistant", "content": _serialize_turn(data)})
            if batch.executed_calls == 0 and batch.cached_calls > 0:
                turn_note = 'All queries were duplicates of earlier turns. Query a genuinely new lead or submit action="finalize".'
            else:
                rem_t = max_tool_turns - tool_turns
                turn_note = (
                    f'Remaining query turns: {rem_t}. Continue verifying missing stages/baselines or submit action="finalize".'
                    if rem_t > 0
                    else 'Last tool turn completed. Submit your final grounded decision with action="finalize".'
                )
            messages.append(
                {
                    "role": "user",
                    "content": f"<TOOL_OUTPUT>\n{batch.rendered_text}\n</TOOL_OUTPUT>\n{turn_note}",
                }
            )
            messages = compact_messages(messages, ledger=state.ledger, max_total_chars=34000)
            if tool_turns >= max_tool_turns:
                is_finalizing_turn = True
            continue

        verdict = normalize_verdict(data.get("verdict"))
        try:
            conf = float(data.get("confidence", 0.85))
        except (TypeError, ValueError):
            conf = 0.85
        summary = str(data.get("attack_chain_summary") or data.get("attack_summary") or "").strip()

        if verdict == "benign":
            if (
                require_tool_before_benign
                and tool_turns == 0
                and not state.is_compact
                and not did_benign_nudge
                and max_tool_turns > 0
            ):
                did_benign_nudge = True
                target_cids = [
                    cid
                    for cid in (
                        [c.cluster_id for c in initial_best_attack.confirmed_clusters[:3]]
                        if initial_best_attack and initial_best_attack.confirmed_clusters
                        else (
                            [c.cluster_id for c in state.strong_signal_clusters[:3]]
                            or list(state.triage.lead_cluster_ids[:3])
                        )
                    )
                    if cid not in basket.inspected_cluster_ids
                ]
                if target_cids:
                    auto_calls = [
                        {"tool": "inspect_cluster", "args": {"cluster_id": cid, "offset": 0, "limit": 24}}
                        for cid in target_cids
                    ]
                    batch = toolbox.execute_batch(auto_calls, max_calls=len(auto_calls), max_total_chars=12000)
                    tool_turns += 1
                    messages.append({"role": "assistant", "content": _serialize_turn(data)})
                    messages.append(
                        {
                            "role": "user",
                            "content": (
                                f"<TOOL_OUTPUT>\n{batch.rendered_text}\n</TOOL_OUTPUT>\n"
                                f"Candidate cluster(s) {target_cids} were auto-expanded before allowing benign exit. "
                                'Inspect objectively and submit action="finalize".'
                            ),
                        }
                    )
                    messages = compact_messages(messages, ledger=state.ledger, max_total_chars=34000)
                    is_finalizing_turn = True
                    continue
            state.node_outcomes["investigate"] = "verified_benign"
            state.proposal = InvestigationProposal(
                verdict="benign",
                attack_summary=summary,
                confidence=conf,
                tool_turns=tool_turns,
            )
            logger.info("[%s] Investigate verdict=benign tools=%d conf=%.2f", graph.scenario_name, tool_turns, conf)
            return state

        if verdict != "attack":
            break
        confirmed_clusters, _ = basket.resolve_clusters(
            data.get("confirmed_clusters") or data.get("selected_clusters") or []
        )
        excluded_pids = set(basket.resolve_aliases(data.get("exclude_event_aliases")))
        extra_pids = basket.resolve_aliases(
            data.get("include_event_aliases") or data.get("core_event_aliases"),
            exclude=excluded_pids,
        )
        if not confirmed_clusters and not extra_pids:
            break

        draft = _draft_tactics(data)
        if "draft_tactics" not in data and "tactics" not in data and best_attack:
            draft = best_attack.draft_tactics
        _record_ledger_claims(state, data)

        best_attack = InvestigationProposal(
            verdict="attack",
            confirmed_clusters=confirmed_clusters,
            extra_pids=extra_pids,
            excluded_pids=excluded_pids,
            draft_tactics=draft,
            attack_summary=summary,
            confidence=conf,
            tool_turns=tool_turns,
        )

        state.proposal = best_attack
        state.node_outcomes["investigate"] = "attack"

        if (
            not did_companion_expand
            and tool_turns < max_tool_turns
            and state.remaining_seconds() >= 45.0
            and state.budget_before_decision() >= 0.05
        ):
            uninspected = [c for c in confirmed_clusters if c.cluster_id not in basket.inspected_cluster_ids]
            companions = [
                c for c in find_companion_clusters(graph, confirmed_clusters)
                if c.cluster_id not in basket.inspected_cluster_ids
            ]
            targets = uninspected[:4] + companions[:2]
            if targets:
                did_companion_expand = True
                target_ids = [c.cluster_id for c in targets]
                basket.register_visible_clusters(target_ids)
                limit = max(10, min(24, 64 // len(target_ids)))
                calls = [
                    {"tool": "inspect_cluster", "args": {"cluster_id": cid, "offset": 0, "limit": limit}}
                    for cid in target_ids
                ]
                batch = toolbox.execute_batch(calls, max_calls=len(calls), max_total_chars=12000)
                tool_turns += 1
                messages.append({"role": "assistant", "content": _serialize_turn(data)})
                messages.append({
                    "role": "user",
                    "content": (
                        f"<TOOL_OUTPUT>\n{batch.rendered_text}\n</TOOL_OUTPUT>\n"
                        f"Review the proposed and companion clusters {target_ids}. "
                        'Keep grounded attack steps and submit action="finalize".'
                    ),
                })
                messages = compact_messages(messages, ledger=state.ledger, max_total_chars=34000)
                is_finalizing_turn = True
                continue

        if (
            not did_sparse_followup
            and tool_turns < max_tool_turns
            and state.remaining_seconds() >= 55.0
            and state.budget_before_decision() >= 0.14
        ):
            core_pids: list[str] = []
            seen_core: set[str] = set()
            for c in confirmed_clusters:
                for pid in cluster_core_ids(c):
                    if pid not in excluded_pids and pid not in seen_core:
                        seen_core.add(pid)
                        core_pids.append(pid)
            for pid in extra_pids:
                if pid not in excluded_pids and pid not in seen_core:
                    seen_core.add(pid)
                    core_pids.append(pid)
            src_types = {graph.events[p].source_type for p in core_pids if p in graph.events}
            if (len(core_pids) <= 8 or len(src_types) <= 1) and len(graph.store) > len(core_pids) + 20:
                did_sparse_followup = True
                comp_hosts = sorted(
                    {
                        graph.events[p].host
                        for p in core_pids
                        if p in graph.events
                        and graph.events[p].host
                        and not graph.is_sensor_host(graph.events[p].host)
                    }
                )
                comp_users = sorted(
                    {graph.events[p].user for p in core_pids if p in graph.events and graph.events[p].user}
                )[:4]
                comp_ips = sorted(
                    {
                        ip
                        for p in core_pids
                        if p in graph.events
                        for ip in (graph.events[p].src_ip, graph.events[p].dst_ip)
                        if ip and ip not in {"127.0.0.1", "::1"}
                    }
                )[:4]
                ts_list = [
                    graph.events[p].timestamp
                    for p in core_pids
                    if p in graph.events and graph.events[p].timestamp is not None
                ]
                t_hint = f"around ts={int(min(ts_list))}..{int(max(ts_list))}" if ts_list else ""
                messages.append({"role": "assistant", "content": _serialize_turn(data)})
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            f"Your confirmed attack chain is currently sparse ({len(core_pids)} core events across {len(src_types)} source type(s): {sorted(src_types)}). "
                            f"Run ONE focused forward/backward check with search_host_timeline, search_indicator, or list_clusters "
                            f"for compromised host(s)={comp_hosts[:4]}, user(s)={comp_users}, ip(s)={comp_ips} {t_hint} to verify whether related syslog, bash_history, "
                            "nearby Zeek anomalies, or dropped artifacts were missed. If the chain is complete, submit action=\"finalize\" immediately."
                        ),
                    }
                )
                messages = compact_messages(messages, ledger=state.ledger, max_total_chars=34000)
                continue

        logger.info(
            "[%s] Investigate verdict=attack clusters=%s extra=%d excl=%d tools=%d conf=%.2f",
            graph.scenario_name,
            [c.cluster_id for c in best_attack.confirmed_clusters],
            len(best_attack.extra_pids),
            len(best_attack.excluded_pids),
            tool_turns,
            conf,
        )
        return state

    state.proposal = best_attack
    return state
