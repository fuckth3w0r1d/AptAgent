from __future__ import annotations

import json
import re
from typing import Any

from submission_agent.context.assembler import build_investigator_initial_messages
from submission_agent.context.compactor import compact_messages
from submission_agent.env.models import EntityCluster, cluster_core_ids
from submission_agent.llm.router import FAMILY_DEEPSEEK, FAMILY_GLM, FAMILY_HY4
from submission_agent.llm.structured import normalize_verdict
from submission_agent.orchestration.cluster_selection import find_companion_clusters
from submission_agent.orchestration.ledger import CausalLinkClaim, StepHypothesis
from submission_agent.orchestration.state import InvestigationProposal, InvestigationState
from submission_agent.utils.logging_utils import get_logger

logger = get_logger("aptagent.orchestration.investigate")

_CID_TEXT_RE = re.compile(r"\bC\d{3}\b", re.IGNORECASE)
_ALIAS_TEXT_RE = re.compile(r"\bE\d+\b", re.IGNORECASE)
_HIGH_VALUE_TOOL_MARKERS = (
    "RULE:",
    "NEW_BIN",
    "RAW_STORE",
    "decoded_powershell:",
    "command_line:",
    "ScriptBlockText:",
    "TaskContent:",
)


def _record_tool_evidence_facts(
    state: InvestigationState,
    rendered_text: str,
    *,
    recorded_keys: set[str],
    max_total: int = 6,
) -> None:
    if len(recorded_keys) >= max_total or not rendered_text:
        return
    blocks = re.split(r"(?:^|\n)\[Call \d+\]\n", rendered_text)
    for blk in blocks:
        if len(recorded_keys) >= max_total:
            break
        lines = [ln.strip() for ln in blk.splitlines() if ln.strip()]
        if not lines:
            continue
        hdr = lines[0]
        if " error:" in hdr or "DUPLICATE QUERY" in hdr or "no events matched" in hdr or "matched 0 events" in hdr:
            continue
        if hdr.startswith("read_event_detail("):
            end_p = hdr.find(")")
            alias = hdr[len("read_event_detail(") : end_p].strip().upper() if end_p > 0 else ""
            picked_bits: list[str] = []
            for prefix in ("decoded_powershell:", "command_line:", "ScriptBlockText:", "TaskContent:", "Details:", "network:", "target:", "image:", "raw:"):
                for ln in lines[1:]:
                    if ln.startswith(prefix):
                        picked_bits.append(ln)
                        break
                if sum(len(x) for x in picked_bits) >= 180:
                    break
            body = " | ".join(picked_bits) if picked_bits else " ".join(lines[1:3])
            fact = f"detail({alias or '-'}): {body}"[:220].strip()
            fkey = f"detail:{alias}:{fact[:80]}"
            if body and fkey not in recorded_keys:
                recorded_keys.add(fkey)
                state.ledger.add_hypothesis(
                    StepHypothesis(
                        step_id=f"EV{len(recorded_keys)}",
                        summary=fact,
                        core_aliases=[alias] if alias else [],
                        cluster_ids=[],
                        tactics=[],
                    )
                )
        elif hdr.startswith(("search_host_timeline(", "search_indicator(")):
            tool_tag = "timeline" if hdr.startswith("search_host_timeline(") else "indicator"
            cand_lines: list[tuple[int, str]] = []
            for ln in lines[1:]:
                if ln.startswith("..."):
                    continue
                if not _ALIAS_TEXT_RE.search(ln):
                    continue
                prio = 2 if any(m in ln for m in _HIGH_VALUE_TOOL_MARKERS[:3]) else 1
                cand_lines.append((prio, ln))
            cand_lines.sort(key=lambda item: -item[0])
            added_here = 0
            for _, ln in cand_lines:
                if len(recorded_keys) >= max_total or added_here >= 2:
                    break
                aliases = list(dict.fromkeys(m.group(0).upper() for m in _ALIAS_TEXT_RE.finditer(ln)))[:4]
                cids = list(dict.fromkeys(m.group(0).upper() for m in _CID_TEXT_RE.finditer(ln)))[:3]
                fact = f"{tool_tag}: {ln}"[:220].strip()
                fkey = f"{tool_tag}:{aliases[0] if aliases else fact[:60]}"
                if fkey in recorded_keys:
                    continue
                recorded_keys.add(fkey)
                added_here += 1
                state.ledger.add_hypothesis(
                    StepHypothesis(
                        step_id=f"EV{len(recorded_keys)}",
                        summary=fact,
                        core_aliases=aliases,
                        cluster_ids=cids,
                        tactics=[],
                    )
                )


def _record_ledger_claims(state: InvestigationState, data: dict[str, Any]) -> None:
    ip_res = state.graph.resolve_ip_host if state.graph is not None else None
    raw_links = data.get("causal_links")
    if isinstance(raw_links, list):
        for item in raw_links:
            if not isinstance(item, dict):
                continue
            state.ledger.add_causal_link(
                CausalLinkClaim(
                    src_host=str(item.get("src_host") or ""),
                    dst_host=str(item.get("dst_host") or ""),
                    link_type=str(item.get("type") or item.get("link_type") or "causal"),
                    indicator=str(item.get("indicator") or ""),
                    evidence_alias=str(item.get("evidence_alias") or ""),
                ),
                ip_resolver=ip_res,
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
                tactics=[],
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


def _extract_draft_tactics(data: dict[str, Any]) -> list[dict[str, Any]]:
    raw = data.get("draft_tactics")
    if not isinstance(raw, list):
        return []
    cleaned: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        ta = str(item.get("ta") or item.get("tactic") or "").strip().upper()
        if not ta:
            continue
        raw_ev = (
            item.get("evidence_aliases")
            if item.get("evidence_aliases") is not None
            else (item.get("evidence") if item.get("evidence") is not None else item.get("evidence_ids"))
        )
        if isinstance(raw_ev, str):
            evs = [raw_ev.strip()] if raw_ev.strip() else []
        elif isinstance(raw_ev, list):
            evs = [str(x).strip() for x in raw_ev if str(x).strip()]
        else:
            evs = []
        try:
            conf = float(item.get("confidence", 0.85))
        except (TypeError, ValueError):
            conf = 0.85
        cleaned.append({"ta": ta, "evidence_aliases": evs[:3], "confidence": conf})
    return cleaned[:10]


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
        det_ids = [c.cluster_id for c in state.deterministic_clusters[:5] if c.cluster_id not in strong_ids]
        extra_leads = [cid for cid in state.triage.lead_cluster_ids if cid not in strong_ids and cid not in det_ids][:4]
        targets = strong_ids + det_ids + extra_leads
        if state.triage.attack_votes == 0 and state.triage.total_valid >= 2:
            vote_guidance = (
                f"First-pass triage voted unanimous benign (0/{state.triage.total_valid}), "
                f"while deterministic anchors flagged cluster(s) for verification: {targets or ['none']}. "
                "Inspect their raw events and entity baselines objectively; confirm attack only if concrete malicious behavior is proven rather than routine enterprise admin or dev activity."
            )
        else:
            vote_guidance = (
                f"First-pass triage was benign-leaning ({state.triage.attack_votes}/{state.triage.total_valid} attack votes), "
                f"with cluster(s) requiring tool verification: {targets or ['none']}. "
                "Inspect their raw events and entity baselines objectively before deciding whether this is an attack or benign noise."
            )
        require_tool_before_benign = bool(targets)

    preexpand_clusters: list[EntityCluster] | None = None
    if not state.is_compact:
        merged_pre: list[EntityCluster] = []
        seen_pre: set[str] = set()

        def _add_pre(c_obj: EntityCluster | None) -> None:
            if c_obj is not None and c_obj.cluster_id not in seen_pre and len(merged_pre) < 3:
                seen_pre.add(c_obj.cluster_id)
                merged_pre.append(c_obj)

        if state.blindspot_lead_clusters:
            for c in state.blindspot_lead_clusters[:3]:
                _add_pre(c)
        elif state.triage.consensus_clusters:
            for c in state.triage.consensus_clusters[:2]:
                _add_pre(c)
            for cid in state.triage.lead_cluster_ids[:1]:
                _add_pre(graph.get_cluster(cid))
            for c in state.triage.consensus_clusters[2:3]:
                _add_pre(c)
        else:
            for c in state.strong_signal_clusters[:2]:
                _add_pre(c)
            for cid in state.triage.lead_cluster_ids[:1]:
                _add_pre(graph.get_cluster(cid))
        if (
            merged_pre
            and len(merged_pre) < 3
            and any(c.max_rule_score >= 0.85 for c in merged_pre)
        ):
            extra_comp = [
                c
                for c in find_companion_clusters(graph, merged_pre)
                if c.cluster_id not in seen_pre
            ][:1]
            if extra_comp:
                basket.register_visible_clusters([c.cluster_id for c in extra_comp], is_initial=False)
                for c in extra_comp:
                    _add_pre(c)
        preexpand_clusters = merged_pre or None

    preexpand_pids = (
        list(state.blindspot_lead_pids[:24])
        if state.blindspot_escalated and state.blindspot_lead_pids
        else None
    )

    messages = build_investigator_initial_messages(
        graph=graph,
        basket=basket,
        initial_clusters=state.initial_clusters,
        is_compact=state.is_compact,
        pid_to_clusters=toolbox.pid_to_clusters,
        max_compact_events=state.max_events,
        vote_guidance=vote_guidance,
        ledger=state.ledger,
        preexpand_clusters=preexpand_clusters,
        max_preexpand_events=40,
        preexpand_pids=preexpand_pids,
    )

    if state.tier == 1:
        max_tool_turns = 3 if (state.remaining_seconds() >= 75.0 and state.remaining_budget() >= 0.20) else 2
    elif state.tier == 2:
        max_tool_turns = 2
    elif state.tier == 3 and state.remaining_budget() >= 0.03 and state.remaining_seconds() >= 35.0:
        max_tool_turns = 1
    else:
        max_tool_turns = 0
    tool_turns = 0
    did_benign_nudge = False
    did_sparse_followup = False
    did_companion_expand = False
    recorded_tool_facts: set[str] = set()
    best_attack = initial_best_attack
    is_finalizing_turn = False

    lead_model = router.pick_diverse_panel(
        "investigator",
        count=1,
        strong_tier=False,
        family_sequence=[FAMILY_DEEPSEEK, FAMILY_HY4, FAMILY_GLM],
    )
    primary_model = lead_model[0] if lead_model else None

    for _ in range(max_tool_turns + 4):
        rem_s = state.remaining_seconds()
        if rem_s <= 16.0 or state.remaining_budget() < 0.01:
            break
        is_ds_turn0 = tool_turns == 0 and "deepseek" in (primary_model or "").lower()
        effort = "none" if is_ds_turn0 else "low"
        max_toks = 3072 if effort == "none" else (6144 if is_finalizing_turn else 4096)
        timeout_s = 80.0 if is_finalizing_turn else 65.0

        res = router.call_structured(
            role="investigator",
            messages=messages,
            model=primary_model,
            effort_override=effort,
            max_tokens_override=max_toks,
            scenario_budget_remaining_cny=state.remaining_budget(),
            max_wait_seconds=timeout_s,
            deadline=state.scenario_deadline,
            scenario_name=graph.scenario_name,
            valid_clusters=set(basket.visible_cluster_ids),
            valid_aliases=set(basket.alias_to_pid.keys()),
            allow_fallback=True,
            allow_repair=True,
        )
        state.record_llm_usage(res.cost_cny, calls=1 if res.response is not None else 0)
        if not res.ok or not res.data:
            logger.warning("[%s] Investigator turn failed: %s", graph.scenario_name, res.error)
            break

        data = res.data
        action = str(data.get("action") or "").strip().lower()
        calls = data.get("calls")

        if action == "query" and isinstance(calls, list) and calls:
            tool_min_rem = min(70.0, max(35.0, (state.ctx.scenario_time_limit_seconds or 300.0) * 0.22))
            if (
                tool_turns >= max_tool_turns
                or state.remaining_seconds() < tool_min_rem
                or (tool_turns >= 2 and state.remaining_budget() < 0.20)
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

            batch = toolbox.execute_batch(calls, max_calls=4, max_total_chars=16000)
            _record_baseline_outputs(state, batch.rendered_text)
            _record_tool_evidence_facts(state, batch.rendered_text, recorded_keys=recorded_tool_facts, max_total=6)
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
                    batch = toolbox.execute_batch(auto_calls, max_calls=len(auto_calls), max_total_chars=16000)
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
            state.proposal = InvestigationProposal(
                verdict="benign",
                attack_summary=summary,
                confidence=conf,
                tool_turns=tool_turns,
            )
            logger.info("[%s] Investigate verdict=benign tools=%d conf=%.2f", graph.scenario_name, tool_turns, conf)
            return state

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

        _record_ledger_claims(state, data)

        best_attack = InvestigationProposal(
            verdict="attack",
            confirmed_clusters=confirmed_clusters,
            extra_pids=extra_pids,
            excluded_pids=excluded_pids,
            attack_summary=summary,
            confidence=conf,
            tool_turns=tool_turns,
            draft_tactics=_extract_draft_tactics(data),
        )

        if (
            not did_sparse_followup
            and tool_turns < max_tool_turns
            and state.remaining_seconds() >= 55.0
            and state.remaining_budget() >= 0.14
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

        if (
            not did_companion_expand
            and tool_turns < max_tool_turns
            and state.remaining_seconds() >= 50.0
            and state.remaining_budget() >= 0.12
        ):
            conf_set = {c.cluster_id for c in confirmed_clusters}
            uninspected_comps = [
                c
                for c in find_companion_clusters(graph, confirmed_clusters)
                if c.cluster_id not in conf_set
                and c.cluster_id not in basket.inspected_cluster_ids
                and len(cluster_core_ids(c)) <= 60
            ][:2]
            if uninspected_comps:
                did_companion_expand = True
                comp_cids = [c.cluster_id for c in uninspected_comps]
                basket.register_visible_clusters(comp_cids, is_initial=False)
                auto_calls = [
                    {"tool": "inspect_cluster", "args": {"cluster_id": cid, "offset": 0, "limit": 24}}
                    for cid in comp_cids
                ]
                batch = toolbox.execute_batch(auto_calls, max_calls=len(auto_calls), max_total_chars=16000)
                tool_turns += 1
                messages.append({"role": "assistant", "content": _serialize_turn(data)})
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            f"<TOOL_OUTPUT>\n{batch.rendered_text}\n</TOOL_OUTPUT>\n"
                            f"Same-host companion cluster(s) {comp_cids} co-occur with your confirmed chain. "
                            "Inspect objectively: include any cluster that represents a co-occurring intrusion stage or novel attacker activity, "
                            'or omit if routine background, then submit action="finalize".'
                        ),
                    }
                )
                messages = compact_messages(messages, ledger=state.ledger, max_total_chars=34000)
                is_finalizing_turn = True
                continue

        state.proposal = best_attack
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
