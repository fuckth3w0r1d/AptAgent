from __future__ import annotations

import time

from submission_agent.context.assembler import (
    build_auto_baseline_summary,
    build_challenge_messages,
)
from submission_agent.orchestration.ledger import CounterEvidence
from submission_agent.orchestration.state import ChallengeOutcome, InvestigationState
from submission_agent.utils.logging_utils import get_logger

logger = get_logger("aptagent.orchestration.challenge")


def _has_unlinked_multi_host(state: InvestigationState) -> bool:
    graph = state.graph
    prop = state.proposal
    if graph is None or prop is None:
        return False
    hosts = sorted(
        {
            graph.resolve_host_name(h)
            for c in prop.confirmed_clusters
            for h in c.hosts
            if h and not graph.is_sensor_host(h)
        }
        - {""}
    )
    if len(hosts) < 2:
        return False
    host_set = set(hosts)
    adj: dict[str, set[str]] = {h: set() for h in hosts}
    for ha, hb in state.ledger.linked_host_pairs():
        ca = graph.resolve_host_name(ha)
        cb = graph.resolve_host_name(hb)
        if ca in host_set and cb in host_set and ca != cb:
            adj[ca].add(cb)
            adj[cb].add(ca)
    for lk in graph.slow_causal_host_links:
        ca = graph.resolve_host_name(str(lk.get("src_host", "")))
        cb = graph.resolve_host_name(str(lk.get("dst_host", "")))
        if ca in host_set and cb in host_set and ca != cb:
            adj[ca].add(cb)
            adj[cb].add(ca)
    prop_cids = {c.cluster_id for c in prop.confirmed_clusters}
    for lk in graph.cross_cluster_links:
        src_cid = str(lk.get("src", ""))
        dst_cid = str(lk.get("dst", ""))
        if src_cid not in prop_cids or dst_cid not in prop_cids:
            continue
        ca_obj = graph.cluster_by_id.get(src_cid)
        cb_obj = graph.cluster_by_id.get(dst_cid)
        if ca_obj is None or cb_obj is None:
            continue
        for ha in ca_obj.hosts:
            cha = graph.resolve_host_name(ha)
            if cha not in host_set:
                continue
            for hb in cb_obj.hosts:
                chb = graph.resolve_host_name(hb)
                if chb in host_set and cha != chb:
                    adj[cha].add(chb)
                    adj[chb].add(cha)
    visited = {hosts[0]}
    stack = [hosts[0]]
    while stack:
        cur = stack.pop()
        for nxt in adj[cur]:
            if nxt not in visited:
                visited.add(nxt)
                stack.append(nxt)
    return len(visited) < len(hosts)


def challenge_node(state: InvestigationState) -> InvestigationState:
    state.refresh_tier()
    graph = state.graph
    basket = state.basket
    toolbox = state.toolbox
    router = state.router
    prop = state.proposal
    if (
        graph is None
        or basket is None
        or toolbox is None
        or router is None
        or prop is None
        or not state.can_use_llm
        or prop.verdict != "attack"
        or not prop.confirmed_clusters
    ):
        return state

    rem_b = state.remaining_budget()
    rem_s = state.remaining_seconds()
    if state.tier >= 3 or rem_b < 0.06 or rem_s < 90.0:
        return state

    zero_strong_anchor = not any(
        c.max_rule_score >= 0.85 or c.has_novel_image for c in prop.confirmed_clusters
    )
    triage_dissent = state.triage.benign_votes >= 1
    periodic_or_repeat = any(
        c.cadence_tag == "PERIODIC_BG" or c.repeat_count >= 4 for c in prop.confirmed_clusters
    )
    unlinked_multi_host = _has_unlinked_multi_host(state)
    zero_tool_unanchored = (
        prop.tool_turns == 0
        and max((c.max_rule_score for c in prop.confirmed_clusters), default=0.0) < 0.90
    )

    triggers: list[str] = []
    if zero_strong_anchor:
        triggers.append("zero_strong_anchor")
    if triage_dissent:
        triggers.append("triage_dissent")
    if periodic_or_repeat:
        triggers.append("periodic_or_repeat")
    if unlinked_multi_host:
        triggers.append("unlinked_multi_host")
    if zero_tool_unanchored:
        triggers.append("zero_tool_unanchored")
    if not triggers:
        return state

    baseline_stats = build_auto_baseline_summary(
        graph=graph,
        toolbox=toolbox,
        confirmed_clusters=prop.confirmed_clusters,
        extra_pids=prop.extra_pids,
        max_entities=8,
    )
    msgs = build_challenge_messages(
        graph=graph,
        basket=basket,
        confirmed_clusters=prop.confirmed_clusters,
        extra_pids=prop.extra_pids,
        excluded_pids=prop.excluded_pids,
        attack_summary=prop.attack_summary,
        pid_to_clusters=toolbox.pid_to_clusters,
        ledger_summary=state.ledger.render_compact_summary(),
        baseline_stats=baseline_stats,
    )

    use_strong = state.tier == 1 and rem_b >= 0.25 and rem_s >= 150.0
    prefs = (
        [["glm-5.3", "hy4", "glm-5.3-flash"]]
        if use_strong
        else [["hy4", "glm-5.3-flash", "deepseek-v4.1-flash"]]
    )
    panel = router.pick_diverse_panel(
        "challenge",
        count=1,
        strong_tier=use_strong,
        slot_preferences=prefs,
    )
    mdl = panel[0] if panel else None
    if not mdl:
        return state

    eff_val, max_toks = router.resolve_effort_and_tokens("challenge", mdl)
    est_c = router.estimate_call_cost(mdl, msgs, effort=eff_val, max_tokens=max_toks)
    slot_reserve = state.reserve_up_to(est_c)
    stage_deadline = (
        min(state.scenario_deadline, time.monotonic() + 55.0)
        if state.scenario_deadline is not None
        else time.monotonic() + 55.0
    )
    try:
        res = router.call_structured(
            role="challenge",
            messages=msgs,
            model=mdl,
            effort_override=None,
            max_tokens_override=None,
            scenario_budget_remaining_cny=state.remaining_budget() + slot_reserve,
            max_wait_seconds=50.0,
            deadline=stage_deadline,
            scenario_name=graph.scenario_name,
            valid_clusters={c.cluster_id for c in prop.confirmed_clusters},
            allow_fallback=True,
            allow_repair=True,
            strong_tier=use_strong,
        )
        state.record_llm_usage(
            res.cost_cny,
            calls=1 if res.response is not None else 0,
            released_reservation=slot_reserve,
        )
    except Exception:
        state.release_scenario_budget(slot_reserve)
        raise

    if not res.ok or not isinstance(res.data, dict):
        return state

    verdict = str(res.data.get("verdict") or "uphold").strip().lower()
    risk = str(res.data.get("risk_level") or "low").strip().lower()
    susp_c = [str(c).upper() for c in (res.data.get("suspect_benign_clusters") or []) if c]
    susp_a = [str(a).upper() for a in (res.data.get("suspect_bystander_atoms") or []) if a]
    raw_objs = res.data.get("objections")
    objs = [str(o).strip() for o in (raw_objs if isinstance(raw_objs, list) else []) if str(o).strip()][:5]
    try:
        conf = float(res.data.get("confidence", 0.85))
    except (TypeError, ValueError):
        conf = 0.85

    state.challenge = ChallengeOutcome(
        ran=True,
        verdict=verdict,
        risk_level=risk,
        objections=objs,
        suspect_benign_clusters=susp_c,
        suspect_bystander_atoms=susp_a,
        confidence=conf,
        model=res.model or mdl,
    )
    if verdict != "uphold" and (objs or susp_c):
        state.ledger.add_counter_evidence(
            CounterEvidence(
                target=",".join(susp_c[:4]) or "proposal",
                verdict=verdict,
                reason="; ".join(objs[:2])[:220],
                exclude_aliases=susp_a[:8],
            )
        )
    logger.info(
        "[%s] Challenge triggers=%s model=%s verdict=%s risk=%s susp_c=%s susp_a=%s",
        graph.scenario_name,
        triggers,
        state.challenge.model,
        verdict,
        risk,
        susp_c,
        susp_a,
    )
    return state
