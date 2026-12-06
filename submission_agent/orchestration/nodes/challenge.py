from __future__ import annotations

import time
from collections import defaultdict

from submission_agent.context.assembler import (
    build_auto_baseline_summary,
    build_challenge_messages,
)
from submission_agent.env.models import cluster_core_ids
from submission_agent.orchestration.ledger import CounterEvidence
from submission_agent.orchestration.state import ChallengeOutcome, InvestigationState, call_failure_status
from submission_agent.utils.logging_utils import get_logger

logger = get_logger("aptagent.orchestration.challenge")


def _has_unlinked_multi_host(state: InvestigationState) -> bool:
    graph = state.graph
    prop = state.proposal
    if graph is None or prop is None:
        return False
    raw_hosts = {h for c in prop.confirmed_clusters for h in c.hosts}
    raw_hosts.update(graph.events[pid].host for pid in prop.extra_pids if pid in graph.events)
    hosts = sorted({graph.resolve_host_name(h) for h in raw_hosts if h and not graph.is_sensor_host(h)} - {""})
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
    anchored: set[str] = set()
    sources: dict[str, set[str]] = defaultdict(set)
    rules: dict[str, set[str]] = defaultdict(set)
    for cluster in prop.confirmed_clusters:
        if len(cluster.hosts) == 1 and cluster.max_rule_score >= 0.85:
            anchored.add(graph.resolve_host_name(cluster.hosts[0]))
        for pid in cluster_core_ids(cluster):
            ev = graph.events.get(pid)
            if ev is None:
                continue
            host = graph.resolve_host_name(ev.host)
            for hit in graph.rule_hits_by_id.get(pid, ()):
                if hit.score >= 0.75:
                    sources[host].add(ev.source_type)
                    rules[host].add(hit.rule_id)
                    if hit.score >= 0.85 or len(sources[host]) >= 2 or len(rules[host]) >= 2:
                        anchored.add(host)
    visited = (anchored & host_set) or {hosts[0]}
    stack = list(visited)
    while stack:
        cur = stack.pop()
        for nxt in adj[cur]:
            if nxt not in visited:
                visited.add(nxt)
                stack.append(nxt)
    return len(visited) < len(hosts)


def challenge_node(state: InvestigationState) -> InvestigationState:
    state.node_outcomes["challenge"] = "unsupported"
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
        or not (prop.confirmed_clusters or prop.extra_pids)
    ):
        return state

    rem_b = state.remaining_budget()
    rem_s = state.remaining_seconds()
    if state.tier >= 3 or rem_b < 0.55 or rem_s < 90.0:
        return state

    triggers = []
    if state.blindspot_escalated:
        triggers.append("blindspot_escalated")
    if state.triage.benign_votes:
        triggers.append("disputed_triage")
    cluster_rule = max((c.max_rule_score for c in prop.confirmed_clusters), default=0.0)
    extra_rule = max((h.score for pid in prop.extra_pids for h in graph.rule_hits_by_id.get(pid, ())), default=0.0)
    if max(cluster_rule, extra_rule) < 0.78:
        triggers.append("zero_strong_rule_attack")
    if _has_unlinked_multi_host(state):
        triggers.append("multi_host_low_anchor")
    if any(c.cadence_tag == "PERIODIC_BG" for c in prop.confirmed_clusters) or (
        sum(len(c.ambient_ids) for c in prop.confirmed_clusters)
        > sum(len(cluster_core_ids(c)) for c in prop.confirmed_clusters)
    ):
        triggers.append("high_ambient_ratio")
    if not triggers:
        return state

    baseline_stats = build_auto_baseline_summary(
        graph=graph,
        toolbox=toolbox,
        confirmed_clusters=prop.confirmed_clusters,
        extra_pids=prop.extra_pids,
        max_entities=8,
    )
    shown_aliases: set[str] = set()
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
        shown_aliases=shown_aliases,
    )

    use_strong = state.tier == 1 and rem_s >= 150.0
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

    allowance = state.budget_before_decision()
    effort, max_tokens = router.resolve_effort_and_tokens("challenge", mdl, effort_override="low")
    if router.estimate_call_cost(mdl, msgs, effort=effort, max_tokens=max_tokens) > allowance:
        return state
    stage_deadline = min(state.scenario_deadline or float("inf"), time.monotonic() + 55.0)
    res = state.call_model(
        role="challenge",
        messages=msgs,
        model=mdl,
        effort_override="low",
        scenario_budget_remaining_cny=allowance,
        max_wait_seconds=50.0,
        deadline=stage_deadline,
        scenario_name=graph.scenario_name,
        valid_clusters={c.cluster_id for c in prop.confirmed_clusters},
        valid_aliases=shown_aliases,
        allow_fallback=True,
        allow_repair=True,
        strong_tier=use_strong,
    )
    if not res.ok:
        state.node_outcomes["challenge"] = call_failure_status(res)
        return state

    verdict = str(res.data.get("verdict") or "uphold").strip().lower()
    risk = str(res.data.get("risk_level") or "low").strip().lower()
    suspects, _ = basket.resolve_clusters(
        res.data.get("suspect_benign_clusters"), allowed_ids={c.cluster_id for c in prop.confirmed_clusters},
    )
    susp_c = [c.cluster_id for c in suspects]
    excluded = {
        pid for pid in basket.resolve_aliases(res.data.get("exclude_event_aliases"))
        if basket.pid_to_alias[pid] in shown_aliases
    }
    aliases = sorted(basket.pid_to_alias[pid] for pid in excluded)
    conflict = verdict in {"downgrade_benign", "prune"} or res.data.get("conflict") is True
    state.node_outcomes["challenge"] = "unsupported" if conflict else "attack"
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
        confidence=conf,
        model=res.model or mdl,
        exclude_event_aliases=aliases,
        exclude_pids=excluded,
        conflict=conflict,
    )
    if conflict or aliases or susp_c:
        state.ledger.add_counter_evidence(
            CounterEvidence(
                target=",".join(susp_c[:4]) or "proposal",
                verdict=verdict,
                reason="; ".join(objs[:2])[:220],
                exclude_aliases=aliases,
            )
        )
    logger.info(
        "[%s] Challenge triggers=%s model=%s verdict=%s risk=%s susp_c=%s",
        graph.scenario_name,
        triggers,
        state.challenge.model,
        verdict,
        risk,
        susp_c,
    )
    return state
