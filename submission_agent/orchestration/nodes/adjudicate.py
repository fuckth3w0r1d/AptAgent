from __future__ import annotations

import math
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from submission_agent.context.assembler import build_adjudicator_messages
from submission_agent.env.graph_builder import EntityCluster, ScenarioEntityGraph
from submission_agent.env.witness_extractor import cap_physical_ids
from submission_agent.llm.router import FAMILY_DEEPSEEK, FAMILY_GLM, FAMILY_HY4
from submission_agent.llm.structured import normalize_verdict
from submission_agent.orchestration.nodes.investigate import _find_companion_clusters
from submission_agent.orchestration.state import InvestigationProposal, InvestigationState
from submission_agent.schema import ScenarioPrediction
from submission_agent.utils.logging_utils import get_logger

logger = get_logger("aptagent.orchestration.adjudicate")


def _collect_protected_lifecycle_ids(
    graph: ScenarioEntityGraph,
    clusters: list[EntityCluster],
) -> set[str]:
    protected: set[str] = set()
    for c in clusters:
        for pkey in c.process_keys:
            node = graph.procs.get(pkey)
            if node is None:
                continue
            has_strong = node.has_novel_image or any(h.score >= 0.85 for h in node.rule_hits)
            if not has_strong:
                continue
            protected.update(node.create_ids)
            protected.update(node.term_ids)
    return protected


def _run_adjudicator_vote(
    state: InvestigationState,
    proposal: InvestigationProposal,
    *,
    force_vote: bool = False,
    companion_cids: set[str] | None = None,
    strict_attack_majority: bool = False,
) -> tuple[list[EntityCluster], list[str], set[str], dict[str, Any]]:
    graph = state.graph
    basket = state.basket
    toolbox = state.toolbox
    router = state.router
    assert graph is not None and basket is not None and toolbox is not None and router is not None

    comp_set = set(companion_cids or ())
    primary_only_clusters = [c for c in proposal.confirmed_clusters if c.cluster_id not in comp_set]
    total_core_events = sum(len(c.core_witness_ids or c.event_ids) for c in proposal.confirmed_clusters) + len(
        proposal.extra_pids
    )
    is_trivial_high_conf = (
        not force_vote
        and not comp_set
        and not state.challenge.conflict
        and not state.blindspot_escalated
        and len(proposal.confirmed_clusters) == 1
        and not proposal.extra_pids
        and total_core_events <= 12
        and proposal.confirmed_clusters[0].max_rule_score >= 0.90
        and proposal.confidence >= 0.85
    )
    rem_b = state.remaining_budget()
    rem_s = state.remaining_seconds()
    if is_trivial_high_conf or rem_b < 0.015 or rem_s < 25.0:
        if force_vote:
            return [], [], set(), {"adjudicator": "dispute_skipped_budget"}
        return (
            primary_only_clusters,
            proposal.extra_pids,
            proposal.excluded_pids,
            {"adjudicator": "skipped_simple" if is_trivial_high_conf else "skipped_budget"},
        )

    v_count = 3 if (rem_s >= 55.0 and rem_b >= 0.05) else 1
    msgs = build_adjudicator_messages(
        graph=graph,
        basket=basket,
        confirmed_clusters=proposal.confirmed_clusters,
        extra_pids=proposal.extra_pids,
        excluded_pids=proposal.excluded_pids,
        attack_summary=proposal.attack_summary,
        pid_to_clusters=toolbox.pid_to_clusters,
        challenge_summary=state.challenge.summary if state.challenge.ran else "",
    )
    panel = router.pick_diverse_panel(
        "adjudicator",
        count=v_count,
        strong_tier=state.tier == 1 and rem_b >= 0.35 and rem_s >= 80.0,
        family_sequence=[FAMILY_DEEPSEEK, FAMILY_GLM, FAMILY_HY4],
    )
    stage_deadline = min(
        state.scenario_deadline if state.scenario_deadline is not None else float("inf"),
        time.monotonic() + 85.0,
    )
    primary_cids = {c.cluster_id for c in proposal.confirmed_clusters}
    valid_aliases = set(basket.alias_to_pid.keys())

    def _vote_slot(idx: int) -> tuple[bool, dict[str, Any]]:
        mdl = panel[idx] if idx < len(panel) else None
        res = router.call_structured(
            role="adjudicator",
            messages=msgs,
            model=mdl,
            effort_override="low",
            max_tokens_override=6144,
            scenario_budget_remaining_cny=state.remaining_budget(),
            max_wait_seconds=65.0,
            deadline=stage_deadline,
            scenario_name=graph.scenario_name,
            valid_clusters=primary_cids,
            valid_aliases=valid_aliases,
            allow_fallback=True,
            allow_repair=True,
        )
        state.record_llm_usage(res.cost_cny, calls=1 if res.response is not None else 0)
        return res.ok, res.data

    results: list[tuple[bool, dict[str, Any]]] = []
    if v_count == 1:
        results.append(_vote_slot(0))
    else:
        with ThreadPoolExecutor(max_workers=v_count) as pool:
            futs = [pool.submit(_vote_slot, i) for i in range(v_count)]
            for fut in futs:
                try:
                    results.append(fut.result())
                except Exception:
                    results.append((False, {}))

    attack_votes = 0
    benign_votes = 0
    cluster_keep_votes: Counter[str] = Counter()
    exclude_event_votes: Counter[str] = Counter()

    for ok, v_data in results:
        if not ok or not isinstance(v_data, dict):
            continue
        v_verdict = normalize_verdict(v_data.get("verdict"))
        if v_verdict not in {"attack", "benign"}:
            continue
        if v_verdict == "benign":
            benign_votes += 1
            continue
        v_clusters, _ = basket.resolve_clusters(
            v_data.get("confirmed_clusters"),
            allowed_ids=primary_cids,
        )
        if not v_clusters and not proposal.extra_pids:
            continue
        attack_votes += 1
        for c in v_clusters:
            cluster_keep_votes[c.cluster_id] += 1
        for pid in set(basket.resolve_aliases(v_data.get("exclude_event_aliases"))):
            exclude_event_votes[pid] += 1

    v_valid = attack_votes + benign_votes
    if v_valid == 0:
        if force_vote:
            return [], [], set(), {"adjudicator": "dispute_failed_benign"}
        return (
            primary_only_clusters,
            proposal.extra_pids,
            proposal.excluded_pids,
            {"adjudicator": "failed_keep_primary"},
        )

    if strict_attack_majority:
        veto_benign = not (v_valid >= 2 and attack_votes >= max(2, math.ceil(v_valid * 2 / 3)))
    elif v_valid >= 2:
        veto_benign = benign_votes >= math.ceil(v_valid * 2 / 3)
    else:
        strong_primary = any(
            c.max_rule_score >= 0.90 and (c.has_novel_image or len(c.modalities) >= 2)
            for c in primary_only_clusters
        )
        veto_benign = benign_votes == 1 and not strong_primary

    if veto_benign:
        return [], [], set(), {"adjudicator": "vote_benign", "adjudicator_votes": f"{attack_votes}/{v_valid}"}

    def _is_overlapping_same_host_newbin_stage(
        cand: EntityCluster,
        anchors: list[EntityCluster],
    ) -> bool:
        if (
            not cand.has_novel_image
            or cand.cadence_tag == "PERIODIC_BG"
            or len(cand.process_keys) < 2
            or cand.score < 4.0
            or len(cand.core_witness_ids or cand.event_ids) > 60
        ):
            return False
        cand_hosts = {h for h in cand.hosts if h and not graph.is_sensor_host(h)}
        if not cand_hosts:
            return False
        for anc in anchors:
            if anc.max_rule_score < 0.85:
                continue
            anc_hosts = {h for h in anc.hosts if h and not graph.is_sensor_host(h)}
            if not (cand_hosts & anc_hosts):
                continue
            if (
                cand.start_ts is None
                or cand.end_ts is None
                or anc.start_ts is None
                or anc.end_ts is None
                or (cand.start_ts <= anc.end_ts + 3600.0 and cand.end_ts >= anc.start_ts - 3600.0)
            ):
                return True
        return False

    linked_all_cids = {str(lk[k]) for lk in graph.cross_cluster_links for k in ("src", "dst")}
    comp_keep_thresh = max(2, math.ceil(v_valid * 2 / 3)) if v_valid >= 2 else 1
    kept_clusters: list[EntityCluster] = []
    for c in proposal.confirmed_clusters:
        if c.cluster_id in comp_set:
            continue
        votes = cluster_keep_votes[c.cluster_id]
        if attack_votes <= 1:
            keep_ok = votes >= 1
        elif attack_votes == 2:
            has_anchor = (
                c.max_rule_score >= 0.80
                or c.has_novel_image
                or c.cluster_id in linked_all_cids
            )
            keep_ok = votes >= 2 or (votes == 1 and has_anchor)
        else:
            keep_ok = votes >= math.ceil(attack_votes / 2)
        if keep_ok:
            kept_clusters.append(c)

    for c in proposal.confirmed_clusters:
        if c.cluster_id not in comp_set:
            continue
        votes = cluster_keep_votes[c.cluster_id]
        if votes >= comp_keep_thresh or (
            kept_clusters
            and not state.challenge.conflict
            and _is_overlapping_same_host_newbin_stage(c, kept_clusters)
        ):
            kept_clusters.append(c)

    if not kept_clusters and primary_only_clusters:
        primary_votes = {
            c.cluster_id: cluster_keep_votes[c.cluster_id]
            for c in primary_only_clusters
            if cluster_keep_votes[c.cluster_id] > 0
        }
        if primary_votes:
            best_cnt = max(primary_votes.values())
            kept_clusters = [c for c in primary_only_clusters if cluster_keep_votes[c.cluster_id] == best_cnt]

    excl_thresh = max(2, math.ceil(attack_votes * 2 / 3)) if v_valid >= 2 else 1
    voted_excl_pids = {
        pid for pid, cnt in exclude_event_votes.items() if attack_votes > 0 and cnt >= excl_thresh
    }
    if state.challenge.ran and state.challenge.exclude_pids:
        for pid in state.challenge.exclude_pids:
            if exclude_event_votes.get(pid, 0) >= 1:
                voted_excl_pids.add(pid)

    kept_cids = {c.cluster_id for c in kept_clusters}
    kept_cluster_pids = {pid for c in kept_clusters for pid in (c.core_witness_ids or c.event_ids)}
    pruned_only_pids = {
        pid
        for c in proposal.confirmed_clusters
        if c.cluster_id not in kept_cids
        for pid in c.event_ids
        if pid not in kept_cluster_pids
    }
    merged_excl = set(proposal.excluded_pids) | pruned_only_pids | voted_excl_pids
    merged_extra = [pid for pid in proposal.extra_pids if pid not in merged_excl]
    if not kept_clusters and not merged_extra:
        return [], [], set(), {"adjudicator": "vote_zero_grounded", "adjudicator_votes": f"{attack_votes}/{v_valid}"}
    return (
        kept_clusters,
        merged_extra,
        merged_excl,
        {"adjudicator": "vote_attack", "adjudicator_votes": f"{attack_votes}/{v_valid}"},
    )


def adjudicate_node(state: InvestigationState) -> InvestigationState:
    graph = state.graph
    basket = state.basket
    toolbox = state.toolbox
    prop = state.proposal
    if graph is None or basket is None or toolbox is None or not state.can_use_llm:
        return state
    if prop is None:
        state.final_prediction = state.checkpoint_prediction
        state.mode = "fallback_no_proposal"
        return state

    if prop.verdict == "benign":
        is_vote_attack = state.triage.status == "attack" and bool(state.triage.consensus_clusters)
        has_high_rule_strong = any(
            c.max_rule_score >= 0.90 and c.cadence_tag != "PERIODIC_BG"
            for c in state.strong_signal_clusters
        )
        is_disputed_strong = (
            (bool(state.strong_signal_clusters) and state.triage.attack_votes >= 1)
            or has_high_rule_strong
        )
        strong_cid_set = {c.cluster_id for c in state.strong_signal_clusters}
        dispute_comp_cids: set[str] = set()
        if is_vote_attack:
            strong_cons = [
                c
                for c in state.triage.consensus_clusters
                if c.cluster_id in strong_cid_set or c.max_rule_score >= 0.84
            ]
            weak_cons = [c for c in state.triage.consensus_clusters if c not in strong_cons]
            if strong_cons:
                fallback_clusters = strong_cons[:3]
                extra_weak = weak_cons[:2]
                if extra_weak:
                    dispute_comp_cids.update(c.cluster_id for c in extra_weak)
                    fallback_clusters = fallback_clusters + extra_weak
            else:
                fallback_clusters = list(state.triage.consensus_clusters[:3])
        else:
            fallback_clusters = (
                list(state.strong_signal_clusters[:2])
                or [c for cid in state.triage.lead_cluster_ids[:2] if (c := graph.get_cluster(cid)) is not None]
            )

        if not fallback_clusters or (not is_vote_attack and not is_disputed_strong and not state.challenge.conflict):
            state.mode = "agent_benign"
            state.final_prediction = ScenarioPrediction(
                ta_physical_ids={},
                physical_id_set=[],
                metadata={
                    "mode": state.mode,
                    "triage": f"{state.triage.attack_votes}/{state.triage.total_valid}",
                    "tool_turns": prop.tool_turns,
                    "confidence": prop.confidence,
                },
            )
            return state

        if any(c.max_rule_score >= 0.85 for c in fallback_clusters):
            companions = _find_companion_clusters(state, fallback_clusters)
            if companions:
                basket.register_visible_clusters([c.cluster_id for c in companions], is_initial=False)
                dispute_comp_cids.update(c.cluster_id for c in companions)
                fallback_clusters = fallback_clusters + companions

        dispute_prop = InvestigationProposal(
            verdict="attack",
            confirmed_clusters=fallback_clusters,
            attack_summary=(
                f"Disputed case: triage flagged attack ({state.triage.attack_votes}/{state.triage.total_valid}) "
                f"while investigator leaned benign (conf={prop.confidence:.2f}). Initial summary: {state.triage.summary or '-'}"
            ),
            confidence=state.triage.confidence if is_vote_attack else 0.75,
            tool_turns=prop.tool_turns,
        )
        final_clusters, final_extra, final_excluded, adj_meta = _run_adjudicator_vote(
            state,
            dispute_prop,
            force_vote=True,
            companion_cids=dispute_comp_cids,
            strict_attack_majority=True,
        )
        adj_meta = {**adj_meta, "benign_disputed": True}
        prop = dispute_prop
        state.proposal = dispute_prop
    else:
        ver_prop = prop
        comp_cids: set[str] = set()
        if any(c.max_rule_score >= 0.85 for c in prop.confirmed_clusters):
            companions = _find_companion_clusters(state, prop.confirmed_clusters)
            if companions:
                basket.register_visible_clusters([c.cluster_id for c in companions], is_initial=False)
                comp_cids = {c.cluster_id for c in companions}
                comp_pids = {pid for c in companions for pid in c.event_ids}
                ver_prop = InvestigationProposal(
                    verdict=prop.verdict,
                    confirmed_clusters=list(prop.confirmed_clusters) + companions,
                    extra_pids=list(prop.extra_pids),
                    excluded_pids=prop.excluded_pids - comp_pids,
                    attack_summary=prop.attack_summary,
                    confidence=prop.confidence,
                    draft_tactics=list(prop.draft_tactics),
                    tool_turns=prop.tool_turns,
                )
        final_clusters, final_extra, final_excluded, adj_meta = _run_adjudicator_vote(
            state,
            ver_prop,
            force_vote=state.challenge.conflict or state.blindspot_escalated,
            companion_cids=comp_cids,
            strict_attack_majority=state.blindspot_escalated,
        )

    state.adjudicate_meta = adj_meta
    logger.info(
        "[%s] Adjudicate clusters=%s extra=%d excl=%d meta=%s",
        graph.scenario_name,
        [c.cluster_id for c in final_clusters],
        len(final_extra),
        len(final_excluded),
        adj_meta,
    )
    if not final_clusters and not final_extra:
        state.mode = "adjudicator_benign"
        state.final_prediction = ScenarioPrediction(
            ta_physical_ids={},
            physical_id_set=[],
            metadata={
                "mode": state.mode,
                "triage": f"{state.triage.attack_votes}/{state.triage.total_valid}",
                "tool_turns": prop.tool_turns,
                **adj_meta,
            },
        )
        return state

    expanded_extra = basket.expand_exact_lineage(
        final_extra,
        pid_to_proc_key=toolbox.pid_to_proc_key,
    )
    expanded_extra = [pid for pid in expanded_extra if pid not in final_excluded]

    protected_pids = _collect_protected_lifecycle_ids(graph, final_clusters)
    effective_excluded = final_excluded - protected_pids

    all_confirmed_ids: list[str] = []
    seen_all: set[str] = set()
    explicit_include = set(expanded_extra)
    for c in final_clusters:
        src_ids = c.core_witness_ids or c.event_ids
        for pid in src_ids:
            if pid not in effective_excluded and pid not in seen_all:
                seen_all.add(pid)
                all_confirmed_ids.append(pid)
        for pid in c.ambient_ids:
            if pid in explicit_include and pid not in effective_excluded and pid not in seen_all:
                seen_all.add(pid)
                all_confirmed_ids.append(pid)
    for pid in expanded_extra:
        if pid not in effective_excluded and pid not in seen_all:
            seen_all.add(pid)
            all_confirmed_ids.append(pid)

    kept_ids, pruned_hosts = graph.host_cohesion_filter(
        all_confirmed_ids,
        extra_causal_host_pairs=state.ledger.linked_host_pairs(),
    )
    if pruned_hosts:
        kept_set = set(kept_ids)
        effective_excluded = effective_excluded | {pid for pid in all_confirmed_ids if pid not in kept_set}
        final_clusters = [
            c for c in final_clusters if any(pid in kept_set for pid in (c.core_witness_ids or c.event_ids))
        ]
        expanded_extra = [pid for pid in expanded_extra if pid in kept_set]
        all_confirmed_ids = kept_ids
        state.cohesion_pruned_hosts = sorted(pruned_hosts)
        logger.info("[%s] Cohesion pruned hosts=%s kept=%d", graph.scenario_name, state.cohesion_pruned_hosts, len(kept_ids))

    if not all_confirmed_ids:
        state.mode = "empty_after_prune"
        state.final_prediction = ScenarioPrediction(
            ta_physical_ids={},
            physical_id_set=[],
            metadata={"mode": state.mode},
        )
        return state

    final_ids = cap_physical_ids(
        graph=graph,
        clusters=final_clusters,
        excluded_pids=effective_excluded,
        extra_ids=expanded_extra,
        must_keep_ids=[],
        max_physical_ids=state.max_physical_ids,
        apply_cohesion=False,
        use_core_witness_only=True,
    )
    state.final_clusters = final_clusters
    state.final_confirmed_ids = final_ids
    state.final_excluded_count = len(final_excluded)
    state.final_extra_count = len(expanded_extra)
    if not final_ids:
        state.mode = "empty_after_cap"
        state.final_prediction = ScenarioPrediction(
            ta_physical_ids={},
            physical_id_set=[],
            metadata={"mode": state.mode},
        )
    return state
