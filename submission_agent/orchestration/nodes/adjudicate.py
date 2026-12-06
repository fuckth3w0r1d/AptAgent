from __future__ import annotations

import math
import time
from collections import Counter
from dataclasses import dataclass, replace

from submission_agent.context.assembler import (
    build_adjudicator_bundle,
    build_auto_baseline_summary,
)
from submission_agent.env.graph_builder import EntityCluster, ScenarioEntityGraph
from submission_agent.env.models import cluster_core_ids
from submission_agent.env.witness_extractor import cap_physical_ids, is_security_sensitive_registry
from submission_agent.llm.router import StructuredCallResult, model_family
from submission_agent.llm.structured import normalize_verdict
from submission_agent.orchestration.cluster_selection import (
    find_companion_clusters,
    is_corroborated_deterministic_stage,
    is_overlapping_same_host_newbin_stage,
    run_parallel_slots,
)
from submission_agent.orchestration.state import InvestigationProposal, InvestigationState, call_failure_status
from submission_agent.schema import ScenarioPrediction, ip_class
from submission_agent.utils.logging_utils import get_logger

logger = get_logger("aptagent.orchestration.adjudicate")

_SPRAWL_CORE_STEP_TYPES = frozenset(
    {"WinSec:4625", "Sysmon:13", "WinSec:4697", "WinSec:4698", "WinSec:4769"}
)
_FILE_DROP_TYPES = frozenset({"Sysmon:11", "eCAR:FILE:CREATE", "eCAR:FILE:WRITE"})


def _cluster_has_core_step_signal(graph: ScenarioEntityGraph, cluster: EntityCluster) -> bool:
    for pid in cluster_core_ids(cluster):
        ev = graph.events.get(pid)
        if ev is None:
            continue
        if ev.event_type in _SPRAWL_CORE_STEP_TYPES:
            return True
        if ev.event_type.startswith("zeek:") and pid in graph.rule_hits_by_id:
            return True
        if ev.source_type == "syslog" and ip_class(ev.src_ip) == "ext":
            return True
    return False


def _collect_protected_lifecycle_ids(
    graph: ScenarioEntityGraph,
    clusters: list[EntityCluster],
) -> set[str]:
    protected: set[str] = set()
    for c in clusters:
        c_core = cluster_core_ids(c)
        c_core_set = set(c_core)
        anchored = c.has_novel_image or c.max_rule_score >= 0.85
        members = {key: graph.procs[key] for key in c.process_keys if key in graph.procs}
        anchors = {
            key for key, node in members.items()
            if node.has_novel_image or node.seed_ids or node.is_create_seed
            or any(hit.score >= 0.85 for hit in node.rule_hits) or (anchored and node.rule_hits)
        }
        # Follow one process-tree edge. Sharing a cluster or a parent with an
        # anchor does not make a routine sibling part of its lifecycle.
        lineage = set(anchors)
        for key, node in members.items():
            if key in anchors:
                lineage.update(node.child_keys)
                lineage.add(node.parent_key)
            if node.parent_key in anchors or not anchors.isdisjoint(node.child_keys):
                lineage.add(key)
        lineage.intersection_update(members)
        for key, node in members.items():
            if key not in lineage:
                continue
            protected.update(c_core_set.intersection(node.create_ids))
            protected.update(c_core_set.intersection(node.term_ids))
            if key in anchors:
                core_mods = c_core_set.intersection(ev.physical_id for ev in node.module_events)
                if 0 < len(core_mods) <= 6:
                    protected.update(core_mods)
            if node.has_novel_image:
                drops = [
                    aid
                    for aid in node.action_ids
                    if aid in c_core_set
                    and (aev := graph.events.get(aid)) is not None
                    and aev.event_type in _FILE_DROP_TYPES
                ]
                if 0 < len(drops) <= 3:
                    protected.update(drops)
        login_ids = c_core_set.intersection(c.login_ids)
        ancestor_ids = c_core_set.intersection(c.ancestor_ids)
        if (login_ids or ancestor_ids) and lineage != set(c.process_keys):
            ancestors, logins = graph._collect_session_ancestors_and_logins(sorted(lineage))
            login_ids.intersection_update(logins)
            ancestor_ids.intersection_update(ancestors)
        if anchors and len(login_ids) <= 4:
            protected.update(login_ids)
        if anchors and c.has_novel_image and len(login_ids) + len(ancestor_ids) <= 8:
            if any(
                (ev := graph.events.get(pid)) is not None
                and (ev.event_type == "eCAR:USER_SESSION:LOGIN" or ev.source_type == "syslog")
                for pid in login_ids
            ):
                protected.update(ancestor_ids)
        reg13_pids: list[str] = []
        strong_rule_pids: list[str] = []
        for pid in c_core:
            ev = graph.events.get(pid)
            if ev is None:
                continue
            hits = graph.rule_hits_by_id.get(pid, ())
            if hits and max(h.score for h in hits) >= 0.85:
                strong_rule_pids.append(pid)
            if ev.event_type == "Sysmon:13" and (hits or is_security_sensitive_registry(ev.target_path)):
                reg13_pids.append(pid)
        if 0 < len(reg13_pids) <= 3:
            protected.update(reg13_pids)
        if len(strong_rule_pids) <= 8:
            protected.update(strong_rule_pids)
        else:
            best_by_rule: dict[str, tuple[float, str]] = {}
            for pid in strong_rule_pids:
                for hit in graph.rule_hits_by_id[pid]:
                    if hit.score >= 0.85:
                        candidate = (-hit.score, pid)
                        best_by_rule[hit.rule_id] = min(best_by_rule.get(hit.rule_id, candidate), candidate)
            protected.update(pid for _, pid in best_by_rule.values())
    return protected


@dataclass(slots=True)
class _Vote:
    verdict: str
    clusters: set[str]
    exclusions: set[str]
    family: str


def _adjudicator_votes(
    state: InvestigationState,
    proposal: InvestigationProposal,
    companions: set[str],
    anchors: set[str],
) -> list[_Vote]:
    graph, basket, toolbox, router = state.graph, state.basket, state.toolbox, state.router
    assert graph is not None and basket is not None and toolbox is not None and router is not None
    cids = {c.cluster_id for c in proposal.confirmed_clusters}
    shown_aliases: set[str] = set()
    ch = state.challenge
    challenge_summary = ""
    if ch.ran:
        challenge_summary = (
            f"{ch.verdict}, risk={ch.risk_level}, conflict={ch.conflict}, "
            f"suspect clusters={ch.suspect_benign_clusters}, proposed exclusions={ch.exclude_event_aliases}. "
            + " ".join(ch.objections[:3])
        )
    messages, weak = build_adjudicator_bundle(
        graph=graph, basket=basket, confirmed_clusters=proposal.confirmed_clusters,
        extra_pids=proposal.extra_pids, excluded_pids=proposal.excluded_pids,
        attack_summary=proposal.attack_summary, pid_to_clusters=toolbox.pid_to_clusters,
        det_anchor_cids=anchors, companion_cids=companions, proposal_cids=cids - companions,
        ledger_summary=state.ledger.render_compact_summary(),
        baseline_stats=build_auto_baseline_summary(
            graph=graph, toolbox=toolbox, confirmed_clusters=proposal.confirmed_clusters,
            extra_pids=proposal.extra_pids, max_entities=6,
        ),
        challenge_summary=challenge_summary, triage_dissent=bool(state.triage.benign_votes),
        max_events=state.max_events, shown_aliases=shown_aliases,
    )
    state.adjudicate_meta["zero_anchor_blind"] = weak
    time_left = state.remaining_seconds()
    if time_left < 25.0:
        state.node_outcomes["adjudicate"] = "timed_out"
        return []

    count = 3 if time_left >= 45.0 and state.tier <= 2 else 2 if time_left >= 38.0 else 1
    panel = router.pick_diverse_panel(
        "adjudicator", count=count, strong_tier=True,
        slot_preferences=[["deepseek-v4.1-flash"], ["glm-5.3"], ["hy4"]],
    )
    ta_reserve = min(0.35, state.remaining_budget() * 0.45)
    deadline = min(state.scenario_deadline or float("inf"), time.monotonic() + 115.0)

    def estimate(model: str) -> float:
        effort, tokens = router.resolve_effort_and_tokens("adjudicator", model, effort_override="low")
        return router.estimate_call_cost(model, messages, effort=effort, max_tokens=tokens)

    def call(model: str, budget: float, log_role: str) -> StructuredCallResult:
        return state.call_model(
            role="adjudicator", log_role=log_role, messages=messages, model=model,
            effort_override="low", scenario_budget_remaining_cny=budget, max_wait_seconds=75.0,
            deadline=deadline, scenario_name=graph.scenario_name, valid_clusters=cids,
            valid_aliases=shown_aliases, strong_tier=True,
        )

    slots = state.plan_model_panel(
        "adjudicator", panel, lambda _idx, model: estimate(model), core_slots=3, reserve_for_later=ta_reserve,
    )
    if not slots:
        state.node_outcomes["adjudicate"] = "unsupported" if panel else "provider_failed"
        return []
    results = run_parallel_slots(
        len(slots), lambda idx: call(slots[idx][1], slots[idx][2], "adjudicator"),
        default_on_error=StructuredCallResult(ok=False, error="provider_failed"),
    )
    failures: list[str] = []

    def parse(result: StructuredCallResult) -> _Vote | None:
        if not result.ok:
            failures.append(call_failure_status(result))
            return None
        data = result.data
        verdict = normalize_verdict(data.get("verdict"))
        family = model_family(result.model)
        excluded = {
            pid for pid in basket.resolve_aliases(data.get("exclude_event_aliases"))
            if basket.pid_to_alias[pid] in shown_aliases
        }
        if verdict == "benign":
            return _Vote(verdict, set(), excluded, family)
        kept, _ = basket.resolve_clusters(
            data.get("confirmed_clusters") or data.get("selected_clusters"), allowed_ids=cids,
        )
        if verdict != "attack" or not (kept or proposal.extra_pids):
            failures.append("unsupported")
            return None
        return _Vote(verdict, {c.cluster_id for c in kept}, excluded, family)

    votes = [vote for result in results if (vote := parse(result)) is not None]
    attack_sets = [vote.clusters for vote in votes if vote.verdict == "attack"]
    split = 0 < len(attack_sets) < len(votes)
    disjoint = len(attack_sets) > 1 and any(attack_sets) and not set.intersection(*attack_sets)
    tiebreak = False
    if (split or disjoint) and min(state.remaining_seconds(), deadline - time.monotonic()) >= 30.0:
        models = router.pick_diverse_panel(
            "adjudicator", count=1, strong_tier=True,
            slot_preferences=[["glm-5.3", "hy4", "deepseek-v4.1-flash"]],
            exclude_families={vote.family for vote in votes},
        )
        if models:
            budget, = state.plan_panel_budgets([estimate(models[0])], reserve_for_later=ta_reserve)
            if budget:
                tiebreak = True
                vote = parse(call(models[0], budget, "adjudicator_tiebreak"))
                if vote:
                    votes.append(vote)
    state.adjudicate_meta.update(
        adjudicator_votes=f"{sum(v.verdict == 'attack' for v in votes)}/{len(votes)}",
        adjudicator_tiebreak=tiebreak,
    )
    if not votes:
        state.node_outcomes["adjudicate"] = (
            "timed_out" if "timed_out" in failures else
            "provider_failed" if "provider_failed" in failures else "unsupported"
        )
    return votes


def _select_voted_clusters(
    state: InvestigationState,
    candidates: list[EntityCluster],
    votes: list[_Vote],
    companions: set[str],
    anchors: set[str],
) -> list[EntityCluster]:
    graph = state.graph
    assert graph is not None
    attacks = [v for v in votes if v.verdict == "attack"]
    support = Counter(cid for vote in attacks for cid in vote.clusters)
    linked = {str(link[key]) for link in graph.cross_cluster_links for key in ("src", "dst")}
    challenged = set(state.challenge.suspect_benign_clusters) if state.challenge.ran else set()
    threshold = math.ceil(len(attacks) / 2)
    kept = []
    for c in candidates:
        cid = c.cluster_id
        required = threshold
        if cid in companions and cid not in anchors:
            required = math.ceil(len(votes) * 2 / 3)
        elif cid not in companions and len(attacks) == 2:
            has_anchor = (
                c.max_rule_score >= 0.75 or c.has_novel_image or cid in linked
                or _cluster_has_core_step_signal(graph, c)
            )
            required = 1 if has_anchor else 2
        if cid in challenged and c.max_rule_score < 0.85:
            required = max(2, min(len(votes), required + 1), math.ceil(len(votes) * 2 / 3))
        if support[cid] >= required:
            kept.append(c)

    # A co-occurring stage can provide the only witness for a separate intrusion step.
    voted_anchors = list(kept)
    kept_cids = {c.cluster_id for c in kept}
    for c in candidates:
        cid = c.cluster_id
        if cid in kept_cids or (cid in challenged and c.max_rule_score < 0.85):
            continue
        rejected = len(votes) >= 2 and not support[cid]
        multiple_new_images = sum(
            node.has_novel_image for key in c.process_keys if (node := graph.procs.get(key)) is not None
        ) >= 2
        newbin = is_overlapping_same_host_newbin_stage(graph, c, voted_anchors) and (
            not rejected or (cid in companions and multiple_new_images and not state.challenge.conflict)
        )
        corroborated = cid in anchors and not rejected and is_corroborated_deterministic_stage(graph, c, voted_anchors)
        if newbin or corroborated:
            kept.append(c)
    return kept


def _checkpoint_has_stronger_evidence(state: InvestigationState, candidate_ids: list[str]) -> bool:
    graph, checkpoint = state.graph, state.checkpoint_prediction
    if graph is None or checkpoint is None:
        return False
    submitted = set(checkpoint.physical_id_set)
    candidate = set(candidate_ids)
    missing = submitted - candidate
    if not missing:
        return False

    def peak_score(ids: set[str]) -> float:
        return max((h.score for pid in ids for h in graph.rule_hits_by_id.get(pid, ())), default=0.0)

    missing_score = peak_score(missing)
    if missing_score >= 0.85 or missing_score > peak_score(candidate):
        return True
    anchors = {c.cluster_id: c for c in state.deterministic_clusters}
    anchors.update((c.cluster_id, c) for c in graph.clusters if c.max_rule_score >= 0.85)
    for cluster in anchors.values():
        witnesses = submitted.intersection(cluster_core_ids(cluster))
        if witnesses and witnesses.isdisjoint(candidate):
            return True
    return False


def retain_attack_episode(
    state: InvestigationState,
    clusters: list[EntityCluster],
    extra_ids: list[str],
    exclusions: set[str],
    *,
    compare_checkpoint: bool = False,
) -> bool:
    graph, basket, toolbox = state.graph, state.basket, state.toolbox
    if graph is None or basket is None or toolbox is None:
        return False
    excluded = exclusions - _collect_protected_lifecycle_ids(graph, clusters)
    expanded = basket.expand_exact_lineage(
        [pid for pid in extra_ids if pid not in excluded], pid_to_proc_key=toolbox.pid_to_proc_key,
    )
    ordered = dict.fromkeys(pid for c in clusters for pid in cluster_core_ids(c))
    ordered.update(dict.fromkeys(expanded))
    valid = [pid for pid in ordered if pid not in excluded and graph.get_event_or_hydrate(pid) is not None]
    supported, pruned = graph.host_cohesion_filter(valid, extra_causal_host_pairs=state.ledger.linked_host_pairs())
    supported_set = set(supported)
    excluded.update(ordered.keys() - supported_set)
    clusters = [c for c in clusters if not supported_set.isdisjoint(cluster_core_ids(c))]
    expanded = [pid for pid in expanded if pid in supported_set]
    ids = cap_physical_ids(
        graph=graph, clusters=clusters, excluded_pids=excluded, extra_ids=expanded, must_keep_ids=[],
        max_physical_ids=state.max_physical_ids, apply_cohesion=False, use_core_witness_only=True,
    )
    if not ids or (compare_checkpoint and _checkpoint_has_stronger_evidence(state, ids)):
        return False
    state.final_clusters = clusters
    state.final_confirmed_ids = ids
    state.expanded_extra = expanded
    state.excluded_pids = excluded
    state.final_excluded_count = len(excluded)
    state.final_extra_count = len(expanded)
    state.cohesion_pruned_hosts = sorted(pruned)
    state.final_prediction = None
    return True


def _checkpoint_or_proposal(state: InvestigationState) -> InvestigationState:
    prop = state.proposal
    if prop and prop.verdict == "attack" and not prop.from_triage_fallback and retain_attack_episode(
        state, prop.confirmed_clusters, prop.extra_pids, prop.excluded_pids, compare_checkpoint=True,
    ):
        state.adjudicate_meta["adjudicator"] = "keep_investigator"
        return state
    state.adjudicate_meta["adjudicator"] = "keep_checkpoint"
    state.final_prediction = state.checkpoint_prediction
    if state.final_prediction is None:
        state.mode = "unsupported"
        state.final_prediction = ScenarioPrediction({}, [], {"mode": state.mode})
    return state


def _verified_benign(state: InvestigationState, mode: str) -> InvestigationState:
    state.node_outcomes["adjudicate"] = "verified_benign"
    state.mode = mode
    state.final_prediction = ScenarioPrediction({}, [], {
        "mode": mode, "triage": f"{state.triage.attack_votes}/{state.triage.total_valid}",
        "tool_turns": state.proposal.tool_turns if state.proposal else 0, **state.adjudicate_meta,
    })
    return state


def adjudicate_node(state: InvestigationState) -> InvestigationState:
    state.refresh_tier()
    state.node_outcomes["adjudicate"] = "unsupported"
    graph, prop = state.graph, state.proposal
    if not (graph and state.basket and state.toolbox and state.router and state.can_use_llm and prop):
        return _checkpoint_or_proposal(state)

    disputed = prop.verdict == "benign"
    primary = prop.confirmed_clusters
    additions: list[EntityCluster] = []
    if disputed:
        triage = state.triage
        checkpoint_attack = bool(state.checkpoint_prediction and state.checkpoint_prediction.physical_id_set)
        signals = state.strong_signal_clusters or state.deterministic_clusters
        if triage.status == "attack" and triage.consensus_clusters:
            strong = [c for c in triage.consensus_clusters if c.max_rule_score >= 0.84 or c in signals]
            primary = strong[:3] or triage.consensus_clusters[:3]
            additions = [c for c in triage.consensus_clusters if c not in primary][:2]
        elif checkpoint_attack or (signals and (triage.attack_votes or any(c.max_rule_score >= 0.90 for c in signals))):
            primary = signals[:3]
            if not primary:
                return _checkpoint_or_proposal(state)
        else:
            return _verified_benign(state, "agent_benign")
        state.adjudicate_meta["benign_disputed"] = True
        summary = (
            f"Triage ({triage.attack_votes}/{triage.total_valid}): {triage.summary[:140]}\n"
            f"Investigator benign assessment ({prop.tool_turns} tool turns): {prop.attack_summary[:190]}"
        )
        candidate = InvestigationProposal(verdict="attack", confirmed_clusters=primary, attack_summary=summary)
    else:
        candidate = prop

    if any(c.max_rule_score >= 0.85 for c in primary):
        additions.extend(find_companion_clusters(graph, primary))
    anchors = {c.cluster_id for c in state.deterministic_clusters if c.cadence_tag != "PERIODIC_BG"}
    if not disputed:
        additions.extend(c for c in state.deterministic_clusters if c.cluster_id in anchors)
    by_id = {c.cluster_id: c for c in [*primary, *additions]}
    companions = by_id.keys() - {c.cluster_id for c in primary}
    state.basket.register_visible_clusters(companions)
    candidate = replace(candidate, confirmed_clusters=list(by_id.values()))
    votes = _adjudicator_votes(state, candidate, companions, anchors)
    if not votes:
        return _checkpoint_or_proposal(state)

    attacks = [v for v in votes if v.verdict == "attack"]
    benign_votes = len(votes) - len(attacks)
    strict = disputed or state.blindspot_escalated
    has_checkpoint = bool(state.checkpoint_prediction and state.checkpoint_prediction.physical_id_set)
    veto = (
        not attacks or benign_votes >= math.ceil(len(votes) * 2 / 3)
        or (strict and len(attacks) < max(2, math.ceil(len(votes) * 2 / 3)))
    )
    if veto:
        cited = {pid for vote in votes if vote.verdict == "benign" for pid in vote.exclusions}
        if not state.counterevidence_covers_checkpoint(cited):
            return _checkpoint_or_proposal(state)
        if benign_votes < 2 and (has_checkpoint or (not disputed and any(c.max_rule_score >= 0.85 for c in primary))):
            return _checkpoint_or_proposal(state)
        if not benign_votes:
            return _checkpoint_or_proposal(state)
        state.adjudicate_meta["adjudicator"] = "vote_benign"
        return _verified_benign(state, "adjudicator_benign")
    kept = _select_voted_clusters(state, candidate.confirmed_clusters, votes, companions, anchors)
    exclusions = set(candidate.excluded_pids)
    exclusion_votes = Counter(pid for vote in attacks for pid in vote.exclusions)
    required = max(2, math.ceil(len(attacks) * 2 / 3)) if len(votes) >= 2 else 1
    flagged = state.challenge.exclude_pids if state.challenge.ran else set()
    exclusions.update(pid for pid, n in exclusion_votes.items() if n >= required or pid in flagged)
    kept_cids = {c.cluster_id for c in kept}
    retained = {pid for c in kept for pid in c.event_ids} | set(candidate.extra_pids)
    exclusions.update(
        pid for c in candidate.confirmed_clusters if c.cluster_id not in kept_cids
        for pid in c.event_ids if pid not in retained
    )
    if not retain_attack_episode(state, kept, candidate.extra_pids, exclusions):
        state.adjudicate_meta["adjudicator"] = "unsupported_selection"
        state.final_prediction = state.checkpoint_prediction or ScenarioPrediction({}, [], {"mode": "unsupported"})
        return state

    if disputed:
        state.proposal = replace(
            candidate, confirmed_clusters=kept, excluded_pids=exclusions,
            attack_summary=state.triage.summary or "Adjudicated attack episode.", tool_turns=prop.tool_turns,
        )
    state.node_outcomes["adjudicate"] = "attack"
    state.adjudicate_meta["adjudicator"] = "vote_attack"
    logger.info(
        "[%s] Adjudicate final_clusters=%s cohesion_pruned_hosts=%s votes=%s",
        graph.scenario_name, sorted(c.cluster_id for c in state.final_clusters),
        state.cohesion_pruned_hosts, state.adjudicate_meta,
    )
    return state
