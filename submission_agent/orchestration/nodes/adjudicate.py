from __future__ import annotations

import math
import time
from collections import Counter
from typing import Any

from submission_agent.context.assembler import build_adjudicator_bundle_with_visibility
from submission_agent.env.graph_builder import EntityCluster, ScenarioEntityGraph
from submission_agent.env.models import CONTAINER_BASENAMES, cluster_core_ids
from submission_agent.env.witness_extractor import cap_physical_ids, is_security_sensitive_registry
from submission_agent.llm.router import is_flash_model, model_family
from submission_agent.llm.structured import normalize_verdict
from submission_agent.orchestration.cluster_selection import (
    collect_audit_clusters,
    find_companion_clusters,
    get_or_build_baseline_stats,
    is_corroborated_deterministic_stage,
    is_overlapping_same_host_newbin_stage,
    run_parallel_slots,
)
from submission_agent.orchestration.state import InvestigationProposal, InvestigationState
from submission_agent.schema import ScenarioPrediction, ip_class, path_basename
from submission_agent.utils.logging_utils import get_logger

logger = get_logger("aptagent.orchestration.adjudicate")

_SPRAWL_CORE_STEP_TYPES = frozenset(
    {"WinSec:4625", "Sysmon:13", "WinSec:4697", "WinSec:4698", "WinSec:4769"}
)
_FILE_DROP_TYPES = frozenset({"Sysmon:11", "eCAR:FILE:CREATE", "eCAR:FILE:WRITE"})
_PROC_CREATE_TYPES = frozenset({"eCAR:PROCESS:CREATE", "Sysmon:1", "WinSec:4688"})
_STARTUP_DLL_TYPES = frozenset({"eCAR:MODULE:LOAD", "Sysmon:7"})
_OVERFLOW_AUTH_TYPES = frozenset(
    {
        "WinSec:4624",
        "WinSec:4625",
        "WinSec:4648",
        "WinSec:4768",
        "WinSec:4769",
        "WinSec:4776",
        "eCAR:USER_SESSION:LOGIN",
        "WinTS:1149",
        "WinTS:21",
        "WinTS:24",
        "WinTS:25",
    }
)


def _is_container_basename(image_path: str) -> bool:
    return path_basename(image_path) in CONTAINER_BASENAMES


def _resolved_host(graph: ScenarioEntityGraph, raw_host: str) -> str:
    return graph.resolve_host_name(raw_host) or (raw_host or "").strip().lower()


def _identify_excluded_processes(
    graph: ScenarioEntityGraph,
    clusters: list[EntityCluster],
    excluded_pids: set[str],
) -> tuple[set[str], dict[tuple[str, str], float | None]]:
    excluded_proc_keys: set[str] = set()
    excluded_host_pids: dict[tuple[str, str], float | None] = {}
    if not excluded_pids:
        return excluded_proc_keys, excluded_host_pids
    for epid in excluded_pids:
        ev = graph.events.get(epid)
        if ev is None or ev.event_type not in _PROC_CREATE_TYPES:
            continue
        if _is_container_basename(ev.image_path):
            continue
        h_k = _resolved_host(graph, ev.host)
        p_k = str(ev.pid or "").strip()
        if h_k and p_k:
            hk = (h_k, p_k)
            prev_ts = excluded_host_pids.get(hk)
            if hk not in excluded_host_pids or (
                ev.timestamp is not None and (prev_ts is None or ev.timestamp < prev_ts)
            ):
                excluded_host_pids[hk] = ev.timestamp
    for c in clusters:
        for pkey in c.process_keys:
            node = graph.procs.get(pkey)
            if node is None or _is_container_basename(node.image):
                continue
            if any(cid in excluded_pids for cid in node.create_ids):
                excluded_proc_keys.add(pkey)
                h_k = _resolved_host(graph, node.host)
                p_k = str(node.pid or "").strip()
                if h_k and p_k:
                    hk = (h_k, p_k)
                    prev_ts = excluded_host_pids.get(hk)
                    if hk not in excluded_host_pids or (
                        node.create_ts is not None and (prev_ts is None or node.create_ts < prev_ts)
                    ):
                        excluded_host_pids[hk] = node.create_ts
    return excluded_proc_keys, excluded_host_pids


def _cascade_bystander_exclusions(
    graph: ScenarioEntityGraph,
    kept_clusters: list[EntityCluster],
    voted_excl_pids: set[str],
) -> set[str]:
    if not voted_excl_pids or not kept_clusters:
        return set(voted_excl_pids)
    excl_proc_keys, excl_host_pids = _identify_excluded_processes(graph, kept_clusters, voted_excl_pids)
    if not excl_proc_keys and not excl_host_pids:
        return set(voted_excl_pids)

    proc_dep_pids: set[str] = set()
    for pkey in excl_proc_keys:
        node = graph.procs.get(pkey)
        if node is None:
            continue
        proc_dep_pids.update(node.create_ids)
        proc_dep_pids.update(node.term_ids)
        proc_dep_pids.update(node.action_ids)
        proc_dep_pids.update(node.aux_ids)
        proc_dep_pids.update(mev.physical_id for mev in node.module_events)
        proc_dep_pids.update(fev.physical_id for fev in node.flow_events)

    cascaded = set(voted_excl_pids)
    for c in kept_clusters:
        for pid in c.event_ids:
            if pid in cascaded:
                continue
            hits = graph.rule_hits_by_id.get(pid, ())
            if hits and max(h.score for h in hits) >= 0.85:
                continue
            if pid in proc_dep_pids:
                cascaded.add(pid)
                continue
            ev = graph.events.get(pid)
            if ev is None:
                continue
            p_k = str(ev.pid or "").strip()
            if not p_k:
                continue
            hk = (_resolved_host(graph, ev.host), p_k)
            if hk not in excl_host_pids:
                continue
            ref_ts = excl_host_pids[hk]
            if ref_ts is None or ev.timestamp is None or ev.timestamp >= ref_ts - 5.0:
                cascaded.add(pid)
    return cascaded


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
    *,
    excluded_pids: set[str] | None = None,
) -> set[str]:
    excl_set = excluded_pids or set()
    excluded_proc_keys, excluded_host_pids = _identify_excluded_processes(graph, clusters, excl_set)
    protected: set[str] = set()
    for c in clusters:
        c_core = cluster_core_ids(c)
        c_core_set = set(c_core)
        for pkey in c.process_keys:
            node = graph.procs.get(pkey)
            if node is None:
                continue
            if pkey in excluded_proc_keys:
                continue
            n_pid = str(node.pid or "").strip()
            if n_pid and (_resolved_host(graph, node.host), n_pid) in excluded_host_pids:
                continue
            has_strong = node.has_novel_image or any(h.score >= 0.85 for h in node.rule_hits)
            is_confirmed_attack_proc = has_strong or node.is_create_seed
            if has_strong:
                protected.update(node.create_ids)
                protected.update(node.term_ids)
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
            if is_confirmed_attack_proc and not _is_container_basename(node.image):
                base_ts = node.create_ts
                if base_ts is None:
                    c_ts = [
                        graph.events[cid].timestamp
                        for cid in node.create_ids
                        if cid in graph.events and graph.events[cid].timestamp is not None
                    ]
                    base_ts = min(c_ts) if c_ts else None
                if base_ts is not None:
                    for mev in node.module_events:
                        if (
                            mev.physical_id in c_core_set
                            and mev.event_type in _STARTUP_DLL_TYPES
                            and mev.timestamp is not None
                            and -0.5 <= (mev.timestamp - base_ts) <= 2.0
                        ):
                            protected.add(mev.physical_id)
        if c.has_novel_image and 0 < len(c.login_ids) + len(c.ancestor_ids) <= 8:
            has_linux_session = any(
                (ev := graph.events.get(lid)) is not None
                and (ev.event_type == "eCAR:USER_SESSION:LOGIN" or ev.source_type == "syslog")
                for lid in c.login_ids
            )
            if has_linux_session:
                protected.update(c.login_ids)
                protected.update(c.ancestor_ids)
        reg13_pids: list[str] = []
        auth4625_pids: list[str] = []
        strong_rule_pids: list[str] = []
        for pid in c_core:
            ev = graph.events.get(pid)
            if ev is None:
                continue
            hits = graph.rule_hits_by_id.get(pid, ())
            max_h = max((h.score for h in hits), default=0.0)
            ev_pid = str(ev.pid or "").strip()
            in_excl_proc = bool(ev_pid and (_resolved_host(graph, ev.host), ev_pid) in excluded_host_pids)
            if max_h >= 0.85:
                strong_rule_pids.append(pid)
            if in_excl_proc and max_h < 0.85:
                continue
            if ev.event_type == "Sysmon:13" and (hits or is_security_sensitive_registry(ev.target_path)):
                reg13_pids.append(pid)
            elif ev.event_type == "WinSec:4625":
                auth4625_pids.append(pid)
            elif ev.event_type.startswith("zeek:") and max_h >= 0.85:
                protected.add(pid)
        if 0 < len(reg13_pids) <= 3:
            protected.update(reg13_pids)
        if auth4625_pids:
            protected.add(auth4625_pids[0])
            protected.add(auth4625_pids[-1])
        if 0 < len(strong_rule_pids) <= 8:
            protected.update(strong_rule_pids)
    return protected


def _run_adjudicator_vote(
    state: InvestigationState,
    proposal: InvestigationProposal,
    *,
    force_vote: bool = False,
    companion_cids: set[str] | None = None,
    det_anchor_cids: set[str] | None = None,
    strict_attack_majority: bool = False,
    require_unanimous_attack: bool = False,
) -> tuple[list[EntityCluster], list[str], set[str], dict[str, Any]]:
    graph = state.graph
    basket = state.basket
    toolbox = state.toolbox
    router = state.router
    assert graph is not None and basket is not None and toolbox is not None and router is not None

    comp_set = set(companion_cids or ())
    det_anchor_set = set(det_anchor_cids or ())
    primary_only_clusters = [c for c in proposal.confirmed_clusters if c.cluster_id not in comp_set]
    total_core_events = sum(len(cluster_core_ids(c)) for c in proposal.confirmed_clusters) + len(
        proposal.extra_pids
    )
    single_cluster = proposal.confirmed_clusters[0] if len(proposal.confirmed_clusters) == 1 else None
    has_prunable_bystander = bool(
        single_cluster is not None
        and any(
            (node := graph.procs.get(pkey)) is not None
            and not node.has_novel_image
            and not any(h.score >= 0.85 for h in node.rule_hits)
            for pkey in single_cluster.process_keys
        )
    )
    is_trivial_high_conf = (
        not force_vote
        and not comp_set
        and not state.blindspot_escalated
        and not state.challenge.conflict
        and not state.challenge.exclude_pids
        and not proposal.from_triage_fallback
        and state.triage.benign_votes == 0
        and single_cluster is not None
        and single_cluster.cadence_tag != "PERIODIC_BG"
        and not has_prunable_bystander
        and not proposal.extra_pids
        and total_core_events <= 12
        and single_cluster.max_rule_score >= 0.90
        and proposal.confidence >= 0.85
    )

    def _fallback_on_unrun(reason: str) -> tuple[list[EntityCluster], list[str], set[str], dict[str, Any]]:
        if proposal.from_triage_fallback:
            det_cids = {c.cluster_id for c in state.deterministic_clusters}
            grounded = [
                c for c in primary_only_clusters if c.cluster_id in det_cids or c.max_rule_score >= 0.85
            ]
            if not grounded:
                return [], [], set(), {"adjudicator": f"{reason}_unverified_benign"}
            return grounded, [], set(proposal.excluded_pids), {"adjudicator": f"{reason}_grounded_only"}
        return (
            primary_only_clusters,
            proposal.extra_pids,
            proposal.excluded_pids,
            {"adjudicator": reason},
        )

    rem_b = state.remaining_budget()
    rem_s = state.remaining_seconds()
    if is_trivial_high_conf or rem_b < 0.015 or rem_s < 25.0:
        if force_vote:
            return [], [], set(), {"adjudicator": "dispute_skipped_budget"}
        if is_trivial_high_conf:
            return (
                primary_only_clusters,
                proposal.extra_pids,
                proposal.excluded_pids,
                {"adjudicator": "skipped_simple"},
            )
        return _fallback_on_unrun("skipped_budget")

    baseline_stats = get_or_build_baseline_stats(
        state,
        proposal.confirmed_clusters,
        proposal.extra_pids,
        max_entities=8,
    )
    challenge_parts: list[str] = []
    if state.challenge.ran:
        if state.challenge.summary:
            challenge_parts.append(state.challenge.summary)
        else:
            challenge_parts.append(
                f"verdict={state.challenge.verdict} conflict={state.challenge.conflict} model={state.challenge.model}"
            )
        if state.challenge.confirmed_cids and "confirmed_clusters=" not in state.challenge.summary:
            challenge_parts.append(f"confirmed_clusters={state.challenge.confirmed_cids}")
        if state.challenge_rejected_cids and "rejected_clusters=" not in state.challenge.summary:
            challenge_parts.append(f"rejected_clusters={state.challenge_rejected_cids}")
        if state.challenge.exclude_pids and "suggested_exclude_aliases=" not in state.challenge.summary:
            excl_al = [
                basket.pid_to_alias[p]
                for p in sorted(state.challenge.exclude_pids)
                if p in basket.pid_to_alias
            ][:16]
            if excl_al:
                challenge_parts.append(f"suggested_exclude_aliases={excl_al}")
        for obj in state.challenge.objections:
            challenge_parts.append(f"- {obj}")
    primary_only_cids = {c.cluster_id for c in primary_only_clusters}
    triage_note = (
        f"First-pass triage voted {state.triage.attack_votes}/{state.triage.total_valid} attack "
        f"({state.triage.benign_votes} benign); weigh enterprise baseline carefully before confirming attack."
        if state.triage.total_valid >= 2 and state.triage.benign_votes > state.triage.attack_votes
        else ""
    )
    msgs, has_weak_anchor_only, visible_pids = build_adjudicator_bundle_with_visibility(
        graph=graph,
        basket=basket,
        confirmed_clusters=proposal.confirmed_clusters,
        extra_pids=proposal.extra_pids,
        excluded_pids=proposal.excluded_pids,
        attack_summary=proposal.attack_summary,
        pid_to_clusters=toolbox.pid_to_clusters,
        det_anchor_cids=det_anchor_set,
        companion_cids=comp_set,
        proposal_cids=primary_only_cids,
        ledger_summary=state.ledger.render_compact_summary(),
        baseline_stats=baseline_stats,
        challenge_summary="\n".join(challenge_parts),
        triage_dissent=(state.triage.benign_votes >= 1),
        triage_note=triage_note,
        max_events=min(state.max_events, 180),
    )
    state.visible_adjudicator_pids = set(visible_pids)

    effective_strict = strict_attack_majority

    use_base_strong = state.tier <= 2 and rem_b >= 0.14
    if rem_s >= 45.0 and rem_b >= 0.06:
        primary_count = 3
    elif rem_s >= (32.0 if effective_strict else 38.0) and rem_b >= 0.04:
        primary_count = 2
    else:
        primary_count = 1
    base_prefs = (
        [["deepseek-v4.1-flash"], ["glm-5.3", "glm-5.3-flash"], ["hy4", "hy4-flash"]]
        if (state.tier == 1 and rem_b >= 0.22)
        else [["deepseek-v4.1-flash"], ["hy4", "hy4-flash"], ["glm-5.3-flash"]]
    )
    raw_panel = router.pick_diverse_panel(
        "adjudicator",
        count=primary_count,
        strong_tier=use_base_strong,
        slot_preferences=base_prefs,
    )
    fitted_panel, fitted_costs = router.fit_panel_to_budget(
        "adjudicator",
        raw_panel,
        [msgs] * len(raw_panel),
        budget_cny=min(state.remaining_budget(), router.client.budget.remaining_cny),
    )
    active_slots: list[tuple[str, float]] = []
    for mdl, est_c in zip(fitted_panel, fitted_costs, strict=False):
        if not mdl:
            continue
        resv = state.reserve_up_to(est_c)
        active_slots.append((mdl, resv))
    if not active_slots:
        if force_vote:
            return [], [], set(), {"adjudicator": "dispute_skipped_budget"}
        return _fallback_on_unrun("skipped_budget")

    stage_deadline = min(
        state.scenario_deadline if state.scenario_deadline is not None else float("inf"),
        time.monotonic() + 115.0,
    )
    primary_cids = {c.cluster_id for c in proposal.confirmed_clusters}
    valid_aliases = set(basket.alias_to_pid.keys())

    def _run_vote_call(
        mdl: str,
        *,
        slot_reserve: float,
        eff_override: str | None,
        log_role: str,
        call_deadline: float,
        exclude_families: set[str] | None = None,
        slot_strong: bool = False,
    ) -> tuple[bool, dict[str, Any], str]:
        try:
            res = router.call_structured(
                role="adjudicator",
                log_role=log_role,
                messages=msgs,
                model=mdl,
                effort_override=eff_override,
                max_tokens_override=None,
                scenario_budget_remaining_cny=state.remaining_budget() + slot_reserve,
                max_wait_seconds=75.0,
                deadline=call_deadline,
                scenario_name=graph.scenario_name,
                valid_clusters=primary_cids,
                valid_aliases=valid_aliases,
                allow_fallback=True,
                allow_repair=True,
                exclude_families=exclude_families,
                strong_tier=slot_strong,
            )
            state.record_llm_usage(
                res.cost_cny,
                calls=1 if res.response is not None else 0,
                released_reservation=slot_reserve,
            )
            used_fam = model_family(res.model or mdl) if res.ok else ""
            return res.ok, res.data, used_fam
        except Exception:
            state.release_scenario_budget(slot_reserve)
            raise

    def _primary_slot(idx: int) -> tuple[bool, dict[str, Any], str]:
        mdl, slot_reserve = active_slots[idx]
        my_fam = model_family(mdl)
        other_fams = {
            model_family(m)
            for i, (m, _) in enumerate(active_slots)
            if i != idx and m and model_family(m) != "other" and model_family(m) != my_fam
        }
        return _run_vote_call(
            mdl,
            slot_reserve=slot_reserve,
            eff_override=None,
            log_role="adjudicator",
            call_deadline=stage_deadline,
            exclude_families=other_fams or None,
            slot_strong=use_base_strong and not is_flash_model(mdl),
        )

    results: list[tuple[bool, dict[str, Any], str]] = run_parallel_slots(
        len(active_slots),
        _primary_slot,
        default_on_error=(False, {}, ""),
    )

    def _parse_vote_item(
        ok: bool,
        v_data: dict[str, Any],
    ) -> tuple[str, set[str], set[str], float] | None:
        if not ok or not isinstance(v_data, dict):
            return None
        v_verdict = normalize_verdict(v_data.get("verdict"))
        if v_verdict not in {"attack", "benign"}:
            return None
        try:
            v_conf = float(v_data.get("confidence", 0.85))
        except (TypeError, ValueError):
            v_conf = 0.85
        if v_verdict == "benign":
            return ("benign", set(), set(), v_conf)
        v_clusters, _ = basket.resolve_clusters(
            v_data.get("confirmed_clusters") or v_data.get("selected_clusters"),
            allowed_ids=primary_cids,
        )
        if not v_clusters and not proposal.extra_pids:
            return None
        kept_c = {c.cluster_id for c in v_clusters}
        excl_e = set(basket.resolve_aliases(v_data.get("exclude_event_aliases")))
        return ("attack", kept_c, excl_e, v_conf)

    parsed_primary: list[tuple[str, set[str], set[str], float]] = []
    valid_known_fams: list[str] = []
    for ok, vd, fam in results:
        item = _parse_vote_item(ok, vd)
        if item is not None:
            parsed_primary.append(item)
            if fam and fam != "other":
                valid_known_fams.append(fam)

    attack_cluster_sets = [p[1] for p in parsed_primary if p[0] == "attack" and p[1]]
    has_no_cluster_intersection = (
        len(attack_cluster_sets) >= 2 and not set.intersection(*attack_cluster_sets)
    )
    has_any_cluster_diff = (
        len(attack_cluster_sets) >= 2
        and any(cs != attack_cluster_sets[0] for cs in attack_cluster_sets[1:])
    )
    challenge_conflict_flag = state.challenge.conflict or state.challenge_verdict_conflict
    has_verdict_split = len(parsed_primary) >= 2 and len({p[0] for p in parsed_primary}) > 1
    is_1v1_split = len(parsed_primary) == 2 and has_verdict_split
    has_disagreement = (
        has_verdict_split
        or has_no_cluster_intersection
        or (challenge_conflict_flag and has_any_cluster_diff)
    )
    same_family_degraded = len(valid_known_fams) >= 2 and len(set(valid_known_fams)) < 2
    if primary_count >= 3:
        need_rescue = len(parsed_primary) < 2 or has_disagreement
    else:
        need_rescue = primary_count >= 2 and (
            len(parsed_primary) < 2 or same_family_degraded or has_disagreement
        )

    rescue_ran = False
    tb_min_rem_s = 30.0 if (len(parsed_primary) < 2 or is_1v1_split) else 55.0
    if need_rescue and state.remaining_seconds() >= tb_min_rem_s and state.remaining_budget() >= 0.025:
        used_valid_fams = set(valid_known_fams)
        tb_strong = state.tier == 1 and state.remaining_budget() >= 0.20
        tb_excl_fams = used_valid_fams if len(used_valid_fams) < 3 else None
        tb_panel = router.pick_diverse_panel(
            "adjudicator",
            count=1,
            strong_tier=tb_strong,
            slot_preferences=[["glm-5.3", "hy4", "deepseek-v4.1-flash"]],
            exclude_families=tb_excl_fams,
        )
        if not tb_panel:
            tb_panel = router.pick_diverse_panel(
                "adjudicator",
                count=1,
                strong_tier=tb_strong,
                slot_preferences=[["glm-5.3", "hy4", "deepseek-v4.1-flash"]],
            )
        if tb_panel:
            tb_fitted, tb_costs = router.fit_panel_to_budget(
                "adjudicator",
                tb_panel,
                [msgs],
                budget_cny=min(state.remaining_budget(), router.client.budget.remaining_cny),
            )
            tb_model = tb_fitted[0] if tb_fitted else None
            if tb_model:
                tb_reserve = state.reserve_up_to(tb_costs[0] if tb_costs else 0.0)
                tb_deadline = (
                    min(state.scenario_deadline, time.monotonic() + 70.0)
                    if state.scenario_deadline is not None
                    else time.monotonic() + 70.0
                )
                tb_ok, tb_data, _ = _run_vote_call(
                    tb_model,
                    slot_reserve=tb_reserve,
                    eff_override=None,
                    log_role="adjudicator_tiebreak",
                    call_deadline=tb_deadline,
                    exclude_families=tb_excl_fams,
                    slot_strong=tb_strong and not is_flash_model(tb_model),
                )
                rescue_ran = True
                tb_parsed = _parse_vote_item(tb_ok, tb_data)
                if tb_parsed is not None:
                    parsed_primary.append(tb_parsed)

    attack_votes = 0
    benign_votes = 0
    attack_confs: list[float] = []
    cluster_keep_votes: Counter[str] = Counter()
    exclude_event_votes: Counter[str] = Counter()

    for v_verdict, kept_c, excl_e, v_conf in parsed_primary:
        if v_verdict == "benign":
            benign_votes += 1
            continue
        attack_votes += 1
        attack_confs.append(v_conf)
        for cid in kept_c:
            cluster_keep_votes[cid] += 1
        for pid in excl_e:
            exclude_event_votes[pid] += 1

    v_valid = attack_votes + benign_votes
    if v_valid == 0:
        if force_vote:
            return [], [], set(), {"adjudicator": "dispute_failed_benign"}
        return _fallback_on_unrun("failed_keep_primary")

    max_attack_conf = max(attack_confs, default=0.0)
    if require_unanimous_attack:
        if v_valid >= 2:
            veto_benign = attack_votes < v_valid
        else:
            veto_benign = not (attack_votes == 1 and max_attack_conf >= 0.85)
    elif effective_strict:
        if v_valid >= 2:
            veto_benign = attack_votes < max(2, math.ceil(v_valid * 2 / 3))
        else:
            veto_benign = not (attack_votes == 1 and max_attack_conf >= 0.85)
    elif v_valid >= 2:
        if v_valid == 2 and attack_votes == 1 and benign_votes == 1 and has_weak_anchor_only:
            veto_benign = True
        else:
            veto_benign = benign_votes >= math.ceil(v_valid * 2 / 3)
    else:
        strong_primary = any(
            c.max_rule_score >= 0.90 and (c.has_novel_image or len(c.modalities) >= 2)
            for c in primary_only_clusters
        )
        veto_benign = benign_votes == 1 and not strong_primary

    if veto_benign:
        return (
            [],
            [],
            set(),
            {
                "adjudicator": "vote_benign",
                "adjudicator_votes": f"{attack_votes}/{v_valid}",
                "adjudicator_tiebreak": rescue_ran,
                "adjudicator_rescue": rescue_ran,
                "zero_anchor_blind": has_weak_anchor_only,
            },
        )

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
                c.max_rule_score >= 0.75
                or c.has_novel_image
                or c.cluster_id in linked_all_cids
                or _cluster_has_core_step_signal(graph, c)
            )
            keep_ok = votes >= 2 or (votes == 1 and has_anchor)
        else:
            keep_ok = votes >= math.ceil(attack_votes / 2)
        if keep_ok:
            kept_clusters.append(c)

    det_anchor_thresh = math.ceil(attack_votes / 2) if attack_votes >= 2 else 1
    for c in proposal.confirmed_clusters:
        if c.cluster_id not in comp_set:
            continue
        votes = cluster_keep_votes[c.cluster_id]
        is_det_anchor = c.cluster_id in det_anchor_set
        if votes >= comp_keep_thresh or (is_det_anchor and votes >= det_anchor_thresh):
            kept_clusters.append(c)

    if kept_clusters and not challenge_conflict_flag:
        kept_id_set = {c.cluster_id for c in kept_clusters}
        for c in proposal.confirmed_clusters:
            if c.cluster_id in kept_id_set:
                continue
            unanimously_rejected = v_valid >= 2 and cluster_keep_votes[c.cluster_id] == 0
            allow_newbin = (
                not unanimously_rejected
                and is_overlapping_same_host_newbin_stage(graph, c, kept_clusters)
            )
            allow_det = (
                c.cluster_id in det_anchor_set
                and not unanimously_rejected
                and is_corroborated_deterministic_stage(graph, c, kept_clusters)
            )
            if allow_newbin or allow_det:
                kept_clusters.append(c)
                kept_id_set.add(c.cluster_id)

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
        pid
        for pid, cnt in exclude_event_votes.items()
        if attack_votes > 0 and cnt >= excl_thresh
    }
    if state.challenge.ran and state.challenge.exclude_pids and attack_votes > 0:
        for pid in state.challenge.exclude_pids:
            if exclude_event_votes.get(pid, 0) >= 1:
                voted_excl_pids.add(pid)
    voted_excl_pids = _cascade_bystander_exclusions(graph, kept_clusters, voted_excl_pids)

    kept_cids = {c.cluster_id for c in kept_clusters}
    kept_cluster_pids = {pid for c in kept_clusters for pid in cluster_core_ids(c)}
    extra_keep_set = set(proposal.extra_pids)
    pruned_only_pids = {
        pid
        for c in proposal.confirmed_clusters
        if c.cluster_id not in kept_cids
        for pid in c.event_ids
        if pid not in kept_cluster_pids and pid not in extra_keep_set
    }
    merged_excl = set(proposal.excluded_pids) | pruned_only_pids | voted_excl_pids
    merged_extra = [pid for pid in proposal.extra_pids if pid not in merged_excl]
    if not kept_clusters and not merged_extra:
        return [], [], set(), {"adjudicator": "vote_zero_grounded", "adjudicator_votes": f"{attack_votes}/{v_valid}"}
    meta: dict[str, Any] = {
        "adjudicator": "vote_attack",
        "adjudicator_votes": f"{attack_votes}/{v_valid}",
        "adjudicator_tiebreak": rescue_ran,
        "adjudicator_rescue": rescue_ran,
        "zero_anchor_blind": has_weak_anchor_only,
    }
    return (
        kept_clusters,
        merged_extra,
        merged_excl,
        meta,
    )


def adjudicate_node(state: InvestigationState) -> InvestigationState:
    state.refresh_tier()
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
            companions = find_companion_clusters(graph, fallback_clusters)
            if companions:
                basket.register_visible_clusters([c.cluster_id for c in companions], is_initial=False)
                dispute_comp_cids.update(c.cluster_id for c in companions)
                fallback_clusters = fallback_clusters + companions

        dispute_parts = [
            f"Disputed case: initial signals flagged attack ({state.triage.attack_votes}/{state.triage.total_valid}) "
            f"with summary: {state.triage.summary or '-'}",
            f"Investigator benign assessment (tool_turns={prop.tool_turns}, conf={prop.confidence:.2f}): "
            f"{(prop.attack_summary or '-')[:600]}",
        ]
        ledger_sum = state.ledger.render_compact_summary()
        if ledger_sum:
            dispute_parts.append(f"Investigation ledger:\n{ledger_sum[:1000]}")
        dispute_prop = InvestigationProposal(
            verdict="attack",
            confirmed_clusters=fallback_clusters,
            attack_summary="\n".join(dispute_parts),
            confidence=state.triage.confidence if is_vote_attack else 0.75,
            tool_turns=prop.tool_turns,
        )
        final_clusters, final_extra, final_excluded, adj_meta = _run_adjudicator_vote(
            state,
            dispute_prop,
            force_vote=True,
            companion_cids=dispute_comp_cids,
            strict_attack_majority=True,
            require_unanimous_attack=(prop.tool_turns >= 1 and not has_high_rule_strong),
        )
        adj_meta = {**adj_meta, "benign_disputed": True}
        clean_summary = (
            state.triage.summary
            or "; ".join(c.card_summary[:180] for c in final_clusters[:3])
            or "Confirmed attack chain across adjudicated clusters."
        )
        resolved_prop = InvestigationProposal(
            verdict="attack",
            confirmed_clusters=final_clusters,
            extra_pids=final_extra,
            excluded_pids=final_excluded,
            attack_summary=clean_summary,
            confidence=dispute_prop.confidence,
            tool_turns=prop.tool_turns,
        )
        prop = resolved_prop
        state.proposal = resolved_prop
    else:
        audit_clusters, comp_cids, det_anchor_cids, adj_excl = collect_audit_clusters(
            state,
            prop.confirmed_clusters,
            prop.excluded_pids,
        )
        ver_prop = InvestigationProposal(
            verdict=prop.verdict,
            confirmed_clusters=audit_clusters,
            extra_pids=list(prop.extra_pids),
            excluded_pids=adj_excl,
            attack_summary=prop.attack_summary,
            confidence=prop.confidence,
            tool_turns=prop.tool_turns,
            from_triage_fallback=prop.from_triage_fallback,
            draft_tactics=list(prop.draft_tactics),
        )
        triage_majority_benign = (
            state.triage.total_valid >= 2 and state.triage.benign_votes > state.triage.attack_votes
        )
        triage_unanimous_benign = state.triage.total_valid >= 3 and state.triage.attack_votes == 0
        has_hard_det_anchor = any(
            c.max_rule_score >= 0.90 and c.cadence_tag != "PERIODIC_BG"
            for c in state.deterministic_clusters
        )
        final_clusters, final_extra, final_excluded, adj_meta = _run_adjudicator_vote(
            state,
            ver_prop,
            force_vote=(state.blindspot_escalated or triage_majority_benign),
            companion_cids=comp_cids,
            det_anchor_cids=det_anchor_cids,
            strict_attack_majority=(state.blindspot_escalated or triage_majority_benign),
            require_unanimous_attack=(triage_unanimous_benign and not has_hard_det_anchor),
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

    protected_pids = _collect_protected_lifecycle_ids(
        graph,
        final_clusters,
        excluded_pids=final_excluded,
    )
    effective_excluded = final_excluded - protected_pids

    visible_set = state.visible_adjudicator_pids
    confirmed_proc_keys: set[str] = set()
    confirmed_host_pids: set[tuple[str, str]] = set()
    if visible_set:
        visible_confirmed = visible_set - effective_excluded
        for c in final_clusters:
            for pkey in c.process_keys:
                node = graph.procs.get(pkey)
                if node is None:
                    continue
                if node.has_novel_image or any(cid in visible_confirmed for cid in node.create_ids):
                    confirmed_proc_keys.add(pkey)
                    npid = str(node.pid or "").strip()
                    if npid:
                        confirmed_host_pids.add((_resolved_host(graph, node.host), npid))
        for vpid in visible_confirmed:
            vev = graph.events.get(vpid)
            if vev is not None and vev.event_type in _PROC_CREATE_TYPES:
                v_npid = str(vev.pid or "").strip()
                if v_npid:
                    confirmed_host_pids.add((_resolved_host(graph, vev.host), v_npid))

    all_confirmed_ids: list[str] = []
    seen_all: set[str] = set()
    explicit_include = set(expanded_extra)
    overflow_filtered: set[str] = set()
    for c in final_clusters:
        src_ids = cluster_core_ids(c)
        c_logins = set(c.login_ids)
        for pid in src_ids:
            if pid in effective_excluded or pid in seen_all:
                continue
            if visible_set and pid not in visible_set and pid not in explicit_include:
                ev = graph.events.get(pid)
                pkey = toolbox.pid_to_proc_key.get(pid, "")
                ev_npid = str(ev.pid or "").strip() if ev is not None else ""
                is_skeleton_overflow = (
                    pid in graph.rule_hits_by_id
                    or pid in graph.novel_image_ids
                    or pid in c_logins
                    or (pkey and pkey in confirmed_proc_keys)
                    or (ev is not None and bool(ev_npid) and (_resolved_host(graph, ev.host), ev_npid) in confirmed_host_pids)
                    or (
                        ev is not None
                        and (
                            ev.event_type in _OVERFLOW_AUTH_TYPES
                            or (ev.source_type == "syslog" and ev.action.lower() == "sshd")
                            or is_security_sensitive_registry(ev.target_path)
                            or ip_class(ev.dst_ip) == "ext"
                            or ip_class(ev.src_ip) == "ext"
                        )
                    )
                )
                if not is_skeleton_overflow:
                    overflow_filtered.add(pid)
                    continue
            seen_all.add(pid)
            all_confirmed_ids.append(pid)
        for pid in c.ambient_ids:
            if pid in explicit_include and pid not in effective_excluded and pid not in seen_all:
                seen_all.add(pid)
                all_confirmed_ids.append(pid)
    if overflow_filtered:
        effective_excluded = effective_excluded | overflow_filtered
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
            c for c in final_clusters if any(pid in kept_set for pid in cluster_core_ids(c))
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
