from __future__ import annotations

import time
from typing import Any

from submission_agent.context.assembler import build_ta_specialist_messages
from submission_agent.llm.router import (
    FAMILY_DEEPSEEK,
    FAMILY_GLM,
    FAMILY_HY4,
    is_flash_model,
    model_family,
)
from submission_agent.orchestration.cluster_selection import run_parallel_slots
from submission_agent.orchestration.state import InvestigationState
from submission_agent.orchestration.ta_calibrator import (
    aggregate_voted_tactics,
    build_deterministic_tactics,
    calibrate_llm_tactics,
    needs_ta_tiebreak,
)
from submission_agent.utils.logging_utils import get_logger

logger = get_logger("aptagent.orchestration.ta_attribute")


def ta_attribute_node(state: InvestigationState) -> InvestigationState:
    state.refresh_tier()
    graph = state.graph
    basket = state.basket
    toolbox = state.toolbox
    router = state.router
    if graph is None or basket is None or toolbox is None or not state.final_confirmed_ids:
        return state

    out_cfg = state.ctx.config.output
    min_hp = float(out_cfg.get("min_high_prior_ta_confidence", 0.60))
    min_gen = float(out_cfg.get("min_general_ta_confidence", 0.72))
    min_unanch = float(out_cfg.get("min_unanchored_ta_confidence", 0.80))

    attack_summary = state.proposal.attack_summary if state.proposal is not None else ""
    draft_tactics = list(state.proposal.draft_tactics) if state.proposal is not None else []
    confirmed_ids = state.final_confirmed_ids

    rem_s = state.remaining_seconds()
    rem_b = state.remaining_budget()
    slot_prefs: list[list[str]] = []
    fast_eff_override: str | None = None
    if router is None or not state.can_use_llm:
        primary_count = 0
        use_strong = False
    elif state.tier == 1 and rem_b >= 0.22 and rem_s >= 55.0:
        primary_count = 5
        use_strong = True
        slot_prefs = [
            ["deepseek-v4.1-flash"],
            ["glm-5.3", "glm-5.3-flash"],
            ["hy4", "hy4-flash"],
            ["deepseek-v4.1-flash"],
            (
                ["hy4", "hy4-flash", "glm-5.3-flash"]
                if (rem_b >= 0.42 and len(confirmed_ids) <= 80)
                else ["hy4-flash", "hy4", "glm-5.3-flash"]
            ),
        ]
    elif rem_s >= 40.0 and rem_b >= 0.06:
        primary_count = 3
        use_strong = state.tier <= 2 and rem_b >= 0.12
        slot_prefs = [
            ["deepseek-v4.1-flash"],
            ["glm-5.3", "hy4", "glm-5.3-flash"],
            ["hy4", "hy4-flash", "glm-5.3-flash"],
        ]
    elif rem_s >= 18.0 and rem_b >= 0.025:
        primary_count = 2
        use_strong = False
        slot_prefs = [["deepseek-v4.1-flash"], ["hy4-flash", "hy4", "glm-5.3-flash"]]
        if rem_s < 32.0:
            fast_eff_override = "none"
    elif rem_s >= 10.0 and rem_b >= 0.010:
        primary_count = 1
        use_strong = False
        slot_prefs = [["deepseek-v4.1-flash", "hy4-flash", "glm-5.3-flash"]]
        fast_eff_override = "none"
    else:
        primary_count = 0
        use_strong = False

    sample_outputs: list[Any] = []
    sample_families: list[str] = []
    tiebreak_ran = False
    planned_slots = primary_count

    if primary_count >= 1 and router is not None:
        objective_context = state.ledger.render_objective_summary()
        ta_msgs_no_draft = build_ta_specialist_messages(
            graph=graph,
            basket=basket,
            confirmed_ids=confirmed_ids,
            attack_summary=attack_summary,
            pid_to_clusters=toolbox.pid_to_clusters,
            ledger_summary=objective_context,
            max_events=150,
            draft_tactics=draft_tactics,
            include_draft=False,
        )
        ta_msgs_with_draft = (
            build_ta_specialist_messages(
                graph=graph,
                basket=basket,
                confirmed_ids=confirmed_ids,
                attack_summary=attack_summary,
                pid_to_clusters=toolbox.pid_to_clusters,
                ledger_summary=objective_context,
                max_events=150,
                draft_tactics=draft_tactics,
                include_draft=True,
            )
            if draft_tactics
            else ta_msgs_no_draft
        )
        slot_messages = [
            ta_msgs_with_draft if (idx % 2 == 1 and bool(draft_tactics)) else ta_msgs_no_draft
            for idx in range(primary_count)
        ]

        raw_panel = router.pick_diverse_panel(
            "ta_specialist",
            count=primary_count,
            strong_tier=use_strong,
            slot_preferences=slot_prefs or None,
        )
        eff_overrides = [fast_eff_override] * len(raw_panel) if fast_eff_override else None
        fitted_panel, fitted_costs = router.fit_panel_to_budget(
            "ta_specialist",
            raw_panel,
            slot_messages[: len(raw_panel)],
            budget_cny=min(state.remaining_budget(), router.client.budget.remaining_cny),
            effort_overrides=eff_overrides,
        )
        active_slots: list[tuple[str, float, list[dict[str, str]]]] = []
        for idx, (mdl, est_c) in enumerate(zip(fitted_panel, fitted_costs, strict=False)):
            if not mdl:
                continue
            resv = state.reserve_up_to(est_c)
            active_slots.append((mdl, resv, slot_messages[idx]))
        planned_slots = len(active_slots)

        valid_aliases = set(basket.alias_to_pid.keys())
        stage_deadline = min(
            state.scenario_deadline if state.scenario_deadline is not None else float("inf"),
            time.monotonic() + 120.0,
        )

        def _run_ta_call(
            mdl: str,
            *,
            slot_msgs: list[dict[str, str]],
            slot_reserve: float,
            eff_override: str | None,
            log_role: str,
            call_deadline: float,
            exclude_families: set[str] | None = None,
            slot_strong: bool = False,
        ) -> tuple[Any, str]:
            try:
                res = router.call_structured(
                    role="ta_specialist",
                    log_role=log_role,
                    messages=slot_msgs,
                    model=mdl,
                    effort_override=eff_override,
                    max_tokens_override=None,
                    scenario_budget_remaining_cny=state.remaining_budget() + slot_reserve,
                    max_wait_seconds=85.0,
                    deadline=call_deadline,
                    scenario_name=graph.scenario_name,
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
                if res.ok and isinstance(res.data, dict) and res.data.get("tactics") is not None:
                    used_fam = model_family(res.model or mdl)
                    return res.data.get("tactics"), used_fam
                return None, ""
            except Exception:
                state.release_scenario_budget(slot_reserve)
                raise

        def _primary_slot(idx: int) -> tuple[Any, str]:
            mdl, slot_reserve, slot_msgs = active_slots[idx]
            my_fam = model_family(mdl)
            other_fams = (
                {
                    model_family(m)
                    for i, (m, _, _) in enumerate(active_slots)
                    if i != idx and m and model_family(m) != "other" and model_family(m) != my_fam
                }
                if len(active_slots) <= 3
                else set()
            )
            return _run_ta_call(
                mdl,
                slot_msgs=slot_msgs,
                slot_reserve=slot_reserve,
                eff_override=fast_eff_override,
                log_role="ta_specialist",
                call_deadline=stage_deadline,
                exclude_families=other_fams or None,
                slot_strong=use_strong and bool(mdl) and not is_flash_model(mdl),
            )

        raw_outs = run_parallel_slots(len(active_slots), _primary_slot, default_on_error=(None, ""))
        for val, fam in raw_outs:
            if val is not None:
                sample_outputs.append(val)
                sample_families.append(fam)

        distinct_valid_fams = len({f for f in sample_families if f and f != "other"})
        if primary_count >= 3:
            need_tiebreak = len(sample_outputs) < 2 or distinct_valid_fams < 2
        else:
            need_tiebreak = primary_count >= 2 and needs_ta_tiebreak(
                sample_outputs,
                sample_families=sample_families,
                alias_to_pid=basket.alias_to_pid,
                confirmed_ids=confirmed_ids,
                events_by_id=graph.events,
                rule_hits_by_id=graph.rule_hits_by_id,
                min_high_prior_conf=min_hp,
                min_general_conf=min_gen,
                min_unanchored_conf=min_unanch,
            )

        if need_tiebreak and state.remaining_seconds() >= 25.0 and state.remaining_budget() >= 0.02:
            used_ta_fams = {f for f in sample_families if f and f != "other"}
            base_tb_seq = [FAMILY_HY4, FAMILY_GLM, FAMILY_DEEPSEEK]
            tb_fam_seq = [f for f in base_tb_seq if f not in used_ta_fams] + [
                f for f in base_tb_seq if f in used_ta_fams
            ]
            tb_excl_fams = used_ta_fams if len(used_ta_fams) < 3 else None
            tb_panel = router.pick_diverse_panel(
                "ta_specialist",
                count=1,
                strong_tier=use_strong,
                family_sequence=tb_fam_seq,
                exclude_families=tb_excl_fams,
            )
            if not tb_panel and len(sample_outputs) < 2:
                tb_panel = router.pick_diverse_panel(
                    "ta_specialist",
                    count=1,
                    strong_tier=use_strong,
                    family_sequence=tb_fam_seq,
                )
            if tb_panel:
                tb_fitted, tb_costs = router.fit_panel_to_budget(
                    "ta_specialist",
                    tb_panel,
                    [ta_msgs_no_draft],
                    budget_cny=min(state.remaining_budget(), router.client.budget.remaining_cny),
                )
                tb_model = tb_fitted[0] if tb_fitted else None
                if tb_model:
                    tb_reserve = state.reserve_up_to(tb_costs[0] if tb_costs else 0.0)
                    tb_deadline = (
                        min(state.scenario_deadline, time.monotonic() + 65.0)
                        if state.scenario_deadline is not None
                        else time.monotonic() + 65.0
                    )
                    tb_val, tb_fam = _run_ta_call(
                        tb_model,
                        slot_msgs=ta_msgs_no_draft,
                        slot_reserve=tb_reserve,
                        eff_override=None,
                        log_role="ta_tiebreak",
                        call_deadline=tb_deadline,
                        exclude_families=tb_excl_fams,
                        slot_strong=use_strong and not is_flash_model(tb_model),
                    )
                    tiebreak_ran = True
                    if tb_val is not None:
                        sample_outputs.append(tb_val)
                        sample_families.append(tb_fam)

    pid_to_cluster = {
        pid: cids[0]
        for pid, cids in toolbox.pid_to_clusters.items()
        if cids
    }
    if sample_outputs:
        ta_map = aggregate_voted_tactics(
            sample_outputs,
            alias_to_pid=basket.alias_to_pid,
            confirmed_ids=confirmed_ids,
            events_by_id=graph.events,
            rule_hits_by_id=graph.rule_hits_by_id,
            ta_evidence_limit=state.ta_limit,
            min_high_prior_conf=min_hp,
            min_general_conf=min_gen,
            min_unanchored_conf=min_unanch,
            pid_to_cluster=pid_to_cluster,
            sample_families=sample_families,
        )
        ta_source = f"panel_{len(sample_outputs)}of{planned_slots + (1 if tiebreak_ran else 0)}"
    elif draft_tactics:
        ta_map = calibrate_llm_tactics(
            draft_tactics,
            alias_to_pid=basket.alias_to_pid,
            confirmed_ids=confirmed_ids,
            events_by_id=graph.events,
            rule_hits_by_id=graph.rule_hits_by_id,
            ta_evidence_limit=state.ta_limit,
            min_high_prior_conf=min_hp,
            min_general_conf=min_gen,
            min_unanchored_conf=min_unanch,
            pid_to_cluster=pid_to_cluster,
        )
        if ta_map:
            ta_source = "draft_fallback"
        else:
            ta_map = build_deterministic_tactics(
                confirmed_ids,
                events_by_id=graph.events,
                rule_hits_by_id=graph.rule_hits_by_id,
                ta_evidence_limit=state.ta_limit,
                pid_to_cluster=pid_to_cluster,
            )
            ta_source = "deterministic_fallback"
    else:
        ta_map = build_deterministic_tactics(
            confirmed_ids,
            events_by_id=graph.events,
            rule_hits_by_id=graph.rule_hits_by_id,
            ta_evidence_limit=state.ta_limit,
            pid_to_cluster=pid_to_cluster,
        )
        ta_source = "deterministic_fallback"

    final_set = set(confirmed_ids)
    ta_map = {ta: [pid for pid in pids if pid in final_set] for ta, pids in ta_map.items()}
    ta_map = {ta: pids for ta, pids in ta_map.items() if pids}

    state.ta_map = ta_map
    state.ta_meta = {"ta_source": ta_source, "ta_tiebreak": tiebreak_ran}
    logger.info("[%s] TAAttribute source=%s tactics=%s", graph.scenario_name, ta_source, sorted(ta_map))
    return state
