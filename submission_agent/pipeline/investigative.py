from __future__ import annotations

import time
from collections import defaultdict
from typing import Any

from submission_agent.correlator import ProvenanceCorrelator
from submission_agent.detectors import DetectionContext, DetectorRegistry
from submission_agent.harness import (
    AgentHarness,
    ForensicToolRegistry,
    LLMCallRequest,
    ToolResultPruner,
    TraceRecorder,
)
from submission_agent.llm import (
    build_investigator_initial_messages,
    build_strong_verifier_messages,
    build_ta_mapper_messages,
)
from submission_agent.parsers import iter_normalized_events
from submission_agent.pipeline.base import AnalyzerRegistry, BaseAnalyzer, ScenarioRunContext
from submission_agent.schema import AttackChain, CandidateHit, NormalizedEvent, ScenarioPrediction
from submission_agent.store import ForensicStore, compute_source_fingerprint
from submission_agent.utils.logging_utils import get_logger
from submission_agent.validation import TACTIC_RE

logger = get_logger("aptagent.pipeline.investigative")


@AnalyzerRegistry.register("investigative")
class InvestigativeAgentAnalyzer(BaseAnalyzer):
    def analyze(self, ctx: ScenarioRunContext) -> ScenarioPrediction:
        t0 = time.monotonic()
        det_cfg = ctx.config.detectors
        corr_cfg = ctx.config.correlator
        harness_cfg = ctx.config.harness
        out_cfg = ctx.config.output

        trace_path = (
            ctx.trace_dir / ctx.scenario_name / "trace.jsonl"
            if ctx.trace_dir is not None
            else None
        )
        cache_path = (
            ctx.cache_dir / f"{ctx.scenario_name}.sqlite"
            if ctx.cache_dir is not None
            else None
        )

        enabled_names = list(det_cfg.get("enabled", ["rules", "anomaly"]))
        detectors = [DetectorRegistry.create(name, det_cfg) for name in enabled_names]
        for det in detectors:
            det.reset()

        det_ctx = DetectionContext(scenario_name=ctx.scenario_name, config=det_cfg)
        raw_hits: list[CandidateHit] = []

        def _on_event(event: NormalizedEvent) -> None:
            det_ctx.total_events += 1
            for det in detectors:
                hits = det.process_event(event, det_ctx)
                if hits:
                    raw_hits.extend(hits)

        with TraceRecorder(trace_path, scenario_name=ctx.scenario_name) as trace:
            trace.record("scenario/start", {"profile": ctx.config.profile_name})

            if ctx.prebuilt_store_path is not None:
                store = ForensicStore(
                    ctx.prebuilt_store_path,
                    temporary=ctx.prebuilt_store_temporary,
                )
                from_cache = ctx.prebuilt_store_from_cache
                try:
                    for event in store.iter_all_events():
                        _on_event(event)
                except Exception:
                    store.close()
                    raise
            else:
                source_fp = compute_source_fingerprint(ctx.index_path)
                store, from_cache = ForensicStore.open_or_build(
                    scenario_name=ctx.scenario_name,
                    events_factory=lambda: iter_normalized_events(ctx.index_path, ctx.data_dir),
                    cache_path=cache_path,
                    source_fingerprint=source_fp,
                    on_event=_on_event,
                )
            try:
                for det in detectors:
                    delayed = det.finalize(det_ctx)
                    if delayed:
                        raw_hits.extend(delayed)
                    store_hits = det.evaluate_store(store, det_ctx)
                    if store_hits:
                        raw_hits.extend(store_hits)

                min_hit_score = float(det_cfg.get("min_hit_score", 0.65))
                max_candidates = int(det_cfg.get("max_candidates_per_scenario", 400))
                filtered_hits = [h for h in raw_hits if h.score >= min_hit_score]
                filtered_hits.sort(key=lambda h: (-h.score, h.physical_id))
                if len(filtered_hits) > max_candidates:
                    filtered_hits = filtered_hits[:max_candidates]

                chains = ProvenanceCorrelator().correlate(filtered_hits, store, corr_cfg)
                t_p0 = time.monotonic() - t0
                logger.info(
                    "[%s] store_cached=%s scanned=%d hits=%d chains=%d p0_s=%.2f",
                    ctx.scenario_name,
                    from_cache,
                    det_ctx.total_events,
                    len(filtered_hits),
                    len(chains),
                    t_p0,
                )
                trace.record(
                    "p0/complete",
                    {
                        "store_cached": from_cache,
                        "total_events": det_ctx.total_events,
                        "hits": len(filtered_hits),
                        "chains": len(chains),
                        "top_chains": [
                            {
                                "chain_id": c.chain_id,
                                "host": c.host,
                                "score": c.score,
                                "seeds": len(c.seed_ids),
                                "members": len(c.member_ids),
                                "tactics": sorted(c.tactic_candidates),
                            }
                            for c in chains[:5]
                        ],
                    },
                )

                pruner = ToolResultPruner(
                    max_rows=int(harness_cfg.get("pruner_max_rows", 26)),
                    max_line_chars=int(harness_cfg.get("pruner_max_line_chars", 280)),
                    max_total_chars=int(harness_cfg.get("pruner_max_total_chars", 4800)),
                )
                tools = ForensicToolRegistry(store, pruner=pruner)
                harness = AgentHarness(
                    llm_client=ctx.llm_client if ctx.config.enable_llm else None,
                    tools=tools,
                    budget=ctx.budget,
                    trace=trace,
                    scenario_budget_cny=ctx.scenario_budget_cny,
                    scenario_time_limit_seconds=ctx.scenario_time_limit_seconds,
                )

                prediction: ScenarioPrediction | None = None
                llm_steps = 0
                verifier_used = False
                ta_mapper_used = False

                if ctx.config.enable_llm and ctx.llm_client is not None and ctx.scenario_budget_cny > 0:
                    hit_reasons_by_id: dict[str, list[str]] = defaultdict(list)
                    for hit in filtered_hits:
                        if hit.reason and hit.reason not in hit_reasons_by_id[hit.physical_id]:
                            hit_reasons_by_id[hit.physical_id].append(hit.reason)
                    prediction, llm_steps, verifier_used, ta_mapper_used = self._run_tiered_agent(
                        ctx=ctx,
                        store=store,
                        chains=chains,
                        harness=harness,
                        harness_cfg=harness_cfg,
                        out_cfg=out_cfg,
                        hit_reasons_by_id=hit_reasons_by_id,
                    )

                if prediction is None:
                    prediction = self._emit_deterministic(chains, out_cfg)

                prediction.metadata.update(
                    {
                        "analyzer": self.name,
                        "store_cached": from_cache,
                        "total_events": det_ctx.total_events,
                        "candidate_hits": len(filtered_hits),
                        "chains": len(chains),
                        "llm_steps": llm_steps,
                        "verifier_used": verifier_used,
                        "ta_mapper_used": ta_mapper_used,
                        "scenario_spent_cny": round(harness.scenario_spent_cny, 6),
                        "elapsed_seconds": round(time.monotonic() - t0, 2),
                    }
                )
                trace.record(
                    "scenario/end",
                    {
                        "submitted_ids": len(prediction.physical_id_set),
                        "submitted_tas": sorted(prediction.ta_physical_ids),
                        "metadata": prediction.metadata,
                    },
                )
                return prediction
            finally:
                store.close()

    def _run_tiered_agent(
        self,
        *,
        ctx: ScenarioRunContext,
        store: ForensicStore,
        chains: list[AttackChain],
        harness: AgentHarness,
        harness_cfg: dict[str, Any],
        out_cfg: dict[str, Any],
        hit_reasons_by_id: dict[str, list[str]] | None = None,
    ) -> tuple[ScenarioPrediction | None, int, bool, bool]:
        max_steps = max(1, int(harness_cfg.get("max_investigation_steps", 4)))
        if not chains:
            max_steps = min(max_steps, 2)
        max_calls_per_step = max(1, int(harness_cfg.get("max_tool_calls_per_step", 3)))
        enable_verifier = bool(harness_cfg.get("enable_strong_verifier", True))
        enable_ta_mapper = bool(harness_cfg.get("enable_ta_mapper", True))

        inv_role = ctx.config.resolve_llm_role("investigator")
        ver_role = ctx.config.resolve_llm_role("verifier")
        ta_role = ctx.config.resolve_llm_role("ta_mapper")

        selected_chains = _select_diverse_chains(chains, limit=6)
        seed_chain_ids: list[str] = []
        dossier_ids: list[str] = []
        seen_dossier: set[str] = set()
        for chain in selected_chains:
            for pid in chain.member_ids:
                if pid not in seen_dossier:
                    seen_dossier.add(pid)
                    seed_chain_ids.append(pid)
                    dossier_ids.append(pid)

        seed_events = store.get_events_by_ids(dossier_ids)
        overview_pruned = harness.call_tool("get_scenario_overview", {}, step=0)

        messages = build_investigator_initial_messages(
            scenario_name=ctx.scenario_name,
            overview_text=overview_pruned.text,
            chains=selected_chains,
            events_by_id=seed_events,
            tools_doc=harness.tools.describe_for_prompt(),
            max_steps=max_steps,
            max_events=inv_role.max_events_in_prompt,
        )

        inv_budget_cap = (
            ctx.scenario_budget_cny * 0.50
            if (enable_verifier or enable_ta_mapper)
            else ctx.scenario_budget_cny
        )

        draft_ids: list[str] | None = None
        draft_tactics: dict[str, list[str]] | None = None
        storyline_summary = ""
        steps_run = 0
        conclude_requested = False

        for step in range(1, max_steps + 1):
            remaining_inv_budget = max(0.0, inv_budget_cap - harness.scenario_spent_cny)
            if step == max_steps or conclude_requested:
                call_budget = min(
                    harness.scenario_budget_remaining_cny,
                    max(remaining_inv_budget, harness.scenario_budget_remaining_cny * 0.65),
                )
            else:
                call_budget = remaining_inv_budget
            if call_budget <= 0.0:
                break

            resp = harness.call_llm(
                LLMCallRequest(
                    role=inv_role.role,
                    messages=messages,
                    preferred_models=inv_role.models,
                    available_models=ctx.runtime_env.openai_models,
                    reasoning_effort=inv_role.reasoning_effort,
                    model_reasoning_effort=inv_role.model_reasoning_effort,
                    max_tokens=inv_role.max_tokens,
                    temperature=inv_role.temperature,
                    scenario_budget_remaining_cny=call_budget,
                    step=step,
                )
            )
            if resp is None or not isinstance(resp.raw_json, dict):
                break
            steps_run = step

            payload = resp.raw_json
            action = str(payload.get("action", "")).strip().lower()

            if action == "conclude" or (
                action != "tool_call" and "confirmed_physical_ids" in payload
            ):
                draft_ids, draft_tactics = _parse_prediction_fields(
                    payload,
                    allowed_ids=seen_dossier,
                    out_cfg=out_cfg,
                )
                storyline_summary = str(
                    payload.get("storyline_summary") or payload.get("brief_reasoning") or ""
                )
                break

            if action == "tool_call" and step < max_steps:
                calls = payload.get("calls")
                if not isinstance(calls, list) or not calls:
                    break
                messages.append({"role": "assistant", "content": resp.content})
                tool_outputs: list[str] = []
                for call in calls[:max_calls_per_step]:
                    if not isinstance(call, dict):
                        continue
                    tname = str(call.get("name", "")).strip()
                    targs = call.get("args") if isinstance(call.get("args"), dict) else {}
                    tres = harness.call_tool(tname, targs, step=step)
                    for obs_id in tres.observed_ids:
                        if obs_id not in seen_dossier:
                            seen_dossier.add(obs_id)
                            dossier_ids.append(obs_id)
                    tool_outputs.append(f"### Tool Result: {tname}({targs})\n{tres.text}")

                rem_after = inv_budget_cap - harness.scenario_spent_cny
                if step == max_steps - 1 or rem_after < 0.030:
                    conclude_requested = True
                    tool_outputs.append(
                        "\nFINAL STEP NEXT: Respond with action='conclude' and your confirmed_physical_ids + ta_physical_ids JSON."
                    )
                messages.append({"role": "user", "content": "\n\n".join(tool_outputs)})
            else:
                break

        if draft_ids is None or draft_tactics is None:
            det_pred = self._emit_deterministic(chains, out_cfg)
            draft_ids = det_pred.physical_id_set
            draft_tactics = det_pred.ta_physical_ids
            if steps_run == 0 and not draft_ids:
                return None, 0, False, False

        verifier_used = False
        ta_mapper_used = False
        final_ids = list(draft_ids)
        final_tactics = dict(draft_tactics)
        next_step = steps_run + 1
        ta_reserve = min(0.022, ctx.scenario_budget_cny * 0.18) if enable_ta_mapper else 0.0

        if enable_verifier and seen_dossier and harness.scenario_budget_remaining_cny > 0.0:
            top_chain_score = chains[0].score if chains else 0.0
            rel_floor = max(0.85, top_chain_score - 0.12) if top_chain_score >= 0.85 else 0.78
            draft_set = set(draft_ids)
            draft_evts_map = store.get_events_by_ids(draft_ids) if draft_ids else {}
            draft_hosts = {e.host for e in draft_evts_map.values() if e.host and not e.source_type.startswith("zeek_")}
            relevant_chain_ids: list[str] = []
            for chain in selected_chains:
                chain_hosts_set = set(chain.hosts or ([chain.host] if chain.host else []))
                same_compromised_host = bool(draft_hosts.intersection(chain_hosts_set)) and chain.score >= 0.78
                if (
                    chain.score >= rel_floor
                    or len(chain.hosts) > 1
                    or same_compromised_host
                    or draft_set.intersection(chain.member_ids)
                ):
                    relevant_chain_ids.extend(chain.member_ids)

            anchor_ids = list(dict.fromkeys(list(draft_ids) + relevant_chain_ids))
            if not anchor_ids:
                anchor_ids = list(seed_chain_ids)

            max_verifier_blocks = min(ver_role.max_events_in_prompt, 50)
            max_raw_verifier = max(max_verifier_blocks * 3, 150)
            hit_reasons = hit_reasons_by_id or {}
            if len(anchor_ids) < max_raw_verifier:
                anchor_map = store.get_events_by_ids(anchor_ids)
                anchor_hosts = {e.host for e in anchor_map.values() if e.host}
                anchor_pids = {(e.host, e.pid) for e in anchor_map.values() if e.host and e.pid}
                anchor_uids = {e.uid for e in anchor_map.values() if e.uid}
                extra_candidates = [pid for pid in dossier_ids if pid not in anchor_map]
                if extra_candidates:
                    extra_map = store.get_events_by_ids(extra_candidates[:160])
                    for pid in extra_candidates:
                        evt = extra_map.get(pid)
                        if evt is None:
                            continue
                        if (
                            (evt.host, evt.pid) in anchor_pids
                            or (evt.uid and evt.uid in anchor_uids)
                            or (evt.source_type.startswith("zeek_") and evt.physical_id in hit_reasons)
                            or (evt.host in anchor_hosts and evt.physical_id in hit_reasons)
                        ):
                            anchor_ids.append(pid)
                            if len(anchor_ids) >= max_raw_verifier:
                                break

            prioritized_ids = list(dict.fromkeys(anchor_ids))[:max_raw_verifier]
            dossier_map = store.get_events_by_ids(prioritized_ids)
            dossier_events = [dossier_map[pid] for pid in prioritized_ids if pid in dossier_map]
            if dossier_events:
                baseline_by_id = store.compute_events_baseline(dossier_events)
                v_messages, block_id_map = build_strong_verifier_messages(
                    scenario_name=ctx.scenario_name,
                    dossier_events=dossier_events,
                    draft_ids=draft_ids,
                    draft_tactics=draft_tactics,
                    storyline_summary=storyline_summary,
                    max_events=max_verifier_blocks,
                    max_blocks=max_verifier_blocks,
                    hit_reasons_by_id=hit_reasons_by_id,
                    baseline_by_id=baseline_by_id,
                )
                ver_budget = max(
                    harness.scenario_budget_remaining_cny - ta_reserve,
                    0.0,
                )
                if ver_budget < 0.014:
                    ver_budget = harness.scenario_budget_remaining_cny * 0.75
                v_resp = harness.call_llm(
                    LLMCallRequest(
                        role=ver_role.role,
                        messages=v_messages,
                        preferred_models=ver_role.models,
                        available_models=ctx.runtime_env.openai_models,
                        reasoning_effort=ver_role.reasoning_effort,
                        model_reasoning_effort=ver_role.model_reasoning_effort,
                        max_tokens=ver_role.max_tokens,
                        temperature=ver_role.temperature,
                        scenario_budget_remaining_cny=ver_budget,
                        step=next_step,
                    )
                )
                next_step += 1

                parsed_ids: list[str] | None = None
                parsed_tas: dict[str, list[str]] | None = None
                parsed_summary = ""
                if v_resp is not None and isinstance(v_resp.raw_json, dict):
                    parsed_ids, parsed_tas, parsed_summary = _parse_verifier_payload(
                        v_resp.raw_json,
                        block_id_map=block_id_map,
                        allowed_ids=set(dossier_map.keys()),
                        out_cfg=out_cfg,
                    )

                if (
                    parsed_ids is None
                    and v_resp is not None
                    and v_resp.reasoning_effort != "low"
                    and harness.scenario_budget_remaining_cny > 0.0
                    and harness.scenario_time_remaining_seconds >= 12.0
                ):
                    retry_budget = max(
                        harness.scenario_budget_remaining_cny - ta_reserve,
                        harness.scenario_budget_remaining_cny * 0.75,
                    )
                    v_retry = harness.call_llm(
                        LLMCallRequest(
                            role=ver_role.role,
                            messages=v_messages,
                            preferred_models=ver_role.models,
                            available_models=ctx.runtime_env.openai_models,
                            reasoning_effort="low",
                            model_reasoning_effort={},
                            max_tokens=min(ver_role.max_tokens, 6144),
                            temperature=ver_role.temperature,
                            scenario_budget_remaining_cny=retry_budget,
                            step=next_step,
                        )
                    )
                    next_step += 1
                    if v_retry is not None and isinstance(v_retry.raw_json, dict):
                        parsed_ids, parsed_tas, parsed_summary = _parse_verifier_payload(
                            v_retry.raw_json,
                            block_id_map=block_id_map,
                            allowed_ids=set(dossier_map.keys()),
                            out_cfg=out_cfg,
                        )

                if parsed_ids is not None:
                    final_ids = parsed_ids
                    if parsed_tas is not None:
                        final_tactics = parsed_tas
                    if parsed_summary:
                        storyline_summary = parsed_summary
                    verifier_used = True

        if final_ids and (steps_run > 0 or verifier_used):
            max_ids = int(out_cfg.get("max_physical_ids", 80))
            final_ids = _complete_exact_mirrors(store, final_ids, max_ids=max_ids)

        final_id_set = set(final_ids)
        final_tactics = _filter_tactics_to_allowed(final_tactics, final_id_set, out_cfg=out_cfg)

        if (
            enable_ta_mapper
            and final_ids
            and (steps_run > 0 or verifier_used)
            and harness.scenario_budget_remaining_cny > 0.0
        ):
            confirmed_map = store.get_events_by_ids(final_ids)
            confirmed_events = [confirmed_map[pid] for pid in final_ids if pid in confirmed_map]
            if confirmed_events:
                ta_messages, event_alias_map = build_ta_mapper_messages(
                    scenario_name=ctx.scenario_name,
                    confirmed_events=confirmed_events,
                    storyline_summary=storyline_summary,
                    max_events=ta_role.max_events_in_prompt,
                    hit_reasons_by_id=hit_reasons_by_id,
                )
                ta_resp = harness.call_llm(
                    LLMCallRequest(
                        role=ta_role.role,
                        messages=ta_messages,
                        preferred_models=ta_role.models,
                        available_models=ctx.runtime_env.openai_models,
                        reasoning_effort=ta_role.reasoning_effort,
                        model_reasoning_effort=ta_role.model_reasoning_effort,
                        max_tokens=ta_role.max_tokens,
                        temperature=ta_role.temperature,
                        scenario_budget_remaining_cny=harness.scenario_budget_remaining_cny,
                        step=next_step,
                    )
                )
                if ta_resp is not None and isinstance(ta_resp.raw_json, dict):
                    mapped_tas = _parse_ta_map(
                        ta_resp.raw_json,
                        allowed_ids=final_id_set,
                        out_cfg=out_cfg,
                        alias_map=event_alias_map,
                    )
                    if mapped_tas is not None:
                        final_tactics = mapped_tas
                        ta_mapper_used = True

        if steps_run == 0 and not verifier_used and not ta_mapper_used:
            return None, 0, False, False

        return (
            ScenarioPrediction(
                ta_physical_ids=final_tactics,
                physical_id_set=final_ids,
            ),
            steps_run,
            verifier_used,
            ta_mapper_used,
        )

    def _emit_deterministic(
        self,
        chains: list[AttackChain],
        out_cfg: dict[str, Any],
    ) -> ScenarioPrediction:
        min_chain_score = float(out_cfg.get("min_physical_id_confidence", 0.78))
        min_ta_conf = float(out_cfg.get("min_ta_confidence", 0.78))
        ta_limit = int(out_cfg.get("ta_evidence_limit", 3))
        max_ids = int(out_cfg.get("max_physical_ids", 80))

        top_score = chains[0].score if chains else 0.0
        adaptive_floor = (
            max(min_chain_score, top_score - 0.10) if top_score >= 0.85 else min_chain_score
        )

        selected_ids: list[str] = []
        seen_ids: set[str] = set()
        global_ta_scores: dict[str, dict[str, float]] = defaultdict(dict)

        for chain in chains:
            if chain.score < adaptive_floor:
                continue
            for pid in chain.member_ids:
                if pid not in seen_ids:
                    seen_ids.add(pid)
                    selected_ids.append(pid)
                    if len(selected_ids) >= max_ids:
                        break
            for ta, ranked_list in chain.tactic_candidates.items():
                for pid, score in ranked_list:
                    if score < min_ta_conf:
                        continue
                    if score > global_ta_scores[ta].get(pid, 0.0):
                        global_ta_scores[ta][pid] = score
            if len(selected_ids) >= max_ids:
                break

        ta_physical_ids: dict[str, list[str]] = {}
        for ta in sorted(global_ta_scores):
            ranked = sorted(global_ta_scores[ta].items(), key=lambda kv: (-kv[1], kv[0]))
            top_ids = [pid for pid, _ in ranked[:ta_limit]]
            if top_ids:
                ta_physical_ids[ta] = top_ids

        return ScenarioPrediction(
            ta_physical_ids=ta_physical_ids,
            physical_id_set=selected_ids,
        )


def _select_diverse_chains(chains: list[AttackChain], *, limit: int = 6) -> list[AttackChain]:
    if len(chains) <= limit:
        return chains
    selected: list[AttackChain] = []
    seen_ids: set[str] = set()
    for chain in chains:
        if len(chain.hosts) > 1 and len(selected) < limit:
            selected.append(chain)
            seen_ids.add(chain.chain_id)

    by_host: dict[str, list[AttackChain]] = defaultdict(list)
    host_order: list[str] = []
    for chain in chains:
        if chain.chain_id in seen_ids:
            continue
        if chain.host not in by_host:
            host_order.append(chain.host)
        by_host[chain.host].append(chain)

    depth = 0
    while len(selected) < limit:
        added = False
        for host in host_order:
            bucket = by_host[host]
            if depth < len(bucket):
                selected.append(bucket[depth])
                added = True
                if len(selected) >= limit:
                    break
        if not added:
            break
        depth += 1
    return selected


def _complete_exact_mirrors(
    store: ForensicStore,
    confirmed_ids: list[str],
    *,
    max_ids: int = 80,
) -> list[str]:
    if not confirmed_ids or len(confirmed_ids) >= max_ids:
        return confirmed_ids[:max_ids]

    confirmed_map = store.get_events_by_ids(confirmed_ids)
    result = list(confirmed_ids)
    seen = set(result)

    def _add(pid: str) -> bool:
        if pid in seen or len(result) >= max_ids:
            return False
        seen.add(pid)
        result.append(pid)
        return True

    for pid in confirmed_ids:
        if len(result) >= max_ids:
            break
        evt = confirmed_map.get(pid)
        if evt is None:
            continue

        if evt.source_type.startswith("zeek_"):
            linked_keys: set[str] = set()
            if evt.uid:
                linked_keys.add(evt.uid)
            _extract_zeek_links(evt, linked_keys)
            siblings = store.query_cross_source_siblings(evt, window_seconds=3.0, limit=12)
            _expand_linked_zeek(siblings, linked_keys, _add)
            continue

        bucket = evt.action_bucket()
        if bucket.startswith("FLOW:") and evt.dst_ip and evt.timestamp is not None:
            siblings = store.query_cross_source_siblings(evt, window_seconds=3.0, limit=12)
            matched_zeek_keys: set[str] = set()
            for sib in siblings:
                if (
                    sib.source_type.startswith("zeek_")
                    and sib.dst_ip == evt.dst_ip
                    and (not evt.dst_port or sib.dst_port == evt.dst_port)
                    and sib.timestamp is not None
                    and abs(sib.timestamp - evt.timestamp) <= 5.0
                ):
                    _add(sib.physical_id)
                    if sib.uid:
                        matched_zeek_keys.add(sib.uid)
                    _extract_zeek_links(sib, matched_zeek_keys)
            _expand_linked_zeek(siblings, matched_zeek_keys, _add)

        if (
            bucket.startswith("LOGIN:")
            and evt.host
            and evt.user
            and evt.timestamp is not None
        ):
            short_user = evt.user.replace("\\", "/").rsplit("/", 1)[-1]
            nearby = store.query_host_timeline(
                evt.host,
                evt.timestamp,
                window_seconds=4.0,
                user=short_user,
                limit=10,
            )
            for sib in nearby:
                if (
                    sib.source_type != evt.source_type
                    and sib.timestamp is not None
                    and abs(sib.timestamp - evt.timestamp) <= 4.0
                    and sib.action_bucket() == bucket
                ):
                    _add(sib.physical_id)

        if (
            evt.host
            and evt.pid
            and evt.pid not in {"0", "1", "4"}
            and evt.timestamp is not None
            and store.count_host_pid(evt.host, evt.pid) <= 30
        ):
            siblings = store.query_cross_source_siblings(evt, window_seconds=2.5, limit=10)
            for sib in siblings:
                if (
                    not sib.source_type.startswith("zeek_")
                    and sib.source_type != evt.source_type
                    and sib.host == evt.host
                    and sib.pid == evt.pid
                    and sib.timestamp is not None
                    and abs(sib.timestamp - evt.timestamp) <= 2.5
                    and sib.action_bucket() == bucket
                ):
                    _add(sib.physical_id)

    completed_pids: set[tuple[str, str]] = set()
    daemon_images = {
        "svchost.exe",
        "services.exe",
        "explorer.exe",
        "lsass.exe",
        "winlogon.exe",
        "systemd",
        "sshd",
        "init",
        "cron",
        "crond",
    }
    for pid in list(result):
        if len(result) >= max_ids:
            break
        evt = confirmed_map.get(pid)
        if (
            evt is None
            or evt.source_type.startswith("zeek_")
            or evt.source_type == "auditd"
            or not evt.host
            or not evt.pid
            or evt.pid in {"0", "1", "4"}
            or (evt.host, evt.pid) in completed_pids
        ):
            continue
        img_base = evt.image_path.replace("\\", "/").rsplit("/", 1)[-1].lower() if evt.image_path else ""
        if img_base in daemon_images:
            continue
        completed_pids.add((evt.host, evt.pid))
        if store.count_host_pid(evt.host, evt.pid) > 25:
            continue
        for pevt in store.query_by_host_pid(evt.host, evt.pid, limit=25):
            if pevt.action_bucket() in {"PROC_CREATE", "PROC_TERM"}:
                _add(pevt.physical_id)

    return result[:max_ids]


def _expand_linked_zeek(
    siblings: list[NormalizedEvent],
    linked_keys: set[str],
    add_fn: Any,
) -> None:
    if not linked_keys:
        return
    for _ in range(2):
        before = len(linked_keys)
        for sib in siblings:
            if sib.source_type.startswith("zeek_") and sib.uid and sib.uid in linked_keys:
                add_fn(sib.physical_id)
                _extract_zeek_links(sib, linked_keys)
        if len(linked_keys) == before:
            break


def _extract_zeek_links(evt: NormalizedEvent, out: set[str]) -> None:
    if not evt.extra:
        return
    fuid = evt.extra.get("fuid")
    if isinstance(fuid, str) and fuid:
        out.add(fuid)
    chain = evt.extra.get("cert_chain_fuids")
    if isinstance(chain, list):
        for item in chain:
            if isinstance(item, str) and item:
                out.add(item)


def _parse_prediction_fields(
    payload: dict[str, Any],
    *,
    allowed_ids: set[str],
    out_cfg: dict[str, Any],
) -> tuple[list[str] | None, dict[str, list[str]] | None]:
    raw_confirmed = payload.get("confirmed_physical_ids")
    raw_tactics = payload.get("ta_physical_ids")
    if not isinstance(raw_confirmed, list) or not isinstance(raw_tactics, dict):
        return None, None

    max_ids = int(out_cfg.get("max_physical_ids", 80))
    confirmed = [pid for pid in raw_confirmed if isinstance(pid, str) and pid in allowed_ids]
    confirmed = list(dict.fromkeys(confirmed))[:max_ids]

    ta_map = _parse_ta_map(payload, allowed_ids=allowed_ids, out_cfg=out_cfg) or {}
    for ids in ta_map.values():
        for pid in ids:
            if pid not in confirmed and len(confirmed) < max_ids:
                confirmed.append(pid)

    return confirmed, ta_map


def _parse_verifier_payload(
    payload: dict[str, Any],
    *,
    block_id_map: dict[str, list[str]],
    allowed_ids: set[str],
    out_cfg: dict[str, Any],
) -> tuple[list[str] | None, dict[str, list[str]] | None, str]:
    max_ids = int(out_cfg.get("max_physical_ids", 80))
    raw_blocks = payload.get("keep_blocks")
    raw_confirmed = payload.get("confirmed_physical_ids")

    confirmed: list[str]
    if isinstance(raw_blocks, list):
        norm_blocks = {k.upper(): v for k, v in block_id_map.items()}
        expanded: list[str] = []
        for item in raw_blocks:
            if not isinstance(item, str):
                continue
            token = item.strip()
            mapped = norm_blocks.get(token.upper())
            if mapped is not None:
                expanded.extend(pid for pid in mapped if pid in allowed_ids)
            elif token in allowed_ids:
                expanded.append(token)
        confirmed = list(dict.fromkeys(expanded))[:max_ids]
    elif isinstance(raw_confirmed, list):
        confirmed = [pid for pid in raw_confirmed if isinstance(pid, str) and pid in allowed_ids]
        confirmed = list(dict.fromkeys(confirmed))[:max_ids]
    else:
        return None, None, ""

    summary = str(payload.get("storyline_summary") or payload.get("brief_reasoning") or "")
    ta_map = _parse_ta_map(payload, allowed_ids=set(confirmed), out_cfg=out_cfg)
    return confirmed, ta_map, summary


def _parse_ta_map(
    payload: dict[str, Any],
    *,
    allowed_ids: set[str],
    out_cfg: dict[str, Any],
    alias_map: dict[str, str] | None = None,
) -> dict[str, list[str]] | None:
    raw_tactics = payload.get("ta_physical_ids")
    if not isinstance(raw_tactics, dict):
        return None
    norm_alias = {k.upper(): v for k, v in (alias_map or {}).items()}
    ta_limit = int(out_cfg.get("ta_evidence_limit", 3))
    ta_map: dict[str, list[str]] = {}
    for ta, ids in raw_tactics.items():
        if not isinstance(ta, str) or not TACTIC_RE.fullmatch(ta):
            continue
        if isinstance(ids, dict):
            raw_list = ids.get("ids") or ids.get("evidence") or []
            items = raw_list if isinstance(raw_list, list) else [raw_list]
        else:
            items = ids if isinstance(ids, list) else [ids]
        valid: list[str] = []
        for item in items:
            if not isinstance(item, str):
                continue
            token = item.strip()
            resolved = norm_alias.get(token.upper(), token)
            if resolved in allowed_ids:
                valid.append(resolved)
        deduped = list(dict.fromkeys(valid))[:ta_limit]
        if deduped:
            ta_map[ta] = deduped
    return ta_map


def _filter_tactics_to_allowed(
    tactics: dict[str, list[str]],
    allowed_ids: set[str],
    *,
    out_cfg: dict[str, Any],
) -> dict[str, list[str]]:
    ta_limit = int(out_cfg.get("ta_evidence_limit", 3))
    cleaned: dict[str, list[str]] = {}
    for ta, ids in tactics.items():
        if not TACTIC_RE.fullmatch(ta):
            continue
        valid = [pid for pid in ids if pid in allowed_ids]
        deduped = list(dict.fromkeys(valid))[:ta_limit]
        if deduped:
            cleaned[ta] = deduped
    return cleaned
