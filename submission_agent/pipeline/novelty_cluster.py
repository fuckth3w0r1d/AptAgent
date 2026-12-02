from __future__ import annotations

import re
import time
from typing import Any

from submission_agent.graph import EntityCluster, ScenarioEntityGraph
from submission_agent.harness import HarnessRunner
from submission_agent.llm.catalog import select_available_model
from submission_agent.llm.cluster_prompts import (
    build_cluster_triage_messages,
    build_event_adjudicator_messages,
)
from submission_agent.novelty import CrossScenarioBaseline
from submission_agent.pipeline.base import AnalyzerRegistry, BaseAnalyzer, ScenarioRunContext
from submission_agent.pipeline.id_selection import cap_physical_ids
from submission_agent.pipeline.ta_calibrator import (
    build_deterministic_tactics,
    calibrate_llm_tactics,
)
from submission_agent.schema import ScenarioPrediction
from submission_agent.utils.logging_utils import get_logger

logger = get_logger("aptagent.pipeline.novelty_cluster")

_CLUSTER_ID_RE = re.compile(r"C0*(\d+)", re.IGNORECASE)
_JSON_REPAIR_PROMPT = (
    "Your previous reply was not valid JSON. Return ONLY a single valid JSON object "
    "matching the required schema, with no commentary, markdown fences, or trailing commas."
)
_RECHECK_PROMPT = (
    "Double-check carefully: at least one candidate cluster has both a high-confidence behavioral rule "
    "and corroborating multi-source or novel-binary telemetry. Re-verify whether it is truly benign "
    "routine administration/development noise or a genuine attack, and return ONLY the final JSON object."
)


@AnalyzerRegistry.register("novelty_cluster")
class NoveltyClusterAnalyzer(BaseAnalyzer):
    def analyze(self, ctx: ScenarioRunContext) -> ScenarioPrediction:
        t0 = time.monotonic()
        det_cfg = ctx.config.detectors
        out_cfg = ctx.config.output
        ta_limit = int(out_cfg.get("ta_evidence_limit", 3))
        max_physical_ids = int(out_cfg.get("max_physical_ids", 260))
        max_clusters_prompt = int(ctx.config.harness.get("max_clusters_in_prompt", 75))
        max_events_prompt = int(ctx.config.harness.get("max_events_in_adjudicator", 120))
        scenario_deadline = (
            t0 + ctx.scenario_time_limit_seconds
            if ctx.scenario_time_limit_seconds is not None
            else None
        )

        rem_s = ctx.budget.remaining_seconds
        if rem_s <= max(5.0, 2.0 * max(1, ctx.remaining_scenarios)):
            return ScenarioPrediction(
                ta_physical_ids={},
                physical_id_set=[],
                metadata={
                    "analyzer": self.name,
                    "mode": "time_guard_empty",
                    "elapsed_seconds": round(time.monotonic() - t0, 2),
                },
            )

        baseline: CrossScenarioBaseline | None = ctx.cross_scenario_baseline
        if baseline is None:
            use_prior = bool(det_cfg.get("use_a_board_prior", True))
            baseline = CrossScenarioBaseline.build(
                [(ctx.scenario_name, ctx.index_path, ctx.data_dir)],
                use_prior=use_prior,
                max_workers=1,
            )

        graph_budget_s = max(
            15.0,
            min(rem_s - 5.0, (ctx.scenario_time_limit_seconds or rem_s) * 0.65),
        )
        try:
            graph = ScenarioEntityGraph.build(
                scenario_name=ctx.scenario_name,
                index_path=ctx.index_path,
                data_dir=ctx.data_dir,
                baseline=baseline,
                deadline=time.monotonic() + graph_budget_s,
            )
        except Exception as err:
            logger.error("[%s] 场景解析或构图失败，输出空预测: %s", ctx.scenario_name, err)
            return ScenarioPrediction(
                ta_physical_ids={},
                physical_id_set=[],
                metadata={
                    "analyzer": self.name,
                    "mode": "graph_build_failed",
                    "error": f"{type(err).__name__}: {err}",
                    "elapsed_seconds": round(time.monotonic() - t0, 2),
                },
            )
        t_graph = time.monotonic() - t0
        logger.info(
            "[%s] scanned=%d clusters=%d graph_s=%.2f",
            ctx.scenario_name,
            graph.total_events,
            len(graph.clusters),
            t_graph,
        )

        if not graph.clusters:
            return ScenarioPrediction(
                ta_physical_ids={},
                physical_id_set=[],
                metadata={
                    "analyzer": self.name,
                    "total_events": graph.total_events,
                    "clusters": 0,
                    "llm_calls": 0,
                    "elapsed_seconds": round(time.monotonic() - t0, 2),
                },
            )

        workers = max(1, int(ctx.config.scenario_workers))
        tier = ctx.budget.execution_tier(ctx.remaining_scenarios, scenario_workers=workers)
        min_time_for_llm = max(20.0, (8.0 * max(1, ctx.remaining_scenarios)) / workers)
        can_use_llm = (
            ctx.config.enable_llm
            and ctx.llm_client is not None
            and ctx.scenario_budget_cny > 0.0
            and ctx.budget.remaining_seconds >= min_time_for_llm
            and tier < 4
        )
        use_harness = bool(ctx.config.harness.get("enable_agent_harness", True))

        llm_calls = 0
        scenario_spent = 0.0
        prediction: ScenarioPrediction | None = None

        if can_use_llm:
            try:
                run_harness = use_harness and tier in {1, 2}
                if run_harness:
                    runner = HarnessRunner(
                        ctx=ctx,
                        graph=graph,
                        tier=tier,
                        ta_limit=ta_limit,
                        max_physical_ids=max_physical_ids,
                        max_clusters=max_clusters_prompt,
                        max_events=max_events_prompt,
                        min_time_for_llm=min_time_for_llm,
                        scenario_deadline=scenario_deadline,
                    )
                    prediction, llm_calls, scenario_spent = runner.run()
                if prediction is None and (
                    not run_harness
                    or scenario_deadline is None
                    or scenario_deadline - time.monotonic() >= min_time_for_llm + 30.0
                ):
                    if run_harness:
                        logger.info("[%s] Harness produced no result; running two-stage adjudication", ctx.scenario_name)
                    prediction, stage_calls, stage_spent = self._run_llm_adjudication(
                        ctx=ctx,
                        graph=graph,
                        max_clusters=max_clusters_prompt,
                        max_events=max_events_prompt,
                        ta_limit=ta_limit,
                        max_physical_ids=max_physical_ids,
                        min_time_for_llm=min_time_for_llm,
                        scenario_deadline=scenario_deadline,
                        scenario_budget_cny=max(0.0, ctx.scenario_budget_cny - scenario_spent),
                    )
                    llm_calls += stage_calls
                    scenario_spent += stage_spent
            except Exception as err:
                logger.warning(
                    "[%s] LLM analysis failed (%s); falling back to deterministic.",
                    ctx.scenario_name,
                    err,
                )
                prediction = None

        if prediction is None:
            prediction = self._emit_deterministic(
                graph=graph,
                ta_limit=ta_limit,
                max_physical_ids=max_physical_ids,
            )

        prediction.metadata.update(
            {
                "analyzer": self.name,
                "tier": tier,
                "total_events": graph.total_events,
                "clusters": len(graph.clusters),
                "llm_calls": llm_calls,
                "scenario_spent_cny": round(scenario_spent, 6),
                "graph_seconds": round(t_graph, 2),
                "elapsed_seconds": round(time.monotonic() - t0, 2),
            }
        )
        return prediction

    def _call_role(
        self,
        *,
        ctx: ScenarioRunContext,
        role_name: str,
        messages: list[dict[str, str]],
        scenario_budget_remaining: float,
        escalate: bool = False,
        effort_override: str | None = None,
        exclude_models: set[str] | None = None,
        scenario_deadline: float | None = None,
    ) -> Any:
        if ctx.llm_client is None:
            return None
        role = ctx.config.resolve_llm_role(role_name)
        preferred = list(role.models if escalate else (role.routine_models or role.models))
        tried: set[str] = {m.lower() for m in (exclude_models or ())}
        cur_effort = effort_override
        for _ in range(3):
            call_wait: float | None = None
            if scenario_deadline is not None:
                call_wait = max(0.0, scenario_deadline - time.monotonic())
                if call_wait <= 8.0:
                    return None
            elif ctx.scenario_time_limit_seconds is not None:
                call_wait = ctx.scenario_time_limit_seconds
            available = [
                m
                for m in ctx.runtime_env.openai_models
                if not ctx.llm_client.is_model_unavailable(m) and m.strip().lower() not in tried
            ]
            if not available:
                return None
            healthy = [m for m in available if not ctx.llm_client.is_provider_cooling(m)]
            pool = healthy or available
            model = select_available_model(pool, preferred)
            if not model:
                return None
            tried.add(model.lower())
            effort = cur_effort or role.model_reasoning_effort.get(model.lower(), role.reasoning_effort)
            outcome = ctx.llm_client.chat_completion_outcome(
                model=model,
                messages=messages,
                reasoning_effort=effort,
                max_tokens=role.max_tokens,
                temperature=role.temperature,
                scenario_budget_remaining_cny=scenario_budget_remaining,
                max_wait_seconds=call_wait,
            )
            if outcome.response is not None:
                return outcome.response
            if outcome.timed_out and effort in {"high", "max"}:
                cur_effort = "low"
        return None

    def _call_json_role(
        self,
        *,
        ctx: ScenarioRunContext,
        role_name: str,
        messages: list[dict[str, str]],
        scenario_budget_remaining: float,
        escalate: bool = False,
        effort_override: str | None = None,
        scenario_deadline: float | None = None,
    ) -> tuple[Any, dict[str, Any] | None, int, float]:
        calls = 0
        spent = 0.0
        rem = scenario_budget_remaining
        resp = self._call_role(
            ctx=ctx,
            role_name=role_name,
            messages=messages,
            scenario_budget_remaining=rem,
            escalate=escalate,
            effort_override=effort_override,
            scenario_deadline=scenario_deadline,
        )
        if resp is None:
            return None, None, calls, spent
        calls += 1
        spent += resp.cost_cny
        rem = max(0.0, rem - resp.cost_cny)
        if isinstance(resp.raw_json, dict) and resp.raw_json:
            return resp, resp.raw_json, calls, spent

        if rem < 0.005 or ctx.budget.remaining_seconds < 20.0:
            return resp, None, calls, spent

        repair_msgs = [
            *messages,
            {"role": "assistant", "content": resp.content[:600]},
            {"role": "user", "content": _JSON_REPAIR_PROMPT},
        ]
        retry_resp = self._call_role(
            ctx=ctx,
            role_name=role_name,
            messages=repair_msgs,
            scenario_budget_remaining=rem,
            escalate=escalate,
            effort_override="low",
            scenario_deadline=scenario_deadline,
        )
        if retry_resp is None:
            return resp, None, calls, spent
        calls += 1
        spent += retry_resp.cost_cny
        if isinstance(retry_resp.raw_json, dict) and retry_resp.raw_json:
            return retry_resp, retry_resp.raw_json, calls, spent
        return retry_resp, None, calls, spent

    def _run_llm_adjudication(
        self,
        *,
        ctx: ScenarioRunContext,
        graph: ScenarioEntityGraph,
        max_clusters: int,
        max_events: int,
        ta_limit: int,
        max_physical_ids: int,
        min_time_for_llm: float,
        scenario_deadline: float | None = None,
        scenario_budget_cny: float | None = None,
    ) -> tuple[ScenarioPrediction | None, int, float]:
        llm_calls = 0
        spent = 0.0
        rem_budget = (
            max(0.0, float(scenario_budget_cny))
            if scenario_budget_cny is not None
            else ctx.scenario_budget_cny
        )

        def _can_use_high_effort() -> bool:
            if rem_budget < 0.05 or ctx.budget.remaining_seconds < min_time_for_llm + 60.0:
                return False
            return not (scenario_deadline is not None and (scenario_deadline - time.monotonic()) < 150.0)

        total_small_events = sum(len(c.event_ids) for c in graph.clusters)
        is_compact = len(graph.clusters) <= 4 and total_small_events <= max_events
        was_triaged = not is_compact
        if is_compact:
            selected_clusters = list(graph.clusters)
            borderline_clusters: list[EntityCluster] = []
            triage_summary = "Direct event-level adjudication (compact untriaged candidate set)."
            triage_conf = 0.85
            allowed_adj_ids = {c.cluster_id for c in selected_clusters}
        else:
            shown_clusters = graph.select_stratified_clusters(max_clusters=max_clusters)
            allowed_triage_ids = {c.cluster_id for c in shown_clusters}
            triage_msgs = build_cluster_triage_messages(
                scenario_name=ctx.scenario_name,
                graph=graph,
                max_clusters=max_clusters,
                clusters=shown_clusters,
            )
            triage_resp, triage_data, c_add, s_add = self._call_json_role(
                ctx=ctx,
                role_name="triage",
                messages=triage_msgs,
                scenario_budget_remaining=rem_budget,
                escalate=True,
                scenario_deadline=scenario_deadline,
            )
            llm_calls += c_add
            spent += s_add
            rem_budget = max(0.0, rem_budget - s_add)
            if triage_resp is None or triage_data is None:
                return None, llm_calls, spent

            verdict = str(triage_data.get("verdict") or "").strip().lower()
            if verdict not in {"attack", "benign"}:
                return None, llm_calls, spent
            triage_summary = str(triage_data.get("attack_summary") or "").strip()
            try:
                triage_conf = float(triage_data.get("confidence", 0.8))
            except (TypeError, ValueError):
                triage_conf = 0.8

            selected_clusters = _resolve_clusters(
                graph,
                triage_data.get("selected_clusters"),
                allowed_ids=allowed_triage_ids,
            )
            borderline_clusters = _resolve_clusters(
                graph,
                triage_data.get("borderline_clusters"),
                allowed_ids=allowed_triage_ids,
                exclude={c.cluster_id for c in selected_clusters},
            )

            strong_rule_clusters = [c for c in shown_clusters[:10] if c.max_rule_score >= 0.90]
            if verdict == "benign" and not selected_clusters:
                if triage_conf >= 0.78 and not borderline_clusters and not strong_rule_clusters:
                    return (
                        ScenarioPrediction(
                            ta_physical_ids={},
                            physical_id_set=[],
                            metadata={"triage_verdict": "benign", "triage_conf": triage_conf},
                        ),
                        llm_calls,
                        spent,
                    )
                if borderline_clusters or strong_rule_clusters:
                    selected_clusters = (borderline_clusters or strong_rule_clusters)[:2]
                    borderline_clusters = []
                else:
                    return (
                        ScenarioPrediction(
                            ta_physical_ids={},
                            physical_id_set=[],
                            metadata={"triage_verdict": "benign", "triage_conf": triage_conf},
                        ),
                        llm_calls,
                        spent,
                    )

            if not selected_clusters and borderline_clusters:
                selected_clusters = borderline_clusters[:2]
                borderline_clusters = []

            if not selected_clusters and verdict == "attack":
                det_cands = self._select_deterministic_clusters(graph)
                selected_clusters = (det_cands or shown_clusters)[:2]

            if not selected_clusters:
                return (
                    ScenarioPrediction(
                        ta_physical_ids={},
                        physical_id_set=[],
                        metadata={"triage_verdict": "benign_empty", "triage_conf": triage_conf},
                    ),
                    llm_calls,
                    spent,
                )

            compromised_hosts = {
                h for c in selected_clusters for h in c.hosts if h and not graph.is_sensor_host(h)
            }
            if compromised_hosts and len(borderline_clusters) < 2:
                used_cids = {c.cluster_id for c in selected_clusters} | {
                    c.cluster_id for c in borderline_clusters
                }
                for cand in graph.clusters[:12]:
                    if cand.cluster_id in used_cids:
                        continue
                    if len(cand.event_ids) > 60:
                        continue
                    if not any(h in compromised_hosts for h in cand.hosts):
                        continue
                    if (cand.has_novel_image and len(cand.process_keys) >= 2) or cand.max_rule_score >= 0.85:
                        borderline_clusters.append(cand)
                        used_cids.add(cand.cluster_id)
                        if len(borderline_clusters) >= 2:
                            break
            allowed_adj_ids = {c.cluster_id for c in selected_clusters} | {
                c.cluster_id for c in borderline_clusters
            }

        adj_msgs, alias_to_pid, _ = build_event_adjudicator_messages(
            scenario_name=ctx.scenario_name,
            graph=graph,
            selected_clusters=selected_clusters,
            borderline_clusters=borderline_clusters,
            triage_summary=triage_summary,
            max_events=max_events,
            untriaged=is_compact,
        )
        escalate_hard = (not is_compact) and (
            triage_conf < 0.72 or len(selected_clusters) >= 4
        )
        adj_effort = "high" if (escalate_hard and _can_use_high_effort()) else None
        adj_resp, adj_data, c_add, s_add = self._call_json_role(
            ctx=ctx,
            role_name="adjudicator",
            messages=adj_msgs,
            scenario_budget_remaining=rem_budget,
            escalate=escalate_hard,
            effort_override=adj_effort,
            scenario_deadline=scenario_deadline,
        )
        llm_calls += c_add
        spent += s_add
        rem_budget = max(0.0, rem_budget - s_add)
        if adj_resp is None or adj_data is None:
            if not was_triaged:
                return None, llm_calls, spent
            return (
                self._materialize_from_clusters(
                    graph=graph,
                    clusters=selected_clusters,
                    ta_limit=ta_limit,
                    max_physical_ids=max_physical_ids,
                    note="triage_only_fallback",
                ),
                llm_calls,
                spent,
            )

        adj_verdict = str(adj_data.get("verdict") or "").strip().lower()
        if adj_verdict not in {"attack", "benign"}:
            if rem_budget >= 0.005 and ctx.budget.remaining_seconds >= 20.0:
                fix_msgs = [
                    *adj_msgs,
                    {"role": "assistant", "content": adj_resp.content[:600]},
                    {"role": "user", "content": _JSON_REPAIR_PROMPT},
                ]
                fix_resp, fix_data, c_fix, s_fix = self._call_json_role(
                    ctx=ctx,
                    role_name="adjudicator",
                    messages=fix_msgs,
                    scenario_budget_remaining=rem_budget,
                    escalate=False,
                    effort_override="low",
                    scenario_deadline=scenario_deadline,
                )
                llm_calls += c_fix
                spent += s_fix
                rem_budget = max(0.0, rem_budget - s_fix)
                if fix_resp is not None and fix_data is not None:
                    adj_data = fix_data
                    adj_verdict = str(adj_data.get("verdict") or "").strip().lower()
            if adj_verdict not in {"attack", "benign"}:
                return None, llm_calls, spent

        has_strong_multisig = any(
            c.max_rule_score >= 0.90
            and (c.has_novel_image or len(c.modalities) >= 2 or len(c.hosts) >= 2)
            for c in selected_clusters
        )
        if (
            adj_verdict == "benign"
            and has_strong_multisig
            and adj_effort != "high"
            and _can_use_high_effort()
        ):
            recheck_msgs = [
                *adj_msgs,
                {"role": "assistant", "content": adj_resp.content[:800]},
                {"role": "user", "content": _RECHECK_PROMPT},
            ]
            rec_resp, rec_data, c_rec, s_rec = self._call_json_role(
                ctx=ctx,
                role_name="adjudicator",
                messages=recheck_msgs,
                scenario_budget_remaining=rem_budget,
                escalate=True,
                effort_override="high",
                scenario_deadline=scenario_deadline,
            )
            llm_calls += c_rec
            spent += s_rec
            if rec_resp is not None and rec_data is not None:
                cand_verdict = str(rec_data.get("verdict") or "").strip().lower()
                if cand_verdict in {"attack", "benign"}:
                    adj_data = rec_data
                    adj_verdict = cand_verdict

        if adj_verdict == "benign":
            return (
                ScenarioPrediction(
                    ta_physical_ids={},
                    physical_id_set=[],
                    metadata={"adjudicator_verdict": "benign"},
                ),
                llm_calls,
                spent,
            )

        confirmed_clusters = _resolve_clusters(
            graph,
            adj_data.get("confirmed_clusters"),
            allowed_ids=allowed_adj_ids,
        )
        if not confirmed_clusters:
            if not was_triaged:
                return None, llm_calls, spent
            confirmed_clusters = selected_clusters

        excluded_pids: set[str] = set()
        raw_excl = adj_data.get("exclude_event_aliases") or []
        if isinstance(raw_excl, list):
            for tok in raw_excl:
                s = str(tok).strip()
                pid = alias_to_pid.get(s) or alias_to_pid.get(s.upper())
                if pid:
                    excluded_pids.add(pid)

        included_extra_pids: list[str] = []
        raw_incl = adj_data.get("include_borderline_aliases") or []
        if isinstance(raw_incl, list):
            for tok in raw_incl:
                s = str(tok).strip()
                pid = alias_to_pid.get(s) or alias_to_pid.get(s.upper())
                if pid and pid not in excluded_pids:
                    included_extra_pids.append(pid)

        all_confirmed_ids: list[str] = []
        seen_all: set[str] = set()
        for c in confirmed_clusters:
            for pid in c.event_ids:
                if pid not in excluded_pids and pid not in seen_all:
                    seen_all.add(pid)
                    all_confirmed_ids.append(pid)
        for pid in included_extra_pids:
            if pid not in seen_all:
                seen_all.add(pid)
                all_confirmed_ids.append(pid)

        if not all_confirmed_ids:
            return (
                ScenarioPrediction(
                    ta_physical_ids={},
                    physical_id_set=[],
                    metadata={"adjudicator_verdict": "empty_after_prune"},
                ),
                llm_calls,
                spent,
            )

        out_cfg = ctx.config.output
        ta_map = calibrate_llm_tactics(
            adj_data.get("tactics"),
            alias_to_pid=alias_to_pid,
            confirmed_ids=all_confirmed_ids,
            events_by_id=graph.events,
            rule_hits_by_id=graph.rule_hits_by_id,
            ta_evidence_limit=ta_limit,
            min_high_prior_conf=float(out_cfg.get("min_high_prior_ta_confidence", 0.60)),
            min_general_conf=float(out_cfg.get("min_general_ta_confidence", 0.72)),
            min_unanchored_conf=float(out_cfg.get("min_unanchored_ta_confidence", 0.78)),
        )

        ta_must_keep = [pid for pids in ta_map.values() for pid in pids]
        final_ids = cap_physical_ids(
            graph=graph,
            clusters=confirmed_clusters,
            excluded_pids=excluded_pids,
            extra_ids=included_extra_pids,
            must_keep_ids=ta_must_keep,
            max_physical_ids=max_physical_ids,
        )
        final_set = set(final_ids)
        ta_map = {
            ta: [pid for pid in pids if pid in final_set]
            for ta, pids in ta_map.items()
        }
        ta_map = {ta: pids for ta, pids in ta_map.items() if pids}

        return (
            ScenarioPrediction(
                ta_physical_ids=ta_map,
                physical_id_set=final_ids,
                metadata={
                    "confirmed_clusters": [c.cluster_id for c in confirmed_clusters],
                    "excluded_count": len(excluded_pids),
                    "triage_conf": triage_conf,
                    "adj_effort": adj_effort or "low",
                },
            ),
            llm_calls,
            spent,
        )

    def _materialize_from_clusters(
        self,
        *,
        graph: ScenarioEntityGraph,
        clusters: list[EntityCluster],
        ta_limit: int,
        max_physical_ids: int,
        note: str,
    ) -> ScenarioPrediction:
        all_ids: list[str] = []
        seen: set[str] = set()
        for c in clusters:
            for pid in c.event_ids:
                if pid not in seen:
                    seen.add(pid)
                    all_ids.append(pid)
        ta_map = build_deterministic_tactics(
            all_ids,
            events_by_id=graph.events,
            rule_hits_by_id=graph.rule_hits_by_id,
            ta_evidence_limit=ta_limit,
        )
        ta_must_keep = [pid for pids in ta_map.values() for pid in pids]
        final_ids = cap_physical_ids(
            graph=graph,
            clusters=clusters,
            excluded_pids=set(),
            extra_ids=[],
            must_keep_ids=ta_must_keep,
            max_physical_ids=max_physical_ids,
        )
        final_set = set(final_ids)
        ta_map = {
            ta: [pid for pid in pids if pid in final_set]
            for ta, pids in ta_map.items()
        }
        ta_map = {ta: pids for ta, pids in ta_map.items() if pids}
        return ScenarioPrediction(
            ta_physical_ids=ta_map,
            physical_id_set=final_ids,
            metadata={"mode": note, "confirmed_clusters": [c.cluster_id for c in clusters]},
        )

    def _select_deterministic_clusters(self, graph: ScenarioEntityGraph) -> list[EntityCluster]:
        chosen: list[EntityCluster] = []
        for c in graph.clusters[:16]:
            if len(c.event_ids) > 250 and not c.has_novel_image:
                continue
            if c.repeat_count >= 2 and c.max_rule_score < 0.88 and not c.has_novel_image:
                continue
            if c.repeat_count >= 4 and c.max_rule_score < 0.92:
                continue
            distinct_rules = len({h.rule_id for h in c.rule_hits})
            has_second_signal = (
                c.has_novel_image
                or distinct_rules >= 2
                or len(c.modalities) >= 2
                or len(c.hosts) >= 2
            )
            if (
                c.max_rule_score >= 0.90
                or (c.max_rule_score >= 0.85 and has_second_signal)
                or (c.has_novel_image and c.max_rule_score >= 0.78)
                or (
                    c.has_novel_image
                    and len(c.process_keys) >= 2
                    and c.score >= 4.0
                    and len(c.event_ids) <= 60
                )
            ):
                chosen.append(c)
        return chosen[:6]

    def _emit_deterministic(
        self,
        *,
        graph: ScenarioEntityGraph,
        ta_limit: int,
        max_physical_ids: int,
    ) -> ScenarioPrediction:
        chosen = self._select_deterministic_clusters(graph)
        if not chosen:
            return ScenarioPrediction(
                ta_physical_ids={},
                physical_id_set=[],
                metadata={"mode": "deterministic_empty"},
            )
        return self._materialize_from_clusters(
            graph=graph,
            clusters=chosen,
            ta_limit=ta_limit,
            max_physical_ids=max_physical_ids,
            note="deterministic_fallback",
        )


def _resolve_clusters(
    graph: ScenarioEntityGraph,
    raw_ids: Any,
    *,
    allowed_ids: set[str] | None = None,
    exclude: set[str] | None = None,
) -> list[EntityCluster]:
    if not isinstance(raw_ids, list):
        return []
    excl = exclude or set()
    out: list[EntityCluster] = []
    seen: set[str] = set()
    for tok in raw_ids:
        raw_str = str(tok).strip()
        if not raw_str:
            continue
        m = _CLUSTER_ID_RE.search(raw_str)
        candidates = [raw_str.upper()]
        if m:
            num = int(m.group(1))
            candidates.insert(0, f"C{num:03d}")
        cluster: EntityCluster | None = None
        for cid in candidates:
            if cid in excl or cid in seen:
                cluster = None
                break
            if allowed_ids is not None and cid not in allowed_ids:
                continue
            found = graph.get_cluster(cid)
            if found is not None:
                cluster = found
                break
        if cluster is not None and cluster.cluster_id not in excl and cluster.cluster_id not in seen:
            seen.add(cluster.cluster_id)
            out.append(cluster)
    return out
