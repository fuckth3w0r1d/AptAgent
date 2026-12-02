from __future__ import annotations

import time
from typing import Any

from submission_agent.graph import EntityCluster, ScenarioEntityGraph
from submission_agent.llm.catalog import select_available_model
from submission_agent.llm.cluster_prompts import (
    build_cluster_triage_messages,
    build_event_adjudicator_messages,
)
from submission_agent.novelty import CrossScenarioBaseline
from submission_agent.pipeline.base import AnalyzerRegistry, BaseAnalyzer, ScenarioRunContext
from submission_agent.pipeline.ta_calibrator import (
    build_deterministic_tactics,
    calibrate_llm_tactics,
)
from submission_agent.schema import ScenarioPrediction
from submission_agent.utils.logging_utils import get_logger

logger = get_logger("aptagent.pipeline.novelty_cluster")


@AnalyzerRegistry.register("novelty_cluster")
class NoveltyClusterAnalyzer(BaseAnalyzer):
    def analyze(self, ctx: ScenarioRunContext) -> ScenarioPrediction:
        t0 = time.monotonic()
        det_cfg = ctx.config.detectors
        out_cfg = ctx.config.output
        ta_limit = int(out_cfg.get("ta_evidence_limit", 3))
        max_physical_ids = int(out_cfg.get("max_physical_ids", 180))
        max_clusters_prompt = int(ctx.config.harness.get("max_clusters_in_prompt", 75))
        max_events_prompt = int(ctx.config.harness.get("max_events_in_adjudicator", 120))

        baseline: CrossScenarioBaseline | None = ctx.cross_scenario_baseline
        if baseline is None:
            use_prior = bool(det_cfg.get("use_a_board_prior", True))
            baseline = CrossScenarioBaseline.build(
                [(ctx.scenario_name, ctx.index_path, ctx.data_dir)],
                use_prior=use_prior,
                max_workers=1,
            )

        graph = ScenarioEntityGraph.build(
            scenario_name=ctx.scenario_name,
            index_path=ctx.index_path,
            data_dir=ctx.data_dir,
            baseline=baseline,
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

        min_time_for_llm = max(25.0, 8.0 * max(1, ctx.remaining_scenarios))
        can_use_llm = (
            ctx.config.enable_llm
            and ctx.llm_client is not None
            and ctx.scenario_budget_cny > 0.0
            and ctx.budget.remaining_seconds >= min_time_for_llm
        )

        llm_calls = 0
        scenario_spent = 0.0
        prediction: ScenarioPrediction | None = None

        if can_use_llm:
            try:
                prediction, llm_calls, scenario_spent = self._run_llm_adjudication(
                    ctx=ctx,
                    graph=graph,
                    max_clusters=max_clusters_prompt,
                    max_events=max_events_prompt,
                    ta_limit=ta_limit,
                    max_physical_ids=max_physical_ids,
                )
            except Exception as err:
                logger.warning("[%s] LLM adjudication failed (%s); falling back to deterministic.", ctx.scenario_name, err)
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
    ) -> Any:
        if ctx.llm_client is None:
            return None
        role = ctx.config.resolve_llm_role(role_name)
        preferred = list(role.models if escalate else (role.routine_models or role.models))
        tried: set[str] = set()
        for _ in range(3):
            available = [
                m
                for m in ctx.runtime_env.openai_models
                if m.strip().lower() not in ctx.llm_client.unavailable_models
                and m.strip().lower() not in tried
            ]
            if not available:
                return None
            model = select_available_model(available, preferred)
            if not model:
                return None
            tried.add(model.lower())
            effort = effort_override or role.model_reasoning_effort.get(model.lower(), role.reasoning_effort)
            resp = ctx.llm_client.chat_completion(
                model=model,
                messages=messages,
                reasoning_effort=effort,
                max_tokens=role.max_tokens,
                temperature=role.temperature,
                scenario_budget_remaining_cny=scenario_budget_remaining,
                max_wait_seconds=ctx.scenario_time_limit_seconds,
            )
            if resp is not None:
                return resp
        return None

    def _run_llm_adjudication(
        self,
        *,
        ctx: ScenarioRunContext,
        graph: ScenarioEntityGraph,
        max_clusters: int,
        max_events: int,
        ta_limit: int,
        max_physical_ids: int,
    ) -> tuple[ScenarioPrediction | None, int, float]:
        llm_calls = 0
        spent = 0.0
        rem_budget = ctx.scenario_budget_cny

        total_small_events = sum(len(c.event_ids) for c in graph.clusters)
        if len(graph.clusters) <= 4 and total_small_events <= max_events:
            selected_clusters = list(graph.clusters)
            borderline_clusters: list[EntityCluster] = []
            triage_summary = "Direct event-level adjudication (compact candidate set)."
            triage_conf = 0.90
        else:
            triage_msgs = build_cluster_triage_messages(
                scenario_name=ctx.scenario_name,
                graph=graph,
                max_clusters=max_clusters,
            )
            triage_resp = self._call_role(
                ctx=ctx,
                role_name="triage",
                messages=triage_msgs,
                scenario_budget_remaining=rem_budget,
                escalate=True,
            )
            if triage_resp is None or not isinstance(triage_resp.raw_json, dict):
                return None, llm_calls, spent

            llm_calls += 1
            spent += triage_resp.cost_cny
            rem_budget = max(0.0, rem_budget - triage_resp.cost_cny)
            triage_data = triage_resp.raw_json

            verdict = str(triage_data.get("verdict") or "").strip().lower()
            triage_summary = str(triage_data.get("attack_summary") or "").strip()
            try:
                triage_conf = float(triage_data.get("confidence", 0.8))
            except (TypeError, ValueError):
                triage_conf = 0.8

            selected_clusters = _resolve_clusters(graph, triage_data.get("selected_clusters"))
            borderline_clusters = _resolve_clusters(
                graph,
                triage_data.get("borderline_clusters"),
                exclude={c.cluster_id for c in selected_clusters},
            )

            strong_rule_clusters = [c for c in graph.clusters[:10] if c.max_rule_score >= 0.90]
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

        adj_msgs, alias_to_pid, _ = build_event_adjudicator_messages(
            scenario_name=ctx.scenario_name,
            graph=graph,
            selected_clusters=selected_clusters,
            borderline_clusters=borderline_clusters,
            triage_summary=triage_summary,
            max_events=max_events,
        )
        escalate_strong = triage_conf < 0.78 or len(selected_clusters) >= 3
        adj_resp = self._call_role(
            ctx=ctx,
            role_name="adjudicator",
            messages=adj_msgs,
            scenario_budget_remaining=rem_budget,
            escalate=escalate_strong,
        )
        if adj_resp is None or not isinstance(adj_resp.raw_json, dict):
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

        llm_calls += 1
        spent += adj_resp.cost_cny
        adj_data = adj_resp.raw_json
        adj_verdict = str(adj_data.get("verdict") or "").strip().lower()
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

        confirmed_clusters = _resolve_clusters(graph, adj_data.get("confirmed_clusters"))
        if not confirmed_clusters:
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

        final_ids: list[str] = []
        seen: set[str] = set()
        for c in confirmed_clusters:
            for pid in c.event_ids:
                if pid not in excluded_pids and pid not in seen:
                    seen.add(pid)
                    final_ids.append(pid)
        for pid in included_extra_pids:
            if pid not in seen:
                seen.add(pid)
                final_ids.append(pid)

        if len(final_ids) > max_physical_ids:
            final_ids = final_ids[:max_physical_ids]

        if not final_ids:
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
            confirmed_ids=final_ids,
            events_by_id=graph.events,
            rule_hits_by_id=graph.rule_hits_by_id,
            ta_evidence_limit=ta_limit,
            min_high_prior_conf=float(out_cfg.get("min_high_prior_ta_confidence", 0.60)),
            min_general_conf=float(out_cfg.get("min_general_ta_confidence", 0.72)),
        )
        return (
            ScenarioPrediction(
                ta_physical_ids=ta_map,
                physical_id_set=final_ids,
                metadata={
                    "confirmed_clusters": [c.cluster_id for c in confirmed_clusters],
                    "excluded_count": len(excluded_pids),
                    "triage_conf": triage_conf,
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
        final_ids: list[str] = []
        seen: set[str] = set()
        for c in clusters:
            for pid in c.event_ids:
                if pid not in seen:
                    seen.add(pid)
                    final_ids.append(pid)
        if len(final_ids) > max_physical_ids:
            final_ids = final_ids[:max_physical_ids]
        ta_map = build_deterministic_tactics(
            final_ids,
            events_by_id=graph.events,
            rule_hits_by_id=graph.rule_hits_by_id,
            ta_evidence_limit=ta_limit,
        )
        return ScenarioPrediction(
            ta_physical_ids=ta_map,
            physical_id_set=final_ids,
            metadata={"mode": note, "confirmed_clusters": [c.cluster_id for c in clusters]},
        )

    def _emit_deterministic(
        self,
        *,
        graph: ScenarioEntityGraph,
        ta_limit: int,
        max_physical_ids: int,
    ) -> ScenarioPrediction:
        chosen: list[EntityCluster] = []
        for c in graph.clusters[:12]:
            if c.repeat_count >= 4 and c.max_rule_score < 0.90:
                continue
            if c.max_rule_score >= 0.85 or c.has_novel_image and c.max_rule_score >= 0.78 or c.has_novel_image and len(c.process_keys) >= 2 and c.score >= 4.0 and len(c.event_ids) <= 45:
                chosen.append(c)
        if not chosen:
            return ScenarioPrediction(
                ta_physical_ids={},
                physical_id_set=[],
                metadata={"mode": "deterministic_empty"},
            )
        return self._materialize_from_clusters(
            graph=graph,
            clusters=chosen[:3],
            ta_limit=ta_limit,
            max_physical_ids=max_physical_ids,
            note="deterministic_fallback",
        )


def _resolve_clusters(
    graph: ScenarioEntityGraph,
    raw_ids: Any,
    *,
    exclude: set[str] | None = None,
) -> list[EntityCluster]:
    if not isinstance(raw_ids, list):
        return []
    excl = exclude or set()
    out: list[EntityCluster] = []
    seen: set[str] = set()
    for tok in raw_ids:
        cid = str(tok).strip().upper()
        if not cid or cid in excl or cid in seen:
            continue
        cluster = graph.get_cluster(cid)
        if cluster is not None:
            seen.add(cid)
            out.append(cluster)
    return out
