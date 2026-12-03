from __future__ import annotations

import time

from submission_agent.graph import EntityCluster, ScenarioEntityGraph
from submission_agent.harness import HarnessRunner
from submission_agent.novelty import CrossScenarioBaseline
from submission_agent.pipeline.base import AnalyzerRegistry, BaseAnalyzer, ScenarioRunContext
from submission_agent.pipeline.id_selection import cap_physical_ids
from submission_agent.pipeline.ta_calibrator import build_deterministic_tactics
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
            graph = (
                ctx.prebuilt_graph
                if ctx.prebuilt_graph is not None
                else ScenarioEntityGraph.build(
                    scenario_name=ctx.scenario_name,
                    index_path=ctx.index_path,
                    data_dir=ctx.data_dir,
                    baseline=baseline,
                    deadline=time.monotonic() + graph_budget_s,
                )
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
        t_graph = ctx.prebuilt_graph_seconds if ctx.prebuilt_graph is not None else (time.monotonic() - t0)
        logger.info(
            "[%s] scanned=%d clusters=%d graph_s=%.2f",
            ctx.scenario_name,
            graph.total_events,
            len(graph.clusters),
            t_graph,
        )

        if not graph.clusters:
            extra_graph_s = ctx.prebuilt_graph_seconds if ctx.prebuilt_graph is not None else 0.0
            return ScenarioPrediction(
                ta_physical_ids={},
                physical_id_set=[],
                metadata={
                    "analyzer": self.name,
                    "total_events": graph.total_events,
                    "clusters": 0,
                    "llm_calls": 0,
                    "graph_seconds": round(t_graph, 2),
                    "elapsed_seconds": round(time.monotonic() - t0 + extra_graph_s, 2),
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

        llm_calls = 0
        scenario_spent = 0.0
        prediction: ScenarioPrediction | None = None

        if can_use_llm:
            for attempt in range(2):
                rem_budget = max(0.0, ctx.scenario_budget_cny - scenario_spent)
                rem_time = (
                    min(ctx.budget.remaining_seconds, scenario_deadline - time.monotonic())
                    if scenario_deadline is not None
                    else ctx.budget.remaining_seconds
                )
                if attempt > 0 and (rem_budget < 0.05 or rem_time < min_time_for_llm + 25.0):
                    break
                try:
                    runner = HarnessRunner(
                        ctx=ctx,
                        graph=graph,
                        tier=tier if attempt == 0 else max(tier, 2),
                        ta_limit=ta_limit,
                        max_physical_ids=max_physical_ids,
                        max_clusters=max_clusters_prompt,
                        max_events=max_events_prompt,
                        min_time_for_llm=min_time_for_llm,
                        scenario_deadline=scenario_deadline,
                    )
                    runner.rem_budget = rem_budget
                    prediction, calls_i, spent_i = runner.run()
                    llm_calls += calls_i
                    scenario_spent += spent_i
                except Exception as err:
                    logger.warning(
                        "[%s] LLM harness attempt %d failed (%s)",
                        ctx.scenario_name,
                        attempt + 1,
                        err,
                    )
                    prediction = None
                if prediction is not None:
                    break
                logger.info("[%s] Harness attempt %d produced no result; retrying", ctx.scenario_name, attempt + 1)

        if prediction is None:
            prediction = self._emit_deterministic(
                graph=graph,
                ta_limit=ta_limit,
                max_physical_ids=max_physical_ids,
            )

        extra_graph_s = ctx.prebuilt_graph_seconds if ctx.prebuilt_graph is not None else 0.0
        prediction.metadata.update(
            {
                "analyzer": self.name,
                "tier": tier,
                "total_events": graph.total_events,
                "clusters": len(graph.clusters),
                "llm_calls": llm_calls,
                "scenario_spent_cny": round(scenario_spent, 6),
                "graph_seconds": round(t_graph, 2),
                "elapsed_seconds": round(time.monotonic() - t0 + extra_graph_s, 2),
            }
        )
        return prediction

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
        pid_to_cluster: dict[str, str] = {}
        for c in clusters:
            for pid in c.event_ids:
                if pid not in seen:
                    seen.add(pid)
                    all_ids.append(pid)
                    pid_to_cluster[pid] = c.cluster_id
        ta_map = build_deterministic_tactics(
            all_ids,
            events_by_id=graph.events,
            rule_hits_by_id=graph.rule_hits_by_id,
            ta_evidence_limit=ta_limit,
            pid_to_cluster=pid_to_cluster,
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
