from __future__ import annotations

import contextlib
import json
import multiprocessing
import sys
import threading
import time
import traceback
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor, as_completed
from concurrent.futures.process import BrokenProcessPool
from pathlib import Path
from typing import Any

from submission_agent.app.contract import (
    cleanup_stale_outputs,
    discover_scenarios,
    mark_done,
    verify_and_repair_predictions,
    write_prediction_atomic,
)
from submission_agent.config import PipelineConfig, RuntimeEnv
from submission_agent.env.baseline import CrossScenarioBaseline
from submission_agent.env.graph_builder import ScenarioEntityGraph
from submission_agent.llm import BudgetTracker, OpenAICompatClient
from submission_agent.orchestration import ScenarioRunContext, run_scenario_workflow
from submission_agent.orchestration.nodes.build_env import emit_deterministic_prediction
from submission_agent.parsers import load_valid_id_set
from submission_agent.schema import ScenarioPrediction
from submission_agent.utils.logging_utils import get_logger
from submission_agent.validation import sanitize_prediction, validate_prediction

logger = get_logger("aptagent.app.runner")

_PROCESS_GRAPH_MIN_INDEX_BYTES = 1_000_000


def _has_any_prediction_ids(prediction: dict[str, Any]) -> bool:
    return bool(prediction.get("physical_id_set")) or bool(prediction.get("ta_physical_ids"))


def _collect_prediction_ids(prediction: dict[str, Any]) -> set[str]:
    ids: set[str] = set()
    raw_phys = prediction.get("physical_id_set")
    if isinstance(raw_phys, list):
        ids.update(str(x) for x in raw_phys if isinstance(x, str))
    raw_tas = prediction.get("ta_physical_ids")
    if isinstance(raw_tas, dict):
        for ev_list in raw_tas.values():
            if isinstance(ev_list, list):
                ids.update(str(x) for x in ev_list if isinstance(x, str))
    return ids


def _build_graph_worker(
    args: tuple[str, str, str, CrossScenarioBaseline, float],
) -> tuple[ScenarioEntityGraph, float]:
    scenario_name, index_str, data_str, baseline_slice, budget_seconds = args
    t0 = time.monotonic()
    graph = ScenarioEntityGraph.build(
        scenario_name=scenario_name,
        index_path=Path(index_str),
        data_dir=Path(data_str),
        baseline=baseline_slice,
        deadline=t0 + max(15.0, budget_seconds),
    )
    return graph, time.monotonic() - t0


def _fallback_deterministic(
    *,
    scenario_name: str,
    index_path: Path,
    data_dir: Path,
    config: PipelineConfig,
    runtime_env: RuntimeEnv,
    budget: BudgetTracker,
    baseline: CrossScenarioBaseline | None,
    ta_limit: int,
) -> dict[str, Any]:
    det_cfg = PipelineConfig(
        profile_name=config.profile_name,
        analyzer=config.analyzer,
        enable_llm=False,
        max_budget_cny=0.0,
        per_scenario_budget_cny=0.0,
        auto_scale_budget=False,
        total_time_limit_seconds=config.total_time_limit_seconds,
        scenario_workers=1,
        detectors=dict(config.detectors),
        correlator=dict(config.correlator),
        harness=dict(config.harness),
        budget=dict(config.budget),
        llm=dict(config.llm),
        output=dict(config.output),
    )
    ctx = ScenarioRunContext(
        scenario_name=scenario_name,
        index_path=index_path,
        data_dir=data_dir,
        config=det_cfg,
        runtime_env=runtime_env,
        budget=budget,
        llm_client=None,
        scenario_budget_cny=0.0,
        cross_scenario_baseline=baseline,
    )
    result, _ = run_scenario_workflow(ctx)
    raw_pred = result.to_submission_dict()
    valid_ids = load_valid_id_set(index_path) if _has_any_prediction_ids(raw_pred) else set()
    cleaned = sanitize_prediction(
        raw_pred,
        valid_ids=valid_ids,
        ta_evidence_limit=ta_limit,
    )
    validate_prediction(cleaned, valid_ids=valid_ids, ta_evidence_limit=ta_limit)
    return cleaned


def run_scenarios(
    *,
    data_root: Path,
    answer_root: Path,
    config: PipelineConfig | None = None,
    runtime_env: RuntimeEnv | None = None,
    scenario_filter: set[str] | None = None,
    cache_dir: Path | None = None,
    trace_dir: Path | None = None,
    prefetch_next: bool | None = None,
) -> tuple[int, dict[str, dict[str, Any]]]:
    del cache_dir, prefetch_next
    env = runtime_env or RuntimeEnv.from_environ()
    cfg = config or PipelineConfig.load()

    cleanup_stale_outputs(answer_root)
    all_scenarios = discover_scenarios(data_root)
    scenarios = (
        [s for s in all_scenarios if s[0] in scenario_filter]
        if scenario_filter is not None
        else list(all_scenarios)
    )

    if not scenarios:
        logger.error("未在 DATA_PATH 下发现场景: %s", data_root)
        return 1, {}

    total = len(scenarios)
    effective_max_budget, admission_budget, hard_fuse_budget = cfg.effective_budget_bounds(total)
    budget = BudgetTracker(
        max_budget_cny=effective_max_budget,
        total_time_limit_seconds=cfg.total_time_limit_seconds,
        safety_margin_ratio=cfg.budget_safety_margin,
        effective_budget_override=admission_budget,
        hard_fuse_cny=hard_fuse_budget,
    )
    llm_client: OpenAICompatClient | None = None
    if cfg.enable_llm and env.llm_configured:
        llm_client = OpenAICompatClient(
            base_url=env.openai_base_url,
            api_key=env.openai_api_key,
            budget=budget,
            timeout_seconds=float(cfg.llm.get("timeout_seconds", 120.0)),
            high_effort_timeout_seconds=float(cfg.llm.get("high_effort_timeout_seconds", 210.0)),
            max_retries=int(cfg.llm.get("max_retries", 2)),
            max_inflight_requests=int(cfg.llm.get("max_inflight_requests", 12)),
        )
        logger.info(
            "LLM enabled: models=%s max_budget=%.2f CNY (effective=%.2f hard=%.2f) scenarios=%d workers=%d",
            env.openai_models,
            effective_max_budget,
            budget.effective_budget_cny,
            budget.hard_fuse_cny,
            total,
            min(cfg.scenario_workers, total),
        )
    else:
        logger.info(
            "Running without LLM (enable_llm=%s, configured=%s)",
            cfg.enable_llm,
            env.llm_configured,
        )

    use_prior = bool(cfg.detectors.get("use_a_board_prior", True))
    max_workers_raw = cfg.detectors.get("baseline_workers")
    max_workers = int(max_workers_raw) if max_workers_raw is not None else None
    baseline_deadline = time.monotonic() + min(300.0, max(60.0, budget.remaining_seconds * 0.20))
    try:
        baseline = CrossScenarioBaseline.build(
            scenarios,
            use_prior=use_prior,
            max_workers=max_workers,
            deadline=baseline_deadline,
        )
    except Exception as err:
        logger.error("跨场景基线构建异常，降级为空基线: %s", err)
        prior_n, prior_df, prior_img_df, prior_fam = (
            CrossScenarioBaseline.load_prior_with_families() if use_prior else (0, {}, {}, {})
        )
        baseline = CrossScenarioBaseline(
            num_online_scenarios=0,
            num_prior_scenarios=prior_n,
            prior_df=prior_df,
            prior_image_df=prior_img_df,
            prior_family_scenarios=prior_fam,
        )
    logger.info(
        "Cross-scenario baseline ready: online=%d prior=%d templates=%d entities=%d elapsed=%.2fs",
        baseline.num_online_scenarios,
        baseline.num_prior_scenarios,
        len(baseline.online_df),
        len(baseline.online_entity_df),
        budget.elapsed_seconds,
    )

    ta_limit = int(cfg.output.get("ta_evidence_limit", 3))
    max_physical_ids = int(cfg.output.get("max_physical_ids", 260))
    scenario_workers = min(max(1, int(cfg.scenario_workers)), total)

    use_process_graphs = (
        scenario_workers > 1
        and total > 1
        and any(idx_p.stat().st_size >= _PROCESS_GRAPH_MIN_INDEX_BYTES for _, idx_p, _ in scenarios)
    )
    graph_pool: ProcessPoolExecutor | None = None
    graph_pool_broken = False
    graph_pool_had_timeout = False
    if use_process_graphs:
        with contextlib.suppress(Exception):
            graph_pool = ProcessPoolExecutor(
                max_workers=scenario_workers,
                mp_context=multiprocessing.get_context("spawn"),
            )

    state_lock = threading.Lock()
    remaining_counter = total
    unstarted_counter = total
    active_allocs: dict[str, float] = {}
    checkpoints: dict[str, dict[str, Any]] = {}
    verified_predictions: dict[str, dict[str, Any]] = {}
    verified_valid_ids: dict[str, set[str]] = {}
    failures = 0
    run_meta: dict[str, dict[str, Any]] = {}

    def _get_remaining_scenarios() -> int:
        with state_lock:
            return max(1, remaining_counter)

    def _estimate_graph_complexity_weight(prebuilt: ScenarioEntityGraph | None) -> float:
        if prebuilt is None:
            return 1.0
        if not prebuilt.clusters:
            return 0.75
        strong = [
            c
            for c in prebuilt.clusters
            if c.cadence_tag != "PERIODIC_BG"
            and (c.max_rule_score >= 0.84 or (c.max_rule_score >= 0.78 and c.has_novel_image))
        ]
        if not strong:
            return 0.90
        hosts = {
            h
            for c in strong[:8]
            for h in c.hosts
            if h and not prebuilt.is_sensor_host(h)
        }
        top_core = sum(len(c.core_witness_ids or c.event_ids) for c in strong[:6])
        if len(hosts) >= 2 or len(strong) >= 4 or top_core >= 100:
            return 1.15
        if len(strong) <= 2 and top_core <= 45 and len(hosts) <= 1:
            return 0.90
        return 1.0

    def _run_one(idx: int, name: str, index_path: Path, data_dir: Path) -> tuple[str, bool, dict[str, Any]]:
        nonlocal remaining_counter, unstarted_counter, graph_pool_broken, graph_pool_had_timeout
        target_dir = answer_root / name
        scenario_spent_reported = 0.0
        ctx: ScenarioRunContext | None = None
        allocated = False
        remaining = 1
        pre_valid_ids: set[str] | None = None

        def _get_valid_ids_for_pred(pred_dict: dict[str, Any]) -> set[str]:
            nonlocal pre_valid_ids
            if not _has_any_prediction_ids(pred_dict):
                return set()
            if pre_valid_ids is None:
                pre_valid_ids = load_valid_id_set(index_path)
            return pre_valid_ids
        try:
            with state_lock:
                remaining_preview = max(1, remaining_counter)
                pool_available = graph_pool is not None and not graph_pool_broken
            remaining = remaining_preview
            scenario_time_limit = budget.allocate_scenario_time_seconds(
                remaining_preview,
                scenario_workers=scenario_workers,
            )
            scenario_start = time.monotonic()
            scenario_deadline = min(
                budget.deadline_monotonic - 5.0,
                scenario_start + scenario_time_limit,
            )
            prebuilt_graph: ScenarioEntityGraph | None = None
            prebuilt_graph_s = 0.0
            if (
                pool_available
                and graph_pool is not None
                and index_path.is_file()
                and index_path.stat().st_size >= _PROCESS_GRAPH_MIN_INDEX_BYTES
            ):
                rem_slice = max(0.0, scenario_deadline - time.monotonic())
                graph_budget_s = max(15.0, min(rem_slice - 5.0, scenario_time_limit * 0.65))
                fut: Any = None
                try:
                    fut = graph_pool.submit(
                        _build_graph_worker,
                        (name, str(index_path), str(data_dir), baseline.slice_for_scenario(name), graph_budget_s),
                    )
                    prebuilt_graph, prebuilt_graph_s = fut.result(timeout=graph_budget_s + 20.0)
                except BrokenProcessPool as err:
                    logger.warning("[%s] 进程池损坏，降级为线程内构图: %s", name, err)
                    with state_lock:
                        graph_pool_broken = True
                    prebuilt_graph = None
                    prebuilt_graph_s = 0.0
                except TimeoutError as err:
                    if fut is not None:
                        with contextlib.suppress(Exception):
                            fut.cancel()
                    with state_lock:
                        graph_pool_had_timeout = True
                    logger.warning("[%s] 进程池构图超时，回退至线程内构图: %s", name, err)
                    prebuilt_graph = None
                    prebuilt_graph_s = 0.0
                except Exception as err:
                    if fut is not None:
                        with contextlib.suppress(Exception):
                            fut.cancel()
                        with contextlib.suppress(Exception):
                            if not fut.done():
                                with state_lock:
                                    graph_pool_had_timeout = True
                    logger.warning("[%s] 进程池构图失败，回退至线程内构图: %s", name, err)
                    prebuilt_graph = None
                    prebuilt_graph_s = 0.0

            pre_checkpoint_pred: ScenarioPrediction | None = None
            if llm_client is not None and prebuilt_graph is not None:
                with contextlib.suppress(Exception):
                    pre_pred = emit_deterministic_prediction(
                        graph=prebuilt_graph,
                        ta_limit=ta_limit,
                        max_physical_ids=max_physical_ids,
                    )
                    pre_raw = pre_pred.to_submission_dict()
                    pre_vids = _get_valid_ids_for_pred(pre_raw)
                    pre_cleaned = sanitize_prediction(
                        pre_raw,
                        valid_ids=pre_vids,
                        ta_evidence_limit=ta_limit,
                    )
                    validate_prediction(pre_cleaned, valid_ids=pre_vids, ta_evidence_limit=ta_limit)
                    write_prediction_atomic(target_dir / "predict.json", pre_cleaned)
                    pre_checkpoint_pred = pre_pred
                    with state_lock:
                        checkpoints[name] = pre_cleaned

            comp_weight = _estimate_graph_complexity_weight(prebuilt_graph)
            with state_lock:
                remaining = max(1, remaining_counter)
                unstarted = max(1, unstarted_counter)
                uncommitted_pool = budget.compute_uncommitted_pool(
                    active_allocs,
                    unstarted_scenarios=unstarted,
                    scenario_workers=scenario_workers,
                )
                scenario_budget = budget.allocate_scenario_budget(
                    unstarted,
                    default_per_scenario_cny=cfg.per_scenario_budget_cny,
                    tail_reserve_per_scenario=float(cfg.budget.get("tail_reserve_per_scenario", 0.25)),
                    max_per_scenario_cny=float(cfg.budget.get("max_per_scenario_cny", 1.35)),
                    available_pool_cny=uncommitted_pool,
                    scenario_workers=scenario_workers,
                    complexity_weight=comp_weight,
                )
                active_allocs[name] = scenario_budget
                unstarted_counter = max(0, unstarted_counter - 1)
                allocated = True

            logger.info(
                "[%d/%d] scenario=%s budget=%.4f CNY (w=%.2f) time_slice=%.0fs tier=%d",
                idx + 1,
                total,
                name,
                scenario_budget,
                comp_weight,
                scenario_time_limit,
                budget.execution_tier(remaining, scenario_workers=scenario_workers),
            )

            ctx = ScenarioRunContext(
                scenario_name=name,
                index_path=index_path,
                data_dir=data_dir,
                config=cfg,
                runtime_env=env,
                budget=budget,
                llm_client=llm_client,
                scenario_budget_cny=scenario_budget,
                scenario_time_limit_seconds=scenario_time_limit,
                scenario_deadline=scenario_deadline,
                trace_dir=trace_dir,
                cross_scenario_baseline=baseline,
                remaining_scenarios=remaining,
                prebuilt_graph=prebuilt_graph,
                prebuilt_graph_seconds=prebuilt_graph_s,
                checkpoint_prediction=pre_checkpoint_pred,
                remaining_scenarios_fn=_get_remaining_scenarios,
            )
            result, _ = run_scenario_workflow(ctx)
            try:
                scenario_spent_reported = max(0.0, float(result.metadata.get("scenario_spent_cny", 0.0)))
            except (TypeError, ValueError):
                scenario_spent_reported = 0.0
            if ctx.checkpoint_prediction is not None:
                with state_lock:
                    checkpoints[name] = ctx.checkpoint_prediction.to_submission_dict()
            if result.metadata.get("mode") == "graph_build_failed":
                empty_pred: dict[str, Any] = {"ta_physical_ids": {}, "physical_id_set": []}
                write_prediction_atomic(target_dir / "predict.json", empty_pred)
                return name, True, {
                    **result.metadata,
                    "submitted_ta": 0,
                    "submitted_ids": 0,
                }
            raw_pred = result.to_submission_dict()
            valid_ids = _get_valid_ids_for_pred(raw_pred)
            cleaned = sanitize_prediction(
                raw_pred,
                valid_ids=valid_ids,
                ta_evidence_limit=ta_limit,
            )
            validate_prediction(cleaned, valid_ids=valid_ids, ta_evidence_limit=ta_limit)
            write_prediction_atomic(target_dir / "predict.json", cleaned)
            with state_lock:
                checkpoints[name] = cleaned
                verified_predictions[name] = cleaned
                verified_valid_ids[name] = _collect_prediction_ids(cleaned)
            meta = {
                **result.metadata,
                "submitted_ta": len(cleaned["ta_physical_ids"]),
                "submitted_ids": len(cleaned["physical_id_set"]),
            }
            return name, False, meta
        except Exception as err:
            logger.error("场景 %s 运行失败:\n%s", name, traceback.format_exc())
            fallback_pred: dict[str, Any] = {"ta_physical_ids": {}, "physical_id_set": []}
            has_checkpoint = False
            if ctx is not None and ctx.checkpoint_prediction is not None:
                with contextlib.suppress(Exception):
                    ckpt_raw = ctx.checkpoint_prediction.to_submission_dict()
                    valid_ids = _get_valid_ids_for_pred(ckpt_raw)
                    cand = sanitize_prediction(
                        ckpt_raw,
                        valid_ids=valid_ids,
                        ta_evidence_limit=ta_limit,
                    )
                    validate_prediction(cand, valid_ids=valid_ids, ta_evidence_limit=ta_limit)
                    fallback_pred = cand
                    has_checkpoint = True
            if not has_checkpoint:
                with state_lock:
                    existing_ckpt = checkpoints.get(name)
                if isinstance(existing_ckpt, dict):
                    try:
                        valid_ids = _get_valid_ids_for_pred(existing_ckpt)
                        cand = sanitize_prediction(
                            existing_ckpt,
                            valid_ids=valid_ids,
                            ta_evidence_limit=ta_limit,
                        )
                        validate_prediction(cand, valid_ids=valid_ids, ta_evidence_limit=ta_limit)
                        fallback_pred = cand
                        has_checkpoint = True
                    except Exception:
                        with contextlib.suppress(Exception):
                            cand = sanitize_prediction(
                                existing_ckpt,
                                valid_ids=None,
                                ta_evidence_limit=ta_limit,
                            )
                            validate_prediction(cand, valid_ids=None, ta_evidence_limit=ta_limit)
                            fallback_pred = cand
                            has_checkpoint = True
            if not has_checkpoint:
                can_retry = not isinstance(err, (ValueError, json.JSONDecodeError, OSError))
                if can_retry and budget.remaining_seconds >= max(20.0, 4.0 * remaining):
                    with contextlib.suppress(Exception):
                        fallback_pred = _fallback_deterministic(
                            scenario_name=name,
                            index_path=index_path,
                            data_dir=data_dir,
                            config=cfg,
                            runtime_env=env,
                            budget=budget,
                            baseline=baseline,
                            ta_limit=ta_limit,
                        )
            with state_lock:
                checkpoints[name] = fallback_pred
            with contextlib.suppress(Exception):
                write_prediction_atomic(target_dir / "predict.json", fallback_pred)
            return name, True, {
                "error": True,
                "scenario_spent_cny": round(max(scenario_spent_reported, budget.scenario_spent_cny(name)), 6),
                "fallback_ids": len(fallback_pred.get("physical_id_set", [])),
            }
        finally:
            with state_lock:
                active_allocs.pop(name, None)
                if not allocated:
                    unstarted_counter = max(0, unstarted_counter - 1)
                remaining_counter = max(0, remaining_counter - 1)

    try:
        if scenario_workers > 1 and total > 1:
            with ThreadPoolExecutor(max_workers=scenario_workers) as pool:
                future_to_name = {
                    pool.submit(_run_one, idx, name, index_path, data_dir): name
                    for idx, (name, index_path, data_dir) in enumerate(scenarios)
                }
                for fut in as_completed(future_to_name):
                    sc_name = future_to_name[fut]
                    try:
                        name, failed, meta = fut.result()
                    except Exception as err:
                        logger.error("场景 %s 线程执行异常: %s", sc_name, err)
                        failures += 1
                        run_meta[sc_name] = {"error": True, "exception": f"{type(err).__name__}: {err}"}
                        continue
                    if failed:
                        failures += 1
                    run_meta[name] = meta
        else:
            for idx, (name, index_path, data_dir) in enumerate(scenarios):
                s_name, failed, meta = _run_one(idx, name, index_path, data_dir)
                if failed:
                    failures += 1
                run_meta[s_name] = meta
    finally:
        if graph_pool is not None:
            if budget.remaining_seconds < 15.0 or graph_pool_broken or graph_pool_had_timeout:
                graph_pool.shutdown(wait=False, cancel_futures=True)
            else:
                graph_pool.shutdown(wait=True, cancel_futures=False)

    pending_verify: list[tuple[str, Path, Path]] = []
    for sc in scenarios:
        sc_name = sc[0]
        expected = verified_predictions.get(sc_name)
        expected_ids = verified_valid_ids.get(sc_name)
        if expected is None or expected_ids is None:
            pending_verify.append(sc)
            continue
        pred_path = answer_root / sc_name / "predict.json"
        try:
            loaded = json.loads(pred_path.read_text(encoding="utf-8"))
            if loaded != expected:
                pending_verify.append(sc)
                continue
            validate_prediction(loaded, valid_ids=expected_ids, ta_evidence_limit=ta_limit)
        except Exception:
            pending_verify.append(sc)

    verified_all = (
        verify_and_repair_predictions(
            scenarios=pending_verify,
            answer_root=answer_root,
            checkpoints=checkpoints,
            ta_limit=ta_limit,
        )
        if pending_verify
        else True
    )
    if verified_all:
        mark_done(answer_root)
    else:
        failures += 1
    logger.info("Finished all scenarios. verified=%s Budget snapshot: %s", verified_all, budget.snapshot())
    return (1 if failures else 0), run_meta


def main() -> int:
    env = RuntimeEnv.from_environ()
    if not env.answer_path:
        print("[runner] ANSWER_PATH 未设置", file=sys.stderr)
        return 1
    answer_root = Path(env.answer_path)
    if not env.data_path:
        print("[runner] DATA_PATH 未设置", file=sys.stderr)
        return 1
    data_root = Path(env.data_path)
    try:
        if not data_root.is_dir():
            print(f"[runner] DATA_PATH 不是目录: {data_root}", file=sys.stderr)
            return 1
        exit_code, _ = run_scenarios(data_root=data_root, answer_root=answer_root, runtime_env=env)
        return exit_code
    except Exception:
        print(
            f"ANSWER_PATH={env.answer_path!r}",
            f"DATA_PATH={env.data_path!r}",
            traceback.format_exc(),
            sep="\n",
            file=sys.stderr,
        )
        return 1
