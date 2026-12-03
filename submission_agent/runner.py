from __future__ import annotations

import contextlib
import json
import multiprocessing
import sys
import threading
import time
import traceback
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

from submission_agent.config import PipelineConfig, RuntimeEnv
from submission_agent.graph import ScenarioEntityGraph
from submission_agent.llm import BudgetTracker, OpenAICompatClient
from submission_agent.novelty import CrossScenarioBaseline
from submission_agent.parsers import load_valid_id_set
from submission_agent.pipeline import AnalyzerRegistry, ScenarioRunContext
from submission_agent.pipeline.novelty_cluster import NoveltyClusterAnalyzer
from submission_agent.utils.logging_utils import get_logger
from submission_agent.validation import sanitize_prediction, validate_prediction

logger = get_logger("aptagent.runner")

_INITIAL_ENV = RuntimeEnv.from_environ()
OPENAI_BASE_URL = _INITIAL_ENV.openai_base_url
OPENAI_API_KEY = _INITIAL_ENV.openai_api_key
OPENAI_MODEL = _INITIAL_ENV.openai_models
ANSWER_PATH = _INITIAL_ENV.answer_path
DATA_PATH = _INITIAL_ENV.data_path
_PROCESS_GRAPH_MIN_INDEX_BYTES = 1_000_000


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


def discover_scenarios(data_root: Path) -> list[tuple[str, Path, Path]]:
    scenarios: list[tuple[str, Path, Path]] = []
    for index_path in sorted(data_root.glob("*/Label_Index.json")):
        if not index_path.is_file():
            continue
        data_dir = index_path.parent / "data"
        if data_dir.is_dir():
            scenarios.append((index_path.parent.name, index_path, data_dir))
    return scenarios


def write_prediction_atomic(path: Path, prediction: dict[str, Any]) -> None:
    rendered = json.dumps(prediction, ensure_ascii=False, indent=2) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".json.tmp")
    try:
        temporary.write_text(rendered, encoding="utf-8")
        temporary.replace(path)
    except Exception:
        with contextlib.suppress(OSError):
            temporary.unlink(missing_ok=True)
        raise


def _cleanup_stale_outputs(answer_root: Path) -> None:
    answer_root.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        (answer_root / "done.txt").unlink(missing_ok=True)
    for tmp_file in answer_root.rglob("*.tmp"):
        if tmp_file.is_file():
            with contextlib.suppress(OSError):
                tmp_file.unlink(missing_ok=True)


def _verify_and_repair_predictions(
    *,
    scenarios: list[tuple[str, Path, Path]],
    answer_root: Path,
    checkpoints: dict[str, dict[str, Any]],
    ta_limit: int,
) -> bool:
    all_ok = True
    for name, index_path, _ in scenarios:
        pred_path = answer_root / name / "predict.json"
        valid_ids: set[str] | None = None
        with contextlib.suppress(Exception):
            valid_ids = load_valid_id_set(index_path)

        needs_repair = False
        try:
            loaded = json.loads(pred_path.read_text(encoding="utf-8"))
            validate_prediction(loaded, valid_ids=valid_ids, ta_evidence_limit=ta_limit)
        except Exception as err:
            logger.warning("场景 %s 磁盘回读校验失败，执行修复: %s", name, err)
            needs_repair = True

        if not needs_repair:
            continue

        repaired: dict[str, Any] = {"ta_physical_ids": {}, "physical_id_set": []}
        ckpt = checkpoints.get(name)
        if isinstance(ckpt, dict):
            with contextlib.suppress(Exception):
                cand = sanitize_prediction(ckpt, valid_ids=valid_ids, ta_evidence_limit=ta_limit)
                validate_prediction(cand, valid_ids=valid_ids, ta_evidence_limit=ta_limit)
                repaired = cand
        try:
            write_prediction_atomic(pred_path, repaired)
            reloaded = json.loads(pred_path.read_text(encoding="utf-8"))
            validate_prediction(reloaded, valid_ids=valid_ids, ta_evidence_limit=ta_limit)
        except Exception as err:
            logger.error("场景 %s 磁盘修复回读仍失败: %s", name, err)
            all_ok = False
    return all_ok


def mark_done(answer_root: Path) -> None:
    try:
        answer_root.mkdir(parents=True, exist_ok=True)
        (answer_root / "done.txt").write_text("", encoding="utf-8")
    except Exception as err:
        logger.error("写入 done.txt 失败: %s", err)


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
        analyzer="novelty_cluster",
        enable_llm=False,
        max_budget_cny=0.0,
        per_scenario_budget_cny=0.0,
        auto_scale_budget=False,
        total_time_limit_seconds=config.total_time_limit_seconds,
        scenario_workers=1,
        detectors=dict(config.detectors),
        correlator=dict(config.correlator),
        harness=dict(config.harness),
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
    result = NoveltyClusterAnalyzer().analyze(ctx)
    valid_ids = load_valid_id_set(index_path)
    cleaned = sanitize_prediction(
        result.to_submission_dict(),
        valid_ids=valid_ids,
        ta_evidence_limit=ta_limit,
    )
    validate_prediction(cleaned, valid_ids=valid_ids)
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

    _cleanup_stale_outputs(answer_root)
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
            max_inflight_requests=int(cfg.llm.get("max_inflight_requests", 8)),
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
        prior_n, prior_df, prior_img_df = CrossScenarioBaseline.load_prior() if use_prior else (0, {}, {})
        baseline = CrossScenarioBaseline(
            num_online_scenarios=0,
            num_prior_scenarios=prior_n,
            prior_df=prior_df,
            prior_image_df=prior_img_df,
        )
    logger.info(
        "Cross-scenario baseline ready: online=%d prior=%d templates=%d elapsed=%.2fs",
        baseline.num_online_scenarios,
        baseline.num_prior_scenarios,
        len(baseline.online_df),
        budget.elapsed_seconds,
    )

    analyzer = AnalyzerRegistry.create(cfg.analyzer)
    ta_limit = int(cfg.output.get("ta_evidence_limit", 3))
    scenario_workers = min(max(1, int(cfg.scenario_workers)), total)

    use_process_graphs = (
        scenario_workers > 1
        and total > 1
        and cfg.analyzer == "novelty_cluster"
        and any(idx_p.stat().st_size >= _PROCESS_GRAPH_MIN_INDEX_BYTES for _, idx_p, _ in scenarios)
    )
    graph_pool: ProcessPoolExecutor | None = None
    if use_process_graphs:
        with contextlib.suppress(Exception):
            graph_pool = ProcessPoolExecutor(
                max_workers=scenario_workers,
                mp_context=multiprocessing.get_context("spawn"),
            )

    state_lock = threading.Lock()
    remaining_counter = total
    unstarted_counter = total
    completed_spent_cny = 0.0
    active_allocs: dict[str, float] = {}
    checkpoints: dict[str, dict[str, Any]] = {}
    failures = 0
    run_meta: dict[str, dict[str, Any]] = {}

    def _run_one(idx: int, name: str, index_path: Path, data_dir: Path) -> tuple[str, bool, dict[str, Any]]:
        nonlocal remaining_counter, unstarted_counter, completed_spent_cny
        target_dir = answer_root / name
        scenario_spent_reported = 0.0
        ctx: ScenarioRunContext | None = None
        with state_lock:
            remaining = max(1, remaining_counter)
            unstarted = max(1, unstarted_counter)
            uncommitted_pool = max(
                0.0,
                budget.effective_budget_cny - completed_spent_cny - sum(active_allocs.values()),
            )
            scenario_budget = budget.allocate_scenario_budget(
                unstarted,
                default_per_scenario_cny=cfg.per_scenario_budget_cny,
                available_pool_cny=uncommitted_pool,
                scenario_workers=scenario_workers,
            )
            active_allocs[name] = scenario_budget
            unstarted_counter = max(0, unstarted_counter - 1)
        scenario_time_limit = budget.allocate_scenario_time_seconds(
            remaining,
            scenario_workers=scenario_workers,
        )
        try:
            logger.info(
                "[%d/%d] scenario=%s budget=%.4f CNY time_slice=%.0fs tier=%d",
                idx + 1,
                total,
                name,
                scenario_budget,
                scenario_time_limit,
                budget.execution_tier(remaining, scenario_workers=scenario_workers),
            )
            prebuilt_graph: ScenarioEntityGraph | None = None
            prebuilt_graph_s = 0.0
            if (
                graph_pool is not None
                and index_path.is_file()
                and index_path.stat().st_size >= _PROCESS_GRAPH_MIN_INDEX_BYTES
            ):
                rem_s = budget.remaining_seconds
                graph_budget_s = max(15.0, min(rem_s - 5.0, scenario_time_limit * 0.65))
                try:
                    fut = graph_pool.submit(
                        _build_graph_worker,
                        (name, str(index_path), str(data_dir), baseline.slice_for_scenario(name), graph_budget_s),
                    )
                    prebuilt_graph, prebuilt_graph_s = fut.result()
                except Exception as err:
                    logger.warning("[%s] 进程池构图失败，回退至线程内构图: %s", name, err)
                    prebuilt_graph = None
                    prebuilt_graph_s = 0.0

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
                trace_dir=trace_dir,
                cross_scenario_baseline=baseline,
                remaining_scenarios=remaining,
                prebuilt_graph=prebuilt_graph,
                prebuilt_graph_seconds=prebuilt_graph_s,
            )
            result = analyzer.analyze(ctx)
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
            valid_ids = load_valid_id_set(index_path)
            cleaned = sanitize_prediction(
                result.to_submission_dict(),
                valid_ids=valid_ids,
                ta_evidence_limit=ta_limit,
            )
            validate_prediction(cleaned, valid_ids=valid_ids, ta_evidence_limit=ta_limit)
            write_prediction_atomic(target_dir / "predict.json", cleaned)
            with state_lock:
                checkpoints[name] = cleaned
            meta = {
                **result.metadata,
                "submitted_ta": len(cleaned["ta_physical_ids"]),
                "submitted_ids": len(cleaned["physical_id_set"]),
            }
            return name, False, meta
        except Exception as err:
            logger.error("场景 %s 运行失败:\n%s", name, traceback.format_exc())
            fallback_pred: dict[str, Any] = {"ta_physical_ids": {}, "physical_id_set": []}
            if ctx is not None and ctx.checkpoint_prediction is not None:
                with contextlib.suppress(Exception):
                    valid_ids = load_valid_id_set(index_path)
                    cand = sanitize_prediction(
                        ctx.checkpoint_prediction.to_submission_dict(),
                        valid_ids=valid_ids,
                        ta_evidence_limit=ta_limit,
                    )
                    validate_prediction(cand, valid_ids=valid_ids, ta_evidence_limit=ta_limit)
                    fallback_pred = cand
            else:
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
            actual_spent = max(scenario_spent_reported, budget.scenario_spent_cny(name))
            with state_lock:
                active_allocs.pop(name, None)
                completed_spent_cny += actual_spent
                remaining_counter = max(0, remaining_counter - 1)

    try:
        if scenario_workers > 1 and total > 1:
            with ThreadPoolExecutor(max_workers=scenario_workers) as pool:
                futures = [
                    pool.submit(_run_one, idx, name, index_path, data_dir)
                    for idx, (name, index_path, data_dir) in enumerate(scenarios)
                ]
                for fut in as_completed(futures):
                    name, failed, meta = fut.result()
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
            graph_pool.shutdown(wait=True, cancel_futures=False)

    verified_all = _verify_and_repair_predictions(
        scenarios=scenarios,
        answer_root=answer_root,
        checkpoints=checkpoints,
        ta_limit=ta_limit,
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


if __name__ == "__main__":
    raise SystemExit(main())
