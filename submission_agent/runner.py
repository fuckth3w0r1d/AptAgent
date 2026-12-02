from __future__ import annotations

import contextlib
import json
import sys
import time
import traceback
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any
from uuid import uuid4

from submission_agent.config import PipelineConfig, RuntimeEnv
from submission_agent.llm import BudgetTracker, OpenAICompatClient
from submission_agent.novelty import CrossScenarioBaseline
from submission_agent.parsers import iter_raw_records_grouped, load_valid_id_set
from submission_agent.pipeline import AnalyzerRegistry, NoveltyClusterAnalyzer, ScenarioRunContext
from submission_agent.pipeline.base import BaseAnalyzer
from submission_agent.schema import ScanCoverage, ScenarioPrediction
from submission_agent.utils.logging_utils import get_logger
from submission_agent.validation import sanitize_prediction, validate_prediction

logger = get_logger("aptagent.runner")

_INITIAL_ENV = RuntimeEnv.from_environ()
OPENAI_BASE_URL = _INITIAL_ENV.openai_base_url
OPENAI_API_KEY = _INITIAL_ENV.openai_api_key
OPENAI_MODEL = _INITIAL_ENV.openai_models
ANSWER_PATH = _INITIAL_ENV.answer_path
DATA_PATH = _INITIAL_ENV.data_path


def discover_scenarios(data_root: Path) -> list[tuple[str, Path, Path]]:
    scenarios: list[tuple[str, Path, Path]] = []
    for index_path in sorted(data_root.glob("*/Label_Index.json")):
        if not index_path.is_file():
            continue
        data_dir = index_path.parent / "data"
        if data_dir.is_dir():
            scenarios.append((index_path.parent.name, index_path, data_dir))
    return scenarios


def load_indexed_records(
    index_path: Path,
    data_dir: Path,
) -> Iterator[tuple[str, dict[str, Any]]]:
    for ref, record in iter_raw_records_grouped(index_path, data_dir):
        yield ref.physical_id, record


def _write_text_atomic(path: Path, rendered: str) -> None:
    if path.parent.is_symlink():
        raise OSError(f"输出目录是符号链接: {path.parent}")
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{uuid4().hex}.tmp")
    handle = temporary.open("x", encoding="utf-8")
    try:
        with handle:
            handle.write(rendered)
        temporary.replace(path)
    finally:
        with contextlib.suppress(OSError):
            temporary.unlink(missing_ok=True)


def write_prediction_atomic(path: Path, prediction: dict[str, Any]) -> None:
    _write_text_atomic(path, json.dumps(prediction, ensure_ascii=False, indent=2) + "\n")


def _prepare_answer_root(answer_root: Path) -> Path:
    answer_root = answer_root.resolve()
    (answer_root / "done.txt").unlink(missing_ok=True)
    return answer_root


def mark_done(answer_root: Path) -> None:
    _write_text_atomic(answer_root / "done.txt", "")


def _unique_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"predict.json 中有重复字段: {key!r}")
        obj[key] = value
    return obj


def _check_written_prediction(path: Path, index_path: Path, metadata: dict[str, Any]) -> None:
    if path.parent.is_symlink() or path.is_symlink() or not path.is_file():
        raise ValueError(f"缺少场景自己的常规文件: {path}")
    prediction = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_json_keys)
    try:
        valid_ids = load_valid_id_set(index_path)
    except (OSError, ValueError, RecursionError) as err:
        # An unreadable index can only certify a structurally valid, entirely empty answer.
        metadata["index_error"] = str(err)
        logger.error("无法读取索引 %s: %s", index_path, err)
        valid_ids = set()
    validate_prediction(prediction, valid_ids=valid_ids)


def _run_scenario(
    ctx: ScenarioRunContext, analyzer: BaseAnalyzer, path: Path, ta_limit: int,
) -> tuple[bool, dict[str, Any]]:
    valid_ids: set[str] = set()
    pending: ScenarioPrediction | None = None
    committed: dict[str, Any] | None = None
    metadata: dict[str, Any] = {}

    def publish(result: ScenarioPrediction) -> None:
        nonlocal pending, committed, metadata
        cleaned = sanitize_prediction(
            result.to_submission_dict(), valid_ids=valid_ids, ta_evidence_limit=ta_limit,
        )
        validate_prediction(cleaned, valid_ids=valid_ids)
        details = {
            **result.metadata,
            "submitted_ta": len(cleaned["ta_physical_ids"]),
            "submitted_ids": len(cleaned["physical_id_set"]),
        }
        pending = result
        if committed != cleaned:
            write_prediction_atomic(path, cleaned)
        committed = cleaned
        metadata = details

    ctx.checkpoint_deterministic = publish
    try:
        valid_ids = load_valid_id_set(ctx.index_path)
        ctx.scan_coverage = ScanCoverage(indexed_records=len(valid_ids))
        publish(analyzer.analyze(ctx))
        return True, metadata
    except Exception:
        logger.exception("[%s] Scenario failed", ctx.scenario_name)

    # Once committed, the deterministic answer survives a model or final-write failure.
    # A result whose first publication failed can be retried without another graph scan.
    if committed is None:
        if (pending is None and valid_ids
                and ctx.budget.remaining_seconds >= max(20.0, 4.0 * ctx.remaining_scenarios)):
            fallback_ctx = replace(
                ctx, config=replace(ctx.config, enable_llm=False),
                llm_client=None, scenario_budget_cny=0.0, checkpoint_deterministic=None,
            )
            try:
                pending = NoveltyClusterAnalyzer().analyze(fallback_ctx)
            except Exception:
                logger.exception("[%s] Deterministic retry failed", ctx.scenario_name)
        if pending is not None:
            try:
                publish(pending)
            except Exception:
                logger.exception("[%s] Could not publish the deterministic fallback", ctx.scenario_name)
        if committed is None:
            try:
                publish(ScenarioPrediction())
            except Exception as err:
                metadata["submission_error"] = f"本次运行未能写入 {path}: {err}"
                logger.exception("[%s] Could not publish the empty fallback", ctx.scenario_name)
    if ctx.scan_coverage is not None:
        metadata = {**ctx.scan_coverage.as_dict(), **metadata}
    metadata.update(error=True, fallback_ids=metadata.get("submitted_ids", 0))
    return False, metadata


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
    run_started = time.monotonic()
    try:
        answer_root = _prepare_answer_root(answer_root)
    except (OSError, RuntimeError) as err:
        logger.error("清理旧 done.txt 失败: %s", err)
        return 1, {}
    if not data_root.is_dir():
        logger.error("DATA_PATH 不是目录: %s", data_root)
        return 1, {}
    env = runtime_env or RuntimeEnv.from_environ()
    cfg = config or PipelineConfig.load()

    all_scenarios = discover_scenarios(data_root)
    cfg = cfg.for_scenario_count(len(all_scenarios))
    scenarios = (
        [s for s in all_scenarios if s[0] in scenario_filter]
        if scenario_filter is not None
        else list(all_scenarios)
    )

    if not scenarios:
        logger.error("未在 DATA_PATH 下发现场景: %s", data_root)
        return 1, {}

    answer_root.mkdir(parents=True, exist_ok=True)
    budget = BudgetTracker(
        max_budget_cny=cfg.max_budget_cny,
        total_time_limit_seconds=cfg.total_time_limit_seconds,
        scenario_count=len(all_scenarios),
        auto_scale=cfg.enable_llm and cfg.auto_scale_budget_by_scenarios,
        start_monotonic=run_started,
    )
    llm_client: OpenAICompatClient | None = None
    if cfg.enable_llm and env.llm_configured:
        llm_client = OpenAICompatClient(
            base_url=env.openai_base_url,
            api_key=env.openai_api_key,
            budget=budget,
            timeout_seconds=float(cfg.llm.get("timeout_seconds", 90.0)),
            max_retries=int(cfg.llm.get("max_retries", 1)),
        )
        logger.info(
            "LLM enabled: models=%s max_budget=%.2f CNY",
            env.openai_models,
            cfg.max_budget_cny,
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
    # Reserve time for the graph pass and publication, even if the cohort scan is slow.
    scan_deadline = time.monotonic() + 0.5 * budget.remaining_seconds
    try:
        baseline = CrossScenarioBaseline.build(
            scenarios, use_prior=use_prior, max_workers=max_workers, deadline=scan_deadline,
        )
    except Exception as err:
        logger.exception("Cross-scenario baseline unavailable")
        baseline = CrossScenarioBaseline()
        baseline.scan_failures.update({name: str(err) for name, _, _ in scenarios})
    logger.info(
        "Cross-scenario baseline ready: online=%d prior=%d templates=%d elapsed=%.2fs",
        baseline.num_online_scenarios,
        baseline.num_prior_scenarios,
        len(baseline.online_df),
        budget.elapsed_seconds,
    )

    analyzer = AnalyzerRegistry.create(cfg.analyzer)
    ta_limit = int(cfg.output.get("ta_evidence_limit", 3))
    had_failure = False
    run_meta: dict[str, dict[str, Any]] = {}
    total = len(scenarios)

    for idx, (name, index_path, data_dir) in enumerate(scenarios):
        target_dir = answer_root / name
        remaining = total - idx
        scenario_budget = budget.allocate_scenario_budget(
            remaining,
            default_per_scenario_cny=cfg.per_scenario_budget_cny,
        )
        scenario_time_limit = budget.allocate_scenario_time_seconds(remaining)
        logger.info(
            "[%d/%d] scenario=%s budget=%.4f CNY time_slice=%.0fs",
            idx + 1, total, name, scenario_budget, scenario_time_limit,
        )
        ctx = ScenarioRunContext(
            scenario_name=name, index_path=index_path, data_dir=data_dir, config=cfg,
            runtime_env=env, budget=budget, llm_client=llm_client,
            scenario_budget_cny=scenario_budget, scenario_time_limit_seconds=scenario_time_limit,
            trace_dir=trace_dir, cross_scenario_baseline=baseline, remaining_scenarios=remaining,
        )
        success, metadata = _run_scenario(ctx, analyzer, target_dir / "predict.json", ta_limit)
        coverage = baseline.scan_coverage.get(name, ScanCoverage()).as_dict()
        first_scan: dict[str, Any] = dict(coverage)
        if name in baseline.scan_failures:
            first_scan["error"] = baseline.scan_failures[name]
            logger.warning("[%s] First scan excluded: %s", name, first_scan["error"])
        run_meta[name] = {"continuation_page_used": False, **coverage, **metadata, "baseline_scan": first_scan}
        if not success:
            had_failure = True

    complete = True
    for name, index_path, _ in scenarios:
        metadata = run_meta[name]
        try:
            _check_written_prediction(answer_root / name / "predict.json", index_path, metadata)
        except (OSError, ValueError, RecursionError) as err:
            metadata.setdefault("submission_error", str(err))
        if "submission_error" in metadata:
            logger.error("[%s] predict.json 验收失败: %s", name, metadata["submission_error"])
            complete = False
        if "index_error" in metadata:
            had_failure = True
    if not complete:
        return 1, run_meta
    try:
        mark_done(answer_root)
    except OSError as err:
        logger.error("写入 done.txt 失败: %s", err)
        return 1, run_meta
    logger.info("Finished all scenarios. Budget snapshot: %s", budget.snapshot())
    return int(had_failure), run_meta


def main() -> int:
    env = RuntimeEnv.from_environ()
    if not env.answer_path:
        print("[runner] ANSWER_PATH 未设置", file=sys.stderr)
        return 1
    answer_root = Path(env.answer_path)
    try:
        if not env.data_path:
            _prepare_answer_root(answer_root)
            print("[runner] DATA_PATH 未设置", file=sys.stderr)
            return 1
        exit_code, _ = run_scenarios(data_root=Path(env.data_path), answer_root=answer_root, runtime_env=env)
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
