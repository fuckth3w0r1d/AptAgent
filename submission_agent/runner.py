from __future__ import annotations

import contextlib
import json
import sys
import traceback
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from submission_agent.config import PipelineConfig, RuntimeEnv
from submission_agent.llm import BudgetTracker, OpenAICompatClient
from submission_agent.novelty import CrossScenarioBaseline
from submission_agent.parsers import iter_raw_records_grouped, load_valid_id_set
from submission_agent.pipeline import AnalyzerRegistry, NoveltyClusterAnalyzer, ScenarioRunContext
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
        total_time_limit_seconds=config.total_time_limit_seconds,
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

    all_scenarios = discover_scenarios(data_root)
    scenarios = (
        [s for s in all_scenarios if s[0] in scenario_filter]
        if scenario_filter is not None
        else list(all_scenarios)
    )

    if not scenarios:
        logger.error("未在 DATA_PATH 下发现场景: %s", data_root)
        mark_done(answer_root)
        return 1, {}

    answer_root.mkdir(parents=True, exist_ok=True)
    budget = BudgetTracker(
        max_budget_cny=cfg.max_budget_cny,
        total_time_limit_seconds=cfg.total_time_limit_seconds,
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
    baseline = CrossScenarioBaseline.build(
        scenarios,
        use_prior=use_prior,
        max_workers=max_workers,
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
    failures = 0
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
        try:
            logger.info(
                "[%d/%d] scenario=%s budget=%.4f CNY time_slice=%.0fs",
                idx + 1,
                total,
                name,
                scenario_budget,
                scenario_time_limit,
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
                trace_dir=trace_dir,
                cross_scenario_baseline=baseline,
                remaining_scenarios=remaining,
            )
            result = analyzer.analyze(ctx)
            valid_ids = load_valid_id_set(index_path)
            cleaned = sanitize_prediction(
                result.to_submission_dict(),
                valid_ids=valid_ids,
                ta_evidence_limit=ta_limit,
            )
            validate_prediction(cleaned, valid_ids=valid_ids)
            write_prediction_atomic(target_dir / "predict.json", cleaned)
            run_meta[name] = {
                **result.metadata,
                "submitted_ta": len(cleaned["ta_physical_ids"]),
                "submitted_ids": len(cleaned["physical_id_set"]),
            }
        except Exception:
            failures += 1
            logger.error("场景 %s 运行失败，尝试确定性回退:\n%s", name, traceback.format_exc())
            fallback_pred: dict[str, Any] = {"ta_physical_ids": {}, "physical_id_set": []}
            if budget.remaining_seconds >= max(20.0, 4.0 * remaining):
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
            with contextlib.suppress(Exception):
                write_prediction_atomic(target_dir / "predict.json", fallback_pred)
            run_meta[name] = {
                "error": True,
                "fallback_ids": len(fallback_pred.get("physical_id_set", [])),
            }

    mark_done(answer_root)
    logger.info("Finished all scenarios. Budget snapshot: %s", budget.snapshot())
    return (1 if failures else 0), run_meta


def main() -> int:
    env = RuntimeEnv.from_environ()
    if not env.answer_path:
        print("[runner] ANSWER_PATH 未设置", file=sys.stderr)
        return 1
    answer_root = Path(env.answer_path)
    if not env.data_path:
        print("[runner] DATA_PATH 未设置", file=sys.stderr)
        mark_done(answer_root)
        return 1
    data_root = Path(env.data_path)
    try:
        if not data_root.is_dir():
            print(f"[runner] DATA_PATH 不是目录: {data_root}", file=sys.stderr)
            mark_done(answer_root)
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
        with contextlib.suppress(Exception):
            mark_done(answer_root)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
