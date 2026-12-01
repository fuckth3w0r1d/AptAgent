"""Official container entrypoint for DataCon 2026 AptAgent (Contract v2).

Reads ``DATA_PATH`` / ``ANSWER_PATH`` and ``OPENAI_*`` from environment variables,
discovers all isolated scenarios, runs the configured analysis pipeline with
global budget/time guards and per-scenario fault isolation, validates and writes
each ``<scenario>/predict.json`` atomically, and finally writes ``done.txt``.
"""

from __future__ import annotations

import contextlib
import json
import sys
import traceback
from collections.abc import Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from typing import Any

from submission_agent.config import PipelineConfig, RuntimeEnv
from submission_agent.llm import BudgetTracker, OpenAICompatClient
from submission_agent.parsers import (
    iter_normalized_events,
    iter_raw_records_grouped,
    load_valid_id_set,
)
from submission_agent.pipeline import AnalyzerRegistry, ScenarioRunContext
from submission_agent.store import ForensicStore, compute_source_fingerprint
from submission_agent.utils.logging_utils import get_logger
from submission_agent.validation import sanitize_prediction, validate_prediction

logger = get_logger("aptagent.runner")

# Module-level compatibility variables mirroring starter contract
_INITIAL_ENV = RuntimeEnv.from_environ()
OPENAI_BASE_URL = _INITIAL_ENV.openai_base_url
OPENAI_API_KEY = _INITIAL_ENV.openai_api_key
OPENAI_MODEL = _INITIAL_ENV.openai_models
ANSWER_PATH = _INITIAL_ENV.answer_path
DATA_PATH = _INITIAL_ENV.data_path


def discover_scenarios(data_root: Path) -> list[tuple[str, Path, Path]]:
    """Discover all ``<scenario>/Label_Index.json`` + ``data/`` directories."""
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
    """Backwards-compatible iterator yielding ``(physical_record_id, raw_record)``."""
    for ref, record in iter_raw_records_grouped(index_path, data_dir):
        yield ref.physical_id, record


def write_prediction_atomic(path: Path, prediction: dict[str, Any]) -> None:
    """Write ``predict.json`` atomically in UTF-8 without BOM."""
    rendered = json.dumps(prediction, ensure_ascii=False, indent=2) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".json.tmp")
    temporary.write_text(rendered, encoding="utf-8")
    temporary.replace(path)


def mark_done(answer_root: Path) -> None:
    answer_root.mkdir(parents=True, exist_ok=True)
    (answer_root / "done.txt").write_text("", encoding="utf-8")


def _prepare_scenario_db(
    scenario_name: str,
    index_path: Path,
    data_dir: Path,
    cache_dir: Path | None,
) -> tuple[Path, bool, bool]:
    cache_path = cache_dir / f"{scenario_name}.sqlite" if cache_dir is not None else None
    return ForensicStore.prepare_db(
        scenario_name=scenario_name,
        events_factory=lambda: iter_normalized_events(index_path, data_dir),
        cache_path=cache_path,
        source_fingerprint=compute_source_fingerprint(index_path),
    )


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
    """Execute the configured pipeline across discovered scenarios.

    Returns ``(exit_code, per_scenario_metadata)``.
    """
    env = runtime_env or RuntimeEnv.from_environ()
    cfg = config or PipelineConfig.load()

    scenarios = discover_scenarios(data_root)
    if scenario_filter is not None:
        scenarios = [s for s in scenarios if s[0] in scenario_filter]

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
            timeout_seconds=float(cfg.llm.get("timeout_seconds", 60.0)),
            max_retries=int(cfg.llm.get("max_retries", 2)),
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

    analyzer = AnalyzerRegistry.create(cfg.analyzer)
    ta_limit = int(cfg.output.get("ta_evidence_limit", 3))
    failures = 0
    run_meta: dict[str, dict[str, Any]] = {}

    logger.info(
        "Starting run: profile=%s analyzer=%s scenarios=%d",
        cfg.profile_name,
        cfg.analyzer,
        len(scenarios),
    )

    total = len(scenarios)
    use_prefetch = (
        prefetch_next
        if prefetch_next is not None
        else bool(
            total > 1
            and llm_client is not None
            and cfg.harness.get("prefetch_next_scenario", True)
        )
    )
    executor = ThreadPoolExecutor(max_workers=1) if use_prefetch else None
    prefetched_future: Future[tuple[Path, bool, bool]] | None = None

    try:
        for idx, (name, index_path, data_dir) in enumerate(scenarios):
            target_dir = answer_root / name
            remaining = total - idx
            scenario_budget = budget.allocate_scenario_budget(
                remaining,
                default_per_scenario_cny=cfg.per_scenario_budget_cny,
            )
            scenario_time_limit = budget.allocate_scenario_time_seconds(remaining)
            current_future = prefetched_future
            prefetched_future = None
            if executor is not None and idx + 1 < total:
                next_name, next_index, next_data = scenarios[idx + 1]
                prefetched_future = executor.submit(
                    _prepare_scenario_db,
                    next_name,
                    next_index,
                    next_data,
                    cache_dir,
                )

            prebuilt_path: Path | None = None
            prebuilt_temporary = False
            prebuilt_from_cache = False
            try:
                if current_future is not None:
                    prebuilt_path, prebuilt_temporary, prebuilt_from_cache = current_future.result()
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
                    cache_dir=cache_dir,
                    trace_dir=trace_dir,
                    prebuilt_store_path=prebuilt_path,
                    prebuilt_store_temporary=prebuilt_temporary,
                    prebuilt_store_from_cache=prebuilt_from_cache,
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
                logger.error("场景 %s 运行失败:\n%s", name, traceback.format_exc())
                run_meta[name] = {"error": True}
                with contextlib.suppress(Exception):
                    write_prediction_atomic(
                        target_dir / "predict.json",
                        {"ta_physical_ids": {}, "physical_id_set": []},
                    )
            finally:
                if prebuilt_temporary and prebuilt_path is not None:
                    prebuilt_path.unlink(missing_ok=True)
    finally:
        if prefetched_future is not None:
            with contextlib.suppress(Exception):
                db_path, temporary, _ = prefetched_future.result()
                if temporary:
                    db_path.unlink(missing_ok=True)
        if executor is not None:
            executor.shutdown(wait=True)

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
