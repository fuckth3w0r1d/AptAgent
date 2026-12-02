from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from submission_agent.config import PipelineConfig, RuntimeEnv
from submission_agent.llm.budget import BudgetTracker
from submission_agent.llm.client import OpenAICompatClient
from submission_agent.schema import ScanCoverage, ScenarioPrediction


@dataclass(slots=True)
class ScenarioRunContext:
    scenario_name: str
    index_path: Path
    data_dir: Path
    config: PipelineConfig
    runtime_env: RuntimeEnv
    budget: BudgetTracker
    llm_client: OpenAICompatClient | None
    scenario_budget_cny: float
    scenario_time_limit_seconds: float | None = None
    cache_dir: Path | None = None
    trace_dir: Path | None = None
    prebuilt_store_path: Path | None = None
    prebuilt_store_temporary: bool = False
    prebuilt_store_from_cache: bool = False
    cross_scenario_baseline: Any = None
    remaining_scenarios: int = 1
    scan_coverage: ScanCoverage | None = None
    checkpoint_deterministic: Callable[[ScenarioPrediction], None] | None = None


class BaseAnalyzer(ABC):
    name: str = "base"

    @abstractmethod
    def analyze(self, ctx: ScenarioRunContext) -> ScenarioPrediction:
        pass


class AnalyzerRegistry:
    _registry: dict[str, type[BaseAnalyzer]] = {}

    @classmethod
    def register(cls, name: str):
        def decorator(analyzer_cls: type[BaseAnalyzer]) -> type[BaseAnalyzer]:
            cls._registry[name] = analyzer_cls
            analyzer_cls.name = name
            return analyzer_cls

        return decorator

    @classmethod
    def create(cls, name: str) -> BaseAnalyzer:
        if name not in cls._registry:
            available = ", ".join(sorted(cls._registry))
            raise KeyError(f"Unknown analyzer {name!r}. Available: [{available}]")
        return cls._registry[name]()

    @classmethod
    def available(cls) -> list[str]:
        return sorted(cls._registry)
