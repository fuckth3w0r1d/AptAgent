"""Global cost (CNY) and wall-clock time budget guard across all scenarios."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field

from submission_agent.llm.catalog import estimate_cost_cny


@dataclass
class UsageSummary:
    calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    spent_cny: float = 0.0
    per_model_calls: dict[str, int] = field(default_factory=dict)


class BudgetTracker:
    """Thread-safe tracker enforcing hard CNY spend and runtime caps."""

    def __init__(
        self,
        *,
        max_budget_cny: float = 3.0,
        total_time_limit_seconds: float = 3300.0,
        safety_margin_ratio: float = 0.95,
    ) -> None:
        self.max_budget_cny = max(0.0, float(max_budget_cny))
        self.effective_budget_cny = self.max_budget_cny * safety_margin_ratio
        self.total_time_limit_seconds = max(1.0, float(total_time_limit_seconds))
        self._start_monotonic = time.monotonic()
        self._lock = threading.Lock()
        self._usage = UsageSummary()

    @property
    def elapsed_seconds(self) -> float:
        return time.monotonic() - self._start_monotonic

    @property
    def remaining_seconds(self) -> float:
        return max(0.0, self.total_time_limit_seconds - self.elapsed_seconds)

    @property
    def spent_cny(self) -> float:
        with self._lock:
            return self._usage.spent_cny

    @property
    def remaining_cny(self) -> float:
        with self._lock:
            return max(0.0, self.effective_budget_cny - self._usage.spent_cny)

    def can_spend(self, estimated_cny: float, *, min_remaining_seconds: float = 15.0) -> bool:
        if self.remaining_seconds < min_remaining_seconds:
            return False
        with self._lock:
            return (self._usage.spent_cny + max(0.0, estimated_cny)) <= self.effective_budget_cny

    def allocate_scenario_budget(
        self,
        remaining_scenarios: int,
        *,
        default_per_scenario_cny: float = 0.14,
    ) -> float:
        rem = max(1, remaining_scenarios)
        rem_cny = self.remaining_cny
        fair_share = rem_cny / rem
        return max(0.0, min(rem_cny, default_per_scenario_cny * 1.45, fair_share * 1.25))

    def allocate_scenario_time_seconds(
        self,
        remaining_scenarios: int,
        *,
        max_per_scenario_seconds: float = 240.0,
    ) -> float:
        rem = max(1, remaining_scenarios)
        fair_share = (self.remaining_seconds / rem) * 1.35
        return max(15.0, min(max_per_scenario_seconds, fair_share, self.remaining_seconds))

    def record_usage(
        self,
        model_name: str,
        prompt_tokens: int,
        completion_tokens: int,
    ) -> float:
        cost = estimate_cost_cny(model_name, prompt_tokens, completion_tokens)
        with self._lock:
            self._usage.calls += 1
            self._usage.prompt_tokens += max(0, prompt_tokens)
            self._usage.completion_tokens += max(0, completion_tokens)
            self._usage.spent_cny += cost
            self._usage.per_model_calls[model_name] = (
                self._usage.per_model_calls.get(model_name, 0) + 1
            )
        return cost

    def snapshot(self) -> dict[str, object]:
        with self._lock:
            return {
                "calls": self._usage.calls,
                "prompt_tokens": self._usage.prompt_tokens,
                "completion_tokens": self._usage.completion_tokens,
                "spent_cny": round(self._usage.spent_cny, 6),
                "max_budget_cny": self.max_budget_cny,
                "elapsed_seconds": round(self.elapsed_seconds, 2),
                "remaining_seconds": round(self.remaining_seconds, 2),
                "per_model_calls": dict(self._usage.per_model_calls),
            }
