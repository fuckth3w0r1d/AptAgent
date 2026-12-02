"""Global cost (CNY) and wall-clock time budget guard across all scenarios."""

from __future__ import annotations

import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field

from submission_agent.llm.catalog import estimate_cost_cny, safe_reasoning_effort

_LEGACY_EFFECTIVE_CNY = 2.85
_MAX_SCENARIO_SECONDS = 300.0
_EXPECTED_OUTPUT_TOKENS = {"none": 1200, "low": 2800, "medium": 4500, "high": 4500, "max": 4500}


@dataclass
class UsageSummary:
    calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    spent_cny: float = 0.0
    per_model_calls: dict[str, int] = field(default_factory=dict)

    def add(self, model_name: str, prompt_tokens: int, completion_tokens: int, cost: float) -> None:
        self.calls += 1
        self.prompt_tokens += prompt_tokens
        self.completion_tokens += completion_tokens
        self.spent_cny += cost
        self.per_model_calls[model_name] = self.per_model_calls.get(model_name, 0) + 1


@dataclass(frozen=True, eq=False, slots=True)
class CallReservation:
    """One in-flight request. Identical requests have distinct reservation handles."""

    model_name: str
    scenario_name: str | None
    prompt_tokens: int
    max_tokens: int
    cost_cny: float


class BudgetTracker:
    """Atomically admit estimated spend and record the full cost of dispatched calls."""

    def __init__(
        self,
        *,
        max_budget_cny: float = 3.0,
        total_time_limit_seconds: float = 3450.0,
        safety_margin_ratio: float = 0.95,
        scenario_count: int | None = None,
        auto_scale: bool = True,
        start_monotonic: float | None = None,
    ) -> None:
        self.max_budget_cny = max(0.0, float(max_budget_cny))
        ratio = min(1.0, max(0.0, float(safety_margin_ratio)))
        self.effective_budget_cny = self.max_budget_cny * ratio
        self._bounded_run = scenario_count is not None
        self._adaptive = self._bounded_run and auto_scale
        self._scenario_cap_cny = .45
        self._future_floor_cny = .04
        if scenario_count is None:
            # Standalone v7 callers retain their historic limits and expected-token holds.
            self.effective_budget_cny = min(_LEGACY_EFFECTIVE_CNY, self.effective_budget_cny)
        else:
            if self._adaptive:
                self._scenario_cap_cny = 1.35 if scenario_count <= 3 else 1.80
                self._future_floor_cny = .20
            # An explicit small total must still leave a usable share for the first case.
            self._future_floor_cny = min(self._future_floor_cny, self.effective_budget_cny / max(1, scenario_count))
        self.total_time_limit_seconds = max(1.0, float(total_time_limit_seconds))
        self._start_monotonic = time.monotonic() if start_monotonic is None else start_monotonic
        self._lock = threading.Lock()
        self._usage = UsageSummary()
        self._scenarios: defaultdict[str | None, UsageSummary] = defaultdict(UsageSummary)
        self._pending: set[CallReservation] = set()
        self._initial_scenario_seconds: float | None = None
        self._opening_scenarios: int | None = None

    @property
    def elapsed_seconds(self) -> float:
        return time.monotonic() - self._start_monotonic

    @property
    def remaining_seconds(self) -> float:
        return max(0.0, self.total_time_limit_seconds - self.elapsed_seconds)

    def seconds_per_remaining_scenario(self, remaining_scenarios: int) -> float:
        return self.remaining_seconds / max(1, remaining_scenarios)

    @property
    def spent_cny(self) -> float:
        with self._lock:
            return self._usage.spent_cny

    @property
    def remaining_cny(self) -> float:
        with self._lock:
            return self._available_locked()

    def _available_locked(
        self, scenario_name: str | None = None, limit: float | None = None, remaining_scenarios: int = 1,
    ) -> float:
        held = sum(r.cost_cny for r in self._pending)
        future_reserve = max(0, remaining_scenarios - 1) * self._future_floor_cny
        available = self.effective_budget_cny - self._usage.spent_cny - held - future_reserve
        if scenario_name is not None:
            limit = min(limit, self._scenario_cap_cny) if limit is not None else self._scenario_cap_cny
        if limit is not None:
            usage = self._scenarios.get(scenario_name)
            spent = usage.spent_cny if usage else 0.0
            scoped_held = sum(r.cost_cny for r in self._pending if r.scenario_name == scenario_name)
            available = min(available, limit - spent - scoped_held)
        return max(0.0, available)

    def scenario_spent_cny(self, scenario_name: str | None) -> float:
        with self._lock:
            usage = self._scenarios.get(scenario_name)
            return usage.spent_cny if usage else 0.0

    def scenario_calls(self, scenario_name: str | None) -> int:
        """Number of settled attempts, including conservatively charged failures."""
        with self._lock:
            usage = self._scenarios.get(scenario_name)
            return usage.calls if usage else 0

    def scenario_remaining_cny(
        self, scenario_name: str | None, scenario_budget_cny: float | None, *, remaining_scenarios: int = 1,
    ) -> float:
        with self._lock:
            return self._available_locked(scenario_name, scenario_budget_cny, remaining_scenarios)

    def can_spend(self, estimated_cny: float, *, min_remaining_seconds: float = 15.0) -> bool:
        if self.remaining_seconds < min_remaining_seconds:
            return False
        with self._lock:
            return max(0.0, estimated_cny) <= self._available_locked()

    def allocate_scenario_budget(
        self,
        remaining_scenarios: int,
        *,
        default_per_scenario_cny: float = 0.14,
    ) -> float:
        rem = max(1, remaining_scenarios)
        if default_per_scenario_cny <= 0:
            return 0.0
        with self._lock:
            available = self._available_locked()
            base = min(default_per_scenario_cny, available / rem)
            savings = available - rem * default_per_scenario_cny
            if self._adaptive:
                if self._opening_scenarios is None:
                    self._opening_scenarios = rem
                planned = min(default_per_scenario_cny, self.effective_budget_cny / self._opening_scenarios)
                used = self.effective_budget_cny - available
                savings = (self._opening_scenarios - rem) * planned - used
            after_future_reserve = available - (rem - 1) * self._future_floor_cny
            return max(0.0, min(base + max(0.0, savings), self._scenario_cap_cny, after_future_reserve))

    def allocate_scenario_time_seconds(
        self,
        remaining_scenarios: int,
        *,
        max_per_scenario_seconds: float = _MAX_SCENARIO_SECONDS,
    ) -> float:
        rem = max(1, remaining_scenarios)
        with self._lock:
            seconds = self.remaining_seconds
            fair_share = seconds / rem
            if self._initial_scenario_seconds is None:
                # The runner does the cohort scan before assigning the first scenario.
                self._initial_scenario_seconds = fair_share
            future_share = min(self._initial_scenario_seconds, fair_share)
            available = seconds - (rem - 1) * future_share
            return max(0.0, min(max_per_scenario_seconds, _MAX_SCENARIO_SECONDS, available))

    def reserve(
        self,
        model_name: str,
        prompt_tokens: int,
        max_tokens: int,
        *,
        reasoning_effort: str = "low",
        scenario_name: str | None = None,
        scenario_budget_cny: float | None = None,
        remaining_scenarios: int = 1,
        min_remaining_seconds: float = 15.0,
        prompt_token_bound: int | None = None,
    ) -> CallReservation | None:
        """For runner dispatches hold enough to settle even a timeout with no usage."""
        prompt_tokens = max(0, prompt_tokens)
        max_tokens = max(0, max_tokens)
        effort = safe_reasoning_effort(model_name, reasoning_effort)
        reserved_out = min(max_tokens, _EXPECTED_OUTPUT_TOKENS[effort])
        if self._bounded_run:
            reserved_out = max_tokens
            prompt_tokens = max(prompt_tokens, prompt_token_bound or 0)
        cost = estimate_cost_cny(model_name, prompt_tokens, reserved_out)
        with self._lock:
            available = self._available_locked(scenario_name, scenario_budget_cny, remaining_scenarios)
            if self.remaining_seconds < min_remaining_seconds or cost > available:
                return None
            reservation = CallReservation(model_name, scenario_name, prompt_tokens, max_tokens, cost)
            self._pending.add(reservation)
            return reservation

    def settle(
        self,
        reservation: CallReservation,
        *,
        prompt_tokens: int | None = None,
        completion_tokens: int | None = None,
    ) -> float:
        """Charge once, using the actual output limit if completion usage is unavailable."""
        with self._lock:
            if reservation not in self._pending:
                return 0.0
            cost = self._record_locked(
                reservation.model_name, reservation.scenario_name,
                reservation.prompt_tokens if prompt_tokens is None else prompt_tokens,
                reservation.max_tokens if completion_tokens is None else completion_tokens,
            )
            self._pending.remove(reservation)
            return cost

    def release(self, reservation: CallReservation) -> None:
        """Release an explicitly rejected request without charging it."""
        with self._lock:
            self._pending.discard(reservation)

    def record_usage(
        self,
        model_name: str,
        prompt_tokens: int,
        completion_tokens: int,
        *,
        scenario_name: str | None = None,
    ) -> float:
        """Record already-incurred usage. Network requests should reserve before dispatch."""
        with self._lock:
            return self._record_locked(model_name, scenario_name, prompt_tokens, completion_tokens)

    def _record_locked(
        self, model_name: str, scenario_name: str | None, prompt_tokens: int, completion_tokens: int,
    ) -> float:
        prompt_tokens = max(0, prompt_tokens)
        completion_tokens = max(0, completion_tokens)
        cost = estimate_cost_cny(model_name, prompt_tokens, completion_tokens)
        self._usage.add(model_name, prompt_tokens, completion_tokens, cost)
        self._scenarios[scenario_name].add(model_name, prompt_tokens, completion_tokens, cost)
        return cost

    def snapshot(self) -> dict[str, object]:
        with self._lock:
            return {
                "calls": self._usage.calls,
                "prompt_tokens": self._usage.prompt_tokens,
                "completion_tokens": self._usage.completion_tokens,
                "spent_cny": round(self._usage.spent_cny, 6),
                "reserved_cny": round(sum(r.cost_cny for r in self._pending), 6),
                "remaining_cny": round(self._available_locked(), 6),
                "max_budget_cny": self.max_budget_cny,
                "effective_budget_cny": self.effective_budget_cny,
                "elapsed_seconds": round(self.elapsed_seconds, 2),
                "remaining_seconds": round(self.remaining_seconds, 2),
                "per_model_calls": dict(self._usage.per_model_calls),
            }
