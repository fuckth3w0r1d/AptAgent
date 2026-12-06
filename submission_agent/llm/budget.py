from __future__ import annotations

import threading
import time
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass, field

from submission_agent.llm.catalog import estimate_cost_cny


@dataclass
class UsageSummary:
    calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    spent_cny: float = 0.0
    reserved_cny: float = 0.0
    per_model_calls: dict[str, int] = field(default_factory=dict)


class BudgetTracker:
    def __init__(
        self,
        *,
        max_budget_cny: float = 3.0,
        total_time_limit_seconds: float = 3300.0,
        safety_margin_ratio: float = 0.92,
        effective_budget_override: float | None = None,
        hard_fuse_cny: float | None = None,
    ) -> None:
        self.max_budget_cny = max(0.0, float(max_budget_cny))
        self.safety_margin_ratio = max(0.5, min(1.0, float(safety_margin_ratio)))
        default_eff = self.max_budget_cny * self.safety_margin_ratio
        self.effective_budget_cny = (
            max(0.0, min(self.max_budget_cny, float(effective_budget_override)))
            if effective_budget_override is not None
            else default_eff
        )
        default_fuse = min(self.max_budget_cny, max(self.effective_budget_cny, self.max_budget_cny * 0.975))
        self.hard_fuse_cny = (
            max(self.effective_budget_cny, min(self.max_budget_cny, float(hard_fuse_cny)))
            if hard_fuse_cny is not None
            else default_fuse
        )
        self.total_time_limit_seconds = max(1.0, float(total_time_limit_seconds))
        self._start_monotonic = time.monotonic()
        self._lock = threading.Lock()
        self._usage = UsageSummary()
        self._scenario_spent: dict[str, float] = defaultdict(float)
        self._remote_exhausted = False

    def mark_remote_budget_exhausted(self) -> None:
        with self._lock:
            self._remote_exhausted = True

    @property
    def deadline_monotonic(self) -> float:
        return self._start_monotonic + self.total_time_limit_seconds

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
    def reserved_cny(self) -> float:
        with self._lock:
            return self._usage.reserved_cny

    @property
    def gross_remaining_cny(self) -> float:
        with self._lock:
            if self._remote_exhausted:
                return 0.0
            return max(0.0, self.effective_budget_cny - self._usage.spent_cny)

    @property
    def remaining_cny(self) -> float:
        with self._lock:
            if self._remote_exhausted:
                return 0.0
            committed = self._usage.spent_cny + self._usage.reserved_cny
            return max(0.0, self.effective_budget_cny - committed)

    def compute_uncommitted_pool(
        self,
        active_allocs: Mapping[str, float],
        *,
        unstarted_scenarios: int,
        scenario_workers: int = 1,
    ) -> float:
        unstarted = max(1, int(unstarted_scenarios))
        workers = max(1, int(scenario_workers))
        with self._lock:
            if self._remote_exhausted:
                return 0.0
            gross_remaining = max(0.0, self.effective_budget_cny - self._usage.spent_cny)
            if gross_remaining <= 0.0:
                return 0.0
            active_net_unspent = sum(
                max(0.0, float(alloc) - self._scenario_spent.get(aname, 0.0))
                for aname, alloc in active_allocs.items()
            )
            pool = max(0.0, gross_remaining - active_net_unspent * 0.75)
            if unstarted <= workers:
                tail_floor = gross_remaining * (unstarted / (unstarted + len(active_allocs)))
                pool = max(pool, tail_floor)
            return min(gross_remaining, pool)

    def scenario_spent_cny(self, scenario_name: str) -> float:
        if not scenario_name:
            return 0.0
        with self._lock:
            return self._scenario_spent.get(scenario_name, 0.0)

    def is_hard_fused(self) -> bool:
        with self._lock:
            if self._remote_exhausted:
                return True
            return (self._usage.spent_cny + self._usage.reserved_cny) >= self.hard_fuse_cny

    def reserve(
        self,
        estimated_cny: float,
        *,
        min_remaining_seconds: float = 15.0,
    ) -> float | None:
        if self.remaining_seconds < min_remaining_seconds:
            return None
        est = max(0.0, float(estimated_cny))
        with self._lock:
            if self._remote_exhausted:
                return None
            committed = self._usage.spent_cny + self._usage.reserved_cny
            if committed >= self.hard_fuse_cny or (committed + est) > self.effective_budget_cny:
                return None
            self._usage.reserved_cny += est
            return est

    def release(self, reserved_cny: float) -> None:
        rel = max(0.0, float(reserved_cny))
        if rel <= 0.0:
            return
        with self._lock:
            self._usage.reserved_cny = max(0.0, self._usage.reserved_cny - rel)

    def settle(
        self,
        reserved_cny: float,
        model_name: str,
        prompt_tokens: int,
        completion_tokens: int,
        *,
        scenario_name: str = "",
    ) -> float:
        cost = estimate_cost_cny(model_name, prompt_tokens, completion_tokens)
        rel = max(0.0, float(reserved_cny))
        with self._lock:
            self._usage.reserved_cny = max(0.0, self._usage.reserved_cny - rel)
            self._usage.calls += 1
            self._usage.prompt_tokens += max(0, prompt_tokens)
            self._usage.completion_tokens += max(0, completion_tokens)
            self._usage.spent_cny += cost
            if scenario_name:
                self._scenario_spent[scenario_name] += cost
            self._usage.per_model_calls[model_name] = (
                self._usage.per_model_calls.get(model_name, 0) + 1
            )
        return cost

    def allocate_scenario_budget(
        self,
        remaining_scenarios: int,
        *,
        default_per_scenario_cny: float = 1.00,
        tail_reserve_per_scenario: float = 0.25,
        max_per_scenario_cny: float | None = None,
        available_pool_cny: float | None = None,
        scenario_workers: int = 1,
        complexity_weight: float = 1.0,
    ) -> float:
        rem = max(1, int(remaining_scenarios))
        if available_pool_cny is not None:
            rem_cny = min(self.gross_remaining_cny, max(0.0, float(available_pool_cny)))
        else:
            rem_cny = self.remaining_cny
        if rem_cny <= 0.0:
            return 0.0
        fair_share = rem_cny / rem
        tail_reserve = tail_reserve_per_scenario * max(0, rem - 1)
        pool_cap = max(fair_share, rem_cny - tail_reserve)
        hard_cap = (
            max(0.0, float(max_per_scenario_cny))
            if max_per_scenario_cny is not None
            else max(max(0.0, float(default_per_scenario_cny)), 1.35)
        )
        workers = max(1, int(scenario_workers))
        weight = max(0.35, min(1.45, float(complexity_weight)))
        burst_mult = 1.0 if rem <= workers else min(1.25, 1.18 * weight)
        target_share = fair_share * burst_mult
        return max(
            0.0,
            min(rem_cny, pool_cap, target_share, hard_cap),
        )

    def allocate_scenario_time_seconds(
        self,
        remaining_scenarios: int,
        *,
        scenario_workers: int = 1,
        max_per_scenario_seconds: float = 380.0,
    ) -> float:
        rem = max(1, int(remaining_scenarios))
        workers = max(1, int(scenario_workers))
        fair_share = (self.remaining_seconds * workers / rem) * 1.45
        return max(15.0, min(max_per_scenario_seconds, fair_share, self.remaining_seconds))

    def execution_tier(
        self,
        remaining_scenarios: int,
        *,
        scenario_workers: int = 1,
    ) -> int:
        rem = max(1, int(remaining_scenarios))
        workers = max(1, int(scenario_workers))
        rem_s = self.remaining_seconds
        avg_cny = self.gross_remaining_cny / rem
        eff_time = (rem_s * workers) / rem
        if rem_s < 20.0 or avg_cny < 0.03 or eff_time < 25.0:
            return 4
        if avg_cny < 0.10 or eff_time < 65.0:
            return 3
        if avg_cny < 0.25 or eff_time < 140.0:
            return 2
        return 1

    def snapshot(self) -> dict[str, object]:
        with self._lock:
            return {
                "calls": self._usage.calls,
                "prompt_tokens": self._usage.prompt_tokens,
                "completion_tokens": self._usage.completion_tokens,
                "spent_cny": round(self._usage.spent_cny, 6),
                "reserved_cny": round(self._usage.reserved_cny, 6),
                "max_budget_cny": self.max_budget_cny,
                "effective_budget_cny": round(self.effective_budget_cny, 4),
                "elapsed_seconds": round(self.elapsed_seconds, 2),
                "remaining_seconds": round(self.remaining_seconds, 2),
                "per_model_calls": dict(self._usage.per_model_calls),
            }
