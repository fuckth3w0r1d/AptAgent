from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from submission_agent.config import PipelineConfig, RuntimeEnv
from submission_agent.env.baseline import CrossScenarioBaseline
from submission_agent.env.graph_builder import EntityCluster, ScenarioEntityGraph
from submission_agent.llm.budget import BudgetTracker
from submission_agent.llm.client import OpenAICompatClient
from submission_agent.llm.router import ModelRouter, StructuredCallResult, is_flash_model, model_family
from submission_agent.orchestration.ledger import InvestigationLedger
from submission_agent.schema import ScenarioPrediction
from submission_agent.tools.basket import EvidenceBasket
from submission_agent.tools.forensic_tools import ForensicToolbox


DECISION_BUDGET_FLOOR = 0.35


def decision_reserve(remaining: float, *, cheapest_call: float = 0.0) -> float:
    """Keep two thirds for downstream decisions, up to the normal decision reserve."""
    return min(DECISION_BUDGET_FLOOR, remaining * 2 / 3, max(0.0, remaining - cheapest_call))


def call_failure_status(result: StructuredCallResult) -> str:
    error = result.error.lower()
    if any(reason in error for reason in ("timeout", "timed out", "timed_out", "deadline", "insufficient_time")):
        return "timed_out"
    if result.response is not None or "budget_exhausted" in error:
        return "unsupported"
    return "provider_failed"


def _fund_estimates(estimates: list[float], available: float) -> list[float]:
    budgets = [0.0] * len(estimates)
    admitted: list[int] = []
    for idx, estimate in enumerate(estimates):
        if 0.0 < estimate <= available + 1e-12:
            budgets[idx] = estimate
            available = max(0.0, available - estimate)
            admitted.append(idx)
    if admitted:
        headroom = available / len(admitted)
        for idx in admitted:
            budgets[idx] += headroom
    return budgets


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
    scenario_deadline: float | None = None
    cache_dir: Path | None = None
    trace_dir: Path | None = None
    cross_scenario_baseline: CrossScenarioBaseline | None = None
    remaining_scenarios: int = 1
    prebuilt_graph: ScenarioEntityGraph | None = None
    prebuilt_graph_seconds: float = 0.0
    checkpoint_prediction: ScenarioPrediction | None = None


@dataclass(slots=True)
class TriageOutcome:
    status: str = "unrun"
    attack_votes: int = 0
    benign_votes: int = 0
    total_valid: int = 0
    consensus_clusters: list[EntityCluster] = field(default_factory=list)
    lead_cluster_ids: list[str] = field(default_factory=list)
    summary: str = ""
    confidence: float = 0.8


@dataclass(slots=True)
class InvestigationProposal:
    verdict: str = "benign"
    confirmed_clusters: list[EntityCluster] = field(default_factory=list)
    extra_pids: list[str] = field(default_factory=list)
    excluded_pids: set[str] = field(default_factory=set)
    attack_summary: str = ""
    confidence: float = 0.8
    tool_turns: int = 0
    from_triage_fallback: bool = False
    draft_tactics: list[dict[str, Any]] = field(default_factory=list)


@dataclass(slots=True)
class ChallengeOutcome:
    ran: bool = False
    verdict: str = "uphold"
    risk_level: str = "low"
    objections: list[str] = field(default_factory=list)
    suspect_benign_clusters: list[str] = field(default_factory=list)
    confidence: float = 0.0
    model: str = ""
    exclude_event_aliases: list[str] = field(default_factory=list)
    exclude_pids: set[str] = field(default_factory=set)
    conflict: bool = False


@dataclass(slots=True)
class InvestigationState:
    ctx: ScenarioRunContext
    start_monotonic: float = field(default_factory=time.monotonic)
    scenario_deadline: float | None = None
    tier: int = 1
    ta_limit: int = 3
    max_physical_ids: int = 260
    max_clusters: int = 75
    max_events: int = 140
    min_time_for_llm: float = 20.0
    can_use_llm: bool = False

    graph: ScenarioEntityGraph | None = None
    graph_seconds: float = 0.0
    graph_failed: bool = False
    graph_error: str = ""
    basket: EvidenceBasket | None = None
    toolbox: ForensicToolbox | None = None
    router: ModelRouter | None = None
    ledger: InvestigationLedger = field(default_factory=InvestigationLedger)

    is_compact: bool = False
    initial_clusters: list[EntityCluster] = field(default_factory=list)
    strong_signal_clusters: list[EntityCluster] = field(default_factory=list)
    deterministic_clusters: list[EntityCluster] = field(default_factory=list)
    checkpoint_prediction: ScenarioPrediction | None = None

    triage: TriageOutcome = field(default_factory=TriageOutcome)
    node_outcomes: dict[str, str] = field(default_factory=dict)
    blindspot_audited: bool = False
    blindspot_escalated: bool = False
    blindspot_lead_clusters: list[EntityCluster] = field(default_factory=list)
    blindspot_lead_pids: list[str] = field(default_factory=list)
    blindspot_summary: str = ""

    proposal: InvestigationProposal | None = None
    challenge: ChallengeOutcome = field(default_factory=ChallengeOutcome)

    final_clusters: list[EntityCluster] = field(default_factory=list)
    final_confirmed_ids: list[str] = field(default_factory=list)
    expanded_extra: list[str] = field(default_factory=list)
    excluded_pids: set[str] = field(default_factory=set)
    final_excluded_count: int = 0
    final_extra_count: int = 0
    cohesion_pruned_hosts: list[str] = field(default_factory=list)
    adjudicate_meta: dict[str, Any] = field(default_factory=dict)
    ta_map: dict[str, list[str]] = field(default_factory=dict)
    ta_meta: dict[str, Any] = field(default_factory=dict)

    final_prediction: ScenarioPrediction | None = None
    mode: str = ""
    llm_calls: int = 0
    spent_cny: float = 0.0
    rem_budget: float = 0.0
    reserved_scenario_cny: float = 0.0
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def counterevidence_covers_checkpoint(self, cited_pids: set[str]) -> bool:
        checkpoint = self.checkpoint_prediction
        return checkpoint is None or cited_pids.issuperset(checkpoint.physical_id_set)

    def remaining_seconds(self) -> float:
        rem_global = self.ctx.budget.remaining_seconds
        if self.scenario_deadline is None:
            return rem_global
        return max(0.0, min(rem_global, self.scenario_deadline - time.monotonic()))

    def refresh_tier(self) -> int:
        workers = max(1, int(self.ctx.config.scenario_workers))
        global_tier = self.ctx.budget.execution_tier(
            self.ctx.remaining_scenarios,
            scenario_workers=workers,
        )
        rem_b = self.remaining_budget()
        rem_s = self.remaining_seconds()
        if rem_s < 20.0 or rem_b < 0.02:
            local_tier = 4
        elif rem_s < 40.0 or rem_b < 0.06:
            local_tier = 3
        elif rem_b < 0.14:
            local_tier = 2
        else:
            local_tier = 1
        self.tier = max(global_tier, local_tier)
        return self.tier

    def remaining_budget(self) -> float:
        with self._lock:
            return max(0.0, self.rem_budget - self.reserved_scenario_cny)

    def budget_before_decision(self) -> float:
        remaining = self.remaining_budget()
        return remaining - decision_reserve(remaining)

    def compute_panel_slot_budgets(self, num_slots: int, *, reserve_for_later: float = 0.0) -> list[float]:
        """Split one scenario-budget snapshot into independent call ceilings."""
        if num_slots <= 0:
            return []
        available = max(0.0, self.remaining_budget() - max(0.0, reserve_for_later))
        return [available / num_slots] * num_slots

    def plan_panel_budgets(self, estimates: list[float], *, reserve_for_later: float = 0.0) -> list[float]:
        """Fund calls in priority order, then split the retry allowance among admitted calls."""
        available, = self.compute_panel_slot_budgets(1, reserve_for_later=reserve_for_later)
        return _fund_estimates(estimates, available)

    def plan_model_panel(
        self, role: str, models: list[str], estimate: Callable[[int, str], float],
        *, core_slots: int, reserve_for_later: float = 0.0,
        slot_routers: dict[int, ModelRouter] | None = None,
    ) -> list[tuple[int, str, float]]:
        """Admit the core families before optional repeat votes, preserving original view indices."""
        if self.router is None:
            return []
        available, = self.compute_panel_slot_budgets(1, reserve_for_later=reserve_for_later)
        remaining = available
        choices: dict[int, tuple[str, float]] = {}
        slot_routers = slot_routers or {}

        def fallback(idx: int, model: str) -> str | None:
            router = slot_routers.get(idx, self.router)
            return router.pick_fallback_model(role, model, strong_tier=idx in slot_routers)

        for idx, model in enumerate(models):
            if not model:
                continue
            if model in models[:idx] and not is_flash_model(model):
                model = fallback(idx, model)
                if not model:
                    continue
            choices[idx] = model, estimate(idx, model)

        families: set[str] = set()
        core: list[int] = []
        for idx, (model, _) in choices.items():
            family = model_family(model)
            if family not in families and len(core) < core_slots:
                families.add(family)
                core.append(idx)
        order = core + [idx for idx in choices if idx not in core]
        cheapest = {idx: choices[idx] for idx in core}
        if sum(cost for _, cost in cheapest.values()) > remaining:
            for idx in core:
                model, cost = choices[idx]
                alternate = fallback(idx, model)
                if alternate:
                    alt_cost = estimate(idx, alternate)
                    if alt_cost < cost:
                        cheapest[idx] = alternate, alt_cost

        for pos, idx in enumerate(core):
            model, cost = choices[idx]
            needed = sum(cheapest[later][1] for later in core[pos + 1:])
            if cost + needed > remaining:
                model, cost = cheapest[idx]
                choices[idx] = model, cost
            if cost <= remaining:
                remaining -= cost
        budgets = _fund_estimates([choices[idx][1] for idx in order], available)
        return sorted((idx, choices[idx][0], cap) for idx, cap in zip(order, budgets, strict=True) if cap)

    def reserve_scenario_budget(self, amount_cny: float) -> float:
        amt = max(0.0, float(amount_cny))
        with self._lock:
            avail = max(0.0, self.rem_budget - self.reserved_scenario_cny)
            if amt > avail:
                return 0.0
            self.reserved_scenario_cny += amt
            return amt

    def reserve_up_to(self, amount_cny: float) -> float:
        amt = max(0.0, float(amount_cny))
        if amt <= 0.0:
            return 0.0
        with self._lock:
            avail = max(0.0, self.rem_budget - self.reserved_scenario_cny)
            take = min(amt, avail)
            self.reserved_scenario_cny += take
            return take

    def release_scenario_budget(self, amount_cny: float) -> None:
        amt = max(0.0, float(amount_cny))
        if amt <= 0.0:
            return
        with self._lock:
            self.reserved_scenario_cny = max(0.0, self.reserved_scenario_cny - amt)

    def call_model(self, *, router: ModelRouter | None = None, **kwargs: Any) -> StructuredCallResult:
        router = router or self.router
        assert router is not None
        try:
            result = router.call_structured(**kwargs)
        except TimeoutError as err:
            return StructuredCallResult(ok=False, error=f"timeout: {err}")
        except (OSError, RuntimeError) as err:
            return StructuredCallResult(ok=False, error=f"{type(err).__name__}: {err}")
        self.record_llm_usage(result.cost_cny, calls=int(result.response is not None))
        return result

    def record_llm_usage(self, cost_cny: float, *, calls: int = 1, released_reservation: float = 0.0) -> None:
        with self._lock:
            if released_reservation > 0.0:
                self.reserved_scenario_cny = max(0.0, self.reserved_scenario_cny - released_reservation)
            self.llm_calls += max(0, int(calls))
            if cost_cny > 0.0:
                self.spent_cny += cost_cny
                self.rem_budget = max(0.0, self.rem_budget - cost_cny)
