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
from submission_agent.llm.router import ModelRouter
from submission_agent.orchestration.ledger import InvestigationLedger
from submission_agent.schema import ScenarioPrediction
from submission_agent.tools.basket import EvidenceBasket
from submission_agent.tools.forensic_tools import ForensicToolbox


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
    remaining_scenarios_fn: Callable[[], int] | None = None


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
    draft_tactics: list[dict[str, Any]] = field(default_factory=list)
    tool_turns: int = 0
    from_triage_fallback: bool = False


@dataclass(slots=True)
class ChallengeOutcome:
    ran: bool = False
    verdict: str = ""
    conflict: bool = False
    confirmed_cids: list[str] = field(default_factory=list)
    exclude_pids: set[str] = field(default_factory=set)
    objections: list[str] = field(default_factory=list)
    summary: str = ""
    confidence: float = 0.0
    model: str = ""


@dataclass(slots=True)
class InvestigationState:
    ctx: ScenarioRunContext
    start_monotonic: float = field(default_factory=time.monotonic)
    scenario_deadline: float | None = None
    tier: int = 1
    ta_limit: int = 3
    max_physical_ids: int = 260
    max_clusters: int = 75
    max_events: int = 180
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
    blindspot_audited: bool = False
    blindspot_escalated: bool = False
    blindspot_lead_clusters: list[EntityCluster] = field(default_factory=list)
    blindspot_lead_pids: list[str] = field(default_factory=list)
    blindspot_summary: str = ""

    proposal: InvestigationProposal | None = None
    challenge: ChallengeOutcome = field(default_factory=ChallengeOutcome)
    cached_baseline_stats: str = ""
    cached_baseline_key: tuple[str, ...] = ()
    visible_adjudicator_pids: set[str] = field(default_factory=set)
    challenge_verdict_conflict: bool = False
    challenge_rejected_cids: list[str] = field(default_factory=list)

    final_clusters: list[EntityCluster] = field(default_factory=list)
    final_confirmed_ids: list[str] = field(default_factory=list)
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

    def remaining_seconds(self) -> float:
        rem_global = self.ctx.budget.remaining_seconds
        if self.scenario_deadline is None:
            return rem_global
        return max(0.0, min(rem_global, self.scenario_deadline - time.monotonic()))

    def current_remaining_scenarios(self) -> int:
        fn = self.ctx.remaining_scenarios_fn
        if fn is not None:
            try:
                return max(1, int(fn()))
            except Exception:
                pass
        return max(1, int(self.ctx.remaining_scenarios))

    def refresh_tier(self) -> int:
        workers = max(1, int(self.ctx.config.scenario_workers))
        global_tier = self.ctx.budget.execution_tier(
            self.current_remaining_scenarios(),
            scenario_workers=workers,
        )
        rem_b = self.remaining_budget()
        rem_s = self.remaining_seconds()
        if rem_s < 20.0 or rem_b < 0.01:
            local_tier = 4
        elif rem_s < 40.0 or rem_b < 0.03:
            local_tier = 3
        elif rem_b < 0.08:
            local_tier = 2
        else:
            local_tier = 1
        self.tier = max(global_tier, local_tier)
        return self.tier

    def remaining_budget(self) -> float:
        with self._lock:
            return max(0.0, self.rem_budget - self.reserved_scenario_cny)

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

    def record_llm_usage(self, cost_cny: float, *, calls: int = 1, released_reservation: float = 0.0) -> None:
        with self._lock:
            if released_reservation > 0.0:
                self.reserved_scenario_cny = max(0.0, self.reserved_scenario_cny - released_reservation)
            self.llm_calls += max(0, int(calls))
            if cost_cny > 0.0:
                self.spent_cny += cost_cny
                self.rem_budget = max(0.0, self.rem_budget - cost_cny)
