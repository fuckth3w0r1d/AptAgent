"""Lean Waterfall middleware chain for LLM and Tool execution guardrails.

Inspired by DeepSeek Harness's ``ctx.waterfall`` pattern, implemented in ~100
lines of plain Python without heavy framework machinery. Decouples budget/time
fuses, multi-model fallback routing, and trace recording from agent loops.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from submission_agent.harness.pruner import PrunedToolResult
from submission_agent.harness.tools import ForensicToolRegistry
from submission_agent.harness.trace import TraceRecorder
from submission_agent.llm.budget import BudgetTracker
from submission_agent.llm.catalog import estimate_cost_cny, safe_reasoning_effort
from submission_agent.llm.client import LLMResponse, OpenAICompatClient
from submission_agent.utils.logging_utils import get_logger

logger = get_logger("aptagent.harness")


def run_waterfall[ReqT, ResT](
    request: ReqT,
    middlewares: Sequence[Callable[[ReqT, Callable[[ReqT], ResT]], ResT]],
    terminal: Callable[[ReqT], ResT],
) -> ResT:
    """Execute ``middlewares`` around ``terminal`` in order via ``next(req)``."""

    def dispatch(index: int, req: ReqT) -> ResT:
        if index >= len(middlewares):
            return terminal(req)
        return middlewares[index](req, lambda nxt: dispatch(index + 1, nxt))

    return dispatch(0, request)


@dataclass(slots=True)
class LLMCallRequest:
    role: str  # "fast" | "strong"
    messages: list[dict[str, str]]
    preferred_models: list[str]
    available_models: list[str]
    reasoning_effort: str = "low"
    max_tokens: int = 1200
    temperature: float = 0.0
    scenario_budget_remaining_cny: float = 0.14
    step: int = 0
    selected_model: str | None = None


@dataclass(slots=True)
class ToolCallRequest:
    name: str
    args: dict[str, Any] = field(default_factory=dict)
    step: int = 0


class AgentHarness:
    """Composes waterfall guardrails around ``OpenAICompatClient`` and ``ForensicToolRegistry``."""

    def __init__(
        self,
        *,
        llm_client: OpenAICompatClient | None,
        tools: ForensicToolRegistry,
        budget: BudgetTracker,
        trace: TraceRecorder,
        scenario_budget_cny: float,
    ) -> None:
        self.llm_client = llm_client
        self.tools = tools
        self.budget = budget
        self.trace = trace
        self.scenario_budget_cny = max(0.0, float(scenario_budget_cny))
        self.scenario_spent_cny = 0.0
        self.llm_middlewares: list[
            Callable[[LLMCallRequest, Callable[[LLMCallRequest], LLMResponse | None]], LLMResponse | None]
        ] = [
            self._mw_trace_llm,
            self._mw_budget_and_time,
            self._mw_model_fallback,
        ]
        self.tool_middlewares: list[
            Callable[[ToolCallRequest, Callable[[ToolCallRequest], PrunedToolResult]], PrunedToolResult]
        ] = [
            self._mw_trace_tool,
        ]

    @property
    def scenario_budget_remaining_cny(self) -> float:
        return max(0.0, self.scenario_budget_cny - self.scenario_spent_cny)

    def call_llm(self, req: LLMCallRequest) -> LLMResponse | None:
        req.scenario_budget_remaining_cny = min(
            req.scenario_budget_remaining_cny,
            self.scenario_budget_remaining_cny,
        )
        return run_waterfall(req, self.llm_middlewares, self._terminal_llm)

    def call_tool(self, name: str, args: dict[str, Any] | None = None, *, step: int = 0) -> PrunedToolResult:
        req = ToolCallRequest(name=name, args=args or {}, step=step)
        return run_waterfall(req, self.tool_middlewares, self._terminal_tool)

    # ------------------------------------------------------------------
    # LLM middlewares
    # ------------------------------------------------------------------

    def _mw_trace_llm(
        self,
        req: LLMCallRequest,
        nxt: Callable[[LLMCallRequest], LLMResponse | None],
    ) -> LLMResponse | None:
        t0 = time.monotonic()
        resp = nxt(req)
        self.trace.record(
            "llm/call",
            {
                "role": req.role,
                "model": resp.model if resp else req.selected_model,
                "effort": resp.reasoning_effort if resp else req.reasoning_effort,
                "ok": resp is not None,
                "prompt_tokens": resp.prompt_tokens if resp else 0,
                "completion_tokens": resp.completion_tokens if resp else 0,
                "cost_cny": round(resp.cost_cny, 6) if resp else 0.0,
                "latency_s": round(time.monotonic() - t0, 3),
                "has_json": bool(resp and resp.raw_json is not None),
            },
            step=req.step,
        )
        return resp

    def _mw_budget_and_time(
        self,
        req: LLMCallRequest,
        nxt: Callable[[LLMCallRequest], LLMResponse | None],
    ) -> LLMResponse | None:
        if self.llm_client is None:
            return None
        if self.budget.remaining_seconds < 15.0 or self.budget.remaining_cny <= 0.0:
            logger.warning("Harness budget/time guard blocked LLM call (role=%s)", req.role)
            return None
        if req.scenario_budget_remaining_cny <= 0.0:
            logger.warning("Scenario budget exhausted; skipping LLM call (role=%s)", req.role)
            return None
        return nxt(req)

    def _mw_model_fallback(
        self,
        req: LLMCallRequest,
        nxt: Callable[[LLMCallRequest], LLMResponse | None],
    ) -> LLMResponse | None:
        avail = [m.strip().lower() for m in req.available_models if m.strip()]
        if not avail:
            return None
        avail_set = set(avail)
        ordered = [m.strip().lower() for m in req.preferred_models if m.strip().lower() in avail_set]
        for m in avail:
            if m not in ordered:
                ordered.append(m)

        approx_in = max(100, sum(len(msg.get("content", "")) for msg in req.messages) // 3)
        for candidate in ordered:
            est_cost = estimate_cost_cny(candidate, approx_in, req.max_tokens)
            if est_cost > req.scenario_budget_remaining_cny:
                continue
            req.selected_model = candidate
            req.reasoning_effort = safe_reasoning_effort(candidate, req.reasoning_effort)
            resp = nxt(req)
            if resp is not None:
                self.scenario_spent_cny += resp.cost_cny
                return resp
        return None

    def _terminal_llm(self, req: LLMCallRequest) -> LLMResponse | None:
        if self.llm_client is None or not req.selected_model:
            return None
        return self.llm_client.chat_completion(
            model=req.selected_model,
            messages=req.messages,
            reasoning_effort=req.reasoning_effort,
            max_tokens=req.max_tokens,
            temperature=req.temperature,
            scenario_budget_remaining_cny=req.scenario_budget_remaining_cny,
        )

    # ------------------------------------------------------------------
    # Tool middlewares
    # ------------------------------------------------------------------

    def _mw_trace_tool(
        self,
        req: ToolCallRequest,
        nxt: Callable[[ToolCallRequest], PrunedToolResult],
    ) -> PrunedToolResult:
        t0 = time.monotonic()
        res = nxt(req)
        self.trace.record(
            "tool/call",
            {
                "tool": req.name,
                "args": req.args,
                "total_items": res.total_items,
                "kept_items": res.kept_items,
                "truncated": res.truncated,
                "chars": len(res.text),
                "latency_s": round(time.monotonic() - t0, 3),
            },
            step=req.step,
        )
        return res

    def _terminal_tool(self, req: ToolCallRequest) -> PrunedToolResult:
        return self.tools.execute(req.name, req.args)
