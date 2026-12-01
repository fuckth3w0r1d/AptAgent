"""Lean Waterfall middleware chain for LLM and Tool execution guardrails."""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from submission_agent.harness.pruner import PrunedToolResult
from submission_agent.harness.tools import ForensicToolRegistry
from submission_agent.harness.trace import TraceRecorder
from submission_agent.llm.budget import BudgetTracker
from submission_agent.llm.catalog import estimate_cost_cny, get_model_spec, safe_reasoning_effort
from submission_agent.llm.client import LLMResponse, OpenAICompatClient
from submission_agent.utils.logging_utils import get_logger

logger = get_logger("aptagent.harness")


def run_waterfall[ReqT, ResT](
    request: ReqT,
    middlewares: Sequence[Callable[[ReqT, Callable[[ReqT], ResT]], ResT]],
    terminal: Callable[[ReqT], ResT],
) -> ResT:
    def dispatch(index: int, req: ReqT) -> ResT:
        if index >= len(middlewares):
            return terminal(req)
        return middlewares[index](req, lambda nxt: dispatch(index + 1, nxt))

    return dispatch(0, request)


@dataclass(slots=True)
class LLMCallRequest:
    role: str
    messages: list[dict[str, str]]
    preferred_models: list[str]
    available_models: list[str]
    reasoning_effort: str = "low"
    model_reasoning_effort: dict[str, str] = field(default_factory=dict)
    max_tokens: int = 2400
    temperature: float | None = 0.0
    scenario_budget_remaining_cny: float = 0.14
    step: int = 0
    selected_model: str | None = None
    selected_effort: str | None = None
    max_wait_seconds: float | None = None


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
        scenario_time_limit_seconds: float | None = None,
    ) -> None:
        self.llm_client = llm_client
        self.tools = tools
        self.budget = budget
        self.trace = trace
        self.scenario_budget_cny = max(0.0, float(scenario_budget_cny))
        self.scenario_spent_cny = 0.0
        self._scenario_deadline = (
            time.monotonic() + float(scenario_time_limit_seconds)
            if scenario_time_limit_seconds is not None
            else None
        )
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

    @property
    def scenario_time_remaining_seconds(self) -> float:
        if self._scenario_deadline is None:
            return self.budget.remaining_seconds
        return max(0.0, min(self.budget.remaining_seconds, self._scenario_deadline - time.monotonic()))

    def call_llm(self, req: LLMCallRequest) -> LLMResponse | None:
        req.scenario_budget_remaining_cny = min(
            req.scenario_budget_remaining_cny,
            self.scenario_budget_remaining_cny,
        )
        req.max_wait_seconds = self.scenario_time_remaining_seconds
        return run_waterfall(req, self.llm_middlewares, self._terminal_llm)

    def call_tool(self, name: str, args: dict[str, Any] | None = None, *, step: int = 0) -> PrunedToolResult:
        req = ToolCallRequest(name=name, args=args or {}, step=step)
        return run_waterfall(req, self.tool_middlewares, self._terminal_tool)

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
                "effort": resp.reasoning_effort if resp else (req.selected_effort or req.reasoning_effort),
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
            logger.warning("Global budget/time guard blocked LLM call (role=%s)", req.role)
            return None
        if self.scenario_time_remaining_seconds < 8.0:
            logger.warning("Scenario time slice exhausted; skipping LLM call (role=%s)", req.role)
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
        avail = [m.strip() for m in req.available_models if m.strip()]
        if not avail:
            return None
        exact_map = {m.lower(): m for m in avail}
        base_map: dict[str, str] = {}
        for m in avail:
            base_map.setdefault(m.lower().rsplit("/", 1)[-1], m)

        ordered: list[str] = []
        seen_ord: set[str] = set()
        for pref in req.preferred_models:
            key = pref.strip().lower()
            matched = exact_map.get(key) or base_map.get(key.rsplit("/", 1)[-1])
            if matched and matched not in seen_ord:
                seen_ord.add(matched)
                ordered.append(matched)

        fallback_models = sorted(
            (m for m in dict.fromkeys(avail) if m not in seen_ord),
            key=lambda m: (
                get_model_spec(m).input_cny_per_million + get_model_spec(m).output_cny_per_million
            ),
        )
        unavailable = getattr(self.llm_client, "unavailable_models", ())
        healthy_preferred = [m for m in ordered if m.lower() not in unavailable]
        candidates = healthy_preferred if healthy_preferred else [
            m for m in fallback_models if m.lower() not in unavailable
        ]

        approx_in = max(100, sum(len(msg.get("content", "")) for msg in req.messages) // 3)
        base_effort = req.reasoning_effort
        per_model_map = {k.strip().lower(): v for k, v in req.model_reasoning_effort.items()}

        for candidate in candidates:
            cand_low = candidate.lower()
            desired = per_model_map.get(
                cand_low,
                per_model_map.get(cand_low.rsplit("/", 1)[-1], base_effort),
            )
            eff = safe_reasoning_effort(candidate, desired)
            effort_out_cap = 4200 if eff in {"high", "max"} else (2400 if eff == "medium" else 1400)
            est_cost = estimate_cost_cny(candidate, approx_in, min(req.max_tokens, effort_out_cap))
            if est_cost > req.scenario_budget_remaining_cny:
                if eff in {"high", "max", "medium"}:
                    eff = safe_reasoning_effort(candidate, "low")
                    est_cost = estimate_cost_cny(candidate, approx_in, min(req.max_tokens, 1400))
                if est_cost > req.scenario_budget_remaining_cny:
                    continue
            req.selected_model = candidate
            req.selected_effort = eff
            req.max_wait_seconds = self.scenario_time_remaining_seconds
            if req.max_wait_seconds < 8.0:
                return None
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
            reasoning_effort=req.selected_effort or req.reasoning_effort,
            max_tokens=req.max_tokens,
            temperature=req.temperature,
            scenario_budget_remaining_cny=req.scenario_budget_remaining_cny,
            max_wait_seconds=req.max_wait_seconds,
        )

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
