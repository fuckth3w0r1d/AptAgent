"""Lean dsh-inspired agent harness: trace, deterministic pruner, DFIR tools, waterfall middleware."""

from submission_agent.harness.middleware import (
    AgentHarness,
    LLMCallRequest,
    ToolCallRequest,
    run_waterfall,
)
from submission_agent.harness.pruner import PrunedToolResult, ToolResultPruner
from submission_agent.harness.tools import ForensicToolRegistry, ToolSpec
from submission_agent.harness.trace import TraceRecorder

__all__ = [
    "AgentHarness",
    "ForensicToolRegistry",
    "LLMCallRequest",
    "PrunedToolResult",
    "ToolCallRequest",
    "ToolResultPruner",
    "ToolSpec",
    "TraceRecorder",
    "run_waterfall",
]
