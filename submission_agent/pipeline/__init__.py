"""Pluggable end-to-end scenario analysis pipelines."""

from submission_agent.pipeline.base import AnalyzerRegistry, BaseAnalyzer, ScenarioRunContext
from submission_agent.pipeline.hybrid import HybridAnalyzer
from submission_agent.pipeline.investigative import InvestigativeAgentAnalyzer
from submission_agent.pipeline.legacy_keyword import LegacyKeywordAnalyzer

__all__ = [
    "AnalyzerRegistry",
    "BaseAnalyzer",
    "HybridAnalyzer",
    "InvestigativeAgentAnalyzer",
    "LegacyKeywordAnalyzer",
    "ScenarioRunContext",
]
