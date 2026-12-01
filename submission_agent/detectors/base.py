"""Base abstractions and registry for pluggable security detectors."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from submission_agent.schema import CandidateHit, NormalizedEvent


@dataclass(slots=True)
class DetectionContext:
    """Shared context passed to detectors during a scenario scan."""

    scenario_name: str
    config: dict[str, Any] = field(default_factory=dict)
    total_events: int = 0


class BaseDetector(ABC):
    """Interface for streaming or two-pass scenario detectors.

    Subclasses can evaluate events immediately in :meth:`process_event` and/or
    accumulate lightweight statistics and emit delayed hits in :meth:`finalize`.
    """

    name: str = "base"

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        self.config = config or {}

    def process_event(
        self,
        event: NormalizedEvent,
        context: DetectionContext,
    ) -> list[CandidateHit]:
        """Inspect a single event during the streaming pass."""
        return []

    def finalize(self, context: DetectionContext) -> list[CandidateHit]:
        return []

    def evaluate_store(self, store: Any, context: DetectionContext) -> list[CandidateHit]:
        return []

    @abstractmethod
    def reset(self) -> None:
        """Reset per-scenario state before analyzing a new scenario."""


class DetectorRegistry:
    """Global registry enabling config-driven detector composition."""

    _registry: dict[str, type[BaseDetector]] = {}

    @classmethod
    def register(cls, name: str):
        def decorator(detector_cls: type[BaseDetector]) -> type[BaseDetector]:
            cls._registry[name] = detector_cls
            detector_cls.name = name
            return detector_cls

        return decorator

    @classmethod
    def create(cls, name: str, config: dict[str, Any] | None = None) -> BaseDetector:
        if name not in cls._registry:
            available = ", ".join(sorted(cls._registry))
            raise KeyError(f"Unknown detector {name!r}. Available: [{available}]")
        return cls._registry[name](config=config)

    @classmethod
    def available(cls) -> list[str]:
        return sorted(cls._registry)
