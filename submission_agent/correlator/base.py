"""Base abstractions and compact cross-source correlation index."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from submission_agent.schema import AttackChain, CandidateHit, NormalizedEvent


@dataclass(frozen=True, slots=True)
class CompactEventRef:
    """Memory-compact reference kept during streaming for fast cross-source lookup."""

    physical_id: str
    timestamp: float | None
    source_type: str
    event_type: str
    action: str


class CorrelationIndex:
    """Lightweight inverted index over ``(host, pid)`` and ``uid`` across log sources.

    Enables O(1) lookup of cross-source sibling records (e.g., eCAR + Sysmon +
    Windows Security logging the same process/action, or Zeek conn/ssl/files/x509
    sharing a connection UID) without retaining all 400k raw events in memory.
    """

    def __init__(self) -> None:
        self.by_host_pid: dict[tuple[str, str], list[CompactEventRef]] = defaultdict(list)
        self.by_uid: dict[str, list[CompactEventRef]] = defaultdict(list)

    def add(self, event: NormalizedEvent) -> None:
        compact = CompactEventRef(
            physical_id=event.physical_id,
            timestamp=event.timestamp,
            source_type=event.source_type,
            event_type=event.event_type,
            action=event.action,
        )
        if event.host and event.pid and event.pid not in {"0", "4"}:
            self.by_host_pid[(event.host, event.pid)].append(compact)
        if event.uid and len(event.uid) >= 8 and event.source_type.startswith("zeek_"):
            self.by_uid[event.uid].append(compact)

    def find_cross_source_siblings(
        self,
        seed: NormalizedEvent,
        *,
        window_seconds: float = 5.0,
        max_results: int = 6,
    ) -> list[CompactEventRef]:
        """Return closely aligned cross-source records for a confirmed seed event."""
        results: list[CompactEventRef] = []
        seen: set[str] = {seed.physical_id}

        # 1. Exact Zeek connection UID match across zeek_* streams
        if seed.uid and seed.uid in self.by_uid:
            for item in self.by_uid[seed.uid]:
                if item.physical_id in seen:
                    continue
                if _within_window(seed.timestamp, item.timestamp, window_seconds * 4):
                    seen.add(item.physical_id)
                    results.append(item)
                    if len(results) >= max_results:
                        return results

        # 2. Exact (host, pid) cross-source mirror within a tight timestamp window
        if seed.host and seed.pid and (seed.host, seed.pid) in self.by_host_pid:
            candidates = self.by_host_pid[(seed.host, seed.pid)]
            # Skip ultra-noisy long-lived system PIDs to protect P_ID precision
            if len(candidates) <= 40:
                scored: list[tuple[float, CompactEventRef]] = []
                for item in candidates:
                    if item.physical_id in seen:
                        continue
                    if not _within_window(seed.timestamp, item.timestamp, window_seconds):
                        continue
                    # Prioritize different source types (e.g. ecar <-> sysmon <-> win_security)
                    source_bonus = 0.0 if item.source_type != seed.source_type else 1.0
                    dt = (
                        abs(seed.timestamp - item.timestamp)
                        if (seed.timestamp is not None and item.timestamp is not None)
                        else window_seconds
                    )
                    scored.append((source_bonus * 100.0 + dt, item))
                scored.sort(key=lambda pair: pair[0])
                for _, item in scored:
                    seen.add(item.physical_id)
                    results.append(item)
                    if len(results) >= max_results:
                        break

        return results


def _within_window(t1: float | None, t2: float | None, window: float) -> bool:
    if t1 is None or t2 is None:
        return False
    return abs(t1 - t2) <= window


class BaseCorrelator(ABC):
    """Interface for grouping candidate hits into coherent ``AttackChain`` objects."""

    @abstractmethod
    def correlate(
        self,
        hits: list[CandidateHit],
        events_by_id: dict[str, NormalizedEvent],
        index: CorrelationIndex,
        config: dict[str, Any],
    ) -> list[AttackChain]:
        """Build ranked attack chains from detector hits and correlation index."""
