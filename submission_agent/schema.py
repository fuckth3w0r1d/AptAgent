"""Core domain dataclasses shared across parsers, detectors, correlators, and LLMs."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any


@dataclass(frozen=True, slots=True)
class IndexedRef:
    """One entry from ``Label_Index.json``."""

    physical_id: str
    filepath: str
    linenumber: int


@dataclass(slots=True)
class NormalizedEvent:
    """Unified, memory-compact representation of any heterogeneous log record."""

    physical_id: str
    filepath: str
    linenumber: int
    source_type: str
    timestamp: float | None = None
    host: str = ""
    event_type: str = ""
    action: str = ""
    user: str = ""
    pid: str = ""
    ppid: str = ""
    image_path: str = ""
    parent_image: str = ""
    command_line: str = ""
    target_path: str = ""
    src_ip: str = ""
    src_port: str = ""
    dst_ip: str = ""
    dst_port: str = ""
    domain: str = ""
    url: str = ""
    uid: str = ""
    summary: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    def ts_iso(self) -> str:
        if self.timestamp is None:
            return "-"
        try:
            return datetime.fromtimestamp(self.timestamp, tz=UTC).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            )
        except (OverflowError, OSError, ValueError):
            return "-"

    def searchable_text(self) -> str:
        """Compact lowercased search string covering key forensic fields."""
        parts = [
            self.event_type,
            self.action,
            self.user,
            self.image_path,
            self.parent_image,
            self.command_line,
            self.target_path,
            self.domain,
            self.url,
            self.summary,
        ]
        return " ".join(p for p in parts if p).lower()

    def to_prompt_line(self, max_len: int = 360) -> str:
        """Single-line compact representation optimized for LLM token efficiency."""
        fields = [
            f"id={self.physical_id}",
            f"ts={self.ts_iso()}",
            f"host={self.host or '-'}",
            f"src={self.source_type}",
            f"evt={self.event_type or '-'}",
        ]
        if self.user:
            fields.append(f"user={self.user}")
        if self.pid:
            fields.append(f"pid={self.pid}" + (f"/ppid={self.ppid}" if self.ppid else ""))
        if self.image_path:
            fields.append(f"img={self.image_path}")
        if self.parent_image:
            fields.append(f"pimg={self.parent_image}")
        if self.command_line:
            fields.append(f"cmd={self.command_line}")
        if self.target_path:
            fields.append(f"target={self.target_path}")
        if self.dst_ip or self.domain:
            dst = self.domain or self.dst_ip
            if self.dst_port:
                dst = f"{dst}:{self.dst_port}"
            fields.append(f"dst={dst}")
        if self.url:
            fields.append(f"url={self.url}")
        if self.summary and not self.command_line:
            fields.append(f"msg={self.summary}")
        line = " | ".join(fields)
        if len(line) > max_len:
            return line[: max_len - 3] + "..."
        return line


@dataclass(slots=True)
class CandidateHit:
    """Suspicious signal produced by a detector for a single physical record."""

    physical_id: str
    detector: str
    rule_id: str
    score: float
    tactics: tuple[str, ...] = ()
    reason: str = ""
    tags: tuple[str, ...] = ()


@dataclass(slots=True)
class AttackChain:
    """Cluster of correlated suspicious events representing a candidate attack chain."""

    chain_id: str
    host: str
    start_ts: float | None
    end_ts: float | None
    score: float
    seed_ids: list[str] = field(default_factory=list)
    member_ids: list[str] = field(default_factory=list)
    tactic_candidates: dict[str, list[tuple[str, float]]] = field(default_factory=dict)
    reasons: list[str] = field(default_factory=list)


@dataclass(slots=True)
class ScenarioPrediction:
    """Structured output of a scenario analyzer before submission serialization."""

    ta_physical_ids: dict[str, list[str]] = field(default_factory=dict)
    physical_id_set: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_submission_dict(self) -> dict[str, Any]:
        """Return ONLY the two top-level keys permitted by ``predict.json``."""
        return {
            "ta_physical_ids": self.ta_physical_ids,
            "physical_id_set": self.physical_id_set,
        }
