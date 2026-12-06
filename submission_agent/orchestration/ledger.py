from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from submission_agent.parsers.common import normalize_host


@dataclass(slots=True)
class StepHypothesis:
    step_id: str
    summary: str
    core_aliases: list[str] = field(default_factory=list)
    cluster_ids: list[str] = field(default_factory=list)
    tactics: list[str] = field(default_factory=list)
    causal_key: str = ""
    confidence: float = 0.85


@dataclass(slots=True)
class CounterEvidence:
    target: str
    verdict: str
    reason: str
    exclude_aliases: list[str] = field(default_factory=list)
    baseline_facts: list[str] = field(default_factory=list)


@dataclass(slots=True)
class CausalLinkClaim:
    src_host: str
    dst_host: str
    link_type: str
    indicator: str
    evidence_alias: str = ""


class InvestigationLedger:
    def __init__(self) -> None:
        self.hypotheses: list[StepHypothesis] = []
        self.counter_evidence: list[CounterEvidence] = []
        self.causal_links: list[CausalLinkClaim] = []
        self.entity_baselines: dict[str, str] = {}
        self.blindspot_findings: list[str] = []

    def add_hypothesis(self, hypothesis: StepHypothesis) -> None:
        self.hypotheses.append(hypothesis)

    def add_counter_evidence(self, item: CounterEvidence) -> None:
        self.counter_evidence.append(item)

    def add_causal_link(
        self,
        link: CausalLinkClaim,
        *,
        ip_resolver: Callable[[str, float | None], str] | None = None,
    ) -> None:
        raw_src = (link.src_host or "").strip().lower()
        raw_dst = (link.dst_host or "").strip().lower()
        if ip_resolver is not None:
            if raw_src and raw_src.count(".") == 3 and all(p.isdigit() for p in raw_src.split(".")):
                resolved_src = ip_resolver(raw_src, None)
                if resolved_src:
                    raw_src = resolved_src.strip().lower()
            if raw_dst and raw_dst.count(".") == 3 and all(p.isdigit() for p in raw_dst.split(".")):
                resolved_dst = ip_resolver(raw_dst, None)
                if resolved_dst:
                    raw_dst = resolved_dst.strip().lower()
        src = normalize_host(raw_src)
        dst = normalize_host(raw_dst)
        if not src or not dst or src == dst:
            return
        self.causal_links.append(
            CausalLinkClaim(
                src_host=src,
                dst_host=dst,
                link_type=link.link_type.strip(),
                indicator=link.indicator.strip(),
                evidence_alias=link.evidence_alias.strip(),
            )
        )

    def record_entity_baseline(self, key: str, summary: str) -> None:
        if key and summary:
            self.entity_baselines[key] = summary

    def add_blindspot_finding(self, finding: str) -> None:
        if finding:
            self.blindspot_findings.append(finding)

    def cited_aliases(self) -> set[str]:
        aliases: set[str] = set()
        for h in self.hypotheses:
            aliases.update(a.strip().upper() for a in h.core_aliases if a and a.strip())
        for c in self.counter_evidence:
            aliases.update(a.strip().upper() for a in c.exclude_aliases if a and a.strip())
        for lk in self.causal_links:
            if lk.evidence_alias:
                aliases.add(lk.evidence_alias.strip().upper())
        return aliases

    def linked_host_pairs(self) -> set[tuple[str, str]]:
        pairs: set[tuple[str, str]] = set()
        for lk in self.causal_links:
            pairs.add((lk.src_host, lk.dst_host))
            pairs.add((lk.dst_host, lk.src_host))
        return pairs

    def render_objective_summary(self, *, max_items: int = 8) -> str:
        lines: list[str] = []
        if self.causal_links:
            lines.append("Verified cross-host causal links:")
            for lk in self.causal_links[-max_items:]:
                lines.append(
                    f"  - {lk.src_host} -> {lk.dst_host} ({lk.link_type}: {lk.indicator}) [{lk.evidence_alias or '-'}]"
                )
        if self.entity_baselines:
            lines.append("Observed entity baselines:")
            for key, summary in list(self.entity_baselines.items())[-max_items:]:
                lines.append(f"  - {key}: {summary[:200]}")
        return "\n".join(lines)

    def render_compact_summary(self, *, max_items: int = 12) -> str:
        lines: list[str] = []
        if self.hypotheses:
            lines.append("Ledger step hypotheses:")
            for h in self.hypotheses[-max_items:]:
                tas = ",".join(h.tactics[:3]) if h.tactics else "-"
                al = ",".join(h.core_aliases[:6]) if h.core_aliases else "-"
                ck = f" link={h.causal_key}" if h.causal_key else ""
                lines.append(
                    f"  - [{h.step_id}] {h.summary[:160]} (clusters={','.join(h.cluster_ids[:4]) or '-'}, core={al}, ta={tas}{ck})"
                )
        if self.causal_links:
            lines.append("Ledger cross-host causal links:")
            for lk in self.causal_links[-max_items:]:
                lines.append(
                    f"  - {lk.src_host} -> {lk.dst_host} ({lk.link_type}: {lk.indicator}) [{lk.evidence_alias or '-'}]"
                )
        if self.counter_evidence:
            lines.append("Ledger counter-evidence:")
            for c in self.counter_evidence[-max_items:]:
                lines.append(
                    f"  - target={c.target} verdict={c.verdict} excl={c.exclude_aliases[:6]} reason={c.reason[:140]}"
                )
        if self.entity_baselines:
            lines.append("Ledger entity baselines:")
            for key, summary in list(self.entity_baselines.items())[-max_items:]:
                lines.append(f"  - {key}: {summary[:200]}")
        if self.blindspot_findings:
            lines.append("Blindspot audit findings: " + "; ".join(self.blindspot_findings[-4:]))
        return "\n".join(lines)

    def to_trace_dict(self) -> dict[str, Any]:
        return {
            "hypotheses": [
                {
                    "step_id": h.step_id,
                    "summary": h.summary,
                    "core_aliases": h.core_aliases,
                    "cluster_ids": h.cluster_ids,
                    "tactics": h.tactics,
                    "causal_key": h.causal_key,
                    "confidence": h.confidence,
                }
                for h in self.hypotheses
            ],
            "causal_links": [
                {
                    "src_host": lk.src_host,
                    "dst_host": lk.dst_host,
                    "link_type": lk.link_type,
                    "indicator": lk.indicator,
                    "evidence_alias": lk.evidence_alias,
                }
                for lk in self.causal_links
            ],
            "counter_evidence": [
                {
                    "target": c.target,
                    "verdict": c.verdict,
                    "reason": c.reason,
                    "exclude_aliases": c.exclude_aliases,
                }
                for c in self.counter_evidence
            ],
            "entity_baselines": dict(self.entity_baselines),
            "blindspot_findings": list(self.blindspot_findings),
        }
