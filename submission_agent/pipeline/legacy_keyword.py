"""Legacy official starter keyword baseline preserved for A/B benchmarking."""

from __future__ import annotations

import json

from submission_agent.parsers.index_loader import iter_raw_records_grouped
from submission_agent.pipeline.base import AnalyzerRegistry, BaseAnalyzer, ScenarioRunContext
from submission_agent.schema import ScenarioPrediction

EXECUTION_WORDS = (
    "powershell",
    "encodedcommand",
    "downloadstring",
    "rundll32",
    "wmic process call create",
)
C2_WORDS = (
    "beacon interval",
    "command_and_control",
    "c2-channel",
    "dns tunneling",
    "callback to controller",
)


@AnalyzerRegistry.register("legacy_keyword")
class LegacyKeywordAnalyzer(BaseAnalyzer):
    """Exact semantic equivalent of the starter kit ``analyze_records`` baseline."""

    def analyze(self, ctx: ScenarioRunContext) -> ScenarioPrediction:
        tactic_evidence: dict[str, list[str]] = {}
        malicious_ids: list[str] = []
        total = 0

        for ref, record in iter_raw_records_grouped(ctx.index_path, ctx.data_dir):
            total += 1
            searchable = json.dumps(record, ensure_ascii=False, sort_keys=True).lower()
            matched = False
            if any(word in searchable for word in EXECUTION_WORDS):
                tactic_evidence.setdefault("TA0002", [ref.physical_id])
                matched = True
            if any(word in searchable for word in C2_WORDS):
                tactic_evidence.setdefault("TA0011", [ref.physical_id])
                matched = True
            if matched:
                malicious_ids.append(ref.physical_id)

        return ScenarioPrediction(
            ta_physical_ids=tactic_evidence,
            physical_id_set=list(dict.fromkeys(malicious_ids)),
            metadata={"analyzer": self.name, "total_events": total},
        )
