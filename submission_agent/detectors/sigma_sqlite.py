from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection
from sigma.processing.conditions import LogsourceCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import AddConditionTransformation, FieldMappingTransformation

from submission_agent.detectors.base import BaseDetector, DetectionContext, DetectorRegistry
from submission_agent.detectors.rules import _normalize_cmd_template
from submission_agent.schema import CandidateHit, NormalizedEvent
from submission_agent.utils.logging_utils import get_logger

logger = get_logger("aptagent.detectors.sigma")

_DEFAULT_RULES_DIR = Path(__file__).resolve().parent.parent / "rules" / "sigma"

_LEVEL_SCORES: dict[str, float] = {
    "critical": 0.94,
    "high": 0.88,
    "medium": 0.78,
    "low": 0.68,
    "informational": 0.55,
}

_TAG_TO_TACTIC: dict[str, str] = {
    "reconnaissance": "TA0043",
    "resource_development": "TA0042",
    "initial_access": "TA0001",
    "execution": "TA0002",
    "persistence": "TA0003",
    "privilege_escalation": "TA0004",
    "defense_evasion": "TA0005",
    "stealth": "TA0005",
    "defense_impairment": "TA0112",
    "credential_access": "TA0006",
    "discovery": "TA0007",
    "lateral_movement": "TA0008",
    "collection": "TA0009",
    "exfiltration": "TA0010",
    "command_and_control": "TA0011",
    "impact": "TA0040",
}


@dataclass(frozen=True, slots=True)
class CompiledSigmaRule:
    rule_id: str
    title: str
    score: float
    tactics: tuple[str, ...]
    tags: tuple[str, ...]
    queries: tuple[str, ...]
    allow_multi_host: bool = False
    allow_burst: bool = False


def _build_forensic_pipeline() -> ProcessingPipeline:
    return ProcessingPipeline(
        name="aptagent_forensic_store",
        items=[
            ProcessingItem(
                identifier="logsource_process_creation",
                transformation=AddConditionTransformation(
                    {
                        "event_type": [
                            "Sysmon:1",
                            "WinSec:4688",
                            "WinPS:4104",
                            "eCAR:PROCESS:CREATE",
                            "bash_history",
                            "syslog:sudo",
                            "syslog:CRON",
                            "auditd:EXECVE",
                            "auditd:USER_CMD",
                        ]
                    }
                ),
                rule_conditions=[LogsourceCondition(category="process_creation")],
            ),
            ProcessingItem(
                identifier="logsource_process_access",
                transformation=AddConditionTransformation(
                    {"event_type": ["Sysmon:10", "eCAR:PROCESS:OPEN"]}
                ),
                rule_conditions=[LogsourceCondition(category="process_access")],
            ),
            ProcessingItem(
                identifier="logsource_create_remote_thread",
                transformation=AddConditionTransformation({"event_type": "Sysmon:8"}),
                rule_conditions=[LogsourceCondition(category="create_remote_thread")],
            ),
            ProcessingItem(
                identifier="logsource_registry_set",
                transformation=AddConditionTransformation(
                    {
                        "event_type": [
                            "Sysmon:12",
                            "Sysmon:13",
                            "Sysmon:14",
                            "eCAR:REGISTRY:MODIFY",
                            "eCAR:REGISTRY:ADD",
                        ]
                    }
                ),
                rule_conditions=[LogsourceCondition(category="registry_set")],
            ),
            ProcessingItem(
                identifier="logsource_authentication",
                transformation=AddConditionTransformation(
                    {
                        "event_type": [
                            "WinSec:4624",
                            "WinSec:4625",
                            "WinSec:4648",
                            "WinSec:4662",
                            "WinSec:4768",
                            "WinSec:4769",
                            "WinSec:4771",
                            "WinSec:1102",
                            "syslog:sshd",
                        ]
                    }
                ),
                rule_conditions=[LogsourceCondition(category="authentication")],
            ),
            ProcessingItem(
                identifier="logsource_service_creation",
                transformation=AddConditionTransformation(
                    {"event_type": ["WinSec:4697", "WinSec:4698", "WinSec:7045", "WinSys:7045", "WinSys:104"]}
                ),
                rule_conditions=[LogsourceCondition(category="service_creation")],
            ),
            ProcessingItem(
                identifier="logsource_account_management",
                transformation=AddConditionTransformation(
                    {"event_type": ["WinSec:4720", "WinSec:4728", "WinSec:4732", "WinSec:4756", "WinSec:4738"]}
                ),
                rule_conditions=[LogsourceCondition(category="account_management")],
            ),
            ProcessingItem(
                identifier="logsource_pipe_event",
                transformation=AddConditionTransformation(
                    {"event_type": ["Sysmon:17", "Sysmon:18"]}
                ),
                rule_conditions=[LogsourceCondition(category="pipe_created")],
            ),
            ProcessingItem(
                identifier="logsource_wmi_event",
                transformation=AddConditionTransformation(
                    {"event_type": ["Sysmon:19", "Sysmon:20", "Sysmon:21"]}
                ),
                rule_conditions=[LogsourceCondition(category="wmi_event")],
            ),
            ProcessingItem(
                identifier="logsource_file_event",
                transformation=AddConditionTransformation(
                    {"event_type": ["Sysmon:11", "Sysmon:15", "eCAR:FILE:CREATE", "eCAR:FILE:WRITE"]}
                ),
                rule_conditions=[LogsourceCondition(category="file_event")],
            ),
            ProcessingItem(
                identifier="logsource_webserver",
                transformation=AddConditionTransformation(
                    {"source_type": ["web_access", "zeek_http"]}
                ),
                rule_conditions=[LogsourceCondition(category="webserver")],
            ),
            ProcessingItem(
                identifier="logsource_network_file",
                transformation=AddConditionTransformation(
                    {
                        "source_type": [
                            "zeek_files",
                            "zeek_pe",
                            "zeek_smtp",
                            "zeek_smb_files",
                            "zeek_smb_mapping",
                            "zeek_dce_rpc",
                            "zeek_kerberos",
                            "zeek_ntlm",
                        ]
                    }
                ),
                rule_conditions=[LogsourceCondition(category="network_file")],
            ),
            ProcessingItem(
                identifier="field_mapping",
                transformation=FieldMappingTransformation(
                    {
                        "EventType": "event_type",
                        "SourceType": "source_type",
                        "Action": "action",
                        "User": "user",
                        "Image": "image_path",
                        "ParentImage": "parent_image",
                        "CommandLine": "command_line",
                        "TargetFilename": "target_path",
                        "TargetObject": "target_path",
                        "TargetImage": "target_path",
                        "ImageLoaded": "target_path",
                        "ServiceFileName": "target_path",
                        "SourceIp": "src_ip",
                        "DestinationIp": "dst_ip",
                        "DestinationPort": "dst_port",
                        "QueryName": "domain",
                        "Uri": "url",
                        "LogonType": "logon_type",
                        "GrantedAccess": "granted_access",
                        "Details": "details",
                        "Summary": "summary",
                    }
                ),
            ),
        ],
    )


def _extract_tactics_and_tags(sigma_tags: Any) -> tuple[tuple[str, ...], tuple[str, ...]]:
    tactics: list[str] = []
    tags: list[str] = ["sigma"]
    for tag in sigma_tags or ():
        ns = str(getattr(tag, "namespace", "")).lower()
        name = str(getattr(tag, "name", "")).lower()
        if ns == "attack":
            ta = _TAG_TO_TACTIC.get(name)
            if ta and ta not in tactics:
                tactics.append(ta)
            elif name.startswith("t") and name[1:2].isdigit():
                tags.append(name.upper())
        elif name:
            tags.append(name)
    return tuple(tactics), tuple(dict.fromkeys(tags))


@lru_cache(maxsize=8)
def load_compiled_sigma_rules(rules_dir_str: str) -> tuple[CompiledSigmaRule, ...]:
    rules_dir = Path(rules_dir_str)
    if not rules_dir.is_dir():
        return ()

    compiled: list[CompiledSigmaRule] = []
    backend = sqliteBackend(processing_pipeline=_build_forensic_pipeline())
    backend.table = "events"

    for yaml_path in sorted(rules_dir.glob("*.yml")):
        text = yaml_path.read_text(encoding="utf-8")
        if not text.strip():
            continue
        collection = SigmaCollection.from_yaml(text)
        for rule in collection.rules:
            try:
                queries = tuple(backend.convert_rule(rule))
            except Exception as exc:
                logger.warning("Failed to compile Sigma rule %s: %s", rule.title, exc)
                continue
            if not queries:
                continue
            level_name = str(getattr(rule.level, "name", "medium")).lower()
            score = _LEVEL_SCORES.get(level_name, 0.78)
            tactics, tags = _extract_tactics_and_tags(rule.tags)
            raw_id = str(rule.id or rule.title).upper().replace("-", "_").replace(" ", "_")
            rule_id = f"SIGMA_{raw_id[-16:]}" if len(raw_id) > 16 else f"SIGMA_{raw_id}"
            allow_multi_host = "allow_multi_host" in tags
            allow_burst = "allow_burst" in tags
            compiled.append(
                CompiledSigmaRule(
                    rule_id=rule_id,
                    title=rule.title,
                    score=score,
                    tactics=tactics,
                    tags=tags,
                    queries=queries,
                    allow_multi_host=allow_multi_host,
                    allow_burst=allow_burst,
                )
            )
    return tuple(compiled)


@DetectorRegistry.register("sigma")
class SigmaSQLiteDetector(BaseDetector):
    def __init__(self, config: dict[str, Any] | None = None) -> None:
        super().__init__(config=config)
        self._template_pids: dict[tuple[str, str], set[str]] = defaultdict(set)

    def reset(self) -> None:
        self._template_pids.clear()

    def process_event(
        self,
        event: NormalizedEvent,
        context: DetectionContext,
    ) -> list[CandidateHit]:
        cmd_tpl = _normalize_cmd_template(event.command_line)
        if cmd_tpl and event.host:
            self._template_pids[(event.host, cmd_tpl)].add(event.pid or event.physical_id)
        return []

    def evaluate_store(self, store: Any, context: DetectionContext) -> list[CandidateHit]:
        custom_dir = self.config.get("sigma_rules_dir")
        rules_dir = Path(custom_dir) if custom_dir else _DEFAULT_RULES_DIR
        rules = load_compiled_sigma_rules(str(rules_dir))
        if not rules:
            return []

        max_hits_per_rule = int(self.config.get("sigma_max_hits_per_rule", 25))
        max_hosts_per_rule = int(self.config.get("sigma_max_hosts_per_rule", 4))
        max_routine = int(self.config.get("max_routine_cmd_repeats", 5))
        hits: list[CandidateHit] = []

        for rule in rules:
            matched_rows: list[tuple[str, str, str, str]] = []
            seen_ids: set[str] = set()
            for query in rule.queries:
                try:
                    rows = store.run_sigma_sql(query, limit=max_hits_per_rule + 5)
                except Exception as exc:
                    logger.warning("Sigma SQL failed for %s: %s", rule.title, exc)
                    continue
                for row in rows:
                    if row[0] not in seen_ids:
                        seen_ids.add(row[0])
                        matched_rows.append(row)

            if not matched_rows:
                continue

            distinct_hosts = {r[1] for r in matched_rows if r[1]}
            if not rule.allow_multi_host and len(distinct_hosts) >= max_hosts_per_rule:
                continue

            if len(matched_rows) > max_hits_per_rule:
                if rule.allow_burst and len(distinct_hosts) <= 2:
                    sampled: list[tuple[str, str, str, str]] = []
                    seen_sampled: set[str] = set()
                    for row in matched_rows[:4] + matched_rows[-2:]:
                        if row[0] not in seen_sampled:
                            seen_sampled.add(row[0])
                            sampled.append(row)
                    matched_rows = sampled
                else:
                    continue

            for physical_id, host, _pid, cmd_line in matched_rows:
                cmd_tpl = _normalize_cmd_template(cmd_line)
                if (
                    cmd_tpl
                    and host
                    and len(self._template_pids.get((host, cmd_tpl), ())) >= max_routine
                ):
                    continue
                hits.append(
                    CandidateHit(
                        physical_id=physical_id,
                        detector=self.name,
                        rule_id=rule.rule_id,
                        score=rule.score,
                        tactics=rule.tactics,
                        reason=f"Sigma: {rule.title}",
                        tags=rule.tags,
                    )
                )

        return hits
