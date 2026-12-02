from __future__ import annotations

import json
import math
import re
import time
from collections.abc import Callable, Collection
from dataclasses import dataclass, field
from typing import Any

from submission_agent.graph import EntityCluster, ScenarioEntityGraph
from submission_agent.llm.catalog import (
    FAST_MODELS,
    FLAGSHIP_MODELS,
    FLAGSHIP_SECONDS_PER_SCENARIO,
    get_model_spec,
    minimum_call_seconds,
    review_model_order,
    safe_reasoning_effort,
    select_available_model,
)
from submission_agent.llm.cluster_prompts import (
    ADJUDICATION_SCHEMA,
    DEFAULT_MAX_CLUSTERS,
    DEFAULT_MAX_EVENTS,
    TRIAGE_SCHEMA,
    EventReview,
    build_cluster_triage_messages,
    build_event_review,
)
from submission_agent.novelty import CrossScenarioBaseline
from submission_agent.pipeline.base import AnalyzerRegistry, BaseAnalyzer, ScenarioRunContext
from submission_agent.pipeline.ta_calibrator import (
    VALID_ATTACK_V19_TACTICS,
    build_deterministic_tactics,
    calibrate_llm_tactics,
)
from submission_agent.schema import NormalizedEvent, ScenarioPrediction
from submission_agent.utils.logging_utils import get_logger

logger = get_logger("aptagent.pipeline.novelty_cluster")

_CLUSTER_ID_RE = re.compile(r"C0*(\d+)", re.IGNORECASE)
_CONTINUATION_SECONDS = 90.0
_CONTINUATION_MIN_CNY = .20
_DECISION_FIELDS = ("selected_clusters", "borderline_clusters", "cluster_decisions", "confirmed_clusters", "tactics")
_RECHECK_PROMPT = (
    "Reassess the previous decision against the shown records. Check which individual events "
    "are attributable to the incident, including any disputed exclusions. Return the complete "
    "final decision using the original schema and shown aliases."
)


@dataclass(slots=True)
class Adjudication:
    verdict: str
    approved_by_cluster: dict[str, set[str]] = field(default_factory=dict)
    backfill_clusters: set[str] = field(default_factory=set)
    excluded: set[str] = field(default_factory=set)
    rejected: set[str] = field(default_factory=set)
    tactics: list[dict[str, Any]] = field(default_factory=list)
    confidence: float = .8
    model: str = ""
    reasoning_effort: str = ""


def _array(raw: Any, name: str) -> list:
    if not isinstance(raw, list):
        raise ValueError(f"{name} must be an array")
    return raw


def _verdict(data: dict[str, Any]) -> str:
    value = data.get("verdict")
    if value not in ("attack", "benign"):
        raise ValueError("verdict must be attack or benign")
    return value


def _cluster_id(token: Any, allowed: Collection[str]) -> str:
    if isinstance(token, str):
        match = _CLUSTER_ID_RE.fullmatch(token.strip())
        if match and len(match[1]) <= 7:
            cid = f"C{int(match[1]):03d}"
            if cid in allowed:
                return cid
    raise ValueError(f"cluster {str(token)[:60]} was not shown")


def _aliases(raw: Any, review: EventReview, name: str, *, cid: str | None = None) -> list[str]:
    aliases = []
    for token in _array(raw, name):
        alias = token.strip().upper() if isinstance(token, str) else ""
        members = review.shown_alias_to_clusters.get(alias)
        if not members or (cid and cid not in members):
            raise ValueError(f"{name}: {str(token)[:60]} was not shown in {cid or 'this review'}")
        aliases.append(alias)
    return aliases


def _parse_triage(data: dict[str, Any], allowed: set[str]) -> dict[str, Any]:
    verdict = _verdict(data)
    if verdict == "attack" and "selected_clusters" not in data:
        raise ValueError("selected_clusters must be an array")
    result = dict(data)
    for name in ("selected_clusters", "borderline_clusters"):
        result[name] = [_cluster_id(token, allowed) for token in _array(data.get(name, []), name)]
    if verdict == "benign" and result["selected_clusters"]:
        raise ValueError("benign verdict conflicts with selected_clusters")
    _confidence(data.get("confidence", .8))
    return result


def _confidence(value: Any) -> float:
    if type(value) not in (int, float) or not 0 <= value <= 1 or not math.isfinite(value):
        raise ValueError("confidence must be a number between 0 and 1")
    return float(value)


def _parse_decisions(data: dict[str, Any], review: EventReview,
                     borderline: set[str]) -> Adjudication:
    result = Adjudication(_verdict(data), confidence=_confidence(data.get("confidence", .8)))
    ids = review.shown_alias_to_id
    by_cluster: dict[str, set[str]] = {cid: set() for cid in review.allowed_cluster_ids}
    for alias, cids in review.shown_alias_to_clusters.items():
        for cid in cids:
            by_cluster[cid].add(ids[alias])

    def physical(raw: Any, name: str, cid: str | None = None) -> set[str]:
        return {ids[a] for a in _aliases(raw, review, name, cid=cid)}

    result.excluded = physical(data.get("exclude_event_aliases", []), "exclude_event_aliases")
    if "cluster_decisions" in data:
        if "confirmed_clusters" in data or "keep_only_aliases" in data:
            raise ValueError("use one decision schema: cluster_decisions or confirmed_clusters")
        seen = set()
        for entry in _array(data["cluster_decisions"], "cluster_decisions"):
            if not isinstance(entry, dict):
                raise ValueError("each cluster decision must be an object")
            unknown = set(entry) - {"cluster_id", "decision", "aliases", "keep_only_aliases",
                                    "exclude_event_aliases", "reason", "confidence"}
            if unknown:
                raise ValueError(f"unknown cluster decision fields: {', '.join(sorted(unknown))}")
            if "aliases" in entry and "keep_only_aliases" in entry:
                raise ValueError("supply a single alias list for each decision")
            cid = _cluster_id(entry.get("cluster_id"), review.allowed_cluster_ids)
            if cid in seen:
                raise ValueError(f"duplicate decision for {cid}")
            seen.add(cid)
            mode = entry.get("decision")
            alias_field = "aliases" if "aliases" in entry else "keep_only_aliases"
            result.excluded.update(physical(entry.get("exclude_event_aliases", []),
                                            "exclude_event_aliases", cid))
            if mode == "keep_only_aliases":
                result.approved_by_cluster[cid] = physical(entry.get(alias_field), alias_field, cid)
            elif mode in ("reject", "accept_reviewed"):
                if alias_field in entry and physical(entry[alias_field], alias_field, cid):
                    raise ValueError(f"{cid}: use keep_only_aliases to select individual aliases")
                if mode == "reject":
                    result.rejected.add(cid)
                else:
                    result.approved_by_cluster[cid] = set(by_cluster[cid])
                    result.backfill_clusters.add(cid)
            else:
                raise ValueError(f"{cid}: unknown decision {str(mode)[:60]}")
    elif "confirmed_clusters" in data:
        confirmed = {_cluster_id(v, review.allowed_cluster_ids) for v in
                     _array(data["confirmed_clusters"], "confirmed_clusters")}
        result.approved_by_cluster = {cid: set(by_cluster[cid]) for cid in confirmed}
        result.backfill_clusters = set(confirmed)
        if "keep_only_aliases" in data:
            raw_keep = data["keep_only_aliases"]
            if isinstance(raw_keep, dict):
                for token, aliases in raw_keep.items():
                    cid = _cluster_id(token, confirmed)
                    result.approved_by_cluster[cid] = physical(aliases, "keep_only_aliases", cid)
                    result.backfill_clusters.discard(cid)
            else:
                keep = physical(raw_keep, "keep_only_aliases")
                for pid in keep:
                    if not any(pid in by_cluster[cid] for cid in confirmed):
                        raise ValueError("keep_only_aliases contains an alias outside confirmed_clusters")
                for cid in confirmed:
                    result.approved_by_cluster[cid].intersection_update(keep)
                result.backfill_clusters.clear()
    elif result.verdict == "attack" or "keep_only_aliases" in data:
        raise ValueError("attack verdict requires cluster_decisions or confirmed_clusters")

    for alias in _aliases(data.get("include_borderline_aliases", []), review, "include_borderline_aliases"):
        eligible = borderline.intersection(review.shown_alias_to_clusters[alias]) - result.rejected
        if not eligible:
            raise ValueError(f"include_borderline_aliases: {alias} is not in an eligible borderline cluster")
        for cid in eligible:
            result.approved_by_cluster.setdefault(cid, set()).add(ids[alias])
    for approved in result.approved_by_cluster.values():
        approved.difference_update(result.excluded)

    raw_tactics = data.get("tactics", [] if result.verdict == "benign" else None)
    if isinstance(raw_tactics, dict):
        raw_tactics = [{"ta": ta, "evidence_aliases": [aliases] if isinstance(aliases, str) else aliases}
                       for ta, aliases in raw_tactics.items()]
    for entry in _array(raw_tactics, "tactics"):
        if not isinstance(entry, dict):
            raise ValueError("each tactic needs a tactic identifier and evidence_aliases")
        ta = entry.get("ta", entry.get("tactic"))
        if not isinstance(ta, str) or ta.strip().upper() not in VALID_ATTACK_V19_TACTICS:
            raise ValueError(f"unknown ATT&CK tactic: {str(ta)[:60]}")
        _confidence(entry.get("confidence", .8))
        raw_aliases = entry.get("evidence_aliases", entry.get("evidence_ids"))
        aliases = _aliases(raw_aliases, review, "tactic evidence_aliases")
        for a in aliases:
            if ids[a] in result.excluded or result.rejected.issuperset(review.shown_alias_to_clusters[a]):
                raise ValueError(f"tactic evidence {a} was explicitly excluded or rejected")
        result.tactics.append({**entry, "evidence_aliases": aliases})
    if result.verdict == "benign" and (any(result.approved_by_cluster.values()) or result.tactics):
        raise ValueError("benign verdict conflicts with approved events or tactics")
    return result


_PROCESS_LIFECYCLE = {"eCAR:PROCESS:CREATE", "eCAR:PROCESS:TERMINATE", "Sysmon:1", "Sysmon:5",
                      "WinSec:4688", "WinSec:4689"}
_SESSION_LIFECYCLE = {"eCAR:USER_SESSION:LOGIN", "eCAR:USER_SESSION:LOGOUT", "WinSec:4624",
                      "WinSec:4634", "WinSec:4647"}
_EMPTY_KEYS = {"", "-", "0", "0x0", "none", "unknown", "00000000-0000-0000-0000-000000000000"}


def _lifecycle_keys(event: NormalizedEvent, *, anchor: bool) -> set[tuple[str, str, str]]:
    """Keep process objects, logon/session identifiers, and Zeek connection UIDs in separate namespaces."""
    keys: set[tuple[str, str, str]] = set()
    if not event.host:
        return keys

    def add(kind: str, token: str) -> None:
        if token.strip("{}").lower() not in _EMPTY_KEYS:
            keys.add((event.host, kind, token))

    et = event.event_type
    src = event.source_type
    if src.startswith("zeek_"):
        # Parsers may put an X.509/file object ID into uid when there was no connection UID.
        if event.uid != event.object_id:
            add("zeek-connection", event.uid)
        conn_uids = event.extra.get("conn_uids")
        if isinstance(conn_uids, list):
            for uid in conn_uids:
                if isinstance(uid, str):
                    add("zeek-connection", uid)
        return keys

    if anchor or et in _PROCESS_LIFECYCLE:
        if src == "ecar":
            if et in _PROCESS_LIFECYCLE:
                add("ecar-process", event.object_id)
            elif et not in _SESSION_LIFECYCLE:
                add("ecar-process", event.actor_id)
        elif src in {"sysmon", "win_security", "win_xml"}:
            add("process-guid", event.object_id.strip("{}").lower())

    is_session = et in _SESSION_LIFECYCLE or (
        src == "syslog" and event.action.lower() in {"systemd-logind", "login", "sshd"}
        and any(s in event.summary.lower() for s in ("session", "accepted ", "logged out"))
    )
    if anchor or is_session:
        add("session", event.session_id)
        logon = event.logon_id.lower()
        if logon.startswith("0x") and re.fullmatch("0x[0-9a-f]+", logon):
            logon = hex(int(logon, 16))
        if logon not in {"0x3e4", "0x3e5", "0x3e7", "996", "997", "999"}:
            add("logon", logon)
    return keys


def _exact_backfill(graph: ScenarioEntityGraph, cluster: EntityCluster, anchors: set[str],
                    blocked: set[str]) -> set[str]:
    keys = {key for pid in anchors for key in _lifecycle_keys(graph.events[pid], anchor=True)}
    if not keys:
        return set()
    return {pid for pid in cluster.event_ids if pid not in blocked and pid in graph.events
            and keys.intersection(_lifecycle_keys(graph.events[pid], anchor=False))}


def _submission_counts(final_ids: list[str], shown: Collection[str] = (),
                       exact: Collection[str] = ()) -> dict[str, int]:
    submitted = set(final_ids)
    shown_count = len(submitted.intersection(shown))
    exact_count = len(submitted.difference(shown).intersection(exact))
    return {"submitted_shown_count": shown_count, "submitted_exact_backfill_count": exact_count,
            "submitted_other_count": len(submitted) - shown_count - exact_count}


def _collect_companion_clusters(graph: ScenarioEntityGraph, selected: list[EntityCluster],
                                borderline: list[EntityCluster], *, limit: int = 2) -> list[EntityCluster]:
    slots = limit - len(borderline)
    if slots <= 0:
        return []
    used = {c.cluster_id for c in selected + borderline}
    endpoint_hosts = {h for c in selected for h in c.hosts if h and h not in graph.sensor_hosts}
    related = {cid for c in selected for cid in c.related_cluster_ids}
    target_procs = {edge.target_key for c in selected for edge in c.cross_host_edges}
    linked, same_host = [], []
    for candidate in graph.clusters[:30]:
        if candidate.cluster_id in used or not 0 < len(candidate.event_ids) <= 60:
            continue
        if candidate.max_rule_score < .85 and not (candidate.has_novel_image and len(candidate.process_keys) >= 2):
            continue
        if candidate.cluster_id in related or not target_procs.isdisjoint(candidate.process_keys):
            linked.append(candidate)
        elif endpoint_hosts.intersection(candidate.hosts):
            same_host.append(candidate)
    return (linked + same_host)[:slots]


def _rule_disagreement(graph: ScenarioEntityGraph, clusters: list[EntityCluster],
                       review: EventReview, decision: Adjudication) -> str:
    approved = {pid for ids in decision.approved_by_cluster.values() for pid in ids}
    aliases = {pid: alias for alias, pid in review.shown_alias_to_id.items()}
    for cluster in clusters:
        cid = cluster.cluster_id
        if cluster.max_rule_score < .90 or cid not in review.allowed_cluster_ids:
            continue
        if decision.verdict == "benign":
            return f"The benign verdict conflicts with a strong behavioral rule in {cid}."
        for hit in cluster.rule_hits:
            pid = hit.physical_id
            if hit.score < .90 or pid in approved or pid not in aliases:
                continue
            if graph.events[pid].action_bucket() == "PROC_TERM":
                continue
            if pid in decision.excluded or cid in decision.rejected or cid in decision.approved_by_cluster:
                return f"The event selection discarded {aliases[pid]} despite a strong rule in {cid}."
    return ""


@AnalyzerRegistry.register("novelty_cluster")
class NoveltyClusterAnalyzer(BaseAnalyzer):
    def analyze(self, ctx: ScenarioRunContext) -> ScenarioPrediction:
        t0 = time.monotonic()
        det_cfg = ctx.config.detectors
        out_cfg = ctx.config.output
        ta_limit = int(out_cfg.get("ta_evidence_limit", 3))
        max_physical_ids = int(out_cfg.get("max_physical_ids", 180))
        max_clusters_prompt = int(ctx.config.harness.get("max_clusters_in_prompt", DEFAULT_MAX_CLUSTERS))
        max_events_prompt = int(ctx.config.harness.get("max_events_in_adjudicator", DEFAULT_MAX_EVENTS))
        scenario_deadline = (
            t0 + ctx.scenario_time_limit_seconds
            if ctx.scenario_time_limit_seconds is not None
            else None
        )

        rem_s = ctx.budget.remaining_seconds
        if rem_s <= max(5.0, 2.0 * max(1, ctx.remaining_scenarios)):
            return ScenarioPrediction(
                ta_physical_ids={},
                physical_id_set=[],
                metadata={
                    "analyzer": self.name,
                    "mode": "time_guard_empty",
                    "continuation_page_used": False,
                    "indexed_records": ctx.scan_coverage.indexed_records if ctx.scan_coverage else 0,
                    "parsed_events": 0,
                    "skipped_records": 0,
                    "truncated_by_deadline": True,
                    **_submission_counts([]),
                    "elapsed_seconds": round(time.monotonic() - t0, 2),
                },
            )

        baseline: CrossScenarioBaseline | None = ctx.cross_scenario_baseline
        if baseline is None:
            use_prior = bool(det_cfg.get("use_a_board_prior", True))
            baseline = CrossScenarioBaseline.build(
                [(ctx.scenario_name, ctx.index_path, ctx.data_dir)],
                use_prior=use_prior,
                max_workers=1,
            )

        graph_budget_s = max(
            15.0,
            min(rem_s - 5.0, (ctx.scenario_time_limit_seconds or rem_s) * 0.65),
        )
        graph = ScenarioEntityGraph.build(
            scenario_name=ctx.scenario_name,
            index_path=ctx.index_path,
            data_dir=ctx.data_dir,
            baseline=baseline,
            deadline=time.monotonic() + graph_budget_s,
        )
        ctx.scan_coverage = graph.scan_coverage
        coverage = ctx.scan_coverage.as_dict()
        t_graph = time.monotonic() - t0
        logger.info(
            "[%s] scanned=%d clusters=%d graph_s=%.2f",
            ctx.scenario_name,
            graph.total_events,
            len(graph.clusters),
            t_graph,
        )

        if not graph.clusters:
            return ScenarioPrediction(
                ta_physical_ids={},
                physical_id_set=[],
                metadata={
                    "analyzer": self.name,
                    "total_events": graph.total_events,
                    "clusters": 0,
                    "continuation_page_used": False,
                    **coverage,
                    **_submission_counts([]),
                    "llm_calls": 0,
                    "elapsed_seconds": round(time.monotonic() - t0, 2),
                },
            )

        min_time_for_llm = max(25.0, 8.0 * max(1, ctx.remaining_scenarios))
        can_use_llm = (
            ctx.config.enable_llm
            and ctx.llm_client is not None
            and ctx.scenario_budget_cny > 0.0
            and ctx.budget.remaining_seconds >= min_time_for_llm
        )

        llm_calls = 0
        scenario_spent = 0.0
        deterministic = self._emit_deterministic(
            graph=graph, ta_limit=ta_limit, max_physical_ids=max_physical_ids,
        )
        deterministic.metadata.update(coverage)
        prediction = None

        if can_use_llm:
            if ctx.checkpoint_deterministic is not None:
                ctx.checkpoint_deterministic(deterministic)
            try:
                prediction, llm_calls, scenario_spent = self._run_llm_adjudication(
                    ctx=ctx,
                    graph=graph,
                    max_clusters=max_clusters_prompt,
                    max_events=max_events_prompt,
                    ta_limit=ta_limit,
                    max_physical_ids=max_physical_ids,
                    min_time_for_llm=min_time_for_llm,
                    scenario_deadline=scenario_deadline,
                    deterministic=deterministic,
                )
            except Exception as err:
                logger.warning("[%s] LLM adjudication failed (%s); falling back to deterministic.", ctx.scenario_name, err)
                prediction = None

        if prediction is None:
            prediction = deterministic

        prediction.metadata.update(
            {
                **coverage,
                "analyzer": self.name,
                "total_events": graph.total_events,
                "clusters": len(graph.clusters),
                "llm_calls": max(llm_calls, ctx.budget.scenario_calls(ctx.scenario_name)),
                "scenario_spent_cny": round(max(scenario_spent, ctx.budget.scenario_spent_cny(ctx.scenario_name)), 6),
                "graph_seconds": round(t_graph, 2),
                "elapsed_seconds": round(time.monotonic() - t0, 2),
            }
        )
        return prediction

    def _call_role(
        self,
        *,
        ctx: ScenarioRunContext,
        role_name: str,
        messages: list[dict[str, str]],
        scenario_budget_remaining: float,
        escalate: bool = False,
        effort_override: str | None = None,
        repair: bool = False,
        min_output_tokens: int = 0,
        exclude_models: set[str] | None = None,
        scenario_deadline: float | None = None,
        first_model: str | None = None,
        continuation: bool = False,
    ) -> Any:
        if ctx.llm_client is None:
            return None
        role = ctx.config.resolve_llm_role(role_name)
        preferred = FAST_MODELS if repair else (role.models if escalate else role.routine_models or role.models)
        if first_model and escalate:
            preferred = review_model_order(role.models, first_model)
        review_route = escalate and role_name == "adjudicator"
        optional = review_route or first_model is not None or continuation
        tried: set[str] = {m.lower() for m in (exclude_models or ())}
        if scenario_deadline is None and ctx.scenario_time_limit_seconds is not None:
            scenario_deadline = time.monotonic() + ctx.scenario_time_limit_seconds
        initial_spend = ctx.budget.scenario_spent_cny(ctx.scenario_name)
        while True:
            average = ctx.budget.seconds_per_remaining_scenario(ctx.remaining_scenarios)
            fast_only = average < FLAGSHIP_SECONDS_PER_SCENARIO
            if optional and fast_only:
                return None
            call_wait = ctx.budget.remaining_seconds
            if scenario_deadline is not None:
                call_wait = min(call_wait, scenario_deadline - time.monotonic())
            if fast_only:
                call_wait = min(call_wait, average)
            if continuation and call_wait < _CONTINUATION_SECONDS:
                return None
            available = [
                m
                for m in ctx.runtime_env.openai_models
                if m.strip().lower() not in ctx.llm_client.unavailable_models
                and m.strip().lower() not in tried
            ]
            if not available:
                return None
            healthy = [m for m in available if not ctx.llm_client.is_provider_cooling(m)]
            order = FAST_MODELS if fast_only else preferred
            model = (select_available_model(healthy, order, allow_fallback=False)
                     or select_available_model(available, order, allow_fallback=False))
            if not model:
                return None
            tried.add(model.lower())
            base = model.lower().rsplit("/", 1)[-1]
            effort = effort_override or role.model_reasoning_effort.get(
                model.lower(), role.model_reasoning_effort.get(base, role.reasoning_effort)
            )
            if first_model and escalate and effort_override is None:
                same_model = select_available_model([model], [first_model], allow_fallback=False)
                effort = "medium" if same_model else "low"
            if fast_only:
                effort = "low"
            effort = safe_reasoning_effort(model, "none" if repair else effort)
            token_limit = role.max_tokens if escalate else role.routine_max_tokens or role.max_tokens
            max_tokens = max(token_limit, min_output_tokens)
            if role_name == "adjudicator" and (escalate or effort in {"high", "max"}):
                max_tokens = max(max_tokens, 8192)
            if call_wait < minimum_call_seconds(model, effort, escalated=review_route):
                continue
            available_cny = min(
                ctx.budget.scenario_remaining_cny(
                    ctx.scenario_name, ctx.scenario_budget_cny, remaining_scenarios=ctx.remaining_scenarios,
                ),
                scenario_budget_remaining - (ctx.budget.scenario_spent_cny(ctx.scenario_name) - initial_spend),
            )
            if available_cny <= 0:
                return None
            resp = ctx.llm_client.chat_completion(
                model=model,
                messages=messages,
                reasoning_effort=effort,
                escalated=review_route,
                max_tokens=max_tokens,
                temperature=role.temperature,
                scenario_name=ctx.scenario_name,
                scenario_budget_cny=ctx.scenario_budget_cny,
                scenario_budget_remaining_cny=available_cny,
                remaining_scenarios=ctx.remaining_scenarios,
                max_wait_seconds=call_wait,
                min_average_seconds=(FLAGSHIP_SECONDS_PER_SCENARIO
                                     if optional or get_model_spec(model).name in FLAGSHIP_MODELS else 0.0),
                min_window_seconds=_CONTINUATION_SECONDS if continuation else 0.0,
                single_attempt=continuation,
            )
            if resp is not None or (continuation and not ctx.llm_client.last_call_budget_denied):
                return resp
            if first_model and ctx.llm_client.last_call_timed_out:
                return None
            if ctx.llm_client.last_call_timed_out and effort in {"high", "max"}:
                effort_override = "low"

    def _call_json_role(
        self,
        *,
        ctx: ScenarioRunContext,
        role_name: str,
        messages: list[dict[str, str]],
        scenario_budget_remaining: float,
        validate: Callable[[dict[str, Any]], Any],
        repair_scope: str,
        escalate: bool = False,
        previous_verdict: str | None = None,
        effort_override: str | None = None,
        scenario_deadline: float | None = None,
        first_model: str | None = None,
        continuation: bool = False,
    ) -> tuple[Any, Any, int, float]:
        calls = 0
        spent = 0.0
        request_messages = messages
        format_repair = False
        evidence_response = None
        retry_verdict = None
        min_output_tokens = 0
        schema = TRIAGE_SCHEMA if role_name == "triage" else ADJUDICATION_SCHEMA
        for attempt in range(2):
            prior_cost = ctx.budget.scenario_spent_cny(ctx.scenario_name)
            prior_calls = ctx.budget.scenario_calls(ctx.scenario_name)
            retry_triage = bool(attempt and role_name == "triage" and not format_repair)
            resp = self._call_role(
                ctx=ctx, role_name=role_name, messages=request_messages,
                scenario_budget_remaining=scenario_budget_remaining - spent, escalate=(escalate and not attempt) or retry_triage,
                effort_override=effort_override, repair=format_repair, min_output_tokens=min_output_tokens,
                scenario_deadline=scenario_deadline, first_model=first_model, continuation=continuation,
            )
            # A billed timeout may precede a successful response, or be the only billed attempt.
            calls += max(int(resp is not None), ctx.budget.scenario_calls(ctx.scenario_name) - prior_calls)
            spent += max(resp.cost_cny if resp is not None else 0.0,
                         ctx.budget.scenario_spent_cny(ctx.scenario_name) - prior_cost)
            if resp is None:
                return None, None, calls, spent
            data = resp.raw_json
            content = resp.content.strip()
            if not format_repair:
                evidence_response = resp
            try:
                if not content or not isinstance(data, dict):
                    raise ValueError("expected one JSON object")
                if retry_verdict is not None and data.get("verdict") != retry_verdict:
                    raise ValueError("repair changed the verdict")
                parsed = validate(data)
                if isinstance(parsed, Adjudication) and evidence_response is not None:
                    # A formatting-only repair never saw the original telemetry.
                    parsed.model = evidence_response.model
                    parsed.reasoning_effort = evidence_response.reasoning_effort
                return resp, parsed, calls, spent
            except ValueError as err:
                if (attempt or continuation or (first_model and not content)
                        or scenario_budget_remaining - spent < .005 or ctx.budget.remaining_seconds < 20):
                    return resp, None, calls, spent
                # A short correction is meaningful only if there are actual decisions to edit.
                draft_verdict = data.get("verdict") if content and isinstance(data, dict) else None
                if (draft_verdict in ("attack", "benign") and previous_verdict in (None, draft_verdict)
                        and any(isinstance(data.get(k), (list, dict)) and data[k] for k in _DECISION_FIELDS)):
                    format_repair = True
                    retry_verdict = draft_verdict
                    request_messages = [
                        {"role": "system", "content": (
                            f"Correct only the reported format or reference error. Preserve verdict={retry_verdict} "
                            f"and supported decisions. Return one compact JSON object. Schema: {schema}"
                        )},
                        {"role": "assistant", "content": json.dumps(data, ensure_ascii=False, separators=(",", ":"))},
                        {"role": "user", "content": f"Validation error: {err}. Allowed references: {repair_scope}"},
                    ]
                else:
                    retry_verdict = previous_verdict
                    effort_override = "low" if resp.reasoning_effort in {"high", "max"} else resp.reasoning_effort
                    min_output_tokens = 6144 if role_name == "triage" else 8192
                    instruction = ("Use the original evidence above. Keep reasoning brief and output the "
                                   "complete, valid JSON object immediately.")
                    if previous_verdict is not None:
                        instruction += f" Preserve the validated {previous_verdict} verdict while checking the records."
                    request_messages = [*messages, {"role": "user", "content": instruction}]
        raise AssertionError("unreachable")

    def _run_llm_adjudication(
        self, *, ctx: ScenarioRunContext, graph: ScenarioEntityGraph, max_clusters: int,
        max_events: int, ta_limit: int, max_physical_ids: int, min_time_for_llm: float,
        scenario_deadline: float | None = None, deterministic: ScenarioPrediction | None = None,
    ) -> tuple[ScenarioPrediction | None, int, float]:
        llm_calls = 0
        spent = 0.0
        rem_budget = ctx.budget.scenario_remaining_cny(
            ctx.scenario_name, ctx.scenario_budget_cny, remaining_scenarios=ctx.remaining_scenarios,
        )
        if scenario_deadline is None and ctx.scenario_time_limit_seconds is not None:
            scenario_deadline = time.monotonic() + ctx.scenario_time_limit_seconds

        def time_left() -> float:
            if scenario_deadline is None:
                return ctx.budget.remaining_seconds
            return min(ctx.budget.remaining_seconds, scenario_deadline - time.monotonic())

        def call(role: str, messages: list[dict[str, str]], validate: Callable, scope: str,
                 *, previous_verdict: str | None = None, first_model: str | None = None,
                 continuation: bool = False) -> tuple:
            nonlocal llm_calls, spent, rem_budget
            prior_calls = ctx.budget.scenario_calls(ctx.scenario_name)
            prior_cost = ctx.budget.scenario_spent_cny(ctx.scenario_name)
            count, cost = 0, 0.0
            try:
                resp, parsed, count, cost = self._call_json_role(
                    ctx=ctx, role_name=role, messages=messages, validate=validate, repair_scope=scope,
                    scenario_budget_remaining=rem_budget, escalate=previous_verdict is not None,
                    previous_verdict=previous_verdict, first_model=first_model,
                    scenario_deadline=scenario_deadline, continuation=continuation,
                )
                return resp, parsed
            finally:
                # A gateway failure can settle a billable attempt before it raises.
                llm_calls += max(count, ctx.budget.scenario_calls(ctx.scenario_name) - prior_calls)
                cost = max(cost, ctx.budget.scenario_spent_cny(ctx.scenario_name) - prior_cost)
                spent += cost
                rem_budget = max(0.0, rem_budget - cost)

        def fallback(review: EventReview | None = None) -> ScenarioPrediction:
            pred = deterministic if deterministic is not None else self._emit_deterministic(
                graph=graph, ta_limit=ta_limit, max_physical_ids=max_physical_ids,
            )
            shown = set(review.shown_alias_to_id.values()) if review is not None else set()
            exact: set[str] = set()
            if review is not None:
                anchors = shown.intersection(pred.physical_id_set)
                deterministic_clusters = set(pred.metadata.get("confirmed_clusters", []))
                for cluster in graph.clusters:
                    if cluster.cluster_id in deterministic_clusters & review.allowed_cluster_ids:
                        exact.update(_exact_backfill(graph, cluster, anchors.intersection(cluster.event_ids), shown))
            return ScenarioPrediction(pred.ta_physical_ids, pred.physical_id_set,
                                      {**pred.metadata, **_submission_counts(pred.physical_id_set, shown, exact)})

        candidates = graph.clusters[:max(0, max_clusters)]
        compact = (len(graph.clusters) <= 4 and len(candidates) == len(graph.clusters)
                   and len({pid for c in candidates for pid in c.event_ids if pid in graph.events}) <= max_events)
        untriaged = compact
        borderline: list[EntityCluster] = []
        triage_conf = .85
        triage_verdict = None
        if compact:
            selected = list(candidates)
            summary = "Direct event-level adjudication."
        else:
            allowed = {c.cluster_id for c in candidates}
            scope = ", ".join(c.cluster_id for c in candidates)
            _, triage = call("triage", build_cluster_triage_messages(
                scenario_name=ctx.scenario_name, graph=graph, max_clusters=max_clusters,
            ), lambda data: _parse_triage(data, allowed), scope)
            if triage is None:
                if rem_budget < .005 or time_left() < min_time_for_llm:
                    return fallback(), llm_calls, spent
                selected = (self._select_deterministic_clusters(graph) or candidates)[:4]
                summary = "Triage unavailable. Inspect these deterministically ranked candidates."
                untriaged = True
            else:
                triage_conf = triage.get("confidence", .8)
                triage_verdict = triage["verdict"]
                summary = str(triage.get("attack_summary") or "")[:1200]
                selected = _resolve_clusters(graph, triage["selected_clusters"])
                borderline = _resolve_clusters(graph, triage["borderline_clusters"],
                                               exclude={c.cluster_id for c in selected})
                if not selected and triage_verdict == "benign":
                    strong = [c for c in candidates if c.max_rule_score >= .90]
                    if not borderline and not strong and triage_conf >= .72:
                        return ScenarioPrediction(metadata={"triage_verdict": "benign", "continuation_page_used": False,
                                                  "triage_conf": triage_conf, **_submission_counts([])}), llm_calls, spent
                    selected = (strong or borderline or candidates)[:2]
                    borderline = [c for c in borderline if c not in selected]
                elif not selected:
                    if borderline:
                        selected, borderline = borderline[:2], borderline[2:]
                    else:
                        selected = (self._select_deterministic_clusters(graph) or candidates)[:2]
                        untriaged = True
            borderline.extend(_collect_companion_clusters(graph, selected, borderline))

        if not selected or rem_budget < .005 or time_left() <= 8:
            return fallback(), llm_calls, spent
        review = build_event_review(
            scenario_name=ctx.scenario_name, graph=graph, selected_clusters=selected,
            borderline_clusters=borderline, triage_summary=summary, max_events=max_events,
            untriaged=untriaged,
        )
        if not review.shown_alias_to_id:
            return fallback(), llm_calls, spent
        scope = review.alias_scope()
        borderline_ids = {c.cluster_id for c in borderline}

        def validate(data: dict[str, Any]) -> Adjudication:
            return _parse_decisions(data, review, borderline_ids)

        resp, decision = call("adjudicator", review.messages, validate, scope)
        if decision is None:
            return fallback(review), llm_calls, spent

        reason = _rule_disagreement(graph, selected + borderline, review, decision)
        if not reason and (triage_conf < .68 or len(selected) >= 4):
            if decision.confidence < .72:
                reason = "The event-level verdict has low confidence."
            elif triage_conf < .68 and decision.verdict != triage_verdict:
                reason = "Triage and event-level adjudication disagree on the verdict."
        if (reason and rem_budget > 0 and
                ctx.budget.seconds_per_remaining_scenario(ctx.remaining_scenarios) >= FLAGSHIP_SECONDS_PER_SCENARIO):
            first_json = json.dumps(resp.raw_json, ensure_ascii=False, separators=(",", ":"))
            messages = [*review.messages, {"role": "assistant", "content": first_json},
                        {"role": "user", "content": f"{reason} {_RECHECK_PROMPT}"}]
            try:
                _, reconsidered = call("adjudicator", messages, validate, scope,
                                       previous_verdict=decision.verdict, first_model=decision.model)
                if reconsidered is not None and (
                    reconsidered.verdict == "benign" or any(reconsidered.approved_by_cluster.values())
                ):
                    decision = reconsidered
            except Exception as err:
                logger.warning("[%s] Keeping first adjudication after review error: %s", ctx.scenario_name, err)

        clusters = selected + borderline

        def materialize(pages: list[tuple[EventReview, Adjudication]]) -> ScenarioPrediction:
            return self._materialize_pages(
                ctx=ctx, graph=graph, clusters=clusters, pages=pages, ta_limit=ta_limit,
                max_physical_ids=max_physical_ids, triage_conf=triage_conf,
            )

        first_page = (review, decision)
        prediction = materialize([first_page])
        if (len(review.shown_alias_to_id) == max_events and rem_budget >= _CONTINUATION_MIN_CNY
                and time_left() >= _CONTINUATION_SECONDS
                and ctx.budget.seconds_per_remaining_scenario(ctx.remaining_scenarios) >= FLAGSHIP_SECONDS_PER_SCENARIO):
            try:
                confirmed_context = {
                    cid: {"events": len(ids), "hosts": sorted({graph.events[pid].host[:64] for pid in ids})[:4]}
                    for cid, ids in decision.approved_by_cluster.items() if ids
                }
                context = (f"First-page verdict={decision.verdict}. Confirmed clusters: {json.dumps(confirmed_context)}. "
                           f"Confirmed tactics: {', '.join(prediction.ta_physical_ids) or 'none'}.")
                page = build_event_review(
                    scenario_name=ctx.scenario_name, graph=graph, selected_clusters=selected,
                    borderline_clusters=borderline, triage_summary=context, max_events=max_events,
                    untriaged=untriaged, previous_page=review,
                )
                if page.shown_alias_to_id:
                    _, additional = call("adjudicator", page.messages,
                                         lambda data: _parse_decisions(data, page, borderline_ids),
                                         page.alias_scope(), continuation=True)
                    if additional and any(additional.approved_by_cluster.values()):
                        prediction = materialize([first_page, (page, additional)])
            except Exception as err:
                logger.warning("[%s] Keeping first adjudication after continuation error: %s", ctx.scenario_name, err)
        return prediction, llm_calls, spent

    def _materialize_pages(
        self, *, ctx: ScenarioRunContext, graph: ScenarioEntityGraph, clusters: list[EntityCluster],
        pages: list[tuple[EventReview, Adjudication]], ta_limit: int, max_physical_ids: int,
        triage_conf: float,
    ) -> ScenarioPrediction:
        if all(decision.verdict == "benign" for _, decision in pages):
            return ScenarioPrediction(metadata={"adjudicator_verdict": "benign", "continuation_page_used": False,
                                                 **_submission_counts([])})
        shown = {pid for review, _ in pages for pid in review.shown_alias_to_id.values()}
        excluded = {pid for _, decision in pages for pid in decision.excluded}
        blocked = shown | excluded
        admitted: set[str] = set()
        exact: set[str] = set()
        confirmed_ids: set[str] = set()
        ta_aliases: dict[str, str] = {}
        tactics: list[dict[str, Any]] = []
        out_cfg = ctx.config.output
        general_conf = float(out_cfg.get("min_general_ta_confidence", .72))
        for page_number, (review, decision) in enumerate(pages, 1):
            for cluster in clusters:
                cid = cluster.cluster_id
                if anchors := decision.approved_by_cluster.get(cid):
                    admitted.update(anchors)
                    confirmed_ids.add(cid)
                    if cid in decision.backfill_clusters:
                        exact.update(_exact_backfill(graph, cluster, anchors, blocked))
            ta_aliases.update((a, pid) for a, pid in review.shown_alias_to_id.items()
                              if pid not in excluded and not decision.rejected.issuperset(review.shown_alias_to_clusters[a]))
            tactics.extend(t for t in decision.tactics if page_number == 1 or t.get("confidence", .8) >= general_conf)
        confirmed = [c for c in clusters if c.cluster_id in confirmed_ids]
        admissible = admitted | exact
        ordered = list(dict.fromkeys(pid for c in confirmed for pid in c.event_ids if pid in admissible))
        ta_map = calibrate_llm_tactics(
            tactics, alias_to_pid=ta_aliases, confirmed_ids=ordered, events_by_id=graph.events,
            rule_hits_by_id=graph.rule_hits_by_id, ta_evidence_limit=ta_limit, verdict="attack",
            min_high_prior_conf=float(out_cfg.get("min_high_prior_ta_confidence", .60)),
            min_general_conf=general_conf,
            managed_assets=graph.managed_assets,
        )
        final_ids = _cap_physical_ids(
            graph=graph, clusters=confirmed, excluded_pids=excluded, extra_ids=[],
            must_keep_ids=[pids[0] for pids in ta_map.values() if pids], max_physical_ids=max_physical_ids,
            admissible_ids=admissible,
        )
        return ScenarioPrediction(ta_map, final_ids, {
            "mode": "adjudicated", "confirmed_clusters": [c.cluster_id for c in confirmed],
            "excluded_count": len(excluded), "triage_conf": triage_conf,
            "adj_model": pages[0][1].model, "adj_effort": pages[0][1].reasoning_effort,
            "continuation_page_used": len(pages) > 1,
            **_submission_counts(final_ids, shown, exact),
        })

    def _materialize_from_clusters(
        self, *, graph: ScenarioEntityGraph, clusters: list[EntityCluster], ta_limit: int,
        max_physical_ids: int, note: str,
    ) -> ScenarioPrediction:
        admitted: set[str] = set()
        for cluster in clusters:
            anchors = {hit.physical_id for hit in cluster.rule_hits if hit.score >= .78}
            anchors.update(pid for pid in cluster.seed_ids if pid in graph.novel_image_ids)
            anchors.intersection_update(cluster.event_ids)
            anchors.intersection_update(graph.events)
            members = anchors | _exact_backfill(graph, cluster, anchors, anchors)
            # Preserve the graph's process, connection and login attribution for the
            # independently selected deterministic clusters, including cross-source records.
            for key in cluster.process_keys:
                if node := graph.procs.get(key):
                    members.update(graph._collect_process_events(node))
            for uid in cluster.zeek_uids:
                members.update(graph._expand_zeek_uid(uid))
            members.update(cluster.standalone_event_ids)
            members.update(cluster.ancestor_ids)
            members.update(cluster.login_ids)
            admitted.update(pid for pid in cluster.event_ids if pid in members and pid in graph.events)
        ordered = list(dict.fromkeys(pid for c in clusters for pid in c.event_ids if pid in admitted))
        ta_map = build_deterministic_tactics(
            ordered, events_by_id=graph.events, rule_hits_by_id=graph.rule_hits_by_id,
            ta_evidence_limit=ta_limit, managed_assets=graph.managed_assets,
        )
        final_ids = _cap_physical_ids(
            graph=graph, clusters=clusters, excluded_pids=set(), extra_ids=[],
            must_keep_ids=[pids[0] for pids in ta_map.values() if pids], max_physical_ids=max_physical_ids,
            admissible_ids=admitted,
        )
        return ScenarioPrediction(ta_map, final_ids, {"mode": note, "continuation_page_used": False,
                                  "confirmed_clusters": [c.cluster_id for c in clusters],
                                  **_submission_counts(final_ids)})

    def _select_deterministic_clusters(self, graph: ScenarioEntityGraph) -> list[EntityCluster]:
        chosen: list[EntityCluster] = []
        for c in graph.clusters[:16]:
            if len(c.event_ids) > 250 and not c.has_novel_image:
                continue
            if c.repeat_count >= 2 and c.max_rule_score < 0.88 and not c.has_novel_image:
                continue
            if c.repeat_count >= 4 and c.max_rule_score < 0.92:
                continue
            distinct_rules = len({h.rule_id for h in c.rule_hits})
            has_second_signal = (
                c.has_novel_image
                or distinct_rules >= 2
                or len(c.modalities) >= 2
                or len(c.hosts) >= 2
            )
            if (
                c.max_rule_score >= 0.90
                or (c.max_rule_score >= 0.85 and has_second_signal)
                or (c.has_novel_image and c.max_rule_score >= 0.78)
                or (
                    c.has_novel_image
                    and len(c.process_keys) >= 2
                    and c.score >= 4.0
                    and len(c.event_ids) <= 60
                )
            ):
                chosen.append(c)
        return chosen[:6]

    def _emit_deterministic(
        self,
        *,
        graph: ScenarioEntityGraph,
        ta_limit: int,
        max_physical_ids: int,
    ) -> ScenarioPrediction:
        chosen = self._select_deterministic_clusters(graph)
        if not chosen:
            return ScenarioPrediction(
                ta_physical_ids={},
                physical_id_set=[],
                metadata={"mode": "deterministic_empty", "continuation_page_used": False, **_submission_counts([])},
            )
        return self._materialize_from_clusters(
            graph=graph,
            clusters=chosen,
            ta_limit=ta_limit,
            max_physical_ids=max_physical_ids,
            note="deterministic_fallback",
        )


def _cap_physical_ids(
    *,
    graph: ScenarioEntityGraph,
    clusters: list[EntityCluster],
    excluded_pids: set[str],
    extra_ids: list[str],
    must_keep_ids: list[str],
    max_physical_ids: int,
    admissible_ids: set[str] | None = None,
) -> list[str]:
    ordered_all: list[str] = []
    seen_all: set[str] = set()
    per_cluster_ids: list[list[str]] = []
    for c in clusters:
        c_ids = [pid for pid in c.event_ids if pid not in excluded_pids
                 and (admissible_ids is None or pid in admissible_ids)]
        per_cluster_ids.append(c_ids)
        for pid in c_ids:
            if pid not in seen_all:
                seen_all.add(pid)
                ordered_all.append(pid)
    for pid in extra_ids:
        if pid not in excluded_pids and pid not in seen_all and (admissible_ids is None or pid in admissible_ids):
            seen_all.add(pid)
            ordered_all.append(pid)

    if len(ordered_all) <= max_physical_ids:
        return ordered_all

    selected: list[str] = []
    chosen_set: set[str] = set()

    def _take(pid: str) -> bool:
        if len(selected) >= max_physical_ids:
            return False
        if pid in seen_all and pid not in chosen_set:
            chosen_set.add(pid)
            selected.append(pid)
        return len(selected) < max_physical_ids

    for pid in must_keep_ids:
        if not _take(pid):
            break

    for c, c_ids in zip(clusters, per_cluster_ids, strict=False):
        seed_set = set(c.seed_ids)
        for pid in c_ids:
            if (pid in seed_set or pid in graph.rule_hits_by_id) and not _take(pid):
                break
        if len(selected) >= max_physical_ids:
            break

    if len(selected) < max_physical_ids:
        cursors = [0] * len(per_cluster_ids)
        progressed = True
        while len(selected) < max_physical_ids and progressed:
            progressed = False
            for idx, c_ids in enumerate(per_cluster_ids):
                while cursors[idx] < len(c_ids):
                    pid = c_ids[cursors[idx]]
                    cursors[idx] += 1
                    if pid not in chosen_set:
                        _take(pid)
                        progressed = True
                        break
                if len(selected) >= max_physical_ids:
                    break

    if len(selected) < max_physical_ids:
        for pid in extra_ids:
            if not _take(pid):
                break

    return [pid for pid in ordered_all if pid in chosen_set]


def _resolve_clusters(
    graph: ScenarioEntityGraph,
    raw_ids: Any,
    *,
    exclude: set[str] | None = None,
) -> list[EntityCluster]:
    if not isinstance(raw_ids, list):
        return []
    excl = exclude or set()
    out: list[EntityCluster] = []
    seen: set[str] = set()
    for tok in raw_ids:
        raw_str = str(tok).strip()
        if not raw_str:
            continue
        m = _CLUSTER_ID_RE.search(raw_str)
        candidates = [raw_str.upper()]
        if m:
            num = int(m.group(1))
            candidates.insert(0, f"C{num:03d}")
        cluster: EntityCluster | None = None
        for cid in candidates:
            if cid in excl or cid in seen:
                cluster = None
                break
            found = graph.get_cluster(cid)
            if found is not None:
                cluster = found
                break
        if cluster is not None and cluster.cluster_id not in excl and cluster.cluster_id not in seen:
            seen.add(cluster.cluster_id)
            out.append(cluster)
    return out
