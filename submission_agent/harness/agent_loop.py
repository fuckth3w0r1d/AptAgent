from __future__ import annotations

import json
import math
import re
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

from submission_agent.graph.entity_graph import EntityCluster, ScenarioEntityGraph
from submission_agent.harness.evidence_basket import EvidenceBasket
from submission_agent.harness.forensic_tools import ForensicToolbox
from submission_agent.llm.catalog import select_available_model
from submission_agent.llm.client import CallOutcome, LLMResponse
from submission_agent.llm.cluster_prompts import (
    build_initial_vote_messages,
    build_investigator_initial_messages,
    build_ta_specialist_messages,
    build_verifier_messages,
)
from submission_agent.pipeline.base import ScenarioRunContext
from submission_agent.pipeline.id_selection import cap_physical_ids
from submission_agent.pipeline.ta_calibrator import (
    aggregate_voted_tactics,
    calibrate_llm_tactics,
)
from submission_agent.schema import ScenarioPrediction
from submission_agent.utils.logging_utils import get_logger

logger = get_logger("aptagent.harness")

_JSON_REPAIR_PROMPT = (
    "Your previous reply was not valid JSON or missed required fields. "
    "Return ONLY a single valid JSON object matching the required schema, "
    "with no markdown fences, commentary, or trailing commas."
)
_DS_PRIMARY = ["deepseek-v4.1-flash", "glm-5.3-flash", "glm-5.3", "hy4-flash"]
_DS_ADJUDICATOR = ["deepseek-v4.1-flash", "glm-5.3", "glm-5.3-flash", "hy4"]
_GLM_FLASH_ASSIST = ["glm-5.3-flash", "deepseek-v4.1-flash", "hy4-flash"]
_GLM_STRONG_ASSIST = ["glm-5.3", "glm-5.3-flash", "deepseek-v4.1-flash", "hy4-flash"]


@dataclass(slots=True)
class InvestigationProposal:
    verdict: str
    confirmed_clusters: list[EntityCluster] = field(default_factory=list)
    extra_pids: list[str] = field(default_factory=list)
    excluded_pids: set[str] = field(default_factory=set)
    attack_summary: str = ""
    confidence: float = 0.8
    draft_tactics: list[dict[str, Any]] = field(default_factory=list)
    tool_turns: int = 0


@dataclass(slots=True)
class InitialVoteOutcome:
    status: str
    attack_votes: int = 0
    benign_votes: int = 0
    total_valid: int = 0
    consensus_clusters: list[EntityCluster] = field(default_factory=list)
    lead_cluster_ids: list[str] = field(default_factory=list)
    summary: str = ""
    confidence: float = 0.8


class HarnessRunner:
    def __init__(
        self,
        *,
        ctx: ScenarioRunContext,
        graph: ScenarioEntityGraph,
        tier: int,
        ta_limit: int,
        max_physical_ids: int,
        max_clusters: int,
        max_events: int,
        min_time_for_llm: float,
        scenario_deadline: float | None,
    ) -> None:
        self.ctx = ctx
        self.graph = graph
        self.tier = tier
        self.ta_limit = ta_limit
        self.max_physical_ids = max_physical_ids
        self.max_clusters = max_clusters
        self.max_events = max_events
        self.min_time_for_llm = min_time_for_llm
        self.scenario_deadline = scenario_deadline
        self._state_lock = threading.Lock()
        self.llm_calls = 0
        self.spent_cny = 0.0
        self.rem_budget = max(0.0, float(ctx.scenario_budget_cny))
        self.basket = EvidenceBasket(graph)
        self.toolbox = ForensicToolbox(graph, self.basket)
        self.strong_signal_clusters: list[EntityCluster] = []
        self._initial_lead_ids: list[str] = []

    def _remaining_scenario_seconds(self) -> float:
        rem_global = self.ctx.budget.remaining_seconds
        if self.scenario_deadline is None:
            return rem_global
        return max(0.0, min(rem_global, self.scenario_deadline - time.monotonic()))

    def _current_rem_budget(self) -> float:
        with self._state_lock:
            return self.rem_budget

    def _record_outcome_cost(self, outcome: CallOutcome) -> None:
        charged = outcome.charged_cny
        if charged <= 0.0 and outcome.response is not None:
            charged = outcome.response.cost_cny
        with self._state_lock:
            if outcome.response is not None:
                self.llm_calls += 1
            if charged > 0.0:
                self.spent_cny += charged
                self.rem_budget = max(0.0, self.rem_budget - charged)

    def _call_role(
        self,
        *,
        role_name: str,
        messages: list[dict[str, str]],
        effort_override: str | None = "low",
        temperature_override: float | None = None,
        max_tokens_override: int | None = None,
        call_timeout_seconds: float | None = None,
        stage_deadline: float | None = None,
        max_attempts: int = 4,
        preferred_models_override: list[str] | None = None,
    ) -> CallOutcome:
        client = self.ctx.llm_client
        if client is None:
            return CallOutcome(response=None, error="no_client")
        role = self.ctx.config.resolve_llm_role(role_name)
        preferred = list(preferred_models_override) if preferred_models_override else list(role.models)
        tried: set[str] = set()
        downgraded_models: set[str] = set()
        cur_effort = effort_override
        max_tokens = max_tokens_override if max_tokens_override is not None else role.max_tokens
        temperature = temperature_override if temperature_override is not None else role.temperature

        for _ in range(max(1, int(max_attempts))):
            now = time.monotonic()
            hard_deadline = self.ctx.budget.deadline_monotonic - 5.0
            if self.scenario_deadline is not None:
                hard_deadline = min(hard_deadline, self.scenario_deadline)
            if stage_deadline is not None:
                hard_deadline = min(hard_deadline, stage_deadline)
            call_wait = max(0.0, hard_deadline - now)
            if call_timeout_seconds is not None:
                call_wait = min(call_wait, call_timeout_seconds)
            if call_wait <= 8.0:
                return CallOutcome(response=None, error="deadline_reached")
            available = [
                m
                for m in self.ctx.runtime_env.openai_models
                if not client.is_model_unavailable(m) and m.strip().lower() not in tried
            ]
            if not available:
                return CallOutcome(response=None, error="no_available_models")
            healthy = [m for m in available if not client.is_provider_cooling(m)]
            pool = healthy or available
            model = select_available_model(pool, preferred)
            if not model:
                return CallOutcome(response=None, error="no_model_selected")
            model_low = model.lower()
            model_base = model_low.rsplit("/", 1)[-1]
            effort = cur_effort or role.model_reasoning_effort.get(model_low, role.reasoning_effort)
            if model_base == "hy4":
                effort = "none"
            outcome = client.chat_completion_outcome(
                model=model,
                messages=messages,
                reasoning_effort=effort,
                max_tokens=max_tokens,
                temperature=temperature,
                scenario_budget_remaining_cny=self._current_rem_budget(),
                max_wait_seconds=call_wait,
                deadline=hard_deadline,
                scenario_name=self.ctx.scenario_name,
            )
            self._record_outcome_cost(outcome)
            if outcome.response is not None:
                return outcome
            if outcome.timed_out and effort in {"high", "max"} and model_low not in downgraded_models:
                downgraded_models.add(model_low)
                cur_effort = "low"
                continue
            tried.add(model_low)
            if outcome.timed_out and effort in {"high", "max"}:
                cur_effort = "low"
        return CallOutcome(response=None, error="all_attempts_failed")

    def _call_json_role(
        self,
        *,
        role_name: str,
        messages: list[dict[str, str]],
        effort_override: str | None = "low",
        temperature_override: float | None = None,
        max_tokens_override: int | None = None,
        call_timeout_seconds: float | None = None,
        stage_deadline: float | None = None,
        max_attempts: int = 4,
        preferred_models_override: list[str] | None = None,
    ) -> tuple[LLMResponse | None, dict[str, Any] | None]:
        outcome = self._call_role(
            role_name=role_name,
            messages=messages,
            effort_override=effort_override,
            temperature_override=temperature_override,
            max_tokens_override=max_tokens_override,
            call_timeout_seconds=call_timeout_seconds,
            stage_deadline=stage_deadline,
            max_attempts=max_attempts,
            preferred_models_override=preferred_models_override,
        )
        resp = outcome.response
        if resp is None:
            return None, None
        if isinstance(resp.raw_json, dict) and resp.raw_json:
            return resp, resp.raw_json

        rem_s = self._remaining_scenario_seconds()
        if stage_deadline is not None:
            rem_s = min(rem_s, max(0.0, stage_deadline - time.monotonic()))
        if self._current_rem_budget() < 0.006 or rem_s < 20.0:
            return resp, None

        role = self.ctx.config.resolve_llm_role(role_name)
        base_max_tokens = max_tokens_override if max_tokens_override is not None else role.max_tokens
        if resp.content.strip():
            repair_msgs = [
                *messages,
                {"role": "assistant", "content": resp.content[:2000]},
                {"role": "user", "content": _JSON_REPAIR_PROMPT},
            ]
            repair_effort: str | None = "low"
            repair_max_tokens = base_max_tokens
        else:
            if messages:
                repair_msgs = [
                    *messages[:-1],
                    {
                        "role": messages[-1]["role"],
                        "content": messages[-1]["content"]
                        + "\nKeep reasoning concise and output the final JSON object promptly.",
                    },
                ]
            else:
                repair_msgs = []
            prev_eff = resp.reasoning_effort or effort_override or "low"
            if prev_eff in {"high", "max"}:
                repair_effort = "medium" if rem_s >= 90.0 else "low"
            elif prev_eff == "medium":
                repair_effort = "low"
            else:
                repair_effort = "low"
            repair_max_tokens = min(6144, max(base_max_tokens + 512, int(base_max_tokens * 1.5)))
        retry = self._call_role(
            role_name=role_name,
            messages=repair_msgs,
            effort_override=repair_effort,
            max_tokens_override=repair_max_tokens,
            call_timeout_seconds=call_timeout_seconds,
            stage_deadline=stage_deadline,
            max_attempts=min(2, max_attempts),
            preferred_models_override=preferred_models_override,
        )
        if retry.response is None:
            return resp, None
        if isinstance(retry.response.raw_json, dict) and retry.response.raw_json:
            return retry.response, retry.response.raw_json
        return retry.response, None

    def _run_parallel_json_calls(
        self,
        *,
        role_name: str,
        message_batches: list[list[dict[str, str]]],
        effort_override: str = "low",
        temperature_override: float | None = None,
        max_tokens_override: int | None = None,
        call_timeout_seconds: float | None = None,
        stage_timeout_seconds: float | None = None,
        max_attempts: int = 2,
        preferred_models_per_batch: list[list[str] | None] | None = None,
        effort_per_batch: list[str | None] | None = None,
        temperature_per_batch: list[float | None] | None = None,
    ) -> list[tuple[LLMResponse | None, dict[str, Any] | None]]:
        if not message_batches:
            return []
        stage_deadline = (
            time.monotonic() + stage_timeout_seconds
            if stage_timeout_seconds is not None
            else None
        )

        def _slot_pref(idx: int) -> list[str] | None:
            if preferred_models_per_batch and idx < len(preferred_models_per_batch):
                return preferred_models_per_batch[idx]
            return None

        def _slot_effort(idx: int) -> str:
            if effort_per_batch and idx < len(effort_per_batch) and effort_per_batch[idx] is not None:
                return str(effort_per_batch[idx])
            return effort_override

        def _slot_temp(idx: int) -> float | None:
            if temperature_per_batch and idx < len(temperature_per_batch) and temperature_per_batch[idx] is not None:
                return float(temperature_per_batch[idx])
            return temperature_override

        if len(message_batches) == 1:
            return [
                self._call_json_role(
                    role_name=role_name,
                    messages=message_batches[0],
                    effort_override=_slot_effort(0),
                    temperature_override=_slot_temp(0),
                    max_tokens_override=max_tokens_override,
                    call_timeout_seconds=call_timeout_seconds,
                    stage_deadline=stage_deadline,
                    max_attempts=max_attempts,
                    preferred_models_override=_slot_pref(0),
                )
            ]
        with ThreadPoolExecutor(max_workers=len(message_batches)) as pool:
            futures = [
                pool.submit(
                    self._call_json_role,
                    role_name=role_name,
                    messages=msgs,
                    effort_override=_slot_effort(idx),
                    temperature_override=_slot_temp(idx),
                    max_tokens_override=max_tokens_override,
                    call_timeout_seconds=call_timeout_seconds,
                    stage_deadline=stage_deadline,
                    max_attempts=max_attempts,
                    preferred_models_override=_slot_pref(idx),
                )
                for idx, msgs in enumerate(message_batches)
            ]
            out: list[tuple[LLMResponse | None, dict[str, Any] | None]] = []
            for fut in futures:
                try:
                    out.append(fut.result())
                except Exception:
                    out.append((None, None))
            return out

    def run(self) -> tuple[ScenarioPrediction | None, int, float]:
        total_events_in_clusters = sum(len(c.event_ids) for c in self.graph.clusters)
        is_compact = len(self.graph.clusters) <= 4 and total_events_in_clusters <= self.max_events
        initial_clusters = (
            list(self.graph.clusters)
            if is_compact
            else self.graph.select_stratified_clusters(max_clusters=self.max_clusters)
        )
        linked_cids = {str(lk[k]) for lk in self.graph.cross_cluster_links for k in ("src", "dst")}
        self.strong_signal_clusters = [
            c
            for c in self.graph.clusters
            if c.max_rule_score >= 0.90
            or (
                c.max_rule_score >= 0.84
                and (c.has_novel_image or len(c.modalities) >= 2 or len(c.hosts) >= 2 or c.cluster_id in linked_cids)
            )
            or (
                c.has_novel_image
                and c.max_rule_score >= 0.78
                and (len(c.modalities) >= 2 or len(c.hosts) >= 2 or c.cluster_id in linked_cids)
            )
        ]
        if not is_compact and self.strong_signal_clusters:
            init_id_set = {c.cluster_id for c in initial_clusters}
            strong_id_set = {c.cluster_id for c in self.strong_signal_clusters}
            missing_strong = [c for c in self.strong_signal_clusters if c.cluster_id not in init_id_set]
            for ms in missing_strong:
                if len(initial_clusters) < self.max_clusters:
                    initial_clusters.append(ms)
                    init_id_set.add(ms.cluster_id)
                else:
                    for repl_idx in range(len(initial_clusters) - 1, -1, -1):
                        if initial_clusters[repl_idx].cluster_id not in strong_id_set:
                            init_id_set.discard(initial_clusters[repl_idx].cluster_id)
                            initial_clusters[repl_idx] = ms
                            init_id_set.add(ms.cluster_id)
                            break
        hint_ids = [str(lk[k]) for lk in self.graph.cross_cluster_links[:10] for k in ("src", "dst")]
        self.basket.register_visible_clusters([c.cluster_id for c in initial_clusters] + hint_ids, is_initial=True)

        vote = self._run_initial_vote(initial_clusters=initial_clusters, is_compact=is_compact)
        self._initial_lead_ids = list(vote.lead_cluster_ids)
        logger.info(
            "[%s] InitialVote status=%s attack=%d/%d consensus=%s leads=%s",
            self.graph.scenario_name,
            vote.status,
            vote.attack_votes,
            vote.total_valid,
            [c.cluster_id for c in vote.consensus_clusters],
            vote.lead_cluster_ids[:6],
        )

        if vote.status == "benign":
            return (
                ScenarioPrediction(
                    ta_physical_ids={},
                    physical_id_set=[],
                    metadata={
                        "mode": "harness_vote_benign",
                        "tier": self.tier,
                        "initial_vote": f"{vote.attack_votes}/{vote.total_valid}",
                        "confidence": vote.confidence,
                    },
                ),
                self.llm_calls,
                self.spent_cny,
            )

        vote_guidance = ""
        initial_best_attack: InvestigationProposal | None = None
        require_tool_before_benign = False

        if vote.status == "attack":
            consensus_ids = [c.cluster_id for c in vote.consensus_clusters]
            lead_note = (
                f" Secondary low-vote/suspect leads to inspect with tools: {vote.lead_cluster_ids[:8]}."
                if vote.lead_cluster_ids
                else ""
            )
            vote_guidance = (
                f"Initial multi-sample vote ({vote.attack_votes}/{vote.total_valid} samples detected an attack): "
                f"initial candidate clusters={consensus_ids}.{lead_note} "
                f"Hypothesis summary: {vote.summary or '-'} "
                "Treat these initial candidates as unverified hypotheses: use forensic tools to verify each candidate, "
                "DROP any cluster that turns out to be routine enterprise admin/dev noise or on an unrelated host, "
                "and uncover any missing attack stages on truly compromised hosts."
            )
            if vote.consensus_clusters:
                initial_best_attack = InvestigationProposal(
                    verdict="attack",
                    confirmed_clusters=list(vote.consensus_clusters),
                    attack_summary=vote.summary,
                    confidence=vote.confidence,
                )
            require_tool_before_benign = vote.attack_votes >= 2
        elif vote.status == "benign_strong_check":
            strong_ids = [c.cluster_id for c in self.strong_signal_clusters[:5]]
            extra_leads = [cid for cid in vote.lead_cluster_ids if cid not in strong_ids][:4]
            inspect_targets = strong_ids + extra_leads
            if strong_ids:
                reason_text = f"the following candidate cluster(s) carry strong corroborated behavioral rule signals: {strong_ids}"
                if extra_leads:
                    reason_text += f" (additional dissenting leads: {extra_leads})"
            elif extra_leads:
                reason_text = f"at least one sample flagged suspect lead cluster(s) {extra_leads}"
            else:
                reason_text = f"only {vote.total_valid} valid rapid vote(s) completed, which is insufficient to trust a zero-tool benign exit"
            vote_guidance = (
                f"First-pass triage flagged candidate cluster(s) requiring deep tool verification: {reason_text}. "
                "Independently inspect their concrete telemetry (and check same-host NEW_BIN or linked clusters) "
                "with tools before judging objectively whether this is a genuine attack or benign enterprise noise."
            )
            require_tool_before_benign = bool(inspect_targets)

        proposal = self._run_investigation_loop(
            initial_clusters=initial_clusters,
            is_compact=is_compact,
            vote_guidance=vote_guidance,
            initial_best_attack=initial_best_attack,
            require_tool_before_benign=require_tool_before_benign,
        )
        if proposal is None:
            return None, self.llm_calls, self.spent_cny

        logger.info(
            "[%s] Loop1 verdict=%s clusters=%s extra=%d excl=%d tools=%d conf=%.2f",
            self.graph.scenario_name,
            proposal.verdict,
            [c.cluster_id for c in proposal.confirmed_clusters],
            len(proposal.extra_pids),
            len(proposal.excluded_pids),
            proposal.tool_turns,
            proposal.confidence,
        )

        blind_conflict = False
        is_disputed_case = (
            (0 < vote.attack_votes < vote.total_valid)
            or (not self.strong_signal_clusters and proposal.verdict == "attack")
        )
        if is_disputed_case:
            blind_targets = (
                list(proposal.confirmed_clusters)
                if proposal.verdict == "attack"
                else (
                    list(vote.consensus_clusters)
                    or list(self.strong_signal_clusters[:2])
                    or [c for cid in vote.lead_cluster_ids[:2] if (c := self.graph.get_cluster(cid)) is not None]
                )
            )
            if blind_targets:
                blind_verdict = self._run_glm_blind_check(
                    target_clusters=blind_targets,
                    extra_pids=proposal.extra_pids if proposal.verdict == "attack" else [],
                    excluded_pids=proposal.excluded_pids if proposal.verdict == "attack" else set(),
                    attack_summary=proposal.attack_summary or vote.summary,
                )
                if blind_verdict and blind_verdict != proposal.verdict:
                    blind_conflict = True

        if proposal.verdict == "benign":
            is_vote_attack = vote.status == "attack" and bool(vote.consensus_clusters)
            is_disputed_strong = bool(self.strong_signal_clusters) and vote.attack_votes >= 1
            strong_cid_set = {c.cluster_id for c in self.strong_signal_clusters}
            dispute_companion_cids: set[str] = set()
            if is_vote_attack:
                strong_cons = [
                    c
                    for c in vote.consensus_clusters
                    if c.cluster_id in strong_cid_set or c.max_rule_score >= 0.84
                ]
                weak_cons = [c for c in vote.consensus_clusters if c not in strong_cons]
                if strong_cons:
                    fallback_clusters = strong_cons[:3]
                    extra_weak = weak_cons[:2]
                    if extra_weak:
                        dispute_companion_cids.update(c.cluster_id for c in extra_weak)
                        fallback_clusters = fallback_clusters + extra_weak
                else:
                    fallback_clusters = list(vote.consensus_clusters[:3])
            else:
                fallback_clusters = (
                    list(self.strong_signal_clusters[:2])
                    or [c for cid in vote.lead_cluster_ids[:2] if (c := self.graph.get_cluster(cid)) is not None]
                )
            if not fallback_clusters or (not is_vote_attack and not is_disputed_strong and not blind_conflict):
                return (
                    ScenarioPrediction(
                        ta_physical_ids={},
                        physical_id_set=[],
                        metadata={
                            "mode": "harness_benign",
                            "tier": self.tier,
                            "initial_vote": f"{vote.attack_votes}/{vote.total_valid}",
                            "tool_turns": proposal.tool_turns,
                            "confidence": proposal.confidence,
                        },
                    ),
                    self.llm_calls,
                    self.spent_cny,
                )
            if any(c.max_rule_score >= 0.85 for c in fallback_clusters):
                dispute_companions = self._find_companion_clusters(fallback_clusters)
                if dispute_companions:
                    self.basket.register_visible_clusters([c.cluster_id for c in dispute_companions], is_initial=False)
                    dispute_companion_cids.update(c.cluster_id for c in dispute_companions)
                    fallback_clusters = fallback_clusters + dispute_companions
            dispute_summary = (
                f"Disputed case: initial rapid vote flagged attack ({vote.attack_votes}/{vote.total_valid}) "
                f"while deep investigator leaned benign (conf={proposal.confidence:.2f}). "
                f"Keep ONLY clusters with direct concrete malicious evidence and drop all speculative/routine clusters. "
                f"Initial note: {vote.summary or '-'}"
                if is_vote_attack
                else (
                    "High-confidence behavioral rule signal cluster(s) with same-host context require "
                    "independent multi-model verification against benign dismissal."
                )
            )
            dispute_proposal = InvestigationProposal(
                verdict="attack",
                confirmed_clusters=fallback_clusters,
                attack_summary=dispute_summary,
                confidence=vote.confidence if is_vote_attack else 0.75,
                tool_turns=proposal.tool_turns,
            )
            final_clusters, final_extra, final_excluded, verifier_meta = self._run_verifier_vote(
                dispute_proposal,
                force_vote=True,
                companion_cids=dispute_companion_cids,
                strict_attack_majority=not is_vote_attack,
            )
            verifier_meta = {**verifier_meta, "loop1_benign_disputed": True}
            if blind_conflict:
                verifier_meta["glm_blind_conflict"] = True
            proposal = dispute_proposal
        else:
            ver_proposal = proposal
            unconfirmed_companion_cids: set[str] = set()
            if any(c.max_rule_score >= 0.85 for c in proposal.confirmed_clusters):
                unconfirmed_companions = self._find_companion_clusters(proposal.confirmed_clusters)
                if unconfirmed_companions:
                    self.basket.register_visible_clusters(
                        [c.cluster_id for c in unconfirmed_companions],
                        is_initial=False,
                    )
                    unconfirmed_companion_cids = {c.cluster_id for c in unconfirmed_companions}
                    comp_pids = {pid for c in unconfirmed_companions for pid in c.event_ids}
                    ver_proposal = InvestigationProposal(
                        verdict=proposal.verdict,
                        confirmed_clusters=list(proposal.confirmed_clusters) + unconfirmed_companions,
                        extra_pids=list(proposal.extra_pids),
                        excluded_pids=proposal.excluded_pids - comp_pids,
                        attack_summary=proposal.attack_summary,
                        confidence=proposal.confidence,
                        draft_tactics=list(proposal.draft_tactics),
                        tool_turns=proposal.tool_turns,
                    )
            final_clusters, final_extra, final_excluded, verifier_meta = self._run_verifier_vote(
                ver_proposal,
                force_vote=blind_conflict,
                companion_cids=unconfirmed_companion_cids,
            )
            if blind_conflict:
                verifier_meta = {**verifier_meta, "glm_blind_conflict": True}
        logger.info(
            "[%s] Loop2 clusters=%s extra=%d excl=%d meta=%s",
            self.graph.scenario_name,
            [c.cluster_id for c in final_clusters],
            len(final_extra),
            len(final_excluded),
            verifier_meta,
        )
        if not final_clusters and not final_extra:
            return (
                ScenarioPrediction(
                    ta_physical_ids={},
                    physical_id_set=[],
                    metadata={
                        "mode": "harness_verifier_benign",
                        "tier": self.tier,
                        "initial_vote": f"{vote.attack_votes}/{vote.total_valid}",
                        "tool_turns": proposal.tool_turns,
                        **verifier_meta,
                    },
                ),
                self.llm_calls,
                self.spent_cny,
            )

        expanded_extra = self.basket.expand_exact_lineage(
            final_extra,
            pid_to_proc_key=self.toolbox.pid_to_proc_key,
        )
        expanded_extra = [pid for pid in expanded_extra if pid not in final_excluded]

        all_confirmed_ids: list[str] = []
        seen_all: set[str] = set()
        protected_pids = _collect_protected_lifecycle_ids(self.graph, final_clusters)
        effective_excluded = final_excluded - protected_pids
        for c in final_clusters:
            for pid in c.event_ids:
                if pid not in effective_excluded and pid not in seen_all:
                    seen_all.add(pid)
                    all_confirmed_ids.append(pid)
        for pid in expanded_extra:
            if pid not in effective_excluded and pid not in seen_all:
                seen_all.add(pid)
                all_confirmed_ids.append(pid)

        kept_ids, pruned_hosts = self.graph.host_cohesion_filter(all_confirmed_ids)
        if pruned_hosts:
            kept_set = set(kept_ids)
            effective_excluded = effective_excluded | {pid for pid in all_confirmed_ids if pid not in kept_set}
            final_clusters = [c for c in final_clusters if any(pid in kept_set for pid in c.event_ids)]
            expanded_extra = [pid for pid in expanded_extra if pid in kept_set]
            all_confirmed_ids = kept_ids
            logger.info(
                "[%s] Cohesion pruned hosts=%s kept=%d",
                self.graph.scenario_name,
                sorted(pruned_hosts),
                len(kept_ids),
            )

        if not all_confirmed_ids:
            return (
                ScenarioPrediction(
                    ta_physical_ids={},
                    physical_id_set=[],
                    metadata={"mode": "harness_empty_after_prune", "tier": self.tier},
                ),
                self.llm_calls,
                self.spent_cny,
            )

        final_ids = cap_physical_ids(
            graph=self.graph,
            clusters=final_clusters,
            excluded_pids=effective_excluded,
            extra_ids=expanded_extra,
            must_keep_ids=[],
            max_physical_ids=self.max_physical_ids,
            apply_cohesion=False,
        )
        if not final_ids:
            return (
                ScenarioPrediction(
                    ta_physical_ids={},
                    physical_id_set=[],
                    metadata={"mode": "harness_empty_after_cap", "tier": self.tier},
                ),
                self.llm_calls,
                self.spent_cny,
            )

        ta_map, ta_meta = self._run_ta_specialist(
            confirmed_ids=final_ids,
            attack_summary=proposal.attack_summary,
            draft_tactics=proposal.draft_tactics,
        )
        final_set = set(final_ids)
        ta_map = {ta: [pid for pid in pids if pid in final_set] for ta, pids in ta_map.items()}
        ta_map = {ta: pids for ta, pids in ta_map.items() if pids}

        return (
            ScenarioPrediction(
                ta_physical_ids=ta_map,
                physical_id_set=final_ids,
                metadata={
                    "mode": "harness_attack",
                    "tier": self.tier,
                    "initial_vote": f"{vote.attack_votes}/{vote.total_valid}",
                    "tool_turns": proposal.tool_turns,
                    "confirmed_clusters": [c.cluster_id for c in final_clusters],
                    "extra_ids": len(expanded_extra),
                    "excluded_count": len(final_excluded),
                    "cohesion_pruned_hosts": sorted(pruned_hosts),
                    "discovered_clusters": len(self.basket.discovered_cluster_ids),
                    "discovered_events": len(self.basket.discovered_event_ids),
                    **verifier_meta,
                    **ta_meta,
                },
            ),
            self.llm_calls,
            self.spent_cny,
        )

    def _select_initial_vote_k(self, *, is_compact: bool = False) -> int:
        rem_s = self._remaining_scenario_seconds()
        rem_b = self._current_rem_budget()
        if is_compact and len(self.graph.clusters) <= 4:
            if rem_s > 90.0 and rem_b >= 0.10:
                return 3
            return 1
        if self.tier == 1 and rem_s > 160.0 and rem_b >= 0.20:
            return 5
        if rem_s > 100.0 and rem_b >= 0.10:
            return 3
        return 1

    def _run_initial_vote(
        self,
        *,
        initial_clusters: list[EntityCluster],
        is_compact: bool,
    ) -> InitialVoteOutcome:
        k = self._select_initial_vote_k(is_compact=is_compact)
        message_batches: list[list[dict[str, str]]] = []
        for sample_idx in range(k):
            use_supplemental = (k >= 5 and sample_idx in {2, 3}) or (k == 3 and sample_idx == 1)
            msgs = build_initial_vote_messages(
                graph=self.graph,
                basket=self.basket,
                initial_clusters=initial_clusters,
                is_compact=is_compact,
                pid_to_clusters=self.toolbox.pid_to_clusters,
                max_compact_events=self.max_events,
                shuffle_tail_seed=None if sample_idx == 0 else (17 + sample_idx * 31),
                fixed_head=35,
                supplemental_focus=use_supplemental,
            )
            message_batches.append(msgs)

        if k >= 5:
            slot_models: list[list[str] | None] = [
                _DS_PRIMARY,
                _DS_PRIMARY,
                _DS_PRIMARY,
                _GLM_FLASH_ASSIST,
                _GLM_FLASH_ASSIST,
            ]
            slot_efforts: list[str | None] = ["none", "none", "none", "low", "low"]
            slot_temps: list[float | None] = [0.30, 0.30, 0.20, 0.20, 0.20]
        elif k == 3:
            slot_models = [_DS_PRIMARY, _DS_PRIMARY, _GLM_FLASH_ASSIST]
            slot_efforts = ["none", "none", "low"]
            slot_temps = [0.30, 0.20, 0.20]
        else:
            slot_models = [_DS_PRIMARY for _ in range(k)]
            slot_efforts = ["none" for _ in range(k)]
            slot_temps = [0.20 for _ in range(k)]

        results = self._run_parallel_json_calls(
            role_name="triage",
            message_batches=message_batches,
            effort_override="none",
            temperature_override=0.25,
            max_tokens_override=3072,
            call_timeout_seconds=40.0,
            stage_timeout_seconds=55.0,
            max_attempts=2,
            preferred_models_per_batch=slot_models,
            effort_per_batch=slot_efforts,
            temperature_per_batch=slot_temps,
        )

        attack_votes = 0
        benign_votes = 0
        confirm_votes: Counter[str] = Counter()
        suspect_votes: Counter[str] = Counter()
        attack_summaries: list[tuple[float, str]] = []
        benign_confs: list[float] = []

        for resp, data in results:
            if resp is None or not isinstance(data, dict):
                continue
            verdict = _normalize_verdict(data.get("verdict"))
            if verdict not in {"attack", "benign"}:
                continue
            try:
                conf = float(data.get("confidence", 0.85))
            except (TypeError, ValueError):
                conf = 0.85
            summary = str(data.get("attack_summary") or data.get("attack_chain_summary") or "").strip()

            if verdict == "benign":
                benign_votes += 1
                benign_confs.append(conf)
                continue

            raw_conf = data.get("confirmed_clusters") or data.get("selected_clusters") or []
            raw_susp = data.get("suspect_clusters") or data.get("borderline_clusters") or []
            conf_clusters, _ = self.basket.resolve_clusters(raw_conf)
            susp_clusters, _ = self.basket.resolve_clusters(raw_susp)
            if not conf_clusters and not susp_clusters:
                continue
            attack_votes += 1
            if summary:
                attack_summaries.append((conf, summary))
            for c in conf_clusters:
                confirm_votes[c.cluster_id] += 1
            for c in susp_clusters:
                suspect_votes[c.cluster_id] += 1

        total_valid = attack_votes + benign_votes
        if total_valid == 0:
            return InitialVoteOutcome(status="failed")

        is_attack = attack_votes >= 2 if total_valid >= 2 else attack_votes >= 1
        if not is_attack:
            all_leads = [
                cid
                for cid, _ in sorted(
                    (confirm_votes + suspect_votes).items(),
                    key=lambda item: (-item[1], item[0]),
                )
            ]
            avg_b_conf = sum(benign_confs) / len(benign_confs) if benign_confs else 0.85
            min_valid_for_fast_exit = min(k, 3)
            needs_check = bool(
                self.strong_signal_clusters
                or attack_votes >= 1
                or total_valid < min_valid_for_fast_exit
            )
            if needs_check:
                return InitialVoteOutcome(
                    status="benign_strong_check",
                    attack_votes=attack_votes,
                    benign_votes=benign_votes,
                    total_valid=total_valid,
                    lead_cluster_ids=all_leads,
                    confidence=avg_b_conf,
                )
            return InitialVoteOutcome(
                status="benign",
                attack_votes=attack_votes,
                benign_votes=benign_votes,
                total_valid=total_valid,
                confidence=avg_b_conf,
            )

        cluster_thresh = max(2, math.ceil(attack_votes / 2)) if attack_votes >= 2 else 1
        ranked_confirm = sorted(confirm_votes.items(), key=lambda item: (-item[1], item[0]))
        consensus_ids = [cid for cid, cnt in ranked_confirm if cnt >= cluster_thresh]
        if not consensus_ids:
            ranked_any = sorted((confirm_votes + suspect_votes).items(), key=lambda item: (-item[1], item[0]))
            consensus_ids = [cid for cid, _ in ranked_any[:2]]

        consensus_set = set(consensus_ids)
        consensus_clusters = [
            c for cid in consensus_ids if (c := self.graph.get_cluster(cid)) is not None
        ]
        lead_cluster_ids = [
            cid
            for cid, _ in sorted((confirm_votes + suspect_votes).items(), key=lambda item: (-item[1], item[0]))
            if cid not in consensus_set
        ]
        attack_summaries.sort(key=lambda item: -item[0])
        best_summary = attack_summaries[0][1] if attack_summaries else ""
        avg_a_conf = sum(c for c, _ in attack_summaries) / len(attack_summaries) if attack_summaries else 0.85

        return InitialVoteOutcome(
            status="attack",
            attack_votes=attack_votes,
            benign_votes=benign_votes,
            total_valid=total_valid,
            consensus_clusters=consensus_clusters,
            lead_cluster_ids=lead_cluster_ids,
            summary=best_summary,
            confidence=avg_a_conf,
        )

    def _run_investigation_loop(
        self,
        *,
        initial_clusters: list[EntityCluster],
        is_compact: bool,
        vote_guidance: str = "",
        initial_best_attack: InvestigationProposal | None = None,
        require_tool_before_benign: bool = False,
    ) -> InvestigationProposal | None:
        messages = build_investigator_initial_messages(
            graph=self.graph,
            basket=self.basket,
            initial_clusters=initial_clusters,
            is_compact=is_compact,
            pid_to_clusters=self.toolbox.pid_to_clusters,
            max_compact_events=self.max_events,
            vote_guidance=vote_guidance,
        )

        max_tool_turns = 3 if self.tier == 1 else (1 if self.tier == 2 else 0)
        tool_turns = 0
        did_companion_expand = False
        did_adjudicator_handoff = False
        did_schema_nudge = False
        did_benign_tool_nudge = False
        used_strong_adjudicator = False
        next_role = "investigator"
        best_attack: InvestigationProposal | None = initial_best_attack

        max_steps = max_tool_turns + 4
        for _ in range(max_steps):
            rem_s_step = self._remaining_scenario_seconds()
            rem_b_step = self._current_rem_budget()
            use_high_adj = (
                next_role == "adjudicator"
                and not used_strong_adjudicator
                and self.tier == 1
                and rem_b_step >= 0.25
                and rem_s_step >= 100.0
            )
            if next_role == "adjudicator":
                step_effort = "high" if use_high_adj else ("medium" if rem_s_step >= 90.0 else "low")
                step_max_tokens = 6144 if use_high_adj else 4608
                step_timeout = 120.0 if use_high_adj else 85.0
                step_models = _DS_ADJUDICATOR
            else:
                step_effort = "medium" if (self.tier == 1 and rem_s_step >= 130.0) else "low"
                step_max_tokens = 4608
                step_timeout = 85.0
                step_models = _DS_PRIMARY
            resp, data = self._call_json_role(
                role_name=next_role,
                messages=messages,
                effort_override=step_effort,
                max_tokens_override=step_max_tokens,
                call_timeout_seconds=step_timeout,
                preferred_models_override=step_models,
            )
            if resp is None or data is None:
                return self._abort_investigation(
                    "json_parse_failed" if resp is not None else "llm_call_failed",
                    best_attack,
                    resp.content if resp is not None else "",
                )

            action = str(data.get("action") or "").strip().lower()
            verdict = _normalize_verdict(data.get("verdict"))
            calls = data.get("calls")

            if not action:
                if isinstance(calls, list) and calls:
                    action = "query"
                elif verdict in {"attack", "benign"}:
                    action = "finalize"

            if use_high_adj and action != "query":
                used_strong_adjudicator = True

            if action == "query":
                if not isinstance(calls, list) or not calls:
                    if did_schema_nudge:
                        return self._abort_investigation("empty_query_after_nudge", best_attack, resp.content)
                    did_schema_nudge = True
                    messages.append({"role": "assistant", "content": _serialize_assistant_turn(resp, data)})
                    messages.append(
                        {
                            "role": "user",
                            "content": 'Your query action had no valid tool calls. Either pass non-empty calls or submit action="finalize" with verdict "attack" or "benign".',
                        }
                    )
                    continue

                tool_min_rem_s = min(75.0, max(40.0, (self.ctx.scenario_time_limit_seconds or 300.0) * 0.25))
                if tool_turns >= max_tool_turns or self._remaining_scenario_seconds() < tool_min_rem_s:
                    messages.append({"role": "assistant", "content": _serialize_assistant_turn(resp, data)})
                    messages.append(
                        {
                            "role": "user",
                            "content": 'Tool query budget reached. Based on all telemetry inspected so far, submit your final JSON decision with action="finalize" now.',
                        }
                    )
                    next_role = "adjudicator"
                    continue

                batch = self.toolbox.execute_batch(calls, max_calls=4, max_total_chars=12000)
                tool_turns += 1
                messages.append({"role": "assistant", "content": _serialize_assistant_turn(resp, data)})
                if batch.executed_calls == 0 and batch.cached_calls > 0:
                    messages.append(
                        {
                            "role": "user",
                            "content": (
                                f"<TOOL_OUTPUT>\n{batch.rendered_text}\n</TOOL_OUTPUT>\n"
                                'All requested queries were duplicates of earlier turns. Do not repeat identical queries; either query a genuinely new lead or submit action="finalize".'
                            ),
                        }
                    )
                else:
                    rem_turns = max_tool_turns - tool_turns
                    turn_note = (
                        f'Remaining query turns: {rem_turns}. Continue investigating any missing attack steps or submit action="finalize".'
                        if rem_turns > 0
                        else 'This was the last tool query turn. Now submit your final grounded decision with action="finalize".'
                    )
                    messages.append(
                        {
                            "role": "user",
                            "content": f"<TOOL_OUTPUT>\n{batch.rendered_text}\n</TOOL_OUTPUT>\n{turn_note}",
                        }
                    )
                _maybe_compact_messages(messages, max_chars=85000)
                if (
                    tool_turns >= max_tool_turns
                    or (initial_best_attack is None and bool(self.strong_signal_clusters))
                ):
                    next_role = "adjudicator"
                else:
                    next_role = "investigator"
                continue

            if verdict not in {"attack", "benign"}:
                if did_schema_nudge:
                    return self._abort_investigation("invalid_verdict_after_nudge", best_attack, resp.content)
                did_schema_nudge = True
                messages.append({"role": "assistant", "content": _serialize_assistant_turn(resp, data)})
                messages.append(
                    {
                        "role": "user",
                        "content": 'Invalid or missing "verdict". Return ONLY valid JSON with action="finalize" and verdict strictly set to "attack" or "benign".',
                    }
                )
                continue

            try:
                conf = float(data.get("confidence", 0.85))
            except (TypeError, ValueError):
                conf = 0.85
            summary = str(data.get("attack_chain_summary") or data.get("attack_summary") or "").strip()

            if verdict == "benign":
                if require_tool_before_benign and tool_turns == 0 and not is_compact and not did_benign_tool_nudge and max_tool_turns > 0:
                    did_benign_tool_nudge = True
                    target_cids = (
                        [c.cluster_id for c in initial_best_attack.confirmed_clusters[:3]]
                        if initial_best_attack and initial_best_attack.confirmed_clusters
                        else (
                            [c.cluster_id for c in self.strong_signal_clusters[:3]]
                            or list(self._initial_lead_ids[:3])
                        )
                    )
                    if target_cids:
                        auto_calls = [
                            {"tool": "inspect_cluster", "args": {"cluster_id": cid, "offset": 0, "limit": 28}}
                            for cid in target_cids
                        ]
                        batch = self.toolbox.execute_batch(auto_calls, max_calls=len(auto_calls), max_total_chars=12000)
                        tool_turns += 1
                        messages.append({"role": "assistant", "content": _serialize_assistant_turn(resp, data)})
                        messages.append(
                            {
                                "role": "user",
                                "content": (
                                    f"<TOOL_OUTPUT>\n{batch.rendered_text}\n</TOOL_OUTPUT>\n"
                                    f"Key candidate cluster(s) {target_cids} were auto-expanded above before allowing a benign exit. "
                                    "Inspect the raw events objectively, run further tools if needed, or submit your grounded action=\"finalize\" verdict."
                                ),
                            }
                        )
                        _maybe_compact_messages(messages, max_chars=85000)
                        next_role = "adjudicator"
                        continue
                return InvestigationProposal(
                    verdict="benign",
                    attack_summary=summary,
                    confidence=conf,
                    tool_turns=tool_turns,
                )

            raw_clusters = data.get("confirmed_clusters") or data.get("selected_clusters") or []
            confirmed_clusters, rejected_cids = self.basket.resolve_clusters(raw_clusters)
            excluded_pids = set(self.basket.resolve_aliases(data.get("exclude_event_aliases")))
            extra_pids = self.basket.resolve_aliases(
                data.get("include_event_aliases") or data.get("include_borderline_aliases"),
                exclude=excluded_pids,
            )

            if not confirmed_clusters and not extra_pids:
                if did_schema_nudge:
                    return self._abort_investigation("no_valid_selection_after_nudge", best_attack, resp.content)
                did_schema_nudge = True
                sample_vis = sorted(self.basket.visible_cluster_ids)[:15]
                rej_note = f" Rejected unknown/unseen cluster IDs: {rejected_cids}." if rejected_cids else ""
                messages.append({"role": "assistant", "content": _serialize_assistant_turn(resp, data)})
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            f'You returned verdict="attack" but no valid visible cluster or event alias was selected.{rej_note} '
                            f"Visible cluster IDs include: {sample_vis}. "
                            'Either select valid visible cluster IDs / event aliases or return verdict="benign".'
                        ),
                    }
                )
                continue

            raw_draft = data.get("draft_tactics") or data.get("tactics") or []
            draft_tactics = [item for item in raw_draft if isinstance(item, dict)] if isinstance(raw_draft, list) else []
            best_attack = InvestigationProposal(
                verdict="attack",
                confirmed_clusters=confirmed_clusters,
                extra_pids=extra_pids,
                excluded_pids=excluded_pids,
                attack_summary=summary,
                confidence=conf,
                draft_tactics=draft_tactics,
                tool_turns=tool_turns,
            )

            if not is_compact and not did_companion_expand:
                uninspected = [c for c in confirmed_clusters if c.cluster_id not in self.basket.inspected_cluster_ids]
                companions = self._find_companion_clusters(confirmed_clusters)
                if uninspected or companions:
                    did_companion_expand = True
                    expand_targets = uninspected[:4] + companions[:2]
                    per_limit = max(12, min(40, 84 // max(1, len(expand_targets))))
                    expand_calls = [
                        {"tool": "inspect_cluster", "args": {"cluster_id": c.cluster_id, "offset": 0, "limit": per_limit}}
                        for c in expand_targets
                    ]
                    batch = self.toolbox.execute_batch(expand_calls, max_calls=len(expand_calls), max_total_chars=12000)
                    shown_comp_ids = [
                        cc.cluster_id
                        for cc in companions[:2]
                        if cc.cluster_id in self.basket.visible_cluster_ids
                    ]
                    comp_note = (
                        f" Note: {shown_comp_ids} are other high-signal cluster(s) on the same host (may be unrelated; confirm only if part of the attack)."
                        if shown_comp_ids
                        else ""
                    )
                    messages.append({"role": "assistant", "content": _serialize_assistant_turn(resp, data)})
                    messages.append(
                        {
                            "role": "user",
                            "content": (
                                f"<TOOL_OUTPUT>\n{batch.rendered_text}\n</TOOL_OUTPUT>\n"
                                f"Review the expanded event details of your selected cluster(s) above.{comp_note} "
                                'Confirm true attack clusters/events, exclude any unrelated noise aliases, and submit your final JSON with action="finalize".'
                            ),
                        }
                    )
                    _maybe_compact_messages(messages, max_chars=85000)
                    next_role = "adjudicator"
                    continue

            if (
                not is_compact
                and not used_strong_adjudicator
                and not did_adjudicator_handoff
                and next_role != "adjudicator"
                and tool_turns >= 1
                and self.tier == 1
                and self._current_rem_budget() >= 0.30
                and self._remaining_scenario_seconds() >= 110.0
                and (len(confirmed_clusters) >= 2 or len(extra_pids) > 0)
            ):
                did_adjudicator_handoff = True
                messages.append({"role": "assistant", "content": _serialize_assistant_turn(resp, data)})
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            "Perform a final high-precision audit of your proposed clusters, extra events, "
                            "and exclusions against all inspected telemetry, then submit your final JSON with action=\"finalize\"."
                        ),
                    }
                )
                _maybe_compact_messages(messages, max_chars=85000)
                next_role = "adjudicator"
                continue

            return best_attack

        return best_attack

    def _abort_investigation(
        self,
        reason: str,
        best_attack: InvestigationProposal | None,
        detail: str = "",
    ) -> InvestigationProposal | None:
        logger.warning(
            "[%s] Loop1 aborted reason=%s keep_attack=%s detail=%r",
            self.graph.scenario_name,
            reason,
            best_attack is not None,
            detail[:300],
        )
        return best_attack

    def _find_companion_clusters(self, selected_clusters: list[EntityCluster]) -> list[EntityCluster]:
        compromised_hosts = {
            h for c in selected_clusters for h in c.hosts if h and not self.graph.is_sensor_host(h)
        }
        if not compromised_hosts:
            return []
        used_cids = {c.cluster_id for c in selected_clusters}
        companions: list[EntityCluster] = []
        for cand in self.graph.clusters[:60]:
            if cand.cluster_id in used_cids:
                continue
            if len(cand.event_ids) > 60:
                continue
            if not any(h in compromised_hosts for h in cand.hosts):
                continue
            if (
                cand.max_rule_score >= 0.82
                or (
                    cand.has_novel_image
                    and (len(cand.process_keys) >= 2 or len(cand.modalities) >= 2 or cand.score >= 3.5)
                )
            ):
                companions.append(cand)
                used_cids.add(cand.cluster_id)
                if len(companions) >= 2:
                    break
        return companions

    def _run_glm_blind_check(
        self,
        *,
        target_clusters: list[EntityCluster],
        extra_pids: list[str],
        excluded_pids: set[str],
        attack_summary: str,
    ) -> str:
        client = self.ctx.llm_client
        if client is None or self.tier != 1:
            return ""
        if self._current_rem_budget() < 0.40 or self._remaining_scenario_seconds() < 90.0:
            return ""
        has_glm = any(
            m.strip().lower().rsplit("/", 1)[-1] == "glm-5.3"
            and not client.is_model_unavailable(m)
            and not client.is_provider_cooling(m)
            for m in self.ctx.runtime_env.openai_models
        )
        if not has_glm:
            return ""
        msgs = build_verifier_messages(
            graph=self.graph,
            basket=self.basket,
            confirmed_clusters=target_clusters,
            extra_pids=extra_pids,
            excluded_pids=excluded_pids,
            attack_summary=attack_summary,
            pid_to_clusters=self.toolbox.pid_to_clusters,
        )
        resp, data = self._call_json_role(
            role_name="verifier",
            messages=msgs,
            effort_override="low",
            max_tokens_override=3072,
            call_timeout_seconds=60.0,
            max_attempts=1,
            preferred_models_override=["glm-5.3"],
        )
        if resp is None or not isinstance(data, dict):
            return ""
        v = _normalize_verdict(data.get("verdict"))
        return v if v in {"attack", "benign"} else ""

    def _run_verifier_vote(
        self,
        proposal: InvestigationProposal,
        *,
        force_vote: bool = False,
        companion_cids: set[str] | None = None,
        strict_attack_majority: bool = False,
    ) -> tuple[list[EntityCluster], list[str], set[str], dict[str, Any]]:
        comp_set = set(companion_cids or ())
        primary_only_clusters = [c for c in proposal.confirmed_clusters if c.cluster_id not in comp_set]
        total_candidate_events = sum(len(c.event_ids) for c in proposal.confirmed_clusters) + len(proposal.extra_pids)
        is_trivial_high_conf = (
            not force_vote
            and not comp_set
            and len(proposal.confirmed_clusters) == 1
            and not proposal.extra_pids
            and total_candidate_events <= 12
            and proposal.confirmed_clusters[0].max_rule_score >= 0.90
            and proposal.confidence >= 0.85
        )
        rem_b = self._current_rem_budget()
        rem_s = self._remaining_scenario_seconds()
        if is_trivial_high_conf or rem_b < 0.015 or rem_s < 25.0:
            if force_vote:
                return (
                    [],
                    [],
                    set(),
                    {"verifier": "dispute_skipped_budget"},
                )
            return (
                primary_only_clusters,
                proposal.extra_pids,
                proposal.excluded_pids,
                {"verifier": "skipped_simple" if is_trivial_high_conf else "skipped_budget"},
            )

        v_count = 3 if (rem_s >= 60.0 and rem_b >= 0.05) else 1
        v_msgs = build_verifier_messages(
            graph=self.graph,
            basket=self.basket,
            confirmed_clusters=proposal.confirmed_clusters,
            extra_pids=proposal.extra_pids,
            excluded_pids=proposal.excluded_pids,
            attack_summary=proposal.attack_summary,
            pid_to_clusters=self.toolbox.pid_to_clusters,
        )
        if v_count >= 3:
            ds_lead_effort = "medium" if (self.tier == 1 and rem_s >= 90.0) else "low"
            glm_slot = _GLM_STRONG_ASSIST if (self.tier == 1 and rem_b >= 0.45 and rem_s >= 90.0) else _GLM_FLASH_ASSIST
            v_slot_models: list[list[str] | None] = [_DS_PRIMARY, _DS_PRIMARY, glm_slot]
            v_slot_efforts: list[str | None] = [ds_lead_effort, "low", "low"]
        else:
            v_slot_models = [_DS_PRIMARY for _ in range(v_count)]
            v_slot_efforts = ["medium" if rem_s >= 80.0 else "low" for _ in range(v_count)]

        results = self._run_parallel_json_calls(
            role_name="verifier",
            message_batches=[v_msgs for _ in range(v_count)],
            effort_override="low",
            max_tokens_override=4096,
            call_timeout_seconds=65.0,
            stage_timeout_seconds=85.0,
            max_attempts=2,
            preferred_models_per_batch=v_slot_models,
            effort_per_batch=v_slot_efforts,
        )

        primary_cids = {c.cluster_id for c in proposal.confirmed_clusters}
        attack_votes = 0
        benign_votes = 0
        cluster_keep_votes: Counter[str] = Counter()
        exclude_event_votes: Counter[str] = Counter()

        for resp, v_data in results:
            if resp is None or not isinstance(v_data, dict):
                continue
            v_verdict = _normalize_verdict(v_data.get("verdict"))
            if v_verdict not in {"attack", "benign"}:
                continue
            if v_verdict == "benign":
                benign_votes += 1
                continue
            attack_votes += 1
            v_clusters, _ = self.basket.resolve_clusters(
                v_data.get("confirmed_clusters"),
                allowed_ids=primary_cids,
            )
            for c in v_clusters:
                cluster_keep_votes[c.cluster_id] += 1
            for pid in set(self.basket.resolve_aliases(v_data.get("exclude_event_aliases"))):
                exclude_event_votes[pid] += 1

        v_valid = attack_votes + benign_votes
        if v_valid == 0:
            if force_vote:
                return [], [], set(), {"verifier": "dispute_failed_benign"}
            return (
                primary_only_clusters,
                proposal.extra_pids,
                proposal.excluded_pids,
                {"verifier": "failed_keep_primary"},
            )

        if strict_attack_majority:
            veto_benign = not (v_valid >= 2 and attack_votes >= max(2, math.ceil(v_valid * 2 / 3)))
        elif v_valid >= 2:
            veto_benign = benign_votes >= math.ceil(v_valid * 2 / 3)
        else:
            strong_primary = any(
                c.max_rule_score >= 0.90 and (c.has_novel_image or len(c.modalities) >= 2)
                for c in primary_only_clusters
            )
            veto_benign = benign_votes == 1 and not strong_primary

        if veto_benign:
            return (
                [],
                [],
                set(),
                {"verifier": "vote_benign", "verifier_votes": f"{attack_votes}/{v_valid}"},
            )

        linked_all_cids = {str(lk[k]) for lk in self.graph.cross_cluster_links for k in ("src", "dst")}
        comp_keep_thresh = max(2, math.ceil(v_valid * 2 / 3)) if v_valid >= 2 else 1
        kept_clusters: list[EntityCluster] = []
        for c in proposal.confirmed_clusters:
            votes = cluster_keep_votes[c.cluster_id]
            if c.cluster_id in comp_set:
                if votes >= comp_keep_thresh:
                    kept_clusters.append(c)
                continue
            if attack_votes <= 1:
                keep_ok = votes >= 1
            elif attack_votes == 2:
                has_anchor = (
                    c.max_rule_score >= 0.80
                    or c.has_novel_image
                    or c.cluster_id in linked_all_cids
                )
                keep_ok = votes >= 2 or (votes == 1 and has_anchor)
            else:
                keep_ok = votes >= math.ceil(attack_votes / 2)
            if keep_ok:
                kept_clusters.append(c)
        if not kept_clusters and primary_only_clusters:
            primary_votes = {c.cluster_id: cluster_keep_votes[c.cluster_id] for c in primary_only_clusters if cluster_keep_votes[c.cluster_id] > 0}
            if primary_votes:
                best_cnt = max(primary_votes.values())
                kept_clusters = [c for c in primary_only_clusters if cluster_keep_votes[c.cluster_id] == best_cnt]
            else:
                kept_clusters = list(primary_only_clusters)

        excl_thresh = max(2, math.ceil(attack_votes * 2 / 3)) if v_valid >= 2 else 1
        voted_excl_pids = {
            pid for pid, cnt in exclude_event_votes.items() if attack_votes > 0 and cnt >= excl_thresh
        }
        kept_cids = {c.cluster_id for c in kept_clusters}
        kept_cluster_pids = {pid for c in kept_clusters for pid in c.event_ids}
        pruned_only_pids = {
            pid
            for c in proposal.confirmed_clusters
            if c.cluster_id not in kept_cids
            for pid in c.event_ids
            if pid not in kept_cluster_pids
        }
        merged_excl = set(proposal.excluded_pids) | pruned_only_pids | voted_excl_pids
        merged_extra = [pid for pid in proposal.extra_pids if pid not in merged_excl]
        return (
            kept_clusters,
            merged_extra,
            merged_excl,
            {"verifier": "vote_attack", "verifier_votes": f"{attack_votes}/{v_valid}"},
        )

    def _run_ta_specialist(
        self,
        *,
        confirmed_ids: list[str],
        attack_summary: str,
        draft_tactics: list[dict[str, Any]],
    ) -> tuple[dict[str, list[str]], dict[str, Any]]:
        out_cfg = self.ctx.config.output
        min_hp = float(out_cfg.get("min_high_prior_ta_confidence", 0.60))
        min_gen = float(out_cfg.get("min_general_ta_confidence", 0.72))
        min_unanch = float(out_cfg.get("min_unanchored_ta_confidence", 0.80))

        rem_s = self._remaining_scenario_seconds()
        rem_b = self._current_rem_budget()
        if rem_s > 90.0 and rem_b >= 0.15:
            t_count = 5
        elif rem_s > 45.0 and rem_b >= 0.06:
            t_count = 3
        elif rem_s >= 25.0 and rem_b >= 0.012:
            t_count = 1
        else:
            t_count = 0

        sample_outputs: list[Any] = []
        if t_count >= 1:
            msgs_with_draft = build_ta_specialist_messages(
                graph=self.graph,
                basket=self.basket,
                confirmed_ids=confirmed_ids,
                attack_summary=attack_summary,
                draft_tactics=draft_tactics,
                pid_to_clusters=self.toolbox.pid_to_clusters,
                max_events=120,
                include_draft=True,
            )
            if t_count == 1:
                batches = [msgs_with_draft]
                ta_slot_models: list[list[str] | None] = [_DS_PRIMARY]
                ta_slot_efforts: list[str | None] = ["medium" if rem_s >= 60.0 else "low"]
            else:
                msgs_no_draft = build_ta_specialist_messages(
                    graph=self.graph,
                    basket=self.basket,
                    confirmed_ids=confirmed_ids,
                    attack_summary=attack_summary,
                    draft_tactics=draft_tactics,
                    pid_to_clusters=self.toolbox.pid_to_clusters,
                    max_events=120,
                    include_draft=False,
                )
                med_effort = "medium" if (self.tier == 1 and rem_s >= 100.0) else "low"
                if t_count >= 5:
                    batches = [
                        msgs_no_draft,
                        msgs_no_draft,
                        msgs_with_draft,
                        msgs_no_draft,
                        msgs_with_draft,
                    ]
                    glm_ta = _GLM_STRONG_ASSIST if (self.tier == 1 and rem_b >= 0.35 and rem_s >= 100.0) else _GLM_FLASH_ASSIST
                    ta_slot_models = [
                        _DS_PRIMARY,
                        _DS_PRIMARY,
                        _DS_PRIMARY,
                        glm_ta,
                        _GLM_FLASH_ASSIST,
                    ]
                    ta_slot_efforts = [med_effort, med_effort, "low", "low", "low"]
                else:
                    batches = [msgs_no_draft, msgs_with_draft, msgs_no_draft]
                    ta_slot_models = [_DS_PRIMARY, _DS_PRIMARY, _GLM_FLASH_ASSIST]
                    ta_slot_efforts = [med_effort, "low", "low"]

            results = self._run_parallel_json_calls(
                role_name="ta_specialist",
                message_batches=batches,
                effort_override="low",
                max_tokens_override=5120,
                call_timeout_seconds=70.0,
                stage_timeout_seconds=90.0,
                max_attempts=2,
                preferred_models_per_batch=ta_slot_models,
                effort_per_batch=ta_slot_efforts,
            )
            for resp, ta_data in results:
                if resp is not None and isinstance(ta_data, dict) and ta_data.get("tactics") is not None:
                    sample_outputs.append(ta_data.get("tactics"))

        pid_to_cluster = {
            pid: cids[0]
            for pid, cids in self.toolbox.pid_to_clusters.items()
            if cids
        }
        if sample_outputs:
            ta_map = aggregate_voted_tactics(
                sample_outputs,
                alias_to_pid=self.basket.alias_to_pid,
                confirmed_ids=confirmed_ids,
                events_by_id=self.graph.events,
                rule_hits_by_id=self.graph.rule_hits_by_id,
                ta_evidence_limit=self.ta_limit,
                min_high_prior_conf=min_hp,
                min_general_conf=min_gen,
                min_unanchored_conf=min_unanch,
                pid_to_cluster=pid_to_cluster,
            )
            ta_source = f"specialist_vote_{len(sample_outputs)}of{t_count}"
        else:
            ta_map = calibrate_llm_tactics(
                draft_tactics,
                alias_to_pid=self.basket.alias_to_pid,
                confirmed_ids=confirmed_ids,
                events_by_id=self.graph.events,
                rule_hits_by_id=self.graph.rule_hits_by_id,
                ta_evidence_limit=self.ta_limit,
                min_high_prior_conf=min_hp,
                min_general_conf=min_gen,
                min_unanchored_conf=min_unanch,
                pid_to_cluster=pid_to_cluster,
            )
            ta_source = "draft_fallback"

        if not ta_map and sample_outputs and draft_tactics:
            ta_map = calibrate_llm_tactics(
                draft_tactics,
                alias_to_pid=self.basket.alias_to_pid,
                confirmed_ids=confirmed_ids,
                events_by_id=self.graph.events,
                rule_hits_by_id=self.graph.rule_hits_by_id,
                ta_evidence_limit=self.ta_limit,
                min_high_prior_conf=min_hp,
                min_general_conf=min_gen,
                min_unanchored_conf=min_unanch,
            )
            ta_source = "draft_after_empty_vote"

        return ta_map, {"ta_source": ta_source}


def _normalize_verdict(raw: Any) -> str:
    text = str(raw or "").strip().lower()
    if text in {"attack", "malicious", "compromised", "intrusion", "true_positive"}:
        return "attack"
    if text in {"benign", "clean", "no_attack", "false_positive", "normal"}:
        return "benign"
    return text


def _serialize_assistant_turn(resp: LLMResponse, data: dict[str, Any] | None) -> str:
    if isinstance(data, dict) and data:
        dumped = json.dumps(data, ensure_ascii=False)
        if len(dumped) <= 6000:
            return dumped
        compact: dict[str, Any] = {}
        for key in (
            "action",
            "verdict",
            "confirmed_clusters",
            "selected_clusters",
            "suspect_clusters",
            "include_event_aliases",
            "exclude_event_aliases",
            "calls",
            "draft_tactics",
            "tactics",
            "confidence",
        ):
            if key in data:
                compact[key] = data[key]
        for skey in ("attack_chain_summary", "attack_summary", "thought_summary"):
            if skey in data:
                compact[skey] = str(data[skey])[:600]
        return json.dumps(compact, ensure_ascii=False)
    return resp.content[:2000]


_CITED_ALIAS_RE = re.compile(r"\bE0*(\d+)\b")


def _maybe_compact_messages(messages: list[dict[str, str]], *, max_chars: int = 85000) -> None:
    total = sum(len(m.get("content", "")) for m in messages)
    if total <= max_chars or len(messages) <= 6:
        return
    cited_aliases: set[str] = set()
    for msg in messages:
        if msg.get("role") == "assistant":
            for m in _CITED_ALIAS_RE.findall(msg.get("content", "")):
                cited_aliases.add(f"E{int(m)}")
    for idx in range(2, len(messages) - 4):
        msg = messages[idx]
        if msg.get("role") == "user" and "<TOOL_OUTPUT>" in msg.get("content", ""):
            content = msg["content"]
            if len(content) > 1200:
                header_lines: list[str] = []
                cited_lines: list[str] = []
                signal_lines: list[str] = []
                for line in content.splitlines():
                    if line.startswith(
                        (
                            "[Call ",
                            "inspect_cluster(",
                            "list_clusters(",
                            "search_indicator(",
                            "search_host_timeline(",
                            "trace_lateral_links(",
                            "expand_event_context(",
                            "get_entity_baseline(",
                        )
                    ):
                        header_lines.append(line)
                    elif cited_aliases and any(f"E{int(m)}" in cited_aliases for m in _CITED_ALIAS_RE.findall(line)):
                        cited_lines.append(line)
                    elif "RULE:" in line or "NEW_BIN" in line or "[GRAPH_LINK]" in line:
                        signal_lines.append(line)
                kept = header_lines[:10] + cited_lines[:20] + signal_lines[:20]
                compact = (
                    "<TOOL_OUTPUT>\n"
                    "[Compacted earlier tool output; all previously shown E# aliases and C### cluster IDs remain valid for citation.]\n"
                    + "\n".join(kept)
                    + "\n</TOOL_OUTPUT>"
                )
                msg["content"] = compact
                total = sum(len(m.get("content", "")) for m in messages)
                if total <= max_chars:
                    break


def _collect_protected_lifecycle_ids(
    graph: ScenarioEntityGraph,
    clusters: list[EntityCluster],
) -> set[str]:
    protected: set[str] = set()
    core_proc_types = {
        "eCAR:PROCESS:CREATE",
        "eCAR:PROCESS:TERMINATE",
        "Sysmon:1",
        "Sysmon:5",
        "WinSec:4688",
        "WinSec:4689",
    }
    for c in clusters:
        c_ev_set = set(c.event_ids)
        protected.update(pid for pid in c.login_ids if pid in c_ev_set)
        protected.update(pid for pid in c.ancestor_ids if pid in c_ev_set)
        proc_core_ids: set[str] = set()
        for pkey in c.process_keys:
            node = graph.procs.get(pkey)
            if node is None:
                continue
            proc_core_ids.update(node.create_ids)
            proc_core_ids.update(node.term_ids)
        for pid in c.event_ids:
            if pid in proc_core_ids:
                protected.add(pid)
                continue
            hits = graph.rule_hits_by_id.get(pid)
            if hits and any(h.score >= 0.88 for h in hits):
                protected.add(pid)
                continue
            if not c.process_keys:
                ev = graph.events.get(pid)
                if ev is not None and ev.event_type in core_proc_types:
                    protected.add(pid)
    return protected
