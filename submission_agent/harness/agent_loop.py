from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from submission_agent.graph.entity_graph import EntityCluster, ScenarioEntityGraph
from submission_agent.harness.evidence_basket import EvidenceBasket
from submission_agent.harness.forensic_tools import ForensicToolbox
from submission_agent.llm.catalog import select_available_model
from submission_agent.llm.client import CallOutcome, LLMResponse
from submission_agent.llm.cluster_prompts import (
    build_arbiter_messages,
    build_investigator_initial_messages,
    build_ta_specialist_messages,
    build_verifier_messages,
)
from submission_agent.pipeline.base import ScenarioRunContext
from submission_agent.pipeline.id_selection import cap_physical_ids
from submission_agent.pipeline.ta_calibrator import calibrate_llm_tactics
from submission_agent.schema import ScenarioPrediction
from submission_agent.utils.logging_utils import get_logger

logger = get_logger("aptagent.harness")

_JSON_REPAIR_PROMPT = (
    "Your previous reply was not valid JSON or missed required fields. "
    "Return ONLY a single valid JSON object matching the required schema, "
    "with no markdown fences, commentary, or trailing commas."
)
_BENIGN_RECHECK_PROMPT = (
    "Double-check carefully: at least one candidate cluster has strong behavioral rule hits "
    "corroborated by novel-binary, multi-source, or cross-host telemetry. "
    "Either inspect the suspicious cluster(s) with tools or provide concrete evidence why they are benign enterprise administration/development noise, "
    "then return ONLY a valid JSON object."
)
_VERIFIER_ALLOWED_TOOLS = frozenset({"search_indicator", "search_host_timeline", "inspect_cluster"})


@dataclass(slots=True)
class InvestigationProposal:
    verdict: str
    confirmed_clusters: list[EntityCluster] = field(default_factory=list)
    extra_pids: list[str] = field(default_factory=list)
    excluded_pids: set[str] = field(default_factory=set)
    attack_summary: str = ""
    confidence: float = 0.8
    draft_tactics: list[dict[str, Any]] = field(default_factory=list)
    used_high_effort: bool = False
    tool_turns: int = 0
    was_triaged: bool = False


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
        self.llm_calls = 0
        self.high_calls_used = 0
        self.spent_cny = 0.0
        self.rem_budget = max(0.0, float(ctx.scenario_budget_cny))
        self.basket = EvidenceBasket(graph)
        self.toolbox = ForensicToolbox(graph, self.basket)
        self.strong_signal_clusters: list[EntityCluster] = []

    def _remaining_scenario_seconds(self) -> float:
        rem_global = self.ctx.budget.remaining_seconds
        if self.scenario_deadline is None:
            return rem_global
        return max(0.0, min(rem_global, self.scenario_deadline - time.monotonic()))

    def _can_use_high_effort(self, *, min_scenario_seconds: float = 180.0, max_high_per_scenario: int = 2) -> bool:
        if self.tier != 1:
            return False
        if self.high_calls_used >= max_high_per_scenario:
            return False
        if self.rem_budget < 0.06:
            return False
        if self.ctx.budget.remaining_seconds < max(self.min_time_for_llm + 45.0, min_scenario_seconds):
            return False
        return self._remaining_scenario_seconds() >= min_scenario_seconds

    def _call_role(
        self,
        *,
        role_name: str,
        messages: list[dict[str, str]],
        escalate: bool = False,
        effort_override: str | None = None,
    ) -> CallOutcome:
        client = self.ctx.llm_client
        if client is None:
            return CallOutcome(response=None, error="no_client")
        role = self.ctx.config.resolve_llm_role(role_name)
        preferred = list(role.models if escalate else (role.routine_models or role.models))
        tried: set[str] = set()
        downgraded_models: set[str] = set()
        cur_effort = effort_override

        for _ in range(4):
            call_wait = self._remaining_scenario_seconds()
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
            effort = cur_effort or role.model_reasoning_effort.get(model_low, role.reasoning_effort)
            outcome = client.chat_completion_outcome(
                model=model,
                messages=messages,
                reasoning_effort=effort,
                max_tokens=role.max_tokens,
                temperature=role.temperature,
                scenario_budget_remaining_cny=self.rem_budget,
                max_wait_seconds=call_wait,
            )
            if outcome.response is not None:
                self.llm_calls += 1
                if outcome.response.reasoning_effort in {"high", "max"}:
                    self.high_calls_used += 1
                self.spent_cny += outcome.response.cost_cny
                self.rem_budget = max(0.0, self.rem_budget - outcome.response.cost_cny)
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
        escalate: bool = False,
        effort_override: str | None = None,
    ) -> tuple[LLMResponse | None, dict[str, Any] | None]:
        outcome = self._call_role(
            role_name=role_name,
            messages=messages,
            escalate=escalate,
            effort_override=effort_override,
        )
        resp = outcome.response
        if resp is None:
            return None, None
        if isinstance(resp.raw_json, dict) and resp.raw_json:
            return resp, resp.raw_json

        if self.rem_budget < 0.006 or self._remaining_scenario_seconds() < 20.0:
            return resp, None

        repair_msgs = [
            *messages,
            {"role": "assistant", "content": resp.content[:600]},
            {"role": "user", "content": _JSON_REPAIR_PROMPT},
        ]
        retry = self._call_role(
            role_name=role_name,
            messages=repair_msgs,
            escalate=False,
            effort_override="low",
        )
        if retry.response is None:
            return resp, None
        if isinstance(retry.response.raw_json, dict) and retry.response.raw_json:
            return retry.response, retry.response.raw_json
        return retry.response, None

    def run(self) -> tuple[ScenarioPrediction | None, int, float]:
        proposal = self._run_investigation_loop()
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

        if proposal.verdict == "benign":
            audited = self._audit_benign_verdict(proposal)
            if audited is None:
                return (
                    ScenarioPrediction(
                        ta_physical_ids={},
                        physical_id_set=[],
                        metadata={
                            "mode": "harness_benign",
                            "tier": self.tier,
                            "tool_turns": proposal.tool_turns,
                            "confidence": proposal.confidence,
                        },
                    ),
                    self.llm_calls,
                    self.spent_cny,
                )
            proposal = audited
            final_clusters = audited.confirmed_clusters
            final_extra: list[str] = []
            final_excluded = audited.excluded_pids
            verifier_meta: dict[str, Any] = {"verifier": "benign_overturned"}
        else:
            final_clusters, final_extra, final_excluded, verifier_meta = self._run_adversarial_verifier(proposal)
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

        ta_map, ta_meta = self._run_ta_specialist(
            confirmed_clusters=final_clusters,
            confirmed_ids=all_confirmed_ids,
            attack_summary=proposal.attack_summary,
            draft_tactics=proposal.draft_tactics,
        )

        ta_must_keep = [pid for pids in ta_map.values() for pid in pids]
        final_ids = cap_physical_ids(
            graph=self.graph,
            clusters=final_clusters,
            excluded_pids=effective_excluded,
            extra_ids=expanded_extra,
            must_keep_ids=ta_must_keep,
            max_physical_ids=self.max_physical_ids,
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

    def _run_investigation_loop(self) -> InvestigationProposal | None:
        total_events_in_clusters = sum(len(c.event_ids) for c in self.graph.clusters)
        is_compact = len(self.graph.clusters) <= 4 and total_events_in_clusters <= self.max_events
        initial_clusters = (
            list(self.graph.clusters)
            if is_compact
            else self.graph.select_stratified_clusters(max_clusters=self.max_clusters)
        )
        self.strong_signal_clusters = [
            c
            for c in initial_clusters[:10]
            if c.max_rule_score >= 0.90 and (c.has_novel_image or len(c.modalities) >= 2 or len(c.hosts) >= 2)
        ]
        hint_ids = [str(lk[k]) for lk in self.graph.cross_cluster_links[:10] for k in ("src", "dst")]
        self.basket.register_visible_clusters([c.cluster_id for c in initial_clusters] + hint_ids, is_initial=True)

        messages = build_investigator_initial_messages(
            graph=self.graph,
            basket=self.basket,
            initial_clusters=initial_clusters,
            is_compact=is_compact,
            pid_to_clusters=self.toolbox.pid_to_clusters,
            max_compact_events=self.max_events,
        )

        max_tool_turns = 4 if self.tier == 1 else (1 if self.tier == 2 else 0)
        tool_turns = 0
        did_benign_recheck = False
        did_companion_expand = False
        did_high_final = False
        did_schema_nudge = False
        next_effort: str | None = "low"
        next_role = "investigator"
        best_attack: InvestigationProposal | None = None

        max_steps = max_tool_turns + 4
        for _ in range(max_steps):
            escalate = next_effort == "high"
            resp, data = self._call_json_role(
                role_name=next_role,
                messages=messages,
                escalate=escalate,
                effort_override=next_effort,
            )
            used_high = resp is not None and resp.reasoning_effort in {"high", "max"}
            if resp is None or data is None:
                return self._abort_investigation("llm_call_failed", best_attack)

            action = str(data.get("action") or "").strip().lower()
            verdict = _normalize_verdict(data.get("verdict"))
            calls = data.get("calls")

            if not action:
                if isinstance(calls, list) and calls:
                    action = "query"
                elif verdict in {"attack", "benign"}:
                    action = "finalize"

            if action == "query":
                if not isinstance(calls, list) or not calls:
                    if did_schema_nudge:
                        return self._abort_investigation("empty_query_after_nudge", best_attack, resp.content)
                    did_schema_nudge = True
                    messages.append({"role": "assistant", "content": resp.content[:600]})
                    messages.append(
                        {
                            "role": "user",
                            "content": "Your query action had no valid tool calls. Either pass non-empty calls or submit action=\"finalize\" with verdict \"attack\" or \"benign\".",
                        }
                    )
                    next_effort = "low"
                    continue

                if tool_turns >= max_tool_turns:
                    messages.append({"role": "assistant", "content": resp.content[:700]})
                    messages.append(
                        {
                            "role": "user",
                            "content": "Tool query budget reached. Based on all telemetry inspected so far, submit your final JSON decision with action=\"finalize\" now.",
                        }
                    )
                    complex_now = bool(self.basket.discovered_cluster_ids or self.basket.discovered_event_ids)
                    next_role = "adjudicator"
                    next_effort = "high" if (complex_now and self._can_use_high_effort(min_scenario_seconds=200.0)) else "low"
                    continue

                batch = self.toolbox.execute_batch(calls, max_calls=4, max_total_chars=9000)
                tool_turns += 1
                messages.append({"role": "assistant", "content": resp.content[:700]})
                if batch.executed_calls == 0 and batch.cached_calls > 0:
                    messages.append(
                        {
                            "role": "user",
                            "content": (
                                f"<TOOL_OUTPUT>\n{batch.rendered_text}\n</TOOL_OUTPUT>\n"
                                "All requested queries were duplicates of earlier turns. Do not repeat identical queries; either query a genuinely new lead or submit action=\"finalize\"."
                            ),
                        }
                    )
                else:
                    rem_turns = max_tool_turns - tool_turns
                    turn_note = (
                        f"Remaining query turns: {rem_turns}. Continue investigating any missing attack steps or submit action=\"finalize\"."
                        if rem_turns > 0
                        else "This was the last tool query turn. Now submit your final grounded decision with action=\"finalize\"."
                    )
                    messages.append(
                        {
                            "role": "user",
                            "content": f"<TOOL_OUTPUT>\n{batch.rendered_text}\n</TOOL_OUTPUT>\n{turn_note}",
                        }
                    )
                _maybe_compact_messages(messages, max_chars=28000)
                if tool_turns >= max_tool_turns:
                    complex_now = bool(self.basket.discovered_cluster_ids or self.basket.discovered_event_ids)
                    next_role = "adjudicator"
                    next_effort = "high" if (complex_now and self._can_use_high_effort(min_scenario_seconds=200.0)) else "low"
                else:
                    next_role = "investigator"
                    next_effort = "low"
                continue

            if verdict not in {"attack", "benign"}:
                if did_schema_nudge:
                    return self._abort_investigation("invalid_verdict_after_nudge", best_attack, resp.content)
                did_schema_nudge = True
                messages.append({"role": "assistant", "content": resp.content[:600]})
                messages.append(
                    {
                        "role": "user",
                        "content": 'Invalid or missing "verdict". Return ONLY valid JSON with action="finalize" and verdict strictly set to "attack" or "benign".',
                    }
                )
                next_effort = "low"
                continue

            try:
                conf = float(data.get("confidence", 0.85))
            except (TypeError, ValueError):
                conf = 0.85
            summary = str(data.get("attack_chain_summary") or data.get("attack_summary") or "").strip()

            if verdict == "benign":
                has_strong_multisig = bool(self.strong_signal_clusters)
                large_uncertain = (
                    len(self.graph.clusters) >= 80
                    and conf < 0.78
                    and any(c.max_rule_score >= 0.85 for c in initial_clusters[:10])
                )
                if (has_strong_multisig or large_uncertain) and not did_benign_recheck and not used_high:
                    did_benign_recheck = True
                    messages.append({"role": "assistant", "content": resp.content[:700]})
                    messages.append({"role": "user", "content": _BENIGN_RECHECK_PROMPT})
                    next_role = "adjudicator"
                    next_effort = "high" if self._can_use_high_effort(min_scenario_seconds=180.0) else "low"
                    continue
                return InvestigationProposal(
                    verdict="benign",
                    attack_summary=summary,
                    confidence=conf,
                    used_high_effort=used_high,
                    tool_turns=tool_turns,
                    was_triaged=not is_compact,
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
                messages.append({"role": "assistant", "content": resp.content[:600]})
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
                next_effort = "low"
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
                used_high_effort=used_high,
                tool_turns=tool_turns,
                was_triaged=True,
            )

            if not is_compact and not did_companion_expand:
                uninspected = [c for c in confirmed_clusters if c.cluster_id not in self.basket.inspected_cluster_ids]
                companions = self._find_companion_clusters(confirmed_clusters)
                if uninspected or companions:
                    did_companion_expand = True
                    self.basket.register_visible_clusters([c.cluster_id for c in companions], is_initial=False)
                    expand_blocks: list[str] = []
                    for uc in uninspected[:4]:
                        txt, _, _ = self.toolbox.inspect_cluster(cluster_id=uc.cluster_id, offset=0, limit=40)
                        expand_blocks.append(txt)
                    for cc in companions[:2]:
                        txt, _, _ = self.toolbox.inspect_cluster(cluster_id=cc.cluster_id, offset=0, limit=30)
                        expand_blocks.append(f"[COMPANION CLUSTER ON COMPROMISED HOST]\n{txt}")
                    joined = "\n\n".join(expand_blocks)
                    if len(joined) > 9500:
                        joined = joined[:9460] + "\n... [truncated]"
                    messages.append({"role": "assistant", "content": resp.content[:700]})
                    messages.append(
                        {
                            "role": "user",
                            "content": (
                                f"<TOOL_OUTPUT>\n{joined}\n</TOOL_OUTPUT>\n"
                                "Review the expanded event details of your selected cluster(s) and any same-host high-signal companion cluster(s) above. "
                                "Confirm true attack clusters/events, exclude any unrelated noise aliases, and submit your final JSON with action=\"finalize\"."
                            ),
                        }
                    )
                    _maybe_compact_messages(messages, max_chars=28000)
                    is_complex = self._is_complex_attack(
                        confirmed_clusters=confirmed_clusters + companions,
                        extra_pids=extra_pids,
                        confidence=conf,
                    )
                    next_role = "adjudicator"
                    next_effort = "high" if (is_complex and self._can_use_high_effort(min_scenario_seconds=200.0)) else "low"
                    if next_effort == "high":
                        did_high_final = True
                    continue

            is_complex = self._is_complex_attack(
                confirmed_clusters=confirmed_clusters,
                extra_pids=extra_pids,
                confidence=conf,
            )
            if is_complex and not used_high and not did_high_final and self._can_use_high_effort(min_scenario_seconds=200.0):
                did_high_final = True
                messages.append({"role": "assistant", "content": resp.content[:700]})
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            "Perform a deep final adjudication pass over all gathered evidence: verify every confirmed cluster and extra alias, "
                            "ensure no routine admin/dev noise leaked in and no multi-host/secondary attack step already observed was omitted, "
                            "and return your final JSON with action=\"finalize\"."
                        ),
                    }
                )
                next_role = "adjudicator"
                next_effort = "high"
                continue

            return best_attack

        return best_attack

    def _audit_benign_verdict(self, proposal: InvestigationProposal) -> InvestigationProposal | None:
        strong = self.strong_signal_clusters
        if not strong or self.rem_budget < 0.015 or self._remaining_scenario_seconds() < 35.0:
            return None
        v_msgs = build_verifier_messages(
            graph=self.graph,
            basket=self.basket,
            confirmed_clusters=strong,
            extra_pids=[],
            excluded_pids=set(),
            attack_summary=(
                f"The primary investigator ruled the whole scenario benign: {proposal.attack_summary[:400]} "
                "The clusters below carry strong corroborated behavioral signals. Decide independently whether they are a genuine attack."
            ),
            pid_to_clusters=self.toolbox.pid_to_clusters,
            allow_query=False,
        )
        effort = "high" if self._can_use_high_effort(min_scenario_seconds=150.0) else "low"
        resp, data = self._call_json_role(
            role_name="verifier",
            messages=v_msgs,
            escalate=(effort == "high"),
            effort_override=effort,
        )
        if resp is None or data is None or str(data.get("verdict") or "").strip().lower() != "attack":
            return None
        try:
            conf = float(data.get("confidence", 0.0))
        except (TypeError, ValueError):
            conf = 0.0
        clusters, _ = self.basket.resolve_clusters(
            data.get("confirmed_clusters"),
            allowed_ids={c.cluster_id for c in strong},
        )
        if not clusters or conf < 0.75:
            return None
        return InvestigationProposal(
            verdict="attack",
            confirmed_clusters=clusters,
            excluded_pids=set(self.basket.resolve_aliases(data.get("exclude_event_aliases"))),
            attack_summary=" ".join(str(x) for x in data.get("objections") or [] if str(x).strip())[:600],
            confidence=conf,
            tool_turns=proposal.tool_turns,
            was_triaged=True,
        )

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
        for cand in self.graph.clusters[:20]:
            if cand.cluster_id in used_cids:
                continue
            if len(cand.event_ids) > 60:
                continue
            if not any(h in compromised_hosts for h in cand.hosts):
                continue
            if (cand.has_novel_image and len(cand.process_keys) >= 2) or cand.max_rule_score >= 0.85:
                companions.append(cand)
                used_cids.add(cand.cluster_id)
                if len(companions) >= 2:
                    break
        return companions

    def _is_complex_attack(
        self,
        *,
        confirmed_clusters: list[EntityCluster],
        extra_pids: list[str],
        confidence: float,
    ) -> bool:
        hosts = {h for c in confirmed_clusters for h in c.hosts if h and not self.graph.is_sensor_host(h)}
        if len(hosts) >= 2:
            return True
        if len(confirmed_clusters) >= 3:
            return True
        if confidence < 0.78:
            return True
        if self.basket.discovered_cluster_ids or self.basket.discovered_event_ids or extra_pids:
            return True
        return any(c.max_rule_score < 0.85 for c in confirmed_clusters)

    def _run_adversarial_verifier(
        self,
        proposal: InvestigationProposal,
    ) -> tuple[list[EntityCluster], list[str], set[str], dict[str, Any]]:
        total_candidate_events = sum(len(c.event_ids) for c in proposal.confirmed_clusters) + len(proposal.extra_pids)
        is_trivial_high_conf = (
            len(proposal.confirmed_clusters) == 1
            and not proposal.extra_pids
            and total_candidate_events <= 12
            and proposal.confirmed_clusters[0].max_rule_score >= 0.90
            and proposal.confidence >= 0.85
        )
        if is_trivial_high_conf or self.rem_budget < 0.015 or self._remaining_scenario_seconds() < 35.0:
            return (
                proposal.confirmed_clusters,
                proposal.extra_pids,
                proposal.excluded_pids,
                {"verifier": "skipped_simple" if is_trivial_high_conf else "skipped_budget"},
            )

        high_fp_risk = (
            total_candidate_events > 80
            or sum(1 for c in proposal.confirmed_clusters if c.max_rule_score < 0.85) >= 2
            or all(c.max_rule_score < 0.80 for c in proposal.confirmed_clusters)
        )
        verifier_effort = "high" if (high_fp_risk and self._can_use_high_effort(min_scenario_seconds=200.0)) else "low"

        v_msgs = build_verifier_messages(
            graph=self.graph,
            basket=self.basket,
            confirmed_clusters=proposal.confirmed_clusters,
            extra_pids=proposal.extra_pids,
            excluded_pids=proposal.excluded_pids,
            attack_summary=proposal.attack_summary,
            pid_to_clusters=self.toolbox.pid_to_clusters,
            allow_query=(self.tier == 1),
        )

        verifier_obs = ""
        v_resp, v_data = self._call_json_role(
            role_name="verifier",
            messages=v_msgs,
            escalate=(verifier_effort == "high"),
            effort_override=verifier_effort,
        )
        if v_resp is None or v_data is None:
            return proposal.confirmed_clusters, proposal.extra_pids, proposal.excluded_pids, {"verifier": "failed_keep_primary"}

        v_action = str(v_data.get("action") or "").strip().lower()
        if v_action == "query" and isinstance(v_data.get("calls"), list) and v_data["calls"] and self.tier == 1:
            batch = self.toolbox.execute_batch(
                v_data["calls"],
                allowed_tools=set(_VERIFIER_ALLOWED_TOOLS),
                max_calls=3,
                max_total_chars=6000,
                query_cache={},
            )
            verifier_obs = batch.rendered_text
            v_msgs.append({"role": "assistant", "content": v_resp.content[:600]})
            v_msgs.append(
                {
                    "role": "user",
                    "content": (
                        f"<TOOL_OUTPUT>\n{verifier_obs}\n</TOOL_OUTPUT>\n"
                        'Now submit your final precision review decision with action="verdict".'
                    ),
                }
            )
            v_resp, v_data = self._call_json_role(
                role_name="verifier",
                messages=v_msgs,
                escalate=(verifier_effort == "high"),
                effort_override=verifier_effort,
            )
            if v_resp is None or v_data is None:
                return proposal.confirmed_clusters, proposal.extra_pids, proposal.excluded_pids, {"verifier": "query_followup_failed"}

        v_verdict = str(v_data.get("verdict") or "").strip().lower()
        if v_verdict not in {"attack", "benign"}:
            return proposal.confirmed_clusters, proposal.extra_pids, proposal.excluded_pids, {"verifier": "invalid_verdict"}

        raw_obj = v_data.get("objections")
        objections = [str(x).strip() for x in raw_obj if str(x).strip()] if isinstance(raw_obj, list) else []

        primary_cids = {c.cluster_id for c in proposal.confirmed_clusters}
        primary_extra = set(proposal.extra_pids)
        v_clusters, _ = self.basket.resolve_clusters(
            v_data.get("confirmed_clusters"),
            allowed_ids=primary_cids,
        )
        v_cids = {c.cluster_id for c in v_clusters}
        v_excl = set(self.basket.resolve_aliases(v_data.get("exclude_event_aliases")))

        dropped_ratio = (
            len(primary_cids - v_cids) / max(1, len(primary_cids))
            if v_verdict == "attack"
            else 1.0
        )
        material_disagreement = v_verdict == "benign" or dropped_ratio > 0.40

        if not material_disagreement:
            merged_clusters = v_clusters or proposal.confirmed_clusters
            merged_excl = proposal.excluded_pids | v_excl
            merged_extra = [pid for pid in proposal.extra_pids if pid not in merged_excl]
            return (
                merged_clusters,
                merged_extra,
                merged_excl,
                {"verifier": "agree_attack", "verifier_effort": verifier_effort},
            )

        if self._can_use_high_effort(min_scenario_seconds=180.0):
            arb_msgs = build_arbiter_messages(
                graph=self.graph,
                basket=self.basket,
                primary_summary=proposal.attack_summary,
                primary_clusters=proposal.confirmed_clusters,
                primary_extra_pids=proposal.extra_pids,
                primary_excluded_pids=proposal.excluded_pids,
                verifier_verdict=v_verdict,
                verifier_clusters=sorted(v_cids),
                verifier_objections=objections,
                verifier_evidence_note=verifier_obs,
                pid_to_clusters=self.toolbox.pid_to_clusters,
            )
            arb_resp, arb_data = self._call_json_role(
                role_name="arbiter",
                messages=arb_msgs,
                escalate=True,
                effort_override="high",
            )
            if arb_resp is not None and arb_data is not None:
                arb_verdict = str(arb_data.get("verdict") or "").strip().lower()
                if arb_verdict == "benign":
                    return [], [], set(), {"verifier": "disagreed", "arbiter": "benign"}
                if arb_verdict == "attack":
                    arb_clusters, _ = self.basket.resolve_clusters(
                        arb_data.get("confirmed_clusters"),
                        allowed_ids=primary_cids,
                    )
                    arb_excl = set(self.basket.resolve_aliases(arb_data.get("exclude_event_aliases")))
                    arb_extra = [
                        pid
                        for pid in self.basket.resolve_aliases(arb_data.get("include_event_aliases"), exclude=arb_excl)
                        if pid in primary_extra
                    ]
                    if arb_clusters or arb_extra:
                        return (
                            arb_clusters,
                            arb_extra,
                            arb_excl,
                            {"verifier": "disagreed", "arbiter": "attack"},
                        )

        if v_verdict == "benign":
            strong_primary = any(
                c.max_rule_score >= 0.90 and (c.has_novel_image or len(c.modalities) >= 2)
                for c in proposal.confirmed_clusters
            )
            if not strong_primary:
                return [], [], set(), {"verifier": "veto_benign_conservative"}
            return (
                proposal.confirmed_clusters,
                proposal.extra_pids,
                proposal.excluded_pids,
                {"verifier": "disagreed_strong_primary_kept"},
            )

        kept_clusters = v_clusters or proposal.confirmed_clusters
        merged_excl = proposal.excluded_pids | v_excl
        merged_extra = [pid for pid in proposal.extra_pids if pid not in merged_excl]
        return (
            kept_clusters,
            merged_extra,
            merged_excl,
            {"verifier": "pruned_without_arbiter"},
        )

    def _run_ta_specialist(
        self,
        *,
        confirmed_clusters: list[EntityCluster],
        confirmed_ids: list[str],
        attack_summary: str,
        draft_tactics: list[dict[str, Any]],
    ) -> tuple[dict[str, list[str]], dict[str, Any]]:
        out_cfg = self.ctx.config.output
        min_hp = float(out_cfg.get("min_high_prior_ta_confidence", 0.60))
        min_gen = float(out_cfg.get("min_general_ta_confidence", 0.72))
        min_unanch = float(out_cfg.get("min_unanchored_ta_confidence", 0.78))

        hosts = {h for c in confirmed_clusters for h in c.hosts if h and not self.graph.is_sensor_host(h)}
        is_multi_stage = len(confirmed_clusters) >= 2 or len(confirmed_ids) >= 18 or len(hosts) >= 2
        ta_effort = (
            "high"
            if (is_multi_stage and self._can_use_high_effort(min_scenario_seconds=120.0, max_high_per_scenario=3))
            else "low"
        )
        is_micro_single = len(confirmed_clusters) == 1 and len(confirmed_ids) <= 6 and bool(draft_tactics)

        raw_tactics: Any = draft_tactics
        ta_source = "draft_micro_single" if is_micro_single else "draft_fallback"

        if not is_micro_single and self.rem_budget >= 0.012 and self._remaining_scenario_seconds() >= 25.0:
            ta_msgs = build_ta_specialist_messages(
                graph=self.graph,
                basket=self.basket,
                confirmed_ids=confirmed_ids,
                attack_summary=attack_summary,
                draft_tactics=draft_tactics,
                pid_to_clusters=self.toolbox.pid_to_clusters,
                max_events=120,
            )
            ta_resp, ta_data = self._call_json_role(
                role_name="ta_specialist",
                messages=ta_msgs,
                escalate=(ta_effort == "high"),
                effort_override=ta_effort,
            )
            if ta_resp is not None and ta_data is not None and ta_data.get("tactics") is not None:
                raw_tactics = ta_data.get("tactics")
                ta_source = f"specialist_{ta_resp.reasoning_effort}"

        ta_map = calibrate_llm_tactics(
            raw_tactics,
            alias_to_pid=self.basket.alias_to_pid,
            confirmed_ids=confirmed_ids,
            events_by_id=self.graph.events,
            rule_hits_by_id=self.graph.rule_hits_by_id,
            ta_evidence_limit=self.ta_limit,
            min_high_prior_conf=min_hp,
            min_general_conf=min_gen,
            min_unanchored_conf=min_unanch,
        )
        if not ta_map and raw_tactics is not draft_tactics and draft_tactics:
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
            ta_source = "draft_after_empty_specialist"

        return ta_map, {"ta_source": ta_source}


def _normalize_verdict(raw: Any) -> str:
    text = str(raw or "").strip().lower()
    if text in {"attack", "malicious", "compromised", "intrusion", "true_positive"}:
        return "attack"
    if text in {"benign", "clean", "no_attack", "false_positive", "normal"}:
        return "benign"
    return text


def _maybe_compact_messages(messages: list[dict[str, str]], *, max_chars: int = 28000) -> None:
    total = sum(len(m.get("content", "")) for m in messages)
    if total <= max_chars or len(messages) <= 6:
        return
    for idx in range(2, len(messages) - 4):
        msg = messages[idx]
        if msg.get("role") == "user" and "<TOOL_OUTPUT>" in msg.get("content", ""):
            content = msg["content"]
            if len(content) > 800:
                header_lines = [
                    line for line in content.splitlines()
                    if line.startswith(("[Call ", "inspect_cluster(", "list_clusters(", "search_indicator(", "search_host_timeline(", "trace_lateral_links(", "expand_event_context("))
                ]
                compact = "<TOOL_OUTPUT>\n[Compacted earlier tool output]\n" + "\n".join(header_lines[:8]) + "\n</TOOL_OUTPUT>"
                msg["content"] = compact
                total = sum(len(m.get("content", "")) for m in messages)
                if total <= max_chars:
                    break


def _collect_protected_lifecycle_ids(
    graph: ScenarioEntityGraph,
    clusters: list[EntityCluster],
) -> set[str]:
    protected: set[str] = set()
    term_types = {"eCAR:PROCESS:TERMINATE", "Sysmon:5", "WinSec:4689"}
    for c in clusters:
        protected.update(c.login_ids)
        protected.update(c.ancestor_ids)
        for pid in c.event_ids:
            ev = graph.events.get(pid)
            if ev is not None and ev.event_type in term_types:
                protected.add(pid)
    return protected


