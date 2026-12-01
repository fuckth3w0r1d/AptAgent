"""Default modular hybrid pipeline: Parse -> Detect -> Correlate -> Optional LLM -> Emit."""

from __future__ import annotations

import time
from collections import defaultdict

from submission_agent.correlator import CorrelationIndex, TimelineCorrelator
from submission_agent.detectors import DetectionContext, DetectorRegistry
from submission_agent.llm import (
    build_chain_verification_messages,
    select_available_model,
)
from submission_agent.parsers import iter_normalized_events, load_events_by_ids
from submission_agent.pipeline.base import AnalyzerRegistry, BaseAnalyzer, ScenarioRunContext
from submission_agent.schema import (
    AttackChain,
    CandidateHit,
    NormalizedEvent,
    ScenarioPrediction,
)
from submission_agent.utils.logging_utils import get_logger
from submission_agent.validation import TACTIC_RE

logger = get_logger("aptagent.pipeline.hybrid")


@AnalyzerRegistry.register("hybrid")
class HybridAnalyzer(BaseAnalyzer):
    """Multi-stage hybrid detection, correlation, and budget-aware LLM verification."""

    def analyze(self, ctx: ScenarioRunContext) -> ScenarioPrediction:
        t0 = time.monotonic()
        det_cfg = ctx.config.detectors
        corr_cfg = ctx.config.correlator
        llm_cfg = ctx.config.llm
        out_cfg = ctx.config.output

        enabled_names = list(det_cfg.get("enabled", ["rules", "anomaly"]))
        detectors = [DetectorRegistry.create(name, det_cfg) for name in enabled_names]
        for det in detectors:
            det.reset()

        det_ctx = DetectionContext(scenario_name=ctx.scenario_name, config=det_cfg)
        corr_index = CorrelationIndex()
        raw_hits: list[CandidateHit] = []
        events_by_id: dict[str, NormalizedEvent] = {}

        # Stage 1: Single streaming pass across all files (low peak memory)
        for event in iter_normalized_events(ctx.index_path, ctx.data_dir):
            det_ctx.total_events += 1
            corr_index.add(event)
            event_matched = False
            for det in detectors:
                hits = det.process_event(event, det_ctx)
                if hits:
                    raw_hits.extend(hits)
                    event_matched = True
            if event_matched:
                events_by_id[event.physical_id] = event

        # Stage 2: Finalize aggregate/statistical detectors and filter candidates
        for det in detectors:
            delayed = det.finalize(det_ctx)
            if delayed:
                raw_hits.extend(delayed)

        min_hit_score = float(det_cfg.get("min_hit_score", 0.65))
        max_candidates = int(det_cfg.get("max_candidates_per_scenario", 400))

        filtered_hits = [h for h in raw_hits if h.score >= min_hit_score]
        filtered_hits.sort(key=lambda h: (-h.score, h.physical_id))
        if len(filtered_hits) > max_candidates:
            filtered_hits = filtered_hits[:max_candidates]

        # Hydrate any delayed hits not cached during streaming
        missing_hit_ids = {h.physical_id for h in filtered_hits if h.physical_id not in events_by_id}
        if missing_hit_ids:
            events_by_id.update(load_events_by_ids(ctx.index_path, ctx.data_dir, missing_hit_ids))

        # Stage 3: Correlate seeds into chains & expand tight cross-source siblings
        correlator = TimelineCorrelator()
        chains = correlator.correlate(filtered_hits, events_by_id, corr_index, corr_cfg)

        t_det = time.monotonic() - t0
        logger.info(
            "[%s] scanned=%d hits=%d chains=%d elapsed=%.2fs",
            ctx.scenario_name,
            det_ctx.total_events,
            len(filtered_hits),
            len(chains),
            t_det,
        )

        # Stage 4: Optional LLM verification & ATT&CK tactic refinement
        llm_used = False
        llm_model = None
        if (
            ctx.config.enable_llm
            and ctx.llm_client is not None
            and chains
            and ctx.scenario_budget_cny > 0
        ):
            # Hydrate cross-source expanded events for top chains so LLM sees full context
            needed_member_ids = {
                pid
                for chain in chains[:10]
                for pid in chain.member_ids
                if pid not in events_by_id
            }
            if needed_member_ids:
                events_by_id.update(
                    load_events_by_ids(ctx.index_path, ctx.data_dir, needed_member_ids)
                )

            llm_prediction, llm_model = self._verify_with_llm(ctx, chains, events_by_id, llm_cfg)
            if llm_prediction is not None:
                llm_used = True
                llm_prediction.metadata.update(
                    {
                        "analyzer": self.name,
                        "total_events": det_ctx.total_events,
                        "candidate_hits": len(filtered_hits),
                        "chains": len(chains),
                        "llm_used": True,
                        "llm_model": llm_model,
                        "elapsed_seconds": round(time.monotonic() - t0, 2),
                    }
                )
                return llm_prediction

        # Stage 5: Deterministic ranking & precision-first emission
        prediction = self._emit_deterministic(chains, out_cfg)
        prediction.metadata.update(
            {
                "analyzer": self.name,
                "total_events": det_ctx.total_events,
                "candidate_hits": len(filtered_hits),
                "chains": len(chains),
                "llm_used": llm_used,
                "llm_model": llm_model,
                "elapsed_seconds": round(time.monotonic() - t0, 2),
            }
        )
        return prediction

    def _verify_with_llm(
        self,
        ctx: ScenarioRunContext,
        chains: list[AttackChain],
        events_by_id: dict[str, NormalizedEvent],
        llm_cfg: dict,
    ) -> tuple[ScenarioPrediction | None, str | None]:
        assert ctx.llm_client is not None
        preferred_fast = list(
            llm_cfg.get("preferred_fast_models", ["hy4-flash", "glm-5.3-flash", "deepseek-v4.1-flash"])
        )
        model = select_available_model(ctx.runtime_env.openai_models, preferred_fast)
        if not model:
            return None, None

        model_efforts = {
            str(k).strip().lower(): str(v)
            for k, v in dict(llm_cfg.get("model_reasoning_effort", {})).items()
        }
        effort = model_efforts.get(model, str(llm_cfg.get("fast_reasoning_effort", "low")))
        max_output_tokens = int(llm_cfg.get("max_tokens", 2400))
        max_events = int(llm_cfg.get("max_events_in_prompt", 60))
        messages = build_chain_verification_messages(
            ctx.scenario_name,
            chains,
            events_by_id,
            max_events=max_events,
        )
        resp = ctx.llm_client.chat_completion(
            model=model,
            messages=messages,
            reasoning_effort=effort,
            max_tokens=max_output_tokens,
            scenario_budget_remaining_cny=ctx.scenario_budget_cny,
            max_wait_seconds=ctx.scenario_time_limit_seconds,
        )
        if resp is None or not isinstance(resp.raw_json, dict):
            return None, model

        allowed_ids = set(events_by_id.keys())
        raw_confirmed = resp.raw_json.get("confirmed_physical_ids")
        raw_tactics = resp.raw_json.get("ta_physical_ids")
        if not isinstance(raw_confirmed, list) or not isinstance(raw_tactics, dict):
            return None, model

        ta_limit = int(ctx.config.output.get("ta_evidence_limit", 3))
        max_ids = int(ctx.config.output.get("max_physical_ids", 120))

        confirmed_ids = [
            pid for pid in raw_confirmed if isinstance(pid, str) and pid in allowed_ids
        ]
        confirmed_ids = list(dict.fromkeys(confirmed_ids))[:max_ids]

        ta_map: dict[str, list[str]] = {}
        for ta, ids in raw_tactics.items():
            if not isinstance(ta, str) or not TACTIC_RE.fullmatch(ta):
                continue
            items = ids if isinstance(ids, list) else [ids]
            valid = [pid for pid in items if isinstance(pid, str) and pid in allowed_ids]
            deduped = list(dict.fromkeys(valid))[:ta_limit]
            if deduped:
                ta_map[ta] = deduped
                # Ensure TA evidence IDs are also represented in physical_id_set
                for pid in deduped:
                    if pid not in confirmed_ids and len(confirmed_ids) < max_ids:
                        confirmed_ids.append(pid)

        return (
            ScenarioPrediction(
                ta_physical_ids=ta_map,
                physical_id_set=confirmed_ids,
                metadata={"llm_cost_cny": round(resp.cost_cny, 6)},
            ),
            model,
        )

    def _emit_deterministic(
        self,
        chains: list[AttackChain],
        out_cfg: dict,
    ) -> ScenarioPrediction:
        min_chain_score = float(out_cfg.get("min_physical_id_confidence", 0.75))
        min_ta_conf = float(out_cfg.get("min_ta_confidence", 0.75))
        ta_limit = int(out_cfg.get("ta_evidence_limit", 3))
        max_ids = int(out_cfg.get("max_physical_ids", 120))

        selected_ids: list[str] = []
        seen_ids: set[str] = set()
        global_ta_scores: dict[str, dict[str, float]] = defaultdict(dict)

        for chain in chains:
            if chain.score < min_chain_score:
                continue
            for pid in chain.member_ids:
                if pid not in seen_ids:
                    seen_ids.add(pid)
                    selected_ids.append(pid)
                    if len(selected_ids) >= max_ids:
                        break
            for ta, ranked_list in chain.tactic_candidates.items():
                for pid, score in ranked_list:
                    if score < min_ta_conf:
                        continue
                    prev = global_ta_scores[ta].get(pid, 0.0)
                    if score > prev:
                        global_ta_scores[ta][pid] = score
            if len(selected_ids) >= max_ids:
                break

        ta_physical_ids: dict[str, list[str]] = {}
        for ta in sorted(global_ta_scores):
            ranked = sorted(global_ta_scores[ta].items(), key=lambda kv: (-kv[1], kv[0]))
            top_ids = [pid for pid, _ in ranked[:ta_limit]]
            if top_ids:
                ta_physical_ids[ta] = top_ids

        return ScenarioPrediction(
            ta_physical_ids=ta_physical_ids,
            physical_id_set=selected_ids,
        )
