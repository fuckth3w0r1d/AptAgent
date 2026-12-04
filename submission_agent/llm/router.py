from __future__ import annotations

import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from submission_agent.config import PipelineConfig
from submission_agent.llm.catalog import (
    get_model_spec,
    safe_reasoning_effort,
    select_available_model,
)
from submission_agent.llm.client import CallOutcome, LLMResponse, OpenAICompatClient
from submission_agent.llm.structured import format_repair_instruction, validate_role_output
from submission_agent.utils.logging_utils import get_logger

logger = get_logger("aptagent.llm.router")

FAMILY_DEEPSEEK = "deepseek"
FAMILY_GLM = "glm"
FAMILY_HY4 = "hy4"

_FAMILY_PREFERRED_FLASH: dict[str, tuple[str, ...]] = {
    FAMILY_DEEPSEEK: ("deepseek-v4.1-flash",),
    FAMILY_GLM: ("glm-5.3-flash", "glm-5.3"),
    FAMILY_HY4: ("hy4-flash", "hy4"),
}
_FAMILY_PREFERRED_STRONG: dict[str, tuple[str, ...]] = {
    FAMILY_DEEPSEEK: ("deepseek-v4.1-flash",),
    FAMILY_GLM: ("glm-5.3", "glm-5.3-flash"),
    FAMILY_HY4: ("hy4", "hy4-flash"),
}


def model_family(model_name: str) -> str:
    base = model_name.strip().lower().rsplit("/", 1)[-1]
    if "deepseek" in base:
        return FAMILY_DEEPSEEK
    if "glm" in base:
        return FAMILY_GLM
    if base.startswith("hy4") or "hunyuan" in base:
        return FAMILY_HY4
    return "other"


def calibrate_max_tokens(effort: str, requested: int) -> int:
    eff = (effort or "low").strip().lower()
    req = max(512, int(requested))
    if eff in {"high", "max"}:
        return max(req, 8192)
    if eff in {"medium", "low"}:
        return max(req, 6144)
    return max(req, 1536)


@dataclass(slots=True)
class StructuredCallResult:
    ok: bool
    data: dict[str, Any] = field(default_factory=dict)
    response: LLMResponse | None = None
    model: str = ""
    effort: str = ""
    repaired: bool = False
    empty_content: bool = False
    error: str = ""
    cost_cny: float = 0.0


class ModelRouter:
    def __init__(
        self,
        *,
        client: OpenAICompatClient,
        config: PipelineConfig,
        available_models: Sequence[str],
    ) -> None:
        self.client = client
        self.config = config
        raw_models = [str(m).strip() for m in available_models if str(m).strip()]
        raw_excl = config.llm.get("excluded_models")
        self._excluded_models: set[str] = (
            {str(m).strip().lower() for m in raw_excl if str(m).strip()}
            if isinstance(raw_excl, list)
            else {"hy4", "hy4-flash"}
        )
        raw_allowed = config.llm.get("allowed_families")
        self._allowed_families: set[str] = (
            {str(f).strip().lower() for f in raw_allowed if str(f).strip()}
            if isinstance(raw_allowed, list)
            else {FAMILY_DEEPSEEK, FAMILY_GLM}
        )
        filtered = [m for m in raw_models if self._is_model_permitted(m)]
        self.available_models = filtered if filtered else raw_models
        self._lock = threading.Lock()
        self._empty_counts: dict[tuple[str, str], int] = {}

    def _is_model_permitted(self, model_name: str) -> bool:
        low = model_name.strip().lower()
        base = low.rsplit("/", 1)[-1]
        if low in self._excluded_models or base in self._excluded_models:
            return False
        fam = model_family(model_name)
        if fam == FAMILY_HY4 and FAMILY_HY4 not in self._allowed_families:
            return False
        return not (self._allowed_families and fam not in self._allowed_families)

    def _active_models(self, *, exclude: set[str] | None = None) -> list[str]:
        excl = {m.strip().lower() for m in (exclude or set())}
        alive: list[str] = []
        cooling: list[str] = []
        for m in self.available_models:
            low = m.strip().lower()
            if low in excl or self.client.is_model_unavailable(m):
                continue
            if self.client.is_provider_cooling(m):
                cooling.append(m)
            else:
                alive.append(m)
        return alive if alive else cooling

    def pick_model(
        self,
        role: str,
        *,
        preferred_order: Sequence[str] | None = None,
        exclude: set[str] | None = None,
    ) -> str | None:
        pool = self._active_models(exclude=exclude)
        if not pool:
            return None
        role_cfg = self.config.resolve_llm_role(role)
        prefs = list(preferred_order) if preferred_order else list(role_cfg.models)
        return select_available_model(pool, prefs)

    def pick_diverse_panel(
        self,
        role: str,
        *,
        count: int,
        strong_tier: bool = False,
        family_sequence: Sequence[str] | None = None,
        slot_preferences: Sequence[Sequence[str]] | None = None,
    ) -> list[str]:
        n = max(1, int(count))
        pool = self._active_models()
        if not pool:
            return []
        role_cfg = self.config.resolve_llm_role(role)
        if slot_preferences:
            slot_chosen: list[str] = []
            for idx in range(n):
                prefs = list(slot_preferences[idx % len(slot_preferences)])
                for extra in role_cfg.models:
                    if extra not in prefs:
                        prefs.append(extra)
                picked = select_available_model(pool, prefs)
                if picked:
                    slot_chosen.append(picked)
            return slot_chosen[:n]

        fam_map = _FAMILY_PREFERRED_STRONG if strong_tier else _FAMILY_PREFERRED_FLASH
        seq = list(family_sequence) if family_sequence else [FAMILY_DEEPSEEK, FAMILY_GLM]

        fam_models: dict[str, str] = {}
        for fam in (FAMILY_DEEPSEEK, FAMILY_GLM, FAMILY_HY4):
            cand_prefs = [m for m in role_cfg.models if model_family(m) == fam]
            for extra in fam_map[fam]:
                if extra not in cand_prefs:
                    cand_prefs.append(extra)
            fam_pool = [m for m in pool if model_family(m) == fam]
            if fam_pool:
                picked = select_available_model(fam_pool, cand_prefs)
                if picked:
                    fam_models[fam] = picked

        chosen: list[str] = []
        for fam in seq:
            if len(chosen) >= n:
                break
            m = fam_models.get(fam)
            if m:
                chosen.append(m)

        if len(chosen) < n:
            fallback_cycle: list[str] = []
            for fam in (FAMILY_DEEPSEEK, FAMILY_GLM):
                if fam in fam_models and fam_models[fam] not in fallback_cycle:
                    fallback_cycle.append(fam_models[fam])
            for m in role_cfg.models:
                picked = select_available_model(pool, [m])
                if picked and picked not in fallback_cycle:
                    fallback_cycle.append(picked)
            primary = select_available_model(pool, role_cfg.models)
            if primary and primary not in fallback_cycle:
                fallback_cycle.insert(0, primary)
            if not fallback_cycle:
                fallback_cycle = list(pool)
            idx = 0
            while len(chosen) < n and fallback_cycle:
                chosen.append(fallback_cycle[idx % len(fallback_cycle)])
                idx += 1
        return chosen[:n]

    def resolve_effort_and_tokens(
        self,
        role: str,
        model: str,
        *,
        effort_override: str | None = None,
        max_tokens_override: int | None = None,
    ) -> tuple[str, int]:
        role_cfg = self.config.resolve_llm_role(role)
        base = model.strip().lower().rsplit("/", 1)[-1]
        if effort_override:
            desired = effort_override.strip().lower()
        else:
            canonical = get_model_spec(model).name
            desired = (
                role_cfg.model_reasoning_effort.get(model.strip().lower())
                or role_cfg.model_reasoning_effort.get(base)
                or role_cfg.model_reasoning_effort.get(canonical)
                or role_cfg.reasoning_effort
                or "low"
            )
        with self._lock:
            emp = self._empty_counts.get((role, base), 0)
        spec = get_model_spec(model)
        if emp >= 2 and role in {"triage", "investigator"} and spec.supports_none_off and desired in {"low", "medium", "high", "max"}:
            desired = "none"
        elif emp >= 2 and desired in {"medium", "high", "max"}:
            desired = "low"
        eff = safe_reasoning_effort(model, desired)
        req_tokens = max_tokens_override if max_tokens_override is not None else role_cfg.max_tokens
        tokens = calibrate_max_tokens(eff, req_tokens)
        return eff, tokens

    def _record_empty(self, role: str, model: str) -> None:
        base = model.strip().lower().rsplit("/", 1)[-1]
        with self._lock:
            key = (role, base)
            self._empty_counts[key] = self._empty_counts.get(key, 0) + 1

    def call_structured(
        self,
        *,
        role: str,
        messages: list[dict[str, str]],
        model: str | None = None,
        effort_override: str | None = None,
        max_tokens_override: int | None = None,
        scenario_budget_remaining_cny: float | None = None,
        max_wait_seconds: float | None = None,
        deadline: float | None = None,
        scenario_name: str = "",
        valid_clusters: set[str] | None = None,
        valid_aliases: set[str] | None = None,
        allow_fallback: bool = True,
        allow_repair: bool = True,
    ) -> StructuredCallResult:
        role_cfg = self.config.resolve_llm_role(role)
        chosen_model = model or self.pick_model(role)
        if not chosen_model:
            return StructuredCallResult(ok=False, error="no_available_model")

        total_cost = 0.0
        tried_models: set[str] = set()
        current_model = chosen_model
        current_effort_override = effort_override
        last_outcome: CallOutcome | None = None
        last_resp: LLMResponse | None = None

        for attempt in range(2 if allow_fallback else 1):
            tried_models.add(current_model.strip().lower())
            eff, max_toks = self.resolve_effort_and_tokens(
                role,
                current_model,
                effort_override=current_effort_override,
                max_tokens_override=max_tokens_override,
            )
            rem_budget = (
                max(0.0, scenario_budget_remaining_cny - total_cost)
                if scenario_budget_remaining_cny is not None
                else None
            )
            outcome = self.client.chat_completion_outcome(
                model=current_model,
                messages=messages,
                reasoning_effort=eff,
                max_tokens=max_toks,
                temperature=role_cfg.temperature,
                scenario_budget_remaining_cny=rem_budget,
                max_wait_seconds=max_wait_seconds,
                deadline=deadline,
                scenario_name=scenario_name,
            )
            total_cost += outcome.charged_cny
            last_outcome = outcome
            resp = outcome.response
            if resp is not None and resp.content.strip():
                last_resp = resp
                break
            if resp is not None and not resp.content.strip():
                self._record_empty(role, current_model)
                logger.warning(
                    "Empty content from model=%s role=%s effort=%s r_chars=%d",
                    current_model,
                    role,
                    eff,
                    resp.reasoning_chars,
                )
            if not allow_fallback or attempt >= 1:
                break
            if deadline is not None and (deadline - time.monotonic()) <= 15.0:
                break
            if rem_budget is not None and rem_budget <= 0.02:
                break
            spec = get_model_spec(current_model)
            err_low = (outcome.error or "").lower()
            is_empty_trunc = (resp is not None and not resp.content.strip()) or (
                "empty-content" in err_low or "empty reasoning" in err_low
            )
            if is_empty_trunc and eff != "none" and spec.supports_none_off:
                current_effort_override = "none"
                continue
            alt_model = self.pick_model(role, exclude=tried_models)
            if alt_model:
                current_model = alt_model
                alt_spec = get_model_spec(alt_model)
                current_effort_override = "none" if (is_empty_trunc and alt_spec.supports_none_off) else None
            else:
                if eff != "none" and spec.supports_none_off:
                    current_effort_override = "none"
                elif eff != "low":
                    current_effort_override = "low"
                else:
                    break

        if last_resp is None:
            empty_flag = bool(last_outcome and last_outcome.response is not None and not last_outcome.response.content.strip())
            err = last_outcome.error if last_outcome else "call_failed"
            if empty_flag and not err:
                err = "empty_content"
            return StructuredCallResult(
                ok=False,
                model=current_model,
                empty_content=empty_flag,
                error=err,
                cost_cny=total_cost,
            )

        val = validate_role_output(
            role,
            last_resp.raw_json,
            valid_clusters=valid_clusters,
            valid_aliases=valid_aliases,
        )
        if val.ok:
            return StructuredCallResult(
                ok=True,
                data=val.normalized,
                response=last_resp,
                model=last_resp.model,
                effort=last_resp.reasoning_effort,
                cost_cny=total_cost,
            )

        if not allow_repair:
            return StructuredCallResult(
                ok=False,
                data=val.normalized,
                response=last_resp,
                model=last_resp.model,
                effort=last_resp.reasoning_effort,
                error="; ".join(val.errors),
                cost_cny=total_cost,
            )

        rem_time = (deadline - time.monotonic()) if deadline is not None else self.client.budget.remaining_seconds
        rem_budget = (
            max(0.0, scenario_budget_remaining_cny - total_cost)
            if scenario_budget_remaining_cny is not None
            else self.client.budget.remaining_cny
        )
        if rem_time <= 18.0 or rem_budget <= 0.015:
            return StructuredCallResult(
                ok=False,
                data=val.normalized,
                response=last_resp,
                model=last_resp.model,
                effort=last_resp.reasoning_effort,
                error="; ".join(val.errors),
                cost_cny=total_cost,
            )

        repair_msgs = [
            *messages,
            {"role": "assistant", "content": last_resp.content[:1200]},
            {"role": "user", "content": format_repair_instruction(role, val.errors)},
        ]
        repair_eff = safe_reasoning_effort(last_resp.model, last_resp.reasoning_effort or "low")
        repair_outcome = self.client.chat_completion_outcome(
            model=last_resp.model,
            messages=repair_msgs,
            reasoning_effort=repair_eff,
            max_tokens=calibrate_max_tokens(repair_eff, 2048),
            temperature=0.0,
            scenario_budget_remaining_cny=rem_budget,
            max_wait_seconds=min(45.0, max(12.0, rem_time - 6.0)),
            deadline=deadline,
            scenario_name=scenario_name,
        )
        total_cost += repair_outcome.charged_cny
        if repair_outcome.response is not None and repair_outcome.response.raw_json is not None:
            val2 = validate_role_output(
                role,
                repair_outcome.response.raw_json,
                valid_clusters=valid_clusters,
                valid_aliases=valid_aliases,
            )
            if val2.ok:
                return StructuredCallResult(
                    ok=True,
                    data=val2.normalized,
                    response=repair_outcome.response,
                    model=repair_outcome.response.model,
                    effort=repair_outcome.response.reasoning_effort,
                    repaired=True,
                    cost_cny=total_cost,
                )

        return StructuredCallResult(
            ok=False,
            data=val.normalized,
            response=last_resp,
            model=last_resp.model,
            effort=last_resp.reasoning_effort,
            error="; ".join(val.errors),
            cost_cny=total_cost,
        )
