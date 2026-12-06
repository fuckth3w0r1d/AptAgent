from __future__ import annotations

import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from submission_agent.config import PipelineConfig
from submission_agent.llm.catalog import (
    estimate_request_cost_cny,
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
    FAMILY_GLM: ("glm-5.3-flash",),
    FAMILY_HY4: ("hy4-flash",),
}
_FAMILY_PREFERRED_STRONG: dict[str, tuple[str, ...]] = {
    FAMILY_DEEPSEEK: ("deepseek-v4.1-flash",),
    FAMILY_GLM: ("glm-5.3", "glm-5.3-flash"),
    FAMILY_HY4: ("hy4", "hy4-flash"),
}
_SAME_FAMILY_DOWNGRADE: dict[str, str] = {
    "glm-5.3": "glm-5.3-flash",
    "hy4": "hy4-flash",
}
_FLASH_ONLY_ROLES = frozenset({"triage", "investigator", "blindspot_audit"})


def is_flash_model(model_name: str) -> bool:
    base = model_name.strip().lower().rsplit("/", 1)[-1]
    return "flash" in base


def model_family(model_name: str) -> str:
    base = model_name.strip().lower().rsplit("/", 1)[-1]
    if "deepseek" in base:
        return FAMILY_DEEPSEEK
    if "glm" in base:
        return FAMILY_GLM
    if base.startswith("hy4") or "hunyuan" in base:
        return FAMILY_HY4
    return "other"


def _match_preferred_model(
    available_models: Sequence[str],
    preferred_order: Sequence[str],
) -> str | None:
    orig_by_low: dict[str, str] = {}
    orig_by_base: dict[str, str] = {}
    orig_by_canon: dict[str, str] = {}
    for m in available_models:
        s = m.strip()
        if not s:
            continue
        low = s.lower()
        base = low.rsplit("/", 1)[-1]
        canon = get_model_spec(s).name
        if low not in orig_by_low:
            orig_by_low[low] = s
        if base not in orig_by_base:
            orig_by_base[base] = s
        if canon != "unknown" and canon not in orig_by_canon:
            orig_by_canon[canon] = s
    for pref in preferred_order:
        cand = pref.strip().lower()
        if not cand:
            continue
        if cand in orig_by_low:
            return orig_by_low[cand]
        cand_base = cand.rsplit("/", 1)[-1]
        if cand_base in orig_by_base:
            return orig_by_base[cand_base]
        if cand_base in orig_by_canon:
            return orig_by_canon[cand_base]
    return None


def calibrate_max_tokens(effort: str, requested: int) -> int:
    eff = (effort or "low").strip().lower()
    req = max(512, int(requested))
    if eff in {"high", "max"}:
        return max(req, 8192)
    if eff == "medium":
        return max(req, 6144)
    if eff == "low":
        return max(req, 3072)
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
            else set()
        )
        raw_allowed = config.llm.get("allowed_families")
        self._allowed_families: set[str] = (
            {str(f).strip().lower() for f in raw_allowed if str(f).strip()}
            if isinstance(raw_allowed, list)
            else set()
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
        return not (self._allowed_families and fam not in self._allowed_families)

    def _active_models(
        self,
        *,
        exclude: set[str] | None = None,
        flash_only: bool = False,
    ) -> list[str]:
        excl = {m.strip().lower() for m in (exclude or set())}
        candidates = (
            [m for m in self.available_models if is_flash_model(m)]
            if flash_only
            else list(self.available_models)
        )
        if flash_only and not candidates:
            return []
        alive: list[str] = []
        cooling: list[str] = []
        for m in candidates:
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
        flash_only: bool = False,
    ) -> str | None:
        only_flash = flash_only or (role.strip().lower() in _FLASH_ONLY_ROLES)
        pool = self._active_models(exclude=exclude, flash_only=only_flash)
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
        exclude_families: set[str] | None = None,
    ) -> list[str]:
        n = max(1, int(count))
        only_flash = (not strong_tier) or (role.strip().lower() in _FLASH_ONLY_ROLES)
        use_strong = strong_tier and not only_flash
        pool = self._active_models(flash_only=only_flash)
        if not pool:
            return []
        excl_fams = {f.strip().lower() for f in (exclude_families or set()) if f and f.strip()}
        if excl_fams:
            filtered_pool = [m for m in pool if model_family(m) not in excl_fams]
            if filtered_pool:
                pool = filtered_pool
        role_cfg = self.config.resolve_llm_role(role)
        if slot_preferences:
            slot_raw_prefs = [list(slot_preferences[idx % len(slot_preferences)]) for idx in range(n)]
            direct_matches = [_match_preferred_model(pool, rp) for rp in slot_raw_prefs]
            claimed_fams = {model_family(m) for m in direct_matches if m}
            all_active: list[str] | None = None
            slot_chosen: list[str] = []
            for idx in range(n):
                picked = direct_matches[idx]
                raw_prefs = slot_raw_prefs[idx]
                if not picked:
                    unused_in_pool = [m for m in pool if model_family(m) not in claimed_fams]
                    if unused_in_pool:
                        prefs = list(raw_prefs)
                        for extra in role_cfg.models:
                            if extra not in prefs:
                                prefs.append(extra)
                        picked = select_available_model(unused_in_pool, prefs)
                    elif only_flash:
                        if all_active is None:
                            all_active = self._active_models(flash_only=False)
                            if excl_fams:
                                filtered_all = [m for m in all_active if model_family(m) not in excl_fams]
                                if filtered_all:
                                    all_active = filtered_all
                        safe_explicit_pool: list[str] = []
                        for cand in all_active:
                            if is_flash_model(cand):
                                continue
                            spec_name = get_model_spec(cand).name
                            if spec_name == "glm-5.3" or model_family(cand) == FAMILY_GLM:
                                continue
                            sibling = _SAME_FAMILY_DOWNGRADE.get(spec_name)
                            if sibling and any(
                                get_model_spec(am).name == sibling and not self.client.is_model_unavailable(am)
                                for am in self.available_models
                            ):
                                continue
                            safe_explicit_pool.append(cand)
                        picked = _match_preferred_model(safe_explicit_pool, raw_prefs)
                    if not picked:
                        prefs = list(raw_prefs)
                        for extra in role_cfg.models:
                            if extra not in prefs:
                                prefs.append(extra)
                        picked = select_available_model(pool, prefs)
                if picked:
                    slot_chosen.append(picked)
                    claimed_fams.add(model_family(picked))
            return slot_chosen[:n]

        fam_map = _FAMILY_PREFERRED_STRONG if use_strong else _FAMILY_PREFERRED_FLASH
        seq = list(family_sequence) if family_sequence else [FAMILY_DEEPSEEK, FAMILY_GLM, FAMILY_HY4]
        effective_pool = pool

        fam_models: dict[str, str] = {}
        for fam in (FAMILY_DEEPSEEK, FAMILY_GLM, FAMILY_HY4):
            cand_prefs: list[str] = list(fam_map[fam])
            if use_strong:
                for m in role_cfg.models:
                    if model_family(m) == fam and m not in cand_prefs:
                        cand_prefs.append(m)
            fam_pool = [m for m in effective_pool if model_family(m) == fam]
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
            for fam in (FAMILY_DEEPSEEK, FAMILY_GLM, FAMILY_HY4):
                if fam in fam_models and fam_models[fam] not in fallback_cycle:
                    fallback_cycle.append(fam_models[fam])
            if use_strong:
                for m in role_cfg.models:
                    picked = select_available_model(effective_pool, [m])
                    if picked and picked not in fallback_cycle:
                        fallback_cycle.append(picked)
            primary = select_available_model(
                effective_pool,
                role_cfg.models if use_strong else ["deepseek-v4.1-flash", "hy4-flash", "glm-5.3-flash"],
            )
            if primary and primary not in fallback_cycle:
                fallback_cycle.insert(0, primary)
            if not fallback_cycle:
                fallback_cycle = list(effective_pool)
            idx = 0
            while len(chosen) < n and fallback_cycle:
                chosen.append(fallback_cycle[idx % len(fallback_cycle)])
                idx += 1
        return chosen[:n]

    def pick_fallback_model(
        self,
        role: str,
        failed_model: str,
        *,
        exclude: set[str] | None = None,
        exclude_families: set[str] | None = None,
        strong_tier: bool | None = None,
    ) -> str | None:
        excl = {m.strip().lower() for m in (exclude or set())}
        excl.add(failed_model.strip().lower())
        role_low = role.strip().lower()
        if role_low in _FLASH_ONLY_ROLES:
            only_flash = True
        elif strong_tier is True:
            only_flash = False
        elif strong_tier is False:
            only_flash = True
        else:
            only_flash = is_flash_model(failed_model)
        pool = self._active_models(exclude=excl, flash_only=only_flash)
        if not pool:
            return None
        base = failed_model.strip().lower().rsplit("/", 1)[-1]
        same_fam_down = _SAME_FAMILY_DOWNGRADE.get(base)
        if same_fam_down:
            matched_same = [m for m in pool if m.strip().lower().rsplit("/", 1)[-1] == same_fam_down]
            if matched_same:
                return matched_same[0]
        excl_fams = {f.strip().lower() for f in (exclude_families or set()) if f and f.strip()}
        cand_pool = pool
        if excl_fams:
            filtered = [m for m in pool if model_family(m) not in excl_fams]
            if filtered:
                cand_pool = filtered
        if only_flash:
            return select_available_model(cand_pool, ["deepseek-v4.1-flash", "hy4-flash", "glm-5.3-flash"])
        role_cfg = self.config.resolve_llm_role(role)
        return select_available_model(cand_pool, role_cfg.models)

    def estimate_call_cost(
        self,
        model: str,
        messages: Sequence[dict[str, str]],
        *,
        effort: str = "low",
        max_tokens: int = 2400,
    ) -> float:
        return estimate_request_cost_cny(
            model,
            messages,
            effort=effort,
            max_tokens=max_tokens,
        )

    def fit_panel_to_budget(
        self,
        role: str,
        panel: list[str | None],
        messages_by_slot: Sequence[list[dict[str, str]]],
        *,
        budget_cny: float,
        effort_overrides: Sequence[str | None] | None = None,
        max_tokens_overrides: Sequence[int | None] | None = None,
    ) -> tuple[list[str | None], list[float]]:
        fitted: list[str | None] = list(panel)
        budget = min(max(0.0, float(budget_cny)), self.client.budget.remaining_cny)

        def _slot_msgs(idx: int) -> list[dict[str, str]]:
            if idx < len(messages_by_slot):
                return messages_by_slot[idx]
            return messages_by_slot[-1] if messages_by_slot else []

        def _slot_est(idx: int, mdl: str | None) -> float:
            if not mdl or not str(mdl).strip():
                return 0.0
            eff_ovr = (
                effort_overrides[idx]
                if effort_overrides is not None and idx < len(effort_overrides)
                else None
            )
            tok_ovr = (
                max_tokens_overrides[idx]
                if max_tokens_overrides is not None and idx < len(max_tokens_overrides)
                else None
            )
            eff_val, max_toks = self.resolve_effort_and_tokens(
                role,
                mdl,
                effort_override=eff_ovr,
                max_tokens_override=tok_ovr,
            )
            return self.estimate_call_cost(
                mdl,
                _slot_msgs(idx),
                effort=eff_val,
                max_tokens=max_toks,
            )

        slot_ests = [_slot_est(idx, mdl) for idx, mdl in enumerate(fitted)]
        if sum(slot_ests) <= budget:
            return fitted, slot_ests

        flash_pool = self._active_models(flash_only=True)
        if not flash_pool:
            return fitted, slot_ests

        tried_slots: set[int] = set()
        while sum(slot_ests) > budget:
            non_flash_indices = [
                idx
                for idx, mdl in enumerate(fitted)
                if idx not in tried_slots and mdl and not is_flash_model(mdl)
            ]
            if not non_flash_indices:
                break
            non_flash_fam_counts: dict[str, int] = {}
            for m in fitted:
                if m and not is_flash_model(m):
                    fam = model_family(m)
                    non_flash_fam_counts[fam] = non_flash_fam_counts.get(fam, 0) + 1
            best_idx = max(
                non_flash_indices,
                key=lambda i: (
                    1 if non_flash_fam_counts.get(model_family(fitted[i] or ""), 0) >= 2 else 0,
                    slot_ests[i],
                    i,
                ),
            )
            cur_mdl = fitted[best_idx]
            assert cur_mdl is not None
            cur_spec_name = get_model_spec(cur_mdl).name
            cur_base = cur_mdl.strip().lower().rsplit("/", 1)[-1]
            same_flash = _SAME_FAMILY_DOWNGRADE.get(cur_spec_name) or _SAME_FAMILY_DOWNGRADE.get(cur_base)
            replacement = _match_preferred_model(flash_pool, [same_flash]) if same_flash else None
            replacement_est = _slot_est(best_idx, replacement) if replacement else 0.0
            if replacement is None or replacement_est >= slot_ests[best_idx]:
                other_sum = sum(slot_ests) - slot_ests[best_idx]
                other_fams = {
                    model_family(m)
                    for i, m in enumerate(fitted)
                    if i != best_idx and m
                }
                cheaper_cands: list[tuple[str, float]] = []
                for cand in flash_pool:
                    c_est = _slot_est(best_idx, cand)
                    if c_est < slot_ests[best_idx] and c_est <= budget:
                        cheaper_cands.append((cand, c_est))
                fitting_cands = [item for item in cheaper_cands if other_sum + item[1] <= budget]
                if fitting_cands:
                    replacement, replacement_est = min(
                        fitting_cands,
                        key=lambda item: (0 if model_family(item[0]) not in other_fams else 1, item[1]),
                    )
                elif cheaper_cands:
                    replacement, replacement_est = min(
                        cheaper_cands,
                        key=lambda item: (item[1], 0 if model_family(item[0]) not in other_fams else 1),
                    )
                else:
                    replacement = None
            if replacement is None:
                tried_slots.add(best_idx)
                continue
            fitted[best_idx] = replacement
            slot_ests[best_idx] = replacement_est
        return fitted, slot_ests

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
        log_role: str | None = None,
        exclude_families: set[str] | None = None,
        strong_tier: bool | None = None,
    ) -> StructuredCallResult:
        role_cfg = self.config.resolve_llm_role(role)
        chosen_model = model or self.pick_model(role)
        if not chosen_model:
            return StructuredCallResult(ok=False, error="no_available_model")
        effective_log_role = (log_role or role).strip() or role

        total_cost = 0.0
        tried_models: set[str] = set()
        current_model = chosen_model
        current_effort_override = effort_override
        last_outcome: CallOutcome | None = None
        last_resp: LLMResponse | None = None

        max_attempts = 2 if allow_fallback else 1
        same_model_downgrades = 0
        cross_model_switches = 0

        for attempt in range(max_attempts):
            if self.client.budget.is_hard_fused():
                if last_outcome is None:
                    last_outcome = CallOutcome(response=None, timed_out=False, error="global_budget_exhausted")
                break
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
                role=effective_log_role,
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
            if not allow_fallback or attempt + 1 >= max_attempts:
                break
            err_low = (outcome.error or "").lower()
            if err_low in {"scenario_budget_exhausted", "global_budget_exhausted"} and not self.client.budget.is_hard_fused():
                rem_scen_b = (
                    max(0.0, scenario_budget_remaining_cny - total_cost)
                    if scenario_budget_remaining_cny is not None
                    else self.client.budget.remaining_cny
                )
                rem_avail = min(rem_scen_b, self.client.budget.remaining_cny)
                if not is_flash_model(current_model) and rem_avail > 0.005:
                    alt_flash = self.pick_fallback_model(
                        role,
                        current_model,
                        exclude=tried_models,
                        exclude_families=exclude_families,
                        strong_tier=False,
                    )
                    if alt_flash:
                        current_model = alt_flash
                        current_effort_override = "none" if get_model_spec(alt_flash).supports_none_off else "low"
                        cross_model_switches += 1
                        continue
            if self.client.budget.is_hard_fused() or err_low in {
                "global_budget_exhausted",
                "scenario_budget_exhausted",
                "insufficient_time",
            }:
                break
            if deadline is not None and (deadline - time.monotonic()) <= 15.0:
                break
            if (
                scenario_budget_remaining_cny is not None
                and max(0.0, scenario_budget_remaining_cny - total_cost) <= 0.02
            ):
                break
            spec = get_model_spec(current_model)
            is_empty_trunc = (resp is not None and not resp.content.strip()) or (
                "empty-content" in err_low or "empty reasoning" in err_low
            )
            if is_empty_trunc and same_model_downgrades == 0:
                if eff in {"medium", "high", "max"}:
                    current_effort_override = "low"
                    same_model_downgrades += 1
                    continue
                if eff != "none" and spec.supports_none_off:
                    current_effort_override = "none"
                    same_model_downgrades += 1
                    continue
            if cross_model_switches == 0:
                alt_model = self.pick_fallback_model(
                    role,
                    current_model,
                    exclude=tried_models,
                    exclude_families=exclude_families,
                    strong_tier=strong_tier,
                )
                if alt_model:
                    current_model = alt_model
                    current_effort_override = (
                        "none"
                        if (effort_override == "none" and get_model_spec(alt_model).supports_none_off)
                        else None
                    )
                    cross_model_switches += 1
                    continue
            if same_model_downgrades == 0 and (is_empty_trunc or outcome.timed_out):
                if eff in {"medium", "high", "max"}:
                    current_effort_override = "low"
                    same_model_downgrades += 1
                    continue
                if eff != "none" and spec.supports_none_off:
                    current_effort_override = "none"
                    same_model_downgrades += 1
                    continue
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
        rem_scen_b = (
            max(0.0, scenario_budget_remaining_cny - total_cost)
            if scenario_budget_remaining_cny is not None
            else self.client.budget.remaining_cny
        )
        rem_budget = min(rem_scen_b, self.client.budget.remaining_cny)
        if self.client.budget.is_hard_fused() or rem_time <= 18.0 or rem_budget <= 0.008:
            return StructuredCallResult(
                ok=False,
                data=val.normalized,
                response=last_resp,
                model=last_resp.model,
                effort=last_resp.reasoning_effort,
                error="; ".join(val.errors),
                cost_cny=total_cost,
            )

        sys_part = next(
            (str(m.get("content", "")) for m in messages if m.get("role") == "system"),
            "",
        )
        user_ctx = _build_repair_user_context(role, messages)
        constraint_hints: list[str] = []
        if valid_clusters:
            constraint_hints.append("Valid cluster IDs: " + ", ".join(sorted(valid_clusters)[:32]))
        if valid_aliases:
            sample_aliases = sorted(
                valid_aliases,
                key=lambda a: (int(a[1:]) if a[1:].isdigit() else 0, a),
            )
            if len(sample_aliases) <= 20:
                constraint_hints.append("Valid event aliases: " + ", ".join(sample_aliases))
            else:
                constraint_hints.append(
                    f"Valid event aliases ({len(sample_aliases)} total): {sample_aliases[0]}..{sample_aliases[-1]}"
                )
        repair_msgs: list[dict[str, str]] = []
        if sys_part:
            repair_msgs.append({"role": "system", "content": sys_part})
        if user_ctx:
            repair_msgs.append({"role": "user", "content": user_ctx})
        repair_msgs.append({"role": "assistant", "content": last_resp.content[:1200]})
        instr = format_repair_instruction(role, val.errors)
        if constraint_hints:
            instr += "\n" + "\n".join(constraint_hints)
        repair_msgs.append({"role": "user", "content": instr})
        flash_pool = self._active_models(flash_only=True)
        repair_model = (
            select_available_model(flash_pool, ["deepseek-v4.1-flash", "glm-5.3-flash", "hy4-flash"])
            or last_resp.model
        )
        repair_spec = get_model_spec(repair_model)
        repair_eff = "none" if repair_spec.supports_none_off else safe_reasoning_effort(repair_model, "low")
        repair_max_tokens = 1536 if repair_eff == "none" else 2048
        repair_outcome = self.client.chat_completion_outcome(
            model=repair_model,
            messages=repair_msgs,
            reasoning_effort=repair_eff,
            max_tokens=repair_max_tokens,
            temperature=0.0,
            scenario_budget_remaining_cny=rem_budget,
            max_wait_seconds=min(45.0, max(12.0, rem_time - 6.0)),
            deadline=deadline,
            scenario_name=scenario_name,
            role=f"{effective_log_role}_repair",
        )
        total_cost += repair_outcome.charged_cny
        repair_err = ""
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
            repair_err = "; ".join(val2.errors)
            logger.warning(
                "Repair validation failed for role=%s model=%s errors=%s",
                role,
                repair_outcome.response.model,
                repair_err,
            )
        elif repair_outcome.error:
            repair_err = repair_outcome.error
            logger.warning(
                "Repair call failed for role=%s model=%s error=%s",
                role,
                repair_model,
                repair_err,
            )
        else:
            repair_err = "repair_unparseable_json"
            logger.warning(
                "Repair produced non-JSON output for role=%s model=%s",
                role,
                repair_model,
            )

        err_msg = "; ".join(val.errors)
        if repair_err:
            err_msg = f"{err_msg} | repair: {repair_err}"
        return StructuredCallResult(
            ok=False,
            data=val.normalized,
            response=last_resp,
            model=last_resp.model,
            effort=last_resp.reasoning_effort,
            error=err_msg,
            cost_cny=total_cost,
        )


def _truncate_repair_text(text: str, *, limit: int = 16000, head: int = 5000, tail: int = 11000) -> str:
    if len(text) <= limit:
        return text
    return text[:head] + "\n...\n" + text[-tail:]


def _build_repair_user_context(role: str, messages: Sequence[dict[str, str]]) -> str:
    user_msgs = [
        str(m.get("content", ""))
        for m in messages
        if m.get("role") == "user" and str(m.get("content", "")).strip()
    ]
    if not user_msgs:
        raw_user = next(
            (str(m.get("content", "")) for m in reversed(messages) if m.get("role") != "system"),
            "",
        )
        return _truncate_repair_text(raw_user)
    if role.strip().lower() == "investigator" and len(user_msgs) >= 2:
        first_user = user_msgs[0]
        last_user = user_msgs[-1]
        latest_tool = next((u for u in reversed(user_msgs) if "<TOOL_OUTPUT>" in u), "")
        if latest_tool and latest_tool != last_user:
            parts = [
                _truncate_repair_text(first_user, limit=5000, head=3500, tail=1500),
                _truncate_repair_text(latest_tool, limit=8000, head=2500, tail=5500),
                _truncate_repair_text(last_user, limit=3000, head=1000, tail=2000),
            ]
        else:
            parts = [
                _truncate_repair_text(first_user, limit=5000, head=3500, tail=1500),
                _truncate_repair_text(last_user, limit=11000, head=3500, tail=7500),
            ]
        return "\n\n".join(p for p in parts if p)
    return _truncate_repair_text(user_msgs[-1])
