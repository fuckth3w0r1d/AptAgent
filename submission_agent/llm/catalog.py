from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class ModelSpec:
    name: str
    input_cny_per_million: float
    output_cny_per_million: float
    safe_efforts: tuple[str, ...]
    supports_none_off: bool
    default_effort: str = "low"


MODEL_CATALOG: dict[str, ModelSpec] = {
    "hy4-flash": ModelSpec(
        name="hy4-flash",
        input_cny_per_million=0.5,
        output_cny_per_million=2.0,
        safe_efforts=("low", "medium", "high", "max"),
        supports_none_off=False,
        default_effort="low",
    ),
    "glm-5.3-flash": ModelSpec(
        name="glm-5.3-flash",
        input_cny_per_million=0.8,
        output_cny_per_million=2.8,
        safe_efforts=("low", "medium", "high", "max"),
        supports_none_off=False,
        default_effort="low",
    ),
    "deepseek-v4.1-flash": ModelSpec(
        name="deepseek-v4.1-flash",
        input_cny_per_million=2.0,
        output_cny_per_million=8.0,
        safe_efforts=("none", "low", "medium", "high", "max"),
        supports_none_off=True,
        default_effort="low",
    ),
    "hy4": ModelSpec(
        name="hy4",
        input_cny_per_million=6.0,
        output_cny_per_million=18.0,
        safe_efforts=("none", "low", "medium", "high", "max"),
        supports_none_off=True,
        default_effort="low",
    ),
    "glm-5.3": ModelSpec(
        name="glm-5.3",
        input_cny_per_million=8.0,
        output_cny_per_million=28.0,
        safe_efforts=("low", "medium", "high", "max"),
        supports_none_off=False,
        default_effort="low",
    ),
}

_FALLBACK_SPEC = ModelSpec(
    name="unknown",
    input_cny_per_million=6.0,
    output_cny_per_million=18.0,
    safe_efforts=("low", "medium", "high", "max"),
    supports_none_off=False,
    default_effort="low",
)


_LOCAL_COMPAT_ALIASES: dict[str, str] = {
    "deepseek-flash": "deepseek-v4.1-flash",
    "deepseek-v4.1-flash-1017": "deepseek-v4.1-flash",
}


def get_model_spec(model_name: str) -> ModelSpec:
    low = model_name.strip().lower()
    spec = MODEL_CATALOG.get(low)
    if spec is not None:
        return spec
    base = low.rsplit("/", 1)[-1]
    spec = MODEL_CATALOG.get(base)
    if spec is not None:
        return spec
    aliased = _LOCAL_COMPAT_ALIASES.get(base)
    if aliased is not None:
        return MODEL_CATALOG[aliased]
    return _FALLBACK_SPEC


def safe_reasoning_effort(model_name: str, desired: str) -> str:
    spec = get_model_spec(model_name)
    val = (desired or "").strip().lower()
    if val in spec.safe_efforts:
        return val
    if val == "none":
        return "low"
    if val == "medium":
        return "low" if "low" in spec.safe_efforts else spec.default_effort
    return spec.default_effort


def estimate_cost_cny(model_name: str, prompt_tokens: int, completion_tokens: int) -> float:
    spec = get_model_spec(model_name)
    in_cost = (max(0, prompt_tokens) / 1_000_000.0) * spec.input_cny_per_million
    out_cost = (max(0, completion_tokens) / 1_000_000.0) * spec.output_cny_per_million
    return in_cost + out_cost


def estimate_request_cost_cny(
    model_name: str,
    messages: Sequence[Mapping[str, Any]],
    *,
    reasoning_effort: str = "low",
    max_tokens: int = 2400,
) -> tuple[int, int, float]:
    utf8_bytes = sum(len(str(message.get("content", "")).encode("utf-8")) for message in messages)
    approx_in_tokens = math.ceil(utf8_bytes / 3.0) + 64
    effort = safe_reasoning_effort(model_name, reasoning_effort)
    limit = max(0, max_tokens)
    expected_out_tokens = min(limit, {"none": 1000, "low": 2200, "medium": 3200}.get(effort, limit))
    return approx_in_tokens, expected_out_tokens, estimate_cost_cny(model_name, approx_in_tokens, expected_out_tokens)


def select_available_model(
    available_models: Sequence[str],
    preferred_order: Sequence[str],
) -> str | None:
    orig_by_low: dict[str, str] = {}
    orig_by_base: dict[str, str] = {}
    for m in available_models:
        s = m.strip()
        if not s:
            continue
        low = s.lower()
        base = low.rsplit("/", 1)[-1]
        if low not in orig_by_low:
            orig_by_low[low] = s
        if base not in orig_by_base:
            orig_by_base[base] = s
    if not orig_by_low:
        return None
    for pref in preferred_order:
        cand = pref.strip().lower()
        if cand in orig_by_low:
            return orig_by_low[cand]
        cand_base = cand.rsplit("/", 1)[-1]
        if cand_base in orig_by_base:
            return orig_by_base[cand_base]
        for alias_name, canonical in _LOCAL_COMPAT_ALIASES.items():
            if cand_base == canonical and alias_name in orig_by_base:
                return orig_by_base[alias_name]
    best_low = min(
        orig_by_low,
        key=lambda m: (
            get_model_spec(m).input_cny_per_million + get_model_spec(m).output_cny_per_million
        ),
    )
    return orig_by_low[best_low]
