"""Official competition model catalog, pricing table, and reasoning_effort guards.

Model names, prices (CNY per 1M tokens), and valid ``reasoning_effort`` sets
are derived directly from ``competition-rule.md`` (section 2.4) and the starter
kit README (section 10). Where the two documents differ, the safer intersection
is used so API calls never trigger HTTP 400 errors.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ModelSpec:
    name: str
    input_cny_per_million: float
    output_cny_per_million: float
    # Safe reasoning_effort values guaranteed not to return 400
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
        safe_efforts=("none", "low", "high", "max"),
        supports_none_off=True,
        default_effort="low",
    ),
    "deepseek-flash": ModelSpec(
        name="deepseek-flash",
        input_cny_per_million=2.0,
        output_cny_per_million=8.0,
        safe_efforts=("none", "low", "high", "max"),
        supports_none_off=True,
        default_effort="low",
    ),
    "deepseek-v4-flash": ModelSpec(
        name="deepseek-v4-flash",
        input_cny_per_million=2.0,
        output_cny_per_million=8.0,
        safe_efforts=("none", "low", "high", "max"),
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
    "deepseek-v4-pro": ModelSpec(
        name="deepseek-v4-pro",
        input_cny_per_million=9.0,
        output_cny_per_million=27.0,
        safe_efforts=("low", "medium", "high", "max"),
        supports_none_off=False,
        default_effort="low",
    ),
}

# Conservative fallback pricing if a new/local test model is injected via OPENAI_MODEL
_FALLBACK_SPEC = ModelSpec(
    name="unknown",
    input_cny_per_million=6.0,
    output_cny_per_million=18.0,
    safe_efforts=("low", "medium", "high", "max"),
    supports_none_off=False,
    default_effort="low",
)


def get_model_spec(model_name: str) -> ModelSpec:
    low = model_name.strip().lower()
    spec = MODEL_CATALOG.get(low)
    if spec is not None:
        return spec
    base = low.rsplit("/", 1)[-1]
    return MODEL_CATALOG.get(base, _FALLBACK_SPEC)


def safe_reasoning_effort(model_name: str, desired: str) -> str:
    """Return a guaranteed-valid ``reasoning_effort`` value for ``model_name``."""
    spec = get_model_spec(model_name)
    val = (desired or "").strip().lower()
    if val in spec.safe_efforts:
        return val
    # Graceful downgrade/mapping when desired value is unsupported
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


def select_available_model(
    available_models: Sequence[str],
    preferred_order: Sequence[str],
) -> str | None:
    """Select the highest-priority model present in ``OPENAI_MODEL``."""
    normalized_avail = [m.strip().lower() for m in available_models if m.strip()]
    if not normalized_avail:
        return None
    avail_set = set(normalized_avail)
    for pref in preferred_order:
        cand = pref.strip().lower()
        if cand in avail_set:
            return cand
    # Fall back to cheapest known available model, otherwise first available
    return min(
        normalized_avail,
        key=lambda m: (
            get_model_spec(m).input_cny_per_million + get_model_spec(m).output_cny_per_million
        ),
    )
