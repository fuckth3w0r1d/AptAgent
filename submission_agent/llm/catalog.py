from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

FAST_MODELS = ("deepseek-v4.1-flash", "glm-5.3-flash", "hy4-flash")
FLAGSHIP_MODELS = frozenset({"glm-5.3", "hy4"})
FLAGSHIP_SECONDS_PER_SCENARIO = 105.0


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
        safe_efforts=("none", "low", "high", "max"),
        supports_none_off=True,
        default_effort="low",
    ),
    "deepseek-v4.1-flash-1017": ModelSpec(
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

_COMPATIBLE_BASENAMES: dict[str, tuple[str, ...]] = {
    "deepseek-v4.1-flash": ("deepseek-v4.1-flash-1017", "deepseek-flash"),
    "deepseek-v4.1-flash-1017": ("deepseek-v4.1-flash", "deepseek-flash"),
    "deepseek-flash": ("deepseek-v4.1-flash", "deepseek-v4.1-flash-1017"),
}


def get_model_spec(model_name: str) -> ModelSpec:
    low = model_name.strip().lower()
    spec = MODEL_CATALOG.get(low)
    if spec is not None:
        return spec
    base = low.rsplit("/", 1)[-1]
    return MODEL_CATALOG.get(base, _FALLBACK_SPEC)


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


def review_model_order(preferred: Sequence[str], first_model: str) -> list[str]:
    """Put a different flagship first, then the original model, then other fallbacks."""
    first = get_model_spec(first_model).name

    def priority(model: str) -> int:
        name = get_model_spec(model).name
        if name in FLAGSHIP_MODELS and name != first:
            return 0
        return 1 if select_available_model([model], [first_model], allow_fallback=False) else 2

    return sorted(preferred, key=priority)


def minimum_call_seconds(model_name: str, reasoning_effort: str, *, escalated: bool = False) -> float:
    """Time needed to start this model and effort on the chosen adjudication route."""
    effort = safe_reasoning_effort(model_name, reasoning_effort)
    if effort in {"high", "max"}:
        return 105.0
    if escalated or get_model_spec(model_name).name in FLAGSHIP_MODELS:
        return 85.0
    return 15.0


def estimate_cost_cny(model_name: str, prompt_tokens: int, completion_tokens: int) -> float:
    spec = get_model_spec(model_name)
    in_cost = (max(0, prompt_tokens) / 1_000_000.0) * spec.input_cny_per_million
    out_cost = (max(0, completion_tokens) / 1_000_000.0) * spec.output_cny_per_million
    return in_cost + out_cost


def select_available_model(
    available_models: Sequence[str],
    preferred_order: Sequence[str],
    *,
    allow_fallback: bool = True,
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
        provider, _, cand_base = cand.rpartition("/")
        aliases = _COMPATIBLE_BASENAMES.get(cand_base, ())
        for alias in aliases:
            if provider and f"{provider}/{alias}" in orig_by_low:
                return orig_by_low[f"{provider}/{alias}"]
        if cand_base in orig_by_base:
            return orig_by_base[cand_base]
        for alias in aliases:
            if alias in orig_by_base:
                return orig_by_base[alias]
    if not allow_fallback:
        return None
    best_low = min(
        orig_by_low,
        key=lambda m: (
            get_model_spec(m).input_cny_per_million + get_model_spec(m).output_cny_per_million
        ),
    )
    return orig_by_low[best_low]
