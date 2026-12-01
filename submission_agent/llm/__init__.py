"""LLM model catalog, budget guard, OpenAI-compatible client, and prompts."""

from submission_agent.llm.budget import BudgetTracker
from submission_agent.llm.catalog import (
    MODEL_CATALOG,
    ModelSpec,
    estimate_cost_cny,
    get_model_spec,
    safe_reasoning_effort,
    select_available_model,
)
from submission_agent.llm.client import LLMResponse, OpenAICompatClient, extract_json_object
from submission_agent.llm.prompts import (
    PROMPT_VERSION,
    SYSTEM_CHAIN_VERIFIER_PROMPT,
    SYSTEM_INVESTIGATOR_PROMPT,
    SYSTEM_TA_MAPPER_PROMPT,
    SYSTEM_VERIFIER_PROMPT,
    build_chain_verification_messages,
    build_investigator_initial_messages,
    build_strong_verifier_messages,
    build_ta_mapper_messages,
)

__all__ = [
    "BudgetTracker",
    "LLMResponse",
    "MODEL_CATALOG",
    "ModelSpec",
    "OpenAICompatClient",
    "PROMPT_VERSION",
    "SYSTEM_CHAIN_VERIFIER_PROMPT",
    "SYSTEM_INVESTIGATOR_PROMPT",
    "SYSTEM_TA_MAPPER_PROMPT",
    "SYSTEM_VERIFIER_PROMPT",
    "build_chain_verification_messages",
    "build_investigator_initial_messages",
    "build_strong_verifier_messages",
    "build_ta_mapper_messages",
    "estimate_cost_cny",
    "extract_json_object",
    "get_model_spec",
    "safe_reasoning_effort",
    "select_available_model",
]
