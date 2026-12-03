from __future__ import annotations

from submission_agent.app.contract import (
    discover_scenarios,
    mark_done,
    write_prediction_atomic,
)
from submission_agent.app.runner import main, run_scenarios
from submission_agent.config import RuntimeEnv

_INITIAL_ENV = RuntimeEnv.from_environ()
OPENAI_BASE_URL = _INITIAL_ENV.openai_base_url
OPENAI_API_KEY = _INITIAL_ENV.openai_api_key
OPENAI_MODEL = _INITIAL_ENV.openai_models
ANSWER_PATH = _INITIAL_ENV.answer_path
DATA_PATH = _INITIAL_ENV.data_path

__all__ = [
    "ANSWER_PATH",
    "DATA_PATH",
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
    "OPENAI_MODEL",
    "discover_scenarios",
    "main",
    "mark_done",
    "run_scenarios",
    "write_prediction_atomic",
]

if __name__ == "__main__":
    raise SystemExit(main())
