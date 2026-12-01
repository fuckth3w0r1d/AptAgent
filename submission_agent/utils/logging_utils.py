"""Structured stderr logging helpers.

All logs go to ``sys.stderr`` so stdout remains clean and ``ANSWER_PATH`` stays
free of non-submission files. Never log ``OPENAI_API_KEY`` or raw auth headers.
"""

from __future__ import annotations

import logging
import os
import sys


def get_logger(name: str = "aptagent") -> logging.Logger:
    logger = logging.getLogger(name)
    if not logger.handlers:
        level_name = os.environ.get("AGENT_LOG_LEVEL", "INFO").upper()
        level = getattr(logging, level_name, logging.INFO)
        logger.setLevel(level)
        handler = logging.StreamHandler(sys.stderr)
        formatter = logging.Formatter(
            fmt="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
            datefmt="%H:%M:%S",
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
        logger.propagate = False
    return logger
