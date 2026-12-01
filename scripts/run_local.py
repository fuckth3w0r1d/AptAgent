#!/usr/bin/env python3
"""Run AptAgent directly in local Python (no Docker required)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from submission_agent.config import PipelineConfig, RuntimeEnv
from submission_agent.runner import run_scenarios


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run AptAgent locally without Docker.")
    parser.add_argument("--data-dir", type=Path, default=Path("train"), help="Root directory containing scenarios")
    parser.add_argument("--output-dir", type=Path, default=Path(".local-output/local"), help="Output directory")
    parser.add_argument("--profile", default="default", help="Config profile name under configs/profiles/")
    parser.add_argument("--config", type=Path, default=None, help="Optional explicit JSON config path")
    parser.add_argument("--patch", type=Path, action="append", default=None, help="Repeatable layered JSON patch config")
    parser.add_argument("--cache-dir", type=Path, default=None, help="Optional SQLite cache directory for fast replay")
    parser.add_argument("--trace-dir", type=Path, default=None, help="Optional directory to save trace.jsonl files")
    parser.add_argument("--scenario", action="append", default=None, help="Filter to specific scenario(s)")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    cfg = PipelineConfig.load(profile=args.profile, config_path=args.config, patch_paths=args.patch)
    env = RuntimeEnv.from_environ()
    scenario_filter = set(args.scenario) if args.scenario else None
    code, _ = run_scenarios(
        data_root=args.data_dir,
        answer_root=args.output_dir,
        config=cfg,
        runtime_env=env,
        scenario_filter=scenario_filter,
        cache_dir=args.cache_dir,
        trace_dir=args.trace_dir,
    )
    return code


if __name__ == "__main__":
    raise SystemExit(main())
