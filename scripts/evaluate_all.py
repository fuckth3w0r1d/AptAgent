#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scoring.score_predictions_v2 import evaluate_files
from submission_agent.config import PipelineConfig, RuntimeEnv
from submission_agent.runner import discover_scenarios, run_scenarios


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run and evaluate AptAgent on local scenarios.")
    parser.add_argument("--data-dir", type=Path, default=Path("train"), help="Directory containing scenarios")
    parser.add_argument("--output-dir", type=Path, default=Path(".local-output/local"), help="Output directory")
    parser.add_argument("--profile", default="default", help="Config profile (default / rule_only / leave_one_out)")
    parser.add_argument("--config", type=Path, default=None, help="Optional explicit JSON config path")
    parser.add_argument("--patch", type=Path, action="append", default=None, help="Repeatable layered JSON patch config")
    parser.add_argument("--scenario", action="append", default=None, help="Optional scenario name(s) to evaluate")
    parser.add_argument("--skip-run", action="store_true", help="Only score existing predictions in --output-dir")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    data_dir: Path = args.data_dir
    output_dir: Path = args.output_dir
    scenario_filter = set(args.scenario) if args.scenario else None

    if not data_dir.is_dir():
        print(f"[ERROR] 数据目录不存在: {data_dir}", file=sys.stderr)
        return 2

    cfg = PipelineConfig.load(profile=args.profile, config_path=args.config, patch_paths=args.patch)
    run_meta: dict[str, dict[str, Any]] = {}
    t_start = time.monotonic()

    if not args.skip_run:
        env = RuntimeEnv.from_environ()
        _, run_meta = run_scenarios(
            data_root=data_dir,
            answer_root=output_dir,
            config=cfg,
            runtime_env=env,
            scenario_filter=scenario_filter,
        )

    scenarios = discover_scenarios(data_dir)
    if scenario_filter is not None:
        scenarios = [s for s in scenarios if s[0] in scenario_filter]

    rows: list[dict[str, Any]] = []
    for name, _, _ in scenarios:
        gold_path = data_dir / name / "Label.json"
        pred_path = output_dir / name / "predict.json"
        if not gold_path.is_file():
            print(f"[WARN] 跳过无 Label.json 的场景: {name}", file=sys.stderr)
            continue
        report = evaluate_files(gold_path, pred_path, ta_evidence_limit=3)
        eval_out = output_dir / name / "evaluation.json"
        eval_out.parent.mkdir(parents=True, exist_ok=True)
        eval_out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

        meta = run_meta.get(name, {})
        rows.append(
            {
                "scenario": name,
                "status": report.get("status"),
                "score": float(report.get("score", 0.0)),
                "ta_f1": float(report.get("ta_stage", {}).get("f1", 0.0)),
                "ta_hit": report.get("ta_stage", {}).get("correct_stages", 0),
                "ta_sub": report.get("ta_stage", {}).get("submitted_stages", 0),
                "ta_gold": report.get("ta_stage", {}).get("gold_stages", 0),
                "id_f1": float(report.get("physical_id_set", {}).get("f1", 0.0)),
                "id_p": float(report.get("physical_id_set", {}).get("precision", 0.0)),
                "id_r": float(report.get("physical_id_set", {}).get("recall", 0.0)),
                "id_tp": report.get("physical_id_set", {}).get("true_positives", 0),
                "id_fp": report.get("physical_id_set", {}).get("false_positives", 0),
                "id_fn": report.get("physical_id_set", {}).get("false_negatives", 0),
                "submitted_ids": report.get("physical_id_set", {}).get("submitted_ids", 0),
                "step_score": float(report.get("storyline_attack_steps", {}).get("score", 0.0)),
                "step_hit": report.get("storyline_attack_steps", {}).get("hit_steps", 0),
                "step_total": report.get("storyline_attack_steps", {}).get("total_steps", 0),
                "elapsed_s": float(meta.get("elapsed_seconds", 0.0)),
                "spent_cny": float(meta.get("scenario_spent_cny", 0.0)),
                "llm_calls": int(meta.get("llm_calls", 0)),
            }
        )

    if not rows:
        print("[ERROR] 未找到可评分场景。", file=sys.stderr)
        return 1

    mean_score = sum(r["score"] for r in rows) / len(rows)
    total_cost = sum(r["spent_cny"] for r in rows)
    total_calls = sum(r["llm_calls"] for r in rows)
    total_elapsed = round(time.monotonic() - t_start, 2)

    print("")
    print(f"=== AptAgent Local Benchmark (profile={cfg.profile_name}, analyzer={cfg.analyzer}) ===")
    header = (
        f"{'Scenario':<36} | {'Score':>6} | {'F1_TA (h/s/g)':>15} | "
        f"{'F1_ID (TP/FP/FN)':>18} | {'Step (h/t, P)':>15} | {'Cost':>7} | {'Time':>6}"
    )
    print(header)
    print("-" * len(header))
    for r in rows:
        ta_str = f"{r['ta_f1']:.3f} ({r['ta_hit']}/{r['ta_sub']}/{r['ta_gold']})"
        id_str = f"{r['id_f1']:.3f} ({r['id_tp']}/{r['id_fp']}/{r['id_fn']})"
        st_str = f"{r['step_score']:.3f} ({r['step_hit']}/{r['step_total']}, {r['id_p']:.2f})"
        print(
            f"{r['scenario']:<36} | {r['score']:6.2f} | {ta_str:>15} | "
            f"{id_str:>18} | {st_str:>15} | {r['spent_cny']:6.4f} | {r['elapsed_s']:5.1f}s"
        )
    print("-" * len(header))
    print(
        f"{'MEAN (' + str(len(rows)) + ' scenarios)':<36} | {mean_score:6.2f} | "
        f"calls={total_calls} cost={total_cost:.4f} CNY wall={total_elapsed}s"
    )
    print("")

    summary = {
        "profile": cfg.profile_name,
        "analyzer": cfg.analyzer,
        "mean_score": round(mean_score, 4),
        "total_cost_cny": round(total_cost, 6),
        "total_llm_calls": total_calls,
        "total_elapsed_seconds": total_elapsed,
        "scenarios": rows,
    }
    summary_path = output_dir / "benchmark_summary.json"
    summary_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Summary written to: {summary_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
