#!/usr/bin/env python3
"""Forensic error-analysis inspector for a single evaluated scenario."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from submission_agent.parsers import load_events_by_ids


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Inspect FP/FN records, missed steps, and TA mismatches.")
    parser.add_argument("--data-dir", type=Path, default=Path("train"))
    parser.add_argument("--output-dir", type=Path, default=Path(".local-output/local"))
    parser.add_argument("--scenario", required=True)
    parser.add_argument("--max-samples", type=int, default=15)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    scenario_dir = args.data_dir / args.scenario
    gold_path = scenario_dir / "Label.json"
    index_path = scenario_dir / "Label_Index.json"
    data_dir = scenario_dir / "data"
    pred_path = args.output_dir / args.scenario / "predict.json"

    for req in (gold_path, index_path, pred_path):
        if not req.is_file():
            print(f"[ERROR] 缺少文件: {req}", file=sys.stderr)
            return 2

    gold = json.loads(gold_path.read_text(encoding="utf-8"))
    pred = json.loads(pred_path.read_text(encoding="utf-8"))

    gold_ids = set(gold["physical_id_set"])
    pred_ids = set(pred["physical_id_set"])
    tp_ids = gold_ids & pred_ids
    fp_ids = pred_ids - gold_ids
    fn_ids = gold_ids - pred_ids

    fp_sample = sorted(fp_ids)[: args.max_samples]
    fn_sample = sorted(fn_ids)[: args.max_samples]

    # Hydrate events for FP + FN + gold steps for readable diagnostics
    inspect_ids = set(fp_sample) | set(fn_sample)
    for step_ids in gold["storyline_attack_steps"].values():
        inspect_ids.update(step_ids[:2])
    events = load_events_by_ids(index_path, data_dir, inspect_ids)

    print(f"================ Error Analysis: {args.scenario} ================")
    print(f"Physical IDs: TP={len(tp_ids)}, FP={len(fp_ids)}, FN={len(fn_ids)} (Gold={len(gold_ids)}, Pred={len(pred_ids)})")
    print("")

    print("--- 1. ATT&CK Tactic Breakdown (Top-3 Evaluation) ---")
    gold_ta = gold["ta_physical_ids"]
    pred_ta = pred["ta_physical_ids"]
    all_tas = sorted(set(gold_ta) | set(pred_ta))
    for ta in all_tas:
        g_set = set(gold_ta.get(ta, []))
        raw_p = pred_ta.get(ta, [])
        p_top3 = (raw_p if isinstance(raw_p, list) else [raw_p])[:3]
        if ta in gold_ta and ta in pred_ta:
            hit = bool(g_set.intersection(p_top3))
            status = "HIT" if hit else "MISS_TOP3(FP+FN)"
        elif ta in gold_ta:
            status = "MISSED(FN)"
        else:
            status = "WRONG_TA(FP)"
        print(f"  {ta}: {status:<18} | pred_top3={p_top3} | gold_count={len(g_set)}")
    print("")

    print("--- 2. Attack Step Coverage ---")
    for step, step_ids in gold["storyline_attack_steps"].items():
        hit_ids = [pid for pid in step_ids if pid in tp_ids]
        status = f"HIT ({len(hit_ids)}/{len(step_ids)})" if hit_ids else f"MISSED (0/{len(step_ids)})"
        print(f"  {step}: {status}")
        if not hit_ids:
            for pid in step_ids[:2]:
                evt = events.get(pid)
                print(f"      sample -> {evt.to_prompt_line(220) if evt else pid}")
    print("")

    print(f"--- 3. Sample False Positives (showing up to {args.max_samples} of {len(fp_ids)}) ---")
    for pid in fp_sample:
        evt = events.get(pid)
        print(f"  [FP] {evt.to_prompt_line(220) if evt else pid}")
    print("")

    print(f"--- 4. Sample False Negatives (showing up to {args.max_samples} of {len(fn_ids)}) ---")
    for pid in fn_sample:
        evt = events.get(pid)
        print(f"  [FN] {evt.to_prompt_line(220) if evt else pid}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
