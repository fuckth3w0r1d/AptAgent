#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scoring.score_predictions_v2 import score_submission


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _score(gold: dict[str, Any], pred: dict[str, Any]) -> dict[str, Any]:
    return score_submission(gold, pred, weights=(0.3, 0.2, 0.5), ta_evidence_limit=3)


def _norm_ta_list(raw: Any) -> list[str]:
    if isinstance(raw, list):
        return [str(x) for x in raw if isinstance(x, str) and x.strip()]
    if isinstance(raw, str) and raw.strip():
        return [raw]
    return []


def compute_scenario_oracles(
    scenario: str,
    gold: dict[str, Any],
    pred: dict[str, Any],
    *,
    zero_attack_placeholder: float = 65.0,
) -> dict[str, Any]:
    base_rep = _score(gold, pred)
    base_score = float(base_rep.get("score", 0.0))

    gold_ids = list(gold.get("physical_id_set", []))
    gold_id_set = set(gold_ids)
    gold_ta: dict[str, list[str]] = {
        str(k): _norm_ta_list(v) for k, v in dict(gold.get("ta_physical_ids", {})).items()
    }
    gold_steps: dict[str, list[str]] = {
        str(k): [str(x) for x in v] for k, v in dict(gold.get("storyline_attack_steps", {})).items()
    }

    pred_ids = [str(x) for x in pred.get("physical_id_set", []) if isinstance(x, str) and x.strip()]
    pred_id_set = set(pred_ids)
    pred_ta: dict[str, list[str]] = {
        str(k): _norm_ta_list(v) for k, v in dict(pred.get("ta_physical_ids", {})).items()
    }

    is_benign_gold = not gold_id_set and not gold_ta and not gold_steps
    if is_benign_gold:
        o1_score = 100.0 if base_score < 100.0 else base_score
    elif base_score == 0.0:
        o1_score = zero_attack_placeholder
    else:
        o1_score = base_score

    tp_only_ids = [pid for pid in pred_ids if pid in gold_id_set]
    o2_pred = {"ta_physical_ids": pred_ta, "physical_id_set": tp_only_ids}
    o2_score = float(_score(gold, o2_pred).get("score", 0.0))

    step_aug_ids = list(pred_ids)
    step_aug_set = set(step_aug_ids)
    missed_steps = 0
    for s_ids in gold_steps.values():
        if not any(pid in step_aug_set for pid in s_ids):
            missed_steps += 1
            if s_ids:
                step_aug_ids.append(s_ids[0])
                step_aug_set.add(s_ids[0])
    o3_pred = {"ta_physical_ids": pred_ta, "physical_id_set": step_aug_ids}
    o3_score = float(_score(gold, o3_pred).get("score", 0.0))

    o4_ta: dict[str, list[str]] = {}
    o4b_ta: dict[str, list[str]] = {}
    ta_in_hand_missed = 0
    ta_outside_pid_missed = 0
    for ta, cands in pred_ta.items():
        g_set = set(gold_ta.get(ta, ()))
        top3 = cands[:3]
        if g_set and not g_set.intersection(top3):
            in_hand = [pid for pid in gold_ta.get(ta, ()) if pid in pred_id_set]
            if in_hand:
                ta_in_hand_missed += 1
                o4_ta[ta] = [in_hand[0]] + [x for x in cands if x != in_hand[0]][:2]
                o4b_ta[ta] = list(o4_ta[ta])
            else:
                ta_outside_pid_missed += 1
                o4_ta[ta] = list(cands)
                o4b_ta[ta] = [gold_ta[ta][0]] + [x for x in cands if x != gold_ta[ta][0]][:2]
        else:
            o4_ta[ta] = list(cands)
            o4b_ta[ta] = list(cands)

    o4_score = float(_score(gold, {"ta_physical_ids": o4_ta, "physical_id_set": pred_ids}).get("score", 0.0))
    o4b_score = float(_score(gold, {"ta_physical_ids": o4b_ta, "physical_id_set": pred_ids}).get("score", 0.0))

    ideal_ta = {ta: ids[:3] for ta, ids in gold_ta.items() if ids}
    o5_score = float(_score(gold, {"ta_physical_ids": ideal_ta, "physical_id_set": pred_ids}).get("score", 0.0))

    p_block = base_rep.get("physical_id_set", {})
    ta_block = base_rep.get("ta_stage", {})
    st_block = base_rep.get("storyline_attack_steps", {})
    return {
        "scenario": scenario,
        "is_benign_gold": is_benign_gold,
        "base": round(base_score, 4),
        "oracle_1_binary": round(o1_score, 4),
        "oracle_2_drop_fp": round(o2_score, 4),
        "oracle_3_step_witness": round(o3_score, 4),
        "oracle_4_ta_rerank": round(o4_score, 4),
        "oracle_4b_ta_context": round(o4b_score, 4),
        "oracle_5_ta_ideal": round(o5_score, 4),
        "tp": int(p_block.get("true_positives", 0)),
        "fp": int(p_block.get("false_positives", 0)),
        "fn": int(p_block.get("false_negatives", 0)),
        "p_id": round(float(p_block.get("precision", 0.0)), 4),
        "step_hit": int(st_block.get("hit_steps", 0)),
        "step_total": int(st_block.get("total_steps", 0)),
        "missed_steps": missed_steps,
        "ta_hit": int(ta_block.get("correct_stages", 0)),
        "ta_sub": int(ta_block.get("submitted_stages", 0)),
        "ta_gold": int(ta_block.get("gold_stages", 0)),
        "ta_in_hand_missed": ta_in_hand_missed,
        "ta_outside_pid_missed": ta_outside_pid_missed,
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Oracle upper-bound counterfactual ablation on frozen predictions.")
    parser.add_argument("--data-dir", type=Path, required=True)
    parser.add_argument("--pred-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--scenario", action="append", default=None)
    parser.add_argument("--zero-placeholder", type=float, default=65.0)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    filt = set(args.scenario) if args.scenario else None
    rows: list[dict[str, Any]] = []
    for gold_path in sorted(args.data_dir.glob("*/Label.json")):
        scen = gold_path.parent.name
        if filt is not None and scen not in filt:
            continue
        pred_path = args.pred_dir / scen / "predict.json"
        if not pred_path.is_file():
            pred = {"ta_physical_ids": {}, "physical_id_set": []}
        else:
            pred = _load_json(pred_path)
        gold = _load_json(gold_path)
        rows.append(
            compute_scenario_oracles(
                scen,
                gold,
                pred,
                zero_attack_placeholder=args.zero_placeholder,
            )
        )

    if not rows:
        print("[ERROR] 未找到带 Label.json 的可诊断场景。", file=sys.stderr)
        return 1

    n = len(rows)
    keys = (
        "base",
        "oracle_1_binary",
        "oracle_2_drop_fp",
        "oracle_3_step_witness",
        "oracle_4_ta_rerank",
        "oracle_4b_ta_context",
        "oracle_5_ta_ideal",
    )
    means = {k: round(sum(r[k] for r in rows) / n, 4) for k in keys}
    deltas = {k: round(means[k] - means["base"], 4) for k in keys if k != "base"}

    header = (
        f"{'Scenario':<34} | {'Base':>6} | {'O1-Bin':>6} | {'O2-NoFP':>7} | "
        f"{'O3-Step':>7} | {'O4-TARk':>7} | {'O4b-Ctx':>7} | {'O5-TAId':>7} | {'TP/FP/FN':>11} | {'Step':>5}"
    )
    print("")
    print(f"=== Oracle Counterfactual Ablation ({args.data_dir} vs {args.pred_dir}) ===")
    print(header)
    print("-" * len(header))
    for r in rows:
        id_stat = f"{r['tp']}/{r['fp']}/{r['fn']}"
        st_stat = f"{r['step_hit']}/{r['step_total']}"
        print(
            f"{r['scenario']:<34} | {r['base']:6.2f} | {r['oracle_1_binary']:6.2f} | "
            f"{r['oracle_2_drop_fp']:7.2f} | {r['oracle_3_step_witness']:7.2f} | "
            f"{r['oracle_4_ta_rerank']:7.2f} | {r['oracle_4b_ta_context']:7.2f} | "
            f"{r['oracle_5_ta_ideal']:7.2f} | {id_stat:>11} | {st_stat:>5}"
        )
    print("-" * len(header))
    print(
        f"{'MEAN (' + str(n) + ' scenarios)':<34} | {means['base']:6.2f} | {means['oracle_1_binary']:6.2f} | "
        f"{means['oracle_2_drop_fp']:7.2f} | {means['oracle_3_step_witness']:7.2f} | "
        f"{means['oracle_4_ta_rerank']:7.2f} | {means['oracle_4b_ta_context']:7.2f} | "
        f"{means['oracle_5_ta_ideal']:7.2f}"
    )
    print(
        f"{'DELTA vs BASE':<34} | {'+0.00':>6} | {deltas['oracle_1_binary']:+6.2f} | "
        f"{deltas['oracle_2_drop_fp']:+7.2f} | {deltas['oracle_3_step_witness']:+7.2f} | "
        f"{deltas['oracle_4_ta_rerank']:+7.2f} | {deltas['oracle_4b_ta_context']:+7.2f} | "
        f"{deltas['oracle_5_ta_ideal']:+7.2f}"
    )
    print("")

    report = {
        "data_dir": str(args.data_dir),
        "pred_dir": str(args.pred_dir),
        "num_scenarios": n,
        "means": means,
        "deltas": deltas,
        "scenarios": rows,
    }
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"Report written to: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
