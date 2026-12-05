from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from submission_agent.llm.catalog import estimate_cost_cny, get_model_spec

_LLM_OK_RE = re.compile(
    r"LLM ok:(?: role=(\S+))? model=(\S+) effort=(\S+) pt=(\d+) ct=(\d+) r_chars=(\d+) c_chars=(\d+) dt=([\d.]+)s cost=([\d.]+)"
)
_LLM_TIMEOUT_RE = re.compile(
    r"LLM call timed out \((?:role=([^,\s]+),\s*)?model=([^,\s]+),(?:\s*charged=([\d.]+),)?\s*err="
)


def _strip_repair_suffix(role: str) -> str:
    r = (role or "unknown").strip().lower()
    if r.endswith("_repair"):
        return r[: -len("_repair")]
    return r


def _map_five_model_target(role: str, local_model: str, slot_idx: int) -> str:
    r = _strip_repair_suffix(role)
    low_m = local_model.strip().lower()
    if r == "triage":
        return ("deepseek-v4.1-flash", "deepseek-v4.1-flash", "hy4-flash", "glm-5.3-flash")[slot_idx % 4]
    if r in {"blindspot_audit", "investigator"}:
        return "deepseek-v4.1-flash"
    if r in {"adjudicator_tiebreak", "ta_tiebreak", "adjudicator_rescue", "ta_rescue"}:
        if "hy4-flash" in low_m:
            return "hy4-flash"
        if "glm-5.3-flash" in low_m:
            return "glm-5.3-flash"
        return "hy4"
    if r in {"adjudicator", "ta_specialist"}:
        if "glm-5.3-flash" in low_m:
            return "glm-5.3-flash"
        if "hy4-flash" in low_m:
            return "hy4-flash"
        return ("deepseek-v4.1-flash", "glm-5.3", "hy4")[slot_idx % 3]
    if "glm-5.3-flash" in low_m:
        return "glm-5.3-flash"
    if "glm-5.3" in low_m:
        return "glm-5.3"
    if "hy4-flash" in low_m:
        return "hy4-flash"
    if "hy4" in low_m:
        return "hy4"
    return "deepseek-v4.1-flash"


def _scale_timeout_cost(local_cost: float, local_model: str, target_model: str) -> float:
    src_spec = get_model_spec(local_model)
    dst_spec = get_model_spec(target_model)
    src_rate = src_spec.input_cny_per_million * 5.0 + src_spec.output_cny_per_million
    dst_rate = dst_spec.input_cny_per_million * 5.0 + dst_spec.output_cny_per_million
    if src_rate <= 0.0:
        return local_cost
    return local_cost * (dst_rate / src_rate)


def simulate_log_to_five_model_platform(log_paths: list[Path], *, num_scenarios: int) -> dict[str, object]:
    raw_calls = 0
    raw_in = 0
    raw_out = 0
    sim_out = 0
    raw_cost = 0.0
    sim_cost = 0.0
    timeout_calls = 0
    timeout_cost = 0.0
    role_counts: dict[str, int] = defaultdict(int)
    timeout_role_counts: dict[str, int] = defaultdict(int)
    role_sim_cost: dict[str, float] = defaultdict(float)
    role_in_tokens: dict[str, int] = defaultdict(int)
    model_sim_calls: dict[str, int] = defaultdict(int)

    for lp in log_paths:
        text = lp.read_text(encoding="utf-8", errors="ignore")
        for line in text.splitlines():
            m = _LLM_OK_RE.search(line)
            if m:
                role_s, model, effort_s, pt_s, ct_s, _, _, _, cost_s = m.groups()
                role = (role_s or "unknown").strip().lower()
                effort = (effort_s or "").strip().lower()
                pt = int(pt_s)
                ct = int(ct_s)
                cost = float(cost_s)
                slot_idx = role_counts[role]
                role_counts[role] += 1
                raw_calls += 1
                raw_in += pt
                raw_out += ct
                raw_cost += cost
                target_model = _map_five_model_target(role, model, slot_idx)
                base_role = _strip_repair_suffix(role)
                sim_ct = (
                    max(ct, 1200)
                    if (
                        base_role == "triage"
                        and target_model in {"hy4-flash", "glm-5.3-flash"}
                        and effort == "none"
                    )
                    else ct
                )
                sim_out += sim_ct
                mapped_cost = estimate_cost_cny(target_model, pt, sim_ct)
                sim_cost += mapped_cost
                role_sim_cost[role] += mapped_cost
                role_in_tokens[role] += pt
                model_sim_calls[target_model] += 1
                continue
            mt = _LLM_TIMEOUT_RE.search(line)
            if mt:
                t_role_s, t_model, t_charged_s = mt.groups()
                t_role = (t_role_s or "timeout").strip().lower()
                t_cost = float(t_charged_s) if t_charged_s else 0.03
                t_slot_idx = timeout_role_counts[t_role]
                timeout_role_counts[t_role] += 1
                target_model = _map_five_model_target(t_role, t_model, t_slot_idx)
                mapped_t_cost = _scale_timeout_cost(t_cost, t_model, target_model)
                timeout_calls += 1
                timeout_cost += mapped_t_cost
                raw_cost += t_cost
                sim_cost += mapped_t_cost
                role_sim_cost[f"{t_role}_timeout"] += mapped_t_cost
                model_sim_calls[f"{target_model}:timeout"] += 1

    scale_21 = (21.0 / max(1, num_scenarios)) if num_scenarios > 0 else 1.0
    projected_21_cny = sim_cost * scale_21
    projected_21_buffered_cny = projected_21_cny * 1.08
    return {
        "scenarios_observed": num_scenarios,
        "calls": raw_calls,
        "timeout_calls": timeout_calls,
        "prompt_tokens": raw_in,
        "completion_tokens": raw_out,
        "projected_21_prompt_tokens": int(round(raw_in * scale_21)),
        "projected_21_completion_tokens": int(round(sim_out * scale_21)),
        "local_cost_cny": round(raw_cost, 4),
        "simulated_5model_cost_cny": round(sim_cost, 4),
        "timeout_cost_cny": round(timeout_cost, 4),
        "projected_21_scenarios_cny": round(projected_21_cny, 4),
        "projected_21_scenarios_buffered_cny": round(projected_21_buffered_cny, 4),
        "b_board_effective_limit_cny": 18.80,
        "b_board_hard_cap_cny": 20.00,
        "headroom_vs_effective_cny": round(18.80 - projected_21_buffered_cny, 4),
        "safe_for_b_board": projected_21_buffered_cny <= 16.50,
        "per_role_calls": dict(sorted(role_counts.items())),
        "per_role_sim_cost_cny": {k: round(v, 4) for k, v in sorted(role_sim_cost.items())},
        "per_role_prompt_tokens": dict(sorted(role_in_tokens.items())),
        "simulated_5model_calls": dict(sorted(model_sim_calls.items())),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--logs", nargs="+", required=True)
    parser.add_argument("--scenarios", type=int, required=True)
    args = parser.parse_args()
    result = simulate_log_to_five_model_platform([Path(p) for p in args.logs], num_scenarios=args.scenarios)
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
