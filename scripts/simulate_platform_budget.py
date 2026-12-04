from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from submission_agent.llm.catalog import estimate_cost_cny

_LLM_OK_RE = re.compile(
    r"LLM ok: model=(\S+) effort=(\S+) pt=(\d+) ct=(\d+) r_chars=(\d+) c_chars=(\d+) dt=([\d.]+)s cost=([\d.]+)"
)


def simulate_log_to_five_model_platform(log_paths: list[Path], *, num_scenarios: int) -> dict[str, object]:
    raw_calls = 0
    raw_in = 0
    raw_out = 0
    raw_cost = 0.0
    sim_cost = 0.0
    ds_low_calls = 0
    for lp in log_paths:
        text = lp.read_text(encoding="utf-8", errors="ignore")
        for line in text.splitlines():
            m = _LLM_OK_RE.search(line)
            if not m:
                continue
            model, eff, pt_s, ct_s, _, _, _, cost_s = m.groups()
            pt = int(pt_s)
            ct = int(ct_s)
            cost = float(cost_s)
            raw_calls += 1
            raw_in += pt
            raw_out += ct
            raw_cost += cost
            low_model = model.lower()
            if "deepseek" in low_model and eff == "low":
                ds_low_calls += 1
                slot_mod = ds_low_calls % 5
                if slot_mod == 1:
                    sim_cost += estimate_cost_cny("hy4-flash", pt, ct)
                elif slot_mod == 2:
                    sim_cost += estimate_cost_cny("hy4", pt, ct)
                else:
                    sim_cost += estimate_cost_cny("deepseek-v4.1-flash", pt, ct)
            elif "deepseek" in low_model:
                sim_cost += estimate_cost_cny("deepseek-v4.1-flash", pt, ct)
            elif "glm-5.3-flash" in low_model:
                sim_cost += estimate_cost_cny("glm-5.3-flash", pt, ct)
            elif "glm-5.3" in low_model:
                sim_cost += estimate_cost_cny("glm-5.3", pt, ct)
            else:
                sim_cost += cost
    scale_21 = (21.0 / max(1, num_scenarios)) if num_scenarios > 0 else 1.0
    projected_21_cny = sim_cost * scale_21
    return {
        "scenarios_observed": num_scenarios,
        "calls": raw_calls,
        "prompt_tokens": raw_in,
        "completion_tokens": raw_out,
        "local_cost_cny": round(raw_cost, 4),
        "simulated_5model_cost_cny": round(sim_cost, 4),
        "projected_21_scenarios_cny": round(projected_21_cny, 4),
        "b_board_effective_limit_cny": 18.80,
        "b_board_hard_cap_cny": 20.00,
        "headroom_vs_effective_cny": round(18.80 - projected_21_cny, 4),
        "safe_for_b_board": projected_21_cny <= 16.50,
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
