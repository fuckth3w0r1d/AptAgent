from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from submission_agent.llm.budget import BudgetTracker
from submission_agent.llm.catalog import estimate_cost_cny, get_model_spec

_LLM_OK_RE = re.compile(
    r"LLM ok:(?: scen=(\S+))?(?: role=(\S+))?(?: scen=(\S+))? model=(\S+) effort=(\S+) pt=(\d+) ct=(\d+) r_chars=(\d+) c_chars=(\d+) dt=([\d.]+)s cost=([\d.]+)"
)
_LLM_TIMEOUT_RE = re.compile(
    r"LLM call timed out \((?:scen=([^,\s]+),\s*)?(?:role=([^,\s]+),\s*)?(?:scen=([^,\s]+),\s*)?model=([^,\s]+),(?:\s*charged=([\d.]+),)?\s*err="
)
_SCEN_INLINE_RE = re.compile(r"\bscen=([a-zA-Z0-9_.-]+)")
_SCEN_BRACKET_RE = re.compile(r"\[([a-zA-Z0-9_.-]+)\]")
_SCEN_HEADER_RE = re.compile(r"scenario=([a-zA-Z0-9_.-]+)")
_LOG_LEVEL_TAGS = frozenset({"INFO", "WARNING", "ERROR", "DEBUG"})


@dataclass(slots=True)
class ReplayCall:
    role: str
    local_model: str
    effort: str
    prompt_tokens: int
    completion_tokens: int
    duration_s: float
    local_cost: float
    is_timeout: bool = False
    scenario: str = "scenario_0"


def _strip_repair_suffix(role: str) -> str:
    r = (role or "unknown").strip().lower()
    if r.endswith("_repair"):
        return r[: -len("_repair")]
    return r


def _map_five_model_target(role: str, local_model: str, slot_idx: int) -> tuple[str, str]:
    r = _strip_repair_suffix(role)
    low_m = local_model.strip().lower()
    if role.endswith("_repair"):
        return ("deepseek-v4.1-flash", "none")
    if r == "triage":
        if "glm-5.3-flash" in low_m:
            return ("glm-5.3-flash", "low")
        if "hy4" in low_m:
            return ("hy4-flash", "low")
        slots = [
            ("deepseek-v4.1-flash", "none"),
            ("deepseek-v4.1-flash", "none"),
            ("hy4-flash", "low"),
            ("glm-5.3-flash", "low"),
        ]
        return slots[slot_idx % len(slots)]
    if r in {"blindspot_audit", "investigator"}:
        return ("deepseek-v4.1-flash", "low")
    if r == "challenge":
        if "glm-5.3" in low_m and "flash" not in low_m:
            return ("glm-5.3", "low")
        if "hy4" in low_m and "flash" not in low_m:
            return ("hy4", "none")
        if "deepseek" in low_m:
            return ("deepseek-v4.1-flash", "low")
        if "glm-5.3-flash" in low_m:
            return ("glm-5.3-flash", "low")
        if "hy4-flash" in low_m:
            return ("hy4-flash", "low")
        return ("hy4", "none")
    if r in {"adjudicator_tiebreak", "ta_tiebreak", "adjudicator_rescue", "ta_rescue"}:
        if "glm-5.3" in low_m and "flash" not in low_m:
            return ("glm-5.3", "low")
        if "hy4-flash" in low_m:
            return ("hy4-flash", "low")
        if "glm-5.3-flash" in low_m:
            return ("glm-5.3-flash", "low")
        return ("hy4", "none")
    if r == "adjudicator":
        if "glm-5.3" in low_m and "flash" not in low_m:
            return ("glm-5.3", "low")
        if "glm-5.3-flash" in low_m:
            return ("glm-5.3-flash", "low")
        if "hy4-flash" in low_m:
            return ("hy4-flash", "low")
        if "hy4" in low_m:
            return ("hy4", "none")
        m = ("deepseek-v4.1-flash", "glm-5.3", "hy4")[slot_idx % 3]
        return (m, "none" if m == "hy4" else "low")
    if r == "ta_specialist":
        if "glm-5.3" in low_m and "flash" not in low_m:
            if slot_idx % 5 == 4:
                return ("glm-5.3-flash", "low")
            return ("glm-5.3", "low")
        if "glm-5.3-flash" in low_m:
            return ("glm-5.3-flash", "low")
        if "hy4-flash" in low_m:
            return ("hy4-flash", "low")
        if "hy4" in low_m:
            return ("hy4", "none")
        slots = [
            ("deepseek-v4.1-flash", "low"),
            ("glm-5.3", "low"),
            ("hy4", "none"),
            ("deepseek-v4.1-flash", "low"),
            ("glm-5.3-flash", "low"),
        ]
        return slots[slot_idx % len(slots)]
    if "glm-5.3-flash" in low_m:
        return ("glm-5.3-flash", "low")
    if "glm-5.3" in low_m:
        return ("glm-5.3", "low")
    if "hy4-flash" in low_m:
        return ("hy4-flash", "low")
    if "hy4" in low_m:
        return ("hy4", "none")
    return ("deepseek-v4.1-flash", "low")


def _scale_timeout_cost(local_cost: float, local_model: str, target_model: str) -> float:
    src_spec = get_model_spec(local_model)
    dst_spec = get_model_spec(target_model)
    src_rate = src_spec.input_cny_per_million * 5.0 + src_spec.output_cny_per_million
    dst_rate = dst_spec.input_cny_per_million * 5.0 + dst_spec.output_cny_per_million
    if src_rate <= 0.0:
        return local_cost
    return local_cost * (dst_rate / src_rate)


def _find_bracket_scenario(line: str) -> str:
    for tag in _SCEN_BRACKET_RE.findall(line):
        if tag not in _LOG_LEVEL_TAGS:
            return tag
    return ""


def _resolve_inline_scenario(line: str, *candidates: str | None) -> str:
    for cand in candidates:
        s = (cand or "").strip()
        if s and s != "-":
            return s
    mi = _SCEN_INLINE_RE.search(line)
    if mi:
        s = mi.group(1).strip()
        if s and s != "-":
            return s
    return ""


def _extract_scenario_traces(log_paths: list[Path]) -> tuple[list[ReplayCall], dict[str, list[ReplayCall]]]:
    flat_calls: list[ReplayCall] = []
    by_scen: dict[str, list[ReplayCall]] = defaultdict(list)
    active_scen = "scenario_0"
    for lp in log_paths:
        text = lp.read_text(encoding="utf-8", errors="ignore")
        for line in text.splitlines():
            m = _LLM_OK_RE.search(line)
            if m:
                scen_a, role_s, scen_b, model, effort_s, pt_s, ct_s, _, _, dt_s, cost_s = m.groups()
                call_scen = (
                    _resolve_inline_scenario(line, scen_a, scen_b)
                    or _find_bracket_scenario(line)
                    or active_scen
                )
                rc = ReplayCall(
                    role=(role_s or "unknown").strip().lower(),
                    local_model=model,
                    effort=(effort_s or "").strip().lower(),
                    prompt_tokens=int(pt_s),
                    completion_tokens=int(ct_s),
                    duration_s=float(dt_s),
                    local_cost=float(cost_s),
                    is_timeout=False,
                    scenario=call_scen,
                )
                flat_calls.append(rc)
                by_scen[call_scen].append(rc)
                continue
            mt = _LLM_TIMEOUT_RE.search(line)
            if mt:
                scen_a, t_role_s, scen_b, t_model, t_charged_s = mt.groups()
                call_scen = (
                    _resolve_inline_scenario(line, scen_a, scen_b)
                    or _find_bracket_scenario(line)
                    or active_scen
                )
                rc = ReplayCall(
                    role=(t_role_s or "timeout").strip().lower(),
                    local_model=t_model,
                    effort="low",
                    prompt_tokens=0,
                    completion_tokens=0,
                    duration_s=45.0,
                    local_cost=float(t_charged_s) if t_charged_s else 0.03,
                    is_timeout=True,
                    scenario=call_scen,
                )
                flat_calls.append(rc)
                by_scen[call_scen].append(rc)
                continue
            mh = _SCEN_HEADER_RE.search(line)
            if mh:
                active_scen = mh.group(1)
            else:
                bracket_scen = _find_bracket_scenario(line)
                if bracket_scen:
                    active_scen = bracket_scen
    return flat_calls, by_scen


def _replay_21_scenarios(
    scen_traces: list[list[ReplayCall]],
    *,
    workers: int = 3,
    per_scenario_budget: float = 1.00,
    tail_reserve: float = 0.25,
) -> dict[str, object]:
    tracker = BudgetTracker(
        max_budget_cny=20.0,
        total_time_limit_seconds=3600.0,
        safety_margin_ratio=0.94,
        effective_budget_override=18.80,
        hard_fuse_cny=19.50,
    )
    active_allocs: dict[str, float] = {}
    tier_counts: Counter[int] = Counter()
    model_calls: dict[str, int] = defaultdict(int)
    downgrades_to_flash = 0
    total_calls = 0
    total_sim_cost = 0.0

    num_scenarios = len(scen_traces)
    for idx, trace in enumerate(scen_traces):
        scen_name = f"sim_s{idx:02d}"
        unstarted = num_scenarios - idx
        remaining = num_scenarios - idx
        pool = tracker.compute_uncommitted_pool(
            active_allocs,
            unstarted_scenarios=unstarted,
            scenario_workers=workers,
        )
        alloc = tracker.allocate_scenario_budget(
            unstarted,
            default_per_scenario_cny=per_scenario_budget,
            tail_reserve_per_scenario=tail_reserve,
            max_per_scenario_cny=1.35,
            available_pool_cny=pool,
            scenario_workers=workers,
        )
        active_allocs[scen_name] = alloc
        tier = tracker.execution_tier(remaining, scenario_workers=workers)
        tier_counts[tier] += 1
        scen_spent = 0.0
        scen_role_counts: dict[str, int] = defaultdict(int)
        for rc in trace:
            s_idx = scen_role_counts[rc.role]
            scen_role_counts[rc.role] += 1
            if tier >= 3 and _strip_repair_suffix(rc.role) in {"challenge"}:
                continue
            target_model, target_eff = _map_five_model_target(rc.role, rc.local_model, s_idx)
            eff_rem = min(max(0.0, alloc - scen_spent), tracker.remaining_cny)
            if (tier >= 3 or eff_rem < 0.08) and target_model in {"glm-5.3", "hy4"}:
                target_model = "glm-5.3-flash" if target_model == "glm-5.3" else "hy4-flash"
                target_eff = "low"
                downgrades_to_flash += 1
            if rc.is_timeout:
                call_cost = _scale_timeout_cost(rc.local_cost, rc.local_model, target_model)
                res = tracker.reserve(call_cost, min_remaining_seconds=0.0)
                if res is None and target_model in {"glm-5.3", "hy4"} and not tracker.is_hard_fused():
                    target_model = "glm-5.3-flash" if target_model == "glm-5.3" else "hy4-flash"
                    target_eff = "low"
                    downgrades_to_flash += 1
                    call_cost = _scale_timeout_cost(rc.local_cost, rc.local_model, target_model)
                    res = tracker.reserve(call_cost, min_remaining_seconds=0.0)
                if res is None:
                    continue
                tracker.release(res)
                with tracker._lock:
                    tracker._usage.spent_cny += call_cost
                    tracker._scenario_spent[scen_name] += call_cost
                total_sim_cost += call_cost
                scen_spent += call_cost
                total_calls += 1
                model_calls[f"{target_model}:timeout"] += 1
                continue
            base_role = _strip_repair_suffix(rc.role)
            sim_ct = (
                max(rc.completion_tokens, 900)
                if (
                    base_role == "triage"
                    and target_model in {"hy4-flash", "glm-5.3-flash"}
                    and target_eff == "low"
                    and rc.effort == "none"
                )
                else rc.completion_tokens
            )
            call_cost = estimate_cost_cny(target_model, rc.prompt_tokens, sim_ct)
            res = tracker.reserve(call_cost, min_remaining_seconds=0.0)
            if res is None and target_model in {"glm-5.3", "hy4"} and not tracker.is_hard_fused():
                target_model = "glm-5.3-flash" if target_model == "glm-5.3" else "hy4-flash"
                target_eff = "low"
                downgrades_to_flash += 1
                call_cost = estimate_cost_cny(target_model, rc.prompt_tokens, sim_ct)
                res = tracker.reserve(call_cost, min_remaining_seconds=0.0)
            if res is None:
                continue
            tracker.settle(
                res,
                target_model,
                rc.prompt_tokens,
                sim_ct,
                scenario_name=scen_name,
            )
            total_sim_cost += call_cost
            scen_spent += call_cost
            total_calls += 1
            model_calls[target_model] += 1
        if len(active_allocs) >= workers:
            oldest = next(iter(active_allocs))
            active_allocs.pop(oldest, None)

    return {
        "scenarios_replayed": num_scenarios,
        "workers": workers,
        "peak_concurrent_scenarios": min(workers, num_scenarios),
        "total_calls": total_calls,
        "projected_cny": round(total_sim_cost, 4),
        "projected_buffered_cny": round(total_sim_cost * 1.08, 4),
        "headroom_vs_effective_cny": round(18.80 - total_sim_cost, 4),
        "safe_for_b_board": total_sim_cost * 1.08 <= 18.50 and total_sim_cost <= 18.80,
        "tier_distribution": dict(sorted((str(k), v) for k, v in tier_counts.items())),
        "downgrades_to_flash": downgrades_to_flash,
        "model_calls": dict(sorted(model_calls.items())),
    }


def simulate_log_to_five_model_platform(
    log_paths: list[Path],
    *,
    num_scenarios: int,
    mode: str = "both",
) -> dict[str, object]:
    flat_calls, by_scen = _extract_scenario_traces(log_paths)
    raw_calls = 0
    raw_in = 0
    raw_out = 0
    sim_out = 0
    raw_cost = 0.0
    sim_cost = 0.0
    timeout_calls = 0
    timeout_cost = 0.0
    role_counts: dict[str, int] = defaultdict(int)
    scen_role_counts: dict[tuple[str, str], int] = defaultdict(int)
    role_sim_cost: dict[str, float] = defaultdict(float)
    role_in_tokens: dict[str, int] = defaultdict(int)
    model_sim_calls: dict[str, int] = defaultdict(int)

    for rc in flat_calls:
        slot_idx = scen_role_counts[(rc.scenario, rc.role)]
        scen_role_counts[(rc.scenario, rc.role)] += 1
        role_counts[rc.role] += 1
        target_model, target_eff = _map_five_model_target(rc.role, rc.local_model, slot_idx)
        if rc.is_timeout:
            mapped_t_cost = _scale_timeout_cost(rc.local_cost, rc.local_model, target_model)
            timeout_calls += 1
            timeout_cost += mapped_t_cost
            raw_cost += rc.local_cost
            sim_cost += mapped_t_cost
            role_sim_cost[f"{rc.role}_timeout"] += mapped_t_cost
            model_sim_calls[f"{target_model}:timeout"] += 1
            continue
        raw_calls += 1
        raw_in += rc.prompt_tokens
        raw_out += rc.completion_tokens
        raw_cost += rc.local_cost
        base_role = _strip_repair_suffix(rc.role)
        sim_ct = (
            max(rc.completion_tokens, 900)
            if (base_role == "triage" and target_model in {"hy4-flash", "glm-5.3-flash"} and target_eff == "low" and rc.effort == "none")
            else rc.completion_tokens
        )
        sim_out += sim_ct
        mapped_cost = estimate_cost_cny(target_model, rc.prompt_tokens, sim_ct)
        sim_cost += mapped_cost
        role_sim_cost[rc.role] += mapped_cost
        role_in_tokens[rc.role] += rc.prompt_tokens
        model_sim_calls[target_model] += 1

    scale_21 = (21.0 / max(1, num_scenarios)) if num_scenarios > 0 else 1.0
    projected_21_cny = sim_cost * scale_21
    projected_21_buffered_cny = projected_21_cny * 1.08

    scen_list = [rows for rows in by_scen.values() if rows] or ([flat_calls] if flat_calls else [[]])
    mixed_traces = [scen_list[i % len(scen_list)] for i in range(17)] + [
        scen_list[i % len(scen_list)][: max(1, len(scen_list[i % len(scen_list)]) // 3)]
        for i in range(4)
    ]
    stress_traces = [scen_list[i % len(scen_list)] for i in range(21)]

    payload: dict[str, object] = {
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
        "safe_for_b_board": projected_21_buffered_cny <= 18.50,
        "per_role_calls": dict(sorted(role_counts.items())),
        "per_role_sim_cost_cny": {k: round(v, 4) for k, v in sorted(role_sim_cost.items())},
        "per_role_prompt_tokens": dict(sorted(role_in_tokens.items())),
        "per_scenario_calls": {k: len(v) for k, v in sorted(by_scen.items())},
        "simulated_5model_calls": dict(sorted(model_sim_calls.items())),
    }
    if mode in {"mixed", "both"}:
        payload["stateful_mixed_17_4"] = _replay_21_scenarios(mixed_traces)
    if mode in {"stress21", "both"}:
        payload["stateful_stress21"] = _replay_21_scenarios(stress_traces)
    return payload


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--logs", nargs="+", required=True)
    parser.add_argument("--scenarios", type=int, required=True)
    parser.add_argument("--mode", choices=["mixed", "stress21", "both"], default="both")
    args = parser.parse_args()
    result = simulate_log_to_five_model_platform(
        [Path(p) for p in args.logs],
        num_scenarios=args.scenarios,
        mode=args.mode,
    )
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
