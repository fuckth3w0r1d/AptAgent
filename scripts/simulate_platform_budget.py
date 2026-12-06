from __future__ import annotations

import argparse
import heapq
import json
import math
import re
import sys
from collections import Counter, defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field
from itertools import chain, count
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from submission_agent.config import PipelineConfig
from submission_agent.llm.budget import BUDGET_EPSILON_CNY, DEFAULT_TAIL_RESERVE_PER_SCENARIO, BudgetTracker
from submission_agent.llm.catalog import estimate_cost_cny, estimate_request_cost_cny, get_model_spec, safe_reasoning_effort
from submission_agent.llm.router import _BUDGET_DOWNGRADE_ORDER, calibrate_max_tokens, is_flash_model

_LLM_TERMINAL_RE = re.compile(r"\bLLM (ok|skip|timeout|error):\s*(.*)")
_LEGACY_TIMEOUT_RE = re.compile(r"\bLLM call timed out \((.*)")
_FIELDS_RE = re.compile(r'(?:^|\s)([a-z_]+)=("(?:[^"\\]|\\.)*"|\S+)')
_SCEN_HEADER_RE = re.compile(r"\[\d+/\d+\]\s+scenario=(.*?)\s+budget=\S+(?:\s+CNY\s+\(w=([\d.]+)\))?")
_LEGACY_SCEN_HEADER_RE = re.compile(r"\bscenario=([\w.-]+)")
_LEGACY_SCEN_LINE_RE = re.compile(r"\baptagent[\w.]*:\s*\[([\w.-]+)\]\s|^\[([\w.-]+)\]\s")
_LOG_CLOCK_RE = re.compile(r"^(\d{2}):(\d{2}):(\d{2})(?:[.,](\d+))?\s")
_ADMISSION_LIMIT_CNY = 18.80
_HARD_FUSE_CNY = 19.50
_PLATFORM_CAP_CNY = 20.0
_WALL_LIMIT_SECONDS = 3300.0
_PLATFORM_PANEL_SLOTS = {
    "triage": (
        ("deepseek-v4.1-flash", "low"), ("hy4-flash", "low"), ("glm-5.3-flash", "low"), ("deepseek-v4.1-flash", "none"),
    ),
    "adjudicator": (("deepseek-v4.1-flash", "low"), ("glm-5.3", "low"), ("hy4", "low")),
    "ta_specialist": (
        ("deepseek-v4.1-flash", "low"), ("glm-5.3", "low"), ("hy4", "low"),
        ("deepseek-v4.1-flash", "low"), ("deepseek-v4.1-flash", "low"),
    ),
    "challenge": (("glm-5.3", "low"),),
}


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
    scenario_name: str = ""
    status: str = "ok"
    started_s: float | None = None
    elapsed_s: float | None = None
    max_tokens: int = 0
    estimated_prompt_tokens: int = 0
    legacy: bool = False
    run_index: int = 0
    complexity_weight: float = 1.0
    single_model_run: bool = False

    @property
    def billable(self) -> bool:
        return self.status in {"ok", "timeout"} or (self.status == "error" and self.local_cost > 0.0)


def _safe_for_b_board(buffered_cny: float, wall_seconds: float, budget_skips: int) -> bool:
    return buffered_cny <= _ADMISSION_LIMIT_CNY and wall_seconds <= _WALL_LIMIT_SECONDS and budget_skips == 0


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
        slots = _PLATFORM_PANEL_SLOTS[r]
        return slots[slot_idx % len(slots)]
    if r in {"blindspot_audit", "investigator"}:
        return ("deepseek-v4.1-flash", "low")
    if r == "challenge":
        if "glm-5.3" in low_m and "flash" not in low_m:
            return ("glm-5.3", "low")
        if "hy4" in low_m and "flash" not in low_m:
            return ("hy4", "none")
        if "glm-5.3-flash" in low_m:
            return ("glm-5.3-flash", "low")
        return ("hy4", "none")
    if r in {"adjudicator_tiebreak", "ta_tiebreak", "adjudicator_rescue", "ta_rescue"}:
        if "glm-5.3" in low_m and "flash" not in low_m:
            return ("glm-5.3", "low")
        if "hy4-flash" in low_m:
            return ("hy4-flash", "low")
        if "glm-5.3-flash" in low_m:
            return ("glm-5.3-flash", "low")
        return ("hy4", "none")
    if r in {"adjudicator", "ta_specialist"}:
        if "glm-5.3" in low_m and "flash" not in low_m:
            return ("glm-5.3", "low")
        if "glm-5.3-flash" in low_m:
            return ("glm-5.3-flash", "low")
        if "hy4-flash" in low_m:
            return ("hy4-flash", "low")
        if "hy4" in low_m:
            return ("hy4", "none")
        slots = _PLATFORM_PANEL_SLOTS[r]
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


def _extract_scenario_traces(log_paths: list[Path]) -> tuple[list[ReplayCall], dict[str, list[ReplayCall]]]:
    flat_calls: list[ReplayCall] = []
    by_scen: dict[str, list[ReplayCall]] = defaultdict(list)
    for run_index, path in enumerate(log_paths):
        active_scen = "scenario_0"
        weights: dict[str, float] = {}
        prev_clock = day_offset = 0.0
        first_call = len(flat_calls)
        models_used: set[str] = set()
        with path.open(encoding="utf-8", errors="replace") as handle:
            for line in handle:
                wall_s = None
                if clock_match := _LOG_CLOCK_RE.match(line):
                    hh, mm, ss, frac = clock_match.groups()
                    log_clock = int(hh) * 3600 + int(mm) * 60 + int(ss) + float(f"0.{frac or '0'}")
                    if prev_clock - log_clock > 12 * 3600:
                        day_offset += 24 * 3600
                    prev_clock = log_clock
                    wall_s = day_offset + log_clock
                if match := _LLM_TERMINAL_RE.search(line):
                    status, payload = match.groups()
                    legacy_timeout = False
                elif match := _LEGACY_TIMEOUT_RE.search(line):
                    status, payload = "timeout", match.group(1)
                    legacy_timeout = True
                else:
                    if header := _SCEN_HEADER_RE.search(line):
                        active_scen = header.group(1)
                        weights[active_scen] = float(header.group(2) or 1.0)
                        by_scen.setdefault(active_scen, [])
                    elif header := _LEGACY_SCEN_HEADER_RE.search(line):
                        active_scen = header.group(1)
                    elif marker := _LEGACY_SCEN_LINE_RE.search(line):
                        name = marker.group(1) or marker.group(2)
                        if name not in {"INFO", "WARNING", "ERROR", "DEBUG", "CRITICAL"}:
                            active_scen = name
                    continue

                fields: dict[str, str] = {}
                for key, value in _FIELDS_RE.findall(payload):
                    fields.setdefault(key, value.rstrip(",") if legacy_timeout else value)
                tagged = "scen" in fields
                scenario = fields.get("scen", active_scen)
                try:
                    if tagged and scenario.startswith('"'):
                        scenario = json.loads(scenario)
                    pt = int(fields.get("pt", 0))
                    ct = int(fields.get("ct", 0))
                    model = fields["model"]
                    duration = float(fields.get("dt", "45" if legacy_timeout else "0").removesuffix("s"))
                    charge = fields.get("cost") or fields.get("charged")
                    if charge is not None:
                        cost = float(charge)
                    elif legacy_timeout:
                        cost = 0.03
                    else:
                        cost = estimate_cost_cny(model, pt, ct)
                    start = float(fields["start"]) if "start" in fields else (wall_s - duration if wall_s is not None else None)
                    end = float(fields["end"]) if "end" in fields else None
                    elapsed = max(duration, end - start) if start is not None and end is not None else duration
                    if status in {"error", "skip"}:
                        duration = elapsed
                    max_tokens = int(fields.get("max_tokens", 0))
                    estimated_pt = int(fields.get("est_pt", 0))
                except (KeyError, TypeError, ValueError):
                    continue
                if not all(math.isfinite(value) for value in (duration, cost, start or 0.0, elapsed)):
                    continue
                rc = ReplayCall(
                    role=fields.get("role", "timeout" if legacy_timeout else "unknown").lower(),
                    local_model=model,
                    effort=fields.get("effort", "low").lower(),
                    prompt_tokens=pt,
                    completion_tokens=ct,
                    duration_s=duration,
                    local_cost=cost,
                    is_timeout=status == "timeout",
                    scenario_name=scenario,
                    status=status,
                    started_s=start,
                    elapsed_s=elapsed,
                    max_tokens=max_tokens,
                    estimated_prompt_tokens=estimated_pt,
                    legacy=not tagged,
                    run_index=run_index,
                    complexity_weight=weights.get(scenario, 1.0),
                )
                flat_calls.append(rc)
                by_scen[scenario].append(rc)
                if rc.billable:
                    canonical = get_model_spec(model).name
                    models_used.add(canonical if canonical != "unknown" else model.strip().lower())
        if len(models_used) == 1:
            for rc in flat_calls[first_call:]:
                rc.single_model_run = True
    return flat_calls, by_scen


def _target_model(call: ReplayCall, slot_index: int) -> tuple[str, str]:
    if call.single_model_run:
        slots = _PLATFORM_PANEL_SLOTS.get(call.role)
        if slots:
            return slots[slot_index % len(slots)]
        return _map_five_model_target(call.role, call.local_model, slot_index)
    spec = get_model_spec(call.local_model)
    if not call.legacy and spec.name != "unknown":
        return spec.name, safe_reasoning_effort(spec.name, call.effort)
    return _map_five_model_target(call.role, call.local_model, slot_index)


def _project_usage(call: ReplayCall, model: str, effort: str) -> tuple[int, int, float]:
    pt, ct = call.prompt_tokens, call.completion_tokens
    if call.is_timeout and not (pt or ct):
        return 0, 0, _scale_timeout_cost(call.local_cost, call.local_model, model)
    if (
        call.legacy and not call.single_model_run and _strip_repair_suffix(call.role) == "triage"
        and effort == "low" and call.effort == "none"
    ):
        if model in {"hy4-flash", "glm-5.3-flash"}:
            ct = max(ct, 900)
    return pt, ct, estimate_cost_cny(model, pt, ct)


def _request_estimate(call: ReplayCall, model: str, effort: str, default_max_tokens: int) -> float:
    limit = call.max_tokens or calibrate_max_tokens(effort, default_max_tokens)
    _, expected_out, _ = estimate_request_cost_cny(model, (), reasoning_effort=effort, max_tokens=limit)
    if not call.estimated_prompt_tokens and not call.prompt_tokens and call.is_timeout:
        return max(estimate_cost_cny(model, 0, expected_out), _scale_timeout_cost(call.local_cost, call.local_model, model))
    return estimate_cost_cny(model, call.estimated_prompt_tokens or call.prompt_tokens, expected_out)


def _budget_options(model: str, effort: str) -> Iterator[tuple[str, str]]:
    if is_flash_model(model) and effort != "none" and get_model_spec(model).supports_none_off:
        yield model, "none"
    for alternative in _BUDGET_DOWNGRADE_ORDER.get(model, ("deepseek-v4.1-flash", "hy4-flash")):
        if alternative != model:
            yield alternative, "none" if get_model_spec(alternative).supports_none_off else "low"


def _timed_calls(trace: list[ReplayCall]) -> list[tuple[float, ReplayCall]]:
    origin = min((call.started_s for call in trace if call.started_s is not None), default=0.0)
    timed: list[tuple[float, ReplayCall]] = []
    end = 0.0
    for call in trace:
        offset = end if call.started_s is None else max(0.0, call.started_s - origin)
        end = max(end, offset + _observed_duration(call))
        timed.append((offset, call))
    return sorted(timed, key=lambda item: item[0])


def _observed_duration(call: ReplayCall) -> float:
    return max(0.001, call.elapsed_s if call.elapsed_s is not None else call.duration_s)


@dataclass(slots=True)
class _ReplayedScenario:
    budget_cny: float
    started_s: float
    pending_calls: int
    tier: int
    trace: list[tuple[float, ReplayCall]]
    next_call: int = 0
    pending_shifts: list[tuple[float, float]] = field(default_factory=list)
    delay_s: float = 0.0
    calls: int = 0
    budget_skips: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0


@dataclass(slots=True)
class _AdmittedCall:
    model: str
    reserved: float
    prompt_tokens: int
    completion_tokens: int
    cost_cny: float


def _replay_21_scenarios(
    scen_traces: list[list[ReplayCall]],
    *,
    workers: int = 3,
    per_scenario_budget: float = 1.00,
    tail_reserve: float = DEFAULT_TAIL_RESERVE_PER_SCENARIO,
    max_inflight_requests: int = 8,
) -> dict[str, object]:
    workers = max(1, workers)
    cfg = PipelineConfig.load(environ={})
    now = 0.0
    tracker = BudgetTracker(
        max_budget_cny=_PLATFORM_CAP_CNY,
        total_time_limit_seconds=cfg.total_time_limit_seconds,
        effective_budget_override=_ADMISSION_LIMIT_CNY,
        hard_fuse_cny=_HARD_FUSE_CNY,
        clock=lambda: now,
    )
    active: dict[str, _ReplayedScenario] = {}
    per_scenario: dict[str, dict[str, int | float]] = {}
    tier_counts: Counter[int] = Counter()
    model_calls: Counter[str] = Counter()
    downgrades_to_flash = 0
    peak_scenarios = 0
    peak_inflight = 0
    sequence = count()
    events: list[tuple[float, int, int, str, ReplayCall, _AdmittedCall | None]] = []
    slot_release = [0.0] * max(1, max_inflight_requests)
    num_scenarios = len(scen_traces)
    next_scenario = 0
    role_counts: Counter[tuple[str, str]] = Counter()

    def finish_scenario(name: str) -> None:
        scenario = active.pop(name)
        per_scenario[name] = {
            "started_s": round(scenario.started_s, 3),
            "finished_s": round(now, 3),
            "budget_cny": round(scenario.budget_cny, 9),
            "spent_cny": round(tracker.scenario_spent_cny(name), 9),
            "calls": scenario.calls,
            "budget_skips": scenario.budget_skips,
            "prompt_tokens": scenario.prompt_tokens,
            "completion_tokens": scenario.completion_tokens,
            "tier": scenario.tier,
        }

    def enqueue_next_call(name: str, scenario: _ReplayedScenario) -> None:
        if scenario.next_call >= len(scenario.trace):
            return
        offset, call = scenario.trace[scenario.next_call]
        # A queue delay propagates only to calls that followed that completion in the trace.
        while scenario.pending_shifts and scenario.pending_shifts[0][0] <= offset + 1e-9:
            _, shift = heapq.heappop(scenario.pending_shifts)
            scenario.delay_s = max(scenario.delay_s, shift)
        ready = max(now, scenario.started_s + offset + scenario.delay_s)
        heapq.heappush(events, (ready, 1, next(sequence), name, call, None))

    def admit_scenarios() -> None:
        nonlocal next_scenario, peak_scenarios
        while len(active) < workers and next_scenario < num_scenarios:
            trace = scen_traces[next_scenario]
            name = f"sim_s{next_scenario:02d}"
            unstarted = num_scenarios - next_scenario
            alloc = tracker.allocate_scenario_budget(
                unstarted,
                default_per_scenario_cny=per_scenario_budget,
                tail_reserve_per_scenario=tail_reserve,
                scenario_workers=workers,
                complexity_weight=trace[0].complexity_weight if trace else 1.0,
                active_allocs={key: scenario.budget_cny for key, scenario in active.items()},
            )
            tier = tracker.execution_tier(unstarted + len(active), scenario_workers=workers)
            tier_counts[tier] += 1
            next_scenario += 1
            scenario = _ReplayedScenario(alloc, now, len(trace), tier, _timed_calls(trace))
            active[name] = scenario
            peak_scenarios = max(peak_scenarios, len(active))
            if not trace:
                finish_scenario(name)
                continue
            enqueue_next_call(name, scenario)

    admit_scenarios()
    while events:
        now, action, _, name, call, admitted = heapq.heappop(events)
        scenario = active[name]
        if action == 0:
            if admitted is not None:
                tracker.settle(
                    admitted.reserved, admitted.model, admitted.prompt_tokens, admitted.completion_tokens,
                    scenario_name=name, charged_cny=admitted.cost_cny,
                )
                scenario.calls += 1
                scenario.prompt_tokens += admitted.prompt_tokens
                scenario.completion_tokens += admitted.completion_tokens
                model_calls[admitted.model + (":timeout" if call.is_timeout else "")] += 1
            scenario.pending_calls -= 1
            if not scenario.pending_calls:
                finish_scenario(name)
            if not events or events[0][:2] != (now, 0):
                admit_scenarios()
            continue

        duration = max(0.001, call.duration_s)
        end = now + duration
        if call.billable:
            slot_key = (name, call.role)
            model, effort = _target_model(call, role_counts[slot_key])
            role_counts[slot_key] += 1
            rem = min(tracker.remaining_cny, scenario.budget_cny - tracker.scenario_spent_cny(name) - tracker.scenario_reserved_cny(name))
            role = _strip_repair_suffix(call.role)
            if scenario.tier < 3 or role != "challenge":
                downgrades = _budget_options(model, effort)
                options = downgrades if scenario.tier >= 3 and not is_flash_model(model) else chain(((model, effort),), downgrades)
                max_tokens = 2048 if call.role.endswith("_repair") else cfg.resolve_llm_role(role).max_tokens
                for candidate, candidate_effort in options:
                    estimate = _request_estimate(call, candidate, candidate_effort, max_tokens)
                    if estimate > rem + BUDGET_EPSILON_CNY:
                        continue
                    reserved = tracker.reserve(estimate, scenario_name=name)
                    if reserved is not None:
                        if candidate != model and is_flash_model(candidate):
                            downgrades_to_flash += 1
                        pt, ct, cost = _project_usage(call, candidate, candidate_effort)
                        admitted = _AdmittedCall(candidate, reserved, pt, ct, cost)
                        break
            if admitted is None:
                scenario.budget_skips += 1
        if admitted is not None or (call.status == "error" and not call.billable):
            slot_available = heapq.heappop(slot_release)
            end = max(now, slot_available) + duration
            heapq.heappush(slot_release, end)
            peak_inflight = max(peak_inflight, sum(t > now for t in slot_release))
        heapq.heappush(events, (end, 0, next(sequence), name, call, admitted))
        offset, _ = scenario.trace[scenario.next_call]
        observed_end = offset + _observed_duration(call)
        heapq.heappush(scenario.pending_shifts, (observed_end, end - scenario.started_s - observed_end))
        scenario.next_call += 1
        enqueue_next_call(name, scenario)

    total_sim_cost = tracker.spent_cny
    buffered_cny = total_sim_cost * 1.08
    budget_skips = sum(int(scenario["budget_skips"]) for scenario in per_scenario.values())
    return {
        "scenarios_replayed": num_scenarios,
        "workers": workers,
        "peak_concurrent_scenarios": peak_scenarios,
        "peak_inflight_requests": peak_inflight,
        "projected_wall_seconds": round(now, 3),
        "total_calls": sum(model_calls.values()),
        "budget_skips": budget_skips,
        "projected_cny": round(total_sim_cost, 4),
        "projected_buffered_cny": round(buffered_cny, 4),
        "headroom_vs_effective_cny": round(_ADMISSION_LIMIT_CNY - total_sim_cost, 4),
        "safe_for_b_board": _safe_for_b_board(buffered_cny, now, budget_skips),
        "tier_distribution": dict(sorted((str(k), v) for k, v in tier_counts.items())),
        "downgrades_to_flash": downgrades_to_flash,
        "model_calls": dict(sorted(model_calls.items())),
        "per_scenario": dict(sorted(per_scenario.items())),
    }


def simulate_log_to_five_model_platform(
    log_paths: list[Path],
    *,
    num_scenarios: int,
    mode: str = "both",
) -> dict[str, object]:
    _, by_scen = _extract_scenario_traces(log_paths)
    scen_list: list[list[ReplayCall]] = []
    for rows in by_scen.values():
        by_run: dict[int, list[ReplayCall]] = defaultdict(list)
        for row in rows:
            by_run[row.run_index].append(row)
        scen_list.extend([call for _, call in _timed_calls(trace)] for trace in by_run.values())
        if not rows:
            scen_list.append([])
    scenarios_observed = len(scen_list)
    target_scenarios = num_scenarios if num_scenarios > 0 else scenarios_observed
    raw_calls = 0
    raw_in = 0
    raw_out = 0
    sim_out = 0
    raw_cost = 0.0
    sim_cost = 0.0
    timeout_calls = 0
    timeout_cost = 0.0
    role_counts: Counter[str] = Counter()
    role_slots: Counter[tuple[int, str, str]] = Counter()
    role_sim_cost: dict[str, float] = defaultdict(float)
    role_in_tokens: dict[str, int] = defaultdict(int)
    model_sim_calls: Counter[str] = Counter()

    for rc in chain.from_iterable(scen_list):
        raw_cost += rc.local_cost
        raw_in += rc.prompt_tokens
        raw_out += rc.completion_tokens
        if not rc.billable:
            continue
        key = (rc.run_index, rc.scenario_name, rc.role)
        target_model, target_eff = _target_model(rc, role_slots[key])
        role_slots[key] += 1
        role_counts[rc.role] += 1
        pt, ct, mapped_cost = _project_usage(rc, target_model, target_eff)
        sim_out += ct
        sim_cost += mapped_cost
        role_in_tokens[rc.role] += pt
        if rc.is_timeout:
            timeout_calls += 1
            timeout_cost += mapped_cost
            role_sim_cost[f"{rc.role}_timeout"] += mapped_cost
            model_sim_calls[f"{target_model}:timeout"] += 1
        else:
            raw_calls += rc.status == "ok"
            role_sim_cost[rc.role] += mapped_cost
            model_sim_calls[target_model] += 1

    scale = target_scenarios / max(1, scenarios_observed)
    projected_cny = sim_cost * scale
    projected_buffered_cny = projected_cny * 1.08

    if not scen_list:
        scen_list = [[]]
    mixed_traces = [scen_list[i % len(scen_list)] for i in range(17)] + [
        scen_list[i % len(scen_list)][: max(1, len(scen_list[i % len(scen_list)]) // 3)]
        for i in range(4)
    ]
    stress_traces = [scen_list[i % len(scen_list)] for i in range(21)]
    replays = {}
    if mode in {"mixed", "both"}:
        replays["stateful_mixed_17_4"] = _replay_21_scenarios(mixed_traces)
    if mode in {"stress21", "both"}:
        replays["stateful_stress21"] = _replay_21_scenarios(stress_traces)
    projected_wall_seconds = max((float(replay["projected_wall_seconds"]) for replay in replays.values()), default=0.0)
    budget_skips = max((int(replay["budget_skips"]) for replay in replays.values()), default=0)

    payload: dict[str, object] = {
        "scenarios_observed": scenarios_observed,
        "target_scenarios": target_scenarios,
        "calls": raw_calls,
        "timeout_calls": timeout_calls,
        "prompt_tokens": raw_in,
        "completion_tokens": raw_out,
        "projected_21_prompt_tokens": int(round(raw_in * scale)),
        "projected_21_completion_tokens": int(round(sim_out * scale)),
        "local_cost_cny": round(raw_cost, 9),
        "simulated_5model_cost_cny": round(sim_cost, 4),
        "timeout_cost_cny": round(timeout_cost, 4),
        "projected_21_scenarios_cny": round(projected_cny, 4),
        "projected_21_scenarios_buffered_cny": round(projected_buffered_cny, 4),
        "projected_wall_seconds": projected_wall_seconds,
        "budget_skips": budget_skips,
        "b_board_effective_limit_cny": _ADMISSION_LIMIT_CNY,
        "b_board_hard_fuse_cny": _HARD_FUSE_CNY,
        "b_board_hard_cap_cny": _PLATFORM_CAP_CNY,
        "headroom_vs_effective_cny": round(_ADMISSION_LIMIT_CNY - projected_buffered_cny, 4),
        "safe_for_b_board": _safe_for_b_board(projected_buffered_cny, projected_wall_seconds, budget_skips)
        and all(replay["safe_for_b_board"] for replay in replays.values()),
        "per_role_calls": dict(sorted(role_counts.items())),
        "per_role_sim_cost_cny": {k: round(v, 4) for k, v in sorted(role_sim_cost.items())},
        "per_role_prompt_tokens": dict(sorted(role_in_tokens.items())),
        "simulated_5model_calls": dict(sorted(model_sim_calls.items())),
        "per_scenario": {
            name: {
                "calls": sum(call.status == "ok" for call in calls),
                "timeout_calls": sum(call.is_timeout for call in calls),
                "skipped_calls": sum(call.status == "skip" for call in calls),
                "error_calls": sum(call.status == "error" for call in calls),
                "prompt_tokens": sum(call.prompt_tokens for call in calls),
                "completion_tokens": sum(call.completion_tokens for call in calls),
                "local_cost_cny": round(sum(call.local_cost for call in calls), 9),
            }
            for name, calls in sorted(by_scen.items())
        },
    }
    payload.update(replays)
    return payload


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--logs", nargs="+", required=True)
    parser.add_argument("--scenarios", type=int, required=True, help="Target scenario count for the headline projection")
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
