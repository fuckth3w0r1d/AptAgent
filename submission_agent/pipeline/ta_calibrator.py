from __future__ import annotations

from collections import defaultdict
from typing import Any

from submission_agent.schema import CandidateHit, NormalizedEvent
from submission_agent.validation import TACTIC_RE

HIGH_PRIOR_TACTICS = frozenset({"TA0002", "TA0005"})
VALID_ATTACK_V19_TACTICS = frozenset(
    {
        "TA0043",
        "TA0042",
        "TA0001",
        "TA0002",
        "TA0003",
        "TA0004",
        "TA0005",
        "TA0006",
        "TA0007",
        "TA0008",
        "TA0009",
        "TA0011",
        "TA0010",
        "TA0040",
        "TA0112",
    }
)


def _step_bucket(ev: NormalizedEvent) -> tuple[str, str, int]:
    ts_bucket = int((ev.timestamp or 0.0) // 15.0)
    actor = ev.actor_id or ev.object_id or ev.pid or ev.uid or ev.physical_id
    return (ev.host, actor, ts_bucket)


def select_diverse_evidence(
    ranked_ids: list[str],
    *,
    events_by_id: dict[str, NormalizedEvent],
    fallback_pool: list[str] | None = None,
    limit: int = 3,
) -> list[str]:
    deduped: list[str] = []
    seen: set[str] = set()
    for pid in ranked_ids:
        if pid and pid not in seen and pid in events_by_id:
            seen.add(pid)
            deduped.append(pid)

    if not deduped and fallback_pool:
        for pid in fallback_pool:
            if pid and pid not in seen and pid in events_by_id:
                seen.add(pid)
                deduped.append(pid)
                if len(deduped) >= limit * 2:
                    break

    if len(deduped) <= 1:
        return deduped[:limit]

    selected: list[str] = [deduped[0]]
    used_steps = {_step_bucket(events_by_id[deduped[0]])}
    used_sources = {events_by_id[deduped[0]].source_type}
    remaining = deduped[1:]

    while len(selected) < limit and remaining:
        best_idx = 0
        best_gain = -1
        for idx, pid in enumerate(remaining):
            ev = events_by_id[pid]
            gain = 0
            if _step_bucket(ev) not in used_steps:
                gain += 3
            if ev.source_type not in used_sources:
                gain += 2
            if ev.event_type not in {"eCAR:PROCESS:TERMINATE", "Sysmon:5", "WinSec:4689"}:
                gain += 1
            if gain > best_gain:
                best_gain = gain
                best_idx = idx
        chosen = remaining.pop(best_idx)
        selected.append(chosen)
        used_steps.add(_step_bucket(events_by_id[chosen]))
        used_sources.add(events_by_id[chosen].source_type)

    return selected


def calibrate_llm_tactics(
    raw_tactics: Any,
    *,
    alias_to_pid: dict[str, str],
    confirmed_ids: list[str],
    events_by_id: dict[str, NormalizedEvent],
    rule_hits_by_id: dict[str, list[CandidateHit]],
    ta_evidence_limit: int = 3,
    min_high_prior_conf: float = 0.60,
    min_general_conf: float = 0.72,
) -> dict[str, list[str]]:
    confirmed_set = set(confirmed_ids)
    if not confirmed_set:
        return {}

    rule_tactics: dict[str, list[str]] = defaultdict(list)
    for pid in confirmed_ids:
        for hit in rule_hits_by_id.get(pid, ()):
            for ta in hit.tactics:
                if ta in VALID_ATTACK_V19_TACTICS and pid not in rule_tactics[ta]:
                    rule_tactics[ta].append(pid)

    parsed_entries: list[tuple[str, float, list[str]]] = []
    if isinstance(raw_tactics, list):
        for item in raw_tactics:
            if not isinstance(item, dict):
                continue
            ta = str(item.get("ta") or item.get("tactic") or "").strip().upper()
            if not TACTIC_RE.fullmatch(ta) or ta not in VALID_ATTACK_V19_TACTICS:
                continue
            try:
                conf = float(item.get("confidence", 0.8))
            except (TypeError, ValueError):
                conf = 0.8
            raw_aliases = item.get("evidence_aliases") or item.get("evidence_ids") or []
            if isinstance(raw_aliases, str):
                raw_aliases = [raw_aliases]
            cands: list[str] = []
            if isinstance(raw_aliases, list):
                for tok in raw_aliases:
                    s = str(tok).strip()
                    pid = alias_to_pid.get(s) or alias_to_pid.get(s.upper()) or (s if s in confirmed_set else "")
                    if pid and pid in confirmed_set and pid not in cands:
                        cands.append(pid)
            parsed_entries.append((ta, conf, cands))
    elif isinstance(raw_tactics, dict):
        for raw_ta, raw_aliases in raw_tactics.items():
            ta = str(raw_ta).strip().upper()
            if not TACTIC_RE.fullmatch(ta) or ta not in VALID_ATTACK_V19_TACTICS:
                continue
            items = raw_aliases if isinstance(raw_aliases, list) else [raw_aliases]
            cands = []
            for tok in items:
                s = str(tok).strip()
                pid = alias_to_pid.get(s) or alias_to_pid.get(s.upper()) or (s if s in confirmed_set else "")
                if pid and pid in confirmed_set and pid not in cands:
                    cands.append(pid)
            parsed_entries.append((ta, 0.85, cands))

    non_term_confirmed = [
        pid
        for pid in confirmed_ids
        if pid in events_by_id
        and events_by_id[pid].event_type not in {"eCAR:PROCESS:TERMINATE", "Sysmon:5", "WinSec:4689"}
    ] or confirmed_ids

    out: dict[str, list[str]] = {}
    for ta, conf, llm_cands in parsed_entries:
        has_rule_support = ta in rule_tactics
        threshold = min_high_prior_conf if (ta in HIGH_PRIOR_TACTICS or has_rule_support) else min_general_conf
        if conf < threshold:
            continue
        merged_cands = list(llm_cands)
        for rpid in rule_tactics.get(ta, ()):
            if rpid not in merged_cands:
                merged_cands.append(rpid)
        if not merged_cands:
            if ta in HIGH_PRIOR_TACTICS:
                merged_cands = list(non_term_confirmed[:6])
            else:
                continue
        if ta in HIGH_PRIOR_TACTICS and len(merged_cands) < ta_evidence_limit:
            for pid in non_term_confirmed:
                if pid not in merged_cands:
                    merged_cands.append(pid)
                if len(merged_cands) >= ta_evidence_limit * 2:
                    break
        picked = select_diverse_evidence(
            merged_cands,
            events_by_id=events_by_id,
            fallback_pool=non_term_confirmed,
            limit=ta_evidence_limit,
        )
        if picked:
            out[ta] = picked

    if not out:
        for ta, pids in rule_tactics.items():
            picked = select_diverse_evidence(
                pids,
                events_by_id=events_by_id,
                fallback_pool=non_term_confirmed,
                limit=ta_evidence_limit,
            )
            if picked:
                out[ta] = picked
    if not out and non_term_confirmed:
        out["TA0002"] = select_diverse_evidence(
            non_term_confirmed,
            events_by_id=events_by_id,
            limit=ta_evidence_limit,
        )
    return out


def build_deterministic_tactics(
    confirmed_ids: list[str],
    *,
    events_by_id: dict[str, NormalizedEvent],
    rule_hits_by_id: dict[str, list[CandidateHit]],
    ta_evidence_limit: int = 3,
) -> dict[str, list[str]]:
    if not confirmed_ids:
        return {}
    by_ta: dict[str, list[tuple[float, str]]] = defaultdict(list)
    for pid in confirmed_ids:
        for hit in rule_hits_by_id.get(pid, ()):
            for ta in hit.tactics:
                if ta in VALID_ATTACK_V19_TACTICS:
                    by_ta[ta].append((hit.score, pid))

    out: dict[str, list[str]] = {}
    for ta, scored in sorted(by_ta.items()):
        scored.sort(key=lambda item: (-item[0], item[1]))
        ranked = [pid for _, pid in scored]
        picked = select_diverse_evidence(
            ranked,
            events_by_id=events_by_id,
            limit=ta_evidence_limit,
        )
        if picked:
            out[ta] = picked

    if not out:
        non_term = [
            pid
            for pid in confirmed_ids
            if pid in events_by_id
            and events_by_id[pid].event_type not in {"eCAR:PROCESS:TERMINATE", "Sysmon:5", "WinSec:4689"}
        ] or confirmed_ids
        out["TA0002"] = select_diverse_evidence(
            non_term,
            events_by_id=events_by_id,
            limit=ta_evidence_limit,
        )
    return out
