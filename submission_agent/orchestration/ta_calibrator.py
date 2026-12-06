from __future__ import annotations

import math
from collections import defaultdict
from typing import Any

from submission_agent.detectors.ta_semantics import (
    build_semantic_ta_pool,
    hit_primary_and_secondary,
)
from submission_agent.schema import (
    TERM_EVENT_TYPES,
    CandidateHit,
    NormalizedEvent,
    ip_class,
    normalize_alias_token,
    path_basename,
)
from submission_agent.validation import TACTIC_RE, VALID_ATTACK_V19_TACTICS

HIGH_PRIOR_TACTICS = frozenset({"TA0002"})
_BACKFILL_EXCLUDED_RULES = frozenset({"RECON_WEB_SCANNER", "C2_SUSPICIOUS_PORT"})
_BACKFILL_MULTI_TA_PRIMARY_RULES = frozenset({"EVASION_DLL_STAGING_SYSTEM"})


def _backfill_strong_anchor_tactics(
    out: dict[str, list[str]],
    *,
    confirmed_ids: list[str],
    events_by_id: dict[str, NormalizedEvent],
    rule_hits_by_id: dict[str, list[CandidateHit]],
    semantic_pool: dict[str, list[str]],
    ta_evidence_limit: int,
    pid_to_cluster: dict[str, str] | None = None,
    llm_zero_vote_tas: set[str] | None = None,
    llm_low_vote_tas: set[str] | None = None,
) -> None:
    strong_by_ta: dict[str, list[tuple[float, str, bool]]] = defaultdict(list)
    for pid in confirmed_ids:
        for hit in rule_hits_by_id.get(pid, ()):
            if hit.score < 0.86 or hit.rule_id in _BACKFILL_EXCLUDED_RULES:
                continue
            if len(hit.tactics) != 1 and hit.rule_id not in _BACKFILL_MULTI_TA_PRIMARY_RULES:
                continue
            prim, _ = hit_primary_and_secondary(hit)
            if prim and prim in VALID_ATTACK_V19_TACTICS:
                strong_by_ta[prim].append((hit.score, pid, len(hit.tactics) == 1))
    for ta, scored in sorted(strong_by_ta.items()):
        if ta in out:
            continue
        scored.sort(key=lambda item: (-item[0], item[1]))
        if llm_zero_vote_tas and ta in llm_zero_vote_tas:
            has_hard_single = any(sc >= 0.95 and single for sc, _, single in scored)
            if not has_hard_single:
                continue
        elif llm_low_vote_tas and ta in llm_low_vote_tas:
            has_strong_single = any(sc >= 0.92 and single for sc, _, single in scored)
            if not has_strong_single:
                continue
        ranked = [pid for _, pid, _ in scored]
        sem_ids = semantic_pool.get(ta, [])
        picked = select_diverse_evidence(
            ranked,
            events_by_id=events_by_id,
            fallback_pool=sem_ids,
            preferred_ids=(set(ranked) | set(sem_ids)) or None,
            pid_to_cluster=pid_to_cluster,
            rule_hits_by_id=rule_hits_by_id,
            ta=ta,
            limit=ta_evidence_limit,
        )
        if picked:
            out[ta] = picked


def _step_bucket(ev: NormalizedEvent) -> tuple[str, str, int]:
    ts_bucket = int((ev.timestamp or 0.0) // 15.0)
    ev_pid_str = str(ev.pid).strip() if ev.pid is not None else ""
    actor = ev_pid_str if ev_pid_str else (ev.uid or ev.actor_id or ev.object_id or ev.physical_id)
    return ((ev.host or "-").lower(), actor, ts_bucket)


def _index_rule_tactics(
    confirmed_ids: list[str],
    rule_hits_by_id: dict[str, list[CandidateHit]],
) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    rule_tactics: dict[str, list[str]] = defaultdict(list)
    primary_rule_tactics: dict[str, list[str]] = defaultdict(list)
    for pid in confirmed_ids:
        for hit in rule_hits_by_id.get(pid, ()):
            prim, secs = hit_primary_and_secondary(hit)
            if prim and prim in VALID_ATTACK_V19_TACTICS:
                if pid not in primary_rule_tactics[prim]:
                    primary_rule_tactics[prim].append(pid)
                if pid not in rule_tactics[prim]:
                    rule_tactics[prim].append(pid)
            for s_ta in secs:
                if s_ta in VALID_ATTACK_V19_TACTICS and pid not in rule_tactics[s_ta]:
                    rule_tactics[s_ta].append(pid)
    return rule_tactics, primary_rule_tactics


def _rank_primary_rule_ids(
    ta: str,
    pids: list[str],
    rule_hits_by_id: dict[str, list[CandidateHit]],
) -> list[str]:
    scored: list[tuple[float, str]] = []
    for pid in pids:
        best = 0.0
        for hit in rule_hits_by_id.get(pid, ()):
            prim, _ = hit_primary_and_secondary(hit)
            if prim == ta and hit.score > best:
                best = hit.score
        scored.append((-best, pid))
    scored.sort(key=lambda item: (item[0], item[1]))
    return [pid for _, pid in scored]


_PROC_CREATE_EQUIV_TYPES = frozenset({"Sysmon:1", "WinSec:4688", "eCAR:PROCESS:CREATE"})
_TA0002_EXEC_FALLBACK_TYPES = frozenset(
    {"eCAR:PROCESS:CREATE", "Sysmon:1", "WinSec:4688", "WinPS:4104", "bash_history", "auditd:EXECVE"}
)
_STRICT_UNANCHORED_TAS = frozenset({"TA0011", "TA0005", "TA0040"})


def _extend_ta_exec_fallback(
    ta: str,
    fallback: list[str],
    *,
    non_term_confirmed: list[str],
    events_by_id: dict[str, NormalizedEvent],
    include_all_non_term: bool,
) -> None:
    if ta == "TA0002":
        seen = set(fallback)
        for npid in non_term_confirmed:
            nev = events_by_id.get(npid)
            if nev is not None and nev.event_type in _TA0002_EXEC_FALLBACK_TYPES and npid not in seen:
                seen.add(npid)
                fallback.append(npid)
    if include_all_non_term:
        fallback.extend(non_term_confirmed)


def _action_equiv_key(ev: NormalizedEvent) -> tuple[str, str, str, str]:
    img = path_basename(ev.image_path)
    if ev.event_type in _PROC_CREATE_EQUIV_TYPES:
        time_or_id = f"t:{int(ev.timestamp // 3.0)}" if ev.timestamp is not None else f"p:{ev.physical_id}"
        return (ev.host.lower(), "PROC_CREATE", img, time_or_id)
    et = ev.event_type or ev.source_type or "-"
    detail_parts: list[str] = []
    if ev.target_path:
        detail_parts.append(ev.target_path.replace("\\", "/").strip().lower()[-80:])
    if ev.dst_ip:
        detail_parts.append(f"{ev.dst_ip.strip().lower()}:{ev.dst_port or 0}")
    elif ev.domain:
        detail_parts.append(ev.domain.strip().lower().rstrip("."))
    if ev.command_line:
        detail_parts.append(" ".join(ev.command_line.strip().lower().split())[:80])
    detail = "|".join(detail_parts) if detail_parts else (ev.summary.strip().lower()[:64] or ev.physical_id)
    time_or_id = f"t:{int(ev.timestamp)}" if ev.timestamp is not None else f"p:{ev.physical_id}"
    return (ev.host.lower(), et, f"{img}|{detail}", time_or_id)


def _mechanism_key(
    pid: str,
    ev: NormalizedEvent,
    rule_hits_by_id: dict[str, list[CandidateHit]] | None,
    ta: str = "",
) -> tuple[str, str, str]:
    hits = rule_hits_by_id.get(pid, ()) if rule_hits_by_id else ()
    r0 = ev.event_type or ev.source_type or "-"
    if hits:
        if ta:
            ta_hits = [h for h in hits if ta in h.tactics or h.primary_tactic == ta]
            pool = ta_hits if ta_hits else hits
        else:
            pool = hits
        best_hit = max(pool, key=lambda h: (h.score, h.rule_id))
        r0 = best_hit.rule_id
    return (ev.host.lower(), path_basename(ev.image_path), r0)


def select_diverse_evidence(
    ranked_ids: list[str],
    *,
    events_by_id: dict[str, NormalizedEvent],
    fallback_pool: list[str] | None = None,
    preferred_ids: set[str] | None = None,
    anchor_ids: set[str] | None = None,
    pid_to_cluster: dict[str, str] | None = None,
    rule_hits_by_id: dict[str, list[CandidateHit]] | None = None,
    ta: str = "",
    limit: int = 3,
    vote_counts: dict[str, int] | None = None,
    vote_scores: dict[str, float] | None = None,
) -> list[str]:
    primary: list[str] = []
    seen: set[str] = set()
    for pid in ranked_ids:
        if pid and pid not in seen and pid in events_by_id:
            seen.add(pid)
            primary.append(pid)

    extras: list[str] = []
    if fallback_pool:
        max_extras = max(limit * 4, 12)
        for pid in fallback_pool:
            if pid and pid not in seen and pid in events_by_id:
                seen.add(pid)
                extras.append(pid)
                if len(extras) >= max_extras:
                    break
        if preferred_ids:
            extras = [pid for pid in extras if pid in preferred_ids] + [
                pid for pid in extras if pid not in preferred_ids
            ]

    if not primary and not extras:
        return []
    if len(primary) + len(extras) <= limit:
        return primary + extras

    max_vc = max((vote_counts.get(p, 0) for p in primary), default=0) if vote_counts else 0
    max_vs = max((vote_scores.get(p, 0.0) for p in primary), default=0.0) if vote_scores else 0.0
    has_vote_signal = max_vc > 0 or max_vs > 0.0

    selected: list[str] = []
    used_steps: set[tuple[str, str, int]] = set()
    used_sources: set[str] = set()
    used_clusters: set[str] = set()
    used_hosts: set[str] = set()
    used_equivs: set[tuple[str, str, str, str]] = set()
    used_mechs: set[tuple[str, str, str]] = set()
    has_anchor = False

    def _record_pick(pid: str) -> None:
        nonlocal has_anchor
        selected.append(pid)
        ev = events_by_id[pid]
        used_steps.add(_step_bucket(ev))
        used_sources.add(ev.source_type)
        if ev.host:
            used_hosts.add(ev.host.lower())
        used_equivs.add(_action_equiv_key(ev))
        used_mechs.add(_mechanism_key(pid, ev, rule_hits_by_id, ta=ta))
        if anchor_ids and pid in anchor_ids:
            has_anchor = True
        cid = pid_to_cluster.get(pid) if pid_to_cluster else None
        if cid:
            used_clusters.add(cid)

    def _fill_from(pool: list[str]) -> None:
        remaining = list(pool)
        while len(selected) < limit and remaining:
            best_idx = 0
            best_gain = -1e9
            for idx, pid in enumerate(remaining):
                ev = events_by_id[pid]
                gain = 0.0
                cid = pid_to_cluster.get(pid) if pid_to_cluster else None
                if has_vote_signal:
                    vc = vote_counts.get(pid, 0) if vote_counts else 0
                    vs = vote_scores.get(pid, 0.0) if vote_scores else 0.0
                    if max_vc > 0:
                        gain += 3.6 * (vc / max_vc)
                    if max_vs > 0.0:
                        gain += 1.2 * (vs / max_vs)
                    if anchor_ids and pid in anchor_ids and (vc > 0 or vs > 0.0):
                        gain += 1.8 if not has_anchor else 0.7
                    div_scale = 1.0 if (max_vc <= 2 or vc >= 2) else (0.45 if vc == 1 else 0.35)
                else:
                    div_scale = 1.0
                    if anchor_ids and pid in anchor_ids:
                        gain += 2.4 if not has_anchor else 0.6
                if ev.event_type in TERM_EVENT_TYPES:
                    div_scale *= 0.25
                if _step_bucket(ev) not in used_steps:
                    gain += 2.4 * div_scale
                if cid and cid not in used_clusters:
                    gain += 2.0 * div_scale
                if ev.source_type not in used_sources:
                    gain += 1.4 * div_scale
                if ev.host and ev.host.lower() not in used_hosts:
                    gain += 0.9 * div_scale
                if ev.event_type not in TERM_EVENT_TYPES:
                    gain += 2.2
                if _mechanism_key(pid, ev, rule_hits_by_id, ta=ta) in used_mechs:
                    gain -= 1.2
                else:
                    gain += 0.8 * div_scale
                if preferred_ids and pid in preferred_ids:
                    gain += 0.3
                if _action_equiv_key(ev) in used_equivs:
                    gain -= 3.5
                gain += max(0.0, 0.30 - 0.03 * idx)
                if gain > best_gain:
                    best_gain = gain
                    best_idx = idx
            _record_pick(remaining.pop(best_idx))

    if primary:
        non_term_indices = [
            idx for idx, pid in enumerate(primary) if events_by_id[pid].event_type not in TERM_EVENT_TYPES
        ]
        first_idx = non_term_indices[0] if non_term_indices else 0
        _record_pick(primary[first_idx])
        rest_primary = primary[:first_idx] + primary[first_idx + 1 :]
        _fill_from(rest_primary)
        if len(selected) < limit and extras:
            _fill_from(extras)
    else:
        _record_pick(extras[0])
        _fill_from(extras[1:])

    return selected


def _resolve_alias_token(
    tok: Any,
    alias_to_pid: dict[str, str],
    confirmed_set: set[str],
) -> str:
    s = str(tok or "").strip()
    if not s:
        return ""
    pid = alias_to_pid.get(s) or alias_to_pid.get(s.upper())
    if not pid:
        norm = normalize_alias_token(s)
        if norm:
            pid = alias_to_pid.get(norm)
    if not pid and s in confirmed_set:
        pid = s
    if pid and pid in confirmed_set:
        return pid
    return ""


def _parse_raw_tactics_entries(
    raw_tactics: Any,
    *,
    alias_to_pid: dict[str, str],
    confirmed_set: set[str],
) -> dict[str, tuple[float, list[str]]]:
    merged: dict[str, tuple[float, list[str]]] = {}

    def _merge(ta: str, conf: float, cands: list[str]) -> None:
        if ta in merged:
            prev_conf, prev_cands = merged[ta]
            combined = list(prev_cands)
            seen = set(combined)
            for pid in cands:
                if pid not in seen:
                    seen.add(pid)
                    combined.append(pid)
            merged[ta] = (max(prev_conf, conf), combined)
        else:
            merged[ta] = (conf, list(cands))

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
            raw_aliases = (
                item.get("evidence_aliases")
                or item.get("evidence_ids")
                or item.get("evidence")
                or []
            )
            if isinstance(raw_aliases, str):
                raw_aliases = [raw_aliases]
            cands: list[str] = []
            if isinstance(raw_aliases, list):
                for tok in raw_aliases:
                    pid = _resolve_alias_token(tok, alias_to_pid, confirmed_set)
                    if pid and pid not in cands:
                        cands.append(pid)
            _merge(ta, conf, cands)
    elif isinstance(raw_tactics, dict):
        for raw_ta, raw_aliases in raw_tactics.items():
            ta = str(raw_ta).strip().upper()
            if not TACTIC_RE.fullmatch(ta) or ta not in VALID_ATTACK_V19_TACTICS:
                continue
            items = raw_aliases if isinstance(raw_aliases, list) else [raw_aliases]
            cands = []
            for tok in items:
                pid = _resolve_alias_token(tok, alias_to_pid, confirmed_set)
                if pid and pid not in cands:
                    cands.append(pid)
            _merge(ta, 0.85, cands)
    return merged


def _fallback_tactics(
    *,
    primary_rule_tactics_map: dict[str, list[str]],
    semantic_pool: dict[str, list[str]],
    non_term_confirmed: list[str],
    events_by_id: dict[str, NormalizedEvent],
    ta_evidence_limit: int,
    pid_to_cluster: dict[str, str] | None = None,
    rule_hits_by_id: dict[str, list[CandidateHit]] | None = None,
) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for ta, pids in primary_rule_tactics_map.items():
        sem_ids = semantic_pool.get(ta, [])
        pref_ids = set(pids) | set(sem_ids)
        picked = select_diverse_evidence(
            pids,
            events_by_id=events_by_id,
            fallback_pool=sem_ids or non_term_confirmed,
            preferred_ids=pref_ids or None,
            pid_to_cluster=pid_to_cluster,
            rule_hits_by_id=rule_hits_by_id,
            ta=ta,
            limit=ta_evidence_limit,
        )
        if picked:
            out[ta] = picked
    if not out and semantic_pool.get("TA0002"):
        exec_ids = semantic_pool["TA0002"]
        out["TA0002"] = select_diverse_evidence(
            exec_ids,
            events_by_id=events_by_id,
            fallback_pool=non_term_confirmed,
            preferred_ids=set(exec_ids),
            pid_to_cluster=pid_to_cluster,
            rule_hits_by_id=rule_hits_by_id,
            ta="TA0002",
            limit=ta_evidence_limit,
        )
    return out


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
    min_unanchored_conf: float = 0.78,
    pid_to_cluster: dict[str, str] | None = None,
) -> dict[str, list[str]]:
    confirmed_set = set(confirmed_ids)
    if not confirmed_set:
        return {}

    rule_tactics, primary_rule_tactics_map = _index_rule_tactics(confirmed_ids, rule_hits_by_id)
    semantic_pool = build_semantic_ta_pool(
        confirmed_ids,
        events_by_id=events_by_id,
        rule_hits_by_id=rule_hits_by_id,
    )
    parsed_map = _parse_raw_tactics_entries(
        raw_tactics,
        alias_to_pid=alias_to_pid,
        confirmed_set=confirmed_set,
    )
    non_term_confirmed = [
        pid
        for pid in confirmed_ids
        if pid in events_by_id and events_by_id[pid].event_type not in TERM_EVENT_TYPES
    ] or confirmed_ids

    out: dict[str, list[str]] = {}
    has_exec_events = bool(semantic_pool.get("TA0002"))
    for ta, (conf, llm_cands) in parsed_map.items():
        has_primary_rule = ta in primary_rule_tactics_map
        has_sem_support = bool(semantic_pool.get(ta))
        is_exec_high_prior = ta in HIGH_PRIOR_TACTICS and has_exec_events
        is_anchored = is_exec_high_prior or has_primary_rule or has_sem_support or (ta in rule_tactics)
        if is_exec_high_prior or has_primary_rule:
            threshold = min_high_prior_conf
        elif has_sem_support or ta in rule_tactics:
            threshold = min_general_conf
        elif ta in _STRICT_UNANCHORED_TAS:
            threshold = max(min_general_conf, min_unanchored_conf, 0.84)
        else:
            threshold = max(min_general_conf, min_unanchored_conf)
        if conf < threshold:
            continue
        if not is_anchored and not any(
            pid in events_by_id and events_by_id[pid].event_type not in TERM_EVENT_TYPES
            for pid in llm_cands
        ):
            continue
        prim_ranked = _rank_primary_rule_ids(ta, primary_rule_tactics_map.get(ta, []), rule_hits_by_id)
        merged_cands = list(llm_cands)
        sem_cands = semantic_pool.get(ta, [])
        if not merged_cands:
            merged_cands = list(prim_ranked) or list(rule_tactics.get(ta, ())) or list(sem_cands[: ta_evidence_limit * 2])
            if not merged_cands and not is_exec_high_prior:
                continue
        fallback = list(prim_ranked) + list(rule_tactics.get(ta, ())) + list(sem_cands)
        _extend_ta_exec_fallback(
            ta,
            fallback,
            non_term_confirmed=non_term_confirmed,
            events_by_id=events_by_id,
            include_all_non_term=is_exec_high_prior,
        )
        pref_ids = set(rule_tactics.get(ta, ())) | set(sem_cands)
        picked = select_diverse_evidence(
            merged_cands,
            events_by_id=events_by_id,
            fallback_pool=fallback,
            preferred_ids=pref_ids or None,
            anchor_ids=set(prim_ranked) or None,
            pid_to_cluster=pid_to_cluster,
            rule_hits_by_id=rule_hits_by_id,
            ta=ta,
            limit=ta_evidence_limit,
        )
        if picked:
            out[ta] = picked

    _backfill_strong_anchor_tactics(
        out,
        confirmed_ids=confirmed_ids,
        events_by_id=events_by_id,
        rule_hits_by_id=rule_hits_by_id,
        semantic_pool=semantic_pool,
        ta_evidence_limit=ta_evidence_limit,
        pid_to_cluster=pid_to_cluster,
    )

    if not out:
        out = _fallback_tactics(
            primary_rule_tactics_map=primary_rule_tactics_map,
            semantic_pool=semantic_pool,
            non_term_confirmed=non_term_confirmed,
            events_by_id=events_by_id,
            ta_evidence_limit=ta_evidence_limit,
            pid_to_cluster=pid_to_cluster,
            rule_hits_by_id=rule_hits_by_id,
        )
    return out


def needs_ta_tiebreak(
    sample_outputs: list[Any],
    *,
    sample_families: list[str],
    alias_to_pid: dict[str, str],
    confirmed_ids: list[str],
    events_by_id: dict[str, NormalizedEvent],
    rule_hits_by_id: dict[str, list[CandidateHit]],
    min_high_prior_conf: float = 0.60,
    min_general_conf: float = 0.72,
    min_unanchored_conf: float = 0.80,
) -> bool:
    if len(sample_outputs) < 2:
        return True
    if len({f for f in sample_families if f and f != "other"}) < 2:
        return True
    confirmed_set = set(confirmed_ids)
    rule_tactics, primary_rule_tactics_map = _index_rule_tactics(confirmed_ids, rule_hits_by_id)
    semantic_pool = build_semantic_ta_pool(
        confirmed_ids,
        events_by_id=events_by_id,
        rule_hits_by_id=rule_hits_by_id,
    )
    has_exec_events = bool(semantic_pool.get("TA0002"))

    filtered_samples: list[dict[str, list[str]]] = []
    for raw in sample_outputs[:2]:
        parsed_map = _parse_raw_tactics_entries(
            raw,
            alias_to_pid=alias_to_pid,
            confirmed_set=confirmed_set,
        )
        kept: dict[str, list[str]] = {}
        for ta, (conf, llm_cands) in parsed_map.items():
            has_primary_rule = ta in primary_rule_tactics_map
            has_rule_support = ta in rule_tactics
            is_exec_high_prior = ta in HIGH_PRIOR_TACTICS and has_exec_events
            has_support = is_exec_high_prior or has_rule_support or bool(semantic_pool.get(ta))
            if not is_exec_high_prior and not llm_cands and not has_rule_support:
                continue
            if has_primary_rule or is_exec_high_prior:
                min_vote_conf = min_high_prior_conf
            elif has_support:
                min_vote_conf = min_general_conf
            elif ta in _STRICT_UNANCHORED_TAS:
                min_vote_conf = max(min_general_conf, min_unanchored_conf, 0.84)
            else:
                min_vote_conf = max(min_general_conf, min_unanchored_conf)
            if conf < min_vote_conf and not has_primary_rule:
                continue
            kept[ta] = llm_cands
        filtered_samples.append(kept)

    f0, f1 = filtered_samples[0], filtered_samples[1]
    if set(f0.keys()) != set(f1.keys()):
        return True

    for ta in f0:
        has_exec_anchor = ta in HIGH_PRIOR_TACTICS and has_exec_events
        has_support = has_exec_anchor or (ta in rule_tactics) or bool(semantic_pool.get(ta))
        if has_support or ta not in _STRICT_UNANCHORED_TAS:
            continue
        eq_0 = {
            _action_equiv_key(events_by_id[pid])
            for pid in f0[ta]
            if pid in events_by_id and events_by_id[pid].event_type not in TERM_EVENT_TYPES
        }
        eq_1 = {
            _action_equiv_key(events_by_id[pid])
            for pid in f1[ta]
            if pid in events_by_id and events_by_id[pid].event_type not in TERM_EVENT_TYPES
        }
        if not (eq_0 & eq_1):
            return True
    return False


def aggregate_voted_tactics(
    sample_outputs: list[Any],
    *,
    alias_to_pid: dict[str, str],
    confirmed_ids: list[str],
    events_by_id: dict[str, NormalizedEvent],
    rule_hits_by_id: dict[str, list[CandidateHit]],
    ta_evidence_limit: int = 3,
    min_high_prior_conf: float = 0.60,
    min_general_conf: float = 0.72,
    min_unanchored_conf: float = 0.80,
    pid_to_cluster: dict[str, str] | None = None,
    sample_families: list[str] | None = None,
) -> dict[str, list[str]]:
    confirmed_set = set(confirmed_ids)
    if not confirmed_set:
        return {}
    if not sample_outputs:
        return build_deterministic_tactics(
            confirmed_ids,
            events_by_id=events_by_id,
            rule_hits_by_id=rule_hits_by_id,
            ta_evidence_limit=ta_evidence_limit,
            pid_to_cluster=pid_to_cluster,
        )
    if len(sample_outputs) == 1:
        return calibrate_llm_tactics(
            sample_outputs[0],
            alias_to_pid=alias_to_pid,
            confirmed_ids=confirmed_ids,
            events_by_id=events_by_id,
            rule_hits_by_id=rule_hits_by_id,
            ta_evidence_limit=ta_evidence_limit,
            min_high_prior_conf=min_high_prior_conf,
            min_general_conf=min_general_conf,
            min_unanchored_conf=min_unanchored_conf,
            pid_to_cluster=pid_to_cluster,
        )

    rule_tactics, primary_rule_tactics_map = _index_rule_tactics(confirmed_ids, rule_hits_by_id)
    semantic_pool = build_semantic_ta_pool(
        confirmed_ids,
        events_by_id=events_by_id,
        rule_hits_by_id=rule_hits_by_id,
    )
    non_term_confirmed = [
        pid
        for pid in confirmed_ids
        if pid in events_by_id and events_by_id[pid].event_type not in TERM_EVENT_TYPES
    ] or confirmed_ids

    n_samples = len(sample_outputs)
    ta_votes: dict[str, int] = defaultdict(int)
    ta_high_conf_votes: dict[str, int] = defaultdict(int)
    ta_confs: dict[str, list[float]] = defaultdict(list)
    ta_families: dict[str, set[str]] = defaultdict(set)
    borda_scores: dict[str, dict[str, float]] = defaultdict(lambda: defaultdict(float))
    pid_mentions: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    non_term_equiv_mentions: dict[str, dict[tuple[str, str, str, str], int]] = defaultdict(lambda: defaultdict(int))
    non_term_cluster_mentions: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    unanchored_conf = max(min_general_conf, min_unanchored_conf)
    has_exec_events = bool(semantic_pool.get("TA0002"))
    has_confirmed_proc_exec = any(
        pid in events_by_id and events_by_id[pid].event_type in _TA0002_EXEC_FALLBACK_TYPES
        for pid in non_term_confirmed
    )
    has_family_info = len({f for f in (sample_families or ()) if f and f != "other"}) >= 2

    for s_idx, raw in enumerate(sample_outputs):
        s_fam = sample_families[s_idx] if (sample_families and s_idx < len(sample_families)) else ""
        parsed_map = _parse_raw_tactics_entries(
            raw,
            alias_to_pid=alias_to_pid,
            confirmed_set=confirmed_set,
        )
        for ta, (conf, llm_cands) in parsed_map.items():
            has_primary_rule = ta in primary_rule_tactics_map
            has_rule_support = ta in rule_tactics
            is_exec_high_prior = ta in HIGH_PRIOR_TACTICS and has_exec_events
            if not is_exec_high_prior and not llm_cands and not has_rule_support:
                continue
            min_vote_conf = min_high_prior_conf if (has_primary_rule or is_exec_high_prior) else min_general_conf
            if conf < min_vote_conf and not has_primary_rule:
                continue
            ta_votes[ta] += 1
            ta_confs[ta].append(conf)
            if s_fam:
                ta_families[ta].add(s_fam)
            if conf >= unanchored_conf:
                ta_high_conf_votes[ta] += 1
            seen_non_term_equivs: set[tuple[str, str, str, str]] = set()
            seen_non_term_clusters: set[str] = set()
            for rank, pid in enumerate(llm_cands):
                weight = 3.0 if rank == 0 else (2.0 if rank == 1 else (1.0 if rank == 2 else 0.5))
                borda_scores[ta][pid] += weight
                pid_mentions[ta][pid] += 1
                ev_obj = events_by_id.get(pid)
                if ev_obj is not None and ev_obj.event_type not in TERM_EVENT_TYPES:
                    eq_k = _action_equiv_key(ev_obj)
                    if eq_k not in seen_non_term_equivs:
                        seen_non_term_equivs.add(eq_k)
                        non_term_equiv_mentions[ta][eq_k] += 1
                    cid = pid_to_cluster.get(pid) if pid_to_cluster else None
                    if cid and cid not in seen_non_term_clusters:
                        seen_non_term_clusters.add(cid)
                        non_term_cluster_mentions[ta][cid] += 1

    rule_vote_thresh = max(2, math.ceil(n_samples * 0.4))
    general_vote_thresh = max(2, math.ceil(n_samples * 0.6))
    unanchored_vote_thresh = 2 if n_samples <= 3 else 4

    out: dict[str, list[str]] = {}
    for ta, votes in sorted(ta_votes.items(), key=lambda item: (-item[1], item[0])):
        has_primary_rule = ta in primary_rule_tactics_map
        has_exec_anchor = ta in HIGH_PRIOR_TACTICS and has_exec_events
        has_support = (
            has_exec_anchor
            or (ta == "TA0002" and has_confirmed_proc_exec)
            or ta in rule_tactics
            or bool(semantic_pool.get(ta))
        )
        confs_list = ta_confs.get(ta, [])
        avg_conf = sum(confs_list) / len(confs_list) if confs_list else 0.0
        max_same_non_term = max(non_term_equiv_mentions.get(ta, {}).values(), default=0)
        max_same_cluster_non_term = max(non_term_cluster_mentions.get(ta, {}).values(), default=0)
        has_non_term_evidence = max_same_non_term >= 1
        high_conf_votes = ta_high_conf_votes.get(ta, 0)
        distinct_fams = len(ta_families.get(ta, ()))
        cross_family_ok = (not has_family_info) or (distinct_fams >= 2)
        has_focused_model_consensus = (
            n_samples >= 4
            and votes >= 3
            and avg_conf >= 0.82
            and cross_family_ok
            and (max_same_non_term >= 2 or max_same_cluster_non_term >= 2)
        )
        if has_primary_rule or has_exec_anchor:
            passed = votes >= rule_vote_thresh or (n_samples in {2, 3} and votes == 1 and avg_conf >= 0.82)
        elif has_support:
            has_hard_support = (
                ta in rule_tactics
                or has_exec_anchor
                or (ta == "TA0002" and has_confirmed_proc_exec)
            )
            passed = votes >= general_vote_thresh and (
                has_hard_support or n_samples < 4 or cross_family_ok
            )
        elif ta in _STRICT_UNANCHORED_TAS:
            strict_vote_req = 3 if n_samples >= 4 else unanchored_vote_thresh
            passed = (
                high_conf_votes >= strict_vote_req
                and cross_family_ok
                and has_non_term_evidence
                and avg_conf >= 0.84
                and (max_same_non_term >= 2 or max_same_cluster_non_term >= 2)
            )
        else:
            passed = (
                high_conf_votes >= unanchored_vote_thresh
                and cross_family_ok
                and has_non_term_evidence
            ) or has_focused_model_consensus
        if not passed:
            continue
        prim_ranked = _rank_primary_rule_ids(ta, primary_rule_tactics_map.get(ta, []), rule_hits_by_id)
        prim_set = set(prim_ranked)
        rule_set = set(rule_tactics.get(ta, ()))
        sem_cands = semantic_pool.get(ta, [])
        sem_set = set(sem_cands)
        pref_ids = rule_set | sem_set
        scores_map = borda_scores[ta]
        mentions_map = pid_mentions[ta]
        ranked_llm = sorted(
            scores_map.keys(),
            key=lambda pid: (
                1 if (pid in events_by_id and events_by_id[pid].event_type in TERM_EVENT_TYPES) else 0,
                -(
                    mentions_map[pid]
                    + (0.35 if pid in prim_set else (0.15 if pid in rule_set else (0.10 if pid in sem_set else 0.0)))
                ),
                -scores_map[pid],
                0 if pid in prim_set else 1,
                0 if pid in rule_set else 1,
                0 if pid in sem_set else 1,
                pid,
            ),
        )
        primary_cands = list(ranked_llm)
        fallback = list(prim_ranked) + list(rule_tactics.get(ta, ())) + list(sem_cands)
        if not primary_cands:
            primary_cands = list(prim_ranked) or list(rule_tactics.get(ta, ())) or list(sem_cands[: ta_evidence_limit * 2])
            if not primary_cands and not has_exec_anchor:
                continue
        _extend_ta_exec_fallback(
            ta,
            fallback,
            non_term_confirmed=non_term_confirmed,
            events_by_id=events_by_id,
            include_all_non_term=has_exec_anchor,
        )
        picked = select_diverse_evidence(
            primary_cands,
            events_by_id=events_by_id,
            fallback_pool=fallback,
            preferred_ids=pref_ids or None,
            anchor_ids=prim_set or None,
            pid_to_cluster=pid_to_cluster,
            rule_hits_by_id=rule_hits_by_id,
            ta=ta,
            limit=ta_evidence_limit,
            vote_counts=mentions_map if ranked_llm else None,
            vote_scores=scores_map if ranked_llm else None,
        )
        if picked:
            out[ta] = picked

    llm_zero_vote_tas = {ta for ta in rule_tactics if ta_votes.get(ta, 0) == 0} if n_samples >= 3 else None
    llm_low_vote_tas = {ta for ta in rule_tactics if ta_votes.get(ta, 0) <= 1} if n_samples >= 3 else None
    _backfill_strong_anchor_tactics(
        out,
        confirmed_ids=confirmed_ids,
        events_by_id=events_by_id,
        rule_hits_by_id=rule_hits_by_id,
        semantic_pool=semantic_pool,
        ta_evidence_limit=ta_evidence_limit,
        pid_to_cluster=pid_to_cluster,
        llm_zero_vote_tas=llm_zero_vote_tas,
        llm_low_vote_tas=llm_low_vote_tas,
    )

    if not out:
        out = _fallback_tactics(
            primary_rule_tactics_map=primary_rule_tactics_map,
            semantic_pool=semantic_pool,
            non_term_confirmed=non_term_confirmed,
            events_by_id=events_by_id,
            ta_evidence_limit=ta_evidence_limit,
            pid_to_cluster=pid_to_cluster,
            rule_hits_by_id=rule_hits_by_id,
        )
    return out


def _has_strong_deterministic_ta(
    ta: str,
    cands: list[str],
    events_by_id: dict[str, NormalizedEvent],
    rule_hits_by_id: dict[str, list[CandidateHit]],
) -> bool:
    if ta == "TA0001":
        return any(
            (
                events_by_id[pid].source_type == "syslog"
                and events_by_id[pid].action.lower() == "sshd"
                and ip_class(events_by_id[pid].src_ip) == "ext"
            )
            or events_by_id[pid].source_type == "zeek_smtp"
            or events_by_id[pid].event_type in {"WinApp:1040", "WinApp:1042"}
            or any(h.rule_id.startswith("INIT_") for h in rule_hits_by_id.get(pid, ()))
            for pid in cands
            if pid in events_by_id
        )
    if ta == "TA0003":
        return any(
            (
                events_by_id[pid].event_type
                in {"WinSec:4698", "WinSys:7045", "WinSec:4697", "WinWMI:5861", "Sysmon:19", "Sysmon:20", "Sysmon:21"}
                or any(h.rule_id.startswith("PERSIST_") for h in rule_hits_by_id.get(pid, ()))
                or any(
                    k in f"{events_by_id[pid].target_path} {events_by_id[pid].command_line}".lower()
                    for k in (
                        "/etc/cron",
                        "/var/spool/cron",
                        "/etc/systemd/system/",
                        ".bashrc",
                        ".profile",
                        "authorized_keys",
                        "/etc/rc.local",
                    )
                )
            )
            for pid in cands
            if pid in events_by_id
        )
    if ta == "TA0004":
        return any(
            events_by_id[pid].event_type in {"WinSec:4728", "WinSec:4732", "WinSec:4756"}
            or any(h.rule_id.startswith(("PRIVESC_", "PRIV_")) for h in rule_hits_by_id.get(pid, ()))
            or path_basename(events_by_id[pid].image_path)
            in {"fodhelper.exe", "eventvwr.exe", "computerdefaults.exe", "sdclt.exe", "slui.exe"}
            or any(
                k in (events_by_id[pid].command_line or "").lower()
                for k in (
                    "chmod +s",
                    "chmod u+s",
                    "/etc/sudoers",
                    "binpath=",
                    "getsystem",
                    "token::elevate",
                    "ms-settings\\shell\\open\\command",
                )
            )
            or (
                events_by_id[pid].event_type == "WinSec:5136"
                and (
                    "adminsdholder"
                    in str(events_by_id[pid].extra.get("ObjectDN") or events_by_id[pid].target_path or "").lower()
                    or str(events_by_id[pid].extra.get("AttributeLDAPDisplayName") or "").strip().lower()
                    in {"msds-allowedtoactonbehalfofotheridentity", "gpcfilesyspath", "gplink"}
                )
            )
            for pid in cands
            if pid in events_by_id
        )
    if ta == "TA0005":
        return any(
            events_by_id[pid].event_type in {"Sysmon:8", "eCAR:THREAD:REMOTE_CREATE"}
            or any(
                h.rule_id.startswith("EVASION_")
                or h.rule_id in {"EXEC_LOLBIN_PROXY", "STEALTH_ARTIFACT_WIPE"}
                for h in rule_hits_by_id.get(pid, ())
            )
            or path_basename(events_by_id[pid].image_path)
            in {"mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe"}
            or any(
                k in (events_by_id[pid].command_line or "").lower()
                for k in (
                    "amsi",
                    "etweventwrite",
                    "virtualalloc",
                    "reflectivepe",
                    "history -c",
                    "unset histfile",
                    "shred",
                    "mshta ",
                    "rundll32 ",
                    "regsvr32 ",
                    "certutil ",
                )
            )
            for pid in cands
            if pid in events_by_id
        )
    if ta == "TA0007":
        return any(
            any(k in (events_by_id[pid].command_line or "").lower() for k in ("whoami", "nltest", "systeminfo", "net group", "net user", "dsquery", "dir /s", "find /"))
            for pid in cands
            if pid in events_by_id
        )
    if ta == "TA0008":
        return any(
            events_by_id[pid].event_type in {"WinSec:5145", "WinSec:4648"}
            or events_by_id[pid].source_type in {"zeek_smb_files", "zeek_smb_mapping"}
            or any(
                h.rule_id
                in {
                    "LATERAL_REMOTE_EXEC",
                    "LATERAL_WINRM_SESSION",
                    "LATERAL_SMB_ADMIN_SHARE",
                    "LATERAL_WMI_WINRM_CHILD",
                    "LATERAL_NAMED_PIPE",
                    "LATERAL_DCERPC_REMOTE_EXEC",
                    "LATERAL_DCOM_CHILD",
                }
                for h in rule_hits_by_id.get(pid, ())
            )
            or any(k in (events_by_id[pid].command_line or "").lower() for k in ("invoke-command", "enter-pssession", "psexec", "wmic /node:"))
            for pid in cands
            if pid in events_by_id
        )
    if ta == "TA0009":
        return any(
            any(k in (events_by_id[pid].command_line or "").lower() for k in ("makecab", "compress-archive", "tar ", "zip ", "7z ", "mysqldump", "pg_dump"))
            for pid in cands
            if pid in events_by_id
        )
    if ta == "TA0011":
        return any(
            events_by_id[pid].source_type in {"zeek_x509", "zeek_http"}
            or (events_by_id[pid].source_type == "zeek_ssl" and ip_class(events_by_id[pid].dst_ip) == "ext" and not events_by_id[pid].domain)
            or events_by_id[pid].event_type == "WinBits:59"
            or any(h.rule_id.startswith("C2_") for h in rule_hits_by_id.get(pid, ()))
            for pid in cands
            if pid in events_by_id
        )
    if ta == "TA0112":
        return any(
            events_by_id[pid].event_type in {"WinSec:1102", "WinDef:5001"}
            or (
                events_by_id[pid].event_type == "Sysmon:4"
                and str(events_by_id[pid].extra.get("State", "")).strip().lower() == "stopped"
            )
            or any(k in (events_by_id[pid].command_line or "").lower() for k in ("wevtutil cl", "ufw disable", "iptables -f", "auditctl -d"))
            for pid in cands
            if pid in events_by_id
        )
    return False


def build_deterministic_tactics(
    confirmed_ids: list[str],
    *,
    events_by_id: dict[str, NormalizedEvent],
    rule_hits_by_id: dict[str, list[CandidateHit]],
    ta_evidence_limit: int = 3,
    pid_to_cluster: dict[str, str] | None = None,
) -> dict[str, list[str]]:
    if not confirmed_ids:
        return {}
    by_ta: dict[str, list[tuple[float, str]]] = defaultdict(list)
    for pid in confirmed_ids:
        for hit in rule_hits_by_id.get(pid, ()):
            prim, _ = hit_primary_and_secondary(hit)
            if prim and prim in VALID_ATTACK_V19_TACTICS:
                by_ta[prim].append((hit.score, pid))

    semantic_pool = build_semantic_ta_pool(
        confirmed_ids,
        events_by_id=events_by_id,
        rule_hits_by_id=rule_hits_by_id,
    )

    out: dict[str, list[str]] = {}
    for ta, scored in sorted(by_ta.items()):
        scored.sort(key=lambda item: (-item[0], item[1]))
        ranked = [pid for _, pid in scored]
        sem_ids = semantic_pool.get(ta, [])
        picked = select_diverse_evidence(
            ranked,
            events_by_id=events_by_id,
            fallback_pool=sem_ids,
            preferred_ids=(set(ranked) | set(sem_ids)) or None,
            pid_to_cluster=pid_to_cluster,
            rule_hits_by_id=rule_hits_by_id,
            ta=ta,
            limit=ta_evidence_limit,
        )
        if picked:
            out[ta] = picked

    for ta in ("TA0002", "TA0001", "TA0003", "TA0004", "TA0005", "TA0007", "TA0008", "TA0009", "TA0011", "TA0112"):
        if ta in out:
            continue
        cands = semantic_pool.get(ta)
        if not cands:
            continue
        if ta == "TA0002" or _has_strong_deterministic_ta(ta, cands, events_by_id, rule_hits_by_id):
            picked = select_diverse_evidence(
                cands,
                events_by_id=events_by_id,
                preferred_ids=set(cands),
                pid_to_cluster=pid_to_cluster,
                rule_hits_by_id=rule_hits_by_id,
                ta=ta,
                limit=ta_evidence_limit,
            )
            if picked:
                out[ta] = picked

    return out
