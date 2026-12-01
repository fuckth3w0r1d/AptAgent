"""Provenance-aware attack chain correlator backed by ``ForensicStore``.

Expands high-confidence detector seeds along real forensic edges:
  - Process tree (``pid <-> ppid``) and process lifecycle (create -> load/file/flow -> terminate)
  - Cross-source sibling records (eCAR <-> Sysmon <-> WinSec <-> Syslog)
  - Host-to-network flow correlation (``eCAR:FLOW:CONNECT`` <-> Zeek ``conn/ssl/files/x509``)
  - Immediately preceding interactive user login on the same host & user
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from submission_agent.schema import AttackChain, CandidateHit, NormalizedEvent
from submission_agent.store import ForensicStore


class ProvenanceCorrelator:
    """Builds cohesive, high-precision ``AttackChain`` objects using ``ForensicStore``."""

    def correlate(
        self,
        hits: list[CandidateHit],
        store: ForensicStore,
        config: dict[str, Any],
    ) -> list[AttackChain]:
        if not hits:
            return []

        time_window = float(config.get("time_window_seconds", 300.0))
        cross_window = float(config.get("cross_source_window_seconds", 5.0))
        expand_tree = bool(config.get("expand_process_tree", True))
        expand_login = bool(config.get("expand_preceding_login", True))
        tree_min_score = float(config.get("tree_expansion_min_score", 0.80))
        max_tree_events = int(config.get("max_tree_events_per_seed", 40))

        hits_by_id: dict[str, list[CandidateHit]] = defaultdict(list)
        for hit in hits:
            hits_by_id[hit.physical_id].append(hit)

        seed_events = store.get_events_by_ids(hits_by_id.keys())

        # Group seeds by host and temporal cluster
        by_host: dict[str, list[tuple[float, str]]] = defaultdict(list)
        for pid in hits_by_id:
            evt = seed_events.get(pid)
            host = evt.host if evt else "unknown"
            ts = evt.timestamp if (evt and evt.timestamp is not None) else -1.0
            by_host[host].append((ts, pid))

        chains: list[AttackChain] = []
        chain_idx = 0

        for host in sorted(by_host):
            ordered = sorted(by_host[host], key=lambda pair: pair[0])
            clusters: list[list[tuple[float, str]]] = []
            for ts, pid in ordered:
                if not clusters:
                    clusters.append([(ts, pid)])
                    continue
                prev_ts = clusters[-1][-1][0]
                if (ts >= 0 and prev_ts >= 0 and (ts - prev_ts) <= time_window) or (
                    ts < 0 and prev_ts < 0
                ):
                    clusters[-1].append((ts, pid))
                else:
                    clusters.append([(ts, pid)])

            for cluster in clusters:
                chain_idx += 1
                seed_ids = [pid for _, pid in cluster]
                member_ids: list[str] = []
                seen_members: set[str] = set()
                tactic_scores: dict[str, dict[str, float]] = defaultdict(dict)
                reasons: list[str] = []
                max_seed_score = 0.0
                timestamps: list[float] = []
                expanded_pids: set[str] = set()
                first_user_seed: tuple[float, str] | None = None

                def _add_member(
                    eid: str,
                    inherited_hits: list[CandidateHit],
                    decay: float = 1.0,
                    _seen: set[str] = seen_members,
                    _members: list[str] = member_ids,
                    _tactics: dict[str, dict[str, float]] = tactic_scores,
                ) -> None:
                    if eid not in _seen:
                        _seen.add(eid)
                        _members.append(eid)
                    for ih in inherited_hits:
                        for ta in ih.tactics:
                            s = round(ih.score * decay, 4)
                            if s > _tactics[ta].get(eid, 0.0):
                                _tactics[ta][eid] = s

                for ts, pid in cluster:
                    if ts >= 0:
                        timestamps.append(ts)
                    pid_hits = hits_by_id[pid]
                    best_score = max(h.score for h in pid_hits)
                    if best_score > max_seed_score:
                        max_seed_score = best_score
                    for h in pid_hits:
                        if h.reason and h.reason not in reasons:
                            reasons.append(h.reason)
                    _add_member(pid, pid_hits, decay=1.0)

                    evt = seed_events.get(pid)
                    if evt is None:
                        continue

                    if (
                        evt.user
                        and evt.user.lower() not in {"system", "root", "local service", "network service"}
                        and evt.timestamp is not None
                        and (first_user_seed is None or evt.timestamp < first_user_seed[0])
                    ):
                        first_user_seed = (evt.timestamp, evt.user)

                    # 1. Cross-source sibling expansion (eCAR <-> Sysmon <-> WinSec <-> Zeek)
                    if best_score >= 0.75:
                        siblings = store.query_cross_source_siblings(
                            evt,
                            window_seconds=cross_window,
                            limit=8,
                        )
                        for sib in siblings:
                            _add_member(sib.physical_id, pid_hits, decay=0.94)

                    # 2. Process-tree expansion for high-confidence seeds
                    if (
                        expand_tree
                        and best_score >= tree_min_score
                        and evt.host
                        and evt.pid
                        and evt.pid not in expanded_pids
                    ):
                        expanded_pids.add(evt.pid)
                        tree_events = store.query_process_tree(
                            evt.host,
                            evt.pid,
                            anchor_ts=evt.timestamp,
                            max_depth=3,
                            max_events=max_tree_events,
                        )
                        for tevt in tree_events:
                            _add_member(tevt.physical_id, pid_hits, decay=0.88)
                            # Also attach cross-source network/Zeek records for any FLOW event in the tree
                            if tevt.dst_ip:
                                for nsib in store.query_cross_source_siblings(
                                    tevt,
                                    window_seconds=cross_window,
                                    limit=6,
                                ):
                                    _add_member(nsib.physical_id, pid_hits, decay=0.85)

                # 3. Attach immediately preceding user login if high-confidence user chain
                if expand_login and max_seed_score >= tree_min_score and first_user_seed is not None:
                    first_ts, user_name = first_user_seed
                    short_user = user_name.split("\\")[-1]
                    nearby = store.query_host_timeline(
                        host,
                        first_ts - 60.0,
                        window_seconds=65.0,
                        user=short_user,
                        limit=30,
                    )
                    login_events = [
                        e
                        for e in nearby
                        if (
                            e.timestamp is not None
                            and e.timestamp <= first_ts
                            and _is_login_event(e)
                        )
                    ]
                    for levt in login_events[-2:]:
                        if levt.physical_id not in seen_members:
                            seen_members.add(levt.physical_id)
                            member_ids.insert(0, levt.physical_id)

                corroboration_bonus = min(0.12, 0.03 * max(0, len(seed_ids) - 1))
                chain_score = min(1.0, max_seed_score + corroboration_bonus)

                ranked_tactics: dict[str, list[tuple[str, float]]] = {
                    ta: sorted(score_map.items(), key=lambda kv: (-kv[1], kv[0]))
                    for ta, score_map in tactic_scores.items()
                }
                chains.append(
                    AttackChain(
                        chain_id=f"chain-{chain_idx:03d}",
                        host=host,
                        start_ts=min(timestamps) if timestamps else None,
                        end_ts=max(timestamps) if timestamps else None,
                        score=round(chain_score, 4),
                        seed_ids=seed_ids,
                        member_ids=member_ids,
                        tactic_candidates=ranked_tactics,
                        reasons=reasons[:10],
                    )
                )

        chains.sort(key=lambda c: (-c.score, -len(c.seed_ids), c.chain_id))
        return chains


def _is_login_event(event: NormalizedEvent) -> bool:
    et = event.event_type.lower()
    if "user_session:login" in et or et == "winsec:4624":
        return True
    return event.source_type == "syslog" and "session opened" in event.summary.lower()
