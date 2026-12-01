"""Host + time-window clustering and precise cross-source record expansion."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from submission_agent.correlator.base import BaseCorrelator, CorrelationIndex
from submission_agent.schema import AttackChain, CandidateHit, NormalizedEvent


class TimelineCorrelator(BaseCorrelator):
    """Clusters detector hits by host/time window and attaches cross-source mirrors."""

    def correlate(
        self,
        hits: list[CandidateHit],
        events_by_id: dict[str, NormalizedEvent],
        index: CorrelationIndex,
        config: dict[str, Any],
    ) -> list[AttackChain]:
        if not hits:
            return []

        time_window = float(config.get("time_window_seconds", 120.0))
        cross_window = float(config.get("cross_source_window_seconds", 5.0))
        expand_cross = bool(config.get("expand_cross_source_exact_pid", True))
        max_expanded = int(config.get("max_expanded_records_per_seed", 6))

        # Deduplicate hits per physical_id while merging tactics and reasons
        hits_by_id: dict[str, list[CandidateHit]] = defaultdict(list)
        for hit in hits:
            hits_by_id[hit.physical_id].append(hit)

        # Group seed IDs by host
        seeds_by_host: dict[str, list[tuple[float, str]]] = defaultdict(list)
        for pid in hits_by_id:
            evt = events_by_id.get(pid)
            host = evt.host if evt else "unknown"
            ts = evt.timestamp if (evt and evt.timestamp is not None) else -1.0
            seeds_by_host[host].append((ts, pid))

        chains: list[AttackChain] = []
        chain_counter = 0

        for host in sorted(seeds_by_host):
            items = sorted(seeds_by_host[host], key=lambda x: x[0])
            clusters: list[list[tuple[float, str]]] = []
            for ts, pid in items:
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
                chain_counter += 1
                seed_ids = [pid for _, pid in cluster]
                member_ids: list[str] = []
                seen_members: set[str] = set()
                tactic_scores: dict[str, dict[str, float]] = defaultdict(dict)
                reasons: list[str] = []
                max_seed_score = 0.0
                valid_timestamps: list[float] = []

                for ts, pid in cluster:
                    if ts >= 0:
                        valid_timestamps.append(ts)
                    if pid not in seen_members:
                        seen_members.add(pid)
                        member_ids.append(pid)

                    pid_hits = hits_by_id[pid]
                    best_pid_score = max(h.score for h in pid_hits)
                    if best_pid_score > max_seed_score:
                        max_seed_score = best_pid_score

                    for h in pid_hits:
                        if h.reason and h.reason not in reasons:
                            reasons.append(h.reason)
                        for ta in h.tactics:
                            prev = tactic_scores[ta].get(pid, 0.0)
                            if h.score > prev:
                                tactic_scores[ta][pid] = h.score

                    # Precise cross-source sibling expansion for high-confidence seeds
                    evt = events_by_id.get(pid)
                    if expand_cross and evt is not None and best_pid_score >= 0.75:
                        siblings = index.find_cross_source_siblings(
                            evt,
                            window_seconds=cross_window,
                            max_results=max_expanded,
                        )
                        for sib in siblings:
                            if sib.physical_id not in seen_members:
                                seen_members.add(sib.physical_id)
                                member_ids.append(sib.physical_id)
                            # Sibling inherits slightly discounted tactic confidence
                            for h in pid_hits:
                                for ta in h.tactics:
                                    sib_score = round(h.score * 0.92, 4)
                                    prev = tactic_scores[ta].get(sib.physical_id, 0.0)
                                    if sib_score > prev:
                                        tactic_scores[ta][sib.physical_id] = sib_score

                # Multi-hit chains get a modest corroboration bonus capped at 1.0
                corroboration_bonus = min(0.12, 0.03 * max(0, len(seed_ids) - 1))
                chain_score = min(1.0, max_seed_score + corroboration_bonus)

                ranked_tactics: dict[str, list[tuple[str, float]]] = {}
                for ta, score_map in tactic_scores.items():
                    ranked_tactics[ta] = sorted(
                        score_map.items(),
                        key=lambda kv: (-kv[1], kv[0]),
                    )

                chains.append(
                    AttackChain(
                        chain_id=f"chain-{chain_counter:03d}",
                        host=host,
                        start_ts=min(valid_timestamps) if valid_timestamps else None,
                        end_ts=max(valid_timestamps) if valid_timestamps else None,
                        score=round(chain_score, 4),
                        seed_ids=seed_ids,
                        member_ids=member_ids,
                        tactic_candidates=ranked_tactics,
                        reasons=reasons[:10],
                    )
                )

        chains.sort(key=lambda c: (-c.score, -len(c.seed_ids), c.chain_id))
        return chains
