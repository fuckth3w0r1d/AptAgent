from __future__ import annotations

from submission_agent.graph import EntityCluster, ScenarioEntityGraph


def cap_physical_ids(
    *,
    graph: ScenarioEntityGraph,
    clusters: list[EntityCluster],
    excluded_pids: set[str],
    extra_ids: list[str],
    must_keep_ids: list[str],
    max_physical_ids: int,
) -> list[str]:
    ordered_all: list[str] = []
    seen_all: set[str] = set()
    per_cluster_ids: list[list[str]] = []
    for c in clusters:
        c_ids = [pid for pid in c.event_ids if pid not in excluded_pids]
        per_cluster_ids.append(c_ids)
        for pid in c_ids:
            if pid not in seen_all:
                seen_all.add(pid)
                ordered_all.append(pid)
    for pid in extra_ids:
        if pid not in excluded_pids and pid not in seen_all:
            seen_all.add(pid)
            ordered_all.append(pid)

    kept_ids, pruned_hosts = graph.host_cohesion_filter(ordered_all)
    if pruned_hosts:
        ordered_all = kept_ids
        seen_all = set(kept_ids)
        per_cluster_ids = [[pid for pid in c_ids if pid in seen_all] for c_ids in per_cluster_ids]
        extra_ids = [pid for pid in extra_ids if pid in seen_all]

    if len(ordered_all) <= max_physical_ids:
        return ordered_all

    selected: list[str] = []
    chosen_set: set[str] = set()

    def _take(pid: str) -> bool:
        if len(selected) >= max_physical_ids:
            return False
        if pid in seen_all and pid not in chosen_set:
            chosen_set.add(pid)
            selected.append(pid)
        return len(selected) < max_physical_ids

    for pid in must_keep_ids:
        if not _take(pid):
            break

    for c, c_ids in zip(clusters, per_cluster_ids, strict=False):
        seed_set = set(c.seed_ids)
        for pid in c_ids:
            if (pid in seed_set or pid in graph.rule_hits_by_id) and not _take(pid):
                break
        if len(selected) >= max_physical_ids:
            break

    if len(selected) < max_physical_ids:
        cursors = [0] * len(per_cluster_ids)
        progressed = True
        while len(selected) < max_physical_ids and progressed:
            progressed = False
            for idx, c_ids in enumerate(per_cluster_ids):
                while cursors[idx] < len(c_ids):
                    pid = c_ids[cursors[idx]]
                    cursors[idx] += 1
                    if pid not in chosen_set:
                        _take(pid)
                        progressed = True
                        break
                if len(selected) >= max_physical_ids:
                    break

    if len(selected) < max_physical_ids:
        for pid in extra_ids:
            if not _take(pid):
                break

    return [pid for pid in ordered_all if pid in chosen_set]
