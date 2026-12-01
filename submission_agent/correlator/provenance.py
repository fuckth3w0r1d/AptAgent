from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from typing import Any

from submission_agent.parsers.common import normalize_host
from submission_agent.schema import AttackChain, CandidateHit, NormalizedEvent
from submission_agent.store import ForensicStore

_DROPPED_EXEC_EXTS = (".dll", ".exe", ".sys", ".ps1", ".sh", ".py", ".jar", ".bat", ".vbs")
_UNIX_SHELL_NAMES = {"bash", "sh", "dash", "zsh"}
_LATERAL_PORTS = {"22", "80", "135", "443", "445", "3389", "5985", "5986", "8080", "8443"}
_EXEC_PATH_EXTRACT_RE = re.compile(
    r"([A-Za-z]:\\[^\s\"'<>|]+?\.(?:exe|dll|ps1|bat|vbs|sys|jar)|/(?:tmp|var/tmp|dev/shm|opt|usr/local/bin|home|root)/[^\s\"'<>|]+)",
    re.IGNORECASE,
)


class ProvenanceCorrelator:
    def correlate(
        self,
        hits: list[CandidateHit],
        store: ForensicStore,
        config: dict[str, Any],
    ) -> list[AttackChain]:
        if not hits:
            return []

        time_window = float(config.get("time_window_seconds", 2400.0))
        cross_window = float(config.get("cross_source_window_seconds", 5.0))
        expand_tree = bool(config.get("expand_process_tree", True))
        expand_file_consumers = bool(config.get("expand_file_consumers", True))
        expand_login = bool(config.get("expand_preceding_login", True))
        expand_cross_host = bool(config.get("expand_cross_host", True))
        expand_implicit = bool(config.get("expand_implicit_bridges", True))
        tree_min_score = float(config.get("tree_expansion_min_score", 0.80))
        max_tree_events = int(config.get("max_tree_events_per_seed", 40))

        host_ip_map = store.get_host_ip_map() if expand_cross_host else {"host_to_ips": {}, "ip_to_host": {}}
        ip_to_host: dict[str, str] = host_ip_map.get("ip_to_host", {})
        known_hosts = set(host_ip_map.get("host_to_ips", {}).keys())

        hits_by_id: dict[str, list[CandidateHit]] = defaultdict(list)
        for hit in hits:
            hits_by_id[hit.physical_id].append(hit)

        seed_events = store.get_events_by_ids(hits_by_id.keys())

        by_host: dict[str, list[tuple[float, str]]] = defaultdict(list)
        for pid in hits_by_id:
            evt = seed_events.get(pid)
            host = evt.host if evt else "unknown"
            ts = evt.timestamp if (evt and evt.timestamp is not None) else -1.0
            by_host[host].append((ts, pid))

        raw_chains: list[AttackChain] = []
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
                chain_hosts: list[str] = [host] if host else []
                expanded_host_pids: set[tuple[str, str]] = set()
                dropped_files: list[tuple[str, str, float, list[CandidateHit]]] = []
                consumer_read_files: list[tuple[str, str, float, str, list[CandidateHit]]] = []
                lateral_hops: list[tuple[str, str, float, list[CandidateHit]]] = []
                inbound_hops: list[tuple[str, str, float, list[CandidateHit]]] = []
                seen_hops: set[tuple[str, str, int]] = set()
                seen_inbound_hops: set[tuple[str, str, int]] = set()
                logon_anchors: list[tuple[str, float]] = []
                user_anchor_box: list[tuple[float, str] | None] = [None]

                def _register_host(
                    h: str,
                    _hosts: list[str] = chain_hosts,
                ) -> None:
                    if h and h not in _hosts:
                        _hosts.append(h)

                def _track_user(
                    evt: NormalizedEvent,
                    _anchor: list[tuple[float, str] | None] = user_anchor_box,
                    _logons: list[tuple[str, float]] = logon_anchors,
                ) -> None:
                    if (
                        evt.user
                        and evt.user.lower() not in {"system", "root", "local service", "network service"}
                        and evt.timestamp is not None
                        and (_anchor[0] is None or evt.timestamp < _anchor[0][0])
                    ):
                        _anchor[0] = (evt.timestamp, evt.user)
                    lid = str(
                        evt.extra.get("SubjectLogonId")
                        or evt.extra.get("TargetLogonId")
                        or evt.extra.get("logon_id")
                        or ""
                    )
                    if lid and lid not in {"0x0", "0x3e7"} and evt.timestamp is not None:
                        _logons.append((lid, evt.timestamp))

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

                def _inspect_event_bridges(
                    evt: NormalizedEvent,
                    evt_hits: list[CandidateHit],
                    *,
                    is_high_conf: bool,
                    _dropped: list[tuple[str, str, float, list[CandidateHit]]] = dropped_files,
                    _reads: list[tuple[str, str, float, str, list[CandidateHit]]] = consumer_read_files,
                    _hops: list[tuple[str, str, float, list[CandidateHit]]] = lateral_hops,
                    _in_hops: list[tuple[str, str, float, list[CandidateHit]]] = inbound_hops,
                    _seen_hops: set[tuple[str, str, int]] = seen_hops,
                    _seen_in_hops: set[tuple[str, str, int]] = seen_inbound_hops,
                    _expanded: set[tuple[str, str]] = expanded_host_pids,
                ) -> None:
                    if expand_implicit and is_high_conf and evt.host:
                        if evt.event_type in {"Sysmon:8", "Sysmon:10", "eCAR:PROCESS:OPEN"}:
                            tpid = str(evt.extra.get("target_pid", "")).strip()
                            if (
                                tpid
                                and tpid not in {"0", "1", "4"}
                                and (evt.host, tpid) not in _expanded
                                and store.count_host_pid(evt.host, tpid) <= 60
                            ):
                                _expanded.add((evt.host, tpid))
                                for tevt in store.query_process_tree(
                                    evt.host,
                                    tpid,
                                    anchor_ts=evt.timestamp,
                                    max_depth=2,
                                    max_events=20,
                                ):
                                    _add_member(tevt.physical_id, evt_hits, decay=0.86)

                        if _is_persistence_config_event(evt) and evt.timestamp is not None:
                            for ppath in _extract_referenced_exec_paths(evt):
                                _dropped.append((evt.host, ppath, evt.timestamp, evt_hits))

                    if expand_cross_host and is_high_conf and evt.host and evt.timestamp is not None:
                        dst_host = _resolve_lateral_target_host(evt, ip_to_host, known_hosts)
                        if dst_host and dst_host != evt.host:
                            bucket_ts = int(evt.timestamp // 15)
                            hop_key = (evt.host, dst_host, bucket_ts)
                            if hop_key not in _seen_hops and len(_hops) < 4:
                                _seen_hops.add(hop_key)
                                _hops.append((evt.host, dst_host, evt.timestamp, evt_hits))
                        src_peer = _resolve_inbound_lateral_source(evt, ip_to_host)
                        if src_peer and src_peer != evt.host:
                            in_key = (src_peer, evt.host, int(evt.timestamp // 15))
                            if in_key not in _seen_in_hops and len(_in_hops) < 4:
                                _seen_in_hops.add(in_key)
                                _in_hops.append((src_peer, evt.host, evt.timestamp, evt_hits))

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
                    _track_user(evt)
                    is_high_conf = best_score >= tree_min_score
                    _inspect_event_bridges(evt, pid_hits, is_high_conf=is_high_conf)

                    if best_score >= 0.75:
                        for sib in store.query_cross_source_siblings(
                            evt,
                            window_seconds=cross_window,
                            limit=10,
                        ):
                            _add_member(sib.physical_id, pid_hits, decay=0.94)
                        if evt.source_type == "auditd" and evt.uid and evt.host:
                            for asib in store.query_by_host_uid(evt.host, evt.uid, limit=10):
                                _add_member(asib.physical_id, pid_hits, decay=0.95)
                        if (
                            expand_cross_host
                            and is_high_conf
                            and evt.source_type.startswith("zeek_")
                            and evt.timestamp is not None
                        ):
                            candidates: list[tuple[str, str]] = []
                            src_owner = ip_to_host.get(evt.src_ip, "")
                            dst_owner = ip_to_host.get(evt.dst_ip, "")
                            if src_owner and src_owner != evt.host and evt.dst_ip:
                                candidates.append((src_owner, evt.dst_ip))
                            if dst_owner and dst_owner != evt.host and evt.src_ip:
                                candidates.append((dst_owner, evt.src_ip))
                            for victim_h, remote_ip in candidates:
                                matched_host_evts = store.query_host_network_match(
                                    victim_h,
                                    remote_ip,
                                    evt.timestamp,
                                    window_seconds=20.0,
                                    limit=10,
                                )
                                if not matched_host_evts:
                                    continue
                                _register_host(victim_h)
                                for mhe in matched_host_evts:
                                    _add_member(mhe.physical_id, pid_hits, decay=0.90)
                                    _track_user(mhe)
                                    if (
                                        expand_tree
                                        and mhe.pid
                                        and (victim_h, mhe.pid) not in expanded_host_pids
                                    ):
                                        expanded_host_pids.add((victim_h, mhe.pid))
                                        for mtevt in store.query_process_tree(
                                            victim_h,
                                            mhe.pid,
                                            anchor_ts=mhe.timestamp,
                                            max_depth=2,
                                            max_events=25,
                                        ):
                                            _add_member(mtevt.physical_id, pid_hits, decay=0.86)
                                            _inspect_event_bridges(mtevt, pid_hits, is_high_conf=True)

                    if (
                        expand_tree
                        and is_high_conf
                        and evt.host
                        and evt.pid
                        and (evt.host, evt.pid) not in expanded_host_pids
                    ):
                        expanded_host_pids.add((evt.host, evt.pid))
                        tree_events = store.query_process_tree(
                            evt.host,
                            evt.pid,
                            anchor_ts=evt.timestamp,
                            max_depth=3,
                            max_events=max_tree_events,
                        )
                        for tevt in tree_events:
                            _add_member(tevt.physical_id, pid_hits, decay=0.88)
                            _track_user(tevt)
                            _inspect_event_bridges(tevt, pid_hits, is_high_conf=True)
                            if tevt.dst_ip:
                                for nsib in store.query_cross_source_siblings(
                                    tevt,
                                    window_seconds=cross_window,
                                    limit=8,
                                ):
                                    _add_member(nsib.physical_id, pid_hits, decay=0.85)
                            if (
                                expand_file_consumers
                                and tevt.target_path
                                and tevt.timestamp is not None
                                and _is_file_drop_event(tevt)
                                and tevt.target_path.lower().endswith(_DROPPED_EXEC_EXTS)
                            ):
                                dropped_files.append((tevt.host, tevt.target_path, tevt.timestamp, pid_hits))
                            if (
                                expand_file_consumers
                                and tevt.target_path
                                and tevt.timestamp is not None
                                and _is_file_read_event(tevt)
                                and evt.timestamp is not None
                                and abs(tevt.timestamp - evt.timestamp) <= 600.0
                            ):
                                consumer_read_files.append(
                                    (tevt.host, tevt.target_path, tevt.timestamp, tevt.pid or evt.pid, pid_hits)
                                )

                        if _is_unix_shell(evt.parent_image) and evt.ppid:
                            self._expand_shell_ancestors(
                                store=store,
                                host=evt.host,
                                start_pid=evt.ppid,
                                expanded_host_pids=expanded_host_pids,
                                add_member=lambda eid, _h=pid_hits: _add_member(eid, _h, decay=0.84),
                                track_user=_track_user,
                            )

                seen_paths: set[tuple[str, str]] = set()
                if expand_file_consumers and dropped_files:
                    for drop_host, path_str, drop_ts, drop_hits in dropped_files:
                        key = (drop_host, path_str.lower())
                        if key in seen_paths:
                            continue
                        seen_paths.add(key)
                        consumers = store.query_file_activity(
                            drop_host,
                            path_str,
                            after_ts=drop_ts,
                            limit=25,
                        )
                        for cevt in consumers:
                            if cevt.timestamp is not None and (cevt.timestamp - drop_ts) > 3600.0:
                                continue
                            _add_member(cevt.physical_id, drop_hits, decay=0.88)
                            if (
                                cevt.pid
                                and (drop_host, cevt.pid) not in expanded_host_pids
                                and _is_file_consumer_event(cevt)
                            ):
                                expanded_host_pids.add((drop_host, cevt.pid))
                                for tevt in store.query_process_tree(
                                    drop_host,
                                    cevt.pid,
                                    anchor_ts=cevt.timestamp,
                                    max_depth=2,
                                    max_events=30,
                                ):
                                    _add_member(tevt.physical_id, drop_hits, decay=0.86)
                                    _inspect_event_bridges(tevt, drop_hits, is_high_conf=True)
                                    if (
                                        tevt.target_path
                                        and tevt.timestamp is not None
                                        and _is_file_read_event(tevt)
                                        and cevt.timestamp is not None
                                        and abs(tevt.timestamp - cevt.timestamp) <= 600.0
                                    ):
                                        consumer_read_files.append(
                                            (drop_host, tevt.target_path, tevt.timestamp, cevt.pid, drop_hits)
                                        )

                if expand_file_consumers and consumer_read_files:
                    for read_host, read_path, read_ts, consumer_pid, drop_hits in consumer_read_files:
                        rkey = (read_host, read_path.lower())
                        if rkey in seen_paths:
                            continue
                        seen_paths.add(rkey)
                        producers = store.query_file_activity(
                            read_host,
                            read_path,
                            after_ts=read_ts - 3600.0,
                            limit=15,
                        )
                        for pevt in producers:
                            if (
                                pevt.timestamp is None
                                or pevt.timestamp > read_ts
                                or not _is_file_drop_event(pevt)
                                or not pevt.pid
                                or pevt.pid == consumer_pid
                            ):
                                continue
                            _add_member(pevt.physical_id, drop_hits, decay=0.88)
                            if (read_host, pevt.pid) not in expanded_host_pids:
                                expanded_host_pids.add((read_host, pevt.pid))
                                for ptevt in store.query_process_tree(
                                    read_host,
                                    pevt.pid,
                                    anchor_ts=pevt.timestamp,
                                    max_depth=1,
                                    max_events=20,
                                ):
                                    _add_member(ptevt.physical_id, drop_hits, decay=0.86)

                if expand_cross_host and lateral_hops:
                    for src_h, dst_h, hop_ts, hop_hits in lateral_hops:
                        pivot_evts = store.query_inbound_pivot_target(
                            src_h,
                            dst_h,
                            hop_ts,
                            window_seconds=15.0,
                        )
                        if not pivot_evts:
                            continue
                        _register_host(dst_h)
                        lateral_reason = f"Cross-host lateral pivot: {src_h} -> {dst_h}"
                        if lateral_reason not in reasons:
                            reasons.append(lateral_reason)
                        for pevt in pivot_evts:
                            _add_member(pevt.physical_id, hop_hits, decay=0.86)
                            if pevt.timestamp is not None:
                                timestamps.append(pevt.timestamp)
                            for psib in store.query_cross_source_siblings(
                                pevt,
                                window_seconds=cross_window,
                                limit=6,
                            ):
                                _add_member(psib.physical_id, hop_hits, decay=0.84)
                            if (
                                pevt.pid
                                and pevt.pid not in {"0", "1", "4"}
                                and (dst_h, pevt.pid) not in expanded_host_pids
                                and _is_process_create_event(pevt)
                            ):
                                expanded_host_pids.add((dst_h, pevt.pid))
                                for ptevt in store.query_process_tree(
                                    dst_h,
                                    pevt.pid,
                                    anchor_ts=pevt.timestamp,
                                    max_depth=2,
                                    max_events=25,
                                ):
                                    _add_member(ptevt.physical_id, hop_hits, decay=0.84)
                                    if ptevt.timestamp is not None:
                                        timestamps.append(ptevt.timestamp)

                if expand_login and max_seed_score >= tree_min_score and user_anchor_box[0] is not None:
                    first_ts, user_name = user_anchor_box[0]
                    matched_logins: list[NormalizedEvent] = []
                    seen_login_ids: set[str] = set()
                    if expand_implicit and logon_anchors:
                        logon_anchors.sort(key=lambda pair: pair[1])
                        seen_lids: set[str] = set()
                        for lid, lts in logon_anchors:
                            if lid in seen_lids:
                                continue
                            seen_lids.add(lid)
                            for levt in store.query_by_host_logon_id(host, lid, before_ts=lts):
                                if (
                                    levt.timestamp is not None
                                    and 0.0 <= (first_ts - levt.timestamp) <= 180.0
                                    and levt.physical_id not in seen_login_ids
                                ):
                                    seen_login_ids.add(levt.physical_id)
                                    matched_logins.append(levt)
                            if matched_logins:
                                break
                    short_user = user_name.split("\\")[-1]
                    nearby = store.query_host_timeline(
                        host,
                        first_ts - 60.0,
                        window_seconds=70.0,
                        user=short_user,
                        limit=30,
                    )
                    for e in nearby:
                        if (
                            e.timestamp is not None
                            and e.timestamp <= first_ts + 3.0
                            and _is_login_event(e)
                            and e.physical_id not in seen_login_ids
                        ):
                            seen_login_ids.add(e.physical_id)
                            matched_logins.append(e)
                    matched_logins.sort(
                        key=lambda e: (e.timestamp if e.timestamp is not None else -1.0, e.physical_id)
                    )
                    for levt in matched_logins[-6:]:
                        if levt.physical_id not in seen_members:
                            seen_members.add(levt.physical_id)
                            member_ids.insert(0, levt.physical_id)
                        if expand_cross_host and levt.host and levt.timestamp is not None:
                            src_peer = _resolve_inbound_lateral_source(levt, ip_to_host)
                            if src_peer and src_peer != levt.host:
                                in_key = (src_peer, levt.host, int(levt.timestamp // 15))
                                if in_key not in seen_inbound_hops and len(inbound_hops) < 4:
                                    seen_inbound_hops.add(in_key)
                                    anchor_hits = hits_by_id.get(seed_ids[0], []) if seed_ids else []
                                    inbound_hops.append((src_peer, levt.host, levt.timestamp, anchor_hits))

                if (
                    expand_cross_host
                    and max_seed_score >= tree_min_score
                    and not inbound_hops
                    and timestamps
                    and any(
                        _is_remote_exec_parent(seed_events[sid])
                        for sid in seed_ids
                        if sid in seed_events
                    )
                ):
                    anchor_t = min(timestamps)
                    nearby_in = store.query_host_timeline(
                        host,
                        anchor_t - 30.0,
                        window_seconds=35.0,
                        limit=30,
                    )
                    for levt in nearby_in:
                        if levt.timestamp is None or levt.timestamp > anchor_t + 3.0:
                            continue
                        src_peer = _resolve_inbound_lateral_source(levt, ip_to_host)
                        if not src_peer or src_peer == levt.host:
                            continue
                        if levt.physical_id not in seen_members:
                            seen_members.add(levt.physical_id)
                            member_ids.insert(0, levt.physical_id)
                        in_key = (src_peer, levt.host, int(levt.timestamp // 15))
                        if in_key not in seen_inbound_hops and len(inbound_hops) < 4:
                            seen_inbound_hops.add(in_key)
                            anchor_hits = hits_by_id.get(seed_ids[0], []) if seed_ids else []
                            inbound_hops.append((src_peer, levt.host, levt.timestamp, anchor_hits))

                if expand_cross_host and inbound_hops and max_seed_score >= 0.90:
                    for src_h, dst_h, login_ts, hop_hits in inbound_hops:
                        src_evts = store.query_outbound_pivot_source(
                            src_h,
                            dst_h,
                            login_ts,
                            window_seconds=20.0,
                        )
                        if not src_evts:
                            continue
                        _register_host(src_h)
                        back_reason = f"Backward lateral traceback: {src_h} -> {dst_h}"
                        if back_reason not in reasons:
                            reasons.append(back_reason)
                        for sevt in src_evts:
                            _add_member(sevt.physical_id, hop_hits, decay=0.86)
                            if sevt.timestamp is not None:
                                timestamps.append(sevt.timestamp)
                            if (
                                sevt.pid
                                and sevt.pid not in {"0", "1", "4"}
                                and (src_h, sevt.pid) not in expanded_host_pids
                            ):
                                expanded_host_pids.add((src_h, sevt.pid))
                                for stevt in store.query_process_tree(
                                    src_h,
                                    sevt.pid,
                                    anchor_ts=sevt.timestamp,
                                    max_depth=2,
                                    max_events=25,
                                ):
                                    _add_member(stevt.physical_id, hop_hits, decay=0.84)
                                    if stevt.timestamp is not None:
                                        timestamps.append(stevt.timestamp)

                corroboration_bonus = min(0.12, 0.03 * max(0, len(seed_ids) - 1))
                chain_score = min(1.0, max_seed_score + corroboration_bonus)

                ranked_tactics: dict[str, list[tuple[str, float]]] = {
                    ta: sorted(score_map.items(), key=lambda kv: (-kv[1], kv[0]))
                    for ta, score_map in tactic_scores.items()
                }
                raw_chains.append(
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
                        hosts=chain_hosts,
                    )
                )

        chains = _merge_overlapping_chains(raw_chains, store) if expand_cross_host else raw_chains
        chains.sort(key=lambda c: (-c.score, -len(c.hosts), -len(c.seed_ids), c.chain_id))
        return chains

    @staticmethod
    def _expand_shell_ancestors(
        *,
        store: ForensicStore,
        host: str,
        start_pid: str,
        expanded_host_pids: set[tuple[str, str]],
        add_member,
        track_user,
    ) -> None:
        cur_pid = start_pid
        for _ in range(3):
            if not cur_pid or cur_pid in {"0", "1", "4"} or (host, cur_pid) in expanded_host_pids:
                break
            if store.count_host_pid(host, cur_pid) > 30:
                break
            expanded_host_pids.add((host, cur_pid))
            evts = store.query_by_host_pid(host, cur_pid, limit=15)
            next_pid = ""
            for e in evts:
                add_member(e.physical_id)
                track_user(e)
                if not next_pid and e.ppid and e.ppid not in {"0", "1", "4"}:
                    next_pid = e.ppid
            cur_pid = next_pid


def _merge_overlapping_chains(
    chains: list[AttackChain],
    store: ForensicStore | None = None,
) -> list[AttackChain]:
    if len(chains) <= 1:
        return chains

    parent = {i: i for i in range(len(chains))}

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    member_sets = [set(c.member_ids) for c in chains]
    seed_sets = [set(c.seed_ids) for c in chains]
    ioc_sets: list[set[str]] = [set() for _ in chains]
    if store is not None:
        high_seed_ids = {
            sid
            for c in chains
            if c.score >= 0.85
            for sid in c.seed_ids
        }
        if high_seed_ids:
            seed_evts = store.get_events_by_ids(high_seed_ids)
            for idx, c in enumerate(chains):
                if c.score < 0.85:
                    continue
                for sid in c.seed_ids:
                    evt = seed_evts.get(sid)
                    if evt is None:
                        continue
                    if evt.dst_ip and _is_public_ip(evt.dst_ip):
                        ioc_sets[idx].add(f"ext_ip:{evt.dst_ip}")
                    if (
                        evt.target_path
                        and evt.host
                        and evt.target_path.lower().endswith(_DROPPED_EXEC_EXTS)
                        and (_is_file_drop_event(evt) or _is_persistence_config_event(evt))
                    ):
                        ioc_sets[idx].add(f"file:{evt.host}:{evt.target_path.lower()}")

    for i in range(len(chains)):
        for j in range(i + 1, len(chains)):
            ci, cj = chains[i], chains[j]
            if seed_sets[i].intersection(member_sets[j]) or seed_sets[j].intersection(member_sets[i]):
                union(i, j)
                continue
            if (len(ci.hosts) > 1 or len(cj.hosts) > 1) and member_sets[i].intersection(member_sets[j]):
                union(i, j)
                continue
            if ioc_sets[i] and ioc_sets[j] and ioc_sets[i].intersection(ioc_sets[j]):
                union(i, j)

    groups: dict[int, list[AttackChain]] = defaultdict(list)
    for idx, chain in enumerate(chains):
        groups[find(idx)].append(chain)

    merged: list[AttackChain] = []
    for idx, group in enumerate(groups.values(), start=1):
        if len(group) == 1:
            merged.append(group[0])
            continue
        group.sort(key=lambda c: (-c.score, c.start_ts if c.start_ts is not None else float("inf")))
        primary = group[0]
        all_hosts: list[str] = []
        all_seeds: list[str] = []
        all_members: list[str] = []
        all_reasons: list[str] = []
        tactic_scores: dict[str, dict[str, float]] = defaultdict(dict)
        starts: list[float] = []
        ends: list[float] = []
        best_score = 0.0

        for c in group:
            best_score = max(best_score, c.score)
            if c.start_ts is not None:
                starts.append(c.start_ts)
            if c.end_ts is not None:
                ends.append(c.end_ts)
            for h in c.hosts or [c.host]:
                if h and h not in all_hosts:
                    all_hosts.append(h)
            for sid in c.seed_ids:
                if sid not in all_seeds:
                    all_seeds.append(sid)
            for mid in c.member_ids:
                if mid not in all_members:
                    all_members.append(mid)
            for r in c.reasons:
                if r not in all_reasons:
                    all_reasons.append(r)
            for ta, pairs in c.tactic_candidates.items():
                for eid, sc in pairs:
                    if sc > tactic_scores[ta].get(eid, 0.0):
                        tactic_scores[ta][eid] = sc

        ranked_tactics = {
            ta: sorted(score_map.items(), key=lambda kv: (-kv[1], kv[0]))
            for ta, score_map in tactic_scores.items()
        }
        merged.append(
            AttackChain(
                chain_id=f"chain-m{idx:03d}",
                host=primary.host,
                start_ts=min(starts) if starts else None,
                end_ts=max(ends) if ends else None,
                score=round(best_score, 4),
                seed_ids=all_seeds,
                member_ids=all_members,
                tactic_candidates=ranked_tactics,
                reasons=all_reasons[:12],
                hosts=all_hosts,
            )
        )
    return merged


def _resolve_lateral_target_host(
    evt: NormalizedEvent,
    ip_to_host: dict[str, str],
    known_hosts: set[str],
) -> str:
    if (
        evt.event_type in {"eCAR:FLOW:CONNECT", "Sysmon:3"}
        and str(evt.extra.get("direction") or "").upper() != "INBOUND"
        and evt.dst_port in _LATERAL_PORTS
        and evt.dst_ip in ip_to_host
    ):
        return ip_to_host[evt.dst_ip]
    if evt.event_type == "WinSec:4648" and evt.domain:
        cand = normalize_host(evt.domain)
        if cand in known_hosts:
            return cand
    return ""


def _resolve_inbound_lateral_source(
    evt: NormalizedEvent,
    ip_to_host: dict[str, str],
) -> str:
    if not evt.src_ip or evt.src_ip not in ip_to_host:
        return ""
    user_low = evt.user.strip().lower()
    if not user_low or user_low in {"system", "anonymous logon", "local service", "network service", "-"} or user_low.endswith("$"):
        return ""
    if evt.event_type == "WinSec:4624" and str(evt.extra.get("LogonType") or "") in {"3", "10"}:
        return ip_to_host[evt.src_ip]
    if evt.event_type == "syslog:sshd" and str(evt.extra.get("auth_outcome") or "").lower() == "accepted":
        return ip_to_host[evt.src_ip]
    return ""


_PRIVATE_V4_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
_REMOTE_PARENT_IMAGES = frozenset(
    {
        "wsmprovhost.exe",
        "wmiprvse.exe",
        "psexesvc.exe",
        "sshd",
    }
)


def _is_remote_exec_parent(event: NormalizedEvent) -> bool:
    pbase = event.parent_image.replace("\\", "/").rsplit("/", 1)[-1].lower() if event.parent_image else ""
    return pbase in _REMOTE_PARENT_IMAGES


def _is_public_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return False
    if isinstance(ip, ipaddress.IPv4Address):
        return not any(ip in net for net in _PRIVATE_V4_NETS)
    return not ip.is_private


def _is_persistence_config_event(event: NormalizedEvent) -> bool:
    et = event.event_type.lower()
    if "registry:" in et or et in {"sysmon:12", "sysmon:13", "sysmon:14", "winsec:4697", "winsec:4698", "winsec:7045"}:
        return True
    cmd = event.command_line.lower()
    return ("schtasks" in cmd and "/create" in cmd) or ("sc " in cmd and ("create" in cmd or "config" in cmd))


def _extract_referenced_exec_paths(event: NormalizedEvent) -> list[str]:
    texts = [
        event.command_line,
        str(event.extra.get("Details") or ""),
        str(event.extra.get("registry_value") or ""),
        str(event.extra.get("ServiceFileName") or ""),
    ]
    found: list[str] = []
    for txt in texts:
        if not txt:
            continue
        for match in _EXEC_PATH_EXTRACT_RE.findall(txt):
            cleaned = match.strip().strip("\"'")
            if cleaned and cleaned not in found:
                found.append(cleaned)
    return found[:3]


def _is_login_event(event: NormalizedEvent) -> bool:
    et = event.event_type.lower()
    if "user_session:login" in et or et == "winsec:4624":
        return True
    if event.source_type == "syslog":
        low = event.summary.lower()
        return "session opened" in low or "accepted " in low or "new session " in low
    return False


def _is_file_drop_event(event: NormalizedEvent) -> bool:
    et = event.event_type.lower()
    return "file:create" in et or "file:write" in et or et == "sysmon:11"


def _is_file_read_event(event: NormalizedEvent) -> bool:
    return "file:read" in event.event_type.lower()


def _is_file_consumer_event(event: NormalizedEvent) -> bool:
    et = event.event_type.lower()
    return "module:load" in et or "process:create" in et or et in {"sysmon:7", "sysmon:1", "winsec:4688"}


def _is_process_create_event(event: NormalizedEvent) -> bool:
    et = event.event_type.lower()
    return "process:create" in et or et in {"sysmon:1", "winsec:4688"}


def _is_unix_shell(image_path: str) -> bool:
    if not image_path:
        return False
    base = image_path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return base in _UNIX_SHELL_NAMES
