from __future__ import annotations

import bisect
import re
from collections import defaultdict
from typing import TYPE_CHECKING

from submission_agent.env.baseline import source_family
from submission_agent.env.models import IPV4_RE
from submission_agent.schema import TERM_EVENT_TYPES, NormalizedEvent, ip_class

if TYPE_CHECKING:
    from submission_agent.env.graph_builder import ScenarioEntityGraph

_CMD_LATERAL_RULES = frozenset(
    {
        "LATERAL_REMOTE_EXEC",
        "LATERAL_WINRM_SESSION",
        "LATERAL_SMB_ADMIN_SHARE",
        "LATERAL_WMI_CHILD",
        "LATERAL_DCOM_CHILD",
        "LATERAL_DCERPC_REMOTE_EXEC",
        "LATERAL_SSH_MOVEMENT",
    }
)
_INT_WEB_DB_PORTS = frozenset({"80", "443", "8080", "8443", "3306", "1433", "5432"})


_ENDPOINT_FAMILIES = frozenset({"sysmon", "win_security", "ecar", "win_xml", "auditd", "bash_history", "syslog"})
_NETWORK_FAMILIES = frozenset({"zeek", "ids_alert", "network"})
_WEB_FAMILIES = frozenset({"web_access", "web_error"})


def _cohesion_signal_domain(src_type: str) -> str:
    fam = source_family(src_type)
    if fam in _ENDPOINT_FAMILIES:
        return "endpoint"
    if fam in _NETWORK_FAMILIES:
        return "network"
    if fam in _WEB_FAMILIES:
        return "web"
    return fam or "other"


def filter_host_cohesion(
    graph: ScenarioEntityGraph,
    pids: list[str],
    *,
    strong_score: float = 0.85,
    window_before_s: float = 1800.0,
    window_after_s: float = 60.0,
    max_routine_pair_records: int = 8,
    burst_rate_ratio: float = 3.0,
    extra_causal_host_pairs: set[tuple[str, str]] | None = None,
) -> tuple[list[str], set[str]]:
    host_events: dict[str, list[NormalizedEvent]] = defaultdict(list)
    sensor_events: list[NormalizedEvent] = []
    for pid in pids:
        ev = graph.events.get(pid)
        if ev is None or not ev.host:
            continue
        if graph.is_sensor_host(ev.host):
            sensor_events.append(ev)
            continue
        canon_h = graph.resolve_host_name(ev.host)
        if not canon_h or graph.is_sensor_host(canon_h):
            continue
        host_events[canon_h].append(ev)
    if len(host_events) < 2:
        return list(pids), set()

    strength = {
        h: max(
            (hit.score for ev in evs for hit in graph.rule_hits_by_id.get(ev.physical_id, ())),
            default=0.0,
        )
        for h, evs in host_events.items()
    }
    ext_by_host = {
        h: (
            {ip for ev in evs for ip in (ev.src_ip, ev.dst_ip) if graph.is_rare_ext_ip(ip)}
            | {d for ev in evs if (d := graph.is_rare_ext_domain(ev.domain))}
        )
        for h, evs in host_events.items()
    }
    for sev in sensor_events:
        peer_hosts = {
            ch
            for raw_h in graph._sensor_event_endpoint_hosts(sev)
            if (ch := graph.resolve_host_name(raw_h))
        } & set(host_events)
        if not peer_hosts:
            continue
        s_hits = graph.rule_hits_by_id.get(sev.physical_id)
        if s_hits:
            max_s = max(hit.score for hit in s_hits)
            for ph in peer_hosts:
                if max_s > strength[ph]:
                    strength[ph] = max_s
        rare_ips = {ip for ip in (sev.src_ip, sev.dst_ip) if graph.is_rare_ext_ip(ip)}
        if rare_dom := graph.is_rare_ext_domain(sev.domain):
            rare_ips.add(rare_dom)
        if rare_ips:
            for ph in peer_hosts:
                ext_by_host[ph].update(rare_ips)

    linked = {h for h, s in strength.items() if s >= strong_score}
    pid_set = set(pids)
    for node in graph.procs.values():
        if not node.has_novel_image or not node.host:
            continue
        node_h = graph.resolve_host_name(node.host)
        if not node_h or node_h not in host_events or node_h in linked:
            continue
        proc_rule_max = max((h.score for h in node.rule_hits if h.physical_id in pid_set), default=0.0)
        if proc_rule_max >= 0.78:
            linked.add(node_h)

    for h, evs in host_events.items():
        if h in linked or strength.get(h, 0.0) < 0.75:
            continue
        sig_families: set[str] = set()
        rule_ids_h: set[str] = set()
        has_novel_h = False
        has_rare_h = False
        for ev in evs:
            hits = graph.rule_hits_by_id.get(ev.physical_id, ())
            ev_r = max((hit.score for hit in hits), default=0.0)
            if ev_r >= 0.72:
                sig_families.add(_cohesion_signal_domain(ev.source_type))
                for hit in hits:
                    if hit.score >= 0.72:
                        rule_ids_h.add(hit.rule_id)
            if ev.physical_id in graph.novel_image_ids:
                has_novel_h = True
            if any(graph.is_rare_ext_ip(ip) for ip in (ev.src_ip, ev.dst_ip)) or bool(
                graph.is_rare_ext_domain(ev.domain)
            ):
                has_rare_h = True
                sig_families.add("network")
        for sev in sensor_events:
            sev_hosts = {
                ch
                for raw_h in graph._sensor_event_endpoint_hosts(sev)
                if (ch := graph.resolve_host_name(raw_h))
            }
            if h not in sev_hosts:
                continue
            s_hits = graph.rule_hits_by_id.get(sev.physical_id, ())
            s_r = max((hit.score for hit in s_hits), default=0.0)
            if s_r >= 0.72:
                sig_families.add("network")
                for hit in s_hits:
                    if hit.score >= 0.72:
                        rule_ids_h.add(hit.rule_id)
            if any(graph.is_rare_ext_ip(ip) for ip in (sev.src_ip, sev.dst_ip)) or bool(
                graph.is_rare_ext_domain(sev.domain)
            ):
                has_rare_h = True
                sig_families.add("network")
        if len(rule_ids_h) >= 2 or len(sig_families) >= 2 or (has_novel_h and has_rare_h):
            linked.add(h)
    if not linked:
        return list(pids), set()

    windows: dict[str, tuple[float, float]] = {}
    for h, evs in host_events.items():
        non_term_ts = [
            ev.timestamp for ev in evs if ev.timestamp is not None and ev.event_type not in TERM_EVENT_TYPES
        ]
        ts = non_term_ts or [ev.timestamp for ev in evs if ev.timestamp is not None]
        if ts:
            windows[h] = (min(ts) - window_before_s, max(ts) + window_after_s)

    link_pairs: set[tuple[str, str]] = set()
    if extra_causal_host_pairs:
        for ha, hb in extra_causal_host_pairs:
            ca = graph.resolve_host_name(ha)
            cb = graph.resolve_host_name(hb)
            if ca and cb and ca != cb:
                link_pairs.add((ca, cb))
                link_pairs.add((cb, ca))

    candidates = set(host_events)

    for lk in graph.slow_causal_host_links:
        sh = graph.resolve_host_name(str(lk.get("src_host", "")))
        dh = graph.resolve_host_name(str(lk.get("dst_host", "")))
        if (
            sh
            and dh
            and sh != dh
            and sh in candidates
            and dh in candidates
            and not graph.is_sensor_host(sh)
            and not graph.is_sensor_host(dh)
        ):
            link_pairs.add((sh, dh))
            link_pairs.add((dh, sh))

    for lk in graph.cross_cluster_links:
        a = graph.cluster_by_id.get(str(lk.get("src", "")))
        b = graph.cluster_by_id.get(str(lk.get("dst", "")))
        if a is None or b is None:
            continue
        if not any(p in pid_set for p in a.event_ids) or not any(p in pid_set for p in b.event_ids):
            continue
        hosts_a = [
            ca
            for raw_ha in a.hosts
            if (ca := graph.resolve_host_name(raw_ha))
            and ca in candidates
            and not graph.is_sensor_host(ca)
        ]
        hosts_b = [
            cb
            for raw_hb in b.hosts
            if (cb := graph.resolve_host_name(raw_hb))
            and cb in candidates
            and not graph.is_sensor_host(cb)
        ]
        for ha in hosts_a:
            for hb in hosts_b:
                if ha != hb:
                    link_pairs.add((ha, hb))
                    link_pairs.add((hb, ha))

    cand_word_pats = [
        (eh, re.compile(rf"(?<![a-z0-9_-]){re.escape(eh)}(?![a-z0-9_-])"))
        for eh in candidates
        if len(eh) >= 4
    ]

    for pid in pids:
        ev = graph.events.get(pid)
        pair = graph._event_lateral_pair(ev) if ev is not None else None
        if pair and pair[0] in candidates and pair[1] in candidates:
            link_pairs.add(pair)
            link_pairs.add((pair[1], pair[0]))
        ev_h = graph.resolve_host_name(ev.host) if ev is not None and ev.host else ""
        if (
            ev is not None
            and ev_h in candidates
            and ev.command_line
            and any(
                h.rule_id in _CMD_LATERAL_RULES or h.rule_id.startswith("LATERAL_")
                for h in graph.rule_hits_by_id.get(pid, ())
            )
        ):
            cmd_low = ev.command_line.lower()
            for eh, hpat in cand_word_pats:
                if eh != ev_h and hpat.search(cmd_low):
                    link_pairs.add((ev_h, eh))
                    link_pairs.add((eh, ev_h))
            for m_ip in IPV4_RE.finditer(ev.command_line):
                cand_ip = m_ip.group(0)
                if ip_class(cand_ip) != "int":
                    continue
                resolved_h = graph.resolve_ip_host(cand_ip, ev.timestamp)
                canon_tgt = graph.resolve_host_name(resolved_h) if resolved_h else ""
                if canon_tgt and canon_tgt != ev_h and canon_tgt in candidates:
                    link_pairs.add((ev_h, canon_tgt))
                    link_pairs.add((canon_tgt, ev_h))

    lateral_rule_pair_stamps: dict[tuple[str, str], list[float]] = defaultdict(list)
    for pid, hits in graph.rule_hits_by_id.items():
        if not hits:
            continue
        ev = graph.events.get(pid)
        if ev is None or ev.timestamp is None:
            continue
        pair = graph._event_lateral_pair(ev)
        if pair and pair[0] in candidates and pair[1] in candidates:
            pkey = (pair[0], pair[1]) if pair[0] < pair[1] else (pair[1], pair[0])
            lateral_rule_pair_stamps[pkey].append(ev.timestamp)
    for stamps in lateral_rule_pair_stamps.values():
        stamps.sort()

    web_db_pair_stamps: dict[tuple[str, str], list[float]] = defaultdict(list)
    web_db_rule_pair_stamps: dict[tuple[str, str], list[float]] = defaultdict(list)
    for ev in graph.events.values():
        if ev.timestamp is None:
            continue
        is_web_db_ev = (
            (ev.dst_port in _INT_WEB_DB_PORTS and ip_class(ev.dst_ip) == "int")
            or ev.source_type in {"web_access", "web_error", "zeek_http", "zeek_mysql"}
        )
        if not is_web_db_ev:
            continue
        ev_host = graph.resolve_host_name(ev.host) if ev.host else ""
        src_h = graph.resolve_host_name(graph.resolve_ip_host(ev.src_ip, ev.timestamp)) if (ev.src_ip and ip_class(ev.src_ip) == "int") else ""
        dst_h = graph.resolve_host_name(graph.resolve_ip_host(ev.dst_ip, ev.timestamp)) if (ev.dst_ip and ip_class(ev.dst_ip) == "int") else ""
        if ev.source_type in {"web_access", "web_error"}:
            if not dst_h and ev_host and not graph.is_sensor_host(ev_host):
                dst_h = ev_host
        elif ev.event_type in {"eCAR:FLOW:CONNECT", "Sysmon:3"} and ev_host and not graph.is_sensor_host(ev_host):
            is_inbound = (
                (ev.event_type == "eCAR:FLOW:CONNECT" and str(ev.extra.get("direction", "")).upper() == "INBOUND")
                or (ev.event_type == "Sysmon:3" and str(ev.extra.get("Initiated", "")).strip().lower() == "false")
            )
            if is_inbound and not dst_h:
                dst_h = ev_host
            elif not is_inbound and not src_h:
                src_h = ev_host
        if not src_h or not dst_h or src_h == dst_h:
            continue
        if src_h not in candidates or dst_h not in candidates:
            continue
        if graph.is_sensor_host(src_h) or graph.is_sensor_host(dst_h):
            continue
        wkey = (src_h, dst_h) if src_h < dst_h else (dst_h, src_h)
        web_db_pair_stamps[wkey].append(ev.timestamp)
        ev_hits = graph.rule_hits_by_id.get(ev.physical_id, ())
        if any(h.score >= 0.78 for h in ev_hits):
            web_db_rule_pair_stamps[wkey].append(ev.timestamp)
    for stamps in web_db_pair_stamps.values():
        stamps.sort()
    for stamps in web_db_rule_pair_stamps.values():
        stamps.sort()

    pair_index = (
        graph._lateral_pair_timestamps
        if graph._lateral_pair_timestamps is not None
        else graph._build_lateral_pair_index()
    )
    if graph.scenario_min_ts is not None and graph.scenario_max_ts is not None:
        scenario_span = max(0.0, graph.scenario_max_ts - graph.scenario_min_ts)
    else:
        all_ts = [ev.timestamp for ev in graph.events.values() if ev.timestamp is not None]
        scenario_span = max(0.0, max(all_ts) - min(all_ts)) if len(all_ts) >= 2 else 0.0

    cand_list = sorted(candidates)
    for idx_a in range(len(cand_list)):
        ha = cand_list[idx_a]
        for idx_b in range(idx_a + 1, len(cand_list)):
            hb = cand_list[idx_b]
            if (ha, hb) in link_pairs:
                continue
            intervals = [windows[h] for h in (ha, hb) if h in windows]
            if not intervals:
                continue
            intervals.sort()
            merged: list[tuple[float, float]] = []
            for lo, hi in intervals:
                if not merged or lo > merged[-1][1]:
                    merged.append((lo, hi))
                else:
                    merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
            win_span = sum(max(0.0, hi - lo) for lo, hi in merged)
            stamps = pair_index.get((ha, hb))
            if stamps:
                total_cnt = len(stamps)
                pair_strong = (
                    max(strength.get(ha, 0.0), strength.get(hb, 0.0)) >= 0.80
                    or bool(ext_by_host[ha] & ext_by_host[hb])
                )
                if total_cnt <= 4 and pair_strong:
                    wide_intervals = [
                        (windows[h][0] - 3600.0, windows[h][1] + 600.0)
                        for h in (ha, hb)
                        if h in windows
                    ]
                    wide_cnt = sum(
                        bisect.bisect_right(stamps, hi) - bisect.bisect_left(stamps, lo)
                        for lo, hi in wide_intervals
                    )
                    if wide_cnt > 0:
                        link_pairs.add((ha, hb))
                        link_pairs.add((hb, ha))
                        continue
                win_cnt = sum(
                    bisect.bisect_right(stamps, hi) - bisect.bisect_left(stamps, lo)
                    for lo, hi in merged
                )
                if win_cnt > 0:
                    if total_cnt <= max_routine_pair_records:
                        link_pairs.add((ha, hb))
                        link_pairs.add((hb, ha))
                        continue
                    lat_rule_stamps = lateral_rule_pair_stamps.get((ha, hb))
                    lat_rule_win_cnt = (
                        sum(
                            bisect.bisect_right(lat_rule_stamps, hi) - bisect.bisect_left(lat_rule_stamps, lo)
                            for lo, hi in merged
                        )
                        if lat_rule_stamps
                        else 0
                    )
                    if lat_rule_win_cnt >= 1:
                        link_pairs.add((ha, hb))
                        link_pairs.add((hb, ha))
                        continue
                    total_span = max(scenario_span, stamps[-1] - stamps[0])
                    bg_span = max(0.0, total_span - win_span)
                    bg_cnt = max(0, total_cnt - win_cnt)
                    if win_cnt >= 2 and bg_span >= 600.0:
                        if bg_cnt == 0:
                            link_pairs.add((ha, hb))
                            link_pairs.add((hb, ha))
                            continue
                        win_rate = win_cnt / max(win_span, 60.0)
                        bg_rate = bg_cnt / bg_span
                        if win_rate >= burst_rate_ratio * bg_rate:
                            link_pairs.add((ha, hb))
                            link_pairs.add((hb, ha))
                            continue
            wd_stamps = web_db_pair_stamps.get((ha, hb))
            if wd_stamps:
                wd_win_cnt = sum(
                    bisect.bisect_right(wd_stamps, hi) - bisect.bisect_left(wd_stamps, lo)
                    for lo, hi in merged
                )
                if wd_win_cnt == 0:
                    continue
                wd_rule_stamps = web_db_rule_pair_stamps.get((ha, hb))
                wd_rule_win_cnt = (
                    sum(
                        bisect.bisect_right(wd_rule_stamps, hi) - bisect.bisect_left(wd_rule_stamps, lo)
                        for lo, hi in merged
                    )
                    if wd_rule_stamps
                    else 0
                )
                if wd_rule_win_cnt >= 1:
                    link_pairs.add((ha, hb))
                    link_pairs.add((hb, ha))
                    continue
                wd_total_cnt = len(wd_stamps)
                both_endpoints_high = min(strength.get(ha, 0.0), strength.get(hb, 0.0)) >= 0.85
                if both_endpoints_high and wd_total_cnt <= max_routine_pair_records:
                    link_pairs.add((ha, hb))
                    link_pairs.add((hb, ha))
                    continue

    changed = True
    while changed:
        changed = False
        for h in candidates - linked:
            if any((a, h) in link_pairs or (ext_by_host[a] & ext_by_host[h]) for a in linked):
                linked.add(h)
                changed = True

    pruned_hosts = candidates - linked
    if not pruned_hosts:
        return list(pids), set()
    kept: list[str] = []
    for pid in pids:
        ev = graph.events.get(pid)
        if ev is None or not ev.host:
            kept.append(pid)
            continue
        if graph.is_sensor_host(ev.host):
            touched = {
                ch
                for raw_h in graph._sensor_event_endpoint_hosts(ev)
                if (ch := graph.resolve_host_name(raw_h))
            }
            if touched & pruned_hosts and not touched & linked:
                continue
            kept.append(pid)
        else:
            ev_h = graph.resolve_host_name(ev.host)
            if not ev_h or ev_h in linked:
                kept.append(pid)
    return kept, pruned_hosts
