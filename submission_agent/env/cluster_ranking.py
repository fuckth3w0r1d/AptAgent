from __future__ import annotations

from collections import Counter, defaultdict
from typing import TYPE_CHECKING

from submission_agent.env.baseline import classify_cadence
from submission_agent.env.models import (
    CONTAINER_BASENAMES,
    IPV4_RE,
    EntityCluster,
    cluster_core_ids,
    format_duration,
    is_interactive_shell_node,
    norm_ext_domain,
    normalize_pattern_cmd,
)
from submission_agent.env.templates import normalize_text
from submission_agent.env.witness_extractor import (
    classify_process_events,
)
from submission_agent.schema import (
    LATERAL_PORTS,
    CandidateHit,
    NormalizedEvent,
    decode_ps_encoded_command,
    ip_class,
    is_strict_benign_infra_domain,
    norm_path,
    path_basename,
    short_user,
)

if TYPE_CHECKING:
    from submission_agent.env.graph_builder import ScenarioEntityGraph

_CARD_SYS_USERS = frozenset(
    {
        "",
        "system",
        "root",
        "local service",
        "network service",
        "anonymous logon",
        "nobody",
        "daemon",
    }
)
_LOW_RULE_MODALITIES = frozenset(
    {
        "zeek_conn",
        "zeek_dns",
        "zeek_http",
        "zeek_ssl",
        "zeek_files",
        "zeek_x509",
        "zeek_smtp",
        "zeek_smb_files",
        "zeek_smb_mapping",
        "zeek_dce_rpc",
        "web_access",
        "web_error",
        "bash_history",
        "syslog",
        "auditd",
        "ids_alert",
        "structured_json",
    }
)
_LOW_RULE_EVENT_TYPES = frozenset(
    {
        "WinSec:4769",
        "WinSec:4698",
        "WinSec:1102",
        "WinSec:4662",
        "WinSec:4697",
        "WinSys:7045",
        "WinPS:4104",
        "WinWMI:5861",
        "WinApp:1040",
        "WinApp:1042",
        "WinBits:59",
        "Sysmon:19",
        "Sysmon:20",
        "Sysmon:21",
    }
)


def proc_highlight_key(graph: ScenarioEntityGraph, pkey: str) -> tuple[int, float, int, bool, float, str]:
    node = graph.procs[pkey]
    max_r = max((h.score for h in node.rule_hits), default=0.0)
    has_sig = 1 if (max_r > 0.0 or node.has_novel_image) else 0
    return (
        -has_sig,
        -max_r,
        -(1 if node.has_novel_image else 0),
        node.create_ts is None,
        node.create_ts if node.create_ts is not None else 0.0,
        pkey,
    )


def build_cluster_member_index(
    evs: list[NormalizedEvent],
) -> tuple[list[str], list[str], bool, bool, str]:
    ext_ips: set[str] = set()
    ext_domains: set[str] = set()
    has_self_signed = False
    has_bare_tls = False
    vocab: list[str] = []
    seen_vocab: set[str] = set()
    vocab_chars = 0

    def _add_vocab(piece: str) -> None:
        nonlocal vocab_chars
        if not piece or vocab_chars >= 12000:
            return
        low = piece.strip().lower()
        if not low or low in seen_vocab:
            return
        seen_vocab.add(low)
        vocab.append(low)
        vocab_chars += len(low) + 1

    for ev in evs:
        for ip in (ev.src_ip, ev.dst_ip):
            if ip and ip_class(ip) == "ext":
                ext_ips.add(ip)
                _add_vocab(ip)
        if ev.domain:
            dom = norm_ext_domain(ev.domain)
            if dom:
                ext_domains.add(dom)
            _add_vocab(ev.domain)
        if ev.source_type == "zeek_x509":
            subj = str(ev.extra.get("certificate.subject") or "").strip()
            iss = str(ev.extra.get("certificate.issuer") or "").strip()
            if subj and iss and subj == iss and IPV4_RE.search(subj):
                has_self_signed = True
        elif ev.source_type == "zeek_ssl" and ip_class(ev.dst_ip) == "ext" and not ev.domain:
            has_bare_tls = True
        for field_val in (
            ev.event_type,
            ev.user,
            ev.image_path,
            ev.parent_image,
            ev.target_path,
            ev.url,
            ev.command_line[:240] if ev.command_line else "",
        ):
            if field_val:
                _add_vocab(field_val)
        if not ev.command_line and ev.summary:
            _add_vocab(ev.summary[:180])

    return sorted(ext_ips), sorted(ext_domains), has_self_signed, has_bare_tls, " ".join(vocab)


def build_cluster_card(
    graph: ScenarioEntityGraph,
    *,
    cluster_id: str,
    hosts: list[str],
    evs: list[NormalizedEvent],
    pkeys: list[str],
    uniq_hits: list[CandidateHit],
    modalities: list[str],
    login_ids: list[str],
    has_novel_img: bool,
    max_novelty: float = 0.0,
    max_rule_score: float = 0.0,
    total_ev_count: int | None = None,
) -> tuple[str, str]:
    sig_parts: list[str] = []
    highlights: list[str] = []

    valid_pkeys = [k for k in pkeys if k in graph.procs]
    ordered_pkeys = sorted(valid_pkeys, key=lambda k: proc_highlight_key(graph, k))
    for pkey in ordered_pkeys[:5]:
        node = graph.procs[pkey]
        base = path_basename(node.image) or "proc"
        pbase = path_basename(node.parent_image)
        raw_cmd = node.command_line or node.image or ""
        decoded_ps = decode_ps_encoded_command(raw_cmd)
        cmd = f"{raw_cmd[:60]} [dec={decoded_ps[:150]}]" if decoded_ps else raw_cmd[:130]
        prefix = f"{pbase}->{base}" if pbase else base
        highlights.append(f"{prefix}({cmd})")
        sig_parts.append(
            normalize_text(f"{pbase}|{node.image}|{node.command_line}", host=node.host, user=node.user, max_len=120)
        )
        for mev in node.module_events:
            norm_m = norm_path(mev.target_path)
            if norm_m and not norm_m.startswith("c:/windows/system32/"):
                highlights.append(f"DLL:{mev.target_path[-70:]}")
                break
        for aid in node.action_ids[:3]:
            aev = graph.events[aid]
            if aev.event_type in {"eCAR:FILE:CREATE", "eCAR:FILE:READ", "Sysmon:11", "Sysmon:10", "Sysmon:8", "Sysmon:22"}:
                highlights.append(f"{aev.event_type}:{aev.target_path[-70:] or aev.domain}")
        for fev in node.flow_events[:2]:
            if ip_class(fev.dst_ip) == "ext" or fev.dst_port in LATERAL_PORTS:
                highlights.append(f"FLOW->{fev.dst_ip}:{fev.dst_port}")

    for ev in evs:
        if (
            ev.source_type
            in {
                "web_access",
                "web_error",
                "zeek_http",
                "zeek_smtp",
                "zeek_x509",
                "zeek_dns",
                "bash_history",
                "auditd",
                "ids_alert",
                "structured_json",
            }
            or ev.event_type
            in {"WinSec:4769", "WinSec:4698", "WinSec:1102", "WinWMI:5861", "WinApp:1040", "WinApp:1042", "WinBits:59"}
        ) and (ev.physical_id in graph.novelty_scores or ev.physical_id in graph.rule_hits_by_id):
            piece = ev.summary[:120]
            if piece not in highlights and len(highlights) < 6:
                highlights.append(piece)
            if len(sig_parts) < 2:
                sig_parts.append(normalize_text(ev.summary, host=ev.host, user=ev.user, max_len=100))

    if not highlights:
        highlights.append(evs[0].summary[:140])
    if len(evs) > 1:
        best_rule_ev = max(
            evs,
            key=lambda e: (
                max((h.score for h in graph.rule_hits_by_id.get(e.physical_id, ())), default=0.0),
                e.timestamp or 0.0,
            ),
        )
        if graph.rule_hits_by_id.get(best_rule_ev.physical_id):
            br_piece = f"{best_rule_ev.event_type}:{best_rule_ev.summary[:100]}"
            if br_piece not in highlights:
                highlights.append(br_piece)
        tail_ev = evs[-1]
        tail_piece = f"latest={tail_ev.event_type}:{tail_ev.summary[:90]}"
        if tail_ev.summary and tail_ev.summary[:60] not in " ".join(highlights):
            highlights.append(tail_piece)
    if not sig_parts:
        sig_parts.append(normalize_text(evs[0].summary, host=evs[0].host, user=evs[0].user, max_len=100))

    rule_best: dict[str, tuple[float, list[str]]] = {}
    for h in uniq_hits:
        prev = rule_best.get(h.rule_id)
        if prev is None:
            rule_best[h.rule_id] = (h.score, list(h.tactics))
        else:
            best_sc, prev_tas = prev
            merged_tas = list(prev_tas)
            for ta in h.tactics:
                if ta not in merged_tas:
                    merged_tas.append(ta)
            rule_best[h.rule_id] = (max(best_sc, h.score), merged_tas)
    ranked_rules = sorted(rule_best.items(), key=lambda item: (-item[1][0], item[0]))[:4]
    rule_tags = [f"{rid}({'/'.join(tas[:2])})" if tas else rid for rid, (_, tas) in ranked_rules]
    eff_max_rule = max_rule_score or (ranked_rules[0][1][0] if ranked_rules else 0.0)

    non_sys_users: list[str] = []
    sys_users: list[str] = []
    seen_u: set[str] = set()
    for pk in ordered_pkeys[:8]:
        su = short_user(graph.procs[pk].user)
        if su and su not in seen_u:
            seen_u.add(su)
            (sys_users if su in _CARD_SYS_USERS else non_sys_users).append(su)
    for ev in evs[:40]:
        su = short_user(ev.user)
        if su and su not in seen_u:
            seen_u.add(su)
            (sys_users if su in _CARD_SYS_USERS else non_sys_users).append(su)
    top_users = (non_sys_users + sys_users)[:2]
    user_str = f" u={','.join(top_users)}" if top_users else ""

    ext_ip_entries: dict[str, str] = {}
    int_ip_entries: list[str] = []
    seen_int_ip: set[str] = set()
    for ev in evs[:60]:
        if ev.dst_ip and ip_class(ev.dst_ip) == "ext":
            ext_ip_entries.setdefault(ev.dst_ip, f"{ev.dst_ip}:{ev.dst_port}" if ev.dst_port else ev.dst_ip)
        elif ev.src_ip and ip_class(ev.src_ip) == "ext":
            ext_ip_entries.setdefault(ev.src_ip, ev.src_ip)
        elif (
            ev.src_ip
            and ev.dst_ip
            and ip_class(ev.src_ip) == "int"
            and ip_class(ev.dst_ip) == "int"
            and ev.src_ip != ev.dst_ip
            and (ev.dst_port in LATERAL_PORTS or ev.event_type in {"WinSec:4624", "WinSec:4648"})
        ):
            pair_s = f"{ev.src_ip}->{ev.dst_ip}"
            if pair_s not in seen_int_ip:
                seen_int_ip.add(pair_s)
                int_ip_entries.append(pair_s)
    sorted_ext = sorted(
        ext_ip_entries.items(),
        key=lambda item: (graph.ext_ip_total_hits.get(item[0], 0), item[0]),
    )
    ip_tokens = [disp for _, disp in sorted_ext[:2]]
    if len(ip_tokens) < 2 and int_ip_entries:
        ip_tokens.extend(int_ip_entries[: 2 - len(ip_tokens)])
    ip_str = f" ips={','.join(ip_tokens)}" if ip_tokens else ""

    ts_vals = [e.timestamp for e in evs if e.timestamp is not None]
    dur = format_duration(min(ts_vals), max(ts_vals)) if len(ts_vals) >= 2 else ""
    dur_str = f" dur={dur}" if dur else ""
    score_parts: list[str] = []
    if eff_max_rule > 0.0:
        score_parts.append(f"r={eff_max_rule:.2f}")
    if max_novelty > 0.0:
        score_parts.append(f"nov={max_novelty:.2f}")
    score_str = f" {' '.join(score_parts)}" if score_parts else ""

    rule_str = f" rules={','.join(rule_tags)}" if rule_tags else ""
    img_str = " NEW_BIN" if has_novel_img else ""
    login_str = f" +login({len(login_ids)})" if login_ids else ""
    ts_start = evs[0].ts_iso()
    host_str = ",".join(hosts[:3]) or "-"
    mod_str = ",".join(modalities[:5])
    evts_str = (
        f"{len(evs)}/{total_ev_count}"
        if total_ev_count is not None and total_ev_count > len(evs)
        else str(len(evs))
    )
    head_meta = (
        f"[{cluster_id}] ts={ts_start}{dur_str} host={host_str} evts={evts_str}"
        f"{user_str}{score_str} src={mod_str}{ip_str}{img_str}{login_str}{rule_str}"
    )
    hl_budget = max(80, 640 - len(head_meta) - 3)
    hl_text = " ; ".join(highlights[:5])[:hl_budget]
    card = f"{head_meta} | {hl_text}"
    signature = ",".join(sorted(hosts)) + "|" + "||".join(sorted(set(sig_parts))[:4])
    return signature, card[:640]


def materialize_cluster(
    graph: ScenarioEntityGraph,
    cluster_id: str,
    *,
    pkeys: list[str],
    extra_zeek_uids: list[str],
    standalone_ids: list[str],
    lateral_login_ids_by_proc: dict[str, list[str]],
) -> EntityCluster | None:
    core_ids: list[str] = []
    seen_core: set[str] = set()
    ambient_ids: list[str] = []
    seen_amb: set[str] = set()
    seed_ids: list[str] = []
    seen_seeds: set[str] = set()
    rule_hits: list[CandidateHit] = []
    max_nov = 0.0
    max_rule = 0.0
    has_novel_img = False
    zeek_uids: set[str] = set(extra_zeek_uids)

    def _add_core(pid: str) -> None:
        if pid and pid not in seen_core and pid in graph.events:
            seen_core.add(pid)
            core_ids.append(pid)

    def _add_ambient(pid: str) -> None:
        if pid and pid not in seen_core and pid not in seen_amb and pid in graph.events:
            seen_amb.add(pid)
            ambient_ids.append(pid)

    for pkey in pkeys:
        node = graph.procs[pkey]
        if node.has_novel_image:
            has_novel_img = True
        zeek_uids.update(node.zeek_uids)
        is_cont = path_basename(node.image) in CONTAINER_BASENAMES
        p_core, p_amb = classify_process_events(graph, node, is_container=is_cont)
        for pid in p_core:
            _add_core(pid)
        for pid in p_amb:
            _add_ambient(pid)
        for sid in node.seed_ids:
            if sid not in seen_seeds:
                seen_seeds.add(sid)
                seed_ids.append(sid)
        max_nov = max(max_nov, node.max_novelty)
        rule_hits.extend(node.rule_hits)
        for lpid in lateral_login_ids_by_proc.get(pkey, ()):
            _add_core(lpid)

    for zuid in extra_zeek_uids:
        for zpid in graph._expand_zeek_uid(zuid):
            _add_core(zpid)
            ns = graph.novelty_scores.get(zpid, 0.0)
            rh = graph.rule_hits_by_id.get(zpid, [])
            if ns > 0.0 or rh:
                if zpid not in seen_seeds:
                    seen_seeds.add(zpid)
                    seed_ids.append(zpid)
                max_nov = max(max_nov, ns)
                rule_hits.extend(rh)

    for eid in standalone_ids:
        _add_core(eid)
        ns = graph.novelty_scores.get(eid, 0.0)
        rh = graph.rule_hits_by_id.get(eid, [])
        if ns > 0.0 or rh:
            if eid not in seen_seeds:
                seen_seeds.add(eid)
                seed_ids.append(eid)
            max_nov = max(max_nov, ns)
            rule_hits.extend(rh)

    ancestor_ids, login_ids = graph._collect_session_ancestors_and_logins(pkeys)
    for aid in ancestor_ids:
        _add_core(aid)
    for lid in login_ids:
        _add_core(lid)

    ambient_ids = [pid for pid in ambient_ids if pid not in seen_core]
    all_ids = core_ids + ambient_ids
    if not all_ids:
        return None

    dedup_hits: dict[tuple[str, str], CandidateHit] = {}
    for h in rule_hits:
        dedup_hits[(h.physical_id, h.rule_id)] = h
        if h.score > max_rule:
            max_rule = h.score
    uniq_hits = list(dedup_hits.values())

    evs = [graph.events[pid] for pid in all_ids]
    evs.sort(key=lambda e: (e.timestamp if e.timestamp is not None else 0.0, e.physical_id))
    ordered_ids = [e.physical_id for e in evs]
    ordered_core_ids = [pid for pid in ordered_ids if pid in seen_core]
    ordered_amb_ids = [pid for pid in ordered_ids if pid not in seen_core]
    core_evs = [graph.events[pid] for pid in ordered_core_ids] or evs

    ts_vals = [e.timestamp for e in core_evs if e.timestamp is not None]
    hosts = sorted({e.host for e in core_evs if e.host and not graph.is_sensor_host(e.host)})
    if not hosts:
        hosts = sorted({e.host for e in evs if e.host})
    modalities = sorted({e.source_type for e in core_evs})

    distinct_procs = len(pkeys)
    distinct_rules = len({h.rule_id for h in uniq_hits})
    has_cross_source = len(modalities) >= 2
    has_ext_flow = any(
        (e.event_type in {"eCAR:FLOW:CONNECT", "Sysmon:3"} or e.source_type.startswith("zeek_"))
        and ip_class(e.dst_ip) == "ext"
        for e in core_evs
    )
    has_proc_seed = any(graph.procs[k].is_create_seed for k in pkeys)

    score = (
        max_rule * 2.4
        + distinct_rules * 0.55
        + (1.45 if has_novel_img else 0.0)
        + max_nov * 0.85
        + min(distinct_procs, 6) * 0.30
        + min(len(seed_ids), 10) * 0.08
        + (0.35 if has_cross_source else 0.0)
        + (0.20 if has_proc_seed else 0.0)
        + (0.20 if has_ext_flow else 0.0)
        + (0.40 if len(hosts) >= 2 else 0.0)
    )
    if not ordered_core_ids and ordered_amb_ids:
        score *= 0.15

    sig, card = build_cluster_card(
        graph,
        cluster_id=cluster_id,
        hosts=hosts,
        evs=core_evs,
        total_ev_count=len(ordered_ids),
        pkeys=pkeys,
        uniq_hits=uniq_hits,
        modalities=modalities,
        login_ids=login_ids,
        has_novel_img=has_novel_img,
        max_novelty=max_nov,
        max_rule_score=max_rule,
    )
    ext_ips, ext_domains, has_self_signed, has_bare_tls, search_text = build_cluster_member_index(core_evs)

    cluster_obj = EntityCluster(
        cluster_id=cluster_id,
        hosts=hosts,
        start_ts=min(ts_vals) if ts_vals else None,
        end_ts=max(ts_vals) if ts_vals else None,
        score=round(score, 4),
        process_keys=pkeys,
        standalone_event_ids=standalone_ids,
        ancestor_ids=ancestor_ids,
        login_ids=login_ids,
        zeek_uids=sorted(zeek_uids),
        event_ids=ordered_ids,
        core_witness_ids=ordered_core_ids,
        ambient_ids=ordered_amb_ids,
        seed_ids=seed_ids,
        rule_hits=uniq_hits,
        max_novelty=max_nov,
        max_rule_score=max_rule,
        has_novel_image=has_novel_img,
        signature=sig,
        card_summary=card,
        modalities=modalities,
        ext_ips=ext_ips,
        ext_domains=ext_domains,
        has_self_signed_ip_cert=has_self_signed,
        has_bare_ip_tls=has_bare_tls,
        search_text=search_text,
    )
    return cluster_obj


def dedupe_and_rank_clusters(
    graph: ScenarioEntityGraph,
    clusters: list[EntityCluster],
) -> list[EntityCluster]:
    by_sig: dict[str, list[EntityCluster]] = defaultdict(list)
    for c in clusters:
        by_sig[c.signature].append(c)

    ranked: list[EntityCluster] = []
    for group in by_sig.values():
        group.sort(key=lambda c: (-c.score, c.start_ts or 0.0, c.cluster_id))
        rep = group[0]
        group_size = len(group)
        rep.repeat_count = group_size
        group_ts = [m.start_ts for m in group if m.start_ts is not None]
        cadence_tag = ""
        if group_size >= 4 and len(group_ts) >= 4:
            cad, _, _ = classify_cadence(group_ts)
            if cad == "PERIODIC_BG":
                cadence_tag = "PERIODIC_BG"
        is_c2_beacon_like = any(
            m.has_self_signed_ip_cert
            or m.has_bare_ip_tls
            or m.max_rule_score >= 0.85
            or any(h.rule_id == "C2_PERIODIC_BEACONING" for h in m.rule_hits)
            or (
                (
                    bool(m.ext_ips)
                    or any(mod in _RICH_EXT_MODALITIES for mod in m.modalities)
                    or not m.modalities
                )
                and any(
                    not is_strict_benign_infra_domain(d) and bool(graph.is_rare_ext_domain(d))
                    for d in m.ext_domains
                )
            )
            for m in group
        )
        if cadence_tag == "PERIODIC_BG" and is_c2_beacon_like:
            cadence_tag = ""
        was_merged = False
        if 1 < group_size <= 5 and (rep.has_novel_image or rep.max_rule_score >= 0.85) and not cadence_tag:
            combined_ids: list[str] = []
            seen_ids: set[str] = set()
            combined_core_set: set[str] = set()
            for member in group:
                combined_core_set.update(cluster_core_ids(member))
                for pid in member.event_ids:
                    if pid not in seen_ids and pid in graph.events:
                        seen_ids.add(pid)
                        combined_ids.append(pid)
            if len(combined_ids) <= 120:
                was_merged = True
                evs = [graph.events[pid] for pid in combined_ids]
                evs.sort(key=lambda e: (e.timestamp if e.timestamp is not None else 0.0, e.physical_id))
                rep.event_ids = [e.physical_id for e in evs]
                rep.core_witness_ids = [pid for pid in rep.event_ids if pid in combined_core_set]
                rep.ambient_ids = [pid for pid in rep.event_ids if pid not in combined_core_set]
                rep.seed_ids = list(dict.fromkeys(sid for m in group for sid in m.seed_ids))
                rep.process_keys = list(dict.fromkeys(pk for m in group for pk in m.process_keys))
                rep.standalone_event_ids = list(dict.fromkeys(eid for m in group for eid in m.standalone_event_ids))
                rep.ancestor_ids = list(dict.fromkeys(aid for m in group for aid in m.ancestor_ids))
                rep.login_ids = list(dict.fromkeys(lid for m in group for lid in m.login_ids))
                rep.zeek_uids = sorted({u for m in group for u in m.zeek_uids})
                dedup_h: dict[tuple[str, str], CandidateHit] = {}
                for m in group:
                    for h in m.rule_hits:
                        dedup_h[(h.physical_id, h.rule_id)] = h
                rep.rule_hits = list(dedup_h.values())
                rep.max_novelty = max(m.max_novelty for m in group)
                rep.max_rule_score = max(m.max_rule_score for m in group)
                rep.has_novel_image = any(m.has_novel_image for m in group)
                rep.hosts = sorted({h for m in group for h in m.hosts})
                rep.modalities = sorted({mod for m in group for mod in m.modalities})
                ts_vals = [e.timestamp for e in evs if e.timestamp is not None]
                rep.start_ts = min(ts_vals) if ts_vals else rep.start_ts
                rep.end_ts = max(ts_vals) if ts_vals else rep.end_ts
                core_evs = [graph.events[pid] for pid in rep.core_witness_ids] or evs
                _, rep.card_summary = build_cluster_card(
                    graph,
                    cluster_id=rep.cluster_id,
                    hosts=rep.hosts,
                    evs=core_evs,
                    total_ev_count=len(rep.event_ids),
                    pkeys=rep.process_keys,
                    uniq_hits=rep.rule_hits,
                    modalities=rep.modalities,
                    login_ids=rep.login_ids,
                    has_novel_img=rep.has_novel_image,
                    max_novelty=rep.max_novelty,
                    max_rule_score=rep.max_rule_score,
                )
                (
                    rep.ext_ips,
                    rep.ext_domains,
                    rep.has_self_signed_ip_cert,
                    rep.has_bare_ip_tls,
                    rep.search_text,
                ) = build_cluster_member_index(core_evs)
                distinct_rules_rep = len({h.rule_id for h in rep.rule_hits})
                has_ext_rep = any(
                    (e.event_type in {"eCAR:FLOW:CONNECT", "Sysmon:3"} or e.source_type.startswith("zeek_"))
                    and ip_class(e.dst_ip) == "ext"
                    for e in core_evs
                )
                has_proc_seed_rep = any(graph.procs[k].is_create_seed for k in rep.process_keys if k in graph.procs)
                recomputed = (
                    rep.max_rule_score * 2.4
                    + distinct_rules_rep * 0.55
                    + (1.45 if rep.has_novel_image else 0.0)
                    + rep.max_novelty * 0.85
                    + min(len(rep.process_keys), 6) * 0.30
                    + min(len(rep.seed_ids), 10) * 0.08
                    + (0.35 if len(rep.modalities) >= 2 else 0.0)
                    + (0.20 if has_proc_seed_rep else 0.0)
                    + (0.20 if has_ext_rep else 0.0)
                    + (0.40 if len(rep.hosts) >= 2 else 0.0)
                )
                if not rep.core_witness_ids and rep.ambient_ids:
                    recomputed *= 0.15
                rep.score = round(recomputed, 4)
        if cadence_tag:
            rep.cadence_tag = cadence_tag
            if rep.max_rule_score < 0.85 and not rep.has_novel_image:
                rep.score = round(rep.score * 0.32, 4)
            elif rep.max_rule_score < 0.88:
                rep.score = round(rep.score * 0.65, 4)
        elif rep.repeat_count >= 4 and rep.max_rule_score < 0.80:
            rep.score = round(rep.score * 0.45, 4)
        elif rep.repeat_count >= 2 and rep.max_rule_score < 0.80:
            rep.score = round(rep.score * 0.75, 4)
        ranked.append(rep)
        if not was_merged and group_size > 1:
            for sub in group[1:]:
                sub.repeat_count = group_size
                if cadence_tag:
                    sub.cadence_tag = cadence_tag
                    sub.score = round(sub.score * (0.30 if sub.max_rule_score < 0.85 else 0.60), 4)
                elif sub.max_rule_score >= 0.85:
                    sub.score = round(sub.score * 0.92, 4)
                elif group_size >= 4 and sub.max_rule_score < 0.80:
                    sub.score = round(sub.score * 0.40, 4)
                else:
                    sub.score = round(sub.score * 0.70, 4)
                ranked.append(sub)

    ranked.sort(key=lambda c: (-c.score, c.start_ts or 0.0, c.cluster_id))
    for idx, c in enumerate(ranked, start=1):
        old_prefix = f"[{c.cluster_id}]"
        c.cluster_id = f"C{idx:03d}"
        rep_note = f" (x{c.repeat_count})" if c.repeat_count > 1 else ""
        cad_note = f" {c.cadence_tag}" if c.cadence_tag else ""
        c.card_summary = c.card_summary.replace(old_prefix, f"[{c.cluster_id}]{rep_note}{cad_note}", 1)
    return ranked


def build_cross_cluster_links(graph: ScenarioEntityGraph) -> None:
    graph.cross_cluster_links = []
    if len(graph.clusters) < 2:
        return
    clusters_by_host: dict[str, list[EntityCluster]] = defaultdict(list)
    clusters_by_ext_ip: dict[str, list[EntityCluster]] = defaultdict(list)
    clusters_by_ext_dom: dict[str, list[EntityCluster]] = defaultdict(list)
    proc_to_cluster: dict[str, str] = {}
    for c in graph.clusters[:400]:
        for h in c.hosts:
            if not graph.is_sensor_host(h):
                clusters_by_host[h].append(c)
        for pkey in c.process_keys:
            proc_to_cluster[pkey] = c.cluster_id
        if c.ext_ips or c.ext_domains or c.search_text:
            cand_ips = c.ext_ips
            cand_doms = c.ext_domains
        else:
            seen_i: set[str] = set()
            seen_d: set[str] = set()
            for pid in cluster_core_ids(c):
                ev = graph.events.get(pid)
                if ev is None:
                    continue
                for ip in (ev.src_ip, ev.dst_ip):
                    if ip and ip_class(ip) == "ext":
                        seen_i.add(ip)
                if ev.domain:
                    dom = norm_ext_domain(ev.domain)
                    if dom:
                        seen_d.add(dom)
            cand_ips = sorted(seen_i)
            cand_doms = sorted(seen_d)
        for ip in cand_ips:
            if graph.is_rare_ext_ip(ip):
                clusters_by_ext_ip[ip].append(c)
        for dom in cand_doms:
            if graph.is_rare_ext_domain(dom):
                clusters_by_ext_dom[dom].append(c)

    seen_edges: set[tuple[str, str, str]] = set()
    for src_pk, tgt_pk, ev_type in graph.proc_injection_edges:
        src_cid = proc_to_cluster.get(src_pk)
        tgt_cid = proc_to_cluster.get(tgt_pk)
        if not src_cid or not tgt_cid or src_cid == tgt_cid:
            continue
        key = (src_cid, tgt_cid, f"inj:{ev_type}")
        if key not in seen_edges:
            seen_edges.add(key)
            s_img = path_basename(graph.procs[src_pk].image) if src_pk in graph.procs else "proc"
            t_img = path_basename(graph.procs[tgt_pk].image) if tgt_pk in graph.procs else "proc"
            graph.cross_cluster_links.append(
                {
                    "src": src_cid,
                    "dst": tgt_cid,
                    "type": "process_injection",
                    "indicator": f"{ev_type}:{s_img}->{t_img}",
                }
            )

    for ip, group in clusters_by_ext_ip.items():
        if 2 <= len(group) <= 6:
            hub = group[0].cluster_id
            for peer in group[1:5]:
                b = peer.cluster_id
                key = (min(hub, b), max(hub, b), f"ext_ip:{ip}")
                if key not in seen_edges:
                    seen_edges.add(key)
                    graph.cross_cluster_links.append(
                        {"src": hub, "dst": b, "type": "shared_rare_ext_ip", "indicator": ip}
                    )

    for dom, group in clusters_by_ext_dom.items():
        if 2 <= len(group) <= 6:
            hub = group[0].cluster_id
            for peer in group[1:5]:
                b = peer.cluster_id
                key = (min(hub, b), max(hub, b), f"ext_dom:{dom}")
                if key not in seen_edges:
                    seen_edges.add(key)
                    graph.cross_cluster_links.append(
                        {"src": hub, "dst": b, "type": "shared_rare_domain", "indicator": dom}
                    )

    for c in graph.clusters[:250]:
        for pkey in c.process_keys:
            node = graph.procs.get(pkey)
            if node is None:
                continue
            for fev in node.flow_events:
                if ip_class(fev.dst_ip) != "int" or fev.dst_port not in LATERAL_PORTS:
                    continue
                target_host = graph.resolve_ip_host(fev.dst_ip, fev.timestamp)
                if not target_host or target_host == node.host:
                    continue
                ft = fev.timestamp or 0.0
                for tc in clusters_by_host.get(target_host, ()):
                    if tc.cluster_id == c.cluster_id:
                        continue
                    if tc.start_ts is not None and -10.0 <= (tc.start_ts - ft) <= 300.0:
                        key = (c.cluster_id, tc.cluster_id, f"lateral:{fev.dst_port}")
                        if key not in seen_edges:
                            seen_edges.add(key)
                            graph.cross_cluster_links.append(
                                {
                                    "src": c.cluster_id,
                                    "dst": tc.cluster_id,
                                    "type": "lateral_flow",
                                    "indicator": f"{node.host}->{target_host}:{fev.dst_port}",
                                }
                            )


def cluster_pattern_key(graph: ScenarioEntityGraph, cluster: EntityCluster) -> str:
    valid_pkeys = [k for k in cluster.process_keys if k in graph.procs]
    if valid_pkeys:
        ordered = sorted(valid_pkeys, key=lambda k: proc_highlight_key(graph, k))
        parts: list[str] = []
        for pk in ordered[:3]:
            node = graph.procs[pk]
            pbase = path_basename(node.parent_image)
            base = path_basename(node.image) or "proc"
            ncmd = normalize_pattern_cmd(node.command_line or node.image, host=node.host, user=node.user)
            parts.append(f"{pbase}->{base}:{ncmd}")
        if parts:
            return "P|" + "||".join(sorted(set(parts))[:2])
    ev_parts: list[str] = []
    for pid in cluster_core_ids(cluster)[:3]:
        ev = graph.events.get(pid)
        if ev is None:
            continue
        raw_s = ev.command_line or ev.target_path or ev.url or ev.summary or ev.event_type
        ev_parts.append(f"{ev.event_type}:{normalize_pattern_cmd(raw_s, host=ev.host, user=ev.user)}")
    if ev_parts:
        return "E|" + ",".join(cluster.modalities[:2]) + "|" + "||".join(sorted(set(ev_parts))[:2])
    return cluster.signature or cluster.cluster_id


def cluster_anomaly_info(
    graph: ScenarioEntityGraph,
    cluster: EntityCluster,
) -> tuple[tuple[float, int, int, int, int, int, int, float], str]:
    if cluster.ext_ips or cluster.ext_domains or cluster.search_text or cluster.has_self_signed_ip_cert or cluster.has_bare_ip_tls:
        cert_anom = 1 if cluster.has_self_signed_ip_cert else 0
        bare_ip_tls = 1 if cluster.has_bare_ip_tls else 0
        rare_ips = [ip for ip in cluster.ext_ips if graph.is_rare_ext_ip(ip)]
        min_ext_hits = min((graph.ext_ip_total_hits.get(ip, 1) for ip in rare_ips), default=999999)
        rare_ext = 1 if rare_ips or any(graph.is_rare_ext_domain(d) for d in cluster.ext_domains) else 0
    else:
        cert_anom = 0
        bare_ip_tls = 0
        min_ext_hits = 999999
        rare_ext = 0
        for pid in cluster_core_ids(cluster):
            ev = graph.events.get(pid)
            if ev is None:
                continue
            if ev.source_type == "zeek_x509":
                subj = str(ev.extra.get("certificate.subject") or "").strip()
                iss = str(ev.extra.get("certificate.issuer") or "").strip()
                if subj and iss and subj == iss and IPV4_RE.search(subj):
                    cert_anom = 1
            elif ev.source_type == "zeek_ssl" and ip_class(ev.dst_ip) == "ext" and not ev.domain:
                bare_ip_tls = 1
            for ip in (ev.dst_ip, ev.src_ip):
                if ip and graph.is_rare_ext_ip(ip):
                    rare_ext = 1
                    cnt = graph.ext_ip_total_hits.get(ip, 1)
                    if cnt < min_ext_hits:
                        min_ext_hits = cnt
            if ev.domain and graph.is_rare_ext_domain(ev.domain):
                rare_ext = 1
    rank = (
        round(cluster.max_rule_score, 3),
        cert_anom,
        bare_ip_tls,
        rare_ext,
        -min_ext_hits if (rare_ext and min_ext_hits < 999999) else 0,
        1 if cluster.has_novel_image else 0,
        1 if len(cluster.hosts) >= 2 else 0,
        round(cluster.score, 4),
    )
    tags: list[str] = []
    if cluster.max_rule_score >= 0.70:
        tags.append(f"r={cluster.max_rule_score:.2f}")
    if cert_anom:
        tags.append("self_signed_ip_cert")
    elif bare_ip_tls:
        tags.append("bare_ip_tls")
    if rare_ext:
        tags.append(f"rare_ext({min_ext_hits})" if min_ext_hits < 999999 else "rare_ext")
    if cluster.has_novel_image:
        tags.append("NEW_BIN")
    if len(cluster.hosts) >= 2:
        tags.append("xhost")
    return rank, ",".join(tags)


def build_pattern_dedup_pool(graph: ScenarioEntityGraph) -> list[EntityCluster]:
    groups: dict[str, list[EntityCluster]] = defaultdict(list)
    for c in graph.clusters:
        groups[cluster_pattern_key(graph, c)].append(c)

    notes: dict[str, str] = {}
    eligible_ids: set[str] = set()
    for members in groups.values():
        if len(members) <= 2:
            for m in members:
                eligible_ids.add(m.cluster_id)
            continue
        scored = [(cluster_anomaly_info(graph, m), m) for m in members]
        scored.sort(key=lambda item: (item[0][0], item[1].score), reverse=True)
        chosen_here: list[EntityCluster] = [scored[0][1], scored[1][1]]
        chosen_ids = {m.cluster_id for m in chosen_here}
        covered_hosts = {h for m in chosen_here for h in m.hosts if h and not graph.is_sensor_host(h)}
        for (rank_t, _), m in scored[2:]:
            if len(chosen_here) >= 6:
                break
            if m.cluster_id in chosen_ids:
                continue
            m_hosts = {h for h in m.hosts if h and not graph.is_sensor_host(h)}
            adds_new_host = bool(m_hosts - covered_hosts)
            is_strong = rank_t[0] >= 0.85 or (rank_t[5] == 1 and m.score >= 3.5)
            if adds_new_host or (is_strong and len(chosen_here) < 4):
                chosen_here.append(m)
                chosen_ids.add(m.cluster_id)
                covered_hosts.update(m_hosts)
        for m in chosen_here:
            eligible_ids.add(m.cluster_id)

        all_group_hosts = {h for m in members for h in m.hosts if h and not graph.is_sensor_host(h)}
        anomalous_labels: list[str] = []
        for (rank_t, tag_str), m in scored[:4]:
            if tag_str and (rank_t[0] >= 0.70 or rank_t[1] == 1 or rank_t[2] == 1 or rank_t[3] == 1 or rank_t[5] == 1):
                anomalous_labels.append(f"{m.cluster_id}({tag_str})")
        rep = scored[0][1]
        host_span_note = f" across {len(all_group_hosts)} hosts" if len(all_group_hosts) >= 2 else ""
        if anomalous_labels:
            notes[rep.cluster_id] = (
                f" [pattern_group: {len(members)} similar clusters{host_span_note}; anomalous: {', '.join(anomalous_labels[:3])}]"
            )
        else:
            notes[rep.cluster_id] = f" [pattern_group: {len(members)} similar clusters{host_span_note}]"

    graph._pattern_group_notes = notes
    return [c for c in graph.clusters if c.cluster_id in eligible_ids]


_STRATIFIED_BUCKET_WEIGHTS = (30, 6, 15, 10, 4, 10)
_STRATIFIED_WEIGHT_TOTAL = sum(_STRATIFIED_BUCKET_WEIGHTS)
_ENDPOINT_SIGNAL_MODALITIES = frozenset({"ecar", "sysmon", "win_security", "win_xml", "auditd"})
_RICH_EXT_MODALITIES = frozenset(
    {
        "zeek_conn",
        "zeek_ssl",
        "zeek_http",
        "zeek_x509",
        "zeek_files",
        "zeek_pe",
        "zeek_smtp",
        "web_access",
        "web_error",
        "ids_alert",
    }
)
_REAL_EXT_OR_PROC_EVENT_TYPES = frozenset(
    {
        "eCAR:FLOW:CONNECT",
        "eCAR:FLOW:MESSAGE",
        "eCAR:FLOW:START",
        "Sysmon:3",
        "eCAR:PROCESS:CREATE",
        "Sysmon:1",
        "WinSec:4688",
        "auditd:EXECVE",
    }
)
_LOTL_SCRIPT_PROC_BASES = frozenset(
    {
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "certutil.exe",
        "bitsadmin.exe",
        "wmic.exe",
        "schtasks.exe",
        "net.exe",
        "net1.exe",
        "nltest.exe",
        "whoami.exe",
        "ipconfig.exe",
        "systeminfo.exe",
        "tasklist.exe",
        "quser.exe",
        "qwinsta.exe",
        "dsquery.exe",
        "csvde.exe",
        "ldifde.exe",
        "reg.exe",
        "sc.exe",
        "vssadmin.exe",
        "ntdsutil.exe",
        "wevtutil.exe",
        "curl.exe",
        "bash",
        "sh",
        "zsh",
        "dash",
        "python",
        "python3",
        "perl",
        "ruby",
        "php",
        "curl",
        "wget",
        "nc",
        "ncat",
        "socat",
        "ssh",
        "scp",
        "rsync",
        "tar",
        "zip",
        "7z",
        "find",
        "awk",
        "sed",
    }
)


def _has_lotl_or_script_proc(graph: ScenarioEntityGraph, cluster: EntityCluster) -> bool:
    for pk in cluster.process_keys:
        node = graph.procs.get(pk)
        if node is None:
            continue
        if path_basename(node.image) in _LOTL_SCRIPT_PROC_BASES or is_interactive_shell_node(node):
            return True
    for pid in cluster_core_ids(cluster)[:8]:
        ev = graph.events.get(pid)
        if ev is not None and path_basename(ev.image_path) in _LOTL_SCRIPT_PROC_BASES:
            return True
    return False


def _rare_ext_activity_tier(graph: ScenarioEntityGraph, cluster: EntityCluster) -> int:
    core_ids = cluster_core_ids(cluster)
    ev_ids = core_ids if core_ids else cluster.event_ids
    evs = [graph.events[pid] for pid in ev_ids if pid in graph.events]
    is_dns_only = False
    if evs:
        is_dns_only = all(
            ev.source_type == "zeek_dns" or ev.event_type in {"zeek:dns", "Sysmon:22"}
            for ev in evs
        )
    elif cluster.modalities:
        is_dns_only = all(m == "zeek_dns" for m in cluster.modalities)
    if is_dns_only and len(ev_ids) <= 2:
        return 0
    has_rich_mod = any(m in _RICH_EXT_MODALITIES for m in cluster.modalities)
    has_proc_or_flow = bool(cluster.process_keys) and not is_dns_only
    if not has_proc_or_flow and evs:
        has_proc_or_flow = any(
            ev.source_type in _RICH_EXT_MODALITIES or ev.event_type in _REAL_EXT_OR_PROC_EVENT_TYPES
            for ev in evs
        )
    if has_rich_mod or has_proc_or_flow:
        return 2
    return 1


def _compute_stratified_quotas(limit: int) -> tuple[int, int, int, int, int, int]:
    if limit <= 0:
        return (0, 0, 0, 0, 0, 0)
    quotas = [(limit * w) // _STRATIFIED_WEIGHT_TOTAL for w in _STRATIFIED_BUCKET_WEIGHTS]
    rem = limit - sum(quotas)
    if rem > 0:
        remainders = sorted(
            range(len(_STRATIFIED_BUCKET_WEIGHTS)),
            key=lambda idx: (-((limit * _STRATIFIED_BUCKET_WEIGHTS[idx]) % _STRATIFIED_WEIGHT_TOTAL), idx),
        )
        for idx in remainders[:rem]:
            quotas[idx] += 1
    if limit >= len(_STRATIFIED_BUCKET_WEIGHTS):
        for idx in range(len(quotas)):
            if quotas[idx] == 0:
                donor = max(range(len(quotas)), key=lambda i: (quotas[i], -i))
                if quotas[donor] > 1:
                    quotas[donor] -= 1
                    quotas[idx] += 1
    return (quotas[0], quotas[1], quotas[2], quotas[3], quotas[4], quotas[5])


def select_stratified_clusters(
    graph: ScenarioEntityGraph,
    max_clusters: int = 75,
) -> list[EntityCluster]:
    limit = max(1, int(max_clusters))
    pool = build_pattern_dedup_pool(graph)
    if len(pool) <= limit:
        return list(pool)

    selected: list[EntityCluster] = []
    seen: set[str] = set()

    def _take(c: EntityCluster) -> bool:
        if len(selected) >= limit or c.cluster_id in seen:
            return False
        seen.add(c.cluster_id)
        selected.append(c)
        return True

    top_cap, cross_link_cap, host_cap, entity_cap, rare_ext_cap, low_rule_cap = _compute_stratified_quotas(limit)

    for c in pool[: min(top_cap, limit)]:
        _take(c)

    cross_link_quota = min(cross_link_cap, max(0, limit - len(selected)))
    if cross_link_quota > 0 and graph.cross_cluster_links:
        added_links = 0
        for lk in graph.cross_cluster_links[:16]:
            for k in ("src", "dst"):
                if added_links >= cross_link_quota or len(selected) >= limit:
                    break
                c_obj = graph.cluster_by_id.get(str(lk.get(k, "")))
                if c_obj is not None and _take(c_obj):
                    added_links += 1

    host_quota = min(host_cap, max(0, limit - len(selected)))
    if host_quota > 0:
        by_host: dict[str, list[EntityCluster]] = defaultdict(list)
        for c in pool:
            for h in c.hosts:
                if h and not graph.is_sensor_host(h):
                    by_host[h].append(c)
        host_order = sorted(
            by_host,
            key=lambda h: (
                -max((c.max_rule_score, c.score, c.max_novelty) for c in by_host[h])[0],
                -max((c.max_rule_score, c.score, c.max_novelty) for c in by_host[h])[1],
                -max((c.max_rule_score, c.score, c.max_novelty) for c in by_host[h])[2],
                h,
            ),
        )
        added_host = 0
        for pass_idx in (0, 1):
            if added_host >= host_quota or len(selected) >= limit:
                break
            for h in host_order:
                if added_host >= host_quota or len(selected) >= limit:
                    break
                cands = [c for c in by_host[h] if c.cluster_id not in seen]
                if cands and (pass_idx == 0 or len(by_host) <= 8) and _take(cands[0]):
                    added_host += 1

    entity_quota = min(entity_cap, max(0, limit - len(selected)))
    if entity_quota > 0:
        added_ent = 0
        for c in pool:
            if added_ent >= entity_quota or len(selected) >= limit:
                break
            if c.cluster_id in seen:
                continue
            signal_domains = {
                "endpoint" if m in _ENDPOINT_SIGNAL_MODALITIES else m
                for m in c.modalities
            }
            if (c.has_novel_image or len(c.hosts) >= 2 or len(signal_domains) >= 2) and _take(c):
                added_ent += 1

    rare_ext_quota = min(rare_ext_cap, max(0, limit - len(selected)))
    if rare_ext_quota > 0:
        rare_cands: list[tuple[tuple[int, tuple[float, int, int, int, int, int, int, float]], EntityCluster]] = []
        for c in pool:
            if c.cluster_id in seen:
                continue
            rank_t, _ = cluster_anomaly_info(graph, c)
            if rank_t[1] == 1 or rank_t[2] == 1 or rank_t[3] == 1:
                rare_cands.append(((_rare_ext_activity_tier(graph, c), rank_t), c))
        rare_cands.sort(key=lambda item: item[0], reverse=True)
        added_rare = 0
        for _, c in rare_cands:
            if added_rare >= rare_ext_quota or len(selected) >= limit:
                break
            if _take(c):
                added_rare += 1

    low_rule_quota = min(low_rule_cap, max(0, limit - len(selected)))
    if low_rule_quota > 0:
        mod_order = (
            "web_access",
            "web_error",
            "ids_alert",
            "structured_json",
            "auditd",
            "zeek_smtp",
            "zeek_http",
            "zeek_ssl",
            "lotl_proc",
            "winsec_high",
            "bash_history",
            "zeek_x509",
            "zeek_files",
            "zeek_pe",
            "syslog",
            "zeek_other",
        )
        direct_mods = frozenset(mod_order) - {"winsec_high", "zeek_other", "lotl_proc"}
        by_mod: dict[str, list[EntityCluster]] = defaultdict(list)
        lotl_proc_flags: dict[str, int] = {}
        for c in pool:
            if c.cluster_id in seen:
                continue
            bucket_key = next((m for m in c.modalities if m in direct_mods), "")
            if not bucket_key and any(
                graph.events[pid].event_type in _LOW_RULE_EVENT_TYPES
                for pid in cluster_core_ids(c)[:16]
                if pid in graph.events
            ):
                bucket_key = "winsec_high"
            if not bucket_key and any(m in _LOW_RULE_MODALITIES for m in c.modalities):
                bucket_key = "zeek_other"
            if (
                not bucket_key
                and c.cadence_tag != "PERIODIC_BG"
                and any(m in {"ecar", "sysmon", "win_security", "win_xml"} for m in c.modalities)
            ):
                is_lotl_script = _has_lotl_or_script_proc(graph, c)
                if c.has_novel_image or (
                    c.score >= 1.10 and (c.max_novelty >= 0.55 or is_lotl_script)
                ):
                    bucket_key = "lotl_proc"
                    lotl_proc_flags[c.cluster_id] = 1 if is_lotl_script else 0
            if bucket_key:
                by_mod[bucket_key].append(c)
        for mk, cands in by_mod.items():
            if mk == "lotl_proc":
                cands.sort(
                    key=lambda c: (
                        -lotl_proc_flags.get(c.cluster_id, 0),
                        -c.max_novelty,
                        -c.score,
                        c.cluster_id,
                    )
                )
            else:
                cands.sort(key=lambda c: (-c.max_novelty, -c.score, c.cluster_id))
        cursors = {k: 0 for k in mod_order}
        added_low = 0
        progressed = True
        while added_low < low_rule_quota and len(selected) < limit and progressed:
            progressed = False
            for mk in mod_order:
                if added_low >= low_rule_quota or len(selected) >= limit:
                    break
                cands = by_mod.get(mk, ())
                while cursors[mk] < len(cands):
                    cand = cands[cursors[mk]]
                    cursors[mk] += 1
                    if _take(cand):
                        added_low += 1
                        progressed = True
                        break

    for c in pool:
        if len(selected) >= limit:
            break
        _take(c)

    return selected


def render_scenario_overview(graph: ScenarioEntityGraph) -> str:
    endpoint_list = sorted(
        h for h in (graph.endpoint_hosts | set(graph.host_to_ips.keys())) if h and not graph.is_sensor_host(h)
    )
    host_entries: list[str] = []
    for h in endpoint_list[:20]:
        ips = sorted(graph.host_to_ips.get(h, ()))
        host_entries.append(f"{h}({','.join(ips[:2])})" if ips else h)
    src_parts = [f"{k}:{v}" for k, v in graph.source_counts.most_common(12)]
    rare_ext = sorted(
        ((ip, cnt) for ip, cnt in graph.ext_ip_total_hits.items() if graph.is_rare_ext_ip(ip)),
        key=lambda item: (item[1], item[0]),
    )[:12]
    rule_counts: Counter[str] = Counter()
    for hits in graph.rule_hits_by_id.values():
        for h in hits:
            rule_counts[h.rule_id] += 1
    top_rules = [f"{r}:{cnt}" for r, cnt in rule_counts.most_common(12)]
    lines = [
        "Scenario: isolated_enterprise_case",
        f"Total raw events scanned: {graph.total_events} | Indexed in store: {len(graph.store)} | Retained in graph: {len(graph.events)} | Candidate clusters: {len(graph.clusters)}",
        f"Endpoint hosts ({len(endpoint_list)}): {', '.join(host_entries) or '-'}",
        f"Telemetry sources: {', '.join(src_parts) or '-'}",
        f"Top behavioral rule hits: {', '.join(top_rules) or 'none'}",
        f"Rare external IPs (<=20 hits): {', '.join(f'{ip}({cnt})' for ip, cnt in rare_ext) or 'none'}",
    ]
    if graph.cross_cluster_links:
        link_strs = [
            f"{lk['src']}<->{lk['dst']}({lk['type']}:{lk['indicator']})"
            for lk in graph.cross_cluster_links[:10]
        ]
        lines.append(f"Cross-cluster hints: {'; '.join(link_strs)}")
    if graph.slow_causal_host_links:
        slow_strs = [
            f"{lk['src_host']}->{lk['dst_host']}({lk['type']})"
            for lk in graph.slow_causal_host_links[:6]
        ]
        lines.append(f"Slow/AD causal bridges: {'; '.join(slow_strs)}")
    return "\n".join(lines)


def render_cluster_cards(
    graph: ScenarioEntityGraph,
    *,
    max_clusters: int = 75,
    clusters: list[EntityCluster] | None = None,
) -> str:
    chosen = clusters if clusters is not None else select_stratified_clusters(graph, max_clusters=max_clusters)
    if not graph._pattern_group_notes and len(graph.clusters) >= 3:
        build_pattern_dedup_pool(graph)
    return "\n".join(
        f"{c.card_summary}{graph._pattern_group_notes.get(c.cluster_id, '')}"
        for c in chosen
    )
