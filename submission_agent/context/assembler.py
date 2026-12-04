from __future__ import annotations

import random
from collections import defaultdict
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from submission_agent.context.prompts import (
    SYSTEM_ADJUDICATOR_PROMPT,
    SYSTEM_BLINDSPOT_AUDIT_PROMPT,
    SYSTEM_CHALLENGE_PROMPT,
    SYSTEM_INVESTIGATOR_PROMPT,
    SYSTEM_PRECISION_REFINER_PROMPT,
    SYSTEM_TA_SPECIALIST_PROMPT,
    SYSTEM_TRIAGE_PROMPT,
)
from submission_agent.context.skills import render_skills_block, select_skills_for_scenario
from submission_agent.detectors.ta_semantics import build_semantic_ta_pool
from submission_agent.env.graph_builder import EntityCluster, ScenarioEntityGraph
from submission_agent.env.models import cluster_core_ids
from submission_agent.env.templates import ip_class, normalize_text

if TYPE_CHECKING:
    from submission_agent.orchestration.ledger import InvestigationLedger
    from submission_agent.tools.basket import EvidenceBasket
    from submission_agent.tools.forensic_tools import ForensicToolbox

from submission_agent.schema import (
    SKELETON_EVENT_TYPES,
    TERM_EVENT_TYPES,
    NormalizedEvent,
    norm_path,
    path_basename,
)

_GROUPABLE_NOISE_EVENT_TYPES = frozenset(
    {
        "Sysmon:7",
        "eCAR:MODULE:LOAD",
        "Sysmon:11",
        "eCAR:FILE:READ",
        "eCAR:FILE:CREATE",
        "eCAR:FILE:WRITE",
        "Sysmon:22",
    }
)


def _fmt_step_time(ts: float | None) -> str:
    if ts is None:
        return "-"
    try:
        return datetime.fromtimestamp(ts, tz=UTC).strftime("%H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return "-"


def build_triage_messages(
    *,
    graph: ScenarioEntityGraph,
    basket: EvidenceBasket,
    initial_clusters: list[EntityCluster],
    is_compact: bool,
    pid_to_clusters: dict[str, list[str]],
    max_compact_events: int = 120,
    shuffle_tail_seed: int | None = None,
    fixed_head: int = 35,
    supplemental_focus: bool = False,
) -> list[dict[str, str]]:
    overview = graph.render_scenario_overview()
    sections: list[str] = [overview, ""]
    if is_compact:
        sections.append(
            "COMPACT UNTRIAGED MODE: All candidate clusters in this scenario are expanded below. "
            "Determine independently whether any cluster represents a real cyberattack or all activity is benign."
        )
        lines: list[str] = []
        emitted = 0
        for c in initial_clusters:
            rule_tags = sorted({h.rule_id for h in c.rule_hits})
            bin_flag = ", NEW_BIN" if c.has_novel_image else ""
            cad_flag = f", {c.cadence_tag}" if c.cadence_tag else ""
            src_ids = cluster_core_ids(c)
            lines.append(
                f"=== CANDIDATE {c.cluster_id} (hosts={','.join(c.hosts)}, core={len(src_ids)}/{len(c.event_ids)}{bin_flag}{cad_flag}) ==="
            )
            if rule_tags:
                lines.append(f"  Triggered rules: {', '.join(rule_tags)}")
            for pid in src_ids:
                if emitted >= max_compact_events:
                    break
                line = basket.format_event_line(pid, max_len=400, is_discovery=False, pid_to_clusters=pid_to_clusters)
                if line:
                    lines.append("  " + line)
                    emitted += 1
        sections.append("<TELEMETRY_DATA>\n" + "\n".join(lines) + "\n</TELEMETRY_DATA>")
    else:
        ordered = list(initial_clusters)
        if shuffle_tail_seed is not None and len(ordered) > fixed_head:
            head = ordered[:fixed_head]
            tail = ordered[fixed_head:]
            random.Random(shuffle_tail_seed).shuffle(tail)
            ordered = head + tail
        cards = graph.render_cluster_cards(clusters=ordered)
        sections.append(
            f"Stratified candidate clusters shown: {len(ordered)} / {len(graph.clusters)} "
            "(global top + per-host guaranteed + novel/cross-host/multi-modal + low-rule multi-source)."
        )
        sections.append("<TELEMETRY_DATA>\n" + cards + "\n</TELEMETRY_DATA>")
        if supplemental_focus:
            sections.append(
                "Additional focus: pay close attention to lower-rule multi-host, NEW_BIN, rare external TLS/HTTP, "
                "auditd/bash/WMI/BITS, and secondary-host cards that might be missed by top-rule scanning alone."
            )
    sections.append(
        "Submit your independent first-pass JSON verdict (verdict, confirmed_clusters, suspect_clusters, attack_summary, confidence)."
    )
    return [
        {"role": "system", "content": SYSTEM_TRIAGE_PROMPT},
        {"role": "user", "content": "\n".join(sections)},
    ]


def build_blindspot_audit_messages(
    *,
    graph: ScenarioEntityGraph,
    basket: EvidenceBasket,
    pid_to_clusters: dict[str, list[str]],
    reason: str = "",
) -> list[dict[str, str]]:
    overview = graph.render_scenario_overview()
    rare = graph.store.get_top_rare_entities(limit=24)
    lines: list[str] = []
    for section_title, key in (
        ("RARE COMMANDS IN RAW STORE", "rare_commands"),
        ("RARE IMAGES IN RAW STORE", "rare_images"),
        ("RARE EXTERNAL DESTINATIONS IN RAW STORE", "rare_external"),
        ("PERSISTENCE / AUTH / SECURITY EVENTS IN RAW STORE", "persistence_and_auth"),
    ):
        items = rare.get(key, [])
        if not items:
            continue
        lines.append(f"=== {section_title} ===")
        for item in items[:8]:
            pid = str(item.get("pid") or "")
            cnt = int(item.get("count", 1))
            if not pid:
                continue
            formatted = basket.format_event_line(pid, max_len=360, is_discovery=True, pid_to_clusters=pid_to_clusters)
            if formatted:
                lines.append(f"  (cnt={cnt}) {formatted}")

    if graph.clusters:
        lines.append("=== TOP CANDIDATE CLUSTER CARDS ===")
        for c in graph.clusters[:12]:
            basket.register_visible_clusters([c.cluster_id], is_initial=False)
            lines.append("  " + c.card_summary)

    skills = select_skills_for_scenario(graph.source_counts, (), include_benign_guard=True, max_skills=3)
    skill_block = render_skills_block(skills)
    user_parts = [
        overview,
        f"Audit trigger reason: {reason or 'pre_benign_raw_blindspot_check'}",
        "",
        skill_block,
        "",
        "<TELEMETRY_DATA>\n" + ("\n".join(lines) or "(no rare anomalies surfaced)") + "\n</TELEMETRY_DATA>",
        "",
        "Inspect suspicious raw leads ONLY if concrete living-off-the-land or stealth attack evidence appears; "
        "if activity looks like routine enterprise ops, finalize benign immediately.",
    ]
    return [
        {"role": "system", "content": SYSTEM_BLINDSPOT_AUDIT_PROMPT},
        {"role": "user", "content": "\n".join(user_parts)},
    ]


def build_investigator_initial_messages(
    *,
    graph: ScenarioEntityGraph,
    basket: EvidenceBasket,
    initial_clusters: list[EntityCluster],
    is_compact: bool,
    pid_to_clusters: dict[str, list[str]],
    max_compact_events: int = 120,
    vote_guidance: str = "",
    ledger: InvestigationLedger | None = None,
    preexpand_clusters: list[EntityCluster] | None = None,
    max_preexpand_events: int = 60,
) -> list[dict[str, str]]:
    overview = graph.render_scenario_overview()
    rule_ids = [h.rule_id for hits in graph.rule_hits_by_id.values() for h in hits]
    skills = select_skills_for_scenario(graph.source_counts, rule_ids, include_benign_guard=True, max_skills=3)
    skill_block = render_skills_block(skills)

    sections: list[str] = [overview]
    if skill_block:
        sections.extend(["", skill_block])
    sections.append("")

    if is_compact:
        sections.append(
            "COMPACT UNTRIAGED MODE: All candidate clusters in this scenario are expanded below (Core Witness events). "
            "Some or ALL may be benign enterprise noise. Finalize immediately or call tools to verify against full scenario telemetry."
        )
        lines: list[str] = []
        emitted = 0
        for c in initial_clusters:
            basket.mark_inspected(c.cluster_id)
            rule_tags = sorted({h.rule_id for h in c.rule_hits})
            bin_flag = ", NEW_BIN" if c.has_novel_image else ""
            cad_flag = f", {c.cadence_tag}" if c.cadence_tag else ""
            src_ids = cluster_core_ids(c)
            lines.append(
                f"=== CANDIDATE {c.cluster_id} (hosts={','.join(c.hosts)}, core={len(src_ids)}/{len(c.event_ids)}{bin_flag}{cad_flag}) ==="
            )
            if rule_tags:
                lines.append(f"  Triggered rules: {', '.join(rule_tags)}")
            for pid in src_ids:
                if emitted >= max_compact_events:
                    break
                line = basket.format_event_line(pid, max_len=400, is_discovery=False, pid_to_clusters=pid_to_clusters)
                if line:
                    lines.append("  " + line)
                    emitted += 1
        sections.append("<TELEMETRY_DATA>\n" + "\n".join(lines) + "\n</TELEMETRY_DATA>")
    else:
        cards = graph.render_cluster_cards(clusters=initial_clusters)
        sections.append(
            f"Stratified candidate clusters shown: {len(initial_clusters)} / {len(graph.clusters)} "
            "(global top + per-host guaranteed + novel/cross-host/multi-modal + low-rule multi-source)."
        )
        sections.append("<TELEMETRY_DATA>\n" + cards + "\n</TELEMETRY_DATA>")
        if preexpand_clusters and max_preexpand_events > 0:
            lead_clusters: list[EntityCluster] = []
            seen_lead: set[str] = set()
            for c in preexpand_clusters:
                if c.cluster_id not in seen_lead and cluster_core_ids(c):
                    seen_lead.add(c.cluster_id)
                    lead_clusters.append(c)
            if lead_clusters:
                basket.register_visible_clusters([c.cluster_id for c in lead_clusters], is_initial=False)
                lead_cores = [cluster_core_ids(c) for c in lead_clusters]
                lead_ranked = [
                    _rank_cluster_bundle_events(graph, c, core_ids)
                    for c, core_ids in zip(lead_clusters, lead_cores, strict=False)
                ]
                quotas = [0] * len(lead_clusters)
                rem = int(max_preexpand_events)
                active_idx = [i for i, core_ids in enumerate(lead_cores) if core_ids]
                while rem > 0 and active_idx:
                    share = max(1, rem // len(active_idx))
                    next_active: list[int] = []
                    for idx in active_idx:
                        avail = len(lead_cores[idx]) - quotas[idx]
                        take = min(avail, share, rem)
                        quotas[idx] += take
                        rem -= take
                        if quotas[idx] < len(lead_cores[idx]):
                            next_active.append(idx)
                        if rem <= 0:
                            break
                    active_idx = next_active
                lead_lines: list[str] = []
                for idx, c in enumerate(lead_clusters):
                    core_ids = lead_cores[idx]
                    quota = quotas[idx]
                    pos_map = {pid: pos for pos, pid in enumerate(core_ids)}
                    chosen_pids = sorted(lead_ranked[idx][:quota], key=lambda p: pos_map[p])
                    ev_lines: list[str] = []
                    for pid in chosen_pids:
                        line = basket.format_event_line(
                            pid,
                            max_len=380,
                            is_discovery=False,
                            pid_to_clusters=pid_to_clusters,
                        )
                        if line:
                            ev_lines.append("  " + line)
                    shown = len(ev_lines)
                    if shown >= len(core_ids):
                        basket.mark_inspected(c.cluster_id)
                        hdr_tail = f"shown {shown}/{len(core_ids)} core events, complete"
                    else:
                        hdr_tail = (
                            f"shown {shown}/{len(core_ids)} core events; "
                            f'use inspect_cluster(cluster_id="{c.cluster_id}", offset={shown}) for remaining'
                        )
                    rule_tags = sorted({h.rule_id for h in c.rule_hits})
                    bin_flag = ", NEW_BIN" if c.has_novel_image else ""
                    cad_flag = f", {c.cadence_tag}" if c.cadence_tag else ""
                    lead_lines.append(
                        f"=== LEAD {c.cluster_id} (hosts={','.join(c.hosts)}, {hdr_tail}{bin_flag}{cad_flag}) ==="
                    )
                    if rule_tags:
                        lead_lines.append(f"  Triggered rules: {', '.join(rule_tags)}")
                    lead_lines.extend(ev_lines)
                lead_cid_set = {c.cluster_id for c in lead_clusters}
                rel_links = [
                    lk
                    for lk in graph.cross_cluster_links
                    if str(lk.get("src") or "") in lead_cid_set or str(lk.get("dst") or "") in lead_cid_set
                ][:12]
                if rel_links:
                    lead_lines.append("=== CROSS-CLUSTER LINKS FOR LEAD CLUSTERS ===")
                    for lk in rel_links:
                        lead_lines.append(
                            f"  [GRAPH_LINK] {lk['src']}<->{lk['dst']} ({lk['type']}: {lk['indicator']})"
                        )
                sections.extend(
                    ["", "<INITIAL_LEAD_EVIDENCE>\n" + "\n".join(lead_lines) + "\n</INITIAL_LEAD_EVIDENCE>"]
                )

    if ledger is not None:
        lsum = ledger.render_compact_summary()
        if lsum:
            sections.extend(["", "<PRIOR_FINDINGS>\n" + lsum + "\n</PRIOR_FINDINGS>"])
    if vote_guidance:
        sections.extend(["", vote_guidance])
    sections.append(
        'Decide whether to issue parallel forensic tool queries (action="query") or submit your final verdict (action="finalize").'
    )
    return [
        {"role": "system", "content": SYSTEM_INVESTIGATOR_PROMPT},
        {"role": "user", "content": "\n".join(sections)},
    ]


def _rank_cluster_bundle_events(
    graph: ScenarioEntityGraph,
    cluster: EntityCluster,
    ev_ids: list[str],
) -> list[str]:
    if not ev_ids:
        return []
    seed_set = set(cluster.seed_ids)
    core_set = set(cluster.login_ids) | set(cluster.ancestor_ids)
    tier1: list[str] = []
    tier2: list[str] = []
    tier3: list[str] = []
    tier4: list[str] = []
    seen_sources: set[str] = set()
    for pid in ev_ids:
        ev = graph.events.get(pid)
        src = ev.source_type if ev is not None else ""
        if pid in seed_set or pid in graph.rule_hits_by_id or pid in graph.novel_image_ids:
            tier1.append(pid)
            if src:
                seen_sources.add(src)
        elif pid in core_set or (ev is not None and ev.event_type in SKELETON_EVENT_TYPES):
            tier2.append(pid)
            if src:
                seen_sources.add(src)
        elif src and src not in seen_sources:
            seen_sources.add(src)
            tier3.append(pid)
        else:
            tier4.append(pid)
    return tier1 + tier2 + tier3 + tier4


def render_evidence_bundle_with_groups(
    *,
    graph: ScenarioEntityGraph,
    basket: EvidenceBasket,
    confirmed_clusters: list[EntityCluster],
    extra_pids: list[str],
    excluded_pids: set[str],
    pid_to_clusters: dict[str, list[str]],
    max_events: int = 180,
    max_line_len: int = 400,
    use_core_witness_only: bool = True,
    include_groups: bool = False,
) -> tuple[str, dict[str, list[str]]]:
    cluster_clean: list[list[str]] = []
    cluster_ranked: list[list[str]] = []
    cluster_pos: list[dict[str, int]] = []
    all_cluster_pids: set[str] = set()
    for c in confirmed_clusters:
        src_ids = cluster_core_ids(c) if use_core_witness_only else c.event_ids
        ev_ids = [pid for pid in src_ids if pid not in excluded_pids and pid not in all_cluster_pids]
        all_cluster_pids.update(ev_ids)
        cluster_clean.append(ev_ids)
        cluster_ranked.append(_rank_cluster_bundle_events(graph, c, ev_ids))
        cluster_pos.append({pid: idx for idx, pid in enumerate(ev_ids)})

    extra_clean: list[str] = []
    seen_extra: set[str] = set()
    for pid in extra_pids:
        if pid not in excluded_pids and pid not in all_cluster_pids and pid not in seen_extra:
            seen_extra.add(pid)
            extra_clean.append(pid)

    group_to_pids: dict[str, list[str]] = {}
    group_lines: list[str] = []
    if include_groups:
        raw_groups: dict[tuple[str, str, str, str, str], list[str]] = defaultdict(list)
        for c, ev_ids in zip(confirmed_clusters, cluster_clean, strict=False):
            for pid in ev_ids:
                if pid in graph.rule_hits_by_id:
                    continue
                ev = graph.events.get(pid)
                if ev is None or ev.event_type not in _GROUPABLE_NOISE_EVENT_TYPES:
                    continue
                img = path_basename(ev.image_path) or ev.source_type or "-"
                n_tgt = norm_path(ev.target_path)
                parent_dir = n_tgt.rsplit("/", 1)[0] if "/" in n_tgt else "-"
                raw_groups[(c.cluster_id, ev.host or "-", img, ev.event_type or "-", parent_dir)].append(pid)
        ranked_groups = sorted(
            ((key, pids) for key, pids in raw_groups.items() if len(pids) >= 4),
            key=lambda item: (-len(item[1]), item[0]),
        )[:24]
        if ranked_groups:
            group_lines.append(
                "=== EVENT GROUPS (repeating rule-free module/file/DNS events; cite G# in exclude_group_ids ONLY if samples are clearly routine background noise) ==="
            )
            for idx, ((cid, host, img, etype, parent_dir), pids) in enumerate(ranked_groups, start=1):
                gid = f"G{idx}"
                group_to_pids[gid] = pids
                first_pid = pids[0]
                last_pid = pids[-1]
                sample_pids = [first_pid] if last_pid == first_pid else [first_pid, last_pid]
                sample_parts: list[str] = []
                for spid in sample_pids:
                    alias = basket.register_event(spid)
                    sev = graph.events.get(spid)
                    detail = (sev.target_path or sev.domain or "") if sev is not None else ""
                    if detail:
                        sample_parts.append(f"{alias}({detail[-48:]})")
                    else:
                        sample_parts.append(alias)
                group_lines.append(
                    f"  {gid}: cluster={cid} host={host} img={img} type={etype} dir={parent_dir[-60:]} count={len(pids)} samples={', '.join(sample_parts)}"
                )

    n_clusters = len(confirmed_clusters)
    extra_reserve = min(len(extra_clean), 24)
    cluster_budget = max(0, max_events - extra_reserve)
    base_per_cluster = (
        max(6, min(120, cluster_budget) // n_clusters)
        if n_clusters > 0
        else 0
    )

    picked_per_cluster: list[list[str]] = [[] for _ in range(n_clusters)]
    cursors: list[int] = [0] * n_clusters
    allocated = 0

    for idx in range(n_clusters):
        ranked = cluster_ranked[idx]
        take = min(len(ranked), base_per_cluster, max(0, cluster_budget - allocated))
        if take > 0:
            picked_per_cluster[idx].extend(ranked[:take])
            cursors[idx] = take
            allocated += take

    picked_extra: list[str] = extra_clean[:extra_reserve]
    extra_cursor = len(picked_extra)
    allocated += extra_cursor

    progressed = True
    while allocated < max_events and progressed:
        progressed = False
        for idx in range(n_clusters):
            if allocated >= max_events:
                break
            ranked = cluster_ranked[idx]
            if cursors[idx] < len(ranked):
                picked_per_cluster[idx].append(ranked[cursors[idx]])
                cursors[idx] += 1
                allocated += 1
                progressed = True

    while allocated < max_events and extra_cursor < len(extra_clean):
        picked_extra.append(extra_clean[extra_cursor])
        extra_cursor += 1
        allocated += 1

    lines: list[str] = list(group_lines)
    for c, picked, orig_clean, pos_map in zip(
        confirmed_clusters,
        picked_per_cluster,
        cluster_clean,
        cluster_pos,
        strict=False,
    ):
        rule_tags = sorted({h.rule_id for h in c.rule_hits})
        bin_flag = ", NEW_BIN" if c.has_novel_image else ""
        cad_flag = f", {c.cadence_tag}" if c.cadence_tag else ""
        amb_flag = f", ambient_filtered={len(c.ambient_ids)}" if (use_core_witness_only and c.ambient_ids) else ""
        sensor_flag = ", network_sensor" if (c.hosts and all(graph.is_sensor_host(h) for h in c.hosts)) else ""
        lines.append(
            f"=== CLUSTER {c.cluster_id} (hosts={','.join(c.hosts)}{sensor_flag}, core={len(orig_clean)}/{len(c.event_ids)}, shown={len(picked)}, max_rule={c.max_rule_score:.2f}{bin_flag}{cad_flag}{amb_flag}) ==="
        )
        if rule_tags:
            lines.append(f"  Rules: {', '.join(rule_tags)}")
        ordered_picked = sorted(picked, key=lambda pid: pos_map.get(pid, 0))
        for pid in ordered_picked:
            line = basket.format_event_line(pid, max_len=max_line_len, is_discovery=False, pid_to_clusters=pid_to_clusters)
            if line:
                lines.append("  " + line)

    if picked_extra:
        lines.append(f"=== EXTRA INCLUDED EVENTS ({len(picked_extra)}/{len(extra_clean)}) ===")
        for pid in picked_extra:
            line = basket.format_event_line(pid, max_len=max_line_len, is_discovery=False, pid_to_clusters=pid_to_clusters)
            if line:
                lines.append("  " + line)

    return "\n".join(lines), group_to_pids


def render_evidence_bundle(
    *,
    graph: ScenarioEntityGraph,
    basket: EvidenceBasket,
    confirmed_clusters: list[EntityCluster],
    extra_pids: list[str],
    excluded_pids: set[str],
    pid_to_clusters: dict[str, list[str]],
    max_events: int = 180,
    max_line_len: int = 400,
    use_core_witness_only: bool = True,
) -> str:
    text, _ = render_evidence_bundle_with_groups(
        graph=graph,
        basket=basket,
        confirmed_clusters=confirmed_clusters,
        extra_pids=extra_pids,
        excluded_pids=excluded_pids,
        pid_to_clusters=pid_to_clusters,
        max_events=max_events,
        max_line_len=max_line_len,
        use_core_witness_only=use_core_witness_only,
        include_groups=False,
    )
    return text


def build_auto_baseline_summary(
    *,
    graph: ScenarioEntityGraph,
    toolbox: ForensicToolbox,
    confirmed_clusters: list[EntityCluster],
    extra_pids: list[str],
    max_entities: int = 8,
) -> str:
    queried_imgs: list[str] = []
    queried_ips: list[str] = []
    queried_doms: list[str] = []
    seen: set[str] = set()

    def _collect_from_pid(pid: str) -> None:
        ev = graph.events.get(pid)
        if ev is None:
            return
        if ev.image_path:
            low_img = ev.image_path.replace("\\", "/").lower()
            if low_img not in seen and len(queried_imgs) < 4:
                seen.add(low_img)
                queried_imgs.append(ev.image_path)
        for ip in (ev.dst_ip, ev.src_ip):
            if ip and ip_class(ip) == "ext" and ip not in seen and len(queried_ips) < 3:
                seen.add(ip)
                queried_ips.append(ip)
        if ev.domain and graph.is_rare_ext_domain(ev.domain):
            d = ev.domain.lower()
            if d not in seen and len(queried_doms) < 2:
                seen.add(d)
                queried_doms.append(d)

    for c in confirmed_clusters[:6]:
        for pid in cluster_core_ids(c)[:20]:
            _collect_from_pid(pid)
    for pid in extra_pids[:20]:
        _collect_from_pid(pid)

    blocks: list[str] = []
    count = 0
    for img in queried_imgs:
        if count >= max_entities:
            break
        txt, _, _ = toolbox.get_entity_baseline(image_path=img)
        blocks.append(txt)
        count += 1
    for ip in queried_ips:
        if count >= max_entities:
            break
        txt, _, _ = toolbox.get_entity_baseline(dst_ip=ip)
        blocks.append(txt)
        count += 1
    for dom in queried_doms:
        if count >= max_entities:
            break
        txt, _, _ = toolbox.get_entity_baseline(domain=dom)
        blocks.append(txt)
        count += 1
    return "\n".join(blocks)


def build_challenge_messages(
    *,
    graph: ScenarioEntityGraph,
    basket: EvidenceBasket,
    toolbox: ForensicToolbox,
    confirmed_clusters: list[EntityCluster],
    extra_pids: list[str],
    excluded_pids: set[str],
    attack_summary: str,
    pid_to_clusters: dict[str, list[str]],
    trigger_reason: str = "",
) -> list[dict[str, str]]:
    overview = graph.render_scenario_overview()
    baseline_stats = build_auto_baseline_summary(
        graph=graph,
        toolbox=toolbox,
        confirmed_clusters=confirmed_clusters,
        extra_pids=extra_pids,
    )
    bundle = render_evidence_bundle(
        graph=graph,
        basket=basket,
        confirmed_clusters=confirmed_clusters,
        extra_pids=extra_pids,
        excluded_pids=excluded_pids,
        pid_to_clusters=pid_to_clusters,
        max_events=150,
        max_line_len=380,
    )
    user_text = (
        f"{overview}\n\n"
        f"Challenge trigger reason: {trigger_reason or 'disputed_or_high_risk_case'}\n"
        f"Proposed attack summary: {attack_summary or '-'}\n"
        f"Proposed clusters: {[c.cluster_id for c in confirmed_clusters]}\n\n"
        f"<BASELINE_STATS>\n{baseline_stats or '(no external or binary entities extracted)'}\n</BASELINE_STATS>\n\n"
        f"<TELEMETRY_DATA>\n{bundle}\n</TELEMETRY_DATA>\n\n"
        "Perform an independent blue-team adversarial check on the proposed verdict, clusters, and bystander events."
    )
    return [
        {"role": "system", "content": SYSTEM_CHALLENGE_PROMPT},
        {"role": "user", "content": user_text},
    ]


def build_adjudicator_bundle(
    *,
    graph: ScenarioEntityGraph,
    basket: EvidenceBasket,
    confirmed_clusters: list[EntityCluster],
    extra_pids: list[str],
    excluded_pids: set[str],
    attack_summary: str,
    pid_to_clusters: dict[str, list[str]],
    challenge_summary: str = "",
    ledger_summary: str = "",
    baseline_stats: str = "",
    max_events: int = 180,
    include_groups: bool = False,
) -> tuple[list[dict[str, str]], dict[str, list[str]]]:
    overview = graph.render_scenario_overview()
    bundle, group_to_pids = render_evidence_bundle_with_groups(
        graph=graph,
        basket=basket,
        confirmed_clusters=confirmed_clusters,
        extra_pids=extra_pids,
        excluded_pids=excluded_pids,
        pid_to_clusters=pid_to_clusters,
        max_events=max_events,
        max_line_len=400,
        include_groups=include_groups,
    )
    challenge_block = f"\nBlue-team challenge review:\n{challenge_summary}\n" if challenge_summary else ""
    ledger_block = f"\n<INVESTIGATION_LEDGER>\n{ledger_summary[:1000]}\n</INVESTIGATION_LEDGER>\n" if ledger_summary else ""
    baseline_block = f"\n<BASELINE_STATS>\n{baseline_stats[:1600]}\n</BASELINE_STATS>\n" if baseline_stats else ""
    audit_cue = (
        'Audit this proposed attack for false positives, unrelated benign clusters, or clearly routine repeating background groups (cite G# in exclude_group_ids only when samples confirm benign noise). Return action="verdict" directly.'
        if include_groups
        else 'Audit this proposed attack for false positives, unrelated benign clusters, or bystander events. Return action="verdict" directly.'
    )
    user_text = (
        f"{overview}\n\n"
        f"Proposed attack summary: {attack_summary or '-'}\n"
        f"Proposed clusters: {[c.cluster_id for c in confirmed_clusters]}\n"
        f"Proposed extra events: {len(extra_pids)} | Already excluded: {len(excluded_pids)}"
        f"{challenge_block}"
        f"{ledger_block}"
        f"{baseline_block}\n"
        f"<TELEMETRY_DATA>\n{bundle}\n</TELEMETRY_DATA>\n\n"
        f"{audit_cue}"
    )
    return (
        [
            {"role": "system", "content": SYSTEM_ADJUDICATOR_PROMPT},
            {"role": "user", "content": user_text},
        ],
        group_to_pids,
    )


def build_adjudicator_messages(
    *,
    graph: ScenarioEntityGraph,
    basket: EvidenceBasket,
    confirmed_clusters: list[EntityCluster],
    extra_pids: list[str],
    excluded_pids: set[str],
    attack_summary: str,
    pid_to_clusters: dict[str, list[str]],
    challenge_summary: str = "",
    ledger_summary: str = "",
    baseline_stats: str = "",
    max_events: int = 180,
) -> list[dict[str, str]]:
    msgs, _ = build_adjudicator_bundle(
        graph=graph,
        basket=basket,
        confirmed_clusters=confirmed_clusters,
        extra_pids=extra_pids,
        excluded_pids=excluded_pids,
        attack_summary=attack_summary,
        pid_to_clusters=pid_to_clusters,
        challenge_summary=challenge_summary,
        ledger_summary=ledger_summary,
        baseline_stats=baseline_stats,
        max_events=max_events,
        include_groups=False,
    )
    return msgs


def build_precision_refiner_messages(
    *,
    graph: ScenarioEntityGraph,
    basket: EvidenceBasket,
    confirmed_clusters: list[EntityCluster],
    all_confirmed_ids: list[str],
    locked_pids: set[str],
    pid_to_clusters: dict[str, list[str]],
    pid_to_proc_key: dict[str, str],
    attack_summary: str = "",
    ledger_summary: str = "",
    max_groups: int = 28,
) -> tuple[list[dict[str, str]], dict[str, list[str]]]:
    cluster_by_id = {c.cluster_id: c for c in confirmed_clusters}
    locked_ordered: list[str] = []
    grouped_pids: dict[tuple[str, str, str], list[str]] = defaultdict(list)

    for pid in all_confirmed_ids:
        ev = graph.events.get(pid)
        if ev is None:
            continue
        if pid in locked_pids or bool(graph.rule_hits_by_id.get(pid)):
            locked_ordered.append(pid)
            continue
        cids = pid_to_clusters.get(pid) or []
        cid = next((x for x in cids if x in cluster_by_id), cids[0] if cids else "-")
        pkey = pid_to_proc_key.get(pid) or f"host:{ev.host or '-'}"
        grouped_pids[(cid, pkey, ev.event_type or ev.source_type or "-")].append(pid)

    cand_groups: list[tuple[tuple[str, str, str], list[str]]] = []
    for gkey, gpids in grouped_pids.items():
        cid, pkey, etype = gkey
        cl = cluster_by_id.get(cid)
        node = graph.procs.get(pkey)
        is_zero_rule_cluster = cl is not None and cl.max_rule_score < 0.75 and not cl.has_novel_image
        is_bystander_proc = (
            node is not None
            and not node.rule_hits
            and not node.has_novel_image
            and len(gpids) >= 2
        )
        is_extreme_bulk_noise = (
            etype in _GROUPABLE_NOISE_EVENT_TYPES
            and len(gpids) >= 12
        )
        if is_zero_rule_cluster or is_bystander_proc or is_extreme_bulk_noise:
            cand_groups.append((gkey, gpids))

    if not cand_groups:
        return [], {}

    cand_groups.sort(
        key=lambda item: (
            -len(item[1]),
            graph.events[item[1][0]].timestamp or 0.0,
            item[0],
        )
    )
    cand_groups = cand_groups[:max_groups]

    locked_lines: list[str] = []
    locked_ordered.sort(key=lambda p: (graph.events[p].timestamp or 0.0, p))
    for pid in locked_ordered[:35]:
        line = basket.format_event_line(pid, max_len=320, is_discovery=False, pid_to_clusters=pid_to_clusters)
        if line:
            locked_lines.append("  " + line)

    group_to_pids: dict[str, list[str]] = {}
    group_lines: list[str] = []
    for g_idx, ((cid, pkey, etype), gpids) in enumerate(cand_groups, start=1):
        gid = f"G{g_idx}"
        gpids_sorted = sorted(gpids, key=lambda p: (graph.events[p].timestamp or 0.0, p))
        group_to_pids[gid] = gpids_sorted
        node = graph.procs.get(pkey)
        first_ev = graph.events[gpids_sorted[0]]
        last_ev = graph.events[gpids_sorted[-1]]
        proc_label = path_basename(node.image) if node is not None and node.image else path_basename(first_ev.image_path) or "-"
        new_bin_tag = " NEW_BIN" if (node is not None and node.has_novel_image) else ""
        t_span = f"{_fmt_step_time(first_ev.timestamp)}..{_fmt_step_time(last_ev.timestamp)}"
        cl = cluster_by_id.get(cid)
        cl_rule_tag = f"cluster_max_rule={cl.max_rule_score:.2f}" if cl is not None else "cluster_max_rule=0.00"
        group_lines.append(
            f"[{gid}] count={len(gpids_sorted)} cluster={cid} ({cl_rule_tag}) host={first_ev.host or '-'} "
            f"proc={proc_label}{new_bin_tag} type={etype} span={t_span}"
        )
        sample_idxs = [0]
        if len(gpids_sorted) >= 3:
            sample_idxs.append(len(gpids_sorted) // 2)
        if len(gpids_sorted) >= 2:
            sample_idxs.append(len(gpids_sorted) - 1)
        seen_s: set[int] = set()
        for si in sample_idxs:
            if si in seen_s:
                continue
            seen_s.add(si)
            sline = basket.format_event_line(
                gpids_sorted[si],
                max_len=300,
                is_discovery=False,
                pid_to_clusters=pid_to_clusters,
            )
            if sline:
                group_lines.append("  " + sline)

    ledger_block = f"\n<INVESTIGATION_LEDGER>\n{ledger_summary[:800]}\n</INVESTIGATION_LEDGER>\n" if ledger_summary else ""
    user_text = (
        f"Confirmed attack summary: {attack_summary or '-'}\n"
        f"Confirmed clusters: {[c.cluster_id for c in confirmed_clusters]} | "
        f"Total confirmed events: {len(all_confirmed_ids)} (locked={len(locked_ordered)}, "
        f"candidate_groups={len(group_to_pids)} covering {sum(len(v) for v in group_to_pids.values())} events)"
        f"{ledger_block}\n"
        "<LOCKED_ATTACK_CHAIN>\n" + ("\n".join(locked_lines) or "(none)") + "\n</LOCKED_ATTACK_CHAIN>\n\n"
        "<CANDIDATE_ZERO_RULE_GROUPS>\n" + "\n".join(group_lines) + "\n</CANDIDATE_ZERO_RULE_GROUPS>\n\n"
        "Return JSON with exclude_group_ids listing ONLY unmistakably unrelated bystander noise groups (or [] to keep all)."
    )
    return (
        [
            {"role": "system", "content": SYSTEM_PRECISION_REFINER_PROMPT},
            {"role": "user", "content": user_text},
        ],
        group_to_pids,
    )


def _ta_action_fingerprint(ev: NormalizedEvent) -> tuple[str, str, str]:
    host = (ev.host or "-").lower()
    etype = ev.event_type or ev.source_type or "-"
    img = path_basename(ev.image_path)
    if ev.command_line:
        sig_body = normalize_text(ev.command_line, host=ev.host, user=ev.user, max_len=64)
    elif ev.target_path:
        sig_body = normalize_text(ev.target_path, host=ev.host, user=ev.user, max_len=64)
    elif ev.domain:
        sig_body = ev.domain.strip().lower().rstrip(".")[:64]
    elif ev.dst_ip:
        sig_body = f"{ev.dst_ip}:{ev.dst_port}"
    elif ev.url:
        sig_body = normalize_text(ev.url, host=ev.host, user=ev.user, max_len=64)
    else:
        sig_body = normalize_text(ev.summary, host=ev.host, user=ev.user, max_len=64)
    return (host, etype, f"{img}|{sig_body}")


def build_ta_specialist_messages(
    *,
    graph: ScenarioEntityGraph,
    basket: EvidenceBasket,
    confirmed_ids: list[str],
    attack_summary: str,
    draft_tactics: list[dict[str, object]],
    pid_to_clusters: dict[str, list[str]],
    ledger_summary: str = "",
    max_events: int = 160,
    include_draft: bool = True,
) -> list[dict[str, str]]:
    for pid in confirmed_ids:
        if pid not in graph.events and graph.store.has_pid(pid):
            graph.get_event_or_hydrate(pid)

    full_ordered = sorted(
        (pid for pid in confirmed_ids if pid in graph.events),
        key=lambda pid: (graph.events[pid].timestamp or 0.0, pid),
    )

    full_semantic_pool = build_semantic_ta_pool(
        full_ordered,
        events_by_id=graph.events,
        rule_hits_by_id=graph.rule_hits_by_id,
    )

    ordered = full_ordered
    if len(full_ordered) > max_events:
        keep_set: set[str] = set()
        for ta_pids in full_semantic_pool.values():
            ranked_ta = sorted(
                ta_pids,
                key=lambda p: (
                    -max((h.score for h in graph.rule_hits_by_id.get(p, ())), default=0.0),
                    0 if p in graph.novel_image_ids else 1,
                    graph.events[p].timestamp or 0.0,
                    p,
                ),
            )
            for pid in ranked_ta[:2]:
                if len(keep_set) < max_events:
                    keep_set.add(pid)

        seen_action_fps: set[tuple[str, str, str]] = {
            _ta_action_fingerprint(graph.events[pid]) for pid in keep_set
        }
        high_sig = [pid for pid in full_ordered if pid in graph.rule_hits_by_id or pid in graph.novel_image_ids]
        ranked_high_sig = sorted(
            high_sig,
            key=lambda p: (
                -max((h.score for h in graph.rule_hits_by_id.get(p, ())), default=0.0),
                0 if p in graph.novel_image_ids else 1,
                graph.events[p].timestamp or 0.0,
                p,
            ),
        )
        for pid in ranked_high_sig:
            if len(keep_set) >= max_events:
                break
            if pid in keep_set:
                continue
            fp = _ta_action_fingerprint(graph.events[pid])
            if fp not in seen_action_fps:
                seen_action_fps.add(fp)
                keep_set.add(pid)

        for pid in full_ordered:
            if len(keep_set) >= max_events:
                break
            if pid in keep_set:
                continue
            ev = graph.events[pid]
            if ev.event_type in TERM_EVENT_TYPES:
                continue
            fp = _ta_action_fingerprint(ev)
            if fp not in seen_action_fps:
                seen_action_fps.add(fp)
                keep_set.add(pid)

        for pid in high_sig[: max_events * 2 // 3]:
            if len(keep_set) >= max_events:
                break
            keep_set.add(pid)

        covered_src_cluster: set[tuple[str, str]] = set()
        covered_step_buckets: set[tuple[str, str, int]] = set()
        for pid in full_ordered:
            if pid not in keep_set:
                continue
            ev = graph.events[pid]
            cids = pid_to_clusters.get(pid)
            covered_src_cluster.add((ev.source_type, cids[0] if cids else "-"))
            actor = ev.actor_id or ev.object_id or ev.pid or ev.uid or ev.physical_id
            covered_step_buckets.add((ev.host or "-", actor, int((ev.timestamp or 0.0) // 15.0)))
        for pid in full_ordered:
            if len(keep_set) >= max_events:
                break
            if pid in keep_set:
                continue
            ev = graph.events[pid]
            if ev.event_type in TERM_EVENT_TYPES:
                continue
            cids = pid_to_clusters.get(pid)
            sc_key = (ev.source_type, cids[0] if cids else "-")
            if sc_key not in covered_src_cluster:
                covered_src_cluster.add(sc_key)
                keep_set.add(pid)
                actor = ev.actor_id or ev.object_id or ev.pid or ev.uid or ev.physical_id
                covered_step_buckets.add((ev.host or "-", actor, int((ev.timestamp or 0.0) // 15.0)))
        for pid in full_ordered:
            if len(keep_set) >= max_events:
                break
            if pid in keep_set:
                continue
            ev = graph.events[pid]
            if ev.event_type in TERM_EVENT_TYPES:
                continue
            actor = ev.actor_id or ev.object_id or ev.pid or ev.uid or ev.physical_id
            sb_key = (ev.host or "-", actor, int((ev.timestamp or 0.0) // 15.0))
            if sb_key not in covered_step_buckets:
                covered_step_buckets.add(sb_key)
                keep_set.add(pid)
        if len(keep_set) < max_events:
            rest = [pid for pid in full_ordered if pid not in keep_set]
            need = max_events - len(keep_set)
            step = max(1, len(rest) // need) if rest else 1
            for pid in rest[::step][:need]:
                keep_set.add(pid)
        ordered = [pid for pid in full_ordered if pid in keep_set][:max_events]

    pid_sem_tas: dict[str, list[str]] = defaultdict(list)
    ordered_set = set(ordered)
    for ta, pids in full_semantic_pool.items():
        for pid in pids:
            if pid in ordered_set and ta not in pid_sem_tas[pid]:
                pid_sem_tas[pid].append(ta)

    rule_anchored_tas: set[str] = set()
    sem_only_tas: set[str] = set()
    buckets: list[tuple[tuple[str, str, int], list[str]]] = []
    bucket_idx_map: dict[tuple[str, str, int], int] = {}
    for pid in ordered:
        ev = graph.events[pid]
        actor = ev.actor_id or ev.object_id or ev.pid or ev.uid or ev.physical_id
        bkey = (ev.host or "-", actor, int((ev.timestamp or 0.0) // 15.0))
        idx = bucket_idx_map.get(bkey)
        if idx is None:
            bucket_idx_map[bkey] = len(buckets)
            buckets.append((bkey, [pid]))
        else:
            buckets[idx][1].append(pid)

    lines: list[str] = []
    for step_no, ((b_host, _, _), bpids) in enumerate(buckets, start=1):
        step_rule_tas: list[str] = []
        step_sem_tas: list[str] = []
        first_ts = graph.events[bpids[0]].timestamp
        for pid in bpids:
            for hit in graph.rule_hits_by_id.get(pid, ()):
                prim = hit.primary_tactic or (hit.tactics[0] if hit.tactics else "")
                secs = hit.secondary_tactics or (hit.tactics[1:] if len(hit.tactics) > 1 else ())
                if prim:
                    rule_anchored_tas.add(prim)
                    if prim not in step_rule_tas:
                        step_rule_tas.append(prim)
                for ta in secs:
                    if ta not in step_rule_tas and ta not in step_sem_tas:
                        step_sem_tas.append(ta)
            for ta in pid_sem_tas.get(pid, ()):
                if ta not in step_rule_tas and ta not in step_sem_tas:
                    step_sem_tas.append(ta)
        for ta in step_sem_tas:
            if ta not in rule_anchored_tas:
                sem_only_tas.add(ta)
        step_tags = []
        if step_rule_tas:
            step_tags.append(f"rule_tactics={','.join(step_rule_tas)}")
        if step_sem_tas:
            step_tags.append(f"cand_tactics={','.join(step_sem_tas)}")
        tag_part = " | " + " | ".join(step_tags) if step_tags else ""
        lines.append(f"[STEP {step_no:02d}] t={_fmt_step_time(first_ts)} host={b_host} events={len(bpids)}{tag_part}")
        for pid in bpids:
            ev = graph.events[pid]
            alias = basket.register_event(pid, is_discovery=False)
            rh = graph.rule_hits_by_id.get(pid, [])
            tags: list[str] = []
            cids = pid_to_clusters.get(pid)
            if cids:
                tags.append(cids[0])
            if pid in graph.novel_image_ids:
                tags.append("NEW_BIN")
            if rh:
                tags.append("RULE:" + ",".join(f"{h.rule_id}({'/'.join(h.tactics)})" for h in rh[:2]))
            sem_here = [ta for ta in pid_sem_tas.get(pid, ()) if not any(ta in h.tactics for h in rh)]
            if sem_here:
                tags.append("CAND:" + ",".join(sem_here[:4]))
            tag_str = f" [{' '.join(tags)}]" if tags else ""
            lines.append("  " + ev.to_prompt_line(max_len=520, alias=alias) + tag_str)

    sem_only_tas -= rule_anchored_tas
    cand_summary = (
        "Heuristic hints (NOT an exhaustive list — independently nominate any ATT&CK v19 tactic directly evidenced by a concrete E# event): "
        f"Rule-anchored candidate tactics: {sorted(rule_anchored_tas) or ['none']} | "
        f"Semantic-only candidate tactics (require strict direct evidence to accept): {sorted(sem_only_tas) or ['none']}"
    )
    findings_block = (
        f"<INVESTIGATION_FINDINGS>\n{ledger_summary[:900]}\n</INVESTIGATION_FINDINGS>\n\n"
        if ledger_summary
        else ""
    )
    draft_line = ""
    if include_draft:
        draft_summary = (
            ", ".join(
                f"{d.get('ta')}({d.get('confidence', '?')}:{d.get('evidence_aliases', [])})"
                for d in draft_tactics
                if isinstance(d, dict) and d.get("ta")
            )
            or "none"
        )
        draft_line = (
            f"\nDraft tactics from investigation (verify critically, drop unsupported ones, add missed ones): {draft_summary}"
        )
    user_text = (
        "Scenario: isolated_enterprise_case\n"
        f"Verified attack chain summary: {attack_summary or '-'}\n"
        f"{cand_summary}\n"
        f"Verified malicious events shown: {len(ordered)} / {len(confirmed_ids)} across {len(buckets)} steps\n\n"
        f"{findings_block}"
        "<TELEMETRY_DATA>\n" + "\n".join(lines) + "\n</TELEMETRY_DATA>"
        f"{draft_line}\n\n"
        "Walk through each step above, accept ONLY tactics directly evidenced by concrete malicious events (reject speculative candidates), and rank up to 3 diverse E# evidence_aliases per tactic."
    )
    return [
        {"role": "system", "content": SYSTEM_TA_SPECIALIST_PROMPT},
        {"role": "user", "content": user_text},
    ]
