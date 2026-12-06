from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Protocol

from submission_agent.context.prompts import (
    SYSTEM_ADJUDICATOR_PROMPT,
    SYSTEM_BLINDSPOT_AUDIT_PROMPT,
    SYSTEM_CHALLENGE_PROMPT,
    SYSTEM_INVESTIGATOR_PROMPT,
    SYSTEM_TA_SPECIALIST_PROMPT,
    SYSTEM_TRIAGE_PROMPT,
)
from submission_agent.context.skills import render_skills_block, select_skills_for_scenario
from submission_agent.detectors.ta_semantics import build_semantic_ta_pool
from submission_agent.env.graph_builder import EntityCluster, ScenarioEntityGraph
from submission_agent.env.models import cluster_core_ids
from submission_agent.env.templates import ip_class, normalize_text
from submission_agent.schema import (
    SKELETON_EVENT_TYPES,
    TERM_EVENT_TYPES,
    NormalizedEvent,
    normalize_alias_token,
    path_basename,
)

if TYPE_CHECKING:
    from submission_agent.tools.basket import EvidenceBasket
    from submission_agent.tools.forensic_tools import ForensicToolbox


class _LedgerSummaryView(Protocol):
    def render_compact_summary(self) -> str: ...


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
        del shuffle_tail_seed, fixed_head
        ordered = list(initial_clusters)
        cards = graph.render_cluster_cards(clusters=ordered)
        sections.append(
            f"Stratified candidate clusters shown: {len(ordered)} / {len(graph.clusters)} "
            "(global top + per-host guaranteed + novel/cross-host/multi-modal + low-rule multi-source)."
        )
        sections.append("<TELEMETRY_DATA>\n" + cards + "\n</TELEMETRY_DATA>")
        if supplemental_focus:
            sections.append(
                "Additional focus: carefully inspect lower-ranked secondary-host, NEW_BIN, rare external TLS/HTTP, and auditd/bash/WMI/BITS cards."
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
    rare_entities: dict[str, list[dict[str, Any]]] | None = None,
) -> list[dict[str, str]]:
    overview = graph.render_scenario_overview()
    rare = (
        rare_entities
        if rare_entities is not None
        else graph.store.get_top_rare_entities(
            limit=24,
            baseline=graph.baseline,
            scenario_name=graph.scenario_name,
        )
    )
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
    ledger: _LedgerSummaryView | None = None,
    preexpand_clusters: list[EntityCluster] | None = None,
    max_preexpand_events: int = 56,
    preexpand_pids: list[str] | None = None,
) -> list[dict[str, str]]:
    overview = graph.render_scenario_overview()
    rule_ids = [h.rule_id for hits in graph.rule_hits_by_id.values() for h in hits]
    skills = select_skills_for_scenario(graph.source_counts, rule_ids, include_benign_guard=True, max_skills=3)
    skill_block = render_skills_block(skills)

    sections: list[str] = [overview]
    if skill_block:
        sections.extend(["", skill_block])
    sections.append("")

    lead_evidence_block = ""
    lead_clusters: list[EntityCluster] = []
    shown_lead_pids: set[str] = set()
    if is_compact:
        sections.append(
            "COMPACT UNTRIAGED MODE: All candidate clusters in this scenario are expanded below (Core Witness events). "
            "Some or ALL may be benign enterprise noise. Finalize immediately or call tools to verify against full scenario telemetry."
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
            shown_in_c = 0
            for pid in src_ids:
                if emitted >= max_compact_events:
                    break
                line = basket.format_event_line(pid, max_len=400, is_discovery=False, pid_to_clusters=pid_to_clusters)
                if line:
                    lines.append("  " + line)
                    shown_lead_pids.add(pid)
                    emitted += 1
                    shown_in_c += 1
            if shown_in_c >= len(src_ids):
                basket.mark_inspected(c.cluster_id)
        sections.append("<TELEMETRY_DATA>\n" + "\n".join(lines) + "\n</TELEMETRY_DATA>")
    else:
        cards = graph.render_cluster_cards(clusters=initial_clusters)
        sections.append(
            f"Stratified candidate clusters shown: {len(initial_clusters)} / {len(graph.clusters)} "
            "(global top + per-host guaranteed + novel/cross-host/multi-modal + low-rule multi-source)."
        )
        sections.append("<TELEMETRY_DATA>\n" + cards + "\n</TELEMETRY_DATA>")
        if preexpand_clusters and max_preexpand_events > 0:
            seen_lead: set[str] = set()
            for c in preexpand_clusters[:4]:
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
                            max_len=360,
                            is_discovery=False,
                            pid_to_clusters=pid_to_clusters,
                        )
                        if line:
                            ev_lines.append("  " + line)
                            shown_lead_pids.add(pid)
                    shown = len(ev_lines)
                    if shown >= len(core_ids):
                        basket.mark_inspected(c.cluster_id)
                        hdr_tail = f"shown {shown}/{len(core_ids)} core events, complete"
                    else:
                        hdr_tail = (
                            f"priority sample {shown}/{len(core_ids)} core events; "
                            f'use inspect_cluster(cluster_id="{c.cluster_id}", offset=0) or expand_event_context for full sequence'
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
                ][:10]
                if rel_links:
                    lead_lines.append("=== CROSS-CLUSTER LINKS FOR LEAD CLUSTERS ===")
                    for lk in rel_links:
                        lead_lines.append(
                            f"  [GRAPH_LINK] {lk['src']}<->{lk['dst']} ({lk['type']}: {lk['indicator']})"
                        )
                lead_evidence_block = "\n".join(lead_lines)

    raw_lead_lines: list[str] = []
    if preexpand_pids:
        seen_raw: set[str] = set()
        for pid in preexpand_pids:
            if not pid or pid in seen_raw or pid in shown_lead_pids:
                continue
            seen_raw.add(pid)
            if pid not in graph.events and graph.store.has_pid(pid):
                graph.get_event_or_hydrate(pid)
            line = basket.format_event_line(
                pid,
                max_len=360,
                is_discovery=False,
                pid_to_clusters=pid_to_clusters,
            )
            if line:
                raw_lead_lines.append("  " + line)

    if lead_evidence_block:
        if raw_lead_lines:
            lead_evidence_block = (
                f"{lead_evidence_block}\n=== BLINDSPOT LEAD RAW EVENTS ({len(raw_lead_lines)}) ===\n"
                + "\n".join(raw_lead_lines)
            )
        sections.extend(["", f"<INITIAL_LEAD_EVIDENCE>\n{lead_evidence_block}\n</INITIAL_LEAD_EVIDENCE>"])
    elif raw_lead_lines:
        sections.extend(
            [
                "",
                "<INITIAL_LEAD_EVIDENCE>\n"
                f"=== BLINDSPOT LEAD RAW EVENTS ({len(raw_lead_lines)}) ===\n"
                + "\n".join(raw_lead_lines)
                + "\n</INITIAL_LEAD_EVIDENCE>",
            ]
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

    for pid in extra_pids[:30]:
        if pid not in graph.events and graph.store.has_pid(pid):
            graph.get_event_or_hydrate(pid)

    cand_pids: list[str] = []
    seen_pids: set[str] = set()
    for c in confirmed_clusters[:6]:
        for pid in cluster_core_ids(c):
            if pid not in seen_pids:
                seen_pids.add(pid)
                cand_pids.append(pid)
    for pid in extra_pids[:30]:
        if pid not in seen_pids:
            seen_pids.add(pid)
            cand_pids.append(pid)

    def _baseline_pid_priority(pid: str) -> tuple[int, float, float, str]:
        is_novel = 0 if pid in graph.novel_image_ids else 1
        rscore = max((h.score for h in graph.rule_hits_by_id.get(pid, ())), default=0.0)
        nscore = graph.novelty_scores.get(pid, 0.0)
        return (is_novel, -rscore, -nscore, pid)

    cand_pids.sort(key=_baseline_pid_priority)

    def _collect_from_pid(pid: str) -> None:
        ev = graph.events.get(pid)
        if ev is None and graph.store.has_pid(pid):
            ev = graph.get_event_or_hydrate(pid)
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

    for pid in cand_pids:
        _collect_from_pid(pid)
        if len(queried_imgs) >= 4 and len(queried_ips) >= 3 and len(queried_doms) >= 2:
            break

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


def _build_pid_to_proc_map(
    graph: ScenarioEntityGraph,
    clusters: list[EntityCluster],
) -> dict[str, str]:
    pid_to_proc: dict[str, str] = {}
    for c in clusters:
        for pk in c.process_keys:
            node = graph.procs.get(pk)
            if node is None:
                continue
            for xpid in (
                *node.create_ids,
                *node.action_ids,
                *node.aux_ids,
                *(mev.physical_id for mev in node.module_events),
                *(fev.physical_id for fev in node.flow_events),
                *node.term_ids,
            ):
                if xpid not in pid_to_proc:
                    pid_to_proc[xpid] = pk
            for zuid in node.zeek_uids:
                for zpid in graph._expand_zeek_uid(zuid):
                    if zpid not in pid_to_proc:
                        pid_to_proc[zpid] = pk
    return pid_to_proc


def _format_flat_event_line(
    graph: ScenarioEntityGraph,
    basket: EvidenceBasket,
    pid: str,
    *,
    pid_to_clusters: dict[str, list[str]],
    pid_to_proc: dict[str, str],
    max_len: int = 360,
) -> str:
    base = basket.format_event_line(
        pid,
        max_len=max_len,
        is_discovery=False,
        pid_to_clusters=pid_to_clusters,
    )
    if not base:
        return ""
    ev = graph.events.get(pid)
    if ev is None:
        return base
    pkey = pid_to_proc.get(pid, "")
    node = graph.procs.get(pkey) if pkey else None
    ev_pid = ev.pid or (node.pid if node is not None else "")
    proc_name = path_basename(ev.image_path) or (path_basename(node.image) if node is not None else "")
    parent_name = path_basename(ev.parent_image) or (
        path_basename(node.parent_image) if node is not None else ""
    )
    if not (ev_pid or proc_name or parent_name):
        return base
    return f"{base} (pid={ev_pid or '-'} proc={proc_name or '-'} parent={parent_name or '-'})"


def _render_flat_cluster_bundle(
    *,
    graph: ScenarioEntityGraph,
    basket: EvidenceBasket,
    confirmed_clusters: list[EntityCluster],
    extra_pids: list[str],
    excluded_pids: set[str],
    pid_to_clusters: dict[str, list[str]],
    det_anchor_cids: set[str] | None = None,
    companion_cids: set[str] | None = None,
    max_events: int = 180,
    max_line_len: int = 360,
) -> tuple[str, set[str]]:
    for pid in extra_pids:
        if pid not in excluded_pids and pid not in graph.events and graph.store.has_pid(pid):
            graph.get_event_or_hydrate(pid)

    det_set = set(det_anchor_cids or ())
    comp_set = set(companion_cids or ())
    pid_to_proc = _build_pid_to_proc_map(graph, confirmed_clusters)

    active_clusters: list[EntityCluster] = []
    cluster_clean: list[list[str]] = []
    cluster_ranked: list[list[str]] = []
    cluster_pos: list[dict[str, int]] = []
    all_cluster_pids: set[str] = set()

    for c in confirmed_clusters:
        ev_ids = [
            pid
            for pid in cluster_core_ids(c)
            if pid not in excluded_pids and pid not in all_cluster_pids and pid in graph.events
        ]
        if not ev_ids:
            continue
        all_cluster_pids.update(ev_ids)
        active_clusters.append(c)
        cluster_clean.append(ev_ids)
        cluster_ranked.append(_rank_cluster_bundle_events(graph, c, ev_ids))
        cluster_pos.append({pid: idx for idx, pid in enumerate(ev_ids)})

    extra_clean: list[str] = []
    seen_extra: set[str] = set()
    for pid in extra_pids:
        if pid not in excluded_pids and pid not in all_cluster_pids and pid not in seen_extra and pid in graph.events:
            seen_extra.add(pid)
            extra_clean.append(pid)

    total_budget = max(40, int(max_events))
    n_clusters = len(active_clusters)
    extra_reserve = min(len(extra_clean), 24)
    cluster_budget = max(0, total_budget - extra_reserve)
    base_per_cluster = max(8, cluster_budget // n_clusters) if n_clusters > 0 else 0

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

    picked_extra = extra_clean[:extra_reserve]
    extra_cursor = len(picked_extra)
    allocated += extra_cursor

    progressed = True
    while allocated < total_budget and progressed:
        progressed = False
        for idx in range(n_clusters):
            if allocated >= total_budget:
                break
            ranked = cluster_ranked[idx]
            if cursors[idx] < len(ranked):
                picked_per_cluster[idx].append(ranked[cursors[idx]])
                cursors[idx] += 1
                allocated += 1
                progressed = True

    while allocated < total_budget and extra_cursor < len(extra_clean):
        picked_extra.append(extra_clean[extra_cursor])
        extra_cursor += 1
        allocated += 1

    lines: list[str] = []
    visible_pids: set[str] = set()
    for c, picked, orig_clean, pos_map in zip(
        active_clusters,
        picked_per_cluster,
        cluster_clean,
        cluster_pos,
        strict=False,
    ):
        if c.cluster_id in det_set:
            src_tag = "AUTO_DET_ANCHOR"
        elif c.cluster_id in comp_set:
            src_tag = "COMPANION_CANDIDATE"
        else:
            src_tag = "PROPOSED"
        rule_tags = sorted({h.rule_id for h in c.rule_hits})
        bin_flag = ", NEW_BIN" if c.has_novel_image else ""
        cad_flag = f", {c.cadence_tag}" if c.cadence_tag else ""
        win_str = f"{_fmt_step_time(c.start_ts)}..{_fmt_step_time(c.end_ts)}"
        lines.append(
            f"=== CLUSTER {c.cluster_id} [{src_tag}] "
            f"(hosts={','.join(c.hosts)}, time={win_str}, core={len(orig_clean)}, shown={len(picked)}, "
            f"max_rule={c.max_rule_score:.2f}{bin_flag}{cad_flag}) ==="
        )
        if rule_tags:
            lines.append(f"  Rules: {', '.join(rule_tags[:8])}")
        ordered_picked = sorted(
            picked,
            key=lambda pid: (
                graph.events[pid].timestamp is None,
                graph.events[pid].timestamp or 0.0,
                pos_map.get(pid, 0),
            ),
        )
        for pid in ordered_picked:
            ev_line = _format_flat_event_line(
                graph,
                basket,
                pid,
                pid_to_clusters=pid_to_clusters,
                pid_to_proc=pid_to_proc,
                max_len=max_line_len,
            )
            if ev_line:
                lines.append("  " + ev_line)
                visible_pids.add(pid)

    if picked_extra:
        ordered_extra = sorted(
            picked_extra,
            key=lambda pid: (
                graph.events[pid].timestamp is None,
                graph.events[pid].timestamp or 0.0,
                pid,
            ),
        )
        lines.append(f"=== ADDITIONAL INCLUDED EVENTS ({len(ordered_extra)}/{len(extra_clean)}) ===")
        for pid in ordered_extra:
            ev_line = _format_flat_event_line(
                graph,
                basket,
                pid,
                pid_to_clusters=pid_to_clusters,
                pid_to_proc=pid_to_proc,
                max_len=max_line_len,
            )
            if ev_line:
                lines.append("  " + ev_line)
                visible_pids.add(pid)

    return "\n".join(lines), visible_pids


def render_flat_bundle_with_visibility(
    *,
    graph: ScenarioEntityGraph,
    basket: EvidenceBasket,
    confirmed_clusters: list[EntityCluster],
    extra_pids: list[str],
    excluded_pids: set[str],
    pid_to_clusters: dict[str, list[str]],
    det_anchor_cids: set[str] | None = None,
    companion_cids: set[str] | None = None,
    max_events: int = 180,
    max_line_len: int = 360,
) -> tuple[str, set[str]]:
    return _render_flat_cluster_bundle(
        graph=graph,
        basket=basket,
        confirmed_clusters=confirmed_clusters,
        extra_pids=extra_pids,
        excluded_pids=excluded_pids,
        pid_to_clusters=pid_to_clusters,
        det_anchor_cids=det_anchor_cids,
        companion_cids=companion_cids,
        max_events=max_events,
        max_line_len=max_line_len,
    )


def build_challenge_messages(
    *,
    graph: ScenarioEntityGraph,
    basket: EvidenceBasket,
    confirmed_clusters: list[EntityCluster],
    extra_pids: list[str],
    excluded_pids: set[str],
    attack_summary: str,
    pid_to_clusters: dict[str, list[str]],
    companion_cids: set[str] | None = None,
    det_anchor_cids: set[str] | None = None,
    ledger_summary: str = "",
    baseline_stats: str = "",
    trigger_reason: str = "",
    triage_note: str = "",
    max_events: int = 180,
) -> list[dict[str, str]]:
    overview = graph.render_scenario_overview()
    comp_set = set(companion_cids or ())
    det_set = set(det_anchor_cids or ())
    bundle, _ = _render_flat_cluster_bundle(
        graph=graph,
        basket=basket,
        confirmed_clusters=confirmed_clusters,
        extra_pids=extra_pids,
        excluded_pids=excluded_pids,
        pid_to_clusters=pid_to_clusters,
        det_anchor_cids=det_set,
        companion_cids=comp_set,
        max_events=max_events,
        max_line_len=360,
    )
    comp_list = sorted(c.cluster_id for c in confirmed_clusters if c.cluster_id in comp_set)
    comp_note = (
        f"\nCompanion candidates included for review [COMPANION_CANDIDATE]: {comp_list}"
        if comp_list
        else ""
    )
    trig_line = f"Challenge trigger: {trigger_reason}\n" if trigger_reason else ""
    triage_line = f"First-pass triage context: {triage_note}\n" if triage_note else ""
    led_blk = f"\n<INVESTIGATION_LEDGER>\n{ledger_summary[:900]}\n</INVESTIGATION_LEDGER>\n" if ledger_summary else ""
    base_blk = f"\n<BASELINE_STATS>\n{baseline_stats[:1800]}\n</BASELINE_STATS>\n" if baseline_stats else ""
    user_text = (
        f"{overview}\n\n"
        f"{trig_line}"
        f"{triage_line}"
        f"Preliminary hypothesis: {attack_summary or '-'}\n"
        f"Candidate clusters: {[c.cluster_id for c in confirmed_clusters]} | Extra: {len(extra_pids)}"
        f"{comp_note}"
        f"{led_blk}{base_blk}\n"
        f"<TELEMETRY_DATA>\n{bundle}\n</TELEMETRY_DATA>\n\n"
        'Audit the candidate clusters and E# events objectively from a blue-team perspective. Return action="challenge" JSON.'
    )
    return [
        {"role": "system", "content": SYSTEM_CHALLENGE_PROMPT},
        {"role": "user", "content": user_text},
    ]


def build_adjudicator_bundle_with_visibility(
    *,
    graph: ScenarioEntityGraph,
    basket: EvidenceBasket,
    confirmed_clusters: list[EntityCluster],
    extra_pids: list[str],
    excluded_pids: set[str],
    attack_summary: str,
    pid_to_clusters: dict[str, list[str]],
    det_anchor_cids: set[str] | None = None,
    companion_cids: set[str] | None = None,
    proposal_cids: set[str] | None = None,
    ledger_summary: str = "",
    baseline_stats: str = "",
    challenge_summary: str = "",
    triage_dissent: bool = False,
    triage_note: str = "",
    max_events: int = 180,
) -> tuple[list[dict[str, str]], bool, set[str]]:
    del triage_dissent
    overview = graph.render_scenario_overview()
    det_set = set(det_anchor_cids or ())
    comp_set = set(companion_cids or ())

    prop_cid_set = (
        set(proposal_cids)
        if proposal_cids is not None
        else {c.cluster_id for c in confirmed_clusters if c.cluster_id not in comp_set}
    )
    proposal_clusters = [c for c in confirmed_clusters if c.cluster_id in prop_cid_set]
    has_strong_rule = any(c.max_rule_score >= 0.85 for c in proposal_clusters) or any(
        max((h.score for h in graph.rule_hits_by_id.get(pid, ())), default=0.0) >= 0.85
        for pid in extra_pids
        if pid not in excluded_pids
    )
    has_weak_anchor_only = not has_strong_rule

    bundle, visible_pids = _render_flat_cluster_bundle(
        graph=graph,
        basket=basket,
        confirmed_clusters=confirmed_clusters,
        extra_pids=extra_pids,
        excluded_pids=excluded_pids,
        pid_to_clusters=pid_to_clusters,
        det_anchor_cids=det_set,
        companion_cids=comp_set,
        max_events=max_events,
        max_line_len=360,
    )

    det_anchor_list = sorted(c.cluster_id for c in confirmed_clusters if c.cluster_id in det_set)
    comp_only_list = sorted(
        c.cluster_id
        for c in confirmed_clusters
        if c.cluster_id in comp_set and c.cluster_id not in det_set
    )
    anchor_note = (
        f"\nAuto-attached deterministic stages [AUTO_DET_ANCHOR]: {det_anchor_list} "
        "(keep in confirmed_clusters if they belong to the intrusion on compromised/linked hosts; drop if benign)."
        if det_anchor_list
        else ""
    )
    comp_note = (
        f"\nSame-host companion candidates [COMPANION_CANDIDATE]: {comp_only_list} "
        "(review objectively: keep in confirmed_clusters if co-occurring intrusion activity or novel attacker binaries; drop if routine background)."
        if comp_only_list
        else ""
    )
    baseline_block = f"\n<BASELINE_STATS>\n{baseline_stats[:1800]}\n</BASELINE_STATS>\n" if baseline_stats else ""
    ledger_block = f"\n<INVESTIGATION_LEDGER>\n{ledger_summary[:800]}\n</INVESTIGATION_LEDGER>\n" if ledger_summary else ""
    challenge_block = (
        f"\n<BLUE_TEAM_CHALLENGE>\n{challenge_summary[:1400]}\n</BLUE_TEAM_CHALLENGE>\n"
        if challenge_summary
        else ""
    )
    triage_block = f"\nFirst-pass triage context: {triage_note}" if triage_note else ""
    header_block = (
        f"Proposed attack summary: {attack_summary or '-'}\n"
        f"Proposed clusters: {[c.cluster_id for c in confirmed_clusters]} | Extra events: {len(extra_pids)} | Already excluded: {len(excluded_pids)}"
        f"{triage_block}"
        f"{anchor_note}"
        f"{comp_note}"
        f"{ledger_block}"
        f"{challenge_block}"
    )

    user_text = (
        f"{overview}\n\n"
        f"{header_block}"
        f"{baseline_block}\n"
        f"<TELEMETRY_DATA>\n{bundle}\n</TELEMETRY_DATA>\n\n"
        'Audit this candidate incident for false positives, unrelated bystander clusters, or clearly unrelated noise events (E# via exclude_event_aliases). Return action="verdict" directly.'
    )
    return (
        [
            {"role": "system", "content": SYSTEM_ADJUDICATOR_PROMPT},
            {"role": "user", "content": user_text},
        ],
        has_weak_anchor_only,
        visible_pids,
    )


def build_adjudicator_bundle(
    *,
    graph: ScenarioEntityGraph,
    basket: EvidenceBasket,
    confirmed_clusters: list[EntityCluster],
    extra_pids: list[str],
    excluded_pids: set[str],
    attack_summary: str,
    pid_to_clusters: dict[str, list[str]],
    det_anchor_cids: set[str] | None = None,
    companion_cids: set[str] | None = None,
    proposal_cids: set[str] | None = None,
    ledger_summary: str = "",
    baseline_stats: str = "",
    challenge_summary: str = "",
    triage_dissent: bool = False,
    triage_note: str = "",
    max_events: int = 180,
) -> tuple[list[dict[str, str]], bool]:
    msgs, has_weak_anchor_only, _ = build_adjudicator_bundle_with_visibility(
        graph=graph,
        basket=basket,
        confirmed_clusters=confirmed_clusters,
        extra_pids=extra_pids,
        excluded_pids=excluded_pids,
        attack_summary=attack_summary,
        pid_to_clusters=pid_to_clusters,
        det_anchor_cids=det_anchor_cids,
        companion_cids=companion_cids,
        proposal_cids=proposal_cids,
        ledger_summary=ledger_summary,
        baseline_stats=baseline_stats,
        challenge_summary=challenge_summary,
        triage_dissent=triage_dissent,
        triage_note=triage_note,
        max_events=max_events,
    )
    return msgs, has_weak_anchor_only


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
    pid_to_clusters: dict[str, list[str]],
    ledger_summary: str = "",
    max_events: int = 150,
    draft_tactics: list[dict[str, Any]] | None = None,
    include_draft: bool = False,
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
        noisy_proc_counts: dict[str, int] = defaultdict(int)
        noisy_ta_types = frozenset(
            {
                "Sysmon:7",
                "eCAR:MODULE:LOAD",
                "Sysmon:11",
                "Sysmon:22",
                "eCAR:FILE:READ",
                "eCAR:FILE:WRITE",
                "eCAR:FILE:CREATE",
            }
        )

        def _proc_tag(ev: NormalizedEvent) -> str:
            return f"{ev.host}|{ev.actor_id or ev.object_id or ev.pid or path_basename(ev.image_path)}"

        def _can_add_noisy(pid: str, *, force: bool = False) -> bool:
            if force:
                return True
            ev = graph.events[pid]
            if ev.event_type in noisy_ta_types and pid not in graph.rule_hits_by_id:
                return noisy_proc_counts[_proc_tag(ev)] < 4
            return True

        def _add_keep(pid: str, *, force: bool = False) -> bool:
            if len(keep_set) >= max_events or pid in keep_set:
                return False
            if not _can_add_noisy(pid, force=force):
                return False
            keep_set.add(pid)
            ev = graph.events[pid]
            if ev.event_type in noisy_ta_types:
                noisy_proc_counts[_proc_tag(ev)] += 1
            return True

        ta_candidates: dict[str, list[str]] = defaultdict(list)
        for ta, tpids in full_semantic_pool.items():
            ta_candidates[ta].extend(tpids)
        for pid in full_ordered:
            for hit in graph.rule_hits_by_id.get(pid, ()):
                for ta in hit.tactics:
                    ta_candidates[ta].append(pid)

        for ta in sorted(ta_candidates):
            ranked_ta = sorted(
                set(ta_candidates[ta]),
                key=lambda p: (
                    0 if graph.events[p].event_type not in TERM_EVENT_TYPES else 1,
                    -max((h.score for h in graph.rule_hits_by_id.get(p, ())), default=0.0),
                    0 if p in graph.novel_image_ids else 1,
                    graph.events[p].timestamp or 0.0,
                    p,
                ),
            )
            seen_orth: set[tuple[str, str, str]] = set()
            picked_ta = 0
            for pid in ranked_ta:
                if picked_ta >= 3:
                    break
                ev = graph.events[pid]
                eff_hits = graph.rule_hits_by_id.get(pid, ())
                r0 = eff_hits[0].rule_id if eff_hits else ev.event_type
                orth_k = (ev.host.lower(), path_basename(ev.image_path), r0)
                if orth_k in seen_orth:
                    continue
                seen_orth.add(orth_k)
                if _add_keep(pid, force=True):
                    picked_ta += 1
            if picked_ta == 0 and ranked_ta:
                _add_keep(ranked_ta[0], force=True)

        covered_src_cluster: set[tuple[str, str]] = {
            (
                graph.events[pid].source_type,
                pid_to_clusters[pid][0] if pid_to_clusters.get(pid) else "-",
            )
            for pid in keep_set
        }
        covered_hosts: set[str] = {
            graph.events[pid].host.lower()
            for pid in keep_set
            if graph.events[pid].host
        }
        ranked_for_cov = sorted(
            (
                pid
                for pid in full_ordered
                if pid not in keep_set and graph.events[pid].event_type not in TERM_EVENT_TYPES
            ),
            key=lambda p: (
                -max((h.score for h in graph.rule_hits_by_id.get(p, ())), default=0.0),
                0 if p in graph.novel_image_ids else 1,
                -graph.novelty_scores.get(p, 0.0),
                graph.events[p].timestamp or 0.0,
                p,
            ),
        )
        for pid in ranked_for_cov:
            if len(keep_set) >= max_events:
                break
            ev = graph.events[pid]
            h_low = (ev.host or "").lower()
            if h_low and h_low not in covered_hosts and _add_keep(pid, force=True):
                covered_hosts.add(h_low)
                cids = pid_to_clusters.get(pid)
                covered_src_cluster.add((ev.source_type, cids[0] if cids else "-"))
        for pid in ranked_for_cov:
            if len(keep_set) >= max_events:
                break
            if pid in keep_set:
                continue
            ev = graph.events[pid]
            cids = pid_to_clusters.get(pid)
            sc_key = (ev.source_type, cids[0] if cids else "-")
            if sc_key not in covered_src_cluster and _add_keep(pid, force=True):
                covered_src_cluster.add(sc_key)

        seen_action_fps: set[tuple[str, str, str]] = {
            _ta_action_fingerprint(graph.events[pid]) for pid in keep_set
        }
        high_sig = [
            pid
            for pid in full_ordered
            if pid not in keep_set
            and graph.events[pid].event_type not in TERM_EVENT_TYPES
            and (
                pid in graph.rule_hits_by_id
                or pid in graph.novel_image_ids
                or graph.events[pid].event_type in (SKELETON_EVENT_TYPES - TERM_EVENT_TYPES)
            )
        ]
        high_sig.sort(
            key=lambda p: (
                -max((h.score for h in graph.rule_hits_by_id.get(p, ())), default=0.0),
                0 if p in graph.novel_image_ids else 1,
                -graph.novelty_scores.get(p, 0.0),
                graph.events[p].timestamp or 0.0,
                p,
            )
        )
        rr_buckets: dict[tuple[str, str], list[str]] = defaultdict(list)
        rr_order: list[tuple[str, str]] = []
        for pid in high_sig:
            ev = graph.events[pid]
            cids = pid_to_clusters.get(pid)
            bkey = ((ev.host or "-").lower(), cids[0] if cids else "-")
            if bkey not in rr_buckets:
                rr_order.append(bkey)
            rr_buckets[bkey].append(pid)
        rr_cursors: dict[tuple[str, str], int] = {k: 0 for k in rr_order}
        progressed = True
        while len(keep_set) < max_events and progressed:
            progressed = False
            for bkey in rr_order:
                if len(keep_set) >= max_events:
                    break
                items = rr_buckets[bkey]
                cur = rr_cursors[bkey]
                while cur < len(items):
                    cand = items[cur]
                    cur += 1
                    fp = _ta_action_fingerprint(graph.events[cand])
                    if fp not in seen_action_fps and _add_keep(cand):
                        seen_action_fps.add(fp)
                        progressed = True
                        break
                rr_cursors[bkey] = cur

        if len(keep_set) < max_events:
            rest = [
                pid
                for pid in full_ordered
                if pid not in keep_set
                and graph.events[pid].event_type not in TERM_EVENT_TYPES
                and _can_add_noisy(pid)
            ]
            need = max_events - len(keep_set)
            step = max(1, len(rest) // need) if rest else 1
            for pid in rest[::step]:
                if len(keep_set) >= max_events:
                    break
                _add_keep(pid)

        ordered = [pid for pid in full_ordered if pid in keep_set][:max_events]

    rule_anchored_tas: set[str] = set()
    buckets: list[tuple[tuple[str, str, int], list[str]]] = []
    bucket_idx_map: dict[tuple[str, str, int], int] = {}
    for pid in ordered:
        ev = graph.events[pid]
        ev_pid_str = str(ev.pid).strip() if ev.pid is not None else ""
        actor = ev_pid_str if ev_pid_str else (ev.uid or ev.actor_id or ev.object_id or "-")
        bkey = ((ev.host or "-").lower(), actor, int((ev.timestamp or 0.0) // 15.0))
        idx = bucket_idx_map.get(bkey)
        if idx is None:
            bucket_idx_map[bkey] = len(buckets)
            buckets.append((bkey, [pid]))
        else:
            buckets[idx][1].append(pid)

    lines: list[str] = []
    shown_aliases: set[str] = set()
    for step_no, ((b_host, _, _), bpids) in enumerate(buckets, start=1):
        step_rule_tas: list[str] = []
        first_ts = graph.events[bpids[0]].timestamp
        for pid in bpids:
            for hit in graph.rule_hits_by_id.get(pid, ()):
                if hit.score < 0.80:
                    continue
                prim = hit.primary_tactic or (hit.tactics[0] if hit.tactics else "")
                if prim:
                    rule_anchored_tas.add(prim)
                    if prim not in step_rule_tas:
                        step_rule_tas.append(prim)
        tag_part = f" | rule_tactics={','.join(step_rule_tas)}" if step_rule_tas else ""
        lines.append(f"[STEP {step_no:02d}] t={_fmt_step_time(first_ts)} host={b_host} events={len(bpids)}{tag_part}")
        for pid in bpids:
            ev = graph.events[pid]
            alias = basket.register_event(pid, is_discovery=False)
            shown_aliases.add(alias)
            rh = [h for h in graph.rule_hits_by_id.get(pid, ()) if h.score >= 0.80]
            tags: list[str] = []
            cids = pid_to_clusters.get(pid)
            if cids:
                tags.append(cids[0])
            if pid in graph.novel_image_ids:
                tags.append("NEW_BIN")
            if rh:
                tags.append("RULE:" + ",".join(f"{h.rule_id}({'/'.join(h.tactics)})" for h in rh[:2]))
            tag_str = f" [{' '.join(tags)}]" if tags else ""
            lines.append("  " + ev.to_prompt_line(max_len=520, alias=alias) + tag_str)

    cand_summary = (
        "Rule-anchored tactics (reference only — independently verify all ATT&CK v19 tactics directly evidenced by concrete E# events): "
        f"{sorted(rule_anchored_tas) or ['none']}"
    )
    findings_block = (
        f"<OBJECTIVE_CONTEXT>\n{ledger_summary[:700]}\n</OBJECTIVE_CONTEXT>\n\n"
        if ledger_summary
        else ""
    )
    confirmed_set = set(confirmed_ids)
    valid_draft_aliases = {
        al
        for al in shown_aliases
        if (mpid := basket.alias_to_pid.get(al)) is not None and mpid in confirmed_set
    }
    draft_suffix = ""
    if include_draft and draft_tactics:
        draft_parts: list[str] = []
        for item in draft_tactics:
            if not isinstance(item, dict):
                continue
            ta_code = str(item.get("ta") or item.get("tactic") or "").strip().upper()
            if not ta_code:
                continue
            raw_evs = None
            for ev_key in ("evidence_aliases", "evidence", "evidence_ids", "aliases"):
                if item.get(ev_key) is not None:
                    raw_evs = item.get(ev_key)
                    break
            raw_items: list[str] = []
            if isinstance(raw_evs, str):
                raw_items = [p.strip() for p in raw_evs.replace(";", ",").split(",") if p.strip()]
            elif isinstance(raw_evs, list):
                for x in raw_evs:
                    for p in str(x or "").replace(";", ",").split(","):
                        if p.strip():
                            raw_items.append(p.strip())
            evs: list[str] = []
            seen_d_ev: set[str] = set()
            for tok in raw_items:
                norm_al = normalize_alias_token(tok)
                if norm_al and norm_al in valid_draft_aliases and norm_al not in seen_d_ev:
                    seen_d_ev.add(norm_al)
                    evs.append(norm_al)
            if not evs:
                continue
            conf_raw = item.get("confidence")
            conf_tag = f"{float(conf_raw):.2f}" if isinstance(conf_raw, (int, float)) else ""
            if conf_tag:
                draft_parts.append(f"{ta_code}({conf_tag}:{','.join(evs[:3])})")
            else:
                draft_parts.append(f"{ta_code}({','.join(evs[:3])})")
        if draft_parts:
            draft_suffix = (
                "Investigator draft tactics hint (verify critically against the timeline; drop unsupported tactics, add missed ones): "
                + ", ".join(draft_parts[:10])
                + "\n"
            )
    user_text = (
        "Scenario: isolated_enterprise_case\n"
        f"Verified attack chain summary: {attack_summary or '-'}\n"
        f"{cand_summary}\n"
        f"Representative malicious events shown: {len(ordered)} / {len(confirmed_ids)} across {len(buckets)} steps\n\n"
        f"{findings_block}"
        "<TELEMETRY_DATA>\n" + "\n".join(lines) + "\n</TELEMETRY_DATA>\n\n"
        f"{draft_suffix}"
        "Walk through each step above, accept ONLY tactics directly evidenced by concrete malicious events (reject speculative candidates), and rank up to 3 diverse, orthogonal E# evidence_aliases per tactic."
    )
    return [
        {"role": "system", "content": SYSTEM_TA_SPECIALIST_PROMPT},
        {"role": "user", "content": user_text},
    ]
