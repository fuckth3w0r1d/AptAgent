from __future__ import annotations

import random
from collections import defaultdict
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Protocol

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
from submission_agent.env.models import (
    CONTAINER_BASENAMES,
    REMOTE_EXEC_PARENTS,
    ActionAtom,
    cluster_core_ids,
)
from submission_agent.env.templates import ip_class, normalize_text
from submission_agent.env.witness_extractor import build_cluster_action_atoms

if TYPE_CHECKING:
    from submission_agent.tools.basket import EvidenceBasket
    from submission_agent.tools.forensic_tools import ForensicToolbox


class _LedgerSummaryView(Protocol):
    def render_compact_summary(self) -> str: ...

from submission_agent.schema import (
    SKELETON_EVENT_TYPES,
    TERM_EVENT_TYPES,
    CandidateHit,
    NormalizedEvent,
    norm_path,
    path_basename,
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


def build_challenge_messages(
    *,
    graph: ScenarioEntityGraph,
    basket: EvidenceBasket,
    confirmed_clusters: list[EntityCluster],
    extra_pids: list[str],
    excluded_pids: set[str],
    attack_summary: str,
    pid_to_clusters: dict[str, list[str]],
    ledger_summary: str = "",
    baseline_stats: str = "",
) -> list[dict[str, str]]:
    for pid in extra_pids:
        if pid not in excluded_pids and pid not in graph.events and graph.store.has_pid(pid):
            graph.get_event_or_hydrate(pid)
    overview = graph.render_scenario_overview()
    lines: list[str] = []
    atom_counter = 0
    seen_pids: set[str] = set()
    for c in confirmed_clusters:
        atoms = c.action_atoms or build_cluster_action_atoms(graph, c)
        rule_tags = sorted({h.rule_id for h in c.rule_hits})
        cad = f", {c.cadence_tag}" if c.cadence_tag else ""
        nb = ", NEW_BIN" if c.has_novel_image else ""
        lines.append(
            f"=== CLUSTER {c.cluster_id} (hosts={','.join(c.hosts)}, max_rule={c.max_rule_score:.2f}, atoms={len(atoms)}{nb}{cad}) ==="
        )
        if rule_tags:
            lines.append(f"  Rules: {', '.join(rule_tags[:8])}")
        for atom in atoms[:16]:
            active_members = [p for p in atom.member_pids if p not in excluded_pids]
            if not active_members:
                continue
            atom_counter += 1
            seen_pids.update(active_members)
            rep_pid = atom.primary_pid if atom.primary_pid in active_members else active_members[0]
            ev_line = basket.format_event_line(rep_pid, max_len=280, is_discovery=False, pid_to_clusters=pid_to_clusters)
            tier_tag = "LOCKED_ANCHOR" if atom.is_locked else "PRUNABLE_ATOM"
            m_tag = f" [mirrors:{len(atom.non_term_pids or active_members)}]" if len(active_members) > 1 else ""
            lines.append(f"  A{atom_counter} [{tier_tag} | {atom.atom_type}]{m_tag} {ev_line}")
        if len(atoms) > 16:
            lines.append(f"  ... (+{len(atoms) - 16} additional atoms in {c.cluster_id})")
    unrendered = [p for p in extra_pids if p not in excluded_pids and p not in seen_pids and p in graph.events]
    if unrendered:
        lines.append(f"=== ADDITIONAL EVENTS ({len(unrendered)}) ===")
        for pid in unrendered[:20]:
            ev_line = basket.format_event_line(pid, max_len=280, is_discovery=False, pid_to_clusters=pid_to_clusters)
            if ev_line:
                lines.append("  " + ev_line)
    base_blk = f"\n<BASELINE_STATS>\n{baseline_stats[:1600]}\n</BASELINE_STATS>\n" if baseline_stats else ""
    led_blk = f"\n<INVESTIGATION_LEDGER>\n{ledger_summary[:900]}\n</INVESTIGATION_LEDGER>\n" if ledger_summary else ""
    user_text = (
        f"{overview}\n\n"
        f"Preliminary hypothesis: {attack_summary or '-'}\n"
        f"Candidate clusters: {[c.cluster_id for c in confirmed_clusters]} | Extra: {len(extra_pids)}\n"
        f"{led_blk}{base_blk}\n"
        "<TELEMETRY_DATA>\n" + "\n".join(lines) + "\n</TELEMETRY_DATA>\n\n"
        "Challenge this incident hypothesis from a rigorous blue-team perspective and return your JSON assessment."
    )
    return [
        {"role": "system", "content": SYSTEM_CHALLENGE_PROMPT},
        {"role": "user", "content": user_text},
    ]


def _build_adjudicator_bundle_impl(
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
    max_events: int = 180,
) -> tuple[list[dict[str, str]], dict[str, list[str]], set[str], dict[str, list[str]], set[str], bool]:
    for pid in extra_pids:
        if pid not in excluded_pids and pid not in graph.events and graph.store.has_pid(pid):
            graph.get_event_or_hydrate(pid)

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

    active_clusters: list[tuple[EntityCluster, list[str]]] = []
    for c in confirmed_clusters:
        core_pids = [pid for pid in cluster_core_ids(c) if pid not in excluded_pids and pid in graph.events]
        if core_pids:
            active_clusters.append((c, core_pids))

    total_budget = max(40, int(max_events))
    n_active = len(active_clusters)
    cluster_quotas: list[int] = [0] * n_active
    if n_active > 0:
        per_cluster_floor = max(10, total_budget // n_active)
        rem_b = total_budget
        needs = [len(cpids) for _, cpids in active_clusters]
        for i in range(n_active):
            take = min(needs[i], per_cluster_floor, rem_b)
            cluster_quotas[i] = take
            rem_b -= take
        active_indices = [i for i in range(n_active) if cluster_quotas[i] < needs[i]]
        while rem_b > 0 and active_indices:
            share = max(1, rem_b // len(active_indices))
            next_active: list[int] = []
            for i in active_indices:
                need_i = needs[i] - cluster_quotas[i]
                take = min(need_i, share, rem_b)
                cluster_quotas[i] += take
                rem_b -= take
                if cluster_quotas[i] < needs[i]:
                    next_active.append(i)
                if rem_b <= 0:
                    break
            active_indices = next_active

    def _is_container_pk(pk: str) -> bool:
        node = graph.procs.get(pk)
        return node is not None and path_basename(node.image) in CONTAINER_BASENAMES

    lines: list[str] = []
    proc_id_to_pids: dict[str, list[str]] = {}
    locked_proc_ids: set[str] = set()
    atom_id_to_pids: dict[str, list[str]] = {}
    locked_atom_ids: set[str] = set()
    proc_counter = 0
    atom_counter = 0
    rendered_pids: set[str] = set()
    carryover = 0

    for c_idx, (c, core_pids) in enumerate(active_clusters):
        core_set = set(core_pids)
        atoms = c.action_atoms or build_cluster_action_atoms(graph, c)
        pid_to_atom_tag: dict[str, str] = {}
        pid_to_atom_meta: dict[str, tuple[str, bool, int]] = {}
        for atom in atoms:
            active_members = [p for p in atom.member_pids if p not in excluded_pids]
            if not active_members:
                continue
            atom_counter += 1
            a_tag = f"A{atom_counter}"
            atom_id_to_pids[a_tag] = list(active_members)
            if atom.is_locked:
                locked_atom_ids.add(a_tag)
            mirrors_cnt = len(atom.non_term_pids or active_members)
            for mp in active_members:
                pid_to_atom_tag[mp] = a_tag
                pid_to_atom_meta[mp] = (a_tag, atom.is_locked, mirrors_cnt)
        cluster_budget = cluster_quotas[c_idx] + carryover
        used_in_cluster = 0
        if c.cluster_id in det_set:
            src_tag = "AUTO_DET_ANCHOR"
        elif c.cluster_id in comp_set:
            src_tag = "COMPANION_CANDIDATE"
        else:
            src_tag = "PROPOSED"
        rule_tags = sorted({h.rule_id for h in c.rule_hits})
        bin_flag = ", NEW_BIN" if c.has_novel_image else ""
        cad_flag = f", {c.cadence_tag}" if c.cadence_tag else ""
        lines.append(
            f"=== CLUSTER {c.cluster_id} [{src_tag}] (hosts={','.join(c.hosts)}, core={len(core_pids)}, max_rule={c.max_rule_score:.2f}{bin_flag}{cad_flag}) ==="
        )
        if rule_tags:
            lines.append(f"  Rules: {', '.join(rule_tags[:8])}")

        claimed_by_proc: set[str] = set()
        valid_pkeys = [pk for pk in c.process_keys if pk in graph.procs]
        valid_pkeys.sort(key=lambda pk: (graph.procs[pk].create_ts is None, graph.procs[pk].create_ts or 0.0, pk))

        cluster_proc_entries: list[tuple[str, str, list[str]]] = []
        pkey_to_ptag: dict[str, str] = {}
        for pk in valid_pkeys:
            node = graph.procs[pk]
            proc_all: list[str] = []
            seen_p: set[str] = set()
            for xpid in (
                *node.create_ids,
                *node.action_ids,
                *node.aux_ids,
                *(mev.physical_id for mev in node.module_events),
                *(fev.physical_id for fev in node.flow_events),
                *node.term_ids,
            ):
                if xpid in core_set and xpid not in seen_p:
                    seen_p.add(xpid)
                    proc_all.append(xpid)
            for zuid in sorted(node.zeek_uids):
                for zpid in graph._expand_zeek_uid(zuid):
                    if zpid in core_set and zpid not in seen_p:
                        seen_p.add(zpid)
                        proc_all.append(zpid)
            if not proc_all:
                continue
            claimed_by_proc.update(proc_all)
            proc_counter += 1
            p_tag = f"P{proc_counter}"
            proc_id_to_pids[p_tag] = list(proc_all)
            pkey_to_ptag[pk] = p_tag
            cluster_proc_entries.append((pk, p_tag, proc_all))

        def _ev_has_ext_c2_signal(ev: NormalizedEvent, *, owner_is_strong: bool) -> bool:
            is_strong = owner_is_strong or bool(graph.rule_hits_by_id.get(ev.physical_id))
            for cand_ip in (ev.dst_ip, ev.src_ip):
                if not cand_ip:
                    continue
                if cand_ip in graph.ext_ip_c2_rule_ips:
                    return True
                if cand_ip in graph.ext_ip_bare_access and is_strong:
                    return True
            return False

        anchor_pkeys: set[str] = set()
        rare_ext_pkeys: set[str] = set()
        proc_risk_keys: dict[str, tuple[float, int, int, int, float]] = {}
        for pk, _, proc_all in cluster_proc_entries:
            node = graph.procs[pk]
            proc_max_rule = max((h.score for h in node.rule_hits), default=0.0)
            owner_is_strong = node.has_novel_image or proc_max_rule >= 0.85
            if owner_is_strong:
                anchor_pkeys.add(pk)
            has_rare_ext = any(
                _ev_has_ext_c2_signal(fev, owner_is_strong=owner_is_strong)
                for fev in node.flow_events
            ) or any(
                (xev := graph.events.get(xpid)) is not None
                and _ev_has_ext_c2_signal(xev, owner_is_strong=owner_is_strong)
                for xpid in proc_all
            )
            if has_rare_ext:
                rare_ext_pkeys.add(pk)
            max_nov = max((graph.novelty_scores.get(xpid, 0.0) for xpid in proc_all), default=0.0)
            proc_risk_keys[pk] = (
                proc_max_rule,
                1 if node.has_novel_image else 0,
                1 if has_rare_ext else 0,
                1 if node.aux_ids else 0,
                max_nov,
            )

        context_locked_pkeys: set[str] = set()
        for pk, _, _ in cluster_proc_entries:
            if pk in anchor_pkeys:
                continue
            node = graph.procs[pk]
            proc_max_rule = proc_risk_keys[pk][0]
            has_remote_exec_anc = False
            if not _is_container_pk(pk):
                if path_basename(node.parent_image) in REMOTE_EXEC_PARENTS:
                    has_remote_exec_anc = True
                else:
                    cur_anc = node.parent_key
                    seen_anc: set[str] = {pk}
                    hops = 0
                    while cur_anc and cur_anc not in seen_anc and cur_anc in graph.procs and hops < 3:
                        seen_anc.add(cur_anc)
                        anc_node = graph.procs[cur_anc]
                        anc_base = path_basename(anc_node.image)
                        if anc_base in REMOTE_EXEC_PARENTS:
                            has_remote_exec_anc = True
                            break
                        if anc_base in CONTAINER_BASENAMES:
                            break
                        cur_anc = anc_node.parent_key
                        hops += 1
            if proc_max_rule >= 0.72 or bool(node.aux_ids) or pk in rare_ext_pkeys or has_remote_exec_anc:
                context_locked_pkeys.add(pk)

        lineage_roots = anchor_pkeys | {pk for pk in context_locked_pkeys if not _is_container_pk(pk)}
        for rpk in lineage_roots:
            stack = list(graph.procs[rpk].child_keys)
            visited_down: set[str] = {rpk}
            while stack:
                ck = stack.pop()
                if not ck or ck in visited_down or ck not in graph.procs:
                    continue
                visited_down.add(ck)
                if _is_container_pk(ck):
                    continue
                if ck in pkey_to_ptag and ck not in anchor_pkeys:
                    context_locked_pkeys.add(ck)
                stack.extend(graph.procs[ck].child_keys)

            cur_parent = graph.procs[rpk].parent_key
            visited_up: set[str] = {rpk}
            while cur_parent and cur_parent not in visited_up and cur_parent in graph.procs:
                visited_up.add(cur_parent)
                if _is_container_pk(cur_parent):
                    break
                if cur_parent in pkey_to_ptag and cur_parent not in anchor_pkeys:
                    context_locked_pkeys.add(cur_parent)
                cur_parent = graph.procs[cur_parent].parent_key

        def _norm_causal_file(raw_path: str) -> str:
            np = norm_path(raw_path)
            while "//" in np:
                np = np.replace("//", "/")
            return np

        _causal_skip_exts = (".tmp", ".log", ".etl", ".cache", ".lock", ".ldb", ".wal", ".journal")
        writes_by_pk: dict[str, set[str]] = defaultdict(set)
        reads_by_pk: dict[str, set[str]] = defaultdict(set)
        for pk, _, _ in cluster_proc_entries:
            if _is_container_pk(pk):
                continue
            node = graph.procs[pk]
            img_np = _norm_causal_file(node.image)
            if img_np:
                reads_by_pk[pk].add(img_np)
            for mev in node.module_events:
                mnp = _norm_causal_file(mev.target_path)
                if mnp and not mnp.endswith(_causal_skip_exts):
                    reads_by_pk[pk].add(mnp)
            for aid in node.action_ids:
                aev = graph.events.get(aid)
                if aev is None or not aev.target_path:
                    continue
                anp = _norm_causal_file(aev.target_path)
                if not anp or anp.endswith(_causal_skip_exts):
                    continue
                if aev.event_type in {"Sysmon:11", "eCAR:FILE:CREATE", "eCAR:FILE:WRITE", "eCAR:FILE:MODIFY"}:
                    writes_by_pk[pk].add(anp)
                elif aev.event_type in {"eCAR:FILE:READ", "eCAR:FILE:OPEN"}:
                    reads_by_pk[pk].add(anp)

        causal_tags: dict[str, str] = {}
        protected_seeds = anchor_pkeys | context_locked_pkeys
        locked_read_owners: dict[str, str] = {}
        locked_write_owners: dict[str, str] = {}
        for lpk in protected_seeds:
            ltag = pkey_to_ptag.get(lpk, "")
            if not ltag:
                continue
            for pth in reads_by_pk.get(lpk, ()):
                locked_read_owners.setdefault(pth, ltag)
            for pth in writes_by_pk.get(lpk, ()):
                locked_write_owners.setdefault(pth, ltag)

        inj_links_by_pk: dict[str, str] = {}
        for src_pk, tgt_pk, _ in graph.proc_injection_edges:
            if src_pk in protected_seeds and tgt_pk in pkey_to_ptag and tgt_pk not in protected_seeds and not _is_container_pk(tgt_pk):
                inj_links_by_pk.setdefault(tgt_pk, pkey_to_ptag.get(src_pk, ""))
            elif tgt_pk in protected_seeds and src_pk in pkey_to_ptag and src_pk not in protected_seeds and not _is_container_pk(src_pk):
                inj_links_by_pk.setdefault(src_pk, pkey_to_ptag.get(tgt_pk, ""))

        for pk, _, _ in cluster_proc_entries:
            if pk in protected_seeds or _is_container_pk(pk):
                continue
            matched_tag = ""
            for pth in writes_by_pk.get(pk, ()):
                owner = locked_read_owners.get(pth)
                if owner:
                    matched_tag = f"file->{owner}"
                    break
            if not matched_tag:
                for pth in reads_by_pk.get(pk, ()):
                    owner = locked_write_owners.get(pth)
                    if owner:
                        matched_tag = f"file<-{owner}"
                        break
            if not matched_tag and pk in inj_links_by_pk:
                inj_owner = inj_links_by_pk[pk]
                matched_tag = f"inject:{inj_owner}" if inj_owner else "inject"
            if matched_tag:
                context_locked_pkeys.add(pk)
                causal_tags[pk] = matched_tag

        standalone_pids = [pid for pid in core_pids if pid not in claimed_by_proc]
        if not standalone_pids:
            standalone_reserve = 0
        elif not cluster_proc_entries:
            standalone_reserve = min(len(standalone_pids), cluster_budget)
        else:
            standalone_reserve = min(len(standalone_pids), max(4, cluster_budget // 3))
        proc_budget_left = max(0, cluster_budget - standalone_reserve)
        n_procs = len(cluster_proc_entries)

        proc_quotas: dict[str, int] = {pk: 0 for pk, _, _ in cluster_proc_entries}
        if cluster_proc_entries and proc_budget_left > 0:
            risk_order = sorted(
                range(n_procs),
                key=lambda i: (
                    -proc_risk_keys[cluster_proc_entries[i][0]][0],
                    -proc_risk_keys[cluster_proc_entries[i][0]][1],
                    -proc_risk_keys[cluster_proc_entries[i][0]][2],
                    -proc_risk_keys[cluster_proc_entries[i][0]][3],
                    -proc_risk_keys[cluster_proc_entries[i][0]][4],
                    i,
                ),
            )
            rem_pb = proc_budget_left
            for rank_pos, idx_p in enumerate(risk_order):
                if rem_pb <= 0:
                    break
                pk_i, _, proc_all_i = cluster_proc_entries[idx_p]
                rem_procs_i = max(1, n_procs - rank_pos)
                per_share = rem_pb // rem_procs_i
                is_prot_i = pk_i in anchor_pkeys or pk_i in context_locked_pkeys or not anchor_pkeys
                if rem_pb >= rem_procs_i * 2:
                    cap_i = (
                        max(4, min(12, per_share))
                        if (is_prot_i or n_procs <= 6)
                        else max(2, min(8, per_share))
                    )
                else:
                    cap_i = max(2, min(4, rem_pb)) if is_prot_i else 1
                alloc_i = min(len(proc_all_i), cap_i, rem_pb)
                proc_quotas[pk_i] = alloc_i
                rem_pb -= alloc_i
            if rem_pb > 0:
                for idx_p in risk_order:
                    if rem_pb <= 0:
                        break
                    pk_i, _, proc_all_i = cluster_proc_entries[idx_p]
                    room = len(proc_all_i) - proc_quotas[pk_i]
                    if room > 0:
                        add_i = min(room, rem_pb)
                        proc_quotas[pk_i] += add_i
                        rem_pb -= add_i

        _net_file_signal_types = frozenset(
            {
                "Sysmon:3",
                "Sysmon:11",
                "Sysmon:15",
                "Sysmon:23",
                "Sysmon:26",
                "eCAR:FLOW:CONNECT",
                "eCAR:FLOW:MESSAGE",
                "eCAR:FLOW:START",
                "eCAR:FILE:CREATE",
                "eCAR:FILE:WRITE",
                "eCAR:FILE:MODIFY",
                "eCAR:FILE:DELETE",
                "eCAR:FILE:RENAME",
            }
        )

        for pk, p_tag, proc_all in cluster_proc_entries:
            node = graph.procs[pk]
            seen_p = set(proc_all)
            max_samples = min(proc_quotas.get(pk, 0), proc_budget_left)

            sample_pids: list[str] = []
            if max_samples > 0:
                for cid_ev in node.create_ids:
                    if cid_ev in seen_p:
                        sample_pids.append(cid_ev)
                        break
                non_lifecycle = [
                    xpid
                    for xpid in proc_all
                    if xpid not in node.create_ids and xpid not in node.term_ids
                ]
                non_lifecycle.sort(
                    key=lambda p: (
                        -max((h.score for h in graph.rule_hits_by_id.get(p, ())), default=0.0),
                        -graph.novelty_scores.get(p, 0.0),
                        graph.events[p].timestamp or 0.0,
                        p,
                    )
                )
                for xpid in non_lifecycle:
                    if len(sample_pids) >= max_samples:
                        break
                    if xpid not in sample_pids:
                        sample_pids.append(xpid)
                for tid_ev in node.term_ids:
                    if tid_ev in seen_p and tid_ev not in sample_pids and len(sample_pids) < max_samples:
                        sample_pids.append(tid_ev)
                        break

            sampled_set = set(sample_pids)
            has_unrendered_signal = len(sample_pids) == 0 or any(
                xpid not in sampled_set
                and (
                    bool(graph.rule_hits_by_id.get(xpid))
                    or (
                        (xev := graph.events.get(xpid)) is not None
                        and (
                            xev.event_type in _net_file_signal_types
                            or xev.source_type.startswith("zeek_")
                            or ip_class(xev.dst_ip) == "ext"
                            or ip_class(xev.src_ip) == "ext"
                            or bool(xev.domain)
                        )
                    )
                )
                for xpid in proc_all
            )

            if pk in anchor_pkeys:
                lock_label = "[LOCKED_ANCHOR]"
                locked_proc_ids.add(p_tag)
            elif pk in context_locked_pkeys:
                lock_label = "[ATTACK_CONTEXT_LOCKED]"
                locked_proc_ids.add(p_tag)
            elif not anchor_pkeys or has_unrendered_signal:
                lock_label = "[CLUSTER_PROCESS]"
                locked_proc_ids.add(p_tag)
            else:
                lock_label = "[PRUNABLE_BYSTANDER_CANDIDATE]"

            p_rules = sorted({h.rule_id for h in node.rule_hits})
            p_parent = path_basename(node.parent_image) or "-"
            p_img = path_basename(node.image) or "-"
            p_cmd = (node.command_line or node.image or "")[:140]
            rule_part = f" rules={','.join(p_rules[:4])}" if p_rules else ""
            nb_part = " NEW_BIN" if node.has_novel_image else ""
            parent_ptag = pkey_to_ptag.get(node.parent_key, "")
            parent_ref = f" | parent={parent_ptag}" if parent_ptag else ""
            causal_ref = f" | causal={causal_tags[pk]}" if pk in causal_tags else ""
            lines.append(
                f"  {p_tag} {lock_label} [{node.host} | {node.user or '-'} | pid={node.pid or '-'}{parent_ref}{causal_ref}] "
                f"{p_parent}->{p_img} (events={len(proc_all)}{nb_part}{rule_part}) cmd={p_cmd}"
            )

            rendered_here_pids: set[str] = set()
            for spid in sample_pids:
                if proc_budget_left <= 0:
                    break
                ev_line = basket.format_event_line(spid, max_len=320, is_discovery=False, pid_to_clusters=pid_to_clusters)
                if ev_line:
                    ameta = pid_to_atom_meta.get(spid)
                    if ameta is not None:
                        a_tag, a_locked, m_cnt = ameta
                        alabel = "LOCKED_ANCHOR" if a_locked else "PRUNABLE_ATOM"
                        m_str = f" [mirrors:{m_cnt}]" if m_cnt > 1 else ""
                        prefix = f"{a_tag}[{alabel}]{m_str} "
                    else:
                        prefix = ""
                    lines.append("    " + prefix + ev_line)
                    rendered_pids.add(spid)
                    rendered_here_pids.add(spid)
                    proc_budget_left -= 1
                    used_in_cluster += 1
            if not rendered_here_pids:
                locked_proc_ids.add(p_tag)
            omitted_p = len(proc_all) - len(rendered_here_pids)
            if omitted_p > 0:
                et_counts: dict[str, int] = defaultdict(int)
                for xpid in proc_all:
                    if xpid not in rendered_here_pids:
                        et_counts[graph.events[xpid].event_type] += 1
                summary_et = ", ".join(f"{et}x{cnt}" for et, cnt in sorted(et_counts.items(), key=lambda x: -x[1])[:4])
                lines.append(f"    ... (+{omitted_p} process events: {summary_et})")

        if standalone_pids:
            ranked_st = _rank_cluster_bundle_events(graph, c, standalone_pids)
            st_budget = max(0, cluster_budget - used_in_cluster)
            take_st = min(len(ranked_st), st_budget)
            pos_map = {pid: idx for idx, pid in enumerate(standalone_pids)}
            chosen_st = sorted(ranked_st[:take_st], key=lambda p: pos_map[p])
            lines.append(f"  Standalone / Network / Auth events ({len(chosen_st)}/{len(standalone_pids)}):")
            for spid in chosen_st:
                ev_line = basket.format_event_line(spid, max_len=340, is_discovery=False, pid_to_clusters=pid_to_clusters)
                if ev_line:
                    ameta = pid_to_atom_meta.get(spid)
                    if ameta is not None:
                        a_tag, a_locked, m_cnt = ameta
                        alabel = "LOCKED_ANCHOR" if a_locked else "PRUNABLE_ATOM"
                        m_str = f" [mirrors:{m_cnt}]" if m_cnt > 1 else ""
                        prefix = f"{a_tag}[{alabel}]{m_str} "
                    else:
                        prefix = ""
                    lines.append("    " + prefix + ev_line)
                    rendered_pids.add(spid)
                    used_in_cluster += 1

        carryover = max(0, cluster_budget - used_in_cluster)

    unrendered_extra = [
        pid for pid in extra_pids if pid not in excluded_pids and pid not in rendered_pids and pid in graph.events
    ]
    if unrendered_extra:
        lines.append(f"=== ADDITIONAL INCLUDED EVENTS ({len(unrendered_extra)}) ===")
        for pid in unrendered_extra[:48]:
            ev_line = basket.format_event_line(pid, max_len=340, is_discovery=False, pid_to_clusters=pid_to_clusters)
            if ev_line:
                lines.append("  " + ev_line)

    det_anchor_list = sorted(c.cluster_id for c in confirmed_clusters if c.cluster_id in det_set)
    comp_only_list = sorted(
        c.cluster_id
        for c in confirmed_clusters
        if c.cluster_id in comp_set and c.cluster_id not in det_set
    )
    anchor_note = (
        f"\nAuto-attached deterministic high-confidence stages [AUTO_DET_ANCHOR]: {det_anchor_list} "
        "(keep these in confirmed_clusters if they belong to the intrusion on compromised/linked hosts; drop only if benign)."
        if det_anchor_list
        else ""
    )
    comp_note = (
        f"\nSame-host companion candidates [COMPANION_CANDIDATE]: {comp_only_list} "
        "(review objectively: keep in confirmed_clusters if they represent co-occurring intrusion activity or novel attacker binaries on the compromised host; drop if routine background)."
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
    weak_anchor_note = (
        "BLIND AUDIT MODE: No cluster triggered a high-confidence (>=0.85) behavioral rule or triage votes dissented. "
        "Judge independently from <BASELINE_STATS>, <BLUE_TEAM_CHALLENGE>, and raw cross-source telemetry whether this represents stealth intrusion activity or routine enterprise operations.\n"
        if (has_weak_anchor_only or triage_dissent)
        else ""
    )
    header_block = (
        f"{weak_anchor_note}"
        f"Proposed attack summary: {attack_summary or '-'}\n"
        f"Proposed clusters: {[c.cluster_id for c in confirmed_clusters]} | Extra events: {len(extra_pids)} | Already excluded: {len(excluded_pids)}"
        f"{anchor_note}"
        f"{comp_note}"
        f"{ledger_block}"
        f"{challenge_block}"
    )

    user_text = (
        f"{overview}\n\n"
        f"{header_block}"
        f"{baseline_block}\n"
        "<TELEMETRY_DATA>\n" + "\n".join(lines) + "\n</TELEMETRY_DATA>\n\n"
        'Audit this candidate incident for false positives, unrelated bystander clusters, bystander processes (P#), or non-locked routine atoms (A#). Return action="verdict" directly.'
    )
    return (
        [
            {"role": "system", "content": SYSTEM_ADJUDICATOR_PROMPT},
            {"role": "user", "content": user_text},
        ],
        proc_id_to_pids,
        locked_proc_ids,
        atom_id_to_pids,
        locked_atom_ids,
        has_weak_anchor_only,
    )


def build_adjudicator_atom_bundle(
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
    max_events: int = 180,
) -> tuple[list[dict[str, str]], dict[str, list[str]], set[str], dict[str, list[str]], set[str], bool]:
    return _build_adjudicator_bundle_impl(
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
        max_events=max_events,
    )


def build_adjudicator_process_tree_bundle(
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
    max_events: int = 180,
) -> tuple[list[dict[str, str]], dict[str, list[str]], set[str], bool]:
    msgs, proc_id_to_pids, locked_proc_ids, _, _, has_weak = _build_adjudicator_bundle_impl(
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
        max_events=max_events,
    )
    return msgs, proc_id_to_pids, locked_proc_ids, has_weak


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
    max_events: int = 140,
) -> list[dict[str, str]]:
    for pid in confirmed_ids:
        if pid not in graph.events and graph.store.has_pid(pid):
            graph.get_event_or_hydrate(pid)

    full_ordered = sorted(
        (pid for pid in confirmed_ids if pid in graph.events),
        key=lambda pid: (graph.events[pid].timestamp or 0.0, pid),
    )

    atom_by_pid: dict[str, tuple[ActionAtom, int]] = {}
    seen_cids_ta = {cid for cids in pid_to_clusters.values() for cid in cids}
    confirmed_set_ta = set(confirmed_ids)
    for cid in sorted(seen_cids_ta):
        c_obj = graph.get_cluster(cid)
        if c_obj is None:
            continue
        atoms = c_obj.action_atoms or build_cluster_action_atoms(graph, c_obj)
        for atom in atoms:
            active_m = [p for p in atom.member_pids if p in confirmed_set_ta]
            if not active_m:
                continue
            for mp in active_m:
                atom_by_pid.setdefault(mp, (atom, len(atom.non_term_pids or active_m)))

    folded_ordered: list[str] = []
    seen_atoms_ta: set[tuple[str, str]] = set()
    atom_mirror_counts: dict[str, int] = {}
    atom_merged_rules: dict[str, list[CandidateHit]] = {}
    for pid in full_ordered:
        if pid in atom_by_pid:
            atom, m_cnt = atom_by_pid[pid]
            akey = (atom.cluster_id, atom.atom_id)
            if akey in seen_atoms_ta:
                continue
            seen_atoms_ta.add(akey)
            rep_pid = (
                atom.primary_pid
                if atom.primary_pid in confirmed_set_ta
                else next((p for p in atom.non_term_pids if p in confirmed_set_ta), pid)
            )
            folded_ordered.append(rep_pid)
            atom_mirror_counts[rep_pid] = m_cnt
            merged_h: dict[str, CandidateHit] = {}
            for mp in atom.member_pids:
                if mp in confirmed_set_ta:
                    for h in graph.rule_hits_by_id.get(mp, ()):
                        merged_h.setdefault(h.rule_id, h)
            if merged_h:
                atom_merged_rules[rep_pid] = list(merged_h.values())
        else:
            folded_ordered.append(pid)

    full_semantic_pool = build_semantic_ta_pool(
        folded_ordered,
        events_by_id=graph.events,
        rule_hits_by_id=graph.rule_hits_by_id,
    )

    ordered = folded_ordered
    if len(folded_ordered) > max_events:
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
        for pid in folded_ordered:
            for hit in atom_merged_rules.get(pid) or graph.rule_hits_by_id.get(pid, ()):
                for ta in hit.tactics:
                    ta_candidates[ta].append(pid)

        for ta in sorted(ta_candidates):
            ranked_ta = sorted(
                set(ta_candidates[ta]),
                key=lambda p: (
                    0 if graph.events[p].event_type not in TERM_EVENT_TYPES else 1,
                    -max((h.score for h in (atom_merged_rules.get(p) or graph.rule_hits_by_id.get(p, ()))), default=0.0),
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
                eff_hits = atom_merged_rules.get(pid) or graph.rule_hits_by_id.get(pid, ())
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
                for pid in folded_ordered
                if pid not in keep_set and graph.events[pid].event_type not in TERM_EVENT_TYPES
            ),
            key=lambda p: (
                -max((h.score for h in (atom_merged_rules.get(p) or graph.rule_hits_by_id.get(p, ()))), default=0.0),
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
            for pid in folded_ordered
            if pid not in keep_set
            and graph.events[pid].event_type not in TERM_EVENT_TYPES
            and (
                pid in atom_merged_rules
                or pid in graph.rule_hits_by_id
                or pid in graph.novel_image_ids
                or graph.events[pid].event_type in (SKELETON_EVENT_TYPES - TERM_EVENT_TYPES)
            )
        ]
        high_sig.sort(
            key=lambda p: (
                -max((h.score for h in (atom_merged_rules.get(p) or graph.rule_hits_by_id.get(p, ()))), default=0.0),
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
                for pid in folded_ordered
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

        ordered = [pid for pid in folded_ordered if pid in keep_set][:max_events]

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
            rh = atom_merged_rules.get(pid) or graph.rule_hits_by_id.get(pid, [])
            tags: list[str] = []
            cids = pid_to_clusters.get(pid)
            if cids:
                tags.append(cids[0])
            m_cnt = atom_mirror_counts.get(pid, 1)
            if m_cnt > 1:
                tags.append(f"mirrors:{m_cnt}")
            if pid in graph.novel_image_ids:
                tags.append("NEW_BIN")
            if rh:
                tags.append("RULE:" + ",".join(f"{h.rule_id}({'/'.join(h.tactics)})" for h in rh[:2]))
            tag_str = f" [{' '.join(tags)}]" if tags else ""
            lines.append("  " + ev.to_prompt_line(max_len=520, alias=alias) + tag_str)

    sem_only_tas -= rule_anchored_tas
    cand_summary = (
        "Heuristic hints (NOT an exhaustive list — independently nominate any ATT&CK v19 tactic directly evidenced by a concrete E# event): "
        f"Rule-anchored candidate tactics: {sorted(rule_anchored_tas) or ['none']} | "
        f"Semantic-only candidate tactics (require strict direct evidence to accept): {sorted(sem_only_tas) or ['none']}"
    )
    findings_block = (
        f"<OBJECTIVE_CONTEXT>\n{ledger_summary[:700]}\n</OBJECTIVE_CONTEXT>\n\n"
        if ledger_summary
        else ""
    )
    user_text = (
        "Scenario: isolated_enterprise_case\n"
        f"Verified attack chain summary: {attack_summary or '-'}\n"
        f"{cand_summary}\n"
        f"Representative malicious events shown: {len(ordered)} / {len(confirmed_ids)} across {len(buckets)} steps\n\n"
        f"{findings_block}"
        "<TELEMETRY_DATA>\n" + "\n".join(lines) + "\n</TELEMETRY_DATA>\n\n"
        "Walk through each step above, accept ONLY tactics directly evidenced by concrete malicious events (reject speculative candidates), and rank up to 3 diverse, orthogonal E# evidence_aliases per tactic."
    )
    return [
        {"role": "system", "content": SYSTEM_TA_SPECIALIST_PROMPT},
        {"role": "user", "content": user_text},
    ]
