from __future__ import annotations

import random
from collections import defaultdict, deque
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
from submission_agent.env.models import cluster_core_ids
from submission_agent.env.templates import ip_class, normalize_text
from submission_agent.parsers.common import normalize_pid
from submission_agent.schema import (
    SKELETON_EVENT_TYPES,
    TERM_EVENT_TYPES,
    NormalizedEvent,
    path_basename,
)
from submission_agent.validation import VALID_ATTACK_V19_TACTICS

if TYPE_CHECKING:
    from submission_agent.tools.basket import EvidenceBasket
    from submission_agent.tools.forensic_tools import ForensicToolbox


class _LedgerSummaryView(Protocol):
    def render_compact_summary(self) -> str: ...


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
    shown_aliases: set[str] | None = None,
) -> list[dict[str, str]]:
    if shown_aliases is not None:
        shown_aliases.clear()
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
                if shown_aliases is not None:
                    shown_aliases.add(basket.pid_to_alias[pid])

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
    max_preexpand_events: int = 12,
    preexpand_pids: list[str] | None = None,
) -> list[dict[str, str]]:
    overview = graph.render_scenario_overview()
    rule_ids = [h.rule_id for hits in graph.rule_hits_by_id.values() for h in hits]
    skills = select_skills_for_scenario(graph.source_counts, rule_ids, include_benign_guard=True, max_skills=3)
    skill_block = render_skills_block(skills)

    sections: list[str] = [overview[:1500]]
    if skill_block:
        sections.extend(["", skill_block])
    sections.append("")

    lead_evidence_block = ""
    lead_clusters: list[EntityCluster] = []
    shown_lead_pids: set[str] = set()
    lead_budget = min(12, max(0, max_preexpand_events)) if len(initial_clusters) <= 12 else 0
    max_compact_events = min(120, max(0, max_compact_events))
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
        cards = graph.render_cluster_cards(clusters=initial_clusters).split("\n")
        if len(cards) != len(initial_clusters):
            # Multiline commands can split a card across lines.
            cards = [c.card_summary for c in initial_clusters]
        card_width = min(360, max(24, 22_500 // max(1, len(initial_clusters))))
        compact_cards = []
        for cluster, card in zip(initial_clusters, cards, strict=True):
            row = " ".join(card.splitlines()) or f"[{cluster.cluster_id}]"
            if len(row) > card_width:
                row = row[:card_width - 3] + "..."
            compact_cards.append(row)
        sections.append(
            f"Stratified candidate clusters shown: {len(initial_clusters)} / {len(graph.clusters)} "
            "(global top + per-host guaranteed + novel/cross-host/multi-modal + low-rule multi-source)."
        )
        sections.append("<TELEMETRY_DATA>\n" + "\n".join(compact_cards) + "\n</TELEMETRY_DATA>")
        if preexpand_clusters and lead_budget:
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
                raw_reserve = min(len(preexpand_pids or ()), lead_budget // 3)
                quotas = _share_event_budget([len(pids) for pids in lead_cores], lead_budget - raw_reserve)
                lead_lines: list[str] = []
                for idx, c in enumerate(lead_clusters):
                    core_ids = lead_cores[idx]
                    quota = quotas[idx]
                    pos_map = {pid: pos for pos, pid in enumerate(core_ids)}
                    chosen_pids = sorted(lead_ranked[idx][:quota], key=lambda p: pos_map[p])
                    ev_lines: list[str] = []
                    for pid in chosen_pids:
                        if pid in shown_lead_pids:
                            continue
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
    raw_budget = min(lead_budget, max_compact_events - emitted) if is_compact else lead_budget - len(shown_lead_pids)
    if preexpand_pids and raw_budget > 0:
        seen_raw: set[str] = set()
        for pid in preexpand_pids:
            if len(raw_lead_lines) >= raw_budget:
                break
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
            sections.extend(["", "<PRIOR_FINDINGS>\n" + lsum[:700] + "\n</PRIOR_FINDINGS>"])
    if vote_guidance:
        sections.extend(["", vote_guidance[:800]])

    sections.append(
        'Decide whether to issue parallel forensic tool queries (action="query") or submit your final verdict (action="finalize").'
    )
    return [
        {"role": "system", "content": SYSTEM_INVESTIGATOR_PROMPT},
        {"role": "user", "content": "\n".join(sections)},
    ]


def _share_event_budget(needs: list[int], budget: int) -> list[int]:
    counts = [0] * len(needs)
    active = deque(i for i, need in enumerate(needs) if need)
    for _ in range(budget):
        if not active:
            break
        i = active.popleft()
        counts[i] += 1
        if counts[i] < needs[i]:
            active.append(i)
    return counts


def _rank_cluster_bundle_events(
    graph: ScenarioEntityGraph,
    cluster: EntityCluster,
    ev_ids: list[str],
) -> list[str]:
    seeds = set(cluster.seed_ids) | graph.novel_image_ids.intersection(ev_ids)
    lineage = set(cluster.login_ids) | set(cluster.ancestor_ids)

    def priority(pid: str) -> tuple[int, float]:
        hits = graph.rule_hits_by_id.get(pid)
        if hits:
            return 0, -max(hit.score for hit in hits)
        if pid in seeds:
            return 1, 0.0
        ev = graph.events.get(pid)
        if pid in lineage or (ev and ev.event_type in SKELETON_EVENT_TYPES):
            return 2, 0.0
        return 3, 0.0

    # Show one instance of each observed activity before repeats of a noisy
    # rule or process can displace the only witness from another stage.
    examples: list[str] = []
    repeats: list[str] = []
    seen = set()
    for pid in sorted(ev_ids, key=priority):
        ev = graph.events.get(pid)
        activity = (
            ev.host if ev else "", ev.source_type if ev else "", ev.event_type if ev else "",
            path_basename(ev.image_path) if ev else "",
            tuple(sorted(hit.rule_id for hit in graph.rule_hits_by_id.get(pid, ()))),
        )
        if activity in seen:
            repeats.append(pid)
        else:
            examples.append(pid)
            seen.add(activity)
    return examples + repeats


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


def render_evidence_bundle(
    *,
    graph: ScenarioEntityGraph,
    basket: EvidenceBasket,
    confirmed_clusters: list[EntityCluster],
    extra_pids: list[str],
    excluded_pids: set[str],
    pid_to_clusters: dict[str, list[str]],
    det_anchor_cids: set[str] | None = None,
    companion_cids: set[str] | None = None,
    max_events: int = 140,
    max_line_len: int = 360,
    shown_aliases: set[str] | None = None,
) -> str:
    """Sample core witnesses and standalone leads under one shared event budget."""
    claimed = set(excluded_pids)

    def take_unseen(pids: list[str]) -> list[str]:
        unique = []
        for pid in pids:
            if pid not in claimed and (pid in graph.events or graph.store.has_pid(pid)):
                unique.append(pid)
                claimed.add(pid)
        return unique

    groups: list[tuple[str, list[str], list[str]]] = []
    for cluster in confirmed_clusters:
        core_ids = cluster_core_ids(cluster)
        pids = take_unseen(core_ids)
        if det_anchor_cids and cluster.cluster_id in det_anchor_cids:
            role = "AUTO_DET_ANCHOR"
        elif companion_cids and cluster.cluster_id in companion_cids:
            role = "COMPANION_CANDIDATE"
        else:
            role = "PROPOSED"
        hosts = ",".join(cluster.hosts[:4]) or "-"
        header = (
            f"CLUSTER {cluster.cluster_id} [{role}] hosts={hosts} core={len(core_ids)} "
            f"max_rule={cluster.max_rule_score:.2f}"
        )
        if cluster.has_novel_image:
            header += " NEW_BIN"
        if cluster.cadence_tag:
            header += f" {cluster.cadence_tag}"
        rules = sorted({hit.rule_id for hit in cluster.rule_hits})
        if rules:
            header += f" rules={','.join(rules[:4])}"
        groups.append((header, pids, _rank_cluster_bundle_events(graph, cluster, pids)))
    extras = take_unseen(extra_pids)
    if extras:
        groups.append(("ADDITIONAL INCLUDED EVENTS", extras, extras))

    # One turn per nonempty group keeps a busy process from crowding out a
    # single-event cluster or a raw lead. Emit each sample in its original order.
    counts = _share_event_budget([len(pids) for _, pids, _ in groups], max_events)
    samples = [set(ranked[:count]) for (_, _, ranked), count in zip(groups, counts, strict=True)]
    missing = [pid for sample in samples for pid in sample if pid not in graph.events]
    if missing:
        graph.events.update(graph.store.hydrate_events(missing))
    if shown_aliases is not None:
        shown_aliases.clear()
    lines: list[str] = []
    rows_left = sum(counts)
    chars_left = 32_000
    for (header, pids, _), selected in zip(groups, samples, strict=True):
        rows: list[str] = []
        for pid in pids:
            if pid not in selected:
                continue
            width = min(max_line_len, chars_left // rows_left)
            line = basket.format_event_line(pid, max_len=width, pid_to_clusters=pid_to_clusters)
            if line:
                rows.append(line)
                chars_left -= len(line)
                if shown_aliases is not None:
                    shown_aliases.add(basket.pid_to_alias[pid])
            rows_left -= 1
        lines.extend([f"=== {header} shown={len(rows)} ===", *rows])
    candidate_cids = {c.cluster_id for c in confirmed_clusters}
    links = [
        link for link in graph.cross_cluster_links
        if link.get("src") in candidate_cids and link.get("dst") in candidate_cids
    ]
    for link in links[:6]:
        detail = f"{link.get('type', '')} {link.get('indicator', '')}"[:100]
        lines.append(f"[GRAPH_LINK] {link['src']}<->{link['dst']} {detail}")
    hosts = {graph.resolve_host_name(h) for c in confirmed_clusters for h in c.hosts}
    host_links = [
        link for link in graph.slow_causal_host_links
        if all(graph.resolve_host_name(str(link.get(key) or "")) in hosts for key in ("src_host", "dst_host"))
    ]
    for link in host_links[:4]:
        detail = f"{link.get('type', '')} {link.get('indicator', '')}"[:100]
        lines.append(f"[SLOW_BRIDGE] {link['src_host']}->{link['dst_host']} {detail}")
    return "\n".join(lines)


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
    shown_aliases: set[str] | None = None,
) -> list[dict[str, str]]:
    bundle = render_evidence_bundle(
        graph=graph,
        basket=basket,
        confirmed_clusters=confirmed_clusters,
        extra_pids=extra_pids,
        excluded_pids=excluded_pids,
        pid_to_clusters=pid_to_clusters,
        max_events=min(80, 16 * len(confirmed_clusters) + min(20, len(extra_pids))),
        max_line_len=300,
        shown_aliases=shown_aliases,
    )
    sections = [f"Incident hypothesis: {attack_summary[:400] or '-'}"]
    if ledger_summary:
        sections.append(f"<INVESTIGATION_LEDGER>\n{ledger_summary[:450]}\n</INVESTIGATION_LEDGER>")
    if baseline_stats:
        sections.append(f"<BASELINE_STATS>\n{baseline_stats[:850]}\n</BASELINE_STATS>")
    sections.append(f"<TELEMETRY_DATA>\n{bundle}\n</TELEMETRY_DATA>")
    return [
        {"role": "system", "content": SYSTEM_CHALLENGE_PROMPT},
        {"role": "user", "content": "\n".join(sections)},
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
    det_anchor_cids: set[str] | None = None,
    companion_cids: set[str] | None = None,
    proposal_cids: set[str] | None = None,
    ledger_summary: str = "",
    baseline_stats: str = "",
    challenge_summary: str = "",
    triage_dissent: bool = False,
    max_events: int = 140,
    max_line_len: int = 360,
    shown_aliases: set[str] | None = None,
) -> tuple[list[dict[str, str]], bool]:
    bundle = render_evidence_bundle(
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
        shown_aliases=shown_aliases,
    )
    if proposal_cids is None:
        proposal_cids = {c.cluster_id for c in confirmed_clusters} - (companion_cids or set())
    has_strong_rule = any(c.max_rule_score >= 0.85 for c in confirmed_clusters if c.cluster_id in proposal_cids)
    if not has_strong_rule:
        has_strong_rule = any(
            hit.score >= 0.85
            for pid in extra_pids if pid not in excluded_pids
            for hit in graph.rule_hits_by_id.get(pid, ())
        )

    sections = [f"Incident hypothesis: {attack_summary[:400] or '-'}"]
    if not has_strong_rule:
        sections.append("The proposal has no high-confidence rule anchor. Examine the event evidence directly.")
    if triage_dissent:
        sections.append("Triage reviewers disagreed about the attack verdict.")
    for label, content, limit in (
        ("INVESTIGATION_LEDGER", ledger_summary, 450),
        ("BASELINE_STATS", baseline_stats, 850),
        ("BLUE_TEAM_CHALLENGE", challenge_summary, 700),
    ):
        if content:
            sections.append(f"<{label}>\n{content[:limit]}\n</{label}>")
    sections.append(f"<TELEMETRY_DATA>\n{bundle}\n</TELEMETRY_DATA>")
    return [
        {"role": "system", "content": SYSTEM_ADJUDICATOR_PROMPT},
        {"role": "user", "content": "\n".join(sections)},
    ], not has_strong_rule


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


def _ta_step_key(ev: NormalizedEvent) -> tuple[str, str, int | None]:
    host = (ev.host or "").lower()
    if not host or ev.timestamp is None:
        return host, f"event:{ev.physical_id}", None
    process_id = normalize_pid(ev.pid)
    if process_id:
        actor = f"pid:{process_id}"
    elif ev.uid:
        actor = f"uid:{ev.uid}"
    elif ev.actor_id or ev.object_id:
        actor = f"entity:{ev.actor_id or ev.object_id}"
    else:
        actor = f"event:{ev.physical_id}"
    return host, actor, int(ev.timestamp // 15)


def build_ta_specialist_messages(
    *,
    graph: ScenarioEntityGraph,
    basket: EvidenceBasket,
    confirmed_ids: list[str],
    attack_summary: str,
    pid_to_clusters: dict[str, list[str]],
    ledger_summary: str = "",
    draft_tactics: list[dict[str, object]] | None = None,
    include_draft: bool = True,
    max_events: int = 120,
    shown_aliases: set[str] | None = None,
) -> list[dict[str, str]]:
    confirmed_ids = list(dict.fromkeys(confirmed_ids))
    missing = [pid for pid in confirmed_ids if pid not in graph.events and graph.store.has_pid(pid)]
    if missing:
        graph.events.update(graph.store.hydrate_events(missing))
    max_events = max(0, max_events)
    full_ordered = sorted(
        (pid for pid in confirmed_ids if pid in graph.events),
        key=lambda pid: (graph.events[pid].timestamp or 0.0, pid),
    )

    full_semantic_pool = build_semantic_ta_pool(
        full_ordered,
        events_by_id=graph.events,
        rule_hits_by_id=graph.rule_hits_by_id,
        novel_image_ids=graph.novel_image_ids,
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
            (pid for pid in full_ordered if pid not in keep_set),
            key=lambda p: (
                -max((h.score for h in graph.rule_hits_by_id.get(p, ())), default=0.0),
                0 if p in graph.novel_image_ids else 1,
                graph.events[p].event_type in TERM_EVENT_TYPES,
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
                and _can_add_noisy(pid)
            ]
            need = max_events - len(keep_set)
            step = max(1, len(rest) // need) if rest else 1
            for pid in rest[::step]:
                if len(keep_set) >= max_events:
                    break
                _add_keep(pid)

        ordered = [pid for pid in full_ordered if pid in keep_set][:max_events]

    pid_sem_tas: dict[str, list[str]] = defaultdict(list)
    ordered_set = set(ordered)
    for ta, pids in full_semantic_pool.items():
        for pid in pids:
            if pid in ordered_set and ta not in pid_sem_tas[pid]:
                pid_sem_tas[pid].append(ta)

    # Keep the timeline identical across voters. A draft can only refer to rows
    # in this view, even when the shared basket holds aliases from earlier tools.
    steps: dict[tuple[str, str, int | None], list[str]] = defaultdict(list)
    for pid in ordered:
        steps[_ta_step_key(graph.events[pid])].append(pid)
    visible = set()
    lines: list[str] = []
    for number, ((host, _, _), step_ids) in enumerate(steps.items(), 1):
        first = graph.events[step_ids[0]]
        lines.append(f"[STEP {number:02d}] t={first.ts_iso()} host={host or '-'} events={len(step_ids)}")
        for pid in step_ids:
            hints = pid_sem_tas.get(pid, ())
            tag = f" [CAND:{','.join(hints)}]" if hints else ""
            line = basket.format_event_line(pid, max_len=360 - len(tag), pid_to_clusters=pid_to_clusters)
            lines.append(line + tag)
            visible.add(basket.pid_to_alias[pid])
    if shown_aliases is not None:
        shown_aliases.clear()
        shown_aliases.update(visible)

    sections = [
        f"Verified attack chain summary: {attack_summary[:400] or '-'}",
        f"Representative malicious events shown: {len(ordered)} / {len(full_ordered)} across {len(steps)} steps",
    ]
    if ledger_summary:
        sections.append(f"<OBJECTIVE_CONTEXT>\n{ledger_summary[:450]}\n</OBJECTIVE_CONTEXT>")
    sections.extend(["<TELEMETRY_DATA>", *lines, "</TELEMETRY_DATA>"])
    if include_draft:
        draft_rows: list[str] = []
        for item in draft_tactics or ():
            if not isinstance(item, dict):
                continue
            ta = str(item.get("ta") or "").strip().upper()
            if ta not in VALID_ATTACK_V19_TACTICS:
                continue
            aliases = [
                basket.pid_to_alias[pid] for pid in basket.resolve_aliases(item.get("evidence_aliases"))
                if basket.pid_to_alias[pid] in visible
            ]
            if aliases:
                draft_rows.append(f"{ta} {','.join(aliases[:3])}")
        if draft_rows:
            sections.append("Draft tactics from investigation (check against the timeline): " + " | ".join(draft_rows))
    return [
        {"role": "system", "content": SYSTEM_TA_SPECIALIST_PROMPT},
        {"role": "user", "content": "\n".join(sections)},
    ]
