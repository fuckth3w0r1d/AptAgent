from __future__ import annotations

import bisect
import re
from collections import defaultdict
from typing import TYPE_CHECKING
from urllib.parse import unquote_plus

from submission_agent.env.causal_bridges import (
    apply_persistence_config_bridges,
    apply_smb_ad_and_slow_session_bridges,
    apply_smtp_delivery_bridges,
)
from submission_agent.env.cluster_ranking import (
    build_cross_cluster_links,
    dedupe_and_rank_clusters,
    materialize_cluster,
)
from submission_agent.env.models import (
    CMD_TOKEN_RE,
    CONTAINER_BASENAMES,
    CONTAINER_DROP_EXTS,
    GENERIC_CACHE_EXTS,
    INTERACTIVE_SHELL_BASENAMES,
    IPV4_RE,
    REMOTE_EXEC_PARENTS,
    SYSTEM_LOGON_IDS,
    DisjointSet,
    EntityCluster,
    ProcessNode,
    is_interactive_shell_node,
    is_web_server_basename,
    normalize_logon_id,
)
from submission_agent.env.witness_extractor import is_security_sensitive_registry
from submission_agent.parsers.common import normalize_guid
from submission_agent.schema import LATERAL_PORTS, ip_class, norm_path, path_basename, short_user

if TYPE_CHECKING:
    from submission_agent.env.graph_builder import ScenarioEntityGraph


_GENERIC_BRIDGE_FILENAMES = frozenset({"config.xml", "update.exe", "setup.exe", "install.exe"})
_WEB_SHELL_INTERMEDIATES = frozenset({"sh", "bash", "dash", "zsh", "cmd.exe", "powershell.exe", "pwsh.exe"})
_LATERAL_CMD_RULES = frozenset(
    {
        "LATERAL_REMOTE_EXEC",
        "LATERAL_WINRM_SESSION",
        "LATERAL_SMB_ADMIN_SHARE",
        "LATERAL_SSH_MOVEMENT",
        "LATERAL_DCERPC_REMOTE_EXEC",
    }
)
_LATERAL_REMOTE_EXEC_PARENTS = REMOTE_EXEC_PARENTS | frozenset({"services.exe", "psexesvc.exe"})
_HIGH_RISK_BRIDGE_DROP_DIRS = (
    "/temp/",
    "/tmp/",
    "/downloads/",
    "/public/",
    "/programdata/",
    "/appdata/",
    "/dev/shm/",
    "/var/tmp/",
)


def _match_unambiguous_writer(
    entries: list[tuple[float | None, str, str]],
    consume_ts: float | None,
    consumer_pkey: str,
) -> str | None:
    valid = [
        (wts, pk)
        for wts, pk, _ in entries
        if pk != consumer_pkey
        and (
            wts is None
            or consume_ts is None
            or -2.0 <= (consume_ts - wts) <= 3600.0
        )
    ]
    if not valid:
        return None
    distinct_pks = {pk for _, pk in valid}
    if len(distinct_pks) == 1:
        return next(iter(distinct_pks))
    return None


def _latest_container_drop(
    entries: list[tuple[float | None, str]],
    consume_ts: float | None,
) -> str | None:
    valid = [
        (wts if wts is not None else -1.0, aid)
        for wts, aid in entries
        if wts is None or consume_ts is None or wts <= consume_ts + 2.0
    ]
    if not valid:
        return None
    valid.sort(key=lambda item: (item[0], item[1]))
    return valid[-1][1]


def _bind_zeek_to_processes(
    graph: ScenarioEntityGraph,
    seed_proc_keys: set[str],
) -> set[str]:
    zeek_uid_to_proc: dict[str, str] = {}
    for pkey, node in graph.procs.items():
        is_container = path_basename(node.image) in CONTAINER_BASENAMES
        for fev in node.flow_events:
            for uid in graph._match_zeek_for_flow(fev):
                zeek_uid_to_proc[uid] = pkey
                node.zeek_uids.add(uid)
        for aid in node.action_ids:
            ev = graph.events[aid]
            if ev.event_type == "Sysmon:22" and ev.domain:
                if is_container and aid not in graph.novelty_scores and aid not in graph.rule_hits_by_id:
                    continue
                for hip in graph.host_to_ips.get(node.host, ()):
                    for zts, uid in graph.zeek_dns_by_src_dom.get((hip, ev.domain.lower()), ()):
                        if ev.timestamp is None or abs(zts - ev.timestamp) <= 12.0:
                            zeek_uid_to_proc[uid] = pkey
                            node.zeek_uids.add(uid)

    seed_zeek_uids: set[str] = set()
    for pid, ev in graph.events.items():
        if not ev.source_type.startswith("zeek_"):
            continue
        if pid not in graph.novelty_scores and pid not in graph.rule_hits_by_id:
            continue
        uids: set[str] = set()
        if ev.uid and ev.uid in graph.zeek_by_uid:
            uids.add(ev.uid)
        if ev.object_id and ev.object_id in graph.zeek_fuid_to_uids:
            uids.update(graph.zeek_fuid_to_uids[ev.object_id])
        for uid in uids:
            seed_zeek_uids.add(uid)
            owner = zeek_uid_to_proc.get(uid)
            if owner is not None:
                seed_proc_keys.add(owner)
                node = graph.procs[owner]
                node.max_novelty = max(node.max_novelty, graph.novelty_scores.get(pid, 0.0))
                node.rule_hits.extend(graph.rule_hits_by_id.get(pid, []))
    return seed_zeek_uids


def _expand_seed_process_tree(
    graph: ScenarioEntityGraph,
    seed_proc_keys: set[str],
    dsu: DisjointSet,
) -> None:
    for pkey in list(seed_proc_keys):
        dsu.find(f"P:{pkey}")

    queue = list(seed_proc_keys)
    visited_down = set(seed_proc_keys)
    while queue:
        pkey = queue.pop()
        node = graph.procs[pkey]
        base = path_basename(node.image)
        if base in CONTAINER_BASENAMES or is_interactive_shell_node(node):
            continue
        if not node.is_create_seed and not any(h.score >= 0.85 for h in node.rule_hits):
            continue
        for ckey in node.child_keys:
            if ckey not in visited_down:
                visited_down.add(ckey)
                seed_proc_keys.add(ckey)
                queue.append(ckey)
            dsu.union(f"P:{pkey}", f"P:{ckey}")

    for pkey in list(seed_proc_keys):
        node = graph.procs[pkey]
        if node.parent_key and node.parent_key in seed_proc_keys:
            pnode = graph.procs[node.parent_key]
            pbase = path_basename(pnode.image)
            if pbase not in CONTAINER_BASENAMES and not is_interactive_shell_node(pnode):
                dsu.union(f"P:{pkey}", f"P:{node.parent_key}")


def _attach_bash_and_sudo_context(
    graph: ScenarioEntityGraph,
    seed_proc_keys: set[str],
    claimed_event_ids: set[str],
) -> None:
    bash_ts_by_host_user: dict[tuple[str, str], tuple[list[float], list[str]]] = {}
    for key, bpids in graph.bash_by_host_user.items():
        rows = sorted(
            ((graph.events[b].timestamp, b) for b in bpids if graph.events[b].timestamp is not None),
            key=lambda item: item[0],
        )
        if rows:
            bash_ts_by_host_user[key] = ([r[0] for r in rows], [r[1] for r in rows])

    sudo_ts_by_host: dict[str, tuple[list[float], list[str]]] = {}
    for h, spids in graph.syslog_sudo_by_host.items():
        rows = sorted(
            ((graph.events[s].timestamp, s) for s in spids if graph.events[s].timestamp is not None),
            key=lambda item: item[0],
        )
        if rows:
            sudo_ts_by_host[h] = ([r[0] for r in rows], [r[1] for r in rows])

    for pkey in list(seed_proc_keys):
        node = graph.procs[pkey]
        if node.create_ts is None:
            continue
        cts = node.create_ts
        su = short_user(node.user)
        if su:
            b_idx = bash_ts_by_host_user.get((node.host, su))
            if b_idx is not None:
                bts, bpids = b_idx
                lo = bisect.bisect_left(bts, cts - 5.0)
                hi = bisect.bisect_right(bts, cts + 5.0)
                img_base = path_basename(node.image) if node.image else ""
                for i in range(lo, hi):
                    bpid = bpids[i]
                    bev = graph.events[bpid]
                    if (
                        bpid in graph.novelty_scores
                        or bpid in graph.rule_hits_by_id
                        or (img_base and img_base in bev.command_line.lower())
                    ):
                        node.aux_ids.append(bpid)
                        node.rule_hits.extend(graph.rule_hits_by_id.get(bpid, []))
                        claimed_event_ids.add(bpid)
        s_idx = sudo_ts_by_host.get(node.host)
        if s_idx is not None:
            sts, spids = s_idx
            lo = bisect.bisect_left(sts, cts - 5.0)
            hi = bisect.bisect_right(sts, cts + 5.0)
            node_cmd_low = node.command_line.lower() if node.command_line else ""
            for i in range(lo, hi):
                spid = spids[i]
                sev = graph.events[spid]
                if (sev.pid and sev.pid == node.pid) or (
                    node_cmd_low and sev.command_line and sev.command_line.lower() in node_cmd_low
                ):
                    node.aux_ids.append(spid)
                    node.rule_hits.extend(graph.rule_hits_by_id.get(spid, []))
                    claimed_event_ids.add(spid)


def _merge_interactive_shell_siblings(
    graph: ScenarioEntityGraph,
    seed_proc_keys: set[str],
    dsu: DisjointSet,
) -> None:
    high_signal_shell_groups: dict[str, list[str]] = defaultdict(list)
    for pkey in list(seed_proc_keys):
        node = graph.procs[pkey]
        if (
            node.parent_key
            and node.parent_key in graph.procs
            and (
                node.has_novel_image
                or bool(node.rule_hits)
                or any(
                    fev.dst_ip in graph.ext_ip_c2_rule_ips or fev.dst_ip in graph.ext_ip_bare_access
                    for fev in node.flow_events
                    if fev.dst_ip
                )
            )
        ):
            pnode = graph.procs[node.parent_key]
            if is_interactive_shell_node(pnode):
                high_signal_shell_groups[node.parent_key].append(pkey)
    for children in high_signal_shell_groups.values():
        for i in range(1, len(children)):
            dsu.union(f"P:{children[0]}", f"P:{children[i]}")


def _bridge_file_producers_and_drops(
    graph: ScenarioEntityGraph,
    seed_proc_keys: set[str],
    dsu: DisjointSet,
    claimed_event_ids: set[str],
) -> tuple[set[str], dict[str, list[tuple[str, str, float | None, str]]]]:
    file_prod_by_oid: dict[tuple[str, str], list[tuple[float | None, str, str]]] = defaultdict(list)
    file_prod_by_path: dict[tuple[str, str], list[tuple[float | None, str, str]]] = defaultdict(list)
    file_prods_by_host: dict[str, list[tuple[str, str, float | None, str]]] = defaultdict(list)
    container_file_drops: dict[tuple[str, str], list[tuple[float | None, str]]] = defaultdict(list)

    for pkey, node in graph.procs.items():
        is_cont = path_basename(node.image) in CONTAINER_BASENAMES
        is_seed_p = pkey in seed_proc_keys
        if not is_seed_p and not is_cont:
            continue
        for aid in node.action_ids:
            ev = graph.events[aid]
            if ev.event_type not in {"eCAR:FILE:CREATE", "eCAR:FILE:WRITE", "Sysmon:11"}:
                continue
            npath = norm_path(ev.target_path)
            if not npath or any(npath.endswith(ext) for ext in GENERIC_CACHE_EXTS):
                continue
            if is_cont and npath.endswith(CONTAINER_DROP_EXTS):
                container_file_drops[(node.host, npath)].append((ev.timestamp, aid))
            if not is_seed_p or is_cont:
                continue
            if ev.object_id and ev.source_type == "ecar":
                file_prod_by_oid[(node.host, ev.object_id)].append((ev.timestamp, pkey, aid))
            file_prod_by_path[(node.host, npath)].append((ev.timestamp, pkey, aid))
            fname = path_basename(npath)
            if len(npath) >= 12 and len(fname) >= 4:
                file_prods_by_host[node.host].append((fname, npath, ev.timestamp, pkey))

    file_prods_by_host_tok: dict[str, dict[str, list[tuple[str, str, float | None, str]]]] = defaultdict(
        lambda: defaultdict(list)
    )
    for h, prods in file_prods_by_host.items():
        if len(prods) > 16:
            tok_map = file_prods_by_host_tok[h]
            for fname, fpath, wts, prod_k in prods:
                toks = CMD_TOKEN_RE.findall(fname)
                key_tok = toks[-1] if toks else fname
                tok_map[key_tok].append((fname, fpath, wts, prod_k))

    weak_read_procs: set[str] = set()
    file_bridged_seeds: list[str] = []
    for pkey, node in graph.procs.items():
        matched_strong: set[str] = set()
        matched_read: set[str] = set()
        img_p = norm_path(node.image)
        if img_p and (node.host, img_p) in file_prod_by_path:
            prod_k = _match_unambiguous_writer(file_prod_by_path[(node.host, img_p)], node.create_ts, pkey)
            if prod_k:
                matched_strong.add(prod_k)
        host_prods = file_prods_by_host.get(node.host)
        if host_prods and node.command_line:
            cmd_low = node.command_line.replace("\\", "/").lower()
            path_writers: dict[str, set[str]] = defaultdict(set)
            if len(host_prods) <= 16:
                for fname, fpath, wts, prod_k in host_prods:
                    in_win = (
                        wts is None
                        or node.create_ts is None
                        or -2.0 <= (node.create_ts - wts) <= 3600.0
                    )
                    if not in_win or prod_k == pkey or fname not in cmd_low:
                        continue
                    safe_base = (
                        len(fname) >= 6
                        and fname not in _GENERIC_BRIDGE_FILENAMES
                        and fname.endswith(CONTAINER_DROP_EXTS)
                        and any(d in fpath for d in _HIGH_RISK_BRIDGE_DROP_DIRS)
                    )
                    if fpath in cmd_low or safe_base:
                        path_writers[fpath if fpath in cmd_low else f"base:{fname}"].add(prod_k)
            else:
                tok_map = file_prods_by_host_tok[node.host]
                for tok in set(CMD_TOKEN_RE.findall(cmd_low)):
                    for fname, fpath, wts, prod_k in tok_map.get(tok, ()):
                        in_win = (
                            wts is None
                            or node.create_ts is None
                            or -2.0 <= (node.create_ts - wts) <= 3600.0
                        )
                        if not in_win or prod_k == pkey or fname not in cmd_low:
                            continue
                        safe_base = (
                            len(fname) >= 6
                            and fname not in _GENERIC_BRIDGE_FILENAMES
                            and fname.endswith(CONTAINER_DROP_EXTS)
                            and any(d in fpath for d in _HIGH_RISK_BRIDGE_DROP_DIRS)
                        )
                        if fpath in cmd_low or safe_base:
                            path_writers[fpath if fpath in cmd_low else f"base:{fname}"].add(prod_k)
            for writers in path_writers.values():
                if len(writers) == 1:
                    matched_strong.update(writers)
        for mev in node.module_events:
            mp = norm_path(mev.target_path)
            if mp and (node.host, mp) in file_prod_by_path:
                prod_k = _match_unambiguous_writer(
                    file_prod_by_path[(node.host, mp)],
                    mev.timestamp if mev.timestamp is not None else node.create_ts,
                    pkey,
                )
                if prod_k:
                    matched_strong.add(prod_k)
        for aid in node.action_ids:
            ev = graph.events[aid]
            if ev.event_type == "eCAR:FILE:READ":
                rp = norm_path(ev.target_path)
                if rp and any(rp.endswith(ext) for ext in GENERIC_CACHE_EXTS):
                    continue
                r_ts = ev.timestamp if ev.timestamp is not None else node.create_ts
                if ev.object_id and (node.host, ev.object_id) in file_prod_by_oid:
                    prod_k = _match_unambiguous_writer(file_prod_by_oid[(node.host, ev.object_id)], r_ts, pkey)
                    if prod_k:
                        matched_read.add(prod_k)
                if rp and (node.host, rp) in file_prod_by_path:
                    prod_k = _match_unambiguous_writer(file_prod_by_path[(node.host, rp)], r_ts, pkey)
                    if prod_k:
                        matched_read.add(prod_k)
        matched_strong.discard(pkey)
        matched_read.discard(pkey)
        if matched_strong:
            if pkey not in seed_proc_keys:
                file_bridged_seeds.append(pkey)
            seed_proc_keys.add(pkey)
            for prod_k in matched_strong | matched_read:
                dsu.union(f"P:{prod_k}", f"P:{pkey}")
        elif matched_read:
            reader_allowed = (
                path_basename(node.image) not in CONTAINER_BASENAMES
                or node.has_novel_image
                or bool(node.rule_hits)
            )
            if reader_allowed:
                high_sig_prods = {
                    prod_k
                    for prod_k in matched_read
                    if (
                        graph.procs[prod_k].is_create_seed
                        or graph.procs[prod_k].has_novel_image
                        or bool(graph.procs[prod_k].rule_hits)
                    )
                }
                if high_sig_prods:
                    if pkey not in seed_proc_keys:
                        weak_read_procs.add(pkey)
                    seed_proc_keys.add(pkey)
                    for prod_k in high_sig_prods:
                        dsu.union(f"P:{prod_k}", f"P:{pkey}")

    for pkey in list(seed_proc_keys):
        node = graph.procs[pkey]
        if not (node.has_novel_image or node.rule_hits or node.is_create_seed):
            continue
        if path_basename(node.image) in CONTAINER_BASENAMES:
            continue
        drop_targets: list[tuple[str, float | None]] = []
        img_p = norm_path(node.image)
        if img_p and (node.host, img_p) in container_file_drops:
            drop_targets.append((img_p, node.create_ts))
        for mev in node.module_events:
            mp = norm_path(mev.target_path)
            if mp and (node.host, mp) in container_file_drops:
                drop_targets.append((mp, mev.timestamp if mev.timestamp is not None else node.create_ts))
        for path_cand, cts in drop_targets:
            drop_aid = _latest_container_drop(container_file_drops[(node.host, path_cand)], cts)
            if drop_aid and drop_aid not in node.aux_ids:
                node.aux_ids.append(drop_aid)
                node.rule_hits.extend(graph.rule_hits_by_id.get(drop_aid, []))
                claimed_event_ids.add(drop_aid)

    if file_bridged_seeds:
        fb_queue = list(file_bridged_seeds)
        fb_visited = set(file_bridged_seeds)
        while fb_queue:
            pkey = fb_queue.pop()
            node = graph.procs[pkey]
            base = path_basename(node.image)
            if base in CONTAINER_BASENAMES or is_interactive_shell_node(node):
                continue
            for ckey in node.child_keys:
                if ckey not in fb_visited:
                    fb_visited.add(ckey)
                    seed_proc_keys.add(ckey)
                    fb_queue.append(ckey)
                dsu.union(f"P:{pkey}", f"P:{ckey}")

    return weak_read_procs, file_prods_by_host


def _build_seed_proc_indexes(
    graph: ScenarioEntityGraph,
    seed_proc_keys: set[str],
) -> tuple[
    dict[str, list[str]],
    dict[str, tuple[list[float], list[str]]],
    dict[tuple[str, str], list[str]],
]:
    seed_procs_by_host_all: dict[str, list[str]] = defaultdict(list)
    seed_procs_ts_by_host: dict[str, tuple[list[float], list[str]]] = {}
    seed_procs_by_host_logon: dict[tuple[str, str], list[str]] = defaultdict(list)
    tmp_seed_rows: dict[str, list[tuple[float, str]]] = defaultdict(list)
    for pkey in seed_proc_keys:
        node = graph.procs[pkey]
        seed_procs_by_host_all[node.host].append(pkey)
        if node.create_ts is not None:
            tmp_seed_rows[node.host].append((node.create_ts, pkey))
        if node.logon_id:
            norm_lid = normalize_logon_id(node.logon_id)
            if norm_lid and norm_lid not in SYSTEM_LOGON_IDS:
                seed_procs_by_host_logon[(node.host, norm_lid)].append(pkey)
                if node.logon_id != norm_lid:
                    seed_procs_by_host_logon[(node.host, node.logon_id)].append(pkey)
    for h, rows in tmp_seed_rows.items():
        rows.sort(key=lambda item: item[0])
        seed_procs_ts_by_host[h] = ([r[0] for r in rows], [r[1] for r in rows])
    return seed_procs_by_host_all, seed_procs_ts_by_host, seed_procs_by_host_logon


def _bridge_web_server_children(
    graph: ScenarioEntityGraph,
    seed_proc_keys: set[str],
    seed_zeek_uids: set[str],
    dsu: DisjointSet,
    claimed_event_ids: set[str],
) -> None:
    sig_web_ts_by_host: dict[str, tuple[list[float], list[str]]] = {}
    for h, wpids in graph.web_by_host.items():
        rows = sorted(
            (
                (graph.events[w].timestamp, w)
                for w in wpids
                if (w in graph.novelty_scores or w in graph.rule_hits_by_id)
                and graph.events[w].timestamp is not None
            ),
            key=lambda item: item[0],
        )
        if rows:
            sig_web_ts_by_host[h] = ([r[0] for r in rows], [r[1] for r in rows])

    zeek_http_ts_by_src_ip: dict[str, tuple[list[float], list[str]]] = {}
    zeek_http_ts_by_dst_ip: dict[str, tuple[list[float], list[tuple[int, str]]]] = {}
    tmp_zhttp: dict[str, list[tuple[float, str]]] = defaultdict(list)
    tmp_zhttp_dst: dict[str, list[tuple[float, int, str]]] = defaultdict(list)
    seen_zhttp_dst: set[tuple[str, str]] = set()
    for zuid in seed_zeek_uids:
        for zpid in graph.zeek_by_uid.get(zuid, ()):
            zev = graph.events[zpid]
            if zev.source_type != "zeek_http" or zev.timestamp is None:
                continue
            if zev.src_ip:
                tmp_zhttp[zev.src_ip].append((zev.timestamp, zuid))
            if zev.dst_ip and (zev.dst_ip, zuid) not in seen_zhttp_dst:
                seen_zhttp_dst.add((zev.dst_ip, zuid))
                has_rule = 1 if zpid in graph.rule_hits_by_id else 0
                tmp_zhttp_dst[zev.dst_ip].append((zev.timestamp, has_rule, zuid))
    for zpid, zev in graph.events.items():
        if zev.source_type != "zeek_http" or not zev.uid or not zev.dst_ip or zev.timestamp is None:
            continue
        if (zev.dst_ip, zev.uid) in seen_zhttp_dst:
            continue
        if zpid in graph.rule_hits_by_id or zpid in graph.novelty_scores or graph.is_rare_ext_ip(zev.src_ip):
            seen_zhttp_dst.add((zev.dst_ip, zev.uid))
            has_rule = 1 if zpid in graph.rule_hits_by_id else 0
            tmp_zhttp_dst[zev.dst_ip].append((zev.timestamp, has_rule, zev.uid))
    for sip, rows in tmp_zhttp.items():
        rows.sort(key=lambda item: item[0])
        zeek_http_ts_by_src_ip[sip] = ([r[0] for r in rows], [r[1] for r in rows])
    for dip, rows in tmp_zhttp_dst.items():
        rows.sort(key=lambda item: item[0])
        zeek_http_ts_by_dst_ip[dip] = ([r[0] for r in rows], [(r[1], r[2]) for r in rows])

    for pkey in list(seed_proc_keys):
        node = graph.procs[pkey]
        if node.create_ts is None:
            continue
        pbase = path_basename(node.parent_image)
        is_direct_web = is_web_server_basename(pbase)
        web_shell_parent_key = ""
        if (
            not is_direct_web
            and pbase in _WEB_SHELL_INTERMEDIATES
            and node.parent_key
            and node.parent_key in graph.procs
        ):
            pnode = graph.procs[node.parent_key]
            if is_web_server_basename(path_basename(pnode.parent_image)):
                web_shell_parent_key = node.parent_key
        if not is_direct_web and not web_shell_parent_key:
            continue
        if web_shell_parent_key:
            seed_proc_keys.add(web_shell_parent_key)
            dsu.find(f"P:{web_shell_parent_key}")
            dsu.find(f"P:{pkey}")
            dsu.union(f"P:{web_shell_parent_key}", f"P:{pkey}")
        anchor_ts_list = [node.create_ts]
        if web_shell_parent_key:
            pnode_ts = graph.procs[web_shell_parent_key].create_ts
            if pnode_ts is not None and abs(node.create_ts - pnode_ts) <= 60.0:
                anchor_ts_list.insert(0, pnode_ts)
        matched_web_access = False
        w_idx = sig_web_ts_by_host.get(node.host)
        if w_idx is not None:
            wts, wpids = w_idx
            seen_wpids: set[str] = set()
            for ref_ts in anchor_ts_list:
                lo = bisect.bisect_left(wts, ref_ts - 30.0)
                hi = bisect.bisect_right(wts, ref_ts + 2.0)
                for i in range(lo, hi):
                    wpid = wpids[i]
                    if wpid in seen_wpids:
                        continue
                    seen_wpids.add(wpid)
                    matched_web_access = True
                    wev = graph.events[wpid]
                    if wpid not in node.aux_ids:
                        node.aux_ids.append(wpid)
                        node.rule_hits.extend(graph.rule_hits_by_id.get(wpid, []))
                    claimed_event_ids.add(wpid)
                    z_idx = zeek_http_ts_by_src_ip.get(wev.src_ip)
                    if z_idx is not None and wev.timestamp is not None:
                        zts, zuids = z_idx
                        zlo = bisect.bisect_left(zts, wev.timestamp - 5.0)
                        zhi = bisect.bisect_right(zts, wev.timestamp + 5.0)
                        for zi in range(zlo, zhi):
                            node.zeek_uids.add(zuids[zi])
        if not matched_web_access:
            host_ips = set(graph.host_to_ips.get(node.host, ()))
            canon_host = graph.resolve_host_name(node.host)
            if canon_host and canon_host != node.host:
                host_ips.update(graph.host_to_ips.get(canon_host, ()))
            cand_zuids: list[tuple[int, float, str]] = []
            seen_zuids: set[str] = set()
            for hip in host_ips:
                zd_idx = zeek_http_ts_by_dst_ip.get(hip)
                if zd_idx is None:
                    continue
                zd_ts, zd_items = zd_idx
                for ref_ts in anchor_ts_list:
                    lo = bisect.bisect_left(zd_ts, ref_ts - 30.0)
                    hi = bisect.bisect_right(zd_ts, ref_ts + 2.0)
                    for i in range(lo, hi):
                        has_rule, zuid = zd_items[i]
                        if zuid in seen_zuids:
                            continue
                        seen_zuids.add(zuid)
                        cand_zuids.append((-has_rule, abs(ref_ts - zd_ts[i]), zuid))
            if cand_zuids:
                cand_zuids.sort(key=lambda item: (item[0], item[1], item[2]))
                for _, _, zuid in cand_zuids[:4]:
                    node.zeek_uids.add(zuid)
                    for zpid in graph._expand_zeek_uid(zuid):
                        node.rule_hits.extend(graph.rule_hits_by_id.get(zpid, []))
                        claimed_event_ids.add(zpid)


def _bridge_lateral_movement(
    graph: ScenarioEntityGraph,
    seed_proc_keys: set[str],
    weak_read_procs: set[str],
    seed_procs_ts_by_host: dict[str, tuple[list[float], list[str]]],
    seed_procs_by_host_logon: dict[tuple[str, str], list[str]],
    dsu: DisjointSet,
    claimed_event_ids: set[str],
) -> dict[str, list[str]]:
    logins_ts_by_host_src: dict[tuple[str, str], tuple[list[float], list[str]]] = {}
    logins_ts_by_src: dict[str, tuple[list[float], list[str]]] = {}
    tmp_logins_src: dict[str, list[tuple[float, str]]] = defaultdict(list)
    for (lh, lsip), lpids in graph.logins_by_host_src_ip.items():
        rows = sorted(
            ((graph.events[lp].timestamp, lp) for lp in lpids if graph.events[lp].timestamp is not None),
            key=lambda item: item[0],
        )
        if rows:
            logins_ts_by_host_src[(lh, lsip)] = ([r[0] for r in rows], [r[1] for r in rows])
            for ts_v, _ in rows:
                tmp_logins_src[lsip].append((ts_v, lh))
    for lsip, rows in tmp_logins_src.items():
        rows.sort(key=lambda item: item[0])
        logins_ts_by_src[lsip] = ([r[0] for r in rows], [r[1] for r in rows])

    lateral_login_ids_by_proc: dict[str, list[str]] = defaultdict(list)
    known_endpoint_hosts = sorted((h for h in graph.endpoint_hosts if len(h) >= 4), key=len, reverse=True)
    host_word_patterns: list[tuple[str, re.Pattern[str]]] = [
        (eh, re.compile(rf"(?<![a-z0-9_-]){re.escape(eh)}(?![a-z0-9_-])"))
        for eh in known_endpoint_hosts
    ]

    def _resolve_cmd_target_hosts(cmd: str, self_host: str, exclude_ips: set[str], ts: float | None) -> list[str]:
        found: list[str] = []
        seen_h: set[str] = set()
        if not cmd:
            return found
        cmd_low = cmd.lower()
        for eh, hpat in host_word_patterns:
            if eh != self_host and eh not in seen_h and hpat.search(cmd_low):
                seen_h.add(eh)
                found.append(eh)
        for m in IPV4_RE.finditer(cmd):
            cand_ip = m.group(0)
            if cand_ip in exclude_ips or ip_class(cand_ip) != "int":
                continue
            resolved_h = graph.resolve_ip_host(cand_ip, ts)
            if (
                resolved_h
                and resolved_h != self_host
                and not graph.is_sensor_host(resolved_h)
                and resolved_h not in seen_h
            ):
                seen_h.add(resolved_h)
                found.append(resolved_h)
        return found

    for pkey in list(seed_proc_keys):
        if pkey in weak_read_procs:
            continue
        node = graph.procs[pkey]
        src_ips = set(graph.host_to_ips.get(node.host, set()))
        has_lateral_rule = any(
            h.rule_id in _LATERAL_CMD_RULES or h.rule_id.startswith("LATERAL_")
            for h in node.rule_hits
        )
        lateral_attempts: list[tuple[str, float, set[str]]] = []
        for fev in node.flow_events:
            if ip_class(fev.dst_ip) != "int" or fev.dst_port not in LATERAL_PORTS:
                continue
            attempt_src_ips = src_ips | ({fev.src_ip} if fev.src_ip else set())
            ft = fev.timestamp if fev.timestamp is not None else (node.create_ts or 0.0)
            target_host = graph.resolve_ip_host(fev.dst_ip, fev.timestamp)
            if not target_host and node.command_line:
                cmd_hosts = _resolve_cmd_target_hosts(node.command_line, node.host, attempt_src_ips, fev.timestamp)
                if cmd_hosts:
                    target_host = cmd_hosts[0]
            if not target_host and attempt_src_ips:
                for cand_sip in attempt_src_ips:
                    s_idx = logins_ts_by_src.get(cand_sip)
                    if s_idx is None:
                        continue
                    lts, lhosts = s_idx
                    lo = bisect.bisect_left(lts, ft - 5.0)
                    hi = bisect.bisect_right(lts, ft + 30.0)
                    for i in range(lo, hi):
                        if lhosts[i] != node.host:
                            target_host = lhosts[i]
                            break
                    if target_host:
                        break
            if target_host and target_host != node.host:
                lateral_attempts.append((target_host, ft, attempt_src_ips))
        if not lateral_attempts and has_lateral_rule and node.command_line:
            ft = node.create_ts or 0.0
            for tgt_h in _resolve_cmd_target_hosts(node.command_line, node.host, src_ips, node.create_ts):
                lateral_attempts.append((tgt_h, ft, src_ips))

        for target_host, ft, attempt_src_ips in lateral_attempts:
            matched_logon_ids: set[str] = set()
            matched_login_users: set[str] = set()
            matched_logins: list[str] = []
            matched_logins_by_sip: dict[str, list[tuple[float, str, str]]] = defaultdict(list)
            for sip in attempt_src_ips:
                l_idx = logins_ts_by_host_src.get((target_host, sip))
                if l_idx is None:
                    continue
                lts, lpids = l_idx
                lo = bisect.bisect_left(lts, ft - 5.0)
                hi = bisect.bisect_right(lts, ft + 45.0)
                for i in range(lo, hi):
                    lpid = lpids[i]
                    lev = graph.events[lpid]
                    matched_logins.append(lpid)
                    norm_lev_lid = normalize_logon_id(lev.logon_id) if lev.logon_id else ""
                    matched_logins_by_sip[sip].append((abs(lts[i] - ft), lpid, norm_lev_lid))
                    if norm_lev_lid and norm_lev_lid not in SYSTEM_LOGON_IDS:
                        matched_logon_ids.add(norm_lev_lid)
                        if lev.logon_id and lev.logon_id != norm_lev_lid:
                            matched_logon_ids.add(lev.logon_id)
                        for linked_lid in graph.winsec_linked_logon.get((target_host, norm_lev_lid), ()):
                            norm_linked = normalize_logon_id(linked_lid)
                            if norm_linked and norm_linked not in SYSTEM_LOGON_IDS:
                                matched_logon_ids.add(norm_linked)
                    lsu = short_user(lev.user)
                    if lsu:
                        matched_login_users.add(lsu)
            target_procs: list[str] = []
            seen_tkeys: set[str] = set()
            for mlid in matched_logon_ids:
                for tkey in seed_procs_by_host_logon.get((target_host, mlid), ()):
                    if tkey not in seen_tkeys:
                        seen_tkeys.add(tkey)
                        target_procs.append(tkey)
            t_idx = seed_procs_ts_by_host.get(target_host)
            if t_idx is not None and (matched_logins or has_lateral_rule):
                tts, tpkeys = t_idx
                lo = bisect.bisect_left(tts, ft - 2.0)
                hi = bisect.bisect_right(tts, ft + 180.0)
                for i in range(lo, hi):
                    tkey = tpkeys[i]
                    if tkey in seen_tkeys:
                        continue
                    tnode = graph.procs[tkey]
                    tnode_lid = normalize_logon_id(tnode.logon_id) if tnode.logon_id else ""
                    if (
                        matched_logon_ids
                        and tnode_lid
                        and tnode_lid not in SYSTEM_LOGON_IDS
                        and tnode_lid not in matched_logon_ids
                    ):
                        continue
                    t_pimg_base = path_basename(tnode.parent_image)
                    t_high = tnode.has_novel_image or any(h.score >= 0.85 for h in tnode.rule_hits)
                    win = 180.0 if (t_high or bool(tnode.rule_hits) or bool(matched_logins)) else 120.0
                    in_win = tnode.create_ts is not None and -2.0 <= (tnode.create_ts - ft) <= win
                    t_su = short_user(tnode.user)
                    if matched_login_users:
                        user_compatible = (
                            (bool(t_su) and t_su in matched_login_users)
                            or (t_pimg_base in REMOTE_EXEC_PARENTS and (has_lateral_rule or t_high or bool(tnode.rule_hits)))
                            or (t_pimg_base in {"services.exe", "psexesvc.exe"} and (t_high or bool(tnode.rule_hits)))
                        )
                    else:
                        user_compatible = not t_su or t_pimg_base in _LATERAL_REMOTE_EXEC_PARENTS
                    if (matched_logins and in_win and user_compatible) or (
                        has_lateral_rule
                        and t_high
                        and tnode.create_ts is not None
                        and -2.0 <= (tnode.create_ts - ft) <= 90.0
                        and t_pimg_base in _LATERAL_REMOTE_EXEC_PARENTS
                    ):
                        seen_tkeys.add(tkey)
                        target_procs.append(tkey)
            if matched_logins and (target_procs or has_lateral_rule):
                target_proc_logon_ids: set[str] = set()
                for tk in target_procs:
                    raw_tk_lid = graph.procs[tk].logon_id
                    tk_lid = normalize_logon_id(raw_tk_lid) if raw_tk_lid else ""
                    if tk_lid and tk_lid not in SYSTEM_LOGON_IDS:
                        target_proc_logon_ids.add(tk_lid)
                        for linked_lid in graph.winsec_linked_logon.get((target_host, tk_lid), ()):
                            norm_linked = normalize_logon_id(linked_lid)
                            if norm_linked and norm_linked not in SYSTEM_LOGON_IDS:
                                target_proc_logon_ids.add(norm_linked)
                selected_logins: list[str] = []
                seen_sel: set[str] = set()
                for sip_logins in matched_logins_by_sip.values():
                    sip_logins.sort(key=lambda item: (item[0], item[1]))
                    direct_logins = [
                        lpid for _, lpid, lid in sip_logins if lid and lid in target_proc_logon_ids
                    ]
                    chosen_logins = (
                        direct_logins[:4] if direct_logins else [lpid for _, lpid, _ in sip_logins[:2]]
                    )
                    for lpid in chosen_logins:
                        if lpid not in seen_sel:
                            seen_sel.add(lpid)
                            selected_logins.append(lpid)
                for lpid in selected_logins:
                    if lpid not in lateral_login_ids_by_proc[pkey]:
                        lateral_login_ids_by_proc[pkey].append(lpid)
                    claimed_event_ids.add(lpid)
            if target_procs:
                for tkey in target_procs:
                    dsu.union(f"P:{pkey}", f"P:{tkey}")

    return lateral_login_ids_by_proc


def _collect_ext_flow_indexes(
    graph: ScenarioEntityGraph,
    seed_proc_keys: set[str],
    weak_read_procs: set[str],
) -> tuple[
    dict[tuple[str, str], list[tuple[float | None, str]]],
    dict[str, list[tuple[float | None, str]]],
    dict[str, set[str]],
]:
    ext_ep_flows: dict[tuple[str, str], list[tuple[float | None, str]]] = defaultdict(list)
    ext_ip_flows: dict[str, list[tuple[float | None, str]]] = defaultdict(list)
    ext_ip_procs: dict[str, set[str]] = defaultdict(set)
    for pkey in list(seed_proc_keys):
        if pkey in weak_read_procs:
            continue
        node = graph.procs[pkey]
        if path_basename(node.image) in CONTAINER_BASENAMES and not any(h.score >= 0.85 for h in node.rule_hits):
            continue
        for fev in node.flow_events:
            if ip_class(fev.dst_ip) == "ext":
                ext_ip_procs[fev.dst_ip].add(pkey)
                ext_ep_flows[(fev.dst_ip, fev.dst_port)].append((fev.timestamp, pkey))
                ext_ip_flows[fev.dst_ip].append((fev.timestamp, pkey))
    return ext_ep_flows, ext_ip_flows, ext_ip_procs


def _bridge_unclaimed_zeek(
    graph: ScenarioEntityGraph,
    seed_proc_keys: set[str],
    seed_zeek_uids: set[str],
    ext_ep_flows: dict[tuple[str, str], list[tuple[float | None, str]]],
    ext_ip_procs: dict[str, set[str]],
    dsu: DisjointSet,
    claimed_event_ids: set[str],
) -> set[str]:
    claimed_zeek_uids: set[str] = set()
    claimed_zeek_fuids: set[str] = set()
    for pkey in seed_proc_keys:
        node = graph.procs[pkey]
        is_container = path_basename(node.image) in CONTAINER_BASENAMES
        for uid in node.zeek_uids:
            if is_container and uid not in seed_zeek_uids:
                continue
            claimed_zeek_uids.add(uid)
            for zpid in graph._expand_zeek_uid(uid):
                claimed_event_ids.add(zpid)
                zev = graph.events.get(zpid)
                if zev is not None and zev.object_id:
                    claimed_zeek_fuids.add(zev.object_id)

    proc_owned_ids: set[str] = set()
    for pkey in seed_proc_keys:
        node = graph.procs[pkey]
        proc_owned_ids.update(node.create_ids)
        proc_owned_ids.update(node.term_ids)
        proc_owned_ids.update(node.action_ids)
        proc_owned_ids.update(m.physical_id for m in node.module_events)
        proc_owned_ids.update(f.physical_id for f in node.flow_events)
        proc_owned_ids.update(node.aux_ids)

    pre_anc, pre_log = collect_session_ancestors_and_logins(graph, list(seed_proc_keys))
    claimed_event_ids.update(pre_anc)
    claimed_event_ids.update(pre_log)

    unclaimed_zeek_uids = [
        u
        for u in sorted(seed_zeek_uids)
        if u not in claimed_zeek_uids
        and not any(
            (zev := graph.events.get(zpid)) is not None
            and zev.object_id
            and zev.object_id in claimed_zeek_fuids
            and not zev.uid
            for zpid in graph.zeek_by_uid.get(u, ())
        )
    ]
    high_zeek_by_int_ip: dict[str, list[tuple[float, str]]] = defaultdict(list)
    high_zeek_by_pair: dict[tuple[str, str], list[tuple[float, str]]] = defaultdict(list)
    for zuid in unclaimed_zeek_uids:
        znode = f"Z:{zuid}"
        dsu.find(znode)
        matched_proc_dists: dict[str, float] = {}
        z_is_high = False
        z_int_ips: set[str] = set()
        z_pairs: set[tuple[str, str]] = set()
        z_min_ts: float | None = None
        for zpid in graph._expand_zeek_uid(zuid):
            claimed_event_ids.add(zpid)
            zev = graph.events[zpid]
            zts = zev.timestamp
            if zts is not None and (z_min_ts is None or zts < z_min_ts):
                z_min_ts = zts
            z_hits = graph.rule_hits_by_id.get(zpid, ())
            if any(h.score >= 0.80 for h in z_hits):
                z_is_high = True
                if zev.src_ip and zev.dst_ip:
                    z_pairs.add((zev.src_ip, zev.dst_ip))
            for cand_ip in (zev.src_ip, zev.dst_ip):
                if cand_ip and ip_class(cand_ip) == "int":
                    z_int_ips.add(cand_ip)
            for cand_ip, cand_port in ((zev.dst_ip, zev.dst_port), (zev.src_ip, zev.src_port)):
                if ip_class(cand_ip) != "ext" or not (
                    len(ext_ip_procs.get(cand_ip, ())) <= 2 and graph.is_rare_ext_ip(cand_ip)
                ):
                    continue
                for fts, pkey in ext_ep_flows.get((cand_ip, cand_port), ()):
                    if zts is None or fts is None:
                        dist = 0.0
                    else:
                        dist = abs(zts - fts)
                        if dist > 12.0:
                            continue
                    prev = matched_proc_dists.get(pkey)
                    if prev is None or dist < prev:
                        matched_proc_dists[pkey] = dist
        for pkey, _ in sorted(matched_proc_dists.items(), key=lambda item: (item[1], item[0]))[:2]:
            dsu.union(znode, f"P:{pkey}")
        if z_is_high:
            ts_key = z_min_ts if z_min_ts is not None else 0.0
            for iip in z_int_ips:
                high_zeek_by_int_ip[iip].append((ts_key, znode))
            if not z_int_ips:
                for pair in z_pairs:
                    high_zeek_by_pair[pair].append((ts_key, znode))

    for group_map in (high_zeek_by_int_ip, high_zeek_by_pair):
        for items in group_map.values():
            if len(items) < 2:
                continue
            items.sort(key=lambda x: (x[0], x[1]))
            prev_ts, prev_node = items[0]
            for cur_ts, cur_node in items[1:]:
                if abs(cur_ts - prev_ts) <= 1800.0:
                    dsu.union(prev_node, cur_node)
                prev_ts, prev_node = cur_ts, cur_node

    return proc_owned_ids


def _bridge_standalone_events(
    graph: ScenarioEntityGraph,
    proc_owned_ids: set[str],
    claimed_event_ids: set[str],
    seed_procs_by_host_all: dict[str, list[str]],
    seed_procs_ts_by_host: dict[str, tuple[list[float], list[str]]],
    ext_ip_flows: dict[str, list[tuple[float | None, str]]],
    ext_ip_procs: dict[str, set[str]],
    dsu: DisjointSet,
) -> None:
    standalone_impair_by_host: dict[str, list[tuple[float, str]]] = defaultdict(list)
    for pid, ev in graph.events.items():
        if pid in proc_owned_ids or pid in claimed_event_ids:
            continue
        if pid not in graph.novelty_scores and pid not in graph.rule_hits_by_id:
            continue
        if ev.source_type.startswith("zeek_"):
            continue
        if pid not in graph.rule_hits_by_id:
            if ev.event_type in {"Sysmon:9", "Sysmon:10", "Sysmon:17", "Sysmon:18", "Sysmon:23", "eCAR:PROCESS:OPEN"}:
                continue
            if (
                ev.event_type in {"Sysmon:12", "Sysmon:13", "Sysmon:14"}
                or ev.event_type.startswith("eCAR:REGISTRY:")
            ) and not is_security_sensitive_registry(ev.target_path):
                continue
        snode = f"E:{pid}"
        dsu.find(snode)
        if ev.event_type in {"WinSec:4719", "WinSec:1102", "WinDef:5001"} and ev.host:
            standalone_impair_by_host[ev.host].append((ev.timestamp if ev.timestamp is not None else 0.0, snode))
        if ev.event_type == "WinPS:4104":
            sb_id = str(ev.extra.get("ScriptBlockId") or "").strip().lower()
            if sb_id:
                for sib_pid in graph.ps4104_by_block.get((ev.host, sb_id), ()):
                    if sib_pid != pid and sib_pid not in proc_owned_ids:
                        sib_node = f"E:{sib_pid}"
                        dsu.find(sib_node)
                        dsu.union(snode, sib_node)
                        claimed_event_ids.add(sib_pid)
        if ev.event_type in {"WinSec:4769", "WinSec:4768", "WinSec:4648"} and ev.src_ip:
            src_host = graph.resolve_ip_host(ev.src_ip, ev.timestamp)
            s_idx = seed_procs_ts_by_host.get(src_host) if src_host else None
            if s_idx is not None and ev.timestamp is not None:
                sts, spkeys = s_idx
                lo = bisect.bisect_left(sts, ev.timestamp - 180.0)
                hi = bisect.bisect_right(sts, ev.timestamp + 180.0)
                ev_su = short_user(ev.user)
                best_k: str | None = None
                best_d = 180.1
                for i in range(lo, hi):
                    pkey = spkeys[i]
                    pnode = graph.procs[pkey]
                    if path_basename(pnode.image) in CONTAINER_BASENAMES:
                        continue
                    if not (pnode.has_novel_image or any(h.score >= 0.85 for h in pnode.rule_hits)):
                        continue
                    p_su = short_user(pnode.user)
                    if ev_su and p_su and ev_su != p_su:
                        continue
                    dist = abs(sts[i] - ev.timestamp)
                    if dist < best_d:
                        best_d = dist
                        best_k = pkey
                if best_k is not None:
                    dsu.union(snode, f"P:{best_k}")
        if ev.event_type in {"WinApp:1040", "WinApp:1042"} and ev.host and ev.timestamp is not None:
            s_idx = seed_procs_ts_by_host.get(ev.host)
            if s_idx is not None:
                sts, spkeys = s_idx
                lo = bisect.bisect_left(sts, ev.timestamp - 5.0)
                hi = bisect.bisect_right(sts, ev.timestamp + 120.0)
                best_k = None
                best_d = 121.0
                for i in range(lo, hi):
                    pkey = spkeys[i]
                    pnode = graph.procs[pkey]
                    if path_basename(pnode.image) in CONTAINER_BASENAMES:
                        continue
                    if not (pnode.has_novel_image or any(h.score >= 0.85 for h in pnode.rule_hits)):
                        continue
                    dist = abs(sts[i] - ev.timestamp)
                    if dist < best_d:
                        best_d = dist
                        best_k = pkey
                if best_k is not None:
                    dsu.union(snode, f"P:{best_k}")
        if ev.source_type == "web_access" and ev.url and ev.host:
            has_web_rule = any(h.score >= 0.85 for h in graph.rule_hits_by_id.get(pid, ()))
            if has_web_rule:
                decoded_u = unquote_plus(unquote_plus(ev.url)).lower()
                for pkey in seed_procs_by_host_all.get(ev.host, ()):
                    pnode = graph.procs[pkey]
                    if not any(h.score >= 0.85 for h in pnode.rule_hits):
                        continue
                    cmd_low = (pnode.command_line or "").strip().lower()
                    if cmd_low and len(cmd_low) >= 6 and cmd_low in decoded_u:
                        dsu.union(snode, f"P:{pkey}")
        if (
            ev.source_type == "web_access"
            and ip_class(ev.src_ip) == "ext"
            and len(ext_ip_procs.get(ev.src_ip, ())) <= 2
            and graph.is_rare_ext_ip(ev.src_ip)
        ):
            web_matches: dict[str, float] = {}
            for fts, pkey in ext_ip_flows.get(ev.src_ip, ()):
                if ev.timestamp is None or fts is None:
                    dist = 0.0
                else:
                    dist = abs(ev.timestamp - fts)
                    if dist > 300.0:
                        continue
                prev = web_matches.get(pkey)
                if prev is None or dist < prev:
                    web_matches[pkey] = dist
            for pkey, _ in sorted(web_matches.items(), key=lambda item: (item[1], item[0]))[:2]:
                dsu.union(snode, f"P:{pkey}")

    for items in standalone_impair_by_host.values():
        if len(items) < 2:
            continue
        items.sort(key=lambda x: (x[0], x[1]))
        prev_ts, prev_node = items[0]
        for cur_ts, cur_node in items[1:]:
            if abs(cur_ts - prev_ts) <= 300.0:
                dsu.union(prev_node, cur_node)
            prev_ts, prev_node = cur_ts, cur_node


def _bridge_shared_rare_ext_ips(
    graph: ScenarioEntityGraph,
    weak_read_procs: set[str],
    seed_procs_ts_by_host: dict[str, tuple[list[float], list[str]]],
    dsu: DisjointSet,
) -> None:
    rare_ip_nodes: dict[str, list[tuple[float, str]]] = defaultdict(list)
    rare_ip_high_rule: set[str] = set()
    rare_ip_web_victims: dict[str, list[tuple[str, float]]] = defaultdict(list)

    def _register_ext_ip_tag(
        ip: str,
        ts: float | None,
        tag: str,
        has_high: bool,
    ) -> None:
        if not ip or not graph.is_rare_ext_ip(ip):
            return
        rare_ip_nodes[ip].append((ts if ts is not None else 0.0, tag))
        if has_high:
            rare_ip_high_rule.add(ip)

    for tag in list(dsu.parent):
        if tag.startswith("P:"):
            pkey = tag[2:]
            if pkey in weak_read_procs or pkey not in graph.procs:
                continue
            node = graph.procs[pkey]
            if path_basename(node.image) in CONTAINER_BASENAMES and not any(h.score >= 0.85 for h in node.rule_hits):
                continue
            p_high = any(h.score >= 0.85 for h in node.rule_hits)
            p_c2 = any(h.rule_id.startswith("C2_") for h in node.rule_hits)
            for fev in node.flow_events:
                _register_ext_ip_tag(fev.dst_ip, fev.timestamp or node.create_ts, tag, p_high or p_c2)
            for aux_id in node.aux_ids:
                aev = graph.events.get(aux_id)
                if aev is not None:
                    a_high = p_high or p_c2 or any(h.score >= 0.85 for h in graph.rule_hits_by_id.get(aux_id, ()))
                    for cand_ip in (aev.src_ip, aev.dst_ip):
                        _register_ext_ip_tag(cand_ip, aev.timestamp or node.create_ts, tag, a_high)
            for zuid in node.zeek_uids:
                for zpid in graph._expand_zeek_uid(zuid):
                    zev = graph.events.get(zpid)
                    if zev is not None:
                        z_high = p_high or p_c2 or any(h.score >= 0.85 for h in graph.rule_hits_by_id.get(zpid, ()))
                        for cand_ip in (zev.src_ip, zev.dst_ip):
                            _register_ext_ip_tag(cand_ip, zev.timestamp or node.create_ts, tag, z_high)
            if node.command_line and p_high:
                for m in IPV4_RE.finditer(node.command_line):
                    _register_ext_ip_tag(m.group(0), node.create_ts, tag, True)
        elif tag.startswith("Z:"):
            zuid = tag[2:]
            for zpid in graph._expand_zeek_uid(zuid):
                zev = graph.events.get(zpid)
                if zev is None:
                    continue
                z_high = any(h.score >= 0.85 for h in graph.rule_hits_by_id.get(zpid, ()))
                for cand_ip in (zev.src_ip, zev.dst_ip):
                    _register_ext_ip_tag(cand_ip, zev.timestamp, tag, z_high)
                if z_high and zev.source_type == "zeek_http" and ip_class(zev.src_ip) == "ext":
                    victim_h = graph.resolve_ip_host(zev.dst_ip, zev.timestamp)
                    if victim_h and zev.timestamp is not None:
                        rare_ip_web_victims[zev.src_ip].append((victim_h, zev.timestamp))
        elif tag.startswith("E:"):
            pid = tag[2:]
            ev = graph.events.get(pid)
            if ev is None:
                continue
            e_high = any(h.score >= 0.85 for h in graph.rule_hits_by_id.get(pid, ()))
            for cand_ip in (ev.src_ip, ev.dst_ip):
                _register_ext_ip_tag(cand_ip, ev.timestamp, tag, e_high)
            if (
                e_high
                and ev.source_type == "web_access"
                and ip_class(ev.src_ip) == "ext"
                and ev.host
                and ev.timestamp is not None
            ):
                rare_ip_web_victims[ev.src_ip].append((ev.host, ev.timestamp))

    local_c2_rule_ips: set[str] = set()
    for node in graph.procs.values():
        if any(h.rule_id.startswith("C2_") and h.score >= 0.85 for h in node.rule_hits):
            for fev in node.flow_events:
                if fev.dst_ip and ip_class(fev.dst_ip) == "ext":
                    local_c2_rule_ips.add(fev.dst_ip)
    c2_priority_ips = graph.ext_ip_bare_access | graph.ext_ip_c2_rule_ips | local_c2_rule_ips
    for ip in rare_ip_high_rule:
        for victim_h, wts in rare_ip_web_victims.get(ip, ()):
            v_idx = seed_procs_ts_by_host.get(victim_h)
            if v_idx is None:
                continue
            vts, vpkeys = v_idx
            lo = bisect.bisect_left(vts, wts - 5.0)
            hi = bisect.bisect_right(vts, wts + 180.0)
            for i in range(lo, hi):
                pkey = vpkeys[i]
                if pkey in weak_read_procs:
                    continue
                node = graph.procs[pkey]
                if path_basename(node.image) in CONTAINER_BASENAMES:
                    continue
                if not (node.has_novel_image or any(h.score >= 0.78 for h in node.rule_hits)):
                    continue
                rare_ip_nodes[ip].append((vts[i], f"P:{pkey}"))
        if ip not in c2_priority_ips:
            continue
        entries = sorted(set(rare_ip_nodes.get(ip, ())), key=lambda item: (item[0], item[1]))
        if 2 <= len({t for _, t in entries}) <= 8:
            prev_ts, prev_tag = entries[0]
            for cur_ts, cur_tag in entries[1:]:
                if abs(cur_ts - prev_ts) <= 3600.0:
                    dsu.union(prev_tag, cur_tag)
                prev_ts, prev_tag = cur_ts, cur_tag


def _add_login_for_node(
    graph: ScenarioEntityGraph,
    node: ProcessNode,
    login_ids: list[str],
    seen_log: set[str],
) -> None:
    norm_lid = normalize_logon_id(node.logon_id) if node.logon_id else ""
    if norm_lid in SYSTEM_LOGON_IDS and not node.session_id:
        return
    if node.create_ts is None:
        return
    matched_login_ts: float | None = None
    if node.session_id:
        for lpid in graph.ecar_logins_by_session.get((node.host, node.session_id), ()):
            lev = graph.events[lpid]
            if lev.timestamp is not None and -10.0 <= (node.create_ts - lev.timestamp) <= 14400.0:
                if lpid not in seen_log:
                    seen_log.add(lpid)
                    login_ids.append(lpid)
                matched_login_ts = lev.timestamp
        for spid in graph.syslog_by_session.get((node.host, node.session_id), ()):
            if spid not in seen_log:
                seen_log.add(spid)
                login_ids.append(spid)
    if norm_lid and norm_lid not in SYSTEM_LOGON_IDS:
        cand_lids = [norm_lid]
        if node.logon_id and node.logon_id not in cand_lids:
            cand_lids.append(node.logon_id)
        for linked_lid in sorted(graph.winsec_linked_logon.get((node.host, norm_lid), ())):
            norm_linked = normalize_logon_id(linked_lid)
            if norm_linked and norm_linked not in SYSTEM_LOGON_IDS and norm_linked not in cand_lids:
                cand_lids.append(norm_linked)
        for lid in cand_lids:
            for lpid in graph.ecar_logins_by_logon.get((node.host, lid), ()):
                lev = graph.events[lpid]
                if lev.timestamp is not None and -5.0 <= (node.create_ts - lev.timestamp) <= 14400.0:
                    if lpid not in seen_log:
                        seen_log.add(lpid)
                        login_ids.append(lpid)
                    matched_login_ts = lev.timestamp
            for wpid in graph.winsec_4624_by_logon.get((node.host, lid), ()):
                wev = graph.events[wpid]
                if wev.timestamp is not None and -5.0 <= (node.create_ts - wev.timestamp) <= 14400.0:
                    if wpid not in seen_log:
                        seen_log.add(wpid)
                        login_ids.append(wpid)
                    if matched_login_ts is None:
                        matched_login_ts = wev.timestamp
    if matched_login_ts is not None and node.user:
        su = short_user(node.user)
        for spid in graph.syslog_auth_by_host_user.get((node.host, su), ()):
            sev = graph.events[spid]
            if sev.timestamp is not None and abs(sev.timestamp - matched_login_ts) <= 10.0 and spid not in seen_log:
                seen_log.add(spid)
                login_ids.append(spid)


def collect_session_ancestors_and_logins(
    graph: ScenarioEntityGraph,
    pkeys: list[str],
) -> tuple[list[str], list[str]]:
    pkey_set = set(pkeys)
    ancestor_ids: list[str] = []
    login_ids: list[str] = []
    seen_anc: set[str] = set()
    seen_log: set[str] = set()

    for pkey in pkeys:
        node = graph.procs[pkey]
        if node.parent_key and node.parent_key not in pkey_set and node.parent_key in graph.procs:
            cur_key = node.parent_key
            cur = graph.procs[cur_key]
            cur_base = path_basename(cur.image)
            if cur_base in INTERACTIVE_SHELL_BASENAMES:
                depth = 0
                while cur_key and depth < 4:
                    cnode = graph.procs[cur_key]
                    cbase = path_basename(cnode.image)
                    if cbase in INTERACTIVE_SHELL_BASENAMES or cbase in {"login", "systemd"}:
                        if cbase == "systemd" and "--user" not in cnode.command_line.lower():
                            break
                        for cid in cnode.create_ids:
                            if cid not in seen_anc:
                                seen_anc.add(cid)
                                ancestor_ids.append(cid)
                        for tid in cnode.term_ids:
                            if tid not in seen_anc:
                                seen_anc.add(tid)
                                ancestor_ids.append(tid)
                        _add_login_for_node(graph, cnode, login_ids, seen_log)
                        cur_key = cnode.parent_key
                        depth += 1
                    else:
                        break
            elif cur_base in REMOTE_EXEC_PARENTS and (
                (
                    (n_lid := normalize_logon_id(node.logon_id))
                    and n_lid not in SYSTEM_LOGON_IDS
                )
                or (
                    (c_lid := normalize_logon_id(cur.logon_id))
                    and c_lid not in SYSTEM_LOGON_IDS
                )
                or bool(node.session_id or cur.session_id)
            ):
                for cid in cur.create_ids:
                    if cid not in seen_anc:
                        seen_anc.add(cid)
                        ancestor_ids.append(cid)
                _add_login_for_node(graph, cur, login_ids, seen_log)
        if not node.parent_key or node.parent_key not in pkey_set:
            _add_login_for_node(graph, node, login_ids, seen_log)

    return ancestor_ids, login_ids


_INJECT_BG_SOURCES = frozenset(
    {"msmpeng.exe", "csrss.exe", "lsass.exe", "services.exe", "svchost.exe", "smss.exe", "wininit.exe", "wmiprvse.exe"}
)


def _find_injection_ts(
    graph: ScenarioEntityGraph,
    snode: ProcessNode,
    tnode: ProcessNode,
    ev_type: str,
) -> float | None:
    exact_ts: list[float] = []
    fallback_ts: list[float] = []
    for aid in snode.action_ids:
        aev = graph.events.get(aid)
        if aev is None or aev.event_type != ev_type or aev.timestamp is None:
            continue
        fallback_ts.append(aev.timestamp)
        tguid = normalize_guid(aev.extra.get("TargetProcessGuid") or aev.extra.get("TargetProcessGUID") or "")
        toid = str(aev.extra.get("target_process_uuid") or aev.object_id or "").strip()
        tpid = str(aev.extra.get("target_pid") or "").strip()
        node_guid = normalize_guid(tnode.sysmon_guid) if tnode.sysmon_guid else ""
        if (
            (tguid and node_guid and tguid == node_guid)
            or (toid and tnode.ecar_oid and toid == tnode.ecar_oid)
            or (tpid and tnode.pid and tpid == tnode.pid)
        ):
            exact_ts.append(aev.timestamp)
    if exact_ts:
        return min(exact_ts)
    if fallback_ts:
        return min(fallback_ts)
    return snode.create_ts


def _register_container_post_injection_seeds(
    graph: ScenarioEntityGraph,
    src_pk: str,
    snode: ProcessNode,
    tnode: ProcessNode,
    tgt_pk: str,
    ev_type: str,
    seed_proc_keys: set[str],
    dsu: DisjointSet,
) -> None:
    inj_ts = _find_injection_ts(graph, snode, tnode, ev_type)
    cand_children: list[tuple[float, str]] = []
    for ckey in tnode.child_keys:
        if ckey not in graph.procs:
            continue
        cnode = graph.procs[ckey]
        if path_basename(cnode.image) in CONTAINER_BASENAMES:
            continue
        if inj_ts is not None and (cnode.create_ts is None or not (-2.0 <= (cnode.create_ts - inj_ts) <= 1800.0)):
            continue
        is_anom_child = (
            cnode.has_novel_image
            or bool(cnode.rule_hits)
            or cnode.max_novelty >= 0.50
            or any(
                fev.physical_id in graph.rule_hits_by_id
                or graph.is_rare_ext_ip(fev.dst_ip)
                or bool(graph.is_rare_ext_domain(fev.domain))
                or (ip_class(fev.dst_ip) == "int" and fev.dst_port in LATERAL_PORTS)
                for fev in cnode.flow_events
            )
        )
        if is_anom_child:
            cand_children.append((cnode.create_ts if cnode.create_ts is not None else 0.0, ckey))
    cand_children.sort(key=lambda item: (item[0], item[1]))
    chosen_children = [ckey for _, ckey in cand_children[:6]]

    ep_groups: list[list[tuple[float, str]]] = []
    if tgt_pk not in seed_proc_keys:
        flows_by_ep: dict[tuple[str, str], list[tuple[float, str]]] = defaultdict(list)
        for fev in tnode.flow_events:
            if inj_ts is not None and (fev.timestamp is None or not (-2.0 <= (fev.timestamp - inj_ts) <= 1800.0)):
                continue
            is_anom_flow = (
                fev.physical_id in graph.rule_hits_by_id
                or graph.is_rare_ext_ip(fev.dst_ip)
                or bool(graph.is_rare_ext_domain(fev.domain))
                or (ip_class(fev.dst_ip) == "int" and fev.dst_port in LATERAL_PORTS)
            )
            if is_anom_flow:
                flows_by_ep[(fev.dst_ip, fev.dst_port)].append(
                    (fev.timestamp if fev.timestamp is not None else 0.0, fev.physical_id)
                )
        ep_groups = sorted(flows_by_ep.values(), key=lambda rows: (min(r[0] for r in rows), rows[0][1]))[:6]

    if not chosen_children and not ep_groups:
        return

    src_tag = f"P:{src_pk}"
    seed_proc_keys.add(src_pk)
    dsu.find(src_tag)

    newly_added: list[str] = []
    for ckey in chosen_children:
        if ckey not in seed_proc_keys:
            seed_proc_keys.add(ckey)
            newly_added.append(ckey)
        dsu.find(f"P:{ckey}")
        dsu.union(src_tag, f"P:{ckey}")

    if newly_added:
        queue = list(newly_added)
        visited = set(newly_added)
        while queue:
            cur_pk = queue.pop()
            cur_node = graph.procs.get(cur_pk)
            if cur_node is None:
                continue
            cur_base = path_basename(cur_node.image)
            if cur_base in CONTAINER_BASENAMES or is_interactive_shell_node(cur_node):
                continue
            for gkey in cur_node.child_keys:
                if gkey not in graph.procs:
                    continue
                gnode = graph.procs[gkey]
                if path_basename(gnode.image) in CONTAINER_BASENAMES:
                    continue
                if gkey not in visited:
                    visited.add(gkey)
                    seed_proc_keys.add(gkey)
                    queue.append(gkey)
                dsu.find(f"P:{gkey}")
                dsu.union(f"P:{cur_pk}", f"P:{gkey}")

    for rows in ep_groups:
        rows.sort(key=lambda item: (item[0], item[1]))
        for _, fid in rows[:6]:
            tag = f"E:{fid}"
            dsu.find(tag)
            dsu.union(src_tag, tag)


def _bridge_process_injections(
    graph: ScenarioEntityGraph,
    seed_proc_keys: set[str],
    dsu: DisjointSet,
) -> None:
    for src_pk, tgt_pk, ev_type in graph.proc_injection_edges:
        if ev_type not in {"Sysmon:8", "eCAR:THREAD:REMOTE_CREATE"}:
            continue
        if src_pk not in graph.procs or tgt_pk not in graph.procs:
            continue
        snode = graph.procs[src_pk]
        tnode = graph.procs[tgt_pk]
        src_strong = snode.has_novel_image or any(h.score >= 0.80 for h in snode.rule_hits)
        tgt_strong = tnode.has_novel_image or any(h.score >= 0.80 for h in tnode.rule_hits)
        if not src_strong and path_basename(snode.image) in _INJECT_BG_SOURCES:
            continue
        if path_basename(tnode.image) in CONTAINER_BASENAMES and not tgt_strong:
            if src_strong:
                _register_container_post_injection_seeds(
                    graph, src_pk, snode, tnode, tgt_pk, ev_type, seed_proc_keys, dsu
                )
            continue
        if not tgt_strong and path_basename(tnode.image) in _INJECT_BG_SOURCES:
            continue
        if src_pk not in seed_proc_keys and tgt_pk not in seed_proc_keys:
            continue
        if src_strong or tgt_strong or (src_pk in seed_proc_keys and tgt_pk in seed_proc_keys):
            seed_proc_keys.add(src_pk)
            seed_proc_keys.add(tgt_pk)
            dsu.union(f"P:{src_pk}", f"P:{tgt_pk}")
            if path_basename(tnode.image) in CONTAINER_BASENAMES and src_strong:
                _register_container_post_injection_seeds(
                    graph, src_pk, snode, tnode, tgt_pk, ev_type, seed_proc_keys, dsu
                )


def build_clusters(graph: ScenarioEntityGraph) -> None:
    seed_proc_keys: set[str] = {k for k, n in graph.procs.items() if n.has_signal()}
    claimed_event_ids: set[str] = set()
    seed_zeek_uids = _bind_zeek_to_processes(graph, seed_proc_keys)

    dsu = DisjointSet()
    _expand_seed_process_tree(graph, seed_proc_keys, dsu)
    _bridge_process_injections(graph, seed_proc_keys, dsu)
    _attach_bash_and_sudo_context(graph, seed_proc_keys, claimed_event_ids)
    _merge_interactive_shell_siblings(graph, seed_proc_keys, dsu)
    weak_read_procs, file_prods_by_host = _bridge_file_producers_and_drops(
        graph, seed_proc_keys, dsu, claimed_event_ids
    )
    seed_procs_by_host_all, seed_procs_ts_by_host, seed_procs_by_host_logon = _build_seed_proc_indexes(
        graph, seed_proc_keys
    )
    apply_persistence_config_bridges(
        graph,
        seed_proc_keys=seed_proc_keys,
        claimed_event_ids=claimed_event_ids,
        file_prods_by_host=file_prods_by_host,
        seed_procs_by_host_all=seed_procs_by_host_all,
        seed_procs_ts_by_host=seed_procs_ts_by_host,
    )
    _bridge_web_server_children(graph, seed_proc_keys, seed_zeek_uids, dsu, claimed_event_ids)
    lateral_login_ids_by_proc = _bridge_lateral_movement(
        graph,
        seed_proc_keys,
        weak_read_procs,
        seed_procs_ts_by_host,
        seed_procs_by_host_logon,
        dsu,
        claimed_event_ids,
    )
    apply_smtp_delivery_bridges(
        graph,
        dsu=dsu,
        seed_proc_keys=seed_proc_keys,
        seed_zeek_uids=seed_zeek_uids,
        claimed_event_ids=claimed_event_ids,
    )
    graph.slow_causal_host_links = apply_smb_ad_and_slow_session_bridges(
        graph,
        dsu=dsu,
        seed_proc_keys=seed_proc_keys,
        seed_procs_ts_by_host=seed_procs_ts_by_host,
        claimed_event_ids=claimed_event_ids,
    )
    ext_ep_flows, ext_ip_flows, ext_ip_procs = _collect_ext_flow_indexes(graph, seed_proc_keys, weak_read_procs)
    proc_owned_ids = _bridge_unclaimed_zeek(
        graph, seed_proc_keys, seed_zeek_uids, ext_ep_flows, ext_ip_procs, dsu, claimed_event_ids
    )
    _bridge_standalone_events(
        graph,
        proc_owned_ids,
        claimed_event_ids,
        seed_procs_by_host_all,
        seed_procs_ts_by_host,
        ext_ip_flows,
        ext_ip_procs,
        dsu,
    )
    _bridge_shared_rare_ext_ips(graph, weak_read_procs, seed_procs_ts_by_host, dsu)

    components: dict[str, list[str]] = defaultdict(list)
    for tag in dsu.parent:
        components[dsu.find(tag)].append(tag)

    raw_clusters: list[EntityCluster] = []
    for idx, (_, tags) in enumerate(sorted(components.items()), start=1):
        pkeys = [t[2:] for t in tags if t.startswith("P:")]
        zuids = [t[2:] for t in tags if t.startswith("Z:")]
        eids = [t[2:] for t in tags if t.startswith("E:")]
        cluster = materialize_cluster(
            graph,
            f"C{idx:03d}",
            pkeys=pkeys,
            extra_zeek_uids=zuids,
            standalone_ids=eids,
            lateral_login_ids_by_proc=lateral_login_ids_by_proc,
        )
        if cluster is not None:
            raw_clusters.append(cluster)

    graph.clusters = dedupe_and_rank_clusters(graph, raw_clusters)
    graph.cluster_by_id = {c.cluster_id: c for c in graph.clusters}
    build_cross_cluster_links(graph)
