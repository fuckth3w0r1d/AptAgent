from __future__ import annotations

import bisect
from collections import defaultdict
from typing import TYPE_CHECKING

from submission_agent.env.models import CONTAINER_BASENAMES
from submission_agent.env.witness_extractor import is_security_sensitive_registry
from submission_agent.schema import ip_class, norm_path, path_basename, short_user

if TYPE_CHECKING:
    from submission_agent.env.graph_builder import ScenarioEntityGraph
    from submission_agent.env.models import DisjointSet

_DEFENSE_IMPAIR_BRIDGE_TYPES = frozenset(
    {
        "WinSec:4719",
        "WinSec:1102",
        "WinDef:5001",
        "WinDef:5007",
        "WinDef:1116",
        "WinDef:1117",
        "Sysmon:4",
    }
)
_PERSIST_BRIDGE_TYPES = frozenset(
    {
        "WinSec:4698",
        "WinSec:4697",
        "WinSec:4719",
        "WinSec:1102",
        "WinDef:5001",
        "WinDef:5007",
        "WinDef:1116",
        "WinDef:1117",
        "Sysmon:4",
        "WinSys:7045",
        "Sysmon:12",
        "Sysmon:13",
        "Sysmon:14",
        "Sysmon:19",
        "Sysmon:20",
        "Sysmon:21",
        "WinWMI:5861",
    }
)
_AD_ACTOR_BRIDGE_TYPES = frozenset(
    {
        "WinSec:4662",
        "WinSec:4720",
        "WinSec:4728",
        "WinSec:4732",
        "WinSec:4756",
        "WinSec:1102",
    }
)
_AD_AND_SHARE_BRIDGE_TYPES = _AD_ACTOR_BRIDGE_TYPES | {"WinSec:5140", "WinSec:5145"}
_EXEC_PID_BRIDGE_TYPES = frozenset(
    {
        "WinPS:4104",
        "WinApp:1040",
        "WinApp:1042",
        "WinWMI:5857",
        "WinWMI:5860",
        "WinWMI:5861",
        "WinBits:59",
        "WinSys:7045",
    }
)
_CONTAINER_NAMES = CONTAINER_BASENAMES | frozenset({"taskeng.exe"})
_EXEC_BRIDGE_SKIP_CONTAINER_TYPES = frozenset({"WinSys:7045", "WinWMI:5861", "WinBits:59"})
_GENERIC_PERSIST_FILENAMES = frozenset(
    {"config.xml", "update.exe", "setup.exe", "index.html", "default.xml", "settings.json"}
)


def _account_domain(user: str) -> str:
    value = user.strip().lower()
    domain = value.rsplit("\\", 1)[0] if "\\" in value else value.partition("@")[2]
    return domain.rstrip(".")


def attach_exec_pid_host_bridges(graph: ScenarioEntityGraph) -> None:
    for pid, ev in graph.events.items():
        if ev.event_type not in _EXEC_PID_BRIDGE_TYPES:
            continue
        host_pid = str(ev.extra.get("exec_pid") or ev.pid or "").strip()
        if not host_pid or not ev.host:
            continue
        pkey = graph._match_proc_by_pid_time(
            ev.host,
            host_pid,
            ev.timestamp,
            is_create=False,
        )
        if pkey is not None and pkey in graph.procs:
            node = graph.procs[pkey]
            if (
                ev.event_type in _EXEC_BRIDGE_SKIP_CONTAINER_TYPES
                and path_basename(node.image) in _CONTAINER_NAMES
            ):
                continue
            if pid not in node.action_ids and pid not in node.aux_ids:
                node.aux_ids.append(pid)
                node.rule_hits.extend(graph.rule_hits_by_id.get(pid, ()))


def apply_persistence_config_bridges(
    graph: ScenarioEntityGraph,
    *,
    seed_proc_keys: set[str],
    claimed_event_ids: set[str],
    file_prods_by_host: dict[str, list[tuple[str, str, float | None, str]]],
    seed_procs_by_host_all: dict[str, list[str]],
    seed_procs_ts_by_host: dict[str, tuple[list[float], list[str]]],
) -> None:
    for pid, ev in graph.events.items():
        if pid in claimed_event_ids:
            continue
        is_linux_persist = (
            ev.event_type in {"eCAR:FILE:CREATE", "eCAR:FILE:WRITE", "eCAR:FILE:MODIFY"}
            and any(
                tok in norm_path(ev.target_path)
                for tok in ("/etc/cron", "/var/spool/cron", "/etc/systemd/system/", "authorized_keys", "sshd_config", ".bashrc")
            )
        )
        if ev.event_type not in _PERSIST_BRIDGE_TYPES and not is_linux_persist:
            continue
        if (
            ev.event_type in {"Sysmon:12", "Sysmon:13", "Sysmon:14"}
            and pid not in graph.rule_hits_by_id
            and not is_security_sensitive_registry(ev.target_path)
        ):
            continue
        if (
            ev.event_type == "Sysmon:4"
            and pid not in graph.rule_hits_by_id
            and str(ev.extra.get("State", "")).strip().lower() != "stopped"
        ):
            continue
        if ev.event_type in {"WinDef:5007", "WinDef:1116", "WinDef:1117"} and pid not in graph.rule_hits_by_id:
            continue
        if pid not in graph.novelty_scores and pid not in graph.rule_hits_by_id:
            continue

        haystack = " ".join(
            p
            for p in (
                str(ev.extra.get("TaskContent", "")),
                str(ev.extra.get("ServiceFileName", "")),
                str(ev.extra.get("ImagePath", "")),
                str(ev.extra.get("Details", "")),
                str(ev.extra.get("PossibleCause", "")),
                str(ev.extra.get("Destination", "")),
                str(ev.extra.get("New Value", "")),
                ev.image_path if ev.event_type in {"WinDef:1116", "WinDef:1117"} else "",
                ev.target_path,
                ev.command_line,
            )
            if p
        ).replace("\\", "/").lower()

        linked_k: str | None = None
        if ev.pid and ev.host:
            cand = graph._match_proc_by_pid_time(ev.host, ev.pid, ev.timestamp, is_create=False)
            if cand and cand in seed_proc_keys and path_basename(graph.procs[cand].image) not in _CONTAINER_NAMES:
                linked_k = cand
        if linked_k is None:
            for fname, fpath, wts, prod_k in file_prods_by_host.get(ev.host, ()):
                if not fname or fname in _GENERIC_PERSIST_FILENAMES:
                    continue
                if wts is not None and ev.timestamp is not None and ev.timestamp < wts - 5.0:
                    continue
                if fname in haystack and (fpath in haystack or len(fname) >= 6):
                    linked_k = prod_k
                    break
        if linked_k is None:
            for pkey in seed_procs_by_host_all.get(ev.host, ()):
                node = graph.procs[pkey]
                n_img = norm_path(node.image)
                n_base = path_basename(n_img)
                if n_img and n_img in haystack and n_base not in _CONTAINER_NAMES:
                    linked_k = pkey
                    break
                if (
                    ev.event_type == "WinSec:4698"
                    and n_base == "schtasks.exe"
                    and node.create_ts is not None
                    and ev.timestamp is not None
                    and abs(ev.timestamp - node.create_ts) <= 15.0
                ):
                    linked_k = pkey
                    break
        if linked_k is None and ev.timestamp is not None:
            s_idx = seed_procs_ts_by_host.get(ev.host)
            if s_idx is not None:
                sts, spkeys = s_idx
                win_before = 90.0 if ev.event_type in _DEFENSE_IMPAIR_BRIDGE_TYPES else 30.0
                win_after = 60.0 if ev.event_type in _DEFENSE_IMPAIR_BRIDGE_TYPES else 10.0
                lo = bisect.bisect_left(sts, ev.timestamp - win_before)
                hi = bisect.bisect_right(sts, ev.timestamp + win_after)
                best_k: str | None = None
                best_d = max(win_before, win_after) + 1.0
                for i in range(lo, hi):
                    pk = spkeys[i]
                    pnode = graph.procs[pk]
                    if path_basename(pnode.image) in _CONTAINER_NAMES:
                        continue
                    if not (pnode.has_novel_image or pnode.rule_hits):
                        continue
                    dist = abs(ev.timestamp - sts[i])
                    if dist < best_d:
                        best_d = dist
                        best_k = pk
                linked_k = best_k
        if linked_k is not None:
            node = graph.procs[linked_k]
            if pid not in node.aux_ids and pid not in node.action_ids:
                node.aux_ids.append(pid)
                node.rule_hits.extend(graph.rule_hits_by_id.get(pid, ()))
                claimed_event_ids.add(pid)


def apply_smtp_delivery_bridges(
    graph: ScenarioEntityGraph,
    *,
    dsu: DisjointSet,
    seed_proc_keys: set[str],
    seed_zeek_uids: set[str],
    claimed_event_ids: set[str],
) -> None:
    smtp_attachments: list[tuple[float, str, str, str]] = []
    smtp_envelopes: list[tuple[float, str, set[str], str]] = []
    for zuid in list(seed_zeek_uids):
        has_attachment = False
        for zpid in graph._expand_zeek_uid(zuid):
            ev = graph.events.get(zpid)
            if ev is None:
                continue
            if ev.source_type == "zeek_files" and str(ev.extra.get("source") or "").strip().lower() == "smtp":
                fname = path_basename(ev.target_path)
                if fname and len(fname) >= 5 and ev.timestamp is not None:
                    smtp_attachments.append((ev.timestamp, fname, zuid, ev.src_ip))
                    has_attachment = True
        if not has_attachment:
            for zpid in graph._expand_zeek_uid(zuid):
                ev = graph.events.get(zpid)
                if ev is None or ev.source_type != "zeek_smtp":
                    continue
                if ip_class(ev.src_ip) != "ext" or ev.timestamp is None:
                    continue
                rcpts_raw = ev.extra.get("rcptto") or []
                if isinstance(rcpts_raw, str):
                    rcpts_raw = [rcpts_raw]
                rcpt_users: set[str] = set()
                for addr in rcpts_raw:
                    s_addr = str(addr or "").strip().lower()
                    if "@" in s_addr:
                        local = s_addr.split("@", 1)[0]
                        if len(local) >= 3:
                            rcpt_users.add(local)
                            for part in local.replace("-", ".").split("."):
                                if len(part) >= 4:
                                    rcpt_users.add(part)
                mf = str(ev.extra.get("mailfrom") or "").strip().lower()
                sender_dom = mf.split("@", 1)[1] if "@" in mf else ""
                smtp_envelopes.append((ev.timestamp, zuid, rcpt_users, sender_dom))
                break

    for smtp_ts, fname, zuid, _ in smtp_attachments:
        stem = fname.rsplit(".", 1)[0]
        matched_procs: list[tuple[float, str]] = []
        for pkey in seed_proc_keys:
            node = graph.procs[pkey]
            if node.create_ts is None:
                continue
            delta = node.create_ts - smtp_ts
            if not (-5.0 <= delta <= 7200.0):
                continue
            cmd_low = (node.command_line or "").lower()
            img_low = (node.image or "").lower()
            pimg_low = (node.parent_image or "").lower()
            hit_name = fname in cmd_low or (len(stem) >= 6 and stem in cmd_low) or (len(stem) >= 6 and stem in img_low)
            hit_office = (
                delta <= 600.0
                and any(op in pimg_low for op in ("outlook.exe", "winword.exe", "excel.exe", "explorer.exe"))
                and (node.has_novel_image or any(h.score >= 0.80 for h in node.rule_hits))
            )
            if hit_name or hit_office:
                matched_procs.append((abs(delta), pkey))
        if matched_procs:
            matched_procs.sort(key=lambda x: x[0])
            target_pk = matched_procs[0][1]
            dsu.find(f"Z:{zuid}")
            dsu.find(f"P:{target_pk}")
            dsu.union(f"Z:{zuid}", f"P:{target_pk}")
            for zpid in graph._expand_zeek_uid(zuid):
                claimed_event_ids.add(zpid)

    if len(smtp_envelopes) <= 6:
        for smtp_ts, zuid, rcpt_users, sender_dom in smtp_envelopes:
            matched_env: list[tuple[int, float, str]] = []
            for pkey in seed_proc_keys:
                node = graph.procs[pkey]
                if node.create_ts is None or path_basename(node.image) in _CONTAINER_NAMES:
                    continue
                delta = node.create_ts - smtp_ts
                if not (-5.0 <= delta <= 3600.0):
                    continue
                is_strong = node.has_novel_image or any(h.score >= 0.85 for h in node.rule_hits)
                if not is_strong:
                    continue
                su = short_user(node.user)
                pimg_low = (node.parent_image or "").lower()
                cmd_low = (node.command_line or "").lower()
                hit_dom = bool(sender_dom and len(sender_dom) >= 6 and sender_dom in cmd_low)
                hit_user = bool(su and rcpt_users and su in rcpt_users)
                hit_office = any(op in pimg_low for op in ("outlook.exe", "winword.exe", "excel.exe", "powerpnt.exe", "explorer.exe"))
                if hit_dom or hit_user or (hit_office and delta <= 1800.0):
                    prio = 0 if hit_dom else (1 if hit_user else 2)
                    matched_env.append((prio, abs(delta), pkey))
            if matched_env:
                matched_env.sort(key=lambda x: (x[0], x[1]))
                target_pk = matched_env[0][2]
                dsu.find(f"Z:{zuid}")
                dsu.find(f"P:{target_pk}")
                dsu.union(f"Z:{zuid}", f"P:{target_pk}")
                for zpid in graph._expand_zeek_uid(zuid):
                    claimed_event_ids.add(zpid)


def apply_smb_ad_and_slow_session_bridges(
    graph: ScenarioEntityGraph,
    *,
    dsu: DisjointSet,
    seed_proc_keys: set[str],
    seed_procs_ts_by_host: dict[str, tuple[list[float], list[str]]],
    claimed_event_ids: set[str],
) -> list[dict[str, str]]:
    slow_links: list[dict[str, str]] = []

    seed_by_host_user: dict[tuple[str, str], list[tuple[float, str]]] = defaultdict(list)
    seed_by_user: dict[str, list[tuple[float, str, str, str]]] = defaultdict(list)
    for pkey in seed_proc_keys:
        node = graph.procs[pkey]
        if path_basename(node.image) in _CONTAINER_NAMES:
            continue
        is_strong_node = node.has_novel_image or any(h.score >= 0.80 for h in node.rule_hits)
        if not is_strong_node:
            continue
        su = short_user(node.user)
        if node.create_ts is None or not su or su in {"-", "system", "root", "local service", "network service", "anonymous logon"}:
            continue
        seed_by_host_user[(node.host, su)].append((node.create_ts, pkey))
        seed_by_user[su].append((node.create_ts, node.host, pkey, _account_domain(node.user)))

    bridged_zeek_uids: set[str] = set()
    for pid, ev in graph.events.items():
        is_zeek_smb_rpc = ev.source_type in {"zeek_smb_files", "zeek_smb_mapping", "zeek_dce_rpc"}
        if ev.event_type not in _AD_AND_SHARE_BRIDGE_TYPES and not is_zeek_smb_rpc:
            continue
        if pid not in graph.novelty_scores and pid not in graph.rule_hits_by_id:
            continue
        if is_zeek_smb_rpc and ev.uid and ev.uid in bridged_zeek_uids:
            claimed_event_ids.add(pid)
            continue
        snode = f"E:{pid}"
        if ev.src_ip and ip_class(ev.src_ip) == "int":
            src_h = graph.resolve_ip_host(ev.src_ip, ev.timestamp)
            if src_h and ev.timestamp is not None:
                s_idx = seed_procs_ts_by_host.get(src_h)
                if s_idx is not None:
                    sts, spkeys = s_idx
                    lo = bisect.bisect_left(sts, ev.timestamp - 300.0)
                    hi = bisect.bisect_right(sts, ev.timestamp + 120.0)
                    best_k: str | None = None
                    best_d = 301.0
                    for i in range(lo, hi):
                        pk = spkeys[i]
                        pnode = graph.procs[pk]
                        if path_basename(pnode.image) in _CONTAINER_NAMES:
                            continue
                        if not (pnode.has_novel_image or any(h.score >= 0.80 for h in pnode.rule_hits)):
                            continue
                        dist = abs(ev.timestamp - sts[i])
                        if dist < best_d:
                            best_d = dist
                            best_k = pk
                    if best_k is not None:
                        if is_zeek_smb_rpc:
                            zuids: set[str] = set()
                            if ev.uid:
                                zuids.add(ev.uid)
                            conn_uids = ev.extra.get("conn_uids")
                            if isinstance(conn_uids, list):
                                for cu in conn_uids:
                                    s_cu = str(cu).strip()
                                    if s_cu:
                                        zuids.add(s_cu)
                            if ev.object_id and ev.object_id in graph.zeek_fuid_to_uids:
                                zuids.update(graph.zeek_fuid_to_uids[ev.object_id])
                            if zuids:
                                expanded_all: set[str] = set()
                                target_node = graph.procs[best_k]
                                for zuid in sorted(zuids):
                                    target_node.zeek_uids.add(zuid)
                                    bridged_zeek_uids.add(zuid)
                                    znode = f"Z:{zuid}"
                                    dsu.find(znode)
                                    dsu.union(znode, f"P:{best_k}")
                                    for zpid in graph._expand_zeek_uid(zuid):
                                        claimed_event_ids.add(zpid)
                                        expanded_all.add(zpid)
                                if pid not in expanded_all:
                                    dsu.find(snode)
                                    dsu.union(snode, f"P:{best_k}")
                            else:
                                dsu.find(snode)
                                dsu.union(snode, f"P:{best_k}")
                        else:
                            dsu.find(snode)
                            dsu.union(snode, f"P:{best_k}")
                        claimed_event_ids.add(pid)
                        dst_h = ""
                        if ev.host and not graph.is_sensor_host(ev.host):
                            dst_h = graph.resolve_host_name(ev.host)
                        elif ev.dst_ip and ip_class(ev.dst_ip) == "int":
                            dst_h = graph.resolve_ip_host(ev.dst_ip, ev.timestamp)
                        if dst_h and not graph.is_sensor_host(dst_h) and dst_h != src_h:
                            slow_links.append(
                                {
                                    "src_host": src_h,
                                    "dst_host": dst_h,
                                    "type": "smb_ad_bridge",
                                    "indicator": f"{src_h}->{dst_h}:{ev.event_type}",
                                }
                            )
        if ev.event_type not in _AD_ACTOR_BRIDGE_TYPES or ev.timestamp is None:
            continue
        actor = str(ev.extra.get("subject_user") or ev.user or "")
        su = short_user(actor)
        actor_domain = _account_domain(actor)
        user_seeds = seed_by_user.get(su)
        if not user_seeds or (not ev.src_ip and su.endswith("$")):
            continue
        src_host = graph.resolve_ip_host(ev.src_ip, ev.timestamp) if ev.src_ip and ip_class(ev.src_ip) == "int" else ""
        event_host = graph.resolve_host_name(ev.host)
        candidates: list[tuple[bool, float, str, str]] = []
        for ts, host, pkey, domain in user_seeds:
            if not ev.src_ip and domain and actor_domain and domain != actor_domain:
                # One side may use the NetBIOS name and the other its DNS form.
                if domain != actor_domain.partition(".")[0] and actor_domain != domain.partition(".")[0]:
                    continue
            lag = ev.timestamp - ts
            if not -60.0 <= lag <= 10800.0:
                continue
            if ev.src_ip:
                direct = bool(src_host) and src_host == host and abs(lag) <= 300.0
            else:
                direct = lag <= 3600.0 or (bool(event_host) and event_host == graph.resolve_host_name(host))
            candidates.append((not direct, abs(lag), host, pkey))
        if not candidates:
            continue
        link_only, _, best_h, best_pk = min(candidates)
        if not link_only:
            dsu.union(snode, f"P:{best_pk}")
            claimed_event_ids.add(pid)
        if event_host and best_h and event_host != graph.resolve_host_name(best_h):
            slow_links.append(
                {
                    "src_host": best_h,
                    "dst_host": event_host,
                    "type": "slow_ad_session_bridge",
                    "indicator": f"{best_h}->{event_host}:{su}:{ev.event_type}",
                }
            )

    for (dst_h, src_ip), login_pids in graph.logins_by_host_src_ip.items():
        if graph.is_sensor_host(dst_h):
            continue
        for lpid in login_pids:
            lev = graph.events.get(lpid)
            if lev is None or lev.timestamp is None:
                continue
            src_h = graph.resolve_ip_host(src_ip, lev.timestamp)
            if not src_h or src_h == dst_h or graph.is_sensor_host(src_h):
                continue
            su = short_user(lev.user)
            if not su or su in {"system", "root", "local service", "network service"}:
                continue
            src_procs = [
                (ts, pk)
                for ts, pk in seed_by_host_user.get((src_h, su), ())
                if -60.0 <= (lev.timestamp - ts) <= 10800.0
            ]
            dst_procs = [
                (ts, pk)
                for ts, pk in seed_by_host_user.get((dst_h, su), ())
                if -30.0 <= (ts - lev.timestamp) <= 1800.0
            ]
            if not src_procs or not dst_procs:
                continue
            src_procs.sort(key=lambda x: abs(lev.timestamp - x[0]))
            dst_procs.sort(key=lambda x: abs(x[0] - lev.timestamp))
            src_ts, src_pk = src_procs[0]
            dst_ts, dst_pk = dst_procs[0]
            if abs(lev.timestamp - src_ts) <= 1800.0 and abs(dst_ts - lev.timestamp) <= 1800.0:
                dsu.union(f"P:{src_pk}", f"P:{dst_pk}")
                if lpid not in graph.procs[dst_pk].aux_ids:
                    graph.procs[dst_pk].aux_ids.append(lpid)
            slow_links.append(
                {
                    "src_host": src_h,
                    "dst_host": dst_h,
                    "type": "slow_session_lateral",
                    "indicator": f"{src_h}->{dst_h}:{su}",
                }
            )

    return slow_links
