from __future__ import annotations

from typing import TYPE_CHECKING

from submission_agent.env.models import cluster_core_ids
from submission_agent.schema import (
    SKELETON_EVENT_TYPES,
    TERM_EVENT_TYPES,
    ip_class,
    norm_path,
    path_basename,
    safe_int,
)

if TYPE_CHECKING:
    from submission_agent.env.graph_builder import EntityCluster, ProcessNode, ScenarioEntityGraph

_CORE_DIRECT_TYPES = frozenset(
    {
        "eCAR:THREAD:REMOTE_CREATE",
        "Sysmon:8",
        "Sysmon:19",
        "Sysmon:20",
        "Sysmon:21",
        "WinSec:4624",
        "WinSec:4648",
        "WinSec:4662",
        "WinSec:4697",
        "WinSec:4698",
        "WinSec:4719",
        "WinSec:4720",
        "WinSec:4728",
        "WinSec:4732",
        "WinSec:4756",
        "WinSec:4768",
        "WinSec:4769",
        "WinSec:5140",
        "WinSec:5145",
        "WinSec:1102",
        "WinSys:7045",
        "WinPS:4104",
        "WinWMI:5861",
        "WinApp:1040",
        "WinApp:1042",
        "WinBits:59",
        "bash_history",
    }
)
_SENSITIVE_REG_MARKERS = (
    "\\currentversion\\run",
    "\\image file execution options\\",
    "\\ms-settings\\shell\\open\\command",
    "\\mscfile\\shell\\open\\command",
    "\\services\\eventlog\\start",
    "\\winlogon\\",
    "\\control\\lsa\\",
    "\\securityproviders\\wdigest",
    "\\windows defender\\exclusions",
    "\\policies\\microsoft\\windows defender",
    "\\appinit_dlls",
    "\\userinitmprlogonscript",
    "\\control\\minint",
    "\\control\\safeboot",
)
_MUNDANE_ZEEK_FILE_MIMES = frozenset(
    {
        "text/html",
        "text/plain",
        "text/css",
        "text/javascript",
        "application/xml",
        "text/xml",
        "application/json",
        "image/png",
        "image/jpeg",
        "image/gif",
        "image/webp",
        "image/x-icon",
    }
)
_HELPER_NOISE_IMAGES = frozenset({"conhost.exe"})
_SYS_LIB_PREFIXES = (
    "c:/windows/system32/",
    "c:/windows/syswow64/",
    "c:/windows/winsxs/",
    "c:/windows/assembly/",
    "c:/windows/microsoft.net/",
    "c:/windows/softwaredistribution/",
    "c:/program files/",
    "c:/program files (x86)/",
    "c:/programdata/microsoft/windows defender/",
    "/usr/lib/",
    "/lib/",
)
_NOISY_FILE_READ_EXTS = (
    ".ttf",
    ".otf",
    ".woff",
    ".woff2",
    ".jar",
    ".class",
    ".pyc",
    ".mui",
    ".nls",
    ".cat",
    ".etl",
    ".evtx",
    ".ldb",
    ".sst",
    ".log",
    ".tmp",
    ".cache",
    ".dat",
    ".ico",
    ".png",
    ".jpg",
    ".svg",
    ".css",
    ".vmoptions",
    ".len",
)
_NOISY_CACHE_MARKERS = (
    "/caches/",
    "/cache/",
    "/fonts/",
    "/windows/fonts/",
    "/code cache/",
    "/gpucache/",
    "/winsxs/",
    "/prefetch/",
    "/cbstemp/",
    "/softwaredistribution/",
    "/cryptneturlcache/",
    "/webcache/",
    "/__psscriptpolicytest_",
    "/windows/servicestate/",
    "/usoprivate/",
    "/powershell/startupprofiledata-",
    "/powershell/moduleanalysiscache",
    "/recent/customdestinations/",
    "/clr_v4.0/usagelogs/",
    "/wmi/rtbackup/",
    "-sigs/",
    "mousocoreworker",
)
_BENIGN_REMOTE_THREAD_CALLERS = frozenset(
    {
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "svchost.exe",
        "dllhost.exe",
        "searchindexer.exe",
        "taskhostw.exe",
        "wmiprvse.exe",
        "dwm.exe",
        "microsoftedgeupdate.exe",
        "googleupdate.exe",
    }
)
_NOISY_FILE_WRITE_EXTS = (".pdb", ".etl", ".cmdline", ".err")
_COMPILER_IMAGE_BASES = frozenset({"csc.exe", "cvtres.exe", "vbc.exe", "msbuild.exe"})
_COMPILER_TEMP_EXTS = (".tmp", ".out", ".cs", ".pdb", ".etl", ".cmdline", ".err")
_NOISY_CORE_DLL_BASES = frozenset(
    {
        "ntdll.dll",
        "kernel32.dll",
        "kernelbase.dll",
        "sechost.dll",
        "apphelp.dll",
        "diasymreader.dll",
        "mpoav.dll",
    }
)
_INFRA_INT_PORTS = frozenset({"53", "88", "123", "135", "137", "138", "389", "636", "3268", "3269"})
_CORE_LATERAL_PORTS = frozenset({"22", "135", "139", "445", "3389", "5985", "5986"})
_SENSITIVE_5145_MARKERS = ("admin$", "c$", "ipc$", "sysvol", ".exe", ".dll", ".ps1", ".bat", "psexec", "ntds", "lsass")
_NON_TERM_SKELETON_TYPES = SKELETON_EVENT_TYPES - TERM_EVENT_TYPES
_USER_DROP_SUBDIRS = frozenset({"temp", "tmp", "downloads", "public", "desktop"})
_EXECUTABLE_DROP_EXTS = (
    ".exe",
    ".dll",
    ".ps1",
    ".bat",
    ".cmd",
    ".vbs",
    ".js",
    ".jse",
    ".hta",
    ".msi",
    ".scr",
    ".sh",
    ".py",
)


def _is_same_vendor_bundle_path(image_path: str, target_path: str) -> bool:
    img = norm_path(image_path)
    tgt = norm_path(target_path)
    if not img or not tgt:
        return False
    vendor = ""
    for prefix in ("/program files/", "/program files (x86)/", "/appdata/local/", "/appdata/roaming/"):
        idx = img.find(prefix)
        if idx >= 0:
            rest = img[idx + len(prefix) :]
            seg = rest.split("/", 1)[0]
            if len(seg) >= 3 and seg not in _USER_DROP_SUBDIRS:
                vendor = seg
                break
    if not vendor:
        return False
    for prefix in ("/appdata/local/", "/appdata/roaming/", "/programdata/", "/program files/", "/program files (x86)/"):
        idx = tgt.find(prefix)
        if idx >= 0:
            rest = tgt[idx + len(prefix) :]
            seg = rest.split("/", 1)[0]
            if seg == vendor and not any(f"/{d}/" in tgt for d in _USER_DROP_SUBDIRS):
                return True
    return False


def is_security_sensitive_registry(target_path: str) -> bool:
    win = (target_path or "").replace("/", "\\").lower()
    if not win:
        return False
    if any(m in win for m in _SENSITIVE_REG_MARKERS):
        return True
    return "\\services\\" in win and win.endswith("\\imagepath")


def is_noisy_core_module_load(image_path: str, target_path: str) -> bool:
    tgt_norm = norm_path(target_path)
    if not tgt_norm:
        return False
    img_norm = norm_path(image_path)
    if img_norm and tgt_norm == img_norm:
        return True
    if tgt_norm.endswith(".ni.dll"):
        return True
    return tgt_norm.startswith(_SYS_LIB_PREFIXES) and path_basename(tgt_norm) in _NOISY_CORE_DLL_BASES


def _is_mundane_zeek_file(ev: object) -> bool:
    if getattr(ev, "event_type", "") != "zeek:files":
        return False
    mime = str(getattr(ev, "action", "") or "").strip().lower()
    return mime in _MUNDANE_ZEEK_FILE_MIMES


def classify_process_events(
    graph: ScenarioEntityGraph,
    node: ProcessNode,
    *,
    is_container: bool,
) -> tuple[list[str], list[str]]:
    core: list[str] = []
    ambient: list[str] = []
    seen: set[str] = set()

    def _add_core(pid: str) -> None:
        if pid and pid not in seen and pid in graph.events:
            seen.add(pid)
            core.append(pid)

    def _add_ambient(pid: str) -> None:
        if pid and pid not in seen and pid in graph.events:
            seen.add(pid)
            ambient.append(pid)

    img_norm = norm_path(node.image)
    img_base = img_norm.rsplit("/", 1)[-1] if img_norm else ""
    is_helper_noise = img_base in _HELPER_NOISE_IMAGES and not node.rule_hits

    for cid in node.create_ids:
        if is_helper_noise:
            _add_ambient(cid)
        else:
            _add_core(cid)
    for tid in node.term_ids:
        if is_helper_noise:
            _add_ambient(tid)
        else:
            _add_core(tid)

    seed_timestamps = [
        graph.events[sid].timestamp
        for sid in node.seed_ids
        if sid in graph.events and graph.events[sid].timestamp is not None
    ]
    if not seed_timestamps and node.create_ts is not None:
        seed_timestamps = [node.create_ts]

    ordinary_actions: list[tuple[float, str]] = []
    for aid in node.action_ids:
        aev = graph.events.get(aid)
        if aev is None:
            continue
        if aid in graph.rule_hits_by_id:
            _add_core(aid)
            continue
        if is_helper_noise:
            _add_ambient(aid)
            continue
        if aev.event_type in {"Sysmon:9", "Sysmon:10", "Sysmon:17", "Sysmon:18", "Sysmon:23", "eCAR:PROCESS:OPEN"}:
            _add_ambient(aid)
            continue
        if aev.event_type in {"Sysmon:12", "Sysmon:13", "Sysmon:14"} or aev.event_type.startswith("eCAR:REGISTRY:"):
            if is_security_sensitive_registry(aev.target_path):
                _add_core(aid)
            else:
                _add_ambient(aid)
            continue
        if aev.event_type == "Sysmon:22":
            dom_low = (aev.domain or "").strip().lower().rstrip(".")
            is_local_dom = (
                not dom_low
                or dom_low == "localhost"
                or "." not in dom_low
                or dom_low.endswith((".local", ".internal", ".lan", ".home", ".arpa"))
            )
            if graph.is_rare_ext_domain(aev.domain) or (
                not is_container
                and not is_local_dom
                and (node.is_create_seed or node.has_novel_image or bool(node.rule_hits))
                and aid in graph.novelty_scores
            ):
                _add_core(aid)
            else:
                _add_ambient(aid)
            continue
        if aev.event_type in {"Sysmon:8", "eCAR:THREAD:REMOTE_CREATE"} and (
            path_basename(aev.image_path) in _BENIGN_REMOTE_THREAD_CALLERS
            or img_base in _BENIGN_REMOTE_THREAD_CALLERS
        ):
            _add_ambient(aid)
            continue
        if aev.event_type in _CORE_DIRECT_TYPES:
            _add_core(aid)
            continue
        if is_container:
            _add_ambient(aid)
            continue
        if aev.event_type in {"eCAR:FILE:READ", "eCAR:FILE:OPEN", "eCAR:FILE:CREATE", "eCAR:FILE:WRITE", "eCAR:FILE:MODIFY", "eCAR:FILE:DELETE", "eCAR:FILE:RENAME", "Sysmon:11"}:
            npath = norm_path(aev.target_path)
            is_self_or_sys_read = bool(
                aev.event_type in {"eCAR:FILE:READ", "eCAR:FILE:OPEN"}
                and npath
                and (
                    npath == img_norm
                    or (
                        npath.startswith(("c:/windows/system32/", "c:/windows/syswow64/", "/usr/bin/", "/bin/"))
                        and npath.endswith((".exe", ".dll", ".sys", ".so"))
                    )
                )
            )
            is_same_vendor_non_exec = (
                bool(npath)
                and _is_same_vendor_bundle_path(node.image, npath)
                and not npath.endswith(_EXECUTABLE_DROP_EXTS)
            )
            is_noisy_write_ext = bool(
                npath
                and not node.has_novel_image
                and not node.rule_hits
                and aev.event_type in {"Sysmon:11", "eCAR:FILE:CREATE", "eCAR:FILE:WRITE", "eCAR:FILE:MODIFY"}
                and npath.endswith(_NOISY_FILE_WRITE_EXTS)
            )
            is_compiler_temp = bool(
                npath
                and img_base in _COMPILER_IMAGE_BASES
                and not node.rule_hits
                and ("/temp/" in npath or "/tmp/" in npath)
                and npath.endswith(_COMPILER_TEMP_EXTS)
            )
            is_noisy_cache = bool(
                npath
                and (
                    is_self_or_sys_read
                    or is_noisy_write_ext
                    or is_compiler_temp
                    or any(m in npath for m in _NOISY_CACHE_MARKERS)
                    or is_same_vendor_non_exec
                    or (
                        aev.event_type in {"eCAR:FILE:READ", "eCAR:FILE:OPEN"}
                        and npath.endswith(_NOISY_FILE_READ_EXTS)
                    )
                )
            )
            if is_noisy_cache:
                _add_ambient(aid)
                continue
        if aid in graph.novelty_scores:
            if aev.event_type in {"eCAR:FILE:READ", "eCAR:FILE:OPEN"} and len(node.action_ids) > 8:
                _add_ambient(aid)
            else:
                _add_core(aid)
            continue
        if aev.event_type in {"eCAR:FILE:READ", "eCAR:FILE:OPEN"} and len(node.action_ids) > 8:
            _add_ambient(aid)
            continue
        dist = (
            min(abs(aev.timestamp - sts) for sts in seed_timestamps)
            if (aev.timestamp is not None and seed_timestamps)
            else 1e9
        )
        ordinary_actions.append((dist, aid))

    ordinary_actions.sort(key=lambda item: (item[0], item[1]))
    max_ord = 8 if len(node.action_ids) > 16 else 12
    for idx, (_, aid) in enumerate(ordinary_actions):
        if idx < max_ord:
            _add_core(aid)
        else:
            _add_ambient(aid)

    for xid in node.aux_ids:
        xev = graph.events.get(xid)
        if xev is None:
            continue
        if xid not in graph.rule_hits_by_id:
            if xev.event_type in {"Sysmon:9", "Sysmon:10", "Sysmon:17", "Sysmon:18", "Sysmon:23", "eCAR:PROCESS:OPEN"}:
                _add_ambient(xid)
                continue
            if (
                xev.event_type in {"Sysmon:12", "Sysmon:13", "Sysmon:14"}
                or xev.event_type.startswith("eCAR:REGISTRY:")
            ) and not is_security_sensitive_registry(xev.target_path):
                _add_ambient(xid)
                continue
        _add_core(xid)

    sysmon7_sys_count = sum(
        1
        for mev in node.module_events
        if mev.source_type == "sysmon"
        and (mtgt := norm_path(mev.target_path))
        and mtgt.startswith(_SYS_LIB_PREFIXES)
    )
    total_sys_mods = sum(
        1
        for mev in node.module_events
        if (mtgt := norm_path(mev.target_path)) and mtgt.startswith(_SYS_LIB_PREFIXES)
    )
    selective_sysmon7 = 0 < sysmon7_sys_count <= 8 and total_sys_mods <= 12
    is_novel_attack_proc = not is_container and node.has_novel_image
    startup_sys_mods: list[tuple[int, int, float, str]] = []
    for mev in node.module_events:
        if mev.physical_id in graph.rule_hits_by_id:
            _add_core(mev.physical_id)
            continue
        tgt_norm = norm_path(mev.target_path)
        near_create = (
            node.create_ts is not None
            and mev.timestamp is not None
            and -1.0 <= (mev.timestamp - node.create_ts) <= 5.0
        )
        is_noisy_core = mev.source_type == "sysmon" and is_noisy_core_module_load(node.image, mev.target_path)
        if is_noisy_core:
            is_self_or_ni = bool(tgt_norm and ((img_norm and tgt_norm == img_norm) or tgt_norm.endswith(".ni.dll")))
            if is_self_or_ni or not (is_novel_attack_proc and near_create and total_sys_mods < 10):
                _add_ambient(mev.physical_id)
                continue
        is_sys_lib = bool(
            tgt_norm
            and (tgt_norm.startswith(_SYS_LIB_PREFIXES) or _is_same_vendor_bundle_path(node.image, tgt_norm))
        )
        if not is_sys_lib:
            _add_core(mev.physical_id)
            continue
        if not is_noisy_core and selective_sysmon7 and (mev.source_type == "sysmon" or tgt_norm in node.sysmon7_targets):
            _add_core(mev.physical_id)
            continue
        if total_sys_mods >= 10:
            _add_ambient(mev.physical_id)
            continue
        if near_create:
            in_sysmon = 0 if (tgt_norm in node.sysmon7_targets or mev.source_type == "sysmon") else 1
            delta = abs((mev.timestamp or 0.0) - (node.create_ts or 0.0))
            startup_sys_mods.append((1 if is_noisy_core else 0, in_sysmon, delta, mev.physical_id))
        else:
            _add_ambient(mev.physical_id)

    startup_sys_mods.sort(key=lambda item: (item[0], item[1], item[2], item[3]))
    for idx, (_, _, _, mpid) in enumerate(startup_sys_mods):
        if idx < 4:
            _add_core(mpid)
        else:
            _add_ambient(mpid)

    normal_flow_count = sum(
        1
        for fev in node.flow_events
        if fev.physical_id not in graph.rule_hits_by_id
        and not graph.is_rare_ext_ip(fev.dst_ip)
        and not graph.is_rare_ext_domain(fev.domain)
        and fev.dst_port not in _CORE_LATERAL_PORTS
    )
    busy_flows = normal_flow_count > 6
    include_all_flows = (
        not is_container
        and not busy_flows
        and (node.is_create_seed or node.has_novel_image or any(h.score >= 0.85 for h in node.rule_hits))
    )
    for fev in node.flow_events:
        has_flow_rule = fev.physical_id in graph.rule_hits_by_id
        dst_cls = ip_class(fev.dst_ip)
        dst_port_num = safe_int(fev.dst_port)
        dst_low = (fev.dst_ip or "").strip().lower()
        is_loopback_or_linklocal = dst_cls == "local" or dst_low.startswith("fe80:")
        is_routine_local_or_infra = (
            not has_flow_rule
            and (
                (is_loopback_or_linklocal and not node.has_novel_image)
                or (
                    not include_all_flows
                    and (is_container or busy_flows)
                    and (
                        dst_cls == "local"
                        or (dst_cls == "int" and (fev.dst_port in _INFRA_INT_PORTS or dst_port_num >= 49152))
                    )
                )
            )
        )
        if is_routine_local_or_infra:
            _add_ambient(fev.physical_id)
            continue
        is_rare_or_lat = (
            has_flow_rule
            or graph.is_rare_ext_ip(fev.dst_ip)
            or bool(graph.is_rare_ext_domain(fev.domain))
            or (dst_cls == "int" and fev.dst_port in _CORE_LATERAL_PORTS)
        )
        is_core_flow = (
            is_rare_or_lat
            or include_all_flows
            or (not busy_flows and fev.physical_id in graph.novelty_scores)
            or (not is_container and not busy_flows and dst_cls == "ext")
        )
        if is_core_flow:
            _add_core(fev.physical_id)
            for zuid in graph._match_zeek_for_flow(fev):
                for zpid in graph._expand_zeek_uid(zuid):
                    zev = graph.events.get(zpid)
                    if zpid not in graph.rule_hits_by_id and zev is not None and _is_mundane_zeek_file(zev):
                        _add_ambient(zpid)
                    else:
                        _add_core(zpid)
        else:
            _add_ambient(fev.physical_id)

    expanded_uids = 0
    for zuid in sorted(node.zeek_uids):
        zpids = graph._expand_zeek_uid(zuid)
        has_sig = any(
            zpid in graph.rule_hits_by_id
            or (
                (zev := graph.events.get(zpid)) is not None
                and (
                    graph.is_rare_ext_ip(zev.dst_ip)
                    or graph.is_rare_ext_ip(zev.src_ip)
                    or bool(graph.is_rare_ext_domain(zev.domain))
                    or (ip_class(zev.dst_ip) == "int" and zev.dst_port in _CORE_LATERAL_PORTS)
                )
            )
            for zpid in zpids
        )
        if is_container and not has_sig and not any(zpid in graph.novelty_scores for zpid in zpids):
            continue
        if busy_flows and not has_sig:
            for zpid in zpids:
                _add_ambient(zpid)
            continue
        for zpid in zpids:
            zev = graph.events.get(zpid)
            if not has_sig and zpid not in graph.rule_hits_by_id and zev is not None and _is_mundane_zeek_file(zev):
                _add_ambient(zpid)
            else:
                _add_core(zpid)
        expanded_uids += 1
        if expanded_uids >= 40:
            break

    return core, ambient


def cap_physical_ids(
    *,
    graph: ScenarioEntityGraph,
    clusters: list[EntityCluster],
    excluded_pids: set[str],
    extra_ids: list[str],
    must_keep_ids: list[str],
    max_physical_ids: int,
    apply_cohesion: bool = True,
    extra_causal_host_pairs: set[tuple[str, str]] | None = None,
    use_core_witness_only: bool = True,
) -> list[str]:
    ordered_all: list[str] = []
    seen_all: set[str] = set()
    per_cluster_ids: list[list[str]] = []
    explicit_include = set(extra_ids) | set(must_keep_ids)

    for c in clusters:
        source_ids = cluster_core_ids(c) if use_core_witness_only else c.event_ids
        c_ids = [pid for pid in source_ids if pid not in excluded_pids]
        if use_core_witness_only and c.ambient_ids and explicit_include:
            for pid in c.ambient_ids:
                if pid in explicit_include and pid not in excluded_pids and pid not in c_ids:
                    c_ids.append(pid)
        per_cluster_ids.append(c_ids)
        for pid in c_ids:
            if pid not in seen_all:
                seen_all.add(pid)
                ordered_all.append(pid)

    for pid in extra_ids:
        if pid not in excluded_pids and pid not in seen_all:
            seen_all.add(pid)
            ordered_all.append(pid)

    if apply_cohesion:
        kept_ids, pruned_hosts = graph.host_cohesion_filter(
            ordered_all,
            extra_causal_host_pairs=extra_causal_host_pairs,
        )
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

    if len(selected) < max_physical_ids:
        for pid in extra_ids:
            if not _take(pid):
                break

    if len(selected) < max_physical_ids:
        rule_ranked: list[tuple[float, str]] = []
        for pid in ordered_all:
            hits = graph.rule_hits_by_id.get(pid)
            if hits:
                rule_ranked.append((-max(h.score for h in hits), pid))
        rule_ranked.sort(key=lambda item: (item[0], item[1]))
        for _, pid in rule_ranked:
            if not _take(pid):
                break

    if len(selected) < max_physical_ids:
        for pid in ordered_all:
            ev = graph.events.get(pid)
            if ev is not None and ev.event_type == "WinSec:5145":
                text_low = f"{ev.target_path} {ev.summary}".lower()
                if any(tok in text_low for tok in _SENSITIVE_5145_MARKERS) and not _take(pid):
                    break

    if len(selected) < max_physical_ids:
        for c, c_ids in zip(clusters, per_cluster_ids, strict=False):
            core_set = set(c.login_ids) | set(c.ancestor_ids)
            for pid in c_ids:
                ev = graph.events.get(pid)
                if (
                    pid in core_set
                    or pid in graph.novel_image_ids
                    or (ev is not None and (ev.event_type in _NON_TERM_SKELETON_TYPES or ev.event_type in _CORE_DIRECT_TYPES))
                ) and not _take(pid):
                    break
            if len(selected) >= max_physical_ids:
                break

    if len(selected) < max_physical_ids:
        for c_ids in per_cluster_ids:
            for pid in c_ids:
                ev = graph.events.get(pid)
                if ev is not None and ev.event_type in TERM_EVENT_TYPES and not _take(pid):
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

    return [pid for pid in ordered_all if pid in chosen_set]
