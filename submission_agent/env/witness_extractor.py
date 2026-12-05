from __future__ import annotations

from collections import defaultdict
from typing import TYPE_CHECKING

from submission_agent.env.models import (
    CONTAINER_BASENAMES,
    ActionAtom,
    cluster_core_ids,
)
from submission_agent.schema import (
    SKELETON_EVENT_TYPES,
    TERM_EVENT_TYPES,
    ip_class,
    norm_path,
    normalize_logon_id,
    path_basename,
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
        "WinDef:5001",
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
    "/usr/lib64/",
    "/usr/local/lib/",
    "/lib/",
    "/lib64/",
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
    "/temporary asp.net files/",
    "-sigs/",
    "mousocoreworker",
)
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
    ".aspx",
    ".ashx",
    ".jsp",
    ".jspx",
    ".php",
    ".war",
)
_HIGH_SIGNAL_DROP_EXTS = _EXECUTABLE_DROP_EXTS + (
    ".zip",
    ".7z",
    ".rar",
    ".tar",
    ".gz",
    ".tgz",
    ".dmp",
    ".dit",
    ".pfx",
    ".pem",
    ".key",
    ".elf",
    ".so",
    ".hiv",
    ".save",
    ".kirbi",
    ".ccache",
    ".sql",
    ".db",
    ".lnk",
)
_WEBROOT_PATH_MARKERS = (
    "/wwwroot/",
    "/var/www/",
    "/htdocs/",
    "/inetpub/",
)
_HIGH_SIGNAL_DROP_PATH_MARKERS = (
    "/startup/",
    "/etc/systemd/",
    "/etc/cron",
    "/.ssh/",
    "/tmp/",
    "/dev/shm/",
    "/etc/sudoers",
    "/etc/ld.so.preload",
) + _WEBROOT_PATH_MARKERS
_CONTAINER_DROP_IMAGES = frozenset(
    {
        "w3wp.exe",
        "wsmprovhost.exe",
        "httpd",
        "httpd.exe",
        "nginx",
        "nginx.exe",
        "apache2",
        "tomcat",
        "tomcat9",
        "java",
        "php-fpm",
        "php-fpm7.4",
        "php-fpm8.1",
        "sshd",
        "explorer.exe",
    }
)
_CRED_DUMP_SYS_DLLS = frozenset(
    {
        "comsvcs.dll",
        "dbghelp.dll",
        "dbgcore.dll",
        "vaultcli.dll",
        "samlib.dll",
    }
)
_DOTNET_CLR_DLLS = frozenset(
    {
        "mscoreei.dll",
        "clr.dll",
        "clrjit.dll",
    }
)
_NATIVE_DOTNET_HOST_BASES = frozenset(
    {
        "powershell.exe",
        "pwsh.exe",
        "csc.exe",
        "msbuild.exe",
        "wsmprovhost.exe",
        "aspnet_compiler.exe",
        "installutil.exe",
        "regasm.exe",
        "regsvcs.exe",
        "vbc.exe",
        "cvtres.exe",
        "sgen.exe",
    }
)
_ROUTINE_PIPE_PREFIXES = (
    "\\lsarpc",
    "\\samr",
    "\\wkssvc",
    "\\srvsvc",
    "\\winreg",
    "\\epmapper",
    "\\ntsvcs",
    "\\mojo.",
    "\\crashpad_",
    "\\pshost.",
    "\\winsock2\\",
    "\\chrome.",
    "\\edge.",
    "\\local\\",
    "\\netlogon",
    "\\browser",
    "\\spoolss",
)
_FILE_DROP_ONLY_TYPES = frozenset({"Sysmon:11", "eCAR:FILE:CREATE", "eCAR:FILE:WRITE"})
_AUTH_ATOM_TYPES = frozenset({"eCAR:USER_SESSION:LOGIN", "WinSec:4624", "WinSec:4625", "WinSec:4648"})


def _fold_path(path: str) -> str:
    s = norm_path(path)
    if not s:
        return ""
    if s.startswith("//") and not s.startswith(("//usr/", "//lib/")):
        rest = s[2:]
        while "//" in rest:
            rest = rest.replace("//", "/")
        return "//" + rest
    while "//" in s:
        s = s.replace("//", "/")
    return s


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

    img_norm = _fold_path(node.image)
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

    anchor_timestamps = [
        graph.events[sid].timestamp
        for sid in node.seed_ids
        if (sid in graph.rule_hits_by_id or graph.novelty_scores.get(sid, 0.0) >= 0.75)
        and sid in graph.events
        and graph.events[sid].timestamp is not None
    ]
    if node.create_ts is not None:
        anchor_timestamps.append(node.create_ts)

    is_strong_non_container = not is_container and (
        node.has_novel_image or any(h.score >= 0.80 for h in node.rule_hits)
    )

    def _is_high_signal_pipe(ev: object, pid: str) -> bool:
        extra = getattr(ev, "extra", None) or {}
        pipe_low = str(extra.get("PipeName") or getattr(ev, "target_path", "") or "").strip().lower().replace("/", "\\")
        return (
            is_strong_non_container
            and bool(pipe_low)
            and not any(pipe_low.startswith(pfx) for pfx in _ROUTINE_PIPE_PREFIXES)
            and pid in graph.novelty_scores
        )

    container_drops: list[tuple[float, float, str]] = []
    novel_ordinary_drops: list[tuple[float, float, str]] = []
    ordinary_actions: list[tuple[float, str, bool]] = []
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
        if aev.event_type in {"Sysmon:17", "Sysmon:18"}:
            if _is_high_signal_pipe(aev, aid):
                _add_core(aid)
            else:
                _add_ambient(aid)
            continue
        if aev.event_type in {"Sysmon:9", "Sysmon:10", "Sysmon:23", "eCAR:PROCESS:OPEN"}:
            _add_ambient(aid)
            continue
        if aev.event_type in {"Sysmon:12", "Sysmon:13", "Sysmon:14"} or aev.event_type.startswith("eCAR:REGISTRY:"):
            if is_security_sensitive_registry(aev.target_path):
                _add_core(aid)
            else:
                _add_ambient(aid)
            continue
        if aev.event_type == "Sysmon:22":
            if (not is_container and aev.domain and graph.is_rare_ext_domain(aev.domain)) or (
                not is_container and is_strong_non_container and aid in graph.novelty_scores
            ):
                _add_core(aid)
            else:
                _add_ambient(aid)
            continue
        if aev.event_type in _CORE_DIRECT_TYPES:
            _add_core(aid)
            continue
        npath = ""
        is_file_drop_type = aev.event_type in {"Sysmon:11", "eCAR:FILE:CREATE", "eCAR:FILE:WRITE", "eCAR:FILE:MODIFY"}
        if aev.event_type in {"eCAR:FILE:READ", "eCAR:FILE:OPEN", "eCAR:FILE:CREATE", "eCAR:FILE:WRITE", "eCAR:FILE:MODIFY", "eCAR:FILE:DELETE", "eCAR:FILE:RENAME", "Sysmon:11"}:
            npath = _fold_path(aev.target_path)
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
            is_noisy_cache = bool(
                npath
                and (
                    is_self_or_sys_read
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
        if is_container:
            is_js_non_webroot = bool(
                npath
                and npath.endswith((".js", ".jse"))
                and not any(wm in npath for wm in _WEBROOT_PATH_MARKERS)
            )
            if (
                aev.event_type in _FILE_DROP_ONLY_TYPES
                and aid in graph.novelty_scores
                and img_base in _CONTAINER_DROP_IMAGES
                and npath
                and npath.endswith(_EXECUTABLE_DROP_EXTS)
                and not is_js_non_webroot
            ):
                container_drops.append(
                    (
                        -graph.novelty_scores.get(aid, 0.0),
                        aev.timestamp if aev.timestamp is not None else 0.0,
                        aid,
                    )
                )
            else:
                _add_ambient(aid)
            continue
        if (
            not is_container
            and is_file_drop_type
            and npath
            and (node.is_create_seed or is_strong_non_container)
            and (
                npath.endswith(_EXECUTABLE_DROP_EXTS)
                or any(m in npath for m in _HIGH_SIGNAL_DROP_PATH_MARKERS)
            )
        ):
            _add_core(aid)
            continue
        if aid in graph.novelty_scores:
            if aev.event_type in {"eCAR:FILE:READ", "eCAR:FILE:OPEN"}:
                if graph.novelty_scores.get(aid, 0.0) >= 0.85 and is_strong_non_container:
                    _add_core(aid)
                else:
                    _add_ambient(aid)
                continue
            if is_file_drop_type:
                is_high_drop = bool(
                    npath
                    and (
                        npath.endswith(_HIGH_SIGNAL_DROP_EXTS)
                        or any(m in npath for m in _HIGH_SIGNAL_DROP_PATH_MARKERS)
                    )
                )
                if is_high_drop:
                    _add_core(aid)
                    continue
                dist = (
                    min(abs(aev.timestamp - ats) for ats in anchor_timestamps)
                    if (aev.timestamp is not None and anchor_timestamps)
                    else 1e9
                )
                novel_ordinary_drops.append((-graph.novelty_scores.get(aid, 0.0), dist, aid))
                continue
            if graph.novelty_scores.get(aid, 0.0) >= 0.72:
                _add_core(aid)
            else:
                _add_ambient(aid)
            continue
        dist = (
            min(abs(aev.timestamp - ats) for ats in anchor_timestamps)
            if (aev.timestamp is not None and anchor_timestamps)
            else 1e9
        )
        can_tight_promote = is_strong_non_container and aev.event_type in _FILE_DROP_ONLY_TYPES and dist <= 60.0
        ordinary_actions.append((dist, aid, can_tight_promote))

    if container_drops:
        container_drops.sort(key=lambda item: (item[0], item[1], item[2]))
        for idx, (_, _, aid) in enumerate(container_drops):
            if idx < 8:
                _add_core(aid)
            else:
                _add_ambient(aid)

    novel_ordinary_drops.sort(key=lambda item: (item[0], item[1], item[2]))
    for idx, (_, _, aid) in enumerate(novel_ordinary_drops):
        if idx < 12:
            _add_core(aid)
        else:
            _add_ambient(aid)

    ordinary_actions.sort(key=lambda item: (item[0], item[1]))
    promoted_ord = 0
    for _, aid, can_promote in ordinary_actions:
        if can_promote and promoted_ord < 4:
            _add_core(aid)
            promoted_ord += 1
        else:
            _add_ambient(aid)

    for xid in node.aux_ids:
        xev = graph.events.get(xid)
        if xev is None:
            continue
        if xid not in graph.rule_hits_by_id:
            if xev.event_type in {"Sysmon:17", "Sysmon:18"}:
                if _is_high_signal_pipe(xev, xid):
                    _add_core(xid)
                else:
                    _add_ambient(xid)
                continue
            if xev.event_type in {"Sysmon:9", "Sysmon:10", "Sysmon:23", "eCAR:PROCESS:OPEN"}:
                _add_ambient(xid)
                continue
            if (
                xev.event_type in {"Sysmon:12", "Sysmon:13", "Sysmon:14"}
                or xev.event_type.startswith("eCAR:REGISTRY:")
            ) and not is_security_sensitive_registry(xev.target_path):
                _add_ambient(xid)
                continue
        _add_core(xid)

    folded_sysmon7_targets = {_fold_path(t) for t in node.sysmon7_targets}
    sysmon7_sys_count = sum(
        1
        for mev in node.module_events
        if mev.source_type == "sysmon"
        and (mtgt := _fold_path(mev.target_path))
        and mtgt.startswith(_SYS_LIB_PREFIXES)
    )
    total_sys_mods = sum(
        1
        for mev in node.module_events
        if (mtgt := _fold_path(mev.target_path)) and mtgt.startswith(_SYS_LIB_PREFIXES)
    )
    is_non_std_image = bool(img_norm) and not img_norm.startswith(
        (
            "c:/windows/",
            "c:/program files/",
            "c:/program files (x86)/",
            "c:/programdata/microsoft/",
        )
    )
    has_cred_or_inj_rule = any(
        h.rule_id.startswith(("CRED_", "EVASION_REMOTE_THREAD", "EVASION_PROCESS_"))
        for h in node.rule_hits
    )
    selective_sysmon7 = 0 < sysmon7_sys_count <= 8 and total_sys_mods <= 12
    startup_sys_mods: list[tuple[int, float, str]] = []
    for mev in node.module_events:
        if mev.physical_id in graph.rule_hits_by_id:
            _add_core(mev.physical_id)
            continue
        tgt_norm = _fold_path(mev.target_path)
        if tgt_norm and tgt_norm == img_norm:
            if node.has_novel_image:
                _add_core(mev.physical_id)
            else:
                _add_ambient(mev.physical_id)
            continue
        is_sys_lib = bool(
            tgt_norm
            and (tgt_norm.startswith(_SYS_LIB_PREFIXES) or _is_same_vendor_bundle_path(node.image, tgt_norm))
        )
        missing_ecar_principal = (
            is_sys_lib
            and mev.event_type == "eCAR:MODULE:LOAD"
            and not mev.user
            and not mev.extra.get("principal")
            and tgt_norm not in folded_sysmon7_targets
            and (is_container or node.create_ts is None or total_sys_mods >= 10)
        )
        if missing_ecar_principal:
            _add_ambient(mev.physical_id)
            continue
        if not is_sys_lib:
            _add_core(mev.physical_id)
            continue
        tgt_base = tgt_norm.rsplit("/", 1)[-1] if tgt_norm else ""
        is_cred_sys_dll = (
            not is_container
            and tgt_base in _CRED_DUMP_SYS_DLLS
            and (has_cred_or_inj_rule or (is_non_std_image and (node.has_novel_image or bool(node.rule_hits))))
        )
        is_dotnet_inject_dll = (
            not is_container
            and tgt_base in _DOTNET_CLR_DLLS
            and img_base not in _NATIVE_DOTNET_HOST_BASES
            and (has_cred_or_inj_rule or (is_non_std_image and node.has_novel_image and bool(node.rule_hits)))
        )
        if is_cred_sys_dll or is_dotnet_inject_dll:
            _add_core(mev.physical_id)
            continue
        if selective_sysmon7 and (mev.source_type == "sysmon" or tgt_norm in folded_sysmon7_targets):
            _add_core(mev.physical_id)
            continue
        if total_sys_mods >= 10:
            _add_ambient(mev.physical_id)
            continue
        near_create = (
            node.create_ts is not None
            and mev.timestamp is not None
            and -1.0 <= (mev.timestamp - node.create_ts) <= 5.0
        )
        if near_create:
            in_sysmon = 0 if (tgt_norm in folded_sysmon7_targets or mev.source_type == "sysmon") else 1
            delta = abs((mev.timestamp or 0.0) - (node.create_ts or 0.0))
            startup_sys_mods.append((in_sysmon, delta, mev.physical_id))
        else:
            _add_ambient(mev.physical_id)

    startup_sys_mods.sort(key=lambda item: (item[0], item[1], item[2]))
    for idx, (_, _, mpid) in enumerate(startup_sys_mods):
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
        dst_cls = ip_class(fev.dst_ip)
        is_rare_or_lat = (
            fev.physical_id in graph.rule_hits_by_id
            or graph.is_rare_ext_ip(fev.dst_ip)
            or bool(graph.is_rare_ext_domain(fev.domain))
            or (dst_cls == "int" and fev.dst_port in _CORE_LATERAL_PORTS)
        )
        is_core_flow = (
            is_rare_or_lat
            or include_all_flows
            or (not busy_flows and graph.novelty_scores.get(fev.physical_id, 0.0) >= 0.72)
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

    sig_uid_count = 0
    nonsig_uid_count = 0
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
        if is_container and not has_sig:
            for zpid in zpids:
                _add_ambient(zpid)
            continue
        if not has_sig:
            if busy_flows or nonsig_uid_count >= 8:
                for zpid in zpids:
                    _add_ambient(zpid)
                continue
            nonsig_uid_count += 1
        else:
            if sig_uid_count >= 24:
                continue
            sig_uid_count += 1
        for zpid in zpids:
            zev = graph.events.get(zpid)
            if not has_sig and zpid not in graph.rule_hits_by_id and zev is not None and _is_mundane_zeek_file(zev):
                _add_ambient(zpid)
            else:
                _add_core(zpid)

    return core, ambient


def _atom_file_op_bucket(event_type: str) -> str:
    if event_type in _FILE_DROP_ONLY_TYPES:
        return "write"
    if event_type == "eCAR:FILE:MODIFY":
        return "modify"
    if event_type in {"eCAR:FILE:DELETE", "Sysmon:23", "Sysmon:26"}:
        return "delete"
    if event_type == "eCAR:FILE:RENAME":
        return "rename"
    return "read"


def _is_atom_anchor(
    graph: ScenarioEntityGraph,
    *,
    atom_type: str,
    member_pids: list[str],
    max_rule_score: float,
    owner_node: ProcessNode | None,
) -> bool:
    if max_rule_score >= 0.85:
        return True
    owner_is_strong = owner_node is not None and (
        owner_node.has_novel_image or any(h.score >= 0.85 for h in owner_node.rule_hits)
    )
    owner_is_container = (
        owner_node is not None and path_basename(owner_node.image) in CONTAINER_BASENAMES
    )
    if atom_type == "exec" and owner_node is not None and owner_node.has_novel_image:
        return True
    for pid in member_pids:
        ev = graph.events.get(pid)
        if ev is None:
            continue
        if atom_type == "module" and ev.target_path:
            tgt = _fold_path(ev.target_path)
            tgt_base = tgt.rsplit("/", 1)[-1] if tgt else ""
            if (
                (tgt and not tgt.startswith(_SYS_LIB_PREFIXES))
                or tgt_base in _CRED_DUMP_SYS_DLLS
                or tgt_base in _DOTNET_CLR_DLLS
                or (owner_is_strong and not owner_is_container)
            ):
                return True
        if atom_type == "registry" and is_security_sensitive_registry(ev.target_path):
            return True
        if atom_type == "network":
            for cand_ip in (ev.dst_ip, ev.src_ip):
                if not cand_ip:
                    continue
                if cand_ip in graph.ext_ip_c2_rule_ips:
                    return True
                if cand_ip in graph.ext_ip_bare_access and (
                    pid in graph.rule_hits_by_id or owner_is_strong
                ):
                    return True
    return False


def build_cluster_action_atoms(
    graph: ScenarioEntityGraph,
    cluster: EntityCluster,
) -> list[ActionAtom]:
    core_ids = [pid for pid in cluster_core_ids(cluster) if pid in graph.events]
    if not core_ids:
        return []

    pid_to_pkey: dict[str, str] = {}
    exec_pids_by_pkey: dict[str, set[str]] = {}
    for pk in cluster.process_keys:
        node = graph.procs.get(pk)
        if node is None:
            continue
        exec_set = set(node.create_ids) | set(node.term_ids)
        for aid in node.aux_ids:
            aev = graph.events.get(aid)
            if aev is not None and (aev.source_type == "bash_history" or (aev.source_type == "syslog" and aev.action.lower() == "sudo")):
                exec_set.add(aid)
        exec_pids_by_pkey[pk] = exec_set
        for xpid in (
            *node.create_ids,
            *node.term_ids,
            *node.action_ids,
            *node.aux_ids,
            *(m.physical_id for m in node.module_events),
            *(f.physical_id for f in node.flow_events),
        ):
            pid_to_pkey.setdefault(xpid, pk)

    uid_to_net_key: dict[str, tuple[object, ...]] = {}
    for pk in cluster.process_keys:
        node = graph.procs.get(pk)
        if node is None:
            continue
        for fev in node.flow_events:
            if fev.physical_id not in core_ids:
                continue
            tb = int((fev.timestamp or 0.0) // 10.0)
            net_key = ("net", (node.host or "").lower(), pk, fev.dst_ip or "-", fev.dst_port or "-", tb)
            for zuid in graph._match_zeek_for_flow(fev):
                uid_to_net_key.setdefault(zuid, net_key)
        for zuid in node.zeek_uids:
            uid_to_net_key.setdefault(zuid, ("net_z", (node.host or "").lower(), pk, zuid))

    grouped: dict[tuple[object, ...], list[str]] = defaultdict(list)
    atom_types: dict[tuple[object, ...], str] = {}
    atom_owners: dict[tuple[object, ...], str] = {}

    for pid in core_ids:
        ev = graph.events[pid]
        pk = pid_to_pkey.get(pid, "")
        host_low = (ev.host or "-").lower()
        et = ev.event_type

        if pk and pid in exec_pids_by_pkey.get(pk, ()):
            gkey: tuple[object, ...] = ("exec", pk)
            atype = "exec"
        elif et in {
            "Sysmon:11",
            "Sysmon:23",
            "Sysmon:26",
            "eCAR:FILE:CREATE",
            "eCAR:FILE:WRITE",
            "eCAR:FILE:MODIFY",
            "eCAR:FILE:DELETE",
            "eCAR:FILE:RENAME",
            "eCAR:FILE:READ",
            "eCAR:FILE:OPEN",
        }:
            tb = int((ev.timestamp or 0.0) // 5.0)
            gkey = ("file", host_low, pk, _atom_file_op_bucket(et), _fold_path(ev.target_path), tb)
            atype = "file"
        elif et in {"Sysmon:7", "eCAR:MODULE:LOAD"}:
            tb = int((ev.timestamp or 0.0) // 15.0)
            gkey = ("module", host_low, pk, _fold_path(ev.target_path), tb)
            atype = "module"
        elif et in {"Sysmon:3", "eCAR:FLOW:CONNECT", "eCAR:FLOW:MESSAGE", "eCAR:FLOW:START"} or ev.source_type.startswith("zeek_"):
            if ev.uid and ev.uid in uid_to_net_key:
                gkey = uid_to_net_key[ev.uid]
            elif ev.source_type.startswith("zeek_") and ev.uid:
                gkey = ("net_z", host_low, pk, ev.uid)
            else:
                tb = int((ev.timestamp or 0.0) // 10.0)
                gkey = ("net", host_low, pk, ev.dst_ip or "-", ev.dst_port or "-", tb)
            atype = "network"
        elif et in _AUTH_ATOM_TYPES or (ev.source_type == "syslog" and ev.action.lower() == "sshd"):
            norm_lid = normalize_logon_id(ev.logon_id) if ev.logon_id else ""
            if norm_lid and norm_lid not in {"0x0", "0x3e7", "0x3e4", "0x3e5"}:
                gkey = ("auth_lid", host_low, norm_lid)
            elif ev.session_id:
                gkey = ("auth_sid", host_low, ev.session_id)
            else:
                tb = int((ev.timestamp or 0.0) // 15.0)
                gkey = ("auth", host_low, ev.src_ip or "-", (ev.user or "").lower(), tb)
            atype = "auth"
        elif et in {"Sysmon:12", "Sysmon:13", "Sysmon:14"} or et.startswith("eCAR:REGISTRY:"):
            tb = int((ev.timestamp or 0.0) // 5.0)
            gkey = ("reg", host_low, pk, _fold_path(ev.target_path), tb)
            atype = "registry"
        else:
            gkey = ("other", pid)
            atype = "other"

        grouped[gkey].append(pid)
        atom_types[gkey] = atype
        if pk and gkey not in atom_owners:
            atom_owners[gkey] = pk

    raw_atoms: list[tuple[float, str, ActionAtom]] = []
    for gkey, members in grouped.items():
        members_sorted = sorted(
            members,
            key=lambda p: (
                graph.events[p].timestamp if graph.events[p].timestamp is not None else 0.0,
                1 if graph.events[p].event_type in TERM_EVENT_TYPES else 0,
                p,
            ),
        )
        non_terms = [p for p in members_sorted if graph.events[p].event_type not in TERM_EVENT_TYPES]
        cand_primary = non_terms or members_sorted
        primary_pid = min(
            cand_primary,
            key=lambda p: (
                -max((h.score for h in graph.rule_hits_by_id.get(p, ())), default=0.0),
                -graph.novelty_scores.get(p, 0.0),
                graph.events[p].timestamp if graph.events[p].timestamp is not None else 0.0,
                p,
            ),
        )
        all_hits = [h for p in members_sorted for h in graph.rule_hits_by_id.get(p, ())]
        max_rule = max((h.score for h in all_hits), default=0.0)
        rule_ids = sorted({h.rule_id for h in all_hits})
        owner_pk = atom_owners.get(gkey, "")
        owner_node = graph.procs.get(owner_pk) if owner_pk else None
        if owner_node is not None:
            for h in owner_node.rule_hits:
                if h.physical_id in members_sorted and h.score > max_rule:
                    max_rule = h.score
        atype = atom_types[gkey]
        is_anchor = _is_atom_anchor(
            graph,
            atom_type=atype,
            member_pids=members_sorted,
            max_rule_score=max_rule,
            owner_node=owner_node,
        )
        tier = "T1_ANCHOR" if is_anchor else "T2_SKELETON"
        pev = graph.events[primary_pid]
        ts_val = pev.timestamp
        mirrors = len(non_terms)
        has_term = len(non_terms) < len(members_sorted)
        mirror_note = f" [mirrors:{mirrors}]" if mirrors > 1 else ""
        term_note = " [+term]" if has_term else ""
        base_sum = pev.to_prompt_line(max_len=240)
        atom_summary = f"{atype}{mirror_note}{term_note} {base_sum}"
        raw_atoms.append(
            (
                ts_val if ts_val is not None else 0.0,
                primary_pid,
                ActionAtom(
                    atom_id="",
                    cluster_id=cluster.cluster_id,
                    host=pev.host or (owner_node.host if owner_node else ""),
                    proc_key=owner_pk,
                    atom_type=atype,
                    ts=ts_val,
                    primary_pid=primary_pid,
                    member_pids=members_sorted,
                    non_term_pids=non_terms,
                    tier=tier,
                    max_rule_score=max_rule,
                    rule_ids=rule_ids,
                    is_locked=is_anchor,
                    summary=atom_summary,
                ),
            )
        )

    raw_atoms.sort(key=lambda item: (item[0], item[1]))
    atoms: list[ActionAtom] = []
    for idx, (_, _, atom) in enumerate(raw_atoms, start=1):
        atom.atom_id = f"A{idx}"
        atoms.append(atom)
    return atoms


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
        t1_anchor_pids: list[tuple[float, str]] = []
        for c in clusters:
            for atom in c.action_atoms:
                if atom.tier == "T1_ANCHOR":
                    for pid in (atom.non_term_pids or atom.member_pids):
                        if pid in seen_all and pid not in chosen_set:
                            t1_anchor_pids.append((-atom.max_rule_score, pid))
        t1_anchor_pids.sort(key=lambda item: (item[0], item[1]))
        for _, pid in t1_anchor_pids:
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

    def _take_round_robin(buckets: list[list[str]]) -> None:
        cursors = [0] * len(buckets)
        progressed = True
        while len(selected) < max_physical_ids and progressed:
            progressed = False
            for idx, b_ids in enumerate(buckets):
                while cursors[idx] < len(b_ids):
                    pid = b_ids[cursors[idx]]
                    cursors[idx] += 1
                    if pid not in chosen_set:
                        _take(pid)
                        progressed = True
                        break
                if len(selected) >= max_physical_ids:
                    break

    if len(selected) < max_physical_ids:
        skel_per_cluster: list[list[str]] = []
        for c, c_ids in zip(clusters, per_cluster_ids, strict=False):
            core_set = set(c.login_ids) | set(c.ancestor_ids)
            skel_per_cluster.append(
                [
                    pid
                    for pid in c_ids
                    if pid not in chosen_set
                    and (
                        pid in core_set
                        or pid in graph.novel_image_ids
                        or (
                            (ev := graph.events.get(pid)) is not None
                            and (ev.event_type in _NON_TERM_SKELETON_TYPES or ev.event_type in _CORE_DIRECT_TYPES)
                        )
                    )
                ]
            )
        _take_round_robin(skel_per_cluster)

    if len(selected) < max_physical_ids:
        selected_non_term_procs = {
            pk
            for c in clusters
            for pk in c.process_keys
            if (node := graph.procs.get(pk)) is not None
            and any(pid in chosen_set for pid in node.create_ids or node.action_ids)
        }
        matched_term_per_cluster: list[list[str]] = []
        other_term_per_cluster: list[list[str]] = []
        for c, c_ids in zip(clusters, per_cluster_ids, strict=False):
            prot_terms = {
                tid
                for pk in c.process_keys
                if pk in selected_non_term_procs and (node := graph.procs.get(pk)) is not None
                for tid in node.term_ids
            }
            matched_term_per_cluster.append([pid for pid in c_ids if pid not in chosen_set and pid in prot_terms])
            other_term_per_cluster.append(
                [
                    pid
                    for pid in c_ids
                    if pid not in chosen_set
                    and pid not in prot_terms
                    and (ev := graph.events.get(pid)) is not None
                    and ev.event_type in TERM_EVENT_TYPES
                ]
            )
        _take_round_robin(matched_term_per_cluster)
        if len(selected) < max_physical_ids:
            _take_round_robin(other_term_per_cluster)

    if len(selected) < max_physical_ids:
        _take_round_robin(per_cluster_ids)

    return [pid for pid in ordered_all if pid in chosen_set]
