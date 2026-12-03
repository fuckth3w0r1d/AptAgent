from __future__ import annotations

import math
import re
from collections import defaultdict
from typing import Any

from submission_agent.env.templates import ip_class
from submission_agent.schema import CandidateHit, NormalizedEvent
from submission_agent.validation import TACTIC_RE, VALID_ATTACK_V19_TACTICS

_TA_ALIAS_RE = re.compile(r"^\s*\[?\s*E0*(\d+)\s*\]?\s*$", re.IGNORECASE)
_CURL_UPLOAD_FLAG_RE = re.compile(
    r"(?i:\bcurl(?:\.exe)?\b).*(?:\s-T\s|\s--upload-file[\s=]|\s--data-binary[\s=]@|\s-d\s+@|\s-F\s+[^\s]+=@)"
)
_RCLONE_EXFIL_FLAG_RE = re.compile(r"\brclone(?:\.exe)?\b.*\b(?:copy|sync|move)\b", re.IGNORECASE)
_SCP_EXT_IP_RE = re.compile(r"\bscp\b.*\b(\d{1,3}(?:\.\d{1,3}){3}):", re.IGNORECASE)
_PS_POST_EXFIL_RE = re.compile(r"(?:invoke-restmethod|invoke-webrequest).*-method\s+post", re.IGNORECASE)
_BROWSER_BASES = frozenset({"chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe", "safari"})

HIGH_PRIOR_TACTICS = frozenset({"TA0002"})
_TERM_EVENT_TYPES = frozenset({"eCAR:PROCESS:TERMINATE", "Sysmon:5", "WinSec:4689"})
_EXEC_EVENT_TYPES = frozenset(
    {
        "eCAR:PROCESS:CREATE",
        "Sysmon:1",
        "WinSec:4688",
        "WinPS:4104",
        "bash_history",
        "auditd:SYSCALL",
        "auditd:EXECVE",
        "WinApp:1040",
        "WinApp:1042",
    }
)
_LATERAL_PORTS = frozenset({"22", "135", "139", "445", "3389", "5985", "5986"})
_SECURITY_SVC_TOKENS = (
    "auditd",
    "rsyslog",
    "syslog",
    "ufw",
    "firewalld",
    "iptables",
    "nftables",
    "defender",
    "windefend",
    "falcon",
    "crowdstrike",
    "wazuh",
    "ossec",
    "apparmor",
    "selinux",
    "sysmon",
    "edr",
    "clamav",
)


def _safe_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool) or value is None:
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    text = str(value).strip()
    if not text or text == "-":
        return default
    try:
        return int(text)
    except ValueError:
        try:
            return int(float(text))
        except ValueError:
            return default


def _step_bucket(ev: NormalizedEvent) -> tuple[str, str, int]:
    ts_bucket = int((ev.timestamp or 0.0) // 15.0)
    actor = ev.actor_id or ev.object_id or ev.pid or ev.uid or ev.physical_id
    return (ev.host, actor, ts_bucket)


def _hit_primary_and_secondary(hit: CandidateHit) -> tuple[str, tuple[str, ...]]:
    prim = hit.primary_tactic or (hit.tactics[0] if hit.tactics else "")
    secs = hit.secondary_tactics or (hit.tactics[1:] if len(hit.tactics) > 1 else ())
    return prim, secs


def build_semantic_ta_pool(
    confirmed_ids: list[str],
    *,
    events_by_id: dict[str, NormalizedEvent],
    rule_hits_by_id: dict[str, list[CandidateHit]],
) -> dict[str, list[str]]:
    pool: dict[str, list[str]] = defaultdict(list)
    seen: dict[str, set[str]] = defaultdict(set)

    def _add(ta: str, pid: str) -> None:
        if ta in VALID_ATTACK_V19_TACTICS and pid not in seen[ta]:
            seen[ta].add(pid)
            pool[ta].append(pid)

    for pid in confirmed_ids:
        for hit in rule_hits_by_id.get(pid, ()):
            prim, secs = _hit_primary_and_secondary(hit)
            if prim:
                _add(prim, pid)
            for s_ta in secs:
                _add(s_ta, pid)

    endpoint_hosts = {
        ev.host.lower()
        for pid in confirmed_ids
        if (ev := events_by_id.get(pid)) is not None
        and ev.host
        and not ev.source_type.startswith("zeek_")
    }
    is_multi_host = len(endpoint_hosts) >= 2

    for pid in confirmed_ids:
        ev = events_by_id.get(pid)
        if ev is None:
            continue
        et = ev.event_type
        src = ev.source_type
        cmd_low = (ev.command_line or "").lower()
        tgt_low = (ev.target_path or "").replace("/", "\\").lower()
        ua_low = str(ev.extra.get("user_agent") or "").lower()
        img_base = (ev.image_path or "").replace("\\", "/").rsplit("/", 1)[-1].lower()

        if (
            src in {"web_access", "zeek_http"}
            and any(tok in ua_low for tok in ("nikto", "sqlmap", "gobuster", "dirbuster", "ffuf", "nuclei", "wpscan", "masscan", "nmap", "zgrab", "hydra"))
        ):
            _add("TA0043", pid)

        if et in _EXEC_EVENT_TYPES:
            _add("TA0002", pid)

        if (
            (src in {"web_access", "zeek_http"} and ip_class(ev.src_ip) == "ext")
            or (src == "zeek_smtp" and ip_class(ev.src_ip) == "ext")
            or (
                src == "zeek_files"
                and str(ev.extra.get("source") or "").strip().lower() == "smtp"
                and ip_class(ev.src_ip) == "ext"
            )
            or (
                et == "WinSec:4624"
                and str(ev.extra.get("LogonType") or "").strip() in {"10", "3"}
                and ip_class(ev.src_ip) == "ext"
            )
            or (
                src == "syslog"
                and ev.action.lower() == "sshd"
                and ev.extra.get("auth_outcome") == "accepted"
                and ip_class(ev.src_ip) == "ext"
            )
        ):
            _add("TA0001", pid)

        if (
            et in {"WinSec:4698", "WinSys:7045", "WinSec:4697", "Sysmon:19", "Sysmon:20", "Sysmon:21", "WinWMI:5861"}
            or (
                (et.startswith("eCAR:REGISTRY:") or et in {"Sysmon:12", "Sysmon:13", "Sysmon:14"})
                and any(tok in tgt_low for tok in ("\\currentversion\\run", "\\services\\", "image file execution"))
            )
            or (
                et in {"eCAR:FILE:WRITE", "eCAR:FILE:CREATE", "eCAR:FILE:MODIFY", "Sysmon:11"}
                and any(tok in tgt_low for tok in ("\\.bashrc", "\\.bash_profile", "\\.profile", "\\etc\\cron", "\\etc\\systemd\\system\\", "authorized_keys"))
            )
            or any(
                tok in cmd_low
                for tok in (
                    "schtasks",
                    "sc create",
                    "new-service",
                    "crontab",
                    "authorized_keys",
                    "systemctl enable",
                    "ld.so.preload",
                    "/etc/systemd/system/",
                    "/etc/cron",
                )
            )
        ):
            _add("TA0003", pid)

        if (
            (src == "syslog" and ev.action.lower() in {"sudo", "su"})
            or "sudo " in cmd_low
            or "chmod +s" in cmd_low
            or "chmod u+s" in cmd_low
            or "/etc/sudoers" in cmd_low
            or et in {"WinSec:4728", "WinSec:4732", "WinSec:4756"}
        ):
            _add("TA0004", pid)

        is_sideload_mod = (
            et in {"eCAR:MODULE:LOAD", "Sysmon:7"}
            and bool(tgt_low)
            and not tgt_low.startswith(("c:\\windows\\system32\\", "c:\\windows\\syswow64\\", "c:\\program files"))
        )
        is_artifact_del = et == "eCAR:FILE:DELETE" and any(
            tok in tgt_low for tok in ("bash_history", "\\var\\log\\", ".evtx")
        )
        orig_fn = str(ev.extra.get("OriginalFileName") or "").strip().lower()
        is_masq = bool(orig_fn and img_base and orig_fn != img_base)
        is_lolbin_proxy = img_base in {
            "mshta.exe",
            "rundll32.exe",
            "regsvr32.exe",
            "certutil.exe",
            "bitsadmin.exe",
            "installutil.exe",
            "cmstp.exe",
            "regasm.exe",
            "regsvcs.exe",
            "odbcconf.exe",
        } or any(
            tok in cmd_low
            for tok in ("mshta ", "rundll32 ", "regsvr32 ", "certutil ", "bitsadmin ", "installutil ", "cmstp ")
        )
        if (
            et in {"Sysmon:8", "eCAR:THREAD:REMOTE_CREATE", "WinPS:4104"}
            or is_sideload_mod
            or is_artifact_del
            or is_masq
            or is_lolbin_proxy
            or any(tok in cmd_low for tok in ("-enc", "frombase64string", "history -c", "unset histfile", "shred", "amsi", "-w hidden", "-windowstyle hidden"))
        ):
            _add("TA0005", pid)

        if (
            et in {"WinSec:4768", "WinSec:4769", "WinSec:4662"}
            or src == "zeek_dce_rpc"
            or (et in {"Sysmon:10", "eCAR:PROCESS:OPEN"} and tgt_low.endswith("lsass.exe"))
            or any(
                tok in cmd_low
                for tok in ("lsass", "ntds", "/etc/shadow", "mimikatz", "sekurlsa", "reg save hklm", "id_rsa", ".aws/credentials")
            )
        ):
            _add("TA0006", pid)

        if any(
            tok in cmd_low
            for tok in (
                "whoami",
                "nltest",
                "dsquery",
                "sharphound",
                "bloodhound",
                "adfind",
                "seatbelt",
                "winpeas",
                "linpeas",
                "net group",
                "net localgroup",
                "net user",
                "net view",
                "systeminfo",
                "netstat",
                "ipconfig",
                "ifconfig",
                "hostname",
                "tasklist",
                "arp -a",
                "route print",
                "quser",
                "qwinsta",
                "uname -a",
                "ps aux",
                "/etc/passwd",
                "dir /s",
                "find /",
                "find .",
                "tree ",
                "get-aduser",
                "get-adcomputer",
                "get-adgroup",
                "ss -",
                "ip addr",
            )
        ):
            _add("TA0007", pid)

        if (
            ((et in {"eCAR:FLOW:CONNECT", "Sysmon:3"}) and ip_class(ev.dst_ip) == "int" and ev.dst_port in _LATERAL_PORTS)
            or (
                is_multi_host
                and (et in {"WinSec:4624", "WinSec:5140", "WinSec:5145", "eCAR:USER_SESSION:LOGIN"} or (src == "syslog" and ev.action.lower() == "sshd"))
                and ip_class(ev.src_ip) == "int"
            )
            or src in {"zeek_smb_files", "zeek_smb_mapping"}
            or (is_multi_host and src == "zeek_dce_rpc")
            or any(tok in cmd_low for tok in ("invoke-command", "enter-pssession", "psexec", "wmiexec", "winrs", "wmic /node:", "net use \\\\"))
        ):
            _add("TA0008", pid)

        if any(
            tok in cmd_low
            for tok in ("tar ", "zip ", "7z ", "7za ", "rar ", "makecab", "xcopy ", "compress-archive", "mysqldump", "pg_dump", "ntdsutil", "robocopy", "sqlite3 ")
        ):
            _add("TA0009", pid)

        is_big_ext_upload = src == "zeek_conn" and ip_class(ev.dst_ip) == "ext" and _safe_int(ev.extra.get("orig_bytes")) >= 2_000_000
        raw_cmd = ev.command_line or ""
        is_scp_ext = bool(
            (m_scp := _SCP_EXT_IP_RE.search(raw_cmd)) is not None and ip_class(m_scp.group(1)) == "ext"
        )
        if (
            is_big_ext_upload
            or bool(_CURL_UPLOAD_FLAG_RE.search(raw_cmd))
            or bool(_RCLONE_EXFIL_FLAG_RE.search(raw_cmd))
            or bool(_PS_POST_EXFIL_RE.search(raw_cmd))
            or is_scp_ext
        ):
            _add("TA0010", pid)

        is_non_browser_ext = (
            (et in {"eCAR:FLOW:CONNECT", "Sysmon:3"} and img_base not in _BROWSER_BASES)
            or (src.startswith("zeek_") and src not in {"zeek_smtp", "zeek_dns"})
            or et == "WinBits:59"
        )
        if (
            (is_non_browser_ext and ip_class(ev.dst_ip) == "ext" and not is_big_ext_upload)
            or src == "zeek_x509"
        ):
            _add("TA0011", pid)

        if any(
            tok in cmd_low
            for tok in ("delete shadows", "delete catalog", "recoveryenabled no", "dd if=/dev/zero", "mkfs.", "ransom", "encrypt ")
        ):
            _add("TA0040", pid)

        is_sec_svc_stop = (
            ("systemctl stop" in cmd_low or "systemctl disable" in cmd_low or "sc stop" in cmd_low or "sc config" in cmd_low)
            and any(sec_tok in cmd_low for sec_tok in _SECURITY_SVC_TOKENS)
        )
        if (
            et == "WinSec:1102"
            or is_sec_svc_stop
            or any(
                tok in cmd_low
                for tok in (
                    "wevtutil cl",
                    "wevtutil clear-log",
                    "iptables -f",
                    "ufw disable",
                    "auditctl -d",
                    "setenforce 0",
                    "set-mppreference",
                )
            )
        ):
            _add("TA0112", pid)

    return pool


def select_diverse_evidence(
    ranked_ids: list[str],
    *,
    events_by_id: dict[str, NormalizedEvent],
    fallback_pool: list[str] | None = None,
    preferred_ids: set[str] | None = None,
    pid_to_cluster: dict[str, str] | None = None,
    limit: int = 3,
) -> list[str]:
    primary: list[str] = []
    seen: set[str] = set()
    for pid in ranked_ids:
        if pid and pid not in seen and pid in events_by_id:
            seen.add(pid)
            primary.append(pid)

    extras: list[str] = []
    if fallback_pool:
        max_extras = max(limit * 4, 12)
        for pid in fallback_pool:
            if pid and pid not in seen and pid in events_by_id:
                seen.add(pid)
                extras.append(pid)
                if len(extras) >= max_extras:
                    break
        if preferred_ids:
            extras = [pid for pid in extras if pid in preferred_ids] + [
                pid for pid in extras if pid not in preferred_ids
            ]

    if not primary and not extras:
        return []
    if len(primary) + len(extras) <= limit:
        return primary + extras

    selected: list[str] = []
    used_steps: set[tuple[str, str, int]] = set()
    used_sources: set[str] = set()
    used_clusters: set[str] = set()

    def _record_pick(pid: str) -> None:
        selected.append(pid)
        ev = events_by_id[pid]
        used_steps.add(_step_bucket(ev))
        used_sources.add(ev.source_type)
        cid = pid_to_cluster.get(pid) if pid_to_cluster else None
        if cid:
            used_clusters.add(cid)

    def _fill_from(pool: list[str]) -> None:
        remaining = list(pool)
        while len(selected) < limit and remaining:
            best_idx = 0
            best_gain = -1.0
            for idx, pid in enumerate(remaining):
                ev = events_by_id[pid]
                gain = 0.0
                cid = pid_to_cluster.get(pid) if pid_to_cluster else None
                if cid and cid not in used_clusters:
                    gain += 3.0
                if _step_bucket(ev) not in used_steps:
                    gain += 3.2
                if ev.source_type not in used_sources:
                    gain += 2.2
                if ev.event_type not in _TERM_EVENT_TYPES:
                    gain += 1.0
                if preferred_ids and pid in preferred_ids:
                    gain += 0.6
                gain += max(0.0, 0.35 - 0.04 * idx)
                if gain > best_gain:
                    best_gain = gain
                    best_idx = idx
            _record_pick(remaining.pop(best_idx))

    if primary:
        _record_pick(primary[0])
        _fill_from(primary[1:])
        if len(selected) < limit and extras:
            _fill_from(extras)
    else:
        _record_pick(extras[0])
        _fill_from(extras[1:])

    return selected


def _resolve_alias_token(
    tok: Any,
    alias_to_pid: dict[str, str],
    confirmed_set: set[str],
) -> str:
    s = str(tok or "").strip()
    if not s:
        return ""
    pid = alias_to_pid.get(s) or alias_to_pid.get(s.upper())
    if not pid:
        m = _TA_ALIAS_RE.fullmatch(s)
        if m:
            pid = alias_to_pid.get(f"E{int(m.group(1))}")
    if not pid and s in confirmed_set:
        pid = s
    if pid and pid in confirmed_set:
        return pid
    return ""


def _parse_raw_tactics_entries(
    raw_tactics: Any,
    *,
    alias_to_pid: dict[str, str],
    confirmed_set: set[str],
) -> dict[str, tuple[float, list[str]]]:
    merged: dict[str, tuple[float, list[str]]] = {}

    def _merge(ta: str, conf: float, cands: list[str]) -> None:
        if ta in merged:
            prev_conf, prev_cands = merged[ta]
            combined = list(prev_cands)
            seen = set(combined)
            for pid in cands:
                if pid not in seen:
                    seen.add(pid)
                    combined.append(pid)
            merged[ta] = (max(prev_conf, conf), combined)
        else:
            merged[ta] = (conf, list(cands))

    if isinstance(raw_tactics, list):
        for item in raw_tactics:
            if not isinstance(item, dict):
                continue
            ta = str(item.get("ta") or item.get("tactic") or "").strip().upper()
            if not TACTIC_RE.fullmatch(ta) or ta not in VALID_ATTACK_V19_TACTICS:
                continue
            try:
                conf = float(item.get("confidence", 0.8))
            except (TypeError, ValueError):
                conf = 0.8
            raw_aliases = item.get("evidence_aliases") or item.get("evidence_ids") or []
            if isinstance(raw_aliases, str):
                raw_aliases = [raw_aliases]
            cands: list[str] = []
            if isinstance(raw_aliases, list):
                for tok in raw_aliases:
                    pid = _resolve_alias_token(tok, alias_to_pid, confirmed_set)
                    if pid and pid not in cands:
                        cands.append(pid)
            _merge(ta, conf, cands)
    elif isinstance(raw_tactics, dict):
        for raw_ta, raw_aliases in raw_tactics.items():
            ta = str(raw_ta).strip().upper()
            if not TACTIC_RE.fullmatch(ta) or ta not in VALID_ATTACK_V19_TACTICS:
                continue
            items = raw_aliases if isinstance(raw_aliases, list) else [raw_aliases]
            cands = []
            for tok in items:
                pid = _resolve_alias_token(tok, alias_to_pid, confirmed_set)
                if pid and pid not in cands:
                    cands.append(pid)
            _merge(ta, 0.85, cands)
    return merged


def _fallback_tactics(
    *,
    primary_rule_tactics_map: dict[str, list[str]],
    semantic_pool: dict[str, list[str]],
    non_term_confirmed: list[str],
    events_by_id: dict[str, NormalizedEvent],
    ta_evidence_limit: int,
    pid_to_cluster: dict[str, str] | None = None,
) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for ta, pids in primary_rule_tactics_map.items():
        sem_ids = semantic_pool.get(ta, [])
        pref_ids = set(pids) | set(sem_ids)
        picked = select_diverse_evidence(
            pids,
            events_by_id=events_by_id,
            fallback_pool=sem_ids or non_term_confirmed,
            preferred_ids=pref_ids or None,
            pid_to_cluster=pid_to_cluster,
            limit=ta_evidence_limit,
        )
        if picked:
            out[ta] = picked
    if not out and semantic_pool.get("TA0002"):
        exec_ids = semantic_pool["TA0002"]
        out["TA0002"] = select_diverse_evidence(
            exec_ids,
            events_by_id=events_by_id,
            fallback_pool=non_term_confirmed,
            preferred_ids=set(exec_ids),
            pid_to_cluster=pid_to_cluster,
            limit=ta_evidence_limit,
        )
    return out


def calibrate_llm_tactics(
    raw_tactics: Any,
    *,
    alias_to_pid: dict[str, str],
    confirmed_ids: list[str],
    events_by_id: dict[str, NormalizedEvent],
    rule_hits_by_id: dict[str, list[CandidateHit]],
    ta_evidence_limit: int = 3,
    min_high_prior_conf: float = 0.60,
    min_general_conf: float = 0.72,
    min_unanchored_conf: float = 0.78,
    pid_to_cluster: dict[str, str] | None = None,
) -> dict[str, list[str]]:
    confirmed_set = set(confirmed_ids)
    if not confirmed_set:
        return {}

    rule_tactics: dict[str, list[str]] = defaultdict(list)
    primary_rule_tactics_map: dict[str, list[str]] = defaultdict(list)
    for pid in confirmed_ids:
        for hit in rule_hits_by_id.get(pid, ()):
            prim, secs = _hit_primary_and_secondary(hit)
            if prim and prim in VALID_ATTACK_V19_TACTICS:
                if pid not in primary_rule_tactics_map[prim]:
                    primary_rule_tactics_map[prim].append(pid)
                if pid not in rule_tactics[prim]:
                    rule_tactics[prim].append(pid)
            for s_ta in secs:
                if s_ta in VALID_ATTACK_V19_TACTICS and pid not in rule_tactics[s_ta]:
                    rule_tactics[s_ta].append(pid)

    semantic_pool = build_semantic_ta_pool(
        confirmed_ids,
        events_by_id=events_by_id,
        rule_hits_by_id=rule_hits_by_id,
    )
    parsed_map = _parse_raw_tactics_entries(
        raw_tactics,
        alias_to_pid=alias_to_pid,
        confirmed_set=confirmed_set,
    )

    non_term_confirmed = [
        pid
        for pid in confirmed_ids
        if pid in events_by_id and events_by_id[pid].event_type not in _TERM_EVENT_TYPES
    ] or confirmed_ids

    out: dict[str, list[str]] = {}
    has_exec_events = bool(semantic_pool.get("TA0002"))
    for ta, (conf, llm_cands) in parsed_map.items():
        has_primary_rule = ta in primary_rule_tactics_map
        has_sem_support = bool(semantic_pool.get(ta))
        is_exec_high_prior = ta in HIGH_PRIOR_TACTICS and has_exec_events
        if is_exec_high_prior or has_primary_rule:
            threshold = min_high_prior_conf
        elif has_sem_support or ta in rule_tactics:
            threshold = min_general_conf
        else:
            threshold = max(min_general_conf, min_unanchored_conf)
        if conf < threshold:
            continue
        merged_cands = list(llm_cands)
        for rpid in primary_rule_tactics_map.get(ta, ()):
            if rpid not in merged_cands:
                merged_cands.append(rpid)
        sem_cands = semantic_pool.get(ta, [])
        if not merged_cands:
            if is_exec_high_prior:
                merged_cands = list(sem_cands[: ta_evidence_limit * 2])
            else:
                continue
        fallback = list(rule_tactics.get(ta, ())) + list(sem_cands)
        if is_exec_high_prior:
            fallback.extend(non_term_confirmed)
        pref_ids = set(rule_tactics.get(ta, ())) | set(sem_cands)
        picked = select_diverse_evidence(
            merged_cands,
            events_by_id=events_by_id,
            fallback_pool=fallback,
            preferred_ids=pref_ids or None,
            pid_to_cluster=pid_to_cluster,
            limit=ta_evidence_limit,
        )
        if picked:
            out[ta] = picked

    if not out:
        out = _fallback_tactics(
            primary_rule_tactics_map=primary_rule_tactics_map,
            semantic_pool=semantic_pool,
            non_term_confirmed=non_term_confirmed,
            events_by_id=events_by_id,
            ta_evidence_limit=ta_evidence_limit,
            pid_to_cluster=pid_to_cluster,
        )
    return out


def aggregate_voted_tactics(
    sample_outputs: list[Any],
    *,
    alias_to_pid: dict[str, str],
    confirmed_ids: list[str],
    events_by_id: dict[str, NormalizedEvent],
    rule_hits_by_id: dict[str, list[CandidateHit]],
    ta_evidence_limit: int = 3,
    min_high_prior_conf: float = 0.60,
    min_general_conf: float = 0.72,
    min_unanchored_conf: float = 0.78,
    pid_to_cluster: dict[str, str] | None = None,
) -> dict[str, list[str]]:
    confirmed_set = set(confirmed_ids)
    if not confirmed_set:
        return {}
    if not sample_outputs:
        return build_deterministic_tactics(
            confirmed_ids,
            events_by_id=events_by_id,
            rule_hits_by_id=rule_hits_by_id,
            ta_evidence_limit=ta_evidence_limit,
            pid_to_cluster=pid_to_cluster,
        )
    if len(sample_outputs) == 1:
        return calibrate_llm_tactics(
            sample_outputs[0],
            alias_to_pid=alias_to_pid,
            confirmed_ids=confirmed_ids,
            events_by_id=events_by_id,
            rule_hits_by_id=rule_hits_by_id,
            ta_evidence_limit=ta_evidence_limit,
            min_high_prior_conf=min_high_prior_conf,
            min_general_conf=min_general_conf,
            min_unanchored_conf=min_unanchored_conf,
            pid_to_cluster=pid_to_cluster,
        )

    rule_tactics: dict[str, list[str]] = defaultdict(list)
    primary_rule_tactics_map: dict[str, list[str]] = defaultdict(list)
    for pid in confirmed_ids:
        for hit in rule_hits_by_id.get(pid, ()):
            prim, secs = _hit_primary_and_secondary(hit)
            if prim and prim in VALID_ATTACK_V19_TACTICS:
                if pid not in primary_rule_tactics_map[prim]:
                    primary_rule_tactics_map[prim].append(pid)
                if pid not in rule_tactics[prim]:
                    rule_tactics[prim].append(pid)
            for s_ta in secs:
                if s_ta in VALID_ATTACK_V19_TACTICS and pid not in rule_tactics[s_ta]:
                    rule_tactics[s_ta].append(pid)

    semantic_pool = build_semantic_ta_pool(
        confirmed_ids,
        events_by_id=events_by_id,
        rule_hits_by_id=rule_hits_by_id,
    )
    non_term_confirmed = [
        pid
        for pid in confirmed_ids
        if pid in events_by_id and events_by_id[pid].event_type not in _TERM_EVENT_TYPES
    ] or confirmed_ids

    n_samples = len(sample_outputs)
    ta_votes: dict[str, int] = defaultdict(int)
    ta_high_conf_votes: dict[str, int] = defaultdict(int)
    ta_confs: dict[str, list[float]] = defaultdict(list)
    borda_scores: dict[str, dict[str, float]] = defaultdict(lambda: defaultdict(float))
    pid_mentions: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    non_term_pid_mentions: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    unanchored_conf = max(min_general_conf, min_unanchored_conf)
    has_exec_events = bool(semantic_pool.get("TA0002"))

    for raw in sample_outputs:
        parsed_map = _parse_raw_tactics_entries(
            raw,
            alias_to_pid=alias_to_pid,
            confirmed_set=confirmed_set,
        )
        for ta, (conf, llm_cands) in parsed_map.items():
            has_primary_rule = ta in primary_rule_tactics_map
            has_rule_support = ta in rule_tactics
            is_exec_high_prior = ta in HIGH_PRIOR_TACTICS and has_exec_events
            if not is_exec_high_prior and not llm_cands and not has_rule_support:
                continue
            if has_primary_rule or is_exec_high_prior:
                min_vote_conf = min_high_prior_conf
            else:
                min_vote_conf = min_general_conf
            if conf < min_vote_conf and not has_primary_rule:
                continue
            ta_votes[ta] += 1
            ta_confs[ta].append(conf)
            if conf >= unanchored_conf:
                ta_high_conf_votes[ta] += 1
            for rank, pid in enumerate(llm_cands):
                weight = 3.0 if rank == 0 else (2.0 if rank == 1 else (1.0 if rank == 2 else 0.5))
                borda_scores[ta][pid] += weight
                pid_mentions[ta][pid] += 1
                ev_obj = events_by_id.get(pid)
                if ev_obj is not None and ev_obj.event_type not in _TERM_EVENT_TYPES:
                    non_term_pid_mentions[ta][pid] += 1

    rule_vote_thresh = 1 if n_samples == 2 else max(2, math.ceil(n_samples * 0.4))
    general_vote_thresh = 2 if n_samples == 2 else math.ceil(n_samples * 0.6)
    unanchored_vote_thresh = max(general_vote_thresh, math.ceil(n_samples * 0.8))

    out: dict[str, list[str]] = {}
    for ta, votes in sorted(ta_votes.items(), key=lambda item: (-item[1], item[0])):
        has_primary_rule = ta in primary_rule_tactics_map
        has_exec_anchor = ta in HIGH_PRIOR_TACTICS and has_exec_events
        has_support = has_exec_anchor or ta in rule_tactics or bool(semantic_pool.get(ta))
        confs_list = ta_confs.get(ta, [])
        avg_conf = sum(confs_list) / len(confs_list) if confs_list else 0.0
        max_same_non_term = max(non_term_pid_mentions.get(ta, {}).values(), default=0)
        has_focused_model_consensus = (
            votes >= general_vote_thresh
            and avg_conf >= 0.82
            and max_same_non_term >= 2
        )
        if has_primary_rule or has_exec_anchor:
            passed = votes >= rule_vote_thresh
        elif has_support:
            passed = votes >= general_vote_thresh
        elif has_focused_model_consensus:
            passed = True
        else:
            passed = ta_high_conf_votes.get(ta, 0) >= unanchored_vote_thresh
        if not passed:
            continue
        rule_set = set(rule_tactics.get(ta, ()))
        sem_cands = semantic_pool.get(ta, [])
        sem_set = set(sem_cands)
        pref_ids = rule_set | sem_set
        scores_map = borda_scores[ta]
        mentions_map = pid_mentions[ta]
        ranked_llm = sorted(
            scores_map.keys(),
            key=lambda pid: (
                -mentions_map[pid],
                -scores_map[pid],
                0 if pid in rule_set else 1,
                0 if pid in sem_set else 1,
                pid,
            ),
        )
        primary_cands = list(ranked_llm)
        fallback = list(primary_rule_tactics_map.get(ta, ())) + list(sem_cands)
        if not primary_cands:
            primary_cands = list(primary_rule_tactics_map.get(ta, ()))
        if not primary_cands:
            if has_exec_anchor:
                primary_cands = list(sem_cands[: ta_evidence_limit * 2])
            else:
                continue
        if has_exec_anchor:
            fallback.extend(non_term_confirmed)
        picked = select_diverse_evidence(
            primary_cands,
            events_by_id=events_by_id,
            fallback_pool=fallback,
            preferred_ids=pref_ids or None,
            pid_to_cluster=pid_to_cluster,
            limit=ta_evidence_limit,
        )
        if picked:
            out[ta] = picked

    if not out:
        out = _fallback_tactics(
            primary_rule_tactics_map=primary_rule_tactics_map,
            semantic_pool=semantic_pool,
            non_term_confirmed=non_term_confirmed,
            events_by_id=events_by_id,
            ta_evidence_limit=ta_evidence_limit,
            pid_to_cluster=pid_to_cluster,
        )
    return out


def build_deterministic_tactics(
    confirmed_ids: list[str],
    *,
    events_by_id: dict[str, NormalizedEvent],
    rule_hits_by_id: dict[str, list[CandidateHit]],
    ta_evidence_limit: int = 3,
    pid_to_cluster: dict[str, str] | None = None,
) -> dict[str, list[str]]:
    if not confirmed_ids:
        return {}
    by_ta: dict[str, list[tuple[float, str]]] = defaultdict(list)
    for pid in confirmed_ids:
        for hit in rule_hits_by_id.get(pid, ()):
            prim, _ = _hit_primary_and_secondary(hit)
            if prim and prim in VALID_ATTACK_V19_TACTICS:
                by_ta[prim].append((hit.score, pid))

    semantic_pool = build_semantic_ta_pool(
        confirmed_ids,
        events_by_id=events_by_id,
        rule_hits_by_id=rule_hits_by_id,
    )

    out: dict[str, list[str]] = {}
    for ta, scored in sorted(by_ta.items()):
        scored.sort(key=lambda item: (-item[0], item[1]))
        ranked = [pid for _, pid in scored]
        sem_ids = semantic_pool.get(ta, [])
        picked = select_diverse_evidence(
            ranked,
            events_by_id=events_by_id,
            fallback_pool=sem_ids,
            preferred_ids=(set(ranked) | set(sem_ids)) or None,
            pid_to_cluster=pid_to_cluster,
            limit=ta_evidence_limit,
        )
        if picked:
            out[ta] = picked

    for ta in ("TA0002", "TA0001", "TA0003", "TA0005", "TA0007", "TA0008", "TA0009", "TA0011", "TA0112"):
        if ta in out:
            continue
        cands = semantic_pool.get(ta)
        if not cands:
            continue
        if ta == "TA0002":
            picked = select_diverse_evidence(
                cands,
                events_by_id=events_by_id,
                preferred_ids=set(cands),
                pid_to_cluster=pid_to_cluster,
                limit=ta_evidence_limit,
            )
            if picked:
                out[ta] = picked
            continue
        has_strong = False
        if ta == "TA0001":
            has_strong = any(
                (
                    events_by_id[pid].source_type == "syslog"
                    and events_by_id[pid].action.lower() == "sshd"
                    and ip_class(events_by_id[pid].src_ip) == "ext"
                )
                or events_by_id[pid].source_type == "zeek_smtp"
                or events_by_id[pid].event_type in {"WinApp:1040", "WinApp:1042"}
                or any(h.rule_id.startswith("INIT_") for h in rule_hits_by_id.get(pid, ()))
                for pid in cands
                if pid in events_by_id
            )
        elif ta == "TA0003":
            has_strong = any(
                events_by_id[pid].event_type in {"WinSec:4698", "WinSys:7045", "WinSec:4697", "WinWMI:5861", "Sysmon:19", "Sysmon:20", "Sysmon:21"}
                for pid in cands
                if pid in events_by_id
            )
        elif ta == "TA0005":
            has_strong = any(
                events_by_id[pid].event_type in {"Sysmon:8", "eCAR:THREAD:REMOTE_CREATE"}
                or any(h.rule_id.startswith("EVASION_") or h.rule_id == "EXEC_LOLBIN_PROXY" for h in rule_hits_by_id.get(pid, ()))
                or (events_by_id[pid].image_path or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
                in {"mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe"}
                or any(
                    k in (events_by_id[pid].command_line or "").lower()
                    for k in ("-enc ", " -enc", "/enc ", "frombase64string", "amsi", "-windowstyle hidden", "-w hidden", "mshta ", "rundll32 ", "regsvr32 ", "certutil ")
                )
                for pid in cands
                if pid in events_by_id
            )
        elif ta == "TA0007":
            has_strong = any(
                any(k in (events_by_id[pid].command_line or "").lower() for k in ("whoami", "nltest", "systeminfo", "net group", "net user", "dsquery", "dir /s", "find /"))
                for pid in cands
                if pid in events_by_id
            )
        elif ta == "TA0008":
            has_strong = any(
                events_by_id[pid].event_type in {"WinSec:5145", "WinSec:4648"}
                or events_by_id[pid].source_type in {"zeek_smb_files", "zeek_smb_mapping"}
                or any(k in (events_by_id[pid].command_line or "").lower() for k in ("invoke-command", "enter-pssession", "psexec", "wmic /node:"))
                for pid in cands
                if pid in events_by_id
            )
        elif ta == "TA0009":
            has_strong = any(
                any(k in (events_by_id[pid].command_line or "").lower() for k in ("makecab", "compress-archive", "tar ", "zip ", "7z ", "mysqldump", "pg_dump"))
                for pid in cands
                if pid in events_by_id
            )
        elif ta == "TA0011":
            has_strong = any(
                events_by_id[pid].source_type in {"zeek_x509", "zeek_http"}
                or (events_by_id[pid].source_type == "zeek_ssl" and ip_class(events_by_id[pid].dst_ip) == "ext" and not events_by_id[pid].domain)
                or events_by_id[pid].event_type == "WinBits:59"
                or any(h.rule_id.startswith("C2_") for h in rule_hits_by_id.get(pid, ()))
                for pid in cands
                if pid in events_by_id
            )
        elif ta == "TA0112":
            has_strong = any(
                events_by_id[pid].event_type == "WinSec:1102"
                or any(k in (events_by_id[pid].command_line or "").lower() for k in ("wevtutil cl", "ufw disable", "iptables -f", "auditctl -d"))
                for pid in cands
                if pid in events_by_id
            )
        if has_strong:
            picked = select_diverse_evidence(
                cands,
                events_by_id=events_by_id,
                preferred_ids=set(cands),
                pid_to_cluster=pid_to_cluster,
                limit=ta_evidence_limit,
            )
            if picked:
                out[ta] = picked

    return out
