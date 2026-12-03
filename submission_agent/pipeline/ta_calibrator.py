from __future__ import annotations

import math
import re
from collections import defaultdict
from typing import Any

from submission_agent.novelty.templates import ip_class
from submission_agent.schema import CandidateHit, NormalizedEvent
from submission_agent.validation import TACTIC_RE

_TA_ALIAS_RE = re.compile(r"^\s*\[?\s*E0*(\d+)\s*\]?\s*$", re.IGNORECASE)

HIGH_PRIOR_TACTICS = frozenset({"TA0002", "TA0005"})
VALID_ATTACK_V19_TACTICS = frozenset(
    {
        "TA0043",
        "TA0042",
        "TA0001",
        "TA0002",
        "TA0003",
        "TA0004",
        "TA0005",
        "TA0006",
        "TA0007",
        "TA0008",
        "TA0009",
        "TA0011",
        "TA0010",
        "TA0040",
        "TA0112",
    }
)
_TERM_EVENT_TYPES = frozenset({"eCAR:PROCESS:TERMINATE", "Sysmon:5", "WinSec:4689"})
_EXEC_EVENT_TYPES = frozenset({"eCAR:PROCESS:CREATE", "Sysmon:1", "WinSec:4688", "WinPS:4104", "bash_history"})
_LATERAL_PORTS = frozenset({"22", "135", "139", "445", "3389", "5985", "5986"})


def _step_bucket(ev: NormalizedEvent) -> tuple[str, str, int]:
    ts_bucket = int((ev.timestamp or 0.0) // 15.0)
    actor = ev.actor_id or ev.object_id or ev.pid or ev.uid or ev.physical_id
    return (ev.host, actor, ts_bucket)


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
            if hit.tactics:
                _add(hit.tactics[0], pid)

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
                src == "syslog"
                and ev.action.lower() == "sshd"
                and ev.extra.get("auth_outcome") == "accepted"
                and ip_class(ev.src_ip) == "ext"
            )
        ):
            _add("TA0001", pid)

        if (
            et in {"WinSec:4698", "WinSys:7045", "WinSec:4697", "Sysmon:19", "Sysmon:20", "Sysmon:21"}
            or (
                (et.startswith("eCAR:REGISTRY:") or et in {"Sysmon:12", "Sysmon:13", "Sysmon:14"})
                and any(tok in tgt_low for tok in ("\\currentversion\\run", "\\services\\", "image file execution"))
            )
            or any(
                tok in cmd_low
                for tok in (
                    "schtasks",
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
        img_base = (ev.image_path or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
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
            )
        ):
            _add("TA0007", pid)

        if (
            ((et in {"eCAR:FLOW:CONNECT", "Sysmon:3"}) and ip_class(ev.dst_ip) == "int" and ev.dst_port in _LATERAL_PORTS)
            or (
                is_multi_host
                and (et in {"WinSec:4624", "eCAR:USER_SESSION:LOGIN"} or (src == "syslog" and ev.action.lower() == "sshd"))
                and ip_class(ev.src_ip) == "int"
            )
            or src in {"zeek_smb_files", "zeek_smb_mapping"}
            or any(tok in cmd_low for tok in ("invoke-command", "enter-pssession", "psexec", "wmiexec", "winrs"))
        ):
            _add("TA0008", pid)

        if any(tok in cmd_low for tok in ("tar ", "zip ", "7z ", "compress-archive")):
            _add("TA0009", pid)

        is_big_ext_upload = src == "zeek_conn" and ip_class(ev.dst_ip) == "ext" and int(ev.extra.get("orig_bytes") or 0) >= 5_000_000
        if (
            is_big_ext_upload
            or any(tok in cmd_low for tok in (" -t ", "--upload-file", "--data-binary", "rclone ", "scp "))
        ):
            _add("TA0010", pid)

        if (
            (
                (et in {"eCAR:FLOW:CONNECT", "Sysmon:3"} or (src.startswith("zeek_") and src != "zeek_smtp"))
                and ip_class(ev.dst_ip) == "ext"
                and not is_big_ext_upload
            )
            or src == "zeek_x509"
        ):
            _add("TA0011", pid)

        if any(
            tok in cmd_low
            for tok in ("delete shadows", "delete catalog", "recoveryenabled no", "dd if=/dev/zero", "mkfs.", "ransom", "encrypt ")
        ):
            _add("TA0040", pid)

        if (
            et == "WinSec:1102"
            or any(
                tok in cmd_low
                for tok in (
                    "wevtutil cl",
                    "wevtutil clear-log",
                    "systemctl stop",
                    "systemctl disable",
                    "iptables -f",
                    "ufw disable",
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
        pref_primary = [pid for pid in primary if pid in preferred_ids]
        other_primary = [pid for pid in primary if pid not in preferred_ids]
        pref_extras = [pid for pid in extras if pid in preferred_ids]
        other_extras = [pid for pid in extras if pid not in preferred_ids]
        ordered = pref_primary + pref_extras + other_primary + other_extras
    else:
        ordered = primary + extras

    if not ordered:
        return []
    if len(ordered) <= limit:
        return list(ordered)

    first = ordered[0]
    selected = [first]
    used_steps = {_step_bucket(events_by_id[first])}
    used_sources = {events_by_id[first].source_type}
    used_clusters: set[str] = set()
    if pid_to_cluster and pid_to_cluster.get(first):
        used_clusters.add(pid_to_cluster[first])
    remaining = ordered[1:]

    while len(selected) < limit and remaining:
        best_idx = 0
        best_gain = -1
        for idx, pid in enumerate(remaining):
            ev = events_by_id[pid]
            gain = 0
            if preferred_ids and pid in preferred_ids:
                gain += 4
            cid = pid_to_cluster.get(pid) if pid_to_cluster else None
            if cid and cid not in used_clusters:
                gain += 3
            if _step_bucket(ev) not in used_steps:
                gain += 3
            if ev.source_type not in used_sources:
                gain += 2
            if ev.event_type not in _TERM_EVENT_TYPES:
                gain += 1
            if gain > best_gain:
                best_gain = gain
                best_idx = idx
        chosen = remaining.pop(best_idx)
        selected.append(chosen)
        used_steps.add(_step_bucket(events_by_id[chosen]))
        used_sources.add(events_by_id[chosen].source_type)
        chosen_cid = pid_to_cluster.get(chosen) if pid_to_cluster else None
        if chosen_cid:
            used_clusters.add(chosen_cid)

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
    rule_tactics: dict[str, list[str]],
    semantic_pool: dict[str, list[str]],
    non_term_confirmed: list[str],
    events_by_id: dict[str, NormalizedEvent],
    ta_evidence_limit: int,
    pid_to_cluster: dict[str, str] | None = None,
) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for ta, pids in rule_tactics.items():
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
    primary_rule_tactics: set[str] = set()
    for pid in confirmed_ids:
        for hit in rule_hits_by_id.get(pid, ()):
            for idx_ta, ta in enumerate(hit.tactics):
                if ta in VALID_ATTACK_V19_TACTICS:
                    if idx_ta == 0:
                        primary_rule_tactics.add(ta)
                    if pid not in rule_tactics[ta]:
                        rule_tactics[ta].append(pid)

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
    for ta, (conf, llm_cands) in parsed_map.items():
        has_primary_rule = ta in primary_rule_tactics
        has_sem_support = bool(semantic_pool.get(ta))
        if ta in HIGH_PRIOR_TACTICS or has_primary_rule:
            threshold = min_high_prior_conf
        elif has_sem_support or ta in rule_tactics:
            threshold = min_general_conf
        else:
            threshold = max(min_general_conf, min_unanchored_conf)
        if conf < threshold:
            continue
        merged_cands = list(llm_cands)
        for rpid in rule_tactics.get(ta, ()):
            if rpid not in merged_cands:
                merged_cands.append(rpid)
        sem_cands = semantic_pool.get(ta, [])
        if not merged_cands:
            if ta in HIGH_PRIOR_TACTICS:
                merged_cands = list(sem_cands[: ta_evidence_limit * 2]) or list(non_term_confirmed[: ta_evidence_limit * 2])
            else:
                continue
        fallback = list(sem_cands)
        if ta in HIGH_PRIOR_TACTICS:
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
            rule_tactics=rule_tactics,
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
    primary_rule_tactics: set[str] = set()
    for pid in confirmed_ids:
        for hit in rule_hits_by_id.get(pid, ()):
            for idx_ta, ta in enumerate(hit.tactics):
                if ta in VALID_ATTACK_V19_TACTICS:
                    if idx_ta == 0:
                        primary_rule_tactics.add(ta)
                    if pid not in rule_tactics[ta]:
                        rule_tactics[ta].append(pid)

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
    borda_scores: dict[str, dict[str, float]] = defaultdict(lambda: defaultdict(float))
    pid_mentions: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    unanchored_conf = max(min_general_conf, min_unanchored_conf)

    for raw in sample_outputs:
        parsed_map = _parse_raw_tactics_entries(
            raw,
            alias_to_pid=alias_to_pid,
            confirmed_set=confirmed_set,
        )
        for ta, (conf, llm_cands) in parsed_map.items():
            has_primary_rule = ta in primary_rule_tactics
            has_rule_support = ta in rule_tactics
            has_sem_support = bool(semantic_pool.get(ta))
            if ta not in HIGH_PRIOR_TACTICS and not llm_cands and not has_rule_support:
                continue
            if has_primary_rule or ta in HIGH_PRIOR_TACTICS:
                min_vote_conf = min_high_prior_conf
            elif has_rule_support or has_sem_support:
                min_vote_conf = min_general_conf
            else:
                min_vote_conf = unanchored_conf
            if conf < min_vote_conf and not has_primary_rule:
                continue
            ta_votes[ta] += 1
            for rank, pid in enumerate(llm_cands):
                weight = 3.0 if rank == 0 else (2.0 if rank == 1 else (1.0 if rank == 2 else 0.5))
                borda_scores[ta][pid] += weight
                pid_mentions[ta][pid] += 1

    rule_vote_thresh = 1 if n_samples == 2 else max(2, math.ceil(n_samples * 0.4))
    general_vote_thresh = 2 if n_samples == 2 else math.ceil(n_samples * 0.6)
    unanchored_vote_thresh = max(general_vote_thresh, math.ceil(n_samples * 0.8))

    out: dict[str, list[str]] = {}
    for ta, votes in sorted(ta_votes.items(), key=lambda item: (-item[1], item[0])):
        has_primary_rule = ta in primary_rule_tactics
        has_exec_anchor = ta == "TA0002" and bool(semantic_pool.get("TA0002"))
        has_support = ta in HIGH_PRIOR_TACTICS or ta in rule_tactics or bool(semantic_pool.get(ta))
        if has_primary_rule or has_exec_anchor:
            required = rule_vote_thresh
        elif has_support:
            required = general_vote_thresh
        else:
            required = unanchored_vote_thresh
        if votes < required:
            continue
        rule_set = set(rule_tactics.get(ta, ()))
        sem_cands = semantic_pool.get(ta, [])
        pref_ids = rule_set | set(sem_cands)
        scores_map = borda_scores[ta]
        mentions_map = pid_mentions[ta]
        ranked_llm = sorted(
            scores_map.keys(),
            key=lambda pid: (
                0 if (not pref_ids or pid in pref_ids) else 1,
                -scores_map[pid],
                -mentions_map[pid],
                0 if pid in rule_set else 1,
                pid,
            ),
        )
        merged_cands = list(ranked_llm)
        for rpid in rule_tactics.get(ta, ()):
            if rpid not in merged_cands:
                merged_cands.append(rpid)
        if not merged_cands:
            if ta in HIGH_PRIOR_TACTICS:
                merged_cands = list(sem_cands[: ta_evidence_limit * 2]) or list(non_term_confirmed[: ta_evidence_limit * 2])
            else:
                continue
        fallback = list(sem_cands)
        if ta in HIGH_PRIOR_TACTICS:
            fallback.extend(non_term_confirmed)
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
            rule_tactics=rule_tactics,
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
            for ta in hit.tactics:
                if ta in VALID_ATTACK_V19_TACTICS:
                    by_ta[ta].append((hit.score, pid))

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

    for ta in ("TA0002", "TA0001", "TA0003", "TA0112"):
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
        elif ta in {"TA0001", "TA0003", "TA0112"}:
            has_strong = any(
                events_by_id[pid].event_type in {"WinSec:4698", "WinSys:7045", "WinSec:4697", "WinSec:1102"}
                or (
                    events_by_id[pid].source_type == "syslog"
                    and events_by_id[pid].action.lower() == "sshd"
                    and ip_class(events_by_id[pid].src_ip) == "ext"
                )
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
