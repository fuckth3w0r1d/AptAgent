from __future__ import annotations

import contextlib
import json
import re
from datetime import UTC, datetime
from typing import Any

from submission_agent.parsers.auditd import is_auditd_line
from submission_agent.parsers.common import (
    clean_str,
    normalize_host,
    normalize_ip,
    normalize_pid,
    parse_iso_timestamp,
    parse_numeric_timestamp,
)
from submission_agent.schema import IndexedRef, NormalizedEvent

_SURICATA_FAST_RE = re.compile(
    r"^(\d{2}/\d{2}/\d{4}-\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+\[\*\*\]\s+\[(\d+:\d+:\d+)\]\s+(.+?)\s+\[\*\*\]"
    r"(?:\s+\[Classification:\s*([^\]]+)\])?(?:\s+\[Priority:\s*(\d+)\])?\s+\{([A-Za-z0-9_-]+)\}\s+"
    r"([^\s:]+)(?::(\d+))?\s*->\s*([^\s:]+)(?::(\d+))?"
)
_APACHE_ERR_RE = re.compile(
    r"^\[([A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+\d{4})\]\s+"
    r"\[([^\]]+)\]\s+(?:\[pid\s+(\d+)[^\]]*\]\s+)?(?:\[client\s+([^\]:\s]+)(?::(\d+))?\]\s+)?(.*)$"
)
_NGINX_ERR_RE = re.compile(
    r"^(\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+\[(\w+)\]\s+(\d+)#\d+:\s*(.*)$"
)
_CLF_WEB_RE = re.compile(
    r'^(\S+)\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(.+?)(?:\s+HTTP/\d(?:\.\d)?)?"\s+(\d{3})\s+'
)
_MITRE_TACTIC_NAME_TO_ID = {
    "reconnaissance": "TA0043",
    "resource development": "TA0042",
    "initial access": "TA0001",
    "execution": "TA0002",
    "persistence": "TA0003",
    "privilege escalation": "TA0004",
    "defense evasion": "TA0005",
    "credential access": "TA0006",
    "discovery": "TA0007",
    "lateral movement": "TA0008",
    "collection": "TA0009",
    "command and control": "TA0011",
    "exfiltration": "TA0010",
    "impact": "TA0040",
    "impair defenses": "TA0112",
}
_SYSLOG_PREFIX_RE = re.compile(
    r"^(?:<\d+>\d*\s+)?(?:\d{4}-\d{2}-\d{2}T\S+|[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+\S+\s+"
)
_KV_TOKEN_RE = re.compile(r'([A-Za-z_][A-Za-z0-9_.-]{1,32})=("([^"]*)"|([^\s,;]+))')
_IIS_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+")


def sniff_log_format(filepath: str, sample_lines: list[str]) -> str:
    head = [ln.strip() for ln in sample_lines if ln and ln.strip()][:16]
    if not head:
        return "syslog"
    for ln in head:
        if ln.startswith("#Fields:") or ln.startswith("#Software: Microsoft Internet Information Services"):
            return "iis_w3c"
    has_zeek_fields = False
    has_zeek_types = False
    for ln in head:
        if ln.startswith("#separator"):
            return "zeek_tsv"
        if ln.startswith("#fields"):
            has_zeek_fields = True
        elif ln.startswith("#types"):
            has_zeek_types = True
    if has_zeek_fields and has_zeek_types:
        return "zeek_tsv"
    data_lines = [ln for ln in head if not ln.startswith(("#", "//", ";"))]
    if not data_lines:
        return "syslog"
    for ln in data_lines:
        if is_auditd_line(ln):
            return "auditd"
        if _SURICATA_FAST_RE.match(ln):
            return "suricata_fast"
        if ln.startswith("{") and ln.endswith("}"):
            try:
                obj = json.loads(ln)
                if isinstance(obj, dict):
                    if "rule" in obj and ("agent" in obj or "full_log" in obj or "manager" in obj):
                        return "wazuh_json"
                    if "event_type" in obj and ("alert" in obj or "src_ip" in obj or "dest_ip" in obj):
                        return "suricata_eve"
                    if "ts" in obj and any(k in obj for k in ("id.orig_h", "id.resp_h", "conn_uids", "uid")):
                        return "zeek_json"
                    if "object" in obj or "properties" in obj or "timestamp_ms" in obj:
                        return "ecar_json"
                    return "jsonl_generic"
            except json.JSONDecodeError:
                pass
        if _CLF_WEB_RE.match(ln):
            return "web_access"
        if _IIS_DATE_RE.match(ln) and any(m in ln for m in (" GET ", " POST ", " PUT ", " HEAD ", " OPTIONS ")):
            return "iis_w3c"
        if _APACHE_ERR_RE.match(ln) or _NGINX_ERR_RE.match(ln):
            return "apache_error"
        if _SYSLOG_PREFIX_RE.match(ln):
            return "syslog"
    if "audit" in filepath.lower() and any(is_auditd_line(ln) for ln in data_lines):
        return "auditd"
    if len(_KV_TOKEN_RE.findall(data_lines[0])) >= 3:
        return "kv_generic"
    return "syslog"


def parse_iis_fields_header(line: str) -> list[str] | None:
    stripped = line.strip()
    if stripped.startswith("#Fields:"):
        cols = stripped[len("#Fields:") :].strip().split()
        return [c.lower() for c in cols] if cols else None
    return None


def parse_iis_w3c_record(
    ref: IndexedRef,
    raw: dict[str, Any],
    *,
    fields: list[str] | None = None,
) -> NormalizedEvent:
    line = str(raw.get("raw_text", "")).strip()
    host = normalize_host("", ref.filepath)
    if not line or line.startswith("#"):
        return NormalizedEvent(
            physical_id=ref.physical_id,
            filepath=ref.filepath,
            linenumber=ref.linenumber,
            source_type="web_access",
            host=host,
            event_type="web:comment",
            summary=line[:240],
        )

    parts = line.split()
    cols = fields or [
        "date",
        "time",
        "s-ip",
        "cs-method",
        "cs-uri-stem",
        "cs-uri-query",
        "s-port",
        "cs-username",
        "c-ip",
        "cs(user-agent)",
        "sc-status",
    ]
    row: dict[str, str] = {}
    for idx, col in enumerate(cols):
        if idx < len(parts):
            val = parts[idx]
            row[col] = "" if val == "-" else val

    ts_val: float | None = None
    d_str = row.get("date", "")
    t_str = row.get("time", "")
    if d_str and t_str:
        ts_val = parse_iso_timestamp(f"{d_str}T{t_str}Z")

    method = (row.get("cs-method") or "GET").upper()
    stem = row.get("cs-uri-stem") or "/"
    query = row.get("cs-uri-query") or ""
    url = f"{stem}?{query}" if query else stem
    src_ip = normalize_ip(row.get("c-ip"))
    dst_ip = normalize_ip(row.get("s-ip"))
    dst_port = clean_str(row.get("s-port"))
    status_code = clean_str(row.get("sc-status"))
    user = clean_str(row.get("cs-username"))
    ua = clean_str(row.get("cs(user-agent)")).replace("+", " ")
    resp_bytes = clean_str(row.get("sc-bytes"))

    extra: dict[str, Any] = {}
    if status_code:
        extra["status_code"] = status_code
    if ua:
        extra["user_agent"] = ua
    if resp_bytes:
        extra["resp_bytes"] = resp_bytes

    return NormalizedEvent(
        physical_id=ref.physical_id,
        filepath=ref.filepath,
        linenumber=ref.linenumber,
        source_type="web_access",
        timestamp=ts_val,
        host=host,
        event_type=f"web:{method}",
        action=status_code,
        user=user,
        src_ip=src_ip,
        dst_ip=dst_ip,
        dst_port=dst_port,
        url=url,
        summary=f"web:{method} {url} status={status_code or '-'} src={src_ip or '-'} ua={ua or '-'}",
        extra=extra,
    )


def parse_suricata_fast_record(ref: IndexedRef, raw: dict[str, Any]) -> NormalizedEvent:
    line = str(raw.get("raw_text", "")).strip()
    host = normalize_host("", ref.filepath)
    m = _SURICATA_FAST_RE.match(line)
    if not m:
        return NormalizedEvent(
            physical_id=ref.physical_id,
            filepath=ref.filepath,
            linenumber=ref.linenumber,
            source_type="ids_alert",
            host=host,
            event_type="suricata:alert",
            summary=line[:320],
        )
    ts_str, sid, msg, cls_name, prio, proto, src_ip, src_p, dst_ip, dst_p = m.groups()
    ts_val: float | None = None
    for fmt in ("%m/%d/%Y-%H:%M:%S.%f", "%m/%d/%Y-%H:%M:%S"):
        try:
            ts_val = datetime.strptime(ts_str, fmt).replace(tzinfo=UTC).timestamp()
            break
        except ValueError:
            continue
    norm_src = normalize_ip(src_ip)
    norm_dst = normalize_ip(dst_ip)
    extra: dict[str, Any] = {"sid": sid, "proto": proto}
    if cls_name:
        extra["classification"] = cls_name.strip()
    if prio:
        extra["priority"] = int(prio)
    return NormalizedEvent(
        physical_id=ref.physical_id,
        filepath=ref.filepath,
        linenumber=ref.linenumber,
        source_type="ids_alert",
        timestamp=ts_val,
        host=host,
        event_type="suricata:alert",
        action=sid,
        src_ip=norm_src,
        src_port=clean_str(src_p),
        dst_ip=norm_dst,
        dst_port=clean_str(dst_p),
        summary=f"suricata[{sid}] {msg.strip()} | {norm_src}:{src_p or '-'}->{norm_dst}:{dst_p or '-'}",
        extra=extra,
    )


def parse_wazuh_json_record(ref: IndexedRef, raw: dict[str, Any]) -> NormalizedEvent:
    raw_text = str(raw.get("raw_text", "")).strip()
    obj = raw if "rule" in raw else None
    if obj is None and raw_text:
        try:
            parsed = json.loads(raw_text)
            if isinstance(parsed, dict):
                obj = parsed
        except json.JSONDecodeError:
            obj = None
    if not isinstance(obj, dict):
        return NormalizedEvent(
            physical_id=ref.physical_id,
            filepath=ref.filepath,
            linenumber=ref.linenumber,
            source_type="ids_alert",
            host=normalize_host("", ref.filepath),
            event_type="wazuh:alert",
            summary=raw_text[:320],
        )

    rule = obj.get("rule") if isinstance(obj.get("rule"), dict) else {}
    agent = obj.get("agent") if isinstance(obj.get("agent"), dict) else {}
    data = obj.get("data") if isinstance(obj.get("data"), dict) else {}
    ts_val = parse_iso_timestamp(str(obj.get("timestamp") or ""))
    host = normalize_host(str(agent.get("name") or ""), ref.filepath)
    rule_id = clean_str(rule.get("id"))
    rule_desc = clean_str(rule.get("description"))
    full_log = clean_str(obj.get("full_log"))
    src_ip = normalize_ip(data.get("srcip") or data.get("src_ip"))
    agent_ip = normalize_ip(agent.get("ip"))
    dst_ip = normalize_ip(data.get("dstip") or data.get("dst_ip"))
    user = clean_str(data.get("srcuser") or data.get("dstuser") or data.get("user"))
    audit_obj = data.get("audit")
    execve_obj = audit_obj.get("execve") if isinstance(audit_obj, dict) else None
    execve_cmd = ""
    if isinstance(execve_obj, dict):
        arg_items: list[tuple[int, str]] = []
        for k, v in execve_obj.items():
            if k.startswith("a") and k[1:].isdigit() and v not in (None, ""):
                arg_items.append((int(k[1:]), str(v)))
        if arg_items:
            arg_items.sort(key=lambda item: item[0])
            execve_cmd = " ".join(v for _, v in arg_items)
    win_obj = data.get("win") if isinstance(data.get("win"), dict) else {}
    win_sys = win_obj.get("system") if isinstance(win_obj.get("system"), dict) else {}
    win_ed = win_obj.get("eventdata") if isinstance(win_obj.get("eventdata"), dict) else {}
    win_cmd = clean_str(win_ed.get("commandLine") or win_ed.get("CommandLine"))
    win_img = clean_str(win_ed.get("image") or win_ed.get("Image") or win_ed.get("newProcessName"))
    win_pimg = clean_str(win_ed.get("parentImage") or win_ed.get("ParentImage"))
    win_user = clean_str(win_ed.get("targetUserName") or win_ed.get("subjectUserName"))
    win_eid = clean_str(win_sys.get("eventID"))
    cmd = clean_str(data.get("command") or execve_cmd or win_cmd)
    if not user and win_user:
        user = win_user
    extra: dict[str, Any] = {}
    if agent_ip:
        extra["agent_ip"] = agent_ip
    if rule_id:
        extra["rule_id"] = rule_id
    if rule.get("level") is not None:
        extra["rule_level"] = rule.get("level")
    raw_mitre = rule.get("mitre")
    if isinstance(raw_mitre, dict):
        extra["mitre"] = raw_mitre
        tactics_out: list[str] = []
        ids_out: list[str] = []
        raw_t = raw_mitre.get("tactic")
        raw_t_items = raw_t if isinstance(raw_t, list) else ([raw_t] if raw_t else [])
        for item in raw_t_items:
            s_val = str(item or "").strip()
            if not s_val:
                continue
            mapped = _MITRE_TACTIC_NAME_TO_ID.get(s_val.lower())
            if mapped and mapped not in tactics_out:
                tactics_out.append(mapped)
            else:
                for tok in re.findall(r"TA\d{4}", s_val.upper()):
                    if tok not in tactics_out:
                        tactics_out.append(tok)
        raw_ids = raw_mitre.get("id")
        raw_id_items = raw_ids if isinstance(raw_ids, list) else ([raw_ids] if raw_ids else [])
        for item in raw_id_items:
            s_val = str(item or "").strip().upper()
            if s_val and s_val not in ids_out:
                ids_out.append(s_val)
            for tok in re.findall(r"TA\d{4}", s_val):
                if tok not in tactics_out:
                    tactics_out.append(tok)
        if tactics_out:
            extra["mitre_tactics"] = tactics_out
        if ids_out:
            extra["mitre_ids"] = ids_out
    elif isinstance(raw_mitre, (list, str)):
        extra["mitre"] = raw_mitre
    if full_log:
        extra["full_log"] = full_log[:600]
    summary = f"wazuh[{rule_id or '-'}] {rule_desc}" + (f" | {full_log[:180]}" if full_log else "")
    return NormalizedEvent(
        physical_id=ref.physical_id,
        filepath=ref.filepath,
        linenumber=ref.linenumber,
        source_type="ids_alert",
        timestamp=ts_val,
        host=host,
        event_type=f"wazuh:{rule_id}" if rule_id else "wazuh:alert",
        action=rule_id or win_eid,
        user=user,
        image_path=win_img,
        parent_image=win_pimg,
        src_ip=src_ip,
        dst_ip=dst_ip,
        command_line=cmd,
        summary=summary[:360],
        extra=extra,
    )


def parse_suricata_eve_record(ref: IndexedRef, raw: dict[str, Any]) -> NormalizedEvent:
    obj = raw
    if "raw_text" in raw and len(raw) == 1:
        try:
            parsed = json.loads(str(raw["raw_text"]))
            if isinstance(parsed, dict):
                obj = parsed
        except json.JSONDecodeError:
            obj = {}
    ts_val = parse_iso_timestamp(str(obj.get("timestamp") or ""))
    if ts_val is None:
        ts_val = parse_numeric_timestamp(obj.get("ts"))
    host = normalize_host(str(obj.get("host") or obj.get("sensor") or ""), ref.filepath)
    src_ip = normalize_ip(obj.get("src_ip"))
    dst_ip = normalize_ip(obj.get("dest_ip") or obj.get("dst_ip"))
    src_port = clean_str(obj.get("src_port"))
    dst_port = clean_str(obj.get("dest_port") or obj.get("dst_port"))
    raw_eve_type = clean_str(obj.get("event_type")).lower()
    alert = obj.get("alert") if isinstance(obj.get("alert"), dict) else {}
    is_alert = raw_eve_type == "alert" or bool(alert)
    eve_type = raw_eve_type or ("alert" if is_alert else "event")
    if is_alert:
        source_type = "ids_alert"
    elif eve_type in {"flow", "netflow"}:
        source_type = "suricata_flow"
    else:
        source_type = f"suricata_{eve_type}"
    sig = clean_str(alert.get("signature"))
    sid = clean_str(alert.get("signature_id"))
    cat = clean_str(alert.get("category"))
    sev = alert.get("severity")
    http_obj = obj.get("http") if isinstance(obj.get("http"), dict) else {}
    dns_obj = obj.get("dns") if isinstance(obj.get("dns"), dict) else {}
    tls_obj = obj.get("tls") if isinstance(obj.get("tls"), dict) else {}
    flow_obj = obj.get("flow") if isinstance(obj.get("flow"), dict) else {}
    domain = clean_str(http_obj.get("hostname") or dns_obj.get("rrname") or tls_obj.get("sni"))
    url = clean_str(http_obj.get("url"))
    extra: dict[str, Any] = {"proto": clean_str(obj.get("proto"))}
    if sid:
        extra["sid"] = sid
    if cat:
        extra["classification"] = cat
    if sev is not None:
        with contextlib.suppress(TypeError, ValueError):
            extra["priority"] = int(sev)
    if http_obj.get("http_user_agent"):
        extra["user_agent"] = clean_str(http_obj.get("http_user_agent"))
    if http_obj.get("status") is not None:
        extra["status_code"] = http_obj.get("status")
    if flow_obj.get("bytes_toserver") is not None:
        extra["orig_bytes"] = flow_obj.get("bytes_toserver")
    if flow_obj.get("bytes_toclient") is not None:
        extra["resp_bytes"] = flow_obj.get("bytes_toclient")
    msg = sig or f"suricata:{eve_type}"
    return NormalizedEvent(
        physical_id=ref.physical_id,
        filepath=ref.filepath,
        linenumber=ref.linenumber,
        source_type=source_type,
        timestamp=ts_val,
        host=host,
        event_type=f"suricata:{eve_type}",
        action=sid or clean_str(http_obj.get("http_method")) or eve_type,
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        domain=domain,
        url=url,
        uid=clean_str(obj.get("flow_id")),
        summary=f"suricata[{sid or eve_type}] {msg} | {src_ip}:{src_port or '-'}->{dst_ip}:{dst_port or '-'}"[:360],
        extra=extra,
    )


def parse_apache_error_record(ref: IndexedRef, raw: dict[str, Any]) -> NormalizedEvent:
    line = str(raw.get("raw_text", "")).strip()
    host = normalize_host("", ref.filepath)
    m_ap = _APACHE_ERR_RE.match(line)
    if m_ap:
        ts_str, mod_lvl, pid, client_ip, client_p, msg = m_ap.groups()
        ts_val: float | None = None
        for fmt in ("%a %b %d %H:%M:%S.%f %Y", "%a %b %d %H:%M:%S %Y"):
            try:
                ts_val = datetime.strptime(ts_str, fmt).replace(tzinfo=UTC).timestamp()
                break
            except ValueError:
                continue
        return NormalizedEvent(
            physical_id=ref.physical_id,
            filepath=ref.filepath,
            linenumber=ref.linenumber,
            source_type="web_error",
            timestamp=ts_val,
            host=host,
            event_type="web:error",
            action=clean_str(mod_lvl),
            pid=clean_str(pid),
            src_ip=normalize_ip(client_ip),
            src_port=clean_str(client_p),
            summary=f"web_error[{mod_lvl}] {msg.strip()}"[:320],
        )
    m_ng = _NGINX_ERR_RE.match(line)
    if m_ng:
        ts_str, level, pid, msg = m_ng.groups()
        try:
            ts_val = datetime.strptime(ts_str, "%Y/%m/%d %H:%M:%S").replace(tzinfo=UTC).timestamp()
        except ValueError:
            ts_val = None
        return NormalizedEvent(
            physical_id=ref.physical_id,
            filepath=ref.filepath,
            linenumber=ref.linenumber,
            source_type="web_error",
            timestamp=ts_val,
            host=host,
            event_type="web:error",
            action=level,
            pid=pid,
            summary=f"web_error[{level}] {msg.strip()}"[:320],
        )
    return NormalizedEvent(
        physical_id=ref.physical_id,
        filepath=ref.filepath,
        linenumber=ref.linenumber,
        source_type="web_error",
        host=host,
        event_type="web:error",
        summary=line[:320],
    )


def parse_generic_jsonl_record(ref: IndexedRef, raw: dict[str, Any]) -> NormalizedEvent:
    obj = raw
    if "raw_text" in raw and len(raw) == 1:
        try:
            parsed = json.loads(str(raw["raw_text"]))
            if isinstance(parsed, dict):
                obj = parsed
        except json.JSONDecodeError:
            pass
    ts_raw = obj.get("timestamp") or obj.get("@timestamp") or obj.get("ts") or obj.get("time")
    ts_val = parse_numeric_timestamp(ts_raw)
    host = normalize_host(str(obj.get("host") or obj.get("hostname") or obj.get("computer") or ""), ref.filepath)
    evt_type = clean_str(obj.get("event_type") or obj.get("type") or obj.get("event") or "jsonl")
    user = clean_str(obj.get("user") or obj.get("username") or obj.get("principal"))
    cmd = clean_str(obj.get("command_line") or obj.get("cmd") or obj.get("command"))
    img = clean_str(obj.get("image") or obj.get("image_path") or obj.get("process"))
    tgt = clean_str(obj.get("target_path") or obj.get("file_path") or obj.get("path"))
    src_ip = normalize_ip(obj.get("src_ip") or obj.get("client_ip") or obj.get("source_ip"))
    dst_ip = normalize_ip(obj.get("dst_ip") or obj.get("dest_ip") or obj.get("remote_ip"))
    msg = clean_str(obj.get("message") or obj.get("msg") or obj.get("description"))
    summary = msg or cmd or tgt or json.dumps(obj, ensure_ascii=False)[:280]
    return NormalizedEvent(
        physical_id=ref.physical_id,
        filepath=ref.filepath,
        linenumber=ref.linenumber,
        source_type="structured_json",
        timestamp=ts_val,
        host=host,
        event_type=evt_type,
        action=clean_str(obj.get("action") or obj.get("level")),
        user=user,
        pid=normalize_pid(obj.get("pid")),
        image_path=img,
        command_line=cmd,
        target_path=tgt,
        src_ip=src_ip,
        dst_ip=dst_ip,
        domain=clean_str(obj.get("domain") or obj.get("query")),
        url=clean_str(obj.get("url") or obj.get("uri")),
        summary=summary[:360],
    )


def parse_kv_text_record(ref: IndexedRef, raw: dict[str, Any]) -> NormalizedEvent:
    line = str(raw.get("raw_text", "")).strip()
    kv = {m.group(1).lower(): (m.group(3) if m.group(3) is not None else (m.group(4) or "")) for m in _KV_TOKEN_RE.finditer(line)}
    ts_val = parse_iso_timestamp(kv.get("timestamp") or kv.get("ts") or kv.get("time") or "")
    host = normalize_host(kv.get("host") or kv.get("hostname") or "", ref.filepath)
    return NormalizedEvent(
        physical_id=ref.physical_id,
        filepath=ref.filepath,
        linenumber=ref.linenumber,
        source_type="kv_log",
        timestamp=ts_val,
        host=host,
        event_type=kv.get("event_type") or kv.get("type") or "kv_log",
        action=kv.get("action") or "",
        user=clean_str(kv.get("user") or kv.get("username")),
        pid=normalize_pid(kv.get("pid")),
        image_path=clean_str(kv.get("exe") or kv.get("image")),
        command_line=clean_str(kv.get("cmd") or kv.get("command")),
        target_path=clean_str(kv.get("path") or kv.get("file")),
        src_ip=normalize_ip(kv.get("src") or kv.get("src_ip")),
        dst_ip=normalize_ip(kv.get("dst") or kv.get("dst_ip")),
        summary=line[:340],
    )
