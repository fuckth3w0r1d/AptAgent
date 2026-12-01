from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from submission_agent.parsers.common import (
    clean_str,
    normalize_host,
    normalize_ip,
    parse_clf_timestamp,
    parse_iso_timestamp,
    parse_rfc3164_timestamp,
)
from submission_agent.schema import IndexedRef, NormalizedEvent

_RFC5424_RE = re.compile(
    r"^(?:<\d+>\d*\s+)?(\d{4}-\d{2}-\d{2}T\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+\S+\s+\S+\s+(.*)$"
)
_RFC3164_RE = re.compile(
    r"^(?:<\d+>)?([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^\s\[:]+)(?:\[(\d+)\])?:\s*(.*)$"
)
_WEB_LOG_RE = re.compile(
    r'^(\S+)\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(\S+)\s+[^"]*"\s+(\d{3})\s+(\S+)(?:\s+"([^"]*)"\s+"([^"]*)")?'
)
_SQUID_LOG_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\S+)(?:\s+[+-]\d{4})?\s+(\S+)\s+([A-Z_]+)/(\d{3})\s+(\d+)\s+([A-Z]+)\s+(\S+)\s+(\S+)\s+(\S+)"
)
_SYSLOG_PAM_USER_RE = re.compile(r"\bsession\s+(?:opened|closed)\s+for\s+user\s+([A-Za-z0-9._-]+)", re.IGNORECASE)
_SYSLOG_LOGIND_USER_RE = re.compile(r"\bNew\s+session\s+(\S+)\s+of\s+user\s+([A-Za-z0-9._-]+)", re.IGNORECASE)
_SYSLOG_SSHD_AUTH_RE = re.compile(
    r"\b(Accepted|Failed)\s+\S+\s+for\s+(?:invalid\s+user\s+)?([A-Za-z0-9._-]+)\s+from\s+([^\s]+)(?:\s+port\s+(\d+))?",
    re.IGNORECASE,
)
_SYSLOG_SUDO_RE = re.compile(
    r"^\s*([A-Za-z0-9._-]+)\s*:\s*.*?(?:USER=([A-Za-z0-9._-]+)\s*;\s*)?COMMAND=(.+)$",
    re.IGNORECASE,
)
_SYSLOG_SU_RE = re.compile(r"\b(?:Successful|FAILED)\s+su\s+for\s+([A-Za-z0-9._-]+)", re.IGNORECASE)
_SYSLOG_CRON_RE = re.compile(r"^\(([A-Za-z0-9._-]+)\)\s+CMD\s+\((.+)\)\s*$")
_SYSLOG_USERMOD_RE = re.compile(
    r"\b(?:new\s+user|add\s+user|changed\s+user)\s*:\s*name=([A-Za-z0-9._-]+)",
    re.IGNORECASE,
)
_AUDIT_HEAD_RE = re.compile(r"^type=([A-Z0-9_]+)\s+msg=audit\((\d+(?:\.\d+)?):(\d+)\):\s*(.*)$")
_AUDIT_KV_RE = re.compile(r'\b([A-Za-z0-9_]+)=("[^"]*"|\S+)')
_HEX_ARG_RE = re.compile(r"^[0-9A-Fa-f]{4,}$")


def _decode_audit_value(raw_val: str, *, allow_hex: bool = False) -> str:
    if len(raw_val) >= 2 and raw_val[0] == '"' and raw_val[-1] == '"':
        return raw_val[1:-1]
    if allow_hex and len(raw_val) % 2 == 0 and _HEX_ARG_RE.fullmatch(raw_val):
        try:
            decoded = bytes.fromhex(raw_val).decode("utf-8", errors="replace").replace("\x00", " ").strip()
            if decoded and sum(c.isprintable() or c.isspace() for c in decoded) / len(decoded) >= 0.85:
                return " ".join(decoded.split())
        except ValueError:
            pass
    return raw_val


def parse_auditd_record(ref: IndexedRef, raw: dict[str, Any]) -> NormalizedEvent:
    line = str(raw.get("raw_text", "")).strip()
    host = normalize_host("", ref.filepath)
    m = _AUDIT_HEAD_RE.match(line)
    if not m:
        return parse_syslog_record(ref, raw)

    rec_type, ts_str, serial, body = m.groups()
    try:
        timestamp: float | None = float(ts_str)
    except ValueError:
        timestamp = None

    kv: dict[str, str] = {}
    for k, v in _AUDIT_KV_RE.findall(body):
        if k not in kv:
            kv[k] = v

    uid = f"audit:{serial}"
    pid = clean_str(kv.get("pid", ""))
    ppid = clean_str(kv.get("ppid", ""))
    image_path = clean_str(_decode_audit_value(kv["exe"])) if "exe" in kv else ""
    target_path = clean_str(_decode_audit_value(kv["name"], allow_hex=True)) if "name" in kv else ""
    src_ip = normalize_ip(_decode_audit_value(kv["addr"])) if "addr" in kv else ""
    user = clean_str(
        _decode_audit_value(kv["acct"])
        if "acct" in kv
        else (kv.get("AUID") or kv.get("UID") or kv.get("uid") or "")
    )
    if user.lower() in {"unset", "4294967295", "?"}:
        user = ""

    command_line = ""
    if rec_type == "EXECVE":
        arg_items: list[tuple[int, str]] = []
        for k, v in kv.items():
            if len(k) >= 2 and k[0] == "a" and k[1:].isdigit():
                arg_items.append((int(k[1:]), _decode_audit_value(v, allow_hex=True)))
        arg_items.sort(key=lambda item: item[0])
        if arg_items:
            command_line = " ".join(val for _, val in arg_items if val)[:1200]
            if not image_path and arg_items[0][1]:
                image_path = arg_items[0][1]
    elif rec_type == "PROCTITLE" and "proctitle" in kv:
        command_line = _decode_audit_value(kv["proctitle"], allow_hex=True)[:1200]
    elif "cmd" in kv:
        command_line = _decode_audit_value(kv["cmd"], allow_hex=True)[:1200]

    extra: dict[str, Any] = {"audit_type": rec_type, "audit_serial": serial}
    for key in ("syscall", "comm", "success", "exit", "auid", "euid", "key", "cwd", "nametype"):
        if key in kv:
            val = clean_str(_decode_audit_value(kv[key], allow_hex=(key in {"cwd", "comm"})))
            if val and val != "(null)":
                extra[key] = val

    detail = command_line or target_path or image_path or body[:220]
    summary = f"auditd:{rec_type} | {detail}" if detail else f"auditd:{rec_type}"

    return NormalizedEvent(
        physical_id=ref.physical_id,
        filepath=ref.filepath,
        linenumber=ref.linenumber,
        source_type="auditd",
        timestamp=timestamp,
        host=host,
        event_type=f"auditd:{rec_type}",
        action=rec_type,
        user=user,
        pid=pid,
        ppid=ppid,
        image_path=image_path,
        command_line=command_line,
        target_path=target_path,
        src_ip=src_ip,
        uid=uid,
        summary=summary,
        extra=extra,
    )


def parse_syslog_record(ref: IndexedRef, raw: dict[str, Any]) -> NormalizedEvent:
    line = str(raw.get("raw_text", ""))
    if line.startswith("type=") and " msg=audit(" in line:
        return parse_auditd_record(ref, raw)

    timestamp: float | None = None
    host = normalize_host("", ref.filepath)
    program = ""
    pid = ""
    message = line

    m5424 = _RFC5424_RE.match(line)
    if m5424:
        ts_str, raw_host, prog, raw_pid, msg = m5424.groups()
        timestamp = parse_iso_timestamp(ts_str)
        host = normalize_host(raw_host, ref.filepath)
        program = clean_str(prog)
        pid = clean_str(raw_pid)
        message = msg.strip()
    else:
        m3164 = _RFC3164_RE.match(line)
        if m3164:
            ts_str, raw_host, prog, raw_pid, msg = m3164.groups()
            timestamp = parse_rfc3164_timestamp(ts_str)
            host = normalize_host(raw_host, ref.filepath)
            program = clean_str(prog)
            pid = clean_str(raw_pid)
            message = msg.strip()

    user = ""
    src_ip = ""
    src_port = ""
    command_line = ""
    extra: dict[str, Any] = {}
    prog_low = program.lower()

    m_sshd = _SYSLOG_SSHD_AUTH_RE.search(message)
    if m_sshd:
        outcome, user, raw_ip, raw_port = m_sshd.groups()
        src_ip = normalize_ip(raw_ip)
        src_port = clean_str(raw_port)
        extra["auth_outcome"] = outcome.lower()
    elif (m_pam := _SYSLOG_PAM_USER_RE.search(message)) is not None:
        user = clean_str(m_pam.group(1))
    elif (m_logind := _SYSLOG_LOGIND_USER_RE.search(message)) is not None:
        extra["session_id"] = clean_str(m_logind.group(1))
        user = clean_str(m_logind.group(2)).rstrip(".")
    elif (m_sudo := _SYSLOG_SUDO_RE.search(message)) is not None:
        user = clean_str(m_sudo.group(1))
        target_user = clean_str(m_sudo.group(2))
        if target_user:
            extra["target_user"] = target_user
        command_line = clean_str(m_sudo.group(3))
    elif (m_cron := _SYSLOG_CRON_RE.search(message)) is not None:
        user = clean_str(m_cron.group(1))
        command_line = clean_str(m_cron.group(2))
    elif (m_su := _SYSLOG_SU_RE.search(message)) is not None:
        user = clean_str(m_su.group(1))
    elif (m_umod := _SYSLOG_USERMOD_RE.search(message)) is not None:
        user = clean_str(m_umod.group(1))

    if not command_line and prog_low in {"sudo", "cron", "bash", "sh", "sshd"}:
        command_line = message

    return NormalizedEvent(
        physical_id=ref.physical_id,
        filepath=ref.filepath,
        linenumber=ref.linenumber,
        source_type="syslog",
        timestamp=timestamp,
        host=host,
        event_type=f"syslog:{program}" if program else "syslog",
        action=program,
        user=user,
        pid=pid,
        command_line=command_line,
        src_ip=src_ip,
        src_port=src_port,
        summary=f"syslog:{program} | {message}" if program else message,
        extra=extra,
    )


def parse_web_access_record(ref: IndexedRef, raw: dict[str, Any]) -> NormalizedEvent:
    line = str(raw.get("raw_text", ""))
    host = normalize_host("", ref.filepath)
    m = _WEB_LOG_RE.match(line)
    if m:
        client_ip, user, ts_str, method, uri, status_code, resp_bytes, referer, user_agent = m.groups()
        timestamp = parse_clf_timestamp(ts_str)
        extra: dict[str, Any] = {
            "status_code": status_code,
            "resp_bytes": resp_bytes,
        }
        if referer and referer != "-":
            extra["referer"] = referer
        if user_agent and user_agent != "-":
            extra["user_agent"] = user_agent

        norm_ip = normalize_ip(client_ip)
        return NormalizedEvent(
            physical_id=ref.physical_id,
            filepath=ref.filepath,
            linenumber=ref.linenumber,
            source_type="web_access",
            timestamp=timestamp,
            host=host,
            event_type=f"web:{method}",
            action=status_code,
            user=clean_str(user),
            src_ip=norm_ip,
            url=uri,
            summary=f"web:{method} {uri} status={status_code} src={norm_ip} ua={user_agent or '-'}",
            extra=extra,
        )

    ms = _SQUID_LOG_RE.match(line)
    if ms:
        ts_str, client_ip, cache_res, status_code, resp_bytes, method, target_url, user, peer = ms.groups()
        timestamp = parse_iso_timestamp(ts_str)
        norm_src = normalize_ip(client_ip)
        dst_ip = normalize_ip(peer.split("/", 1)[1]) if "/" in peer else ""
        domain = target_url.split("://")[-1].split("/", 1)[0].split(":", 1)[0]
        dst_port = target_url.rsplit(":", 1)[1] if ":" in target_url and target_url.rsplit(":", 1)[1].isdigit() else ""
        return NormalizedEvent(
            physical_id=ref.physical_id,
            filepath=ref.filepath,
            linenumber=ref.linenumber,
            source_type="web_access",
            timestamp=timestamp,
            host=host,
            event_type=f"web:{method}",
            action=status_code,
            user=clean_str(user),
            src_ip=norm_src,
            dst_ip=dst_ip,
            dst_port=dst_port,
            domain=clean_str(domain),
            url=target_url,
            summary=f"proxy:{method} {target_url} status={status_code} src={norm_src} dst={dst_ip or '-'}",
            extra={"status_code": status_code, "resp_bytes": resp_bytes, "cache_result": cache_res},
        )

    return NormalizedEvent(
        physical_id=ref.physical_id,
        filepath=ref.filepath,
        linenumber=ref.linenumber,
        source_type="web_access",
        host=host,
        event_type="web_access",
        summary=line,
    )


def parse_bash_history_record(ref: IndexedRef, raw: dict[str, Any]) -> NormalizedEvent:
    command = str(raw.get("raw_text", "")).strip()
    ts_val = raw.get("timestamp")
    timestamp = float(ts_val) if isinstance(ts_val, (int, float)) else None
    fname = Path(ref.filepath).name
    user = fname[: -len(".bash_history")] if fname.endswith(".bash_history") else ""

    return NormalizedEvent(
        physical_id=ref.physical_id,
        filepath=ref.filepath,
        linenumber=ref.linenumber,
        source_type="bash_history",
        timestamp=timestamp,
        host=normalize_host("", ref.filepath),
        event_type="bash_history",
        action="EXEC",
        user=user,
        command_line=command,
        summary=f"bash({user or 'unknown'}) | {command}",
    )


def parse_text_fallback(ref: IndexedRef, raw: dict[str, Any]) -> NormalizedEvent:
    text = str(raw.get("raw_text", raw))
    return NormalizedEvent(
        physical_id=ref.physical_id,
        filepath=ref.filepath,
        linenumber=ref.linenumber,
        source_type="text",
        host=normalize_host("", ref.filepath),
        event_type="text",
        summary=text,
    )
