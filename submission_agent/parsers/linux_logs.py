from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from submission_agent.parsers.common import (
    clean_str,
    extract_host_alias,
    normalize_host,
    normalize_ip,
    parse_clf_timestamp,
    parse_iso_timestamp,
    parse_rfc3164_timestamp,
)
from submission_agent.schema import IndexedRef, NormalizedEvent

_RFC5424_RE = re.compile(
    r"^(?:<\d+>\d*\s+)?(\d{4}-\d{2}-\d{2}T\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+\S+\s+"
    r"(?:-|\[(?:\\.|[^\]\\])*\](?:\[(?:\\.|[^\]\\])*\]|\s+\[(?:\\.|[^\]\\])*[=@](?:\\.|[^\]\\])*\])*)\s*\ufeff?(.*)$"
)
_ISO_SYSLOG_RE = re.compile(
    r"^(?:<\d+>)?(\d{4}-\d{2}-\d{2}T\S+)\s+(\S+)\s+([^\s\[:]+)(?:\[(\d+)\])?:\s*(.*)$"
)
_RFC3164_RE = re.compile(
    r"^(?:<\d+>)?([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^\s\[:]+)(?:\[(\d+)\])?:\s*(.*)$"
)
_WEB_LOG_RE = re.compile(
    r'^(\S+)\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(.+?)(?:\s+HTTP/\d(?:\.\d)?)?"\s+(\d{3})\s+(\S+)(?:\s+"([^"]*)"\s+"([^"]*)")?'
)
_SYSLOG_PAM_USER_RE = re.compile(
    r"\bsession\s+(opened|closed)\s+for\s+user\s+([A-Za-z0-9._-]+)(?:\(uid=\d+\))?"
    r"(?:\s+by\s+([A-Za-z0-9._-]+)?(?:\(uid=(\d+)\))?)?",
    re.IGNORECASE,
)
_SYSLOG_LOGIND_USER_RE = re.compile(r"\bNew\s+session\s+(\S+)\s+of\s+user\s+([A-Za-z0-9._-]+)", re.IGNORECASE)
_SYSLOG_SSHD_AUTH_RE = re.compile(
    r"\b(Accepted|Failed)\s+\S+\s+for\s+(?:invalid\s+user\s+)?([A-Za-z0-9._-]+)\s+from\s+([^\s]+)(?:\s+port\s+(\d+))?",
    re.IGNORECASE,
)
_SYSLOG_SSHD_INVALID_USER_RE = re.compile(
    r"\bInvalid\s+user\s+([A-Za-z0-9._-]+)\s+from\s+([^\s]+)(?:\s+port\s+(\d+))?",
    re.IGNORECASE,
)
_SYSLOG_SUDO_RE = re.compile(
    r"^\s*([A-Za-z0-9._-]+)\s*:\s*.*?(?:USER=([A-Za-z0-9._-]+)\s*;\s*)?COMMAND=(.+)$",
    re.IGNORECASE,
)
_SYSLOG_SU_RE = re.compile(r"\b(?:Successful|FAILED)\s+su\s+for\s+([A-Za-z0-9._-]+)", re.IGNORECASE)
_SYSLOG_CRON_RE = re.compile(
    r"^\(([A-Za-z0-9._-]+)\)\s+(CMD|REPLACE|BEGIN\s+EDIT|END\s+EDIT|EDIT|RELOAD|DELETE)\s+\((.+)\)\s*$",
    re.IGNORECASE,
)
_SYSLOG_USERMOD_RE = re.compile(
    r"\b(?:new\s+user|add\s+user|changed\s+user)\s*:\s*name=([A-Za-z0-9._-]+)",
    re.IGNORECASE,
)
_BASH_HISTORY_NON_USER_DIRS = frozenset(
    {"bash_history", "home", "users", "logs", "log", "linux", "unix", "data"}
)


def _resolve_rfc3164_timestamp(
    ts_str: str,
    *,
    default_year: int,
    reference_ts: float | None,
) -> float | None:
    if reference_ts is None:
        return parse_rfc3164_timestamp(ts_str, default_year=default_year)
    ref_year = datetime.fromtimestamp(reference_ts, tz=UTC).year
    best_ts: float | None = None
    best_diff = float("inf")
    for cand_year in (ref_year - 1, ref_year, ref_year + 1):
        cand_ts = parse_rfc3164_timestamp(ts_str, default_year=cand_year)
        if cand_ts is None:
            continue
        diff = abs(cand_ts - reference_ts)
        if diff < best_diff:
            best_diff = diff
            best_ts = cand_ts
    return best_ts


def parse_syslog_record(
    ref: IndexedRef,
    raw: dict[str, Any],
    *,
    default_year: int = 2024,
    reference_ts: float | None = None,
) -> NormalizedEvent:
    line = str(raw.get("raw_text", ""))
    timestamp: float | None = None
    raw_host = ""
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
    elif (m_iso := _ISO_SYSLOG_RE.match(line)) is not None:
        ts_str, raw_host, prog, raw_pid, msg = m_iso.groups()
        timestamp = parse_iso_timestamp(ts_str)
        host = normalize_host(raw_host, ref.filepath)
        program = clean_str(prog)
        pid = clean_str(raw_pid)
        message = msg.strip()
    else:
        m3164 = _RFC3164_RE.match(line)
        if m3164:
            ts_str, raw_host, prog, raw_pid, msg = m3164.groups()
            timestamp = _resolve_rfc3164_timestamp(
                ts_str,
                default_year=default_year,
                reference_ts=reference_ts,
            )
            host = normalize_host(raw_host, ref.filepath)
            program = clean_str(prog)
            pid = clean_str(raw_pid)
            message = msg.strip()

    user = ""
    src_ip = ""
    src_port = ""
    session_id = ""
    command_line = ""
    extra: dict[str, Any] = {}
    host_alias = extract_host_alias(raw_host, host)
    if host_alias:
        extra["host_alias"] = host_alias
    prog_low = program.lower()

    m_sshd = _SYSLOG_SSHD_AUTH_RE.search(message)
    if m_sshd:
        outcome, user, raw_ip, raw_port = m_sshd.groups()
        src_ip = normalize_ip(raw_ip)
        src_port = clean_str(raw_port)
        extra["auth_outcome"] = outcome.lower()
    elif (m_inv := _SYSLOG_SSHD_INVALID_USER_RE.search(message)) is not None:
        user, raw_ip, raw_port = m_inv.groups()
        src_ip = normalize_ip(raw_ip)
        src_port = clean_str(raw_port)
        extra["auth_outcome"] = "failed"
        extra["invalid_user"] = True
    elif (m_pam := _SYSLOG_PAM_USER_RE.search(message)) is not None:
        pam_action, target_u, actor_u, actor_uid = m_pam.groups()
        extra["pam_action"] = pam_action.lower()
        target_u_clean = clean_str(target_u)
        actor_u_clean = clean_str(actor_u)
        user = target_u_clean
        if actor_u_clean:
            extra["actor_user"] = actor_u_clean
            if target_u_clean:
                extra["target_user"] = target_u_clean
        elif actor_uid:
            extra["actor_uid"] = actor_uid
    elif (m_logind := _SYSLOG_LOGIND_USER_RE.search(message)) is not None:
        session_id = clean_str(m_logind.group(1))
        extra["session_id"] = session_id
        user = clean_str(m_logind.group(2)).rstrip(".")
    elif (m_sudo := _SYSLOG_SUDO_RE.search(message)) is not None:
        user = clean_str(m_sudo.group(1))
        target_user = clean_str(m_sudo.group(2))
        if target_user:
            extra["target_user"] = target_user
        command_line = clean_str(m_sudo.group(3))
    elif (m_cron := _SYSLOG_CRON_RE.search(message)) is not None:
        user = clean_str(m_cron.group(1))
        cron_op = " ".join(m_cron.group(2).upper().split())
        cron_body = clean_str(m_cron.group(3))
        extra["cron_action"] = cron_op
        if cron_op == "CMD":
            command_line = cron_body
        else:
            command_line = f"{cron_op} ({cron_body})" if cron_body else cron_op
            if cron_body:
                extra["target_user"] = cron_body
    elif (m_su := _SYSLOG_SU_RE.search(message)) is not None:
        user = clean_str(m_su.group(1))
    elif (m_umod := _SYSLOG_USERMOD_RE.search(message)) is not None:
        user = clean_str(m_umod.group(1))

    if not command_line and prog_low in {"sudo", "cron", "crond", "crontab", "bash", "sh", "sshd"}:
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
        session_id=session_id,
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

    return NormalizedEvent(
        physical_id=ref.physical_id,
        filepath=ref.filepath,
        linenumber=ref.linenumber,
        source_type="web_access",
        host=host,
        event_type="web_access",
        summary=line,
    )


def _extract_bash_history_user(filepath: str, host: str) -> str:
    p = Path(filepath.replace("\\", "/"))
    fname = p.name
    if fname.lower().endswith(".bash_history"):
        prefix = fname[: -len(".bash_history")].rstrip(".")
        if prefix:
            return prefix
    parts = [part for part in p.parts[:-1] if part not in {"", "."}]
    if parts and parts[0].lower() == "data":
        parts = parts[1:]
    if not parts:
        return ""
    parent = parts[-1]
    parent_low = parent.lower()
    if parent_low == "root":
        return "root"
    if (
        len(parts) >= 2
        and parts[-2].lower() in {"home", "users", "bash_history"}
        and parent_low not in _BASH_HISTORY_NON_USER_DIRS
    ):
        return parent
    host_low = (host or "").strip().lower()
    if (
        len(parts) >= 2
        and parent_low not in _BASH_HISTORY_NON_USER_DIRS
        and parent_low != host_low
        and (not host_low or not parent_low.startswith(f"{host_low}."))
    ):
        return parent
    return ""


def parse_bash_history_record(ref: IndexedRef, raw: dict[str, Any]) -> NormalizedEvent:
    command = str(raw.get("raw_text", "")).strip()
    ts_val = raw.get("timestamp")
    timestamp = float(ts_val) if isinstance(ts_val, (int, float)) else None
    host = normalize_host("", ref.filepath)
    user = _extract_bash_history_user(ref.filepath, host)

    return NormalizedEvent(
        physical_id=ref.physical_id,
        filepath=ref.filepath,
        linenumber=ref.linenumber,
        source_type="bash_history",
        timestamp=timestamp,
        host=host,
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
