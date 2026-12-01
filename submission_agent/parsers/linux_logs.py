"""Parsers for Linux syslog, web access logs, bash history, and fallback text logs."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from submission_agent.parsers.common import (
    clean_str,
    normalize_host,
    parse_clf_timestamp,
    parse_iso_timestamp,
)
from submission_agent.schema import IndexedRef, NormalizedEvent

# RFC5424: <78>1 2023-12-29T15:00:00.092000Z APP-LNX-02 CRON 133249 - - (sysstat) CMD (...)
_RFC5424_RE = re.compile(
    r"^(?:<\d+>\d*\s+)?(\d{4}-\d{2}-\d{2}T\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+\S+\s+\S+\s+(.*)$"
)
# Classic syslog: Dec 29 15:00:00 host proc[1234]: msg
_RFC3164_RE = re.compile(
    r"^(?:<\d+>)?([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^\s\[:]+)(?:\[(\d+)\])?:\s*(.*)$"
)
# Combined/Common web access log
_WEB_LOG_RE = re.compile(
    r'^(\S+)\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(\S+)\s+[^"]*"\s+(\d{3})\s+(\S+)(?:\s+"([^"]*)"\s+"([^"]*)")?'
)


def parse_syslog_record(ref: IndexedRef, raw: dict[str, Any]) -> NormalizedEvent:
    line = str(raw.get("raw_text", ""))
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
            _, raw_host, prog, raw_pid, msg = m3164.groups()
            host = normalize_host(raw_host, ref.filepath)
            program = clean_str(prog)
            pid = clean_str(raw_pid)
            message = msg.strip()

    return NormalizedEvent(
        physical_id=ref.physical_id,
        filepath=ref.filepath,
        linenumber=ref.linenumber,
        source_type="syslog",
        timestamp=timestamp,
        host=host,
        event_type=f"syslog:{program}" if program else "syslog",
        action=program,
        pid=pid,
        command_line=message if program.lower() in {"sudo", "cron", "bash", "sh", "sshd"} else "",
        summary=f"syslog:{program} | {message}" if program else message,
    )


def parse_web_access_record(ref: IndexedRef, raw: dict[str, Any]) -> NormalizedEvent:
    line = str(raw.get("raw_text", ""))
    host = normalize_host("", ref.filepath)
    m = _WEB_LOG_RE.match(line)
    if not m:
        return NormalizedEvent(
            physical_id=ref.physical_id,
            filepath=ref.filepath,
            linenumber=ref.linenumber,
            source_type="web_access",
            host=host,
            event_type="web_access",
            summary=line,
        )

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
        src_ip=clean_str(client_ip),
        url=uri,
        summary=f"web:{method} {uri} status={status_code} src={client_ip} ua={user_agent or '-'}",
        extra=extra,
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
