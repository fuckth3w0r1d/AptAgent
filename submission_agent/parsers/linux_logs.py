from __future__ import annotations

import re
import shlex
from collections import OrderedDict, deque
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from submission_agent.parsers.common import (
    clean_str,
    normalize_host,
    normalize_ip,
    parse_clf_timestamp,
    parse_event_timestamp,
    parse_iso_timestamp,
    parse_rfc3164_timestamp,
)
from submission_agent.schema import IndexedRef, NormalizedEvent

_RFC5424_RE = re.compile(
    r"^(?:<\d+>\d*\s+)?(\d{4}-\d{2}-\d{2}T\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+\S+\s+(?:-|(?:\[[^\]]*\])+)\s*(.*)$"
)
_RFC3164_RE = re.compile(
    r"^(?:<\d+>)?([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^\s\[:]+)(?:\[(\d+)\])?:\s*(.*)$"
)
_RSYSLOG_ISO_RE = re.compile(
    r"^(?:<\d+>)?(\d{4}-\d{2}-\d{2}T\S+)\s+(\S+)\s+([^\s\[:]+)(?:\[(\d+)\])?:\s*(.*)$"
)
_WEB_LOG_RE = re.compile(
    r'^(\S+)\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(\S+)\s+[^"]*"\s+(\d{3})\s+(\S+)(?:\s+"([^"]*)"\s+"([^"]*)")?'
)
_SQUID_LOG_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\S+|\d+(?:\.\d+)?)(?:\s+([+-]\d{4}))?\s+"
    r"(?:\d+\s+)?(\S+)\s+([A-Z_]+)/(\d{3})\s+(\d+)\s+([A-Z]+)\s+(\S+)\s+(\S+)\s+(\S+)"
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


def parse_syslog_record(
    ref: IndexedRef,
    raw: dict[str, Any],
    *,
    default_year: int = 2024,
) -> NormalizedEvent:
    line = str(raw.get("raw_text", ""))
    timestamp: float | None = None
    host = normalize_host("", ref.filepath)
    program = ""
    pid = ""
    message = line

    match = _RSYSLOG_ISO_RE.match(line) or _RFC5424_RE.match(line) or _RFC3164_RE.match(line)
    if match:
        ts_str, raw_host, prog, raw_pid, msg = match.groups()
        timestamp = (parse_rfc3164_timestamp(ts_str, default_year=default_year)
                     if match.re is _RFC3164_RE else parse_iso_timestamp(ts_str))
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

    ms = _SQUID_LOG_RE.match(line)
    if ms:
        ts_str, offset, client_ip, cache_res, status_code, resp_bytes, method, target_url, user, peer = ms.groups()
        timestamp = parse_event_timestamp(ts_str + (offset or ""))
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
    timestamp = parse_event_timestamp(ts_val)
    path = Path(ref.filepath)
    user = path.name[: -len(".bash_history")] or path.parent.name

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


_AUDIT_HEADER = re.compile(r"\btype=(\w+)\s+msg=audit\((\d+(?:\.\d+)?):(\d+)\):?")
_AUDIT_FIELD = re.compile(r"""(?:^|\s)(\w+)=(?:"([^"]*)"|'([^']*)'|(\S+))""")
_AUDIT_HEX = re.compile(r"(?:[0-9a-fA-F]{2})+")
_AUDIT_SHARED = (
    "syscall", "SYSCALL", "exe", "comm", "cmdline", "cmd", "proctitle", "path", "name",
    "auid", "uid", "AUID", "UID", "acct", "pid", "ppid", "ses", "addr",
)
# auditd can interleave serials. A short lookahead also lets the SYSCALL line
# see an EXECVE, PATH or PROCTITLE written immediately afterwards.
_AUDIT_LOOKAHEAD = 64


def _audit_fields(line: str) -> dict[str, str]:
    header = _AUDIT_HEADER.search(line)
    if not header:
        return {}
    kind, timestamp, serial = header.groups()
    fields = {"audit_type": kind, "audit_timestamp": timestamp, "audit_serial": serial}

    def read_fields(text: str) -> None:
        for key, quoted, single_quoted, bare in _AUDIT_FIELD.findall(text):
            if key == "msg":
                if single_quoted:
                    read_fields(single_quoted)
                continue
            value = quoted or single_quoted or bare
            if bare and (key in {"proctitle", "cmd", "comm", "exe", "name", "path"}
                         or (kind == "EXECVE" and key.startswith("a") and key[1:].isdigit())):
                if _AUDIT_HEX.fullmatch(bare):
                    decoded = bytes.fromhex(bare).replace(b"\0", b" ").decode("utf-8", errors="replace").rstrip()
                    if decoded and all(char.isprintable() or char.isspace() for char in decoded):
                        value = decoded
            fields[key] = value

    read_fields(line)
    if kind == "EXECVE":
        args = sorted((int(key[1:]), val) for key, val in fields.items()
                      if key.startswith("a") and key[1:].isdigit() and len(key) <= 8)
        if args:
            fields["cmdline"] = shlex.join(val for _, val in args)
    return fields


def iter_audit_records(lines: Iterable[str], *, default_host: str) -> Iterator[dict[str, Any]]:
    contexts: OrderedDict[tuple[str, str, str], dict[str, str]] = OrderedDict()
    pending: deque[dict[str, Any]] = deque()
    for line in lines:
        fields = _audit_fields(line)
        context: dict[str, str] = {}
        if fields:
            host = normalize_host(fields.get("node")) or default_host
            key = (host, fields["audit_timestamp"], fields["audit_serial"])
            context = contexts.setdefault(key, {})
            contexts.move_to_end(key)
            if len(contexts) > _AUDIT_LOOKAHEAD:
                contexts.popitem(last=False)
            for name in _AUDIT_SHARED:
                if fields.get(name):
                    context.setdefault(name, fields[name])
        pending.append({"raw_text": line, "audit_fields": fields, "audit_context": context})
        if len(pending) > _AUDIT_LOOKAHEAD:
            yield pending.popleft()
    yield from pending


def parse_audit_record(ref: IndexedRef, raw: dict[str, Any]) -> NormalizedEvent:
    line = str(raw.get("raw_text", ""))
    fields = raw["audit_fields"] if "audit_fields" in raw else _audit_fields(line)
    if not fields:
        raise ValueError("missing audit record type, timestamp, or serial")
    data = {**raw.get("audit_context", {}), **fields}
    kind = fields["audit_type"]
    command = data.get("cmdline") or data.get("cmd") or data.get("proctitle", "")
    image = data.get("exe") or data.get("comm", "")
    target = data.get("path") or data.get("name", "")
    user = data.get("acct") or data.get("AUID") or data.get("auid", "")
    if user in {"", "unset", "-1", "4294967295"}:
        user = data.get("UID") or data.get("uid", "")
    extra = {name: data[name] for name in _AUDIT_SHARED if name in data}
    extra.update(audit_type=kind, audit_serial=fields["audit_serial"])
    return NormalizedEvent(
        physical_id=ref.physical_id, filepath=ref.filepath, linenumber=ref.linenumber,
        source_type="auditd", event_type=f"audit:{kind}", action=kind,
        timestamp=parse_event_timestamp(fields["audit_timestamp"]),
        host=normalize_host(fields.get("node"), ref.filepath),
        pid=data.get("pid", ""), ppid=data.get("ppid", ""), session_id=data.get("ses", ""),
        image_path=image, command_line=command, target_path=target, user=user,
        src_ip=normalize_ip(data.get("addr")), extra=extra,
        summary=" | ".join(filter(None, (f"audit:{kind}", image, command, target, data.get("SYSCALL")))),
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
