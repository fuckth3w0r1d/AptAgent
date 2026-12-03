from __future__ import annotations

import re
from typing import Any

from submission_agent.parsers.common import (
    clean_str,
    extract_host_alias,
    normalize_host,
    normalize_ip,
    parse_iso_timestamp,
    unescape_xml_text,
)
from submission_agent.schema import IndexedRef, NormalizedEvent

_EVENT_ID_RE = re.compile(r"<EventID[^>]*>(\d+)</EventID>")
_SYSTEM_TIME_RE = re.compile(r"""SystemTime=['"]([^'"]+)['"]""")
_COMPUTER_RE = re.compile(r"<Computer>([^<]+)</Computer>")
_CHANNEL_RE = re.compile(r"<Channel>([^<]+)</Channel>")
_EXEC_PID_RE = re.compile(r"""<Execution\b[^>]*ProcessID=['"](\d+)['"]""")
_DATA_RE = re.compile(r"""<Data\s+Name=['"]([^'"]+)['"](?:\s*/>|>(.*?)</Data>)""", re.DOTALL)
_UNNAMED_DATA_RE = re.compile(r"<Data>([^<]+)</Data>")
_USER_DATA_BLOCK_RE = re.compile(r"<UserData\b[^>]*>(.*?)</UserData>", re.DOTALL)
_XML_LEAF_RE = re.compile(r"<(?:[\w.-]+:)?([A-Za-z_][\w.-]*)\b[^>]*>([^<]+)</(?:[\w.-]+:)?\1>")


def parse_windows_xml_record(
    ref: IndexedRef,
    raw: dict[str, Any],
    *,
    source_type: str = "win_xml",
) -> NormalizedEvent:
    xml_text = str(raw.get("raw_text", ""))

    event_id_m = _EVENT_ID_RE.search(xml_text)
    event_id = event_id_m.group(1) if event_id_m else ""

    time_m = _SYSTEM_TIME_RE.search(xml_text)
    timestamp = parse_iso_timestamp(time_m.group(1)) if time_m else None

    comp_m = _COMPUTER_RE.search(xml_text)
    computer = unescape_xml_text(comp_m.group(1)) if comp_m else ""

    chan_m = _CHANNEL_RE.search(xml_text)
    channel = clean_str(unescape_xml_text(chan_m.group(1))) if chan_m else ""
    chan_low = channel.lower()

    resolved_source = source_type
    if resolved_source == "win_xml":
        if "sysmon" in chan_low:
            resolved_source = "sysmon"
        elif chan_low == "security":
            resolved_source = "win_security"

    data: dict[str, str] = {}
    for name, val in _DATA_RE.findall(xml_text):
        if val:
            cleaned = clean_str(unescape_xml_text(val))
            if cleaned:
                data[name] = cleaned

    if not data and "<UserData" in xml_text:
        ud_m = _USER_DATA_BLOCK_RE.search(xml_text)
        if ud_m:
            for tag_name, val in _XML_LEAF_RE.findall(ud_m.group(1)):
                cleaned = clean_str(unescape_xml_text(val))
                if cleaned and tag_name not in data:
                    data[tag_name] = cleaned

    unnamed_vals: list[str] = []
    if not data:
        for val in _UNNAMED_DATA_RE.findall(xml_text):
            cleaned = clean_str(unescape_xml_text(val))
            if cleaned and cleaned.lower() != "(null)":
                unnamed_vals.append(cleaned)

    if resolved_source == "sysmon":
        prefix = "Sysmon"
    elif "powershell" in chan_low:
        prefix = "WinPS"
    elif "taskscheduler" in chan_low:
        prefix = "WinTask"
    elif "defender" in chan_low:
        prefix = "WinDef"
    elif "winrm" in chan_low:
        prefix = "WinRM"
    elif chan_low == "system":
        prefix = "WinSys"
    else:
        prefix = "WinSec"
    event_type = f"{prefix}:{event_id}" if event_id else prefix

    exec_pid_m = _EXEC_PID_RE.search(xml_text)
    exec_pid = exec_pid_m.group(1) if exec_pid_m and exec_pid_m.group(1) != "0" else ""

    if resolved_source == "win_security" and event_id == "4688":
        pid = _normalize_pid(data.get("NewProcessId", ""))
        ppid = _normalize_pid(data.get("ProcessId", ""))
    else:
        pid = _normalize_pid(
            data.get("ProcessId")
            or data.get("ProcessID")
            or data.get("SourceProcessId")
            or exec_pid
            or ""
        )
        ppid = _normalize_pid(data.get("ParentProcessId") or "")

    user = clean_str(
        data.get("User")
        or data.get("SourceUser")
        or data.get("TargetUserName")
        or data.get("SubjectUserName")
        or data.get("AccountName")
        or data.get("TargetUser")
    )
    image_path = clean_str(
        data.get("Image")
        or data.get("NewProcessName")
        or data.get("SourceImage")
        or data.get("ProcessName")
        or data.get("Application")
    )
    if not image_path and prefix == "WinPS":
        image_path = "powershell.exe"
    parent_image = clean_str(data.get("ParentImage") or data.get("ParentProcessName"))
    script_block = data.get("ScriptBlockText", "")
    command_line = clean_str(
        data.get("CommandLine")
        or data.get("ParentCommandLine")
        or (script_block[:1200] if script_block else "")
    )
    share_name = clean_str(data.get("ShareName"))
    rel_target = clean_str(data.get("RelativeTargetName"))
    share_target = f"{share_name}\\{rel_target}" if (share_name and rel_target) else (share_name or rel_target)
    target_path = clean_str(
        data.get("TargetFilename")
        or data.get("TargetObject")
        or data.get("TargetImage")
        or data.get("ImageLoaded")
        or data.get("ObjectName")
        or data.get("ServiceFileName")
        or data.get("ImagePath")
        or data.get("TaskName")
        or data.get("ServiceName")
        or share_target
        or (unnamed_vals[0] if unnamed_vals and ("\\" in unnamed_vals[0] or "/" in unnamed_vals[0]) else "")
    )
    src_ip = normalize_ip(
        data.get("SourceIp")
        or data.get("SourceAddress")
        or data.get("IpAddress")
        or data.get("NetworkAddress")
    )
    src_port = clean_str(data.get("SourcePort") or data.get("IpPort") or data.get("NetworkPort"))
    dst_ip = normalize_ip(data.get("DestinationIp") or data.get("DestAddress"))
    dst_port = clean_str(data.get("DestinationPort") or data.get("DestPort"))
    domain = clean_str(
        data.get("QueryName") or data.get("DestinationHostname") or data.get("TargetServerName")
    )

    object_id = clean_str(
        data.get("ProcessGuid") or data.get("SourceProcessGuid") or data.get("SourceProcessGUID")
    ).lower()
    actor_id = clean_str(data.get("ParentProcessGuid")).lower()
    if resolved_source == "win_security" and event_id == "4624":
        logon_id = clean_str(data.get("TargetLogonId") or data.get("SubjectLogonId")).lower()
    else:
        logon_id = clean_str(
            data.get("LogonId")
            or data.get("SubjectLogonId")
            or data.get("TargetLogonId")
        ).lower()
    uid = object_id or logon_id or clean_str(data.get("LogonGuid")).lower()

    extra: dict[str, Any] = {"event_id": event_id}
    if channel:
        extra["Channel"] = channel
    if unnamed_vals:
        extra["unnamed_data"] = unnamed_vals[:6]
    for key in (
        "ParentCommandLine",
        "OriginalFileName",
        "IntegrityLevel",
        "CurrentDirectory",
        "Signed",
        "SignatureStatus",
        "Signature",
        "LogonType",
        "LogonProcessName",
        "AuthenticationPackageName",
        "WorkstationName",
        "TargetServerName",
        "TargetLogonId",
        "TargetLinkedLogonId",
        "SubjectLogonId",
        "TargetProcessGuid",
        "TargetProcessGUID",
        "NetworkAddress",
        "NetworkPort",
        "ShareName",
        "RelativeTargetName",
        "TicketEncryptionType",
        "TicketOptions",
        "PreAuthType",
        "FailureCode",
        "SubStatus",
        "Status",
        "GrantedAccess",
        "CallTrace",
        "StartAddress",
        "StartModule",
        "StartFunction",
        "Hashes",
        "ServiceName",
        "ServiceFileName",
        "ImagePath",
        "Details",
        "Properties",
        "ObjectType",
        "QueryResults",
        "RuleName",
        "ScriptBlockText",
        "ScriptBlockId",
        "MessageNumber",
        "MessageTotal",
        "TaskName",
        "TaskContent",
        "PrivilegeList",
        "Initiated",
        "SourceHostname",
        "DestinationHostname",
        "TargetUser",
    ):
        if key in data:
            extra[key] = data[key]
    if "Contents" in data:
        extra["Contents"] = data["Contents"][:500]

    target_pid = _normalize_pid(data.get("TargetProcessId", ""))
    if target_pid:
        extra["target_pid"] = target_pid

    meta_hints = [
        h
        for h in (
            f"logon_type={data['LogonType']}" if "LogonType" in data else "",
            f"access={data['GrantedAccess']}" if "GrantedAccess" in data else "",
            f"enc={data['TicketEncryptionType']}" if "TicketEncryptionType" in data else "",
            f"svc={data['ServiceName']}" if "ServiceName" in data and data["ServiceName"] != target_path else "",
            f"details={data['Details']}" if "Details" in data else "",
            f"src={src_ip}" if src_ip and event_id in {"4624", "4625", "4648", "4768", "4769", "4771"} else "",
            " ".join(unnamed_vals[:3]) if unnamed_vals and not target_path else "",
        )
        if h
    ]
    primary_detail = (
        command_line[:240]
        or target_path
        or domain
        or (f"{dst_ip}:{dst_port}" if dst_ip else "")
    )
    summary_parts = [p for p in (event_type, image_path, primary_detail, " ".join(meta_hints[:3])) if p]

    host = normalize_host(computer, ref.filepath)
    host_alias = extract_host_alias(computer, host)
    if host_alias:
        extra["host_alias"] = host_alias

    return NormalizedEvent(
        physical_id=ref.physical_id,
        filepath=ref.filepath,
        linenumber=ref.linenumber,
        source_type=resolved_source,
        timestamp=timestamp,
        host=host,
        event_type=event_type,
        action=event_id,
        user=user,
        pid=pid,
        ppid=ppid,
        object_id=object_id,
        actor_id=actor_id,
        logon_id=logon_id,
        image_path=image_path,
        parent_image=parent_image,
        command_line=command_line,
        target_path=target_path,
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        domain=domain,
        uid=uid,
        summary=" | ".join(summary_parts),
        extra=extra,
    )


def _normalize_pid(raw_pid: str) -> str:
    text = raw_pid.strip()
    if not text:
        return ""
    if text.lower().startswith("0x"):
        try:
            return str(int(text, 16))
        except ValueError:
            return text
    return text
