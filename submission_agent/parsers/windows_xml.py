from __future__ import annotations

import xml.etree.ElementTree as ET
from functools import lru_cache
from pathlib import Path
from typing import Any

from submission_agent.parsers.common import (
    clean_str,
    normalize_host,
    normalize_ip,
    parse_iso_timestamp,
)
from submission_agent.schema import IndexedRef, NormalizedEvent

_ID_FIELDS = {
    key.lower(): key for key in (
        "ProcessGuid", "ParentProcessGuid", "SourceProcessGuid", "TargetProcessGuid",
        "LogonGuid", "ProcessId", "ParentProcessId", "NewProcessId", "SourceProcessId",
        "TargetProcessId", "LogonId", "SubjectLogonId", "TargetLogonId", "SessionID",
        "ScriptBlockId", "ScriptBlockText", "MessageNumber", "MessageTotal",
    )
}


@lru_cache(maxsize=512)
def _channel_prefix(hint: str) -> str:
    name = hint.lower()
    if name in {"security", "win_security", "windows_event_security"} or "security-auditing" in name:
        return "WinSec"
    if name in {"system", "windows_event_system", "service control manager"}:
        return "WinSys"
    if name in {"application", "windows_event_application", "application error"}:
        return "Application"
    for token, prefix in (
        ("sysmon", "Sysmon"), ("powershell", "WinPS"), ("taskscheduler", "TaskScheduler"),
        ("defender", "Defender"), ("winrm", "WinRM"), ("terminalservices", "RDP"),
        ("remotedesktop", "RDP"), ("rdp", "RDP"),
    ):
        if token in name:
            return prefix
    return ""


def parse_windows_xml_record(
    ref: IndexedRef,
    raw: dict[str, Any],
    *,
    source_type: str = "win_xml",
) -> NormalizedEvent:
    xml_text = str(raw.get("raw_text", ""))
    root = ET.fromstring(xml_text)
    # The event namespace may be absent. UserData can introduce another
    # namespace inside a single event, so use local names for payload fields.
    ns = root.tag[:root.tag.rfind("}") + 1]
    system = root.find(f"{ns}System")
    event_id = channel = provider = computer = exec_pid = ""
    timestamp = None
    if system is not None:
        event_id = clean_str(system.findtext(f"{ns}EventID"))
        computer = clean_str(system.findtext(f"{ns}Computer"))
        channel = clean_str(system.findtext(f"{ns}Channel"))
        provider_node = system.find(f"{ns}Provider")
        if provider_node is not None:
            provider = clean_str(provider_node.get("Name"))
        time_node = system.find(f"{ns}TimeCreated")
        if time_node is not None:
            timestamp = parse_iso_timestamp(time_node.get("SystemTime"))
        execution = system.find(f"{ns}Execution")
        if execution is not None:
            exec_pid = clean_str(execution.get("ProcessID"))
            if exec_pid == "0":
                exec_pid = ""

    prefix = (_channel_prefix(channel) or _channel_prefix(provider)
              or _channel_prefix(source_type) or _channel_prefix(Path(ref.filepath).stem) or "WinXML")
    resolved_source = {"Sysmon": "sysmon", "WinSec": "win_security"}.get(prefix, "win_xml")
    event_type = f"{prefix}:{event_id}" if event_id else prefix
    data: dict[str, str] = {}
    unnamed_vals: list[str] = []
    user_fields: dict[str, str] = {}
    for wrapper in root:
        container = wrapper.tag.rsplit("}", 1)[-1]
        if container not in {"EventData", "UserData"}:
            continue
        for field in wrapper.iter():
            if field is wrapper:
                continue
            local_name = field.tag.rsplit("}", 1)[-1]
            if len(field) and not (local_name == "Data" and field.get("Name")):
                continue
            name = field.get("Name", "") if local_name == "Data" else local_name
            name = _ID_FIELDS.get(name.lower(), name)
            text = "".join(field.itertext()) if len(field) else field.text or ""
            value = text if name == "ScriptBlockText" else clean_str(text)
            if not value:
                continue
            if name:
                if name.endswith("Guid"):
                    value = value.lower()
                data[name] = value
                if container == "UserData":
                    user_fields[name] = value
            elif value.lower() != "(null)":
                unnamed_vals.append(value)

    if resolved_source == "win_security" and event_id == "4688":
        pid = _normalize_pid(data.get("NewProcessId", ""))
        ppid = _normalize_pid(data.get("ProcessId", ""))
    else:
        pid = _normalize_pid(
            data.get("ProcessId")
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
        or data.get("UserName")
        or data.get("UserContext")
        or (data.get("Param1") if event_type == "RDP:1149" else "")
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
    command_line = (script_block or data.get("CommandLine") or data.get("ParentCommandLine")
                    or data.get("Command") or "")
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
        or data.get("Path")
        or data.get("Task")
        or (unnamed_vals[0] if unnamed_vals and ("\\" in unnamed_vals[0] or "/" in unnamed_vals[0]) else "")
    )
    src_ip = normalize_ip(
        data.get("SourceIp") or data.get("SourceAddress") or data.get("IpAddress")
        or data.get("ClientAddress") or data.get("Address")
        or (data.get("Param3") if event_type == "RDP:1149" else "")
    )
    src_port = clean_str(data.get("SourcePort") or data.get("IpPort"))
    dst_ip = normalize_ip(data.get("DestinationIp") or data.get("DestAddress"))
    dst_port = clean_str(data.get("DestinationPort") or data.get("DestPort"))
    domain = clean_str(
        data.get("QueryName") or data.get("DestinationHostname") or data.get("TargetServerName")
    )

    object_id = clean_str(data.get("ProcessGuid") or data.get("SourceProcessGuid")).lower()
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

    extra: dict[str, Any] = dict(user_fields if resolved_source != "win_xml" else data)
    extra["event_id"] = event_id
    if channel:
        extra["Channel"] = channel
    if provider:
        extra["Provider"] = provider
    if unnamed_vals:
        extra["unnamed_data"] = unnamed_vals[:6]
    for key in (
        "LogonType",
        "LogonProcessName",
        "AuthenticationPackageName",
        "WorkstationName",
        "TargetServerName",
        "TargetLogonId",
        "SubjectLogonId",
        "TargetProcessGuid",
        "TargetProcessGUID",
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
    if "TargetProcessGuid" in data:
        extra["TargetProcessGUID"] = data["TargetProcessGuid"]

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

    return NormalizedEvent(
        physical_id=ref.physical_id,
        filepath=ref.filepath,
        linenumber=ref.linenumber,
        source_type=resolved_source,
        timestamp=timestamp,
        host=normalize_host(computer, ref.filepath),
        event_type=event_type,
        action=event_id,
        user=user,
        pid=pid,
        ppid=ppid,
        object_id=object_id,
        actor_id=actor_id,
        logon_id=logon_id,
        session_id=data.get("SessionID", ""),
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
