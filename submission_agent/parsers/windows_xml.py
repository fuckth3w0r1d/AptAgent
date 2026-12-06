from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from submission_agent.parsers.common import (
    clean_str,
    extract_host_alias,
    normalize_guid,
    normalize_host,
    normalize_ip,
    normalize_pid,
    parse_iso_timestamp,
    unescape_xml_text,
)
from submission_agent.schema import IndexedRef, NormalizedEvent, ip_class, normalize_logon_id

_EVENT_ID_RE = re.compile(r"<EventID[^>]*>(\d+)</EventID>")
_SYSTEM_TIME_RE = re.compile(r"""SystemTime=['"]([^'"]+)['"]""")
_COMPUTER_RE = re.compile(r"<Computer>([^<]+)</Computer>")
_CHANNEL_RE = re.compile(r"<Channel>([^<]+)</Channel>")
_PROVIDER_RE = re.compile(r"""<Provider\b[^>]*Name=['"]([^'"]+)['"]""")
_EXEC_PID_RE = re.compile(r"""<Execution\b[^>]*ProcessID=['"](\d+)['"]""")
_DATA_RE = re.compile(
    r"""<Data\b[^<>]*?\bName=['"]([^'"]+)['"](?:[^<>/]|/(?!>))*(?:/>|>([^<]*(?:<(?!/Data>)[^<]*)*)</Data>)"""
)
_UNNAMED_DATA_RE = re.compile(r"<Data>([^<]+)</Data>")
_USER_DATA_BLOCK_RE = re.compile(r"<UserData\b[^>]*>(.*?)</UserData>", re.DOTALL)
_XML_LEAF_RE = re.compile(r"<(?:[\w.-]+:)?([A-Za-z_][\w.-]*)\b[^>]*>([^<]+)</(?:[\w.-]+:)?\1>")
_URL_OR_PATH_RE = re.compile(r"(?:https?://[^\s<>\"']+|(?:[a-zA-Z]:\\|\\\\)[^\s<>\"']+)")
_NON_ALNUM_RE = re.compile(r"[^A-Za-z0-9]+")


def _safe_channel_prefix(channel: str, provider: str) -> str:
    raw = (channel.split("/", 1)[0] if channel else "") or provider
    cleaned = raw.strip()
    if cleaned.lower().startswith("microsoft-windows-"):
        cleaned = cleaned[len("microsoft-windows-") :]
    short = _NON_ALNUM_RE.sub("", cleaned)[:20]
    if not short or short.lower() in {"sec", "security", "winsec"}:
        return "WinEvt"
    return f"WinEvt_{short}"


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

    prov_m = _PROVIDER_RE.search(xml_text)
    provider = clean_str(unescape_xml_text(prov_m.group(1))) if prov_m else ""
    chan_prov = f"{chan_low} {provider.lower()}"

    resolved_source = source_type
    if resolved_source == "win_xml":
        if "sysmon" in chan_prov:
            resolved_source = "sysmon"
        elif chan_low == "security" or "security-auditing" in chan_prov:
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
    elif "powershell" in chan_prov:
        prefix = "WinPS"
    elif "taskscheduler" in chan_prov:
        prefix = "WinTask"
    elif "defender" in chan_prov:
        prefix = "WinDef"
    elif "winrm" in chan_prov:
        prefix = "WinRM"
    elif "wmi-activity" in chan_prov:
        prefix = "WinWMI"
    elif "bits-client" in chan_prov:
        prefix = "WinBits"
    elif "terminalservices" in chan_prov:
        prefix = "WinTS"
    elif chan_low == "application" or "msiinstaller" in chan_prov:
        prefix = "WinApp"
    elif chan_low == "system":
        prefix = "WinSys"
    elif resolved_source == "win_security" or chan_low == "security" or "security-auditing" in chan_prov:
        prefix = "WinSec"
    else:
        prefix = _safe_channel_prefix(channel, provider)
    event_type = f"{prefix}:{event_id}" if event_id else prefix

    exec_pid_m = _EXEC_PID_RE.search(xml_text)
    exec_pid = exec_pid_m.group(1) if exec_pid_m and exec_pid_m.group(1) != "0" else ""

    if resolved_source == "win_security" and event_id == "4688":
        pid = normalize_pid(data.get("NewProcessId", ""))
        ppid = normalize_pid(data.get("ProcessId", ""))
    else:
        pid = normalize_pid(
            data.get("ProcessId")
            or data.get("ProcessID")
            or data.get("SourceProcessId")
            or data.get("ClientProcessId")
            or data.get("processId")
            or (exec_pid if event_id == "4104" else "")
            or ""
        )
        ppid = normalize_pid(data.get("ParentProcessId") or "")

    is_rdp_auth = prefix == "WinTS" and event_id == "1149"
    subj_user = clean_str(data.get("SubjectUserName"))
    targ_user = clean_str(data.get("TargetUserName"))
    is_acct_mgmt = prefix == "WinSec" and event_id in {"4720", "4722", "4724", "4728", "4732", "4738", "4740", "4756"}
    actor_subj = subj_user if (subj_user and not subj_user.endswith("$") and subj_user.upper() != "SYSTEM") else ""
    user = clean_str(
        data.get("User")
        or data.get("SourceUser")
        or (actor_subj or targ_user or subj_user if is_acct_mgmt else (targ_user or subj_user))
        or data.get("AccountName")
        or data.get("TargetUser")
        or data.get("Detection User")
        or data.get("DetectionUser")
        or (data.get("Param1") if is_rdp_auth else "")
    )
    image_path = clean_str(
        data.get("Image")
        or data.get("NewProcessName")
        or data.get("SourceImage")
        or data.get("ProcessName")
        or data.get("Process Name")
        or data.get("Application")
    )
    if not image_path and prefix == "WinPS":
        image_path = "powershell.exe"
    elif not image_path and provider.lower() == "msiinstaller":
        image_path = "msiexec.exe"
    parent_image = clean_str(data.get("ParentImage") or data.get("ParentProcessName"))
    script_block = data.get("ScriptBlockText", "")
    wmi_cmd = ""
    if prefix == "WinWMI":
        wmi_parts = [
            data.get("Consumer", ""),
            data.get("EventFilter", ""),
            data.get("PossibleCause", ""),
            data.get("Operation", ""),
        ]
        wmi_cmd = " | ".join(p for p in wmi_parts if p)
    unnamed_cmd = ""
    if unnamed_vals and prefix == "WinApp":
        unnamed_cmd = " ".join(unnamed_vals[:4])
    command_line = clean_str(
        data.get("CommandLine")
        or (script_block[:1200] if script_block else "")
        or wmi_cmd
        or unnamed_cmd
    )
    share_name = clean_str(data.get("ShareName"))
    rel_target = clean_str(data.get("RelativeTargetName"))
    share_target = f"{share_name}\\{rel_target}" if (share_name and rel_target) else (share_name or rel_target)
    unnamed_target = ""
    for uv in unnamed_vals:
        m_up = _URL_OR_PATH_RE.search(uv)
        if m_up:
            unnamed_target = m_up.group(0)
            break
    threat_name = clean_str(data.get("ThreatName") or data.get("Threat Name"))
    old_val = clean_str(data.get("Old Value") or data.get("OldValue"))
    new_val = clean_str(data.get("New Value") or data.get("NewValue"))
    defender_target = clean_str(data.get("Path") or new_val or old_val) if prefix == "WinDef" else ""
    fw_setting = (
        f"{data.get('SettingType', '')}={data.get('SettingValue', '')}".strip("=")
        if (data.get("SettingType") or data.get("SettingValue"))
        else ""
    )
    fw_target = (
        clean_str(
            data.get("RuleName")
            or data.get("ApplicationPath")
            or fw_setting
            or data.get("RuleId")
        )
        if prefix == "WinSec" and event_id in {"4946", "4947", "4948", "4950"}
        else ""
    )
    target_path = clean_str(
        data.get("TargetFilename")
        or data.get("TargetObject")
        or data.get("TargetImage")
        or data.get("ImageLoaded")
        or data.get("ObjectName")
        or data.get("ObjectDN")
        or data.get("ServiceFileName")
        or data.get("ImagePath")
        or data.get("TaskName")
        or data.get("ServiceName")
        or data.get("PipeName")
        or data.get("Configuration")
        or data.get("PossibleCause")
        or data.get("Consumer")
        or data.get("Destination")
        or data.get("name")
        or defender_target
        or fw_target
        or share_target
        or unnamed_target
    )
    url = clean_str(data.get("url") or (unnamed_target if unnamed_target.lower().startswith(("http://", "https://")) else ""))
    src_ip = normalize_ip(
        data.get("SourceIp")
        or data.get("SourceAddress")
        or data.get("IpAddress")
        or data.get("NetworkAddress")
        or data.get("Address")
        or (data.get("Param3") if is_rdp_auth else "")
    )
    src_port = clean_str(data.get("SourcePort") or data.get("IpPort") or data.get("NetworkPort"))
    dst_ip = normalize_ip(data.get("DestinationIp") or data.get("DestAddress"))
    dst_port = clean_str(data.get("DestinationPort") or data.get("DestPort"))
    domain = clean_str(
        data.get("QueryName") or data.get("DestinationHostname") or data.get("TargetServerName")
    )
    if url and (not dst_ip or not domain):
        try:
            parsed_url = urlsplit(url)
        except ValueError:
            parsed_url = None
        if parsed_url is not None:
            uhost = (parsed_url.hostname or "").strip()
            if uhost:
                uport = ""
                try:
                    if parsed_url.port:
                        uport = str(parsed_url.port)
                except ValueError:
                    uport = ""
                if ip_class(uhost) in {"int", "ext", "local"}:
                    if not dst_ip:
                        dst_ip = normalize_ip(uhost)
                    if not dst_port and uport:
                        dst_port = uport
                else:
                    if not domain and "." in uhost:
                        domain = uhost
                    if not dst_port and uport:
                        dst_port = uport

    object_id = normalize_guid(
        data.get("ProcessGuid") or data.get("SourceProcessGuid") or data.get("SourceProcessGUID")
    )
    actor_id = normalize_guid(data.get("ParentProcessGuid"))
    if resolved_source == "win_security" and event_id == "4624":
        logon_id = normalize_logon_id(data.get("TargetLogonId") or data.get("SubjectLogonId") or "")
    else:
        logon_id = normalize_logon_id(
            data.get("LogonId")
            or data.get("SubjectLogonId")
            or data.get("TargetLogonId")
            or ""
        )
    session_id = clean_str(data.get("SessionID"))
    uid = object_id or logon_id or clean_str(data.get("LogonGuid")).lower()

    extra: dict[str, Any] = {"event_id": event_id}
    if channel:
        extra["Channel"] = channel
    if provider:
        extra["Provider"] = provider
    if exec_pid:
        extra["exec_pid"] = exec_pid
    if subj_user:
        extra["subject_user"] = subj_user
    if targ_user:
        extra["target_user"] = targ_user
    if unnamed_vals:
        extra["unnamed_data"] = unnamed_vals[:6]
    for key in (
        "ParentCommandLine",
        "ParentProcessGuid",
        "ParentProcessGUID",
        "OriginalFileName",
        "IntegrityLevel",
        "TokenElevationType",
        "MandatoryLabel",
        "CurrentDirectory",
        "Signed",
        "SignatureStatus",
        "Signature",
        "SubjectDomainName",
        "TargetDomainName",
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
        "SourceProcessGuid",
        "SourceProcessGUID",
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
        "Hash",
        "Archived",
        "Type",
        "ServiceName",
        "ServiceFileName",
        "ImagePath",
        "Details",
        "Properties",
        "ObjectType",
        "QueryResults",
        "RuleName",
        "RuleId",
        "ApplicationPath",
        "SettingType",
        "SettingValue",
        "State",
        "Configuration",
        "ConfigurationFileHash",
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
        "Namespace",
        "EventFilter",
        "Consumer",
        "PossibleCause",
        "Destination",
        "Name",
        "Query",
        "url",
        "Address",
        "SessionID",
        "PipeName",
        "EventType",
        "AccessMask",
        "AccessList",
        "AttributeLDAPDisplayName",
        "AttributeValue",
        "ObjectDN",
        "OperationType",
        "MemberName",
        "MemberSid",
        "TransmittedServices",
        "ThreatName",
        "Path",
    ):
        if key in data:
            extra[key] = data[key]
    if threat_name:
        extra["ThreatName"] = threat_name
    if old_val:
        extra["Old Value"] = old_val
    if new_val:
        extra["New Value"] = new_val
    for gkey in list(extra):
        if gkey.lower().endswith("processguid"):
            norm_g = normalize_guid(extra[gkey])
            if norm_g:
                extra[gkey] = norm_g
            else:
                del extra[gkey]
    for lid_key in ("TargetLogonId", "TargetLinkedLogonId", "SubjectLogonId"):
        if lid_key in extra:
            norm_lid = normalize_logon_id(str(extra[lid_key]))
            if norm_lid:
                extra[lid_key] = norm_lid
            else:
                del extra[lid_key]
    if "Contents" in data:
        extra["Contents"] = data["Contents"][:500]

    target_pid = normalize_pid(data.get("TargetProcessId", ""))
    if target_pid:
        extra["target_pid"] = target_pid

    meta_hints = [
        h
        for h in (
            f"State={data['State']}" if "State" in data else "",
            f"threat={threat_name}" if threat_name else "",
            f"new={new_val[:120]}" if new_val and new_val != target_path else "",
            f"old={old_val[:120]}" if old_val and old_val != target_path else "",
            f"cfg_hash={data['ConfigurationFileHash']}" if "ConfigurationFileHash" in data else "",
            f"op={data['OperationType']}" if "OperationType" in data else "",
            f"attr={data['AttributeLDAPDisplayName']}" if "AttributeLDAPDisplayName" in data else "",
            f"setting={fw_setting}" if fw_setting and fw_setting != target_path else "",
            f"app={data['ApplicationPath']}" if "ApplicationPath" in data and data["ApplicationPath"] != target_path else "",
            f"logon_type={data['LogonType']}" if "LogonType" in data else "",
            f"access={data['GrantedAccess']}" if "GrantedAccess" in data else "",
            f"enc={data['TicketEncryptionType']}" if "TicketEncryptionType" in data else "",
            f"svc={data['ServiceName']}" if "ServiceName" in data and data["ServiceName"] != target_path else "",
            f"details={data['Details']}" if "Details" in data else "",
            f"src={src_ip}" if src_ip and event_id in {"4624", "4625", "4648", "4768", "4769", "4771", "1149", "21"} else "",
            " ".join(unnamed_vals[:3]) if unnamed_vals and not target_path else "",
        )
        if h
    ]
    primary_detail = (
        command_line[:240]
        or target_path
        or url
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
        session_id=session_id,
        image_path=image_path,
        parent_image=parent_image,
        command_line=command_line,
        target_path=target_path,
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        domain=domain,
        url=url,
        uid=uid,
        summary=" | ".join(summary_parts),
        extra=extra,
    )


def _normalize_pid(raw_pid: str) -> str:
    return normalize_pid(raw_pid)
