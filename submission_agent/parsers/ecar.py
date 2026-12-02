from __future__ import annotations

from typing import Any

from submission_agent.parsers.common import clean_str, normalize_host, normalize_ip, parse_event_timestamp
from submission_agent.schema import IndexedRef, NormalizedEvent


def parse_ecar_record(ref: IndexedRef, raw: dict[str, Any]) -> NormalizedEvent:
    props = raw.get("properties")
    if not isinstance(props, dict):
        props = {}

    timestamp = parse_event_timestamp(
        raw.get("timestamp_ms"), detect_milliseconds=True
    )
    if timestamp is None:
        timestamp = parse_event_timestamp(raw.get("timestamp", raw.get("ts")), detect_milliseconds=True)

    obj = clean_str(raw.get("object"))
    action = clean_str(raw.get("action"))
    event_type = f"eCAR:{obj}:{action}" if (obj or action) else "eCAR"

    command_line = clean_str(props.get("command_line"))
    image_path = clean_str(props.get("image_path"))
    if not image_path and (obj.upper(), action.upper()) != ("MODULE", "LOAD"):
        image_path = clean_str(props.get("module_path"))
    parent_image = clean_str(props.get("parent_image_path"))
    target_path = clean_str(
        props.get("file_path")
        or props.get("registry_key")
        or props.get("target_image_path")
        or props.get("key")
        or props.get("module_path")
    )

    src_ip = normalize_ip(props.get("src_ip") or props.get("local_ip"))
    src_port = clean_str(props.get("src_port") or props.get("local_port"))
    dst_ip = normalize_ip(props.get("dst_ip") or props.get("dest_ip") or props.get("remote_ip"))
    dst_port = clean_str(props.get("dst_port") or props.get("dest_port") or props.get("remote_port"))

    object_id = clean_str(raw.get("objectID"))
    actor_id = clean_str(raw.get("actorID"))
    logon_id = clean_str(props.get("logon_id")).lower()
    session_id = clean_str(props.get("session_id"))
    uid = logon_id or object_id or clean_str(raw.get("id"))
    net_summary = f"{src_ip}:{src_port}->{dst_ip}:{dst_port}" if (src_ip or dst_ip) else ""

    extra: dict[str, Any] = {}
    for key in (
        "logon_type",
        "logon_guid",
        "outcome",
        "registry_value",
        "value",
        "granted_access",
        "access_mask",
        "target_pid",
        "call_trace",
        "direction",
        "protocol",
        "l4protocol",
        "session_type",
    ):
        val = props.get(key)
        if val not in (None, "", "-"):
            extra[key] = val

    granted = clean_str(props.get("granted_access") or props.get("access_mask"))
    reg_val = clean_str(props.get("registry_value") or props.get("value"))
    logon_type = clean_str(props.get("logon_type"))
    detail_parts = [
        p
        for p in (
            command_line,
            target_path,
            f"val={reg_val}" if reg_val else "",
            f"access={granted}" if granted else "",
            f"logon_type={logon_type}" if logon_type else "",
            net_summary,
        )
        if p
    ]
    summary_parts = [p for p in (event_type, image_path, " | ".join(detail_parts[:3])) if p]

    return NormalizedEvent(
        physical_id=ref.physical_id,
        filepath=ref.filepath,
        linenumber=ref.linenumber,
        source_type="ecar",
        timestamp=timestamp,
        host=normalize_host(clean_str(raw.get("hostname")), ref.filepath),
        event_type=event_type,
        action=action,
        user=clean_str(raw.get("principal")),
        pid=clean_str(raw.get("pid")),
        ppid=clean_str(raw.get("ppid")),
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
        uid=uid,
        summary=" | ".join(summary_parts),
        extra=extra,
    )
