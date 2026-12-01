"""Parser for eCAR JSONL host telemetry records."""

from __future__ import annotations

from typing import Any

from submission_agent.parsers.common import clean_str, normalize_host
from submission_agent.schema import IndexedRef, NormalizedEvent


def parse_ecar_record(ref: IndexedRef, raw: dict[str, Any]) -> NormalizedEvent:
    props = raw.get("properties")
    if not isinstance(props, dict):
        props = {}

    ts_ms = raw.get("timestamp_ms")
    timestamp: float | None = None
    if isinstance(ts_ms, (int, float)):
        timestamp = float(ts_ms) / 1000.0 if ts_ms > 1e11 else float(ts_ms)

    obj = clean_str(raw.get("object"))
    action = clean_str(raw.get("action"))
    event_type = f"eCAR:{obj}:{action}" if (obj or action) else "eCAR"

    command_line = clean_str(props.get("command_line"))
    image_path = clean_str(props.get("image_path") or props.get("module_path"))
    parent_image = clean_str(props.get("parent_image_path"))
    target_path = clean_str(
        props.get("file_path")
        or props.get("target_image_path")
        or props.get("key")
        or props.get("module_path")
    )

    src_ip = clean_str(props.get("src_ip") or props.get("local_ip"))
    src_port = clean_str(props.get("src_port") or props.get("local_port"))
    dst_ip = clean_str(props.get("dst_ip") or props.get("dest_ip") or props.get("remote_ip"))
    dst_port = clean_str(props.get("dst_port") or props.get("dest_port") or props.get("remote_port"))

    uid = clean_str(props.get("logon_id") or raw.get("objectID") or raw.get("id"))
    net_summary = f"{src_ip}:{src_port}->{dst_ip}:{dst_port}" if (src_ip or dst_ip) else ""
    summary_parts = [p for p in (event_type, image_path, command_line or target_path or net_summary) if p]

    extra: dict[str, Any] = {}
    for key in ("logon_id", "session_id", "value", "direction", "protocol", "l4protocol", "access_mask"):
        val = props.get(key)
        if val not in (None, "", "-"):
            extra[key] = val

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
