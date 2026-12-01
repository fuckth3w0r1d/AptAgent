"""Parser for Zeek network JSONL logs (conn, dns, http, ssl, files, x509, smtp, pe, dhcp, ocsp)."""

from __future__ import annotations

from typing import Any

from submission_agent.parsers.common import clean_str, normalize_host
from submission_agent.schema import IndexedRef, NormalizedEvent


def parse_zeek_record(
    ref: IndexedRef,
    raw: dict[str, Any],
    *,
    zeek_stream: str,
) -> NormalizedEvent:
    ts_val = raw.get("ts")
    timestamp = float(ts_val) if isinstance(ts_val, (int, float)) else None

    src_ip = clean_str(raw.get("id.orig_h") or raw.get("tx_hosts", [""])[0] if isinstance(raw.get("tx_hosts"), list) and raw.get("tx_hosts") else raw.get("id.orig_h"))
    src_port = clean_str(raw.get("id.orig_p"))
    dst_ip = clean_str(raw.get("id.resp_h") or (raw.get("rx_hosts", [""])[0] if isinstance(raw.get("rx_hosts"), list) and raw.get("rx_hosts") else ""))
    dst_port = clean_str(raw.get("id.resp_p"))

    uid = clean_str(
        raw.get("uid")
        or (
            raw.get("conn_uids", [""])[0]
            if isinstance(raw.get("conn_uids"), list) and raw.get("conn_uids")
            else (raw.get("fuid") or raw.get("id"))
        )
    )
    domain = clean_str(raw.get("query") or raw.get("server_name") or raw.get("host"))
    uri = clean_str(raw.get("uri"))
    url = f"{domain}{uri}" if (domain and uri) else uri
    target_path = clean_str(raw.get("filename") or raw.get("certificate.subject"))
    action = clean_str(raw.get("method") or raw.get("service") or raw.get("conn_state") or raw.get("mime_type"))

    extra: dict[str, Any] = {}
    for key in (
        "proto",
        "service",
        "conn_state",
        "orig_bytes",
        "resp_bytes",
        "user_agent",
        "status_code",
        "answers",
        "rcode_name",
        "mime_type",
        "md5",
        "sha1",
        "sha256",
        "mailfrom",
        "rcptto",
        "subject",
        "certificate.subject",
        "certificate.issuer",
        "fuid",
        "cert_chain_fuids",
        "ja3",
        "ja3s",
    ):
        val = raw.get(key)
        if val not in (None, "", "-", []):
            extra[key] = val

    endpoint = f"{src_ip}:{src_port}->{dst_ip}:{dst_port}" if (src_ip or dst_ip) else ""
    summary_parts = [p for p in (f"zeek:{zeek_stream}", endpoint, action, domain, uri, target_path) if p]

    return NormalizedEvent(
        physical_id=ref.physical_id,
        filepath=ref.filepath,
        linenumber=ref.linenumber,
        source_type=f"zeek_{zeek_stream}",
        timestamp=timestamp,
        host=normalize_host("", ref.filepath),
        event_type=f"zeek:{zeek_stream}",
        action=action,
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
