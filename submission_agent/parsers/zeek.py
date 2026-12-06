from __future__ import annotations

from typing import Any

from submission_agent.parsers.common import (
    clean_str,
    normalize_host,
    normalize_ip,
    parse_numeric_timestamp,
)
from submission_agent.schema import IndexedRef, NormalizedEvent, ip_class


def _parse_zeek_timestamp(ts_val: Any) -> float | None:
    return parse_numeric_timestamp(ts_val)


def parse_zeek_record(
    ref: IndexedRef,
    raw: dict[str, Any],
    *,
    zeek_stream: str,
) -> NormalizedEvent:
    timestamp = _parse_zeek_timestamp(raw.get("ts"))

    tx_hosts = raw.get("tx_hosts")
    rx_hosts = raw.get("rx_hosts")
    src_ip = normalize_ip(
        raw.get("id.orig_h")
        or (tx_hosts[0] if isinstance(tx_hosts, list) and tx_hosts else "")
        or raw.get("assigned_addr")
        or raw.get("client_addr")
    )
    src_port = clean_str(raw.get("id.orig_p"))
    dst_ip = normalize_ip(
        raw.get("id.resp_h")
        or (rx_hosts[0] if isinstance(rx_hosts, list) and rx_hosts else "")
        or raw.get("server_addr")
    )
    dst_port = clean_str(raw.get("id.resp_p"))

    conn_uids = raw.get("conn_uids")
    dhcp_uids = raw.get("uids")
    uid = clean_str(
        raw.get("uid")
        or (conn_uids[0] if isinstance(conn_uids, list) and conn_uids else "")
        or (dhcp_uids[0] if isinstance(dhcp_uids, list) and dhcp_uids else "")
    )
    object_id = clean_str(raw.get("fuid") or raw.get("id"))
    if not uid and zeek_stream not in {"x509", "files", "ocsp", "pe"}:
        uid = object_id

    raw_domain = clean_str(
        raw.get("query")
        or raw.get("server_name")
        or raw.get("host")
        or raw.get("host_name")
    )
    domain = ""
    if raw_domain:
        cand_dom = raw_domain.strip()
        if cand_dom.count(":") == 1:
            h_part, p_part = cand_dom.rsplit(":", 1)
            if p_part.isdigit():
                cand_dom = h_part
        if ip_class(cand_dom) == "other":
            domain = cand_dom
        elif not dst_ip:
            dst_ip = normalize_ip(cand_dom)
    uri = clean_str(raw.get("uri"))
    url = f"{raw_domain}{uri}" if (raw_domain and uri) else uri
    smb_path = clean_str(raw.get("path"))
    smb_name = clean_str(raw.get("name"))
    smb_full = f"{smb_path}\\{smb_name}" if (smb_path and smb_name) else (smb_path or smb_name)
    named_pipe = clean_str(raw.get("named_pipe"))
    target_path = clean_str(
        raw.get("filename")
        or raw.get("certificate.subject")
        or smb_full
        or named_pipe
    )
    rpc_endpoint = clean_str(raw.get("endpoint"))
    rpc_op = clean_str(raw.get("operation"))
    cipher = clean_str(raw.get("cipher"))
    raw_client = clean_str(raw.get("client"))
    client_user = "" if (zeek_stream == "ssh" or raw_client.lower().startswith("ssh-")) else raw_client
    user = clean_str(raw.get("username") or client_user)
    action = clean_str(
        raw.get("method")
        or rpc_op
        or raw.get("action")
        or raw.get("request_type")
        or raw.get("service")
        or raw.get("conn_state")
        or raw.get("mime_type")
        or raw.get("qtype_name")
        or raw.get("cmd")
        or raw.get("command")
    )

    extra: dict[str, Any] = {}
    for key in (
        "proto",
        "service",
        "conn_state",
        "duration",
        "history",
        "orig_bytes",
        "resp_bytes",
        "orig_ip_bytes",
        "resp_ip_bytes",
        "orig_pkts",
        "resp_pkts",
        "local_orig",
        "local_resp",
        "tunnel_parents",
        "request_body_len",
        "response_body_len",
        "orig_mime_types",
        "resp_mime_types",
        "username",
        "user_agent",
        "status_code",
        "answers",
        "TTLs",
        "rejected",
        "rcode_name",
        "qtype_name",
        "mime_type",
        "source",
        "is_orig",
        "seen_bytes",
        "total_bytes",
        "md5",
        "sha1",
        "sha256",
        "mailfrom",
        "rcptto",
        "subject",
        "established",
        "version",
        "helo",
        "certificate.subject",
        "certificate.issuer",
        "certificate.not_valid_before",
        "certificate.not_valid_after",
        "san.dns",
        "fuid",
        "conn_uids",
        "cert_chain_fuids",
        "ja3",
        "ja3s",
        "host_name",
        "assigned_addr",
        "client_addr",
        "mac",
        "is_exe",
        "subsystem",
        "compile_ts",
        "has_cert_table",
        "section_names",
        "endpoint",
        "operation",
        "named_pipe",
        "cipher",
        "client",
        "client_name",
        "encryption_level",
        "encryption_method",
        "share_type",
        "domainname",
        "hostname",
        "server_dns_computer_name",
        "success",
        "orig_fuids",
        "resp_fuids",
        "referrer",
        "validation_status",
        "issuer",
        "auth_success",
        "auth_attempts",
        "direction",
        "server",
        "hassh",
        "fuids",
        "cmd",
        "command",
        "arg",
        "reply_code",
        "error_msg",
        "note",
        "msg",
        "sub",
        "opcode",
        "filter",
        "base_object",
        "attributes",
        "cookie",
        "result",
        "security_protocol",
        "tunnel_type",
        "request.host",
        "request.p",
        "bound.host",
        "bound.p",
    ):
        val = raw.get(key)
        if val not in (None, "", "-", []):
            extra[key] = val
    if "TTLs" not in extra:
        ttls_low = raw.get("ttls")
        if ttls_low not in (None, "", "-", []):
            extra["TTLs"] = ttls_low
    for nest_key in ("request", "bound"):
        nest_obj = raw.get(nest_key)
        if isinstance(nest_obj, dict):
            for sub_key in ("host", "p"):
                flat_k = f"{nest_key}.{sub_key}"
                if flat_k not in extra:
                    sub_val = nest_obj.get(sub_key)
                    if sub_val not in (None, "", "-", []):
                        extra[flat_k] = sub_val
    if "cmd" in extra and "command" not in extra:
        extra["command"] = extra["cmd"]
    elif "command" in extra and "cmd" not in extra and zeek_stream == "mysql":
        extra["cmd"] = extra["command"]
    if object_id and zeek_stream in {"x509", "files", "ocsp", "pe"} and "fuid" not in extra:
        extra["fuid"] = object_id

    endpoint = f"{src_ip}:{src_port}->{dst_ip}:{dst_port}" if (src_ip or dst_ip) else ""
    ua = clean_str(raw.get("user_agent"))
    mail_info = clean_str(raw.get("subject") or raw.get("mailfrom"))
    rdp_client = clean_str(extra.get("client_name"))
    socks_req = clean_str(extra.get("request.host"))
    socks_req_p = clean_str(extra.get("request.p"))
    socks_hint = f"socks={socks_req}:{socks_req_p}" if (socks_req and socks_req_p) else (f"socks={socks_req}" if socks_req else "")
    proto_hints = " ".join(
        h
        for h in (
            f"ep={rpc_endpoint}" if rpc_endpoint else "",
            f"op={rpc_op}" if rpc_op else "",
            f"cipher={cipher}" if cipher else "",
            f"client={rdp_client}" if rdp_client else "",
            socks_hint,
            f"user={user}" if user else "",
        )
        if h
    )
    summary_parts = [
        p
        for p in (
            f"zeek:{zeek_stream}",
            endpoint,
            action,
            domain,
            uri,
            target_path,
            proto_hints,
            f"ua={ua}" if ua else "",
            mail_info,
        )
        if p
    ]

    raw_host = clean_str(raw.get("hostname") or raw.get("server_dns_computer_name"))
    host = normalize_host(raw_host, ref.filepath)
    return NormalizedEvent(
        physical_id=ref.physical_id,
        filepath=ref.filepath,
        linenumber=ref.linenumber,
        source_type=f"zeek_{zeek_stream}",
        timestamp=timestamp,
        host=host,
        event_type=f"zeek:{zeek_stream}",
        action=action,
        user=user,
        object_id=object_id,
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
