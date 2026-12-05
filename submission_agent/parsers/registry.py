from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from submission_agent.parsers.auditd import AuditdSequenceAssembler, parse_auditd_record
from submission_agent.parsers.ecar import parse_ecar_record
from submission_agent.parsers.index_loader import (
    is_bash_history_path,
    iter_raw_records_grouped,
    resolve_data_path,
)
from submission_agent.parsers.linux_logs import (
    parse_bash_history_record,
    parse_syslog_record,
    parse_text_fallback,
    parse_web_access_record,
)
from submission_agent.parsers.structured_logs import (
    parse_apache_error_record,
    parse_generic_jsonl_record,
    parse_iis_fields_header,
    parse_iis_w3c_record,
    parse_kv_text_record,
    parse_suricata_fast_record,
    parse_wazuh_json_record,
    sniff_log_format,
)
from submission_agent.parsers.windows_xml import parse_windows_xml_record
from submission_agent.parsers.zeek import parse_zeek_record
from submission_agent.schema import IndexedRef, NormalizedEvent
from submission_agent.utils.logging_utils import get_logger

logger = get_logger("aptagent.parsers.registry")

RecordParser = Callable[[IndexedRef, dict[str, Any]], NormalizedEvent]
_SYSLOG_BARE_NAMES = frozenset({"syslog", "messages", "auth", "secure"})
_PENDING_4104_MAX_GAP = 64
_PENDING_4104_MAX_SPAN = 256

ZEEK_STREAMS = frozenset(
    {
        "conn",
        "dce_rpc",
        "dhcp",
        "dns",
        "files",
        "http",
        "ntlm",
        "ocsp",
        "pe",
        "rdp",
        "smb_files",
        "smb_mapping",
        "smtp",
        "ssh",
        "ssl",
        "x509",
    }
)


def _normalize_zeek_stream(raw_stem: str) -> str:
    s = (raw_stem or "").strip().lower()
    while s.startswith("zeek_"):
        s = s[5:]
    return s

_ZEEK_INDICATOR_KEYS = (
    "id.orig_h",
    "id.resp_h",
    "conn_uids",
    "tx_hosts",
    "rx_hosts",
    "assigned_addr",
    "uid",
)


def _parse_json_auto(ref: IndexedRef, raw: dict[str, Any], *, stream_hint: str) -> NormalizedEvent:
    if isinstance(raw, dict):
        if "ts" in raw and any(k in raw for k in _ZEEK_INDICATOR_KEYS):
            stream = _normalize_zeek_stream(stream_hint) or "unknown"
            return parse_zeek_record(ref, raw, zeek_stream=stream)
        if "rule" in raw and ("agent" in raw or "full_log" in raw or "manager" in raw):
            return parse_wazuh_json_record(ref, raw)
        if "object" in raw or "properties" in raw or "timestamp_ms" in raw:
            return parse_ecar_record(ref, raw)
        return parse_generic_jsonl_record(ref, raw)
    return parse_ecar_record(ref, raw)


def _sniff_file_head(raw_filepath: str, data_dir: Path, *, max_lines: int = 8) -> list[str]:
    try:
        path = resolve_data_path(raw_filepath, data_dir)
        if not path.is_file():
            return []
        lines: list[str] = []
        with path.open("r", encoding="utf-8-sig", errors="replace") as handle:
            for line in handle:
                stripped = line.strip()
                if stripped:
                    lines.append(stripped)
                    if len(lines) >= max_lines:
                        break
        return lines
    except Exception:
        return []


class ParserRegistry:
    @classmethod
    def resolve(
        cls,
        filepath: str,
        *,
        sample_lines: list[str] | None = None,
    ) -> tuple[RecordParser, str]:
        path = Path(filepath)
        name = path.name.lower()
        stem = path.stem.lower()
        suffix = path.suffix.lower()

        if name == "ecar.json":
            return parse_ecar_record, "ecar"
        norm_zeek = _normalize_zeek_stream(stem)
        if suffix == ".json" and norm_zeek in ZEEK_STREAMS:
            return (lambda ref, raw, _s=norm_zeek: parse_zeek_record(ref, raw, zeek_stream=_s)), f"zeek_{norm_zeek}"
        if suffix == ".xml":
            if "sysmon" in name:
                return (lambda ref, raw: parse_windows_xml_record(ref, raw, source_type="sysmon")), "sysmon"
            if "security" in name:
                return (lambda ref, raw: parse_windows_xml_record(ref, raw, source_type="win_security")), "win_security"
            return (lambda ref, raw: parse_windows_xml_record(ref, raw, source_type="win_xml")), "win_xml"
        if is_bash_history_path(path):
            return parse_bash_history_record, "bash_history"
        if suffix == ".json":
            return (lambda ref, raw, _s=stem: _parse_json_auto(ref, raw, stream_hint=_s)), "json_auto"

        if sample_lines:
            sniffed = sniff_log_format(filepath, sample_lines)
            if sniffed == "auditd":
                return parse_auditd_record, "auditd"
            if sniffed == "iis_w3c":
                return parse_iis_w3c_record, "iis_w3c"
            if sniffed == "suricata_fast":
                return parse_suricata_fast_record, "suricata_fast"
            if sniffed == "wazuh_json":
                return parse_wazuh_json_record, "wazuh_json"
            if sniffed == "apache_error":
                return parse_apache_error_record, "apache_error"
            if sniffed == "web_access":
                return parse_web_access_record, "web_access"
            if sniffed == "jsonl_generic":
                return parse_generic_jsonl_record, "jsonl_generic"
            if sniffed == "kv_generic":
                return parse_kv_text_record, "kv_generic"
            if sniffed == "syslog":
                return parse_syslog_record, "syslog"

        if "audit" in name and suffix == ".log":
            return parse_auditd_record, "auditd"
        if "web_access" in name or "access.log" in name or "access_log" in name:
            return parse_web_access_record, "web_access"
        if "syslog" in name or name in _SYSLOG_BARE_NAMES or suffix == ".log":
            return parse_syslog_record, "syslog"
        return parse_text_fallback, "text"


def _parse_positive_int(val: Any) -> int:
    try:
        n = int(str(val).strip())
        return n if n > 0 else 0
    except (TypeError, ValueError):
        return 0


def _flush_scriptblock_group(parts: list[tuple[int, NormalizedEvent]]) -> list[NormalizedEvent]:
    ordered = sorted(parts, key=lambda item: (item[0], item[1].linenumber, item[1].physical_id))
    chunks: list[str] = []
    seen_nums: set[int] = set()
    for msg_num, ev in ordered:
        if msg_num in seen_nums:
            continue
        seen_nums.add(msg_num)
        txt = str(ev.extra.get("ScriptBlockText") or ev.command_line or "")
        if txt:
            chunks.append(txt)
    assembled = "".join(chunks)[:16000]
    if assembled and len(ordered) > 1:
        head_ev = ordered[0][1]
        head_ev.extra["ScriptBlockText"] = assembled
        head_ev.extra["script_block_assembled"] = True
        head_ev.command_line = assembled[:1200]
        for _, cont_ev in ordered[1:]:
            cont_ev.extra["script_block_continuation"] = True
    return [ev for _, ev in ordered]


def iter_normalized_events(
    index_path: Path,
    data_dir: Path,
    *,
    only_ids: set[str] | None = None,
) -> Iterator[NormalizedEvent]:
    last_filepath = ""
    parser: RecordParser = parse_text_fallback
    format_tag = "text"
    iis_fields: list[str] | None = None
    inferred_year: int | None = None
    anchor_ts: float | None = None
    last_syslog_ts: float | None = None
    file_event_seq = 0
    pending_4104: dict[tuple[str, str], tuple[int, int, int, list[tuple[int, NormalizedEvent]]]] = {}
    audit_assembler = AuditdSequenceAssembler(max_pending=64)

    for ref, raw in iter_raw_records_grouped(index_path, data_dir, only_ids=only_ids):
        if ref.filepath != last_filepath:
            if pending_4104:
                for _, _, _, parts in pending_4104.values():
                    yield from _flush_scriptblock_group(parts)
                pending_4104.clear()
            yield from audit_assembler.flush()
            last_filepath = ref.filepath
            p_path = Path(ref.filepath)
            suf = p_path.suffix.lower()
            sample: list[str] | None = None
            if suf not in {".json", ".xml"} and not is_bash_history_path(p_path):
                sample = _sniff_file_head(ref.filepath, data_dir)
            parser, format_tag = ParserRegistry.resolve(ref.filepath, sample_lines=sample)
            iis_fields = None
            if format_tag == "iis_w3c" and sample:
                for sl in sample:
                    hdr = parse_iis_fields_header(sl)
                    if hdr:
                        iis_fields = hdr
                        break
            last_syslog_ts = anchor_ts
            file_event_seq = 0
        file_event_seq += 1
        try:
            if format_tag == "iis_w3c":
                raw_txt = str(raw.get("raw_text", ""))
                hdr = parse_iis_fields_header(raw_txt)
                if hdr:
                    iis_fields = hdr
                event = parse_iis_w3c_record(ref, raw, fields=iis_fields)
            elif parser is parse_syslog_record:
                event = parse_syslog_record(
                    ref,
                    raw,
                    default_year=inferred_year or 2024,
                    reference_ts=last_syslog_ts,
                )
                if event.timestamp is not None:
                    last_syslog_ts = event.timestamp
            else:
                event = parser(ref, raw)
                if anchor_ts is None and event.timestamp is not None:
                    try:
                        yr = datetime.fromtimestamp(event.timestamp, tz=UTC).year
                        if 2000 <= yr <= 2035:
                            inferred_year = yr
                            anchor_ts = event.timestamp
                    except (OverflowError, OSError, ValueError):
                        pass
        except Exception as err:
            logger.warning("跳过解析异常记录 %s (%s:%d): %s", ref.physical_id, ref.filepath, ref.linenumber, err)
            continue

        if pending_4104:
            stale_keys = [
                gk
                for gk, (_, first_seq, last_seq, _) in pending_4104.items()
                if (file_event_seq - last_seq) >= _PENDING_4104_MAX_GAP
                or (file_event_seq - first_seq) >= _PENDING_4104_MAX_SPAN
            ]
            for gk in stale_keys:
                _, _, _, stale_parts = pending_4104.pop(gk)
                yield from _flush_scriptblock_group(stale_parts)

        if event.event_type == "WinPS:4104":
            sb_id = str(event.extra.get("ScriptBlockId") or "").strip().lower()
            msg_total = _parse_positive_int(event.extra.get("MessageTotal"))
            msg_num = _parse_positive_int(event.extra.get("MessageNumber"))
            if sb_id and msg_total > 1 and msg_num >= 1:
                gkey = (event.host, sb_id)
                if gkey in pending_4104:
                    total_exp, first_seq, _, parts = pending_4104[gkey]
                else:
                    total_exp, first_seq, parts = msg_total, file_event_seq, []
                parts.append((msg_num, event))
                new_total = max(total_exp, msg_total)
                pending_4104[gkey] = (new_total, first_seq, file_event_seq, parts)
                if len(parts) >= new_total:
                    pending_4104.pop(gkey, None)
                    yield from _flush_scriptblock_group(parts)
                continue

        if event.source_type == "auditd":
            yield from audit_assembler.push(event)
            continue

        yield event

    if pending_4104:
        for _, _, _, parts in pending_4104.values():
            yield from _flush_scriptblock_group(parts)
        pending_4104.clear()
    yield from audit_assembler.flush()


def load_events_by_ids(
    index_path: Path,
    data_dir: Path,
    target_ids: set[str],
) -> dict[str, NormalizedEvent]:
    if not target_ids:
        return {}
    return {
        event.physical_id: event
        for event in iter_normalized_events(index_path, data_dir, only_ids=target_ids)
    }
