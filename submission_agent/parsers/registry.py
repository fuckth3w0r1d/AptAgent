from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from submission_agent.parsers.ecar import parse_ecar_record
from submission_agent.parsers.index_loader import iter_raw_records_grouped
from submission_agent.parsers.linux_logs import (
    parse_bash_history_record,
    parse_syslog_record,
    parse_text_fallback,
    parse_web_access_record,
)
from submission_agent.parsers.windows_xml import parse_windows_xml_record
from submission_agent.parsers.zeek import parse_zeek_record
from submission_agent.schema import IndexedRef, NormalizedEvent

RecordParser = Callable[[IndexedRef, dict[str, Any]], NormalizedEvent]

ZEEK_STREAMS = {
    "conn",
    "dns",
    "http",
    "ssl",
    "files",
    "x509",
    "ocsp",
    "dhcp",
    "smtp",
    "pe",
    "smb_files",
    "smb_mapping",
    "kerberos",
    "ntlm",
    "dce_rpc",
    "ssh",
    "rdp",
    "ftp",
    "weird",
    "notice",
    "tunnel",
    "sip",
    "mysql",
    "dpd",
    "software",
    "known_hosts",
    "known_services",
}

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
    if isinstance(raw, dict) and "ts" in raw and any(k in raw for k in _ZEEK_INDICATOR_KEYS):
        return parse_zeek_record(ref, raw, zeek_stream=stream_hint or "unknown")
    return parse_ecar_record(ref, raw)


class ParserRegistry:
    _custom_matchers: list[tuple[Callable[[Path], bool], RecordParser]] = []

    @classmethod
    def register(cls, matcher: Callable[[Path], bool]) -> Callable[[RecordParser], RecordParser]:
        def decorator(func: RecordParser) -> RecordParser:
            cls._custom_matchers.append((matcher, func))
            return func

        return decorator

    @classmethod
    def resolve(cls, filepath: str) -> RecordParser:
        path = Path(filepath)
        for matcher, parser in cls._custom_matchers:
            if matcher(path):
                return parser

        name = path.name.lower()
        stem = path.stem.lower()
        suffix = path.suffix.lower()

        if name == "ecar.json":
            return parse_ecar_record
        if suffix == ".json" and stem in ZEEK_STREAMS:
            return lambda ref, raw, _s=stem: parse_zeek_record(ref, raw, zeek_stream=_s)
        if suffix == ".xml":
            if "sysmon" in name:
                return lambda ref, raw: parse_windows_xml_record(ref, raw, source_type="sysmon")
            if "security" in name:
                return lambda ref, raw: parse_windows_xml_record(ref, raw, source_type="win_security")
            return lambda ref, raw: parse_windows_xml_record(ref, raw, source_type="win_xml")
        if suffix == ".bash_history":
            return parse_bash_history_record
        if "web_access" in name or "access.log" in name or "access_log" in name:
            return parse_web_access_record
        if "syslog" in name or suffix == ".log":
            return parse_syslog_record
        if suffix == ".json":
            return lambda ref, raw, _s=stem: _parse_json_auto(ref, raw, stream_hint=_s)
        return parse_text_fallback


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
        cmd_preview = assembled[:1200]
        for _, ev in ordered:
            ev.extra["ScriptBlockText"] = assembled
            ev.command_line = cmd_preview
    return [ev for _, ev in ordered]


def iter_normalized_events(
    index_path: Path,
    data_dir: Path,
    *,
    only_ids: set[str] | None = None,
) -> Iterator[NormalizedEvent]:
    last_filepath = ""
    parser: RecordParser = parse_text_fallback
    inferred_year: int | None = None
    anchor_ts: float | None = None
    last_syslog_ts: float | None = None
    pending_4104: dict[tuple[str, str], tuple[int, list[tuple[int, NormalizedEvent]]]] = {}
    for ref, raw in iter_raw_records_grouped(index_path, data_dir, only_ids=only_ids):
        if ref.filepath != last_filepath:
            if pending_4104:
                for _, parts in pending_4104.values():
                    yield from _flush_scriptblock_group(parts)
                pending_4104.clear()
            last_filepath = ref.filepath
            parser = ParserRegistry.resolve(ref.filepath)
            last_syslog_ts = anchor_ts
        if parser is parse_syslog_record:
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
        if event.event_type == "WinPS:4104":
            sb_id = str(event.extra.get("ScriptBlockId") or "").strip().lower()
            msg_total = _parse_positive_int(event.extra.get("MessageTotal"))
            msg_num = _parse_positive_int(event.extra.get("MessageNumber"))
            if sb_id and msg_total > 1 and msg_num >= 1:
                gkey = (event.host, sb_id)
                total_exp, parts = pending_4104.get(gkey, (msg_total, []))
                parts.append((msg_num, event))
                pending_4104[gkey] = (max(total_exp, msg_total), parts)
                if len(parts) >= max(total_exp, msg_total):
                    pending_4104.pop(gkey, None)
                    yield from _flush_scriptblock_group(parts)
                continue
        yield event
    if pending_4104:
        for _, parts in pending_4104.values():
            yield from _flush_scriptblock_group(parts)
        pending_4104.clear()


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
