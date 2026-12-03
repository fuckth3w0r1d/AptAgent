from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from submission_agent.parsers.ecar import parse_ecar_record
from submission_agent.parsers.index_loader import is_bash_history_path, iter_raw_records_grouped
from submission_agent.parsers.linux_logs import (
    parse_bash_history_record,
    parse_syslog_record,
    parse_text_fallback,
    parse_web_access_record,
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
        "dhcp",
        "dns",
        "files",
        "http",
        "ocsp",
        "pe",
        "smtp",
        "ssl",
        "x509",
    }
)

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
    @classmethod
    def resolve(cls, filepath: str) -> RecordParser:
        path = Path(filepath)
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
        if is_bash_history_path(path):
            return parse_bash_history_record
        if "web_access" in name or "access.log" in name or "access_log" in name:
            return parse_web_access_record
        if "syslog" in name or name in _SYSLOG_BARE_NAMES or suffix == ".log":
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
    inferred_year: int | None = None
    anchor_ts: float | None = None
    last_syslog_ts: float | None = None
    file_event_seq = 0
    pending_4104: dict[tuple[str, str], tuple[int, int, int, list[tuple[int, NormalizedEvent]]]] = {}
    for ref, raw in iter_raw_records_grouped(index_path, data_dir, only_ids=only_ids):
        if ref.filepath != last_filepath:
            if pending_4104:
                for _, _, _, parts in pending_4104.values():
                    yield from _flush_scriptblock_group(parts)
                pending_4104.clear()
            last_filepath = ref.filepath
            parser = ParserRegistry.resolve(ref.filepath)
            last_syslog_ts = anchor_ts
            file_event_seq = 0
        file_event_seq += 1
        try:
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
        yield event
    if pending_4104:
        for _, _, _, parts in pending_4104.values():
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
