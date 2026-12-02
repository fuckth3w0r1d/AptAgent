from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from submission_agent.parsers.common import classify_filepath
from submission_agent.parsers.ecar import parse_ecar_record
from submission_agent.parsers.index_loader import RecordErrorHandler, StopCheck, iter_raw_records_grouped
from submission_agent.parsers.linux_logs import (
    parse_audit_record,
    parse_bash_history_record,
    parse_syslog_record,
    parse_text_fallback,
    parse_web_access_record,
)
from submission_agent.parsers.windows_xml import parse_windows_xml_record
from submission_agent.parsers.zeek import parse_zeek_record
from submission_agent.schema import IndexedRef, NormalizedEvent

if TYPE_CHECKING:
    from submission_agent.schema import ScanCoverage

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

        kind = classify_filepath(path)
        if kind == "json":
            stem = path.stem.lower()
            if stem == "ecar":
                return parse_ecar_record
            if stem in ZEEK_STREAMS:
                return lambda ref, raw: parse_zeek_record(ref, raw, zeek_stream=stem)
            return lambda ref, raw: _parse_json_auto(ref, raw, stream_hint=stem)
        return {
            "windows_xml": parse_windows_xml_record,
            "bash_history": parse_bash_history_record,
            "auditd": parse_audit_record,
            "syslog": parse_syslog_record,
            "web_access": parse_web_access_record,
        }.get(kind, parse_text_fallback)


_SCENARIO_YEAR_RE = re.compile(r"(?:^|\D)(20[1-3]\d)(?:\D|$)")


def _infer_year_from_path(path: Path) -> int | None:
    m = _SCENARIO_YEAR_RE.search(path.parent.name)
    if m:
        return int(m.group(1))
    return None


def iter_normalized_events(
    index_path: Path,
    data_dir: Path,
    *,
    only_ids: set[str] | None = None,
    on_record_error: RecordErrorHandler | None = None,
    should_stop: StopCheck | None = None,
    coverage: ScanCoverage | None = None,
) -> Iterator[NormalizedEvent]:
    last_filepath = ""
    parser: RecordParser = parse_text_fallback
    inferred_year: int | None = _infer_year_from_path(index_path)
    records = iter_raw_records_grouped(index_path, data_dir, only_ids=only_ids,
                                      coverage=coverage, should_stop=should_stop,
                                      on_record_error=on_record_error)
    for ref, raw in records:
        try:
            if ref.filepath != last_filepath:
                parser = ParserRegistry.resolve(ref.filepath)
                last_filepath = ref.filepath
            if parser is parse_syslog_record:
                event = parse_syslog_record(ref, raw, default_year=inferred_year or 2024)
            else:
                event = parser(ref, raw)
        except Exception as exc:
            if coverage is None and on_record_error is None:
                raise
            if coverage is not None:
                coverage.skipped_records += 1
            if on_record_error is not None:
                on_record_error(ref, exc)
            continue
        if inferred_year is None and event.timestamp is not None and parser is not parse_syslog_record:
            try:
                yr = datetime.fromtimestamp(event.timestamp, tz=UTC).year
                if 2000 <= yr <= 2035:
                    inferred_year = yr
            except (OverflowError, OSError, ValueError):
                pass
        if coverage is not None:
            coverage.parsed_events += 1
        yield event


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
