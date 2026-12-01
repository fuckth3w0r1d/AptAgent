"""Filepath-to-parser registry and normalized event iterator."""

from __future__ import annotations

from collections.abc import Callable, Iterator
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
}


class ParserRegistry:
    """Extensible dispatch from log filename/suffix to record parser."""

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
        if "web_access" in name or "access.log" in name:
            return parse_web_access_record
        if "syslog" in name or suffix == ".log":
            return parse_syslog_record
        if suffix == ".json":
            return parse_ecar_record
        return parse_text_fallback


def iter_normalized_events(
    index_path: Path,
    data_dir: Path,
    *,
    only_ids: set[str] | None = None,
) -> Iterator[NormalizedEvent]:
    """Stream normalized events across all (or selected) files listed in ``Label_Index.json``."""
    last_filepath = ""
    parser: RecordParser = parse_text_fallback
    for ref, raw in iter_raw_records_grouped(index_path, data_dir, only_ids=only_ids):
        if ref.filepath != last_filepath:
            last_filepath = ref.filepath
            parser = ParserRegistry.resolve(ref.filepath)
        yield parser(ref, raw)


def load_events_by_ids(
    index_path: Path,
    data_dir: Path,
    target_ids: set[str],
) -> dict[str, NormalizedEvent]:
    """Targeted lookup of a small subset of normalized events by ``physical_id``."""
    if not target_ids:
        return {}
    return {
        event.physical_id: event
        for event in iter_normalized_events(index_path, data_dir, only_ids=target_ids)
    }
