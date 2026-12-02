"""Memory-efficient, file-grouped loader for ``Label_Index.json`` and raw log files.

Reading grouped by ``filepath`` opens and releases one log file at a time instead
of retaining all 200k-400k raw lines across 35-40 files simultaneously in memory.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import TYPE_CHECKING, Any

from submission_agent.parsers.common import classify_filepath, normalize_host
from submission_agent.parsers.linux_logs import iter_audit_records
from submission_agent.schema import IndexedRef

if TYPE_CHECKING:
    from submission_agent.schema import ScanCoverage

RecordErrorHandler = Callable[[IndexedRef, Exception], None]
StopCheck = Callable[[], bool]

BASH_TIMESTAMP_RE = re.compile(r"^#\d+$")
_XML_BOUNDARY = re.compile(r"<!\[CDATA\[|<!--|</Event>|<Event(?=[\s/>])")
_XML_LITERAL_END = {"<![CDATA[": "]]>", "<!--": "-->"}


def _iter_xml_event_blocks(
    path: Path, *, chunk_size: int = 262144, stopped: StopCheck | None = None,
) -> Iterator[str]:
    # Inputs include both wrapped XML documents and consecutive standalone
    # events. A fragment with malformed fields must consume only its own ID.
    buf = ""
    pos = 0
    start = None
    literal_end = None
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        while True:
            if stopped and stopped():
                return
            chunk = handle.read(chunk_size)
            if not chunk:
                if start is not None:
                    yield buf[start:]
                return
            buf += chunk
            while True:
                if literal_end:
                    end = buf.find(literal_end, pos)
                    if end < 0:
                        pos = max(pos, len(buf) - len(literal_end) + 1)
                        break
                    pos = end + len(literal_end)
                    literal_end = None
                match = _XML_BOUNDARY.search(buf, pos)
                if match is None:
                    # The longest delimiter, "<![CDATA[", can straddle chunks.
                    pos = max(pos, len(buf) - 8)
                    break
                token = match.group()
                pos = match.end()
                if token in _XML_LITERAL_END:
                    literal_end = _XML_LITERAL_END[token]
                elif token == "</Event>":
                    if start is not None:
                        yield buf[start:pos]
                        start = None
                else:
                    if start is not None:
                        yield buf[start:match.start()]
                    start = match.start()
            discard = pos if start is None else start
            buf = buf[discard:]
            pos -= discard
            if start is not None:
                start = 0


def _read_index(index_path: Path) -> dict[str, Any]:
    data = json.loads(index_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{index_path} 不是以 physical_record_id 为键的 JSON 对象")
    return data


def _index_ref(physical_id: str, entry: Any) -> IndexedRef:
    if not isinstance(entry, dict):
        raise ValueError(f"存在非对象的索引值: {physical_id!r}")
    filepath = entry.get("filepath")
    linenumber = entry.get("linenumber")
    if not isinstance(filepath, str) or not filepath.strip():
        raise ValueError(f"索引 {physical_id!r} 缺少有效 filepath")
    if isinstance(linenumber, bool) or not isinstance(linenumber, int) or linenumber < 1:
        raise ValueError(f"索引 {physical_id!r} 的 linenumber 无效: {linenumber!r}")
    return IndexedRef(physical_id=physical_id, filepath=filepath, linenumber=linenumber)


def load_index_entries(index_path: Path) -> list[IndexedRef]:
    """Load ``Label_Index.json`` into validated ``IndexedRef`` objects."""
    return [_index_ref(pid, entry) for pid, entry in _read_index(index_path).items()]


def load_valid_id_set(index_path: Path) -> set[str]:
    """Return all physical IDs from the index, including unparseable records."""
    return set(_read_index(index_path))


def resolve_data_path(raw_filepath: str, data_dir: Path) -> Path:
    """Safely resolve a ``data/...`` relative filepath under ``data_dir``."""
    relative = Path(raw_filepath)
    if relative.parts and relative.parts[0] == "data":
        relative = Path(*relative.parts[1:])
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError(f"索引包含不安全的数据路径: {raw_filepath!r}")
    root_resolved = data_dir.resolve()
    candidate = (data_dir / relative).resolve()
    if root_resolved != candidate and root_resolved not in candidate.parents:
        raise ValueError(f"数据路径越过数据目录: {raw_filepath!r}")
    return candidate


def _iter_lines(path: Path, stopped: StopCheck | None = None) -> Iterator[str]:
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for i, line in enumerate(handle):
            if i % 256 == 0 and stopped and stopped():
                return
            yield line.rstrip("\r\n")


def _iter_bash_history(lines: Iterable[str]) -> Iterator[dict[str, Any]]:
    timestamp: int | None = None
    saw_marker = False
    command_lines: list[str] = []
    for text in lines:
        if BASH_TIMESTAMP_RE.fullmatch(text):
            if saw_marker:
                yield {"timestamp": timestamp, "command_lines": command_lines}
                command_lines = []
            # Some files have leading lines before the first marker. Keep
            # those with the first command, as in the original loader.
            saw_marker = True
            try:
                timestamp = int(text[1:])
            except ValueError:
                timestamp = None
        else:
            command_lines.append(text)
    if not saw_marker:
        for line in command_lines:
            if line.strip():
                yield {"timestamp": None, "command_lines": [line]}
    else:
        yield {"timestamp": timestamp, "command_lines": command_lines}


def parse_bash_history_file(path: Path) -> list[dict[str, Any]]:
    """Return the timestamp-delimited logical history records in file order."""
    return list(_iter_bash_history(_iter_lines(path)))


def _file_records(
    path: Path, kind: str, filepath: str, stopped: StopCheck | None,
) -> Iterator[str | dict[str, Any]]:
    if kind == "windows_xml":
        yield from _iter_xml_event_blocks(path, stopped=stopped)
        return
    lines = _iter_lines(path, stopped)
    if kind == "bash_history":
        for record in _iter_bash_history(lines):
            yield {"raw_text": "\n".join(record["command_lines"]), "timestamp": record["timestamp"]}
    elif kind == "auditd":
        yield from iter_audit_records(lines, default_host=normalize_host("", filepath))
    else:
        yield from lines


def _record_dict(value: str | dict[str, Any], kind: str, *, tolerate_errors: bool) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if kind == "json":
        try:
            parsed = json.loads(value)
            if not isinstance(parsed, dict):
                raise ValueError("JSON log record must be an object")
            return parsed
        except (ValueError, RecursionError):
            # Historical strict-API callers use the raw fallback to inspect
            # malformed JSONL. Monitored scans account for the bad record.
            if tolerate_errors:
                raise
    return {"raw_text": value}


def iter_raw_records_grouped(
    index_path: Path,
    data_dir: Path,
    *,
    only_ids: set[str] | None = None,
    on_record_error: RecordErrorHandler | None = None,
    should_stop: StopCheck | None = None,
    coverage: ScanCoverage | None = None,
) -> Iterator[tuple[IndexedRef, dict[str, Any]]]:
    """Yield indexed records in logical file order, opening one data file at a time.

    Supplying coverage or an error handler skips individual bad references.
    Invalid top-level indexes still raise. The stop check also runs while
    reading sparse targets, multiline XML, and buffered audit/history logs.
    """
    entries = _read_index(index_path)
    if coverage is not None:
        coverage.indexed_records = len(entries) if only_ids is None else len(only_ids.intersection(entries))
    tolerant = coverage is not None or on_record_error is not None
    interrupted = False

    def stopped() -> bool:
        nonlocal interrupted
        if not interrupted and should_stop is not None and should_stop():
            interrupted = True
            if coverage is not None:
                coverage.truncated_by_deadline = True
        return interrupted

    def reject(ref: IndexedRef, error: Exception) -> None:
        if not tolerant:
            raise error
        if coverage is not None:
            coverage.skipped_records += 1
        if on_record_error is not None:
            on_record_error(ref, error)

    groups: dict[str, list[IndexedRef]] = defaultdict(list)
    ids = entries if only_ids is None else only_ids.intersection(entries)
    for i, pid in enumerate(ids):
        if i % 1024 == 0 and should_stop and stopped():
            return
        entry = entries[pid]
        try:
            ref = _index_ref(pid, entry)
        except ValueError as exc:
            fields = entry if isinstance(entry, dict) else {}
            name, number = fields.get("filepath"), fields.get("linenumber")
            ref = IndexedRef(pid, name if isinstance(name, str) else "",
                             number if type(number) is int else 0)
            reject(ref, exc)
            continue
        groups[ref.filepath].append(ref)
    del ids, entries

    # Undated RFC3164 logs consume a year inferred from already-visited sources.
    for filepath in sorted(groups, key=lambda fp: (classify_filepath(fp) == "syslog", fp)):
        if should_stop and stopped():
            return
        pending: dict[int, list[IndexedRef]] = defaultdict(list)
        for i, ref in enumerate(groups.pop(filepath)):
            if i % 1024 == 0 and should_stop and stopped():
                return
            pending[ref.linenumber].append(ref)
        try:
            path = resolve_data_path(filepath, data_dir)
            kind = classify_filepath(filepath)
            rows = _file_records(path, kind, filepath, stopped if should_stop is not None else None)
            line = 0
            for line, value in enumerate(rows, 1):
                targets = pending.pop(line, ())
                if not targets:
                    continue
                try:
                    record = _record_dict(value, kind, tolerate_errors=tolerant)
                except (ValueError, RecursionError) as exc:
                    for ref in targets:
                        reject(ref, exc)
                else:
                    for ref in targets:
                        if should_stop and stopped():
                            return
                        yield ref, record
                if not pending:
                    break
            if interrupted:
                return
            if pending:
                raise ValueError(f"{path} 存在越界行号（file_lines={line}, missing={sorted(pending)[:3]}）")
        except (OSError, ValueError) as exc:
            if not tolerant:
                raise
            for targets in pending.values():
                for ref in targets:
                    if should_stop and stopped():
                        return
                    reject(ref, exc)
