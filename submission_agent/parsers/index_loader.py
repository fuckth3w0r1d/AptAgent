"""Memory-efficient, file-grouped loader for ``Label_Index.json`` and raw log files.

Reading grouped by ``filepath`` opens and releases one log file at a time instead
of retaining all 200k-400k raw lines across 35-40 files simultaneously in memory.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from submission_agent.schema import IndexedRef

BASH_TIMESTAMP_RE = re.compile(r"^#\d+$")
XML_EVENT_RE = re.compile(r"<Event\b.*?</Event>", flags=re.DOTALL)
XML_EVENT_START_RE = re.compile(r"<Event(?=[^\w])")
_XML_EVENT_END = "</Event>"


def _iter_xml_event_blocks(path: Path, *, chunk_size: int = 262144) -> Iterator[str]:
    buf = ""
    event_start = -1
    search_from = 0
    end_len = len(_XML_EVENT_END)
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        while True:
            chunk = handle.read(chunk_size)
            eof = not chunk
            if chunk:
                buf += chunk
            pos = 0
            while True:
                if event_start < 0:
                    match = XML_EVENT_START_RE.search(buf, pos)
                    if match is None:
                        if not eof:
                            keep_from = max(pos, len(buf) - 6)
                            buf = buf[keep_from:]
                        break
                    event_start = match.start()
                    search_from = event_start + 6
                end = buf.find(_XML_EVENT_END, search_from)
                if end == -1:
                    if event_start > 0:
                        buf = buf[event_start:]
                        event_start = 0
                    search_from = max(6, len(buf) - (end_len - 1))
                    break
                block_end = end + end_len
                yield buf[event_start:block_end]
                event_start = -1
                pos = block_end
            if eof:
                break


def load_index_entries(index_path: Path) -> list[IndexedRef]:
    """Load ``Label_Index.json`` into validated ``IndexedRef`` objects."""
    data = json.loads(index_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{index_path} 不是以 physical_record_id 为键的 JSON 对象")
    refs: list[IndexedRef] = []
    for physical_id, entry in data.items():
        if not isinstance(entry, dict):
            raise ValueError(f"{index_path} 存在非对象的索引值: {physical_id!r}")
        filepath = entry.get("filepath")
        linenumber = entry.get("linenumber")
        if not isinstance(filepath, str) or not filepath.strip():
            raise ValueError(f"索引 {physical_id!r} 缺少有效 filepath")
        if isinstance(linenumber, bool) or not isinstance(linenumber, int) or linenumber < 1:
            raise ValueError(f"索引 {physical_id!r} 的 linenumber 无效: {linenumber!r}")
        refs.append(IndexedRef(physical_id=physical_id, filepath=filepath, linenumber=linenumber))
    return refs


def load_valid_id_set(index_path: Path) -> set[str]:
    """Return the set of all valid ``physical_record_id`` keys in ``Label_Index.json``."""
    data = json.loads(index_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{index_path} 不是 JSON 对象")
    return set(data.keys())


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


def parse_bash_history_file(path: Path) -> list[dict[str, Any]]:
    """Parse ``.bash_history`` per official rule: ``#<unix_ts>`` starts each record."""
    records: list[dict[str, Any]] = []
    timestamp: int | None = None
    command_lines: list[str] = []
    pending: list[str] = []
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for raw_line in handle:
            text = raw_line.rstrip("\r\n")
            if BASH_TIMESTAMP_RE.fullmatch(text):
                if timestamp is not None:
                    records.append({"timestamp": timestamp, "command_lines": command_lines})
                timestamp = int(text[1:])
                command_lines = []
            elif timestamp is None:
                pending.append(text)
            else:
                command_lines.append(text)
    if timestamp is not None:
        records.append({"timestamp": timestamp, "command_lines": command_lines})
    if not records:
        records = [
            {"timestamp": None, "command_lines": [line]}
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
            if line.strip()
        ]
    elif pending:
        records[0]["command_lines"] = pending + records[0]["command_lines"]
    return records


def iter_raw_records_grouped(
    index_path: Path,
    data_dir: Path,
    *,
    only_ids: set[str] | None = None,
) -> Iterator[tuple[IndexedRef, dict[str, Any]]]:
    """Stream ``(IndexedRef, raw_record_dict)`` grouped by file to keep peak RAM low.

    When ``only_ids`` is given, only files containing at least one requested ID
    are opened and only those records are yielded.
    """
    refs = load_index_entries(index_path)
    grouped: dict[str, list[IndexedRef]] = defaultdict(list)
    for ref in refs:
        if only_ids is not None and ref.physical_id not in only_ids:
            continue
        grouped[ref.filepath].append(ref)

    for raw_filepath in sorted(
        grouped,
        key=lambda fp: (
            1
            if (
                "syslog" in fp.lower()
                or (
                    fp.lower().endswith(".log")
                    and "web_access" not in fp.lower()
                    and "access" not in fp.lower()
                )
            )
            else 0,
            fp,
        ),
    ):
        file_refs = grouped[raw_filepath]
        data_path = resolve_data_path(raw_filepath, data_dir)
        suffix = data_path.suffix.lower()

        if suffix == ".xml":
            by_line: dict[int, list[IndexedRef]] = defaultdict(list)
            max_line = 0
            for ref in file_refs:
                by_line[ref.linenumber].append(ref)
                if ref.linenumber > max_line:
                    max_line = ref.linenumber

            matched_events = 0
            actual_events = 0
            for idx, block in enumerate(_iter_xml_event_blocks(data_path), start=1):
                actual_events = idx
                targets = by_line.get(idx)
                if targets is None:
                    if idx >= max_line:
                        break
                    continue
                matched_events += 1
                for ref in targets:
                    yield ref, {"raw_text": block}
                if idx >= max_line:
                    break

            if matched_events < len(by_line):
                missing = sorted(ln for ln in by_line if ln > actual_events)
                raise ValueError(
                    f"{data_path} 第 {missing[0]} 个 Event 超出范围（total={actual_events}）"
                )

        elif suffix == ".bash_history":
            records = parse_bash_history_file(data_path)
            for ref in file_refs:
                if ref.linenumber > len(records):
                    raise ValueError(f"{data_path} 第 {ref.linenumber} 条记录超出范围")
                rec = records[ref.linenumber - 1]
                yield ref, {
                    "raw_text": "\n".join(rec["command_lines"]),
                    "timestamp": rec["timestamp"],
                }
            del records

        else:
            # Stream JSONL and single-line text logs without holding entire file in RAM
            by_line: dict[int, list[IndexedRef]] = defaultdict(list)
            max_line = 0
            for ref in file_refs:
                by_line[ref.linenumber].append(ref)
                if ref.linenumber > max_line:
                    max_line = ref.linenumber

            matched_lines = 0
            actual_lines = 0
            with data_path.open("r", encoding="utf-8", errors="replace") as handle:
                for idx, raw_line in enumerate(handle, start=1):
                    actual_lines = idx
                    targets = by_line.get(idx)
                    if targets is None:
                        if idx >= max_line:
                            break
                        continue
                    matched_lines += 1
                    if suffix == ".json":
                        if raw_line.strip():
                            try:
                                parsed = json.loads(raw_line)
                            except json.JSONDecodeError:
                                parsed = {"raw_text": raw_line.rstrip("\r\n")}
                        else:
                            parsed = {"raw_text": raw_line}
                        if not isinstance(parsed, dict):
                            parsed = {"raw_text": raw_line.rstrip("\r\n")}
                    else:
                        parsed = {"raw_text": raw_line.rstrip("\r\n")}
                    for ref in targets:
                        yield ref, parsed
                    if idx >= max_line:
                        break

            if matched_lines < len(by_line):
                missing = sorted(ln for ln in by_line if ln > actual_lines)
                raise ValueError(
                    f"{data_path} 存在越界行号（file_lines={actual_lines}, missing={missing[:3]}）"
                )
