from __future__ import annotations

import json
import re
from collections import defaultdict
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from submission_agent.schema import IndexedRef
from submission_agent.utils.logging_utils import get_logger

logger = get_logger("aptagent.parsers.index_loader")

BASH_TIMESTAMP_RE = re.compile(r"^#\d+$")
XML_EVENT_RE = re.compile(r"<Event\b.*?</Event>", flags=re.DOTALL)
XML_EVENT_START_RE = re.compile(r"<Event(?=[^\w])")
_XML_EVENT_END = "</Event>"
_SYSLOG_BARE_NAMES = frozenset({"syslog", "messages", "auth", "secure"})


def is_bash_history_path(filepath: str | Path) -> bool:
    name = Path(filepath).name.lower()
    return name == ".bash_history" or name.endswith(".bash_history")


def _is_plausible_event_end(buf: str, end_pos: int, end_len: int, eof: bool) -> bool | None:
    after = buf[end_pos + end_len :]
    stripped = after.lstrip()
    if not stripped:
        return True if eof else None
    if stripped.startswith("</Events") or XML_EVENT_START_RE.match(stripped) is not None:
        return True
    if len(stripped) < 9 and not eof:
        return None
    next_start = XML_EVENT_START_RE.search(stripped)
    next_end = stripped.find(_XML_EVENT_END)
    return not (next_end != -1 and (next_start is None or next_end < next_start.start()))


def _iter_xml_event_blocks(path: Path, *, chunk_size: int = 262144) -> Iterator[str]:
    buf = ""
    event_start = -1
    search_from = 0
    end_len = len(_XML_EVENT_END)
    with path.open("r", encoding="utf-8-sig", errors="replace") as handle:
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
                plausible = _is_plausible_event_end(buf, end, end_len, eof)
                if plausible is None:
                    if event_start > 0:
                        buf = buf[event_start:]
                        end -= event_start
                        event_start = 0
                    search_from = end
                    break
                if not plausible:
                    search_from = end + end_len
                    continue
                block_end = end + end_len
                yield buf[event_start:block_end]
                event_start = -1
                pos = block_end
            if eof:
                break


def load_index_entries(index_path: Path) -> list[IndexedRef]:
    data = json.loads(index_path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict):
        raise ValueError(f"{index_path} 不是以 physical_record_id 为键的 JSON 对象")
    refs: list[IndexedRef] = []
    skipped = 0
    for physical_id, entry in data.items():
        if not isinstance(entry, dict):
            skipped += 1
            continue
        filepath = entry.get("filepath")
        linenumber = entry.get("linenumber")
        if not isinstance(filepath, str) or not filepath.strip():
            skipped += 1
            continue
        if isinstance(linenumber, bool) or not isinstance(linenumber, int) or linenumber < 1:
            skipped += 1
            continue
        refs.append(IndexedRef(physical_id=physical_id, filepath=filepath, linenumber=linenumber))
    if skipped:
        logger.warning("%s 跳过 %d 条无效索引记录", index_path, skipped)
    return refs


def load_valid_id_set(index_path: Path) -> set[str]:
    data = json.loads(index_path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict):
        raise ValueError(f"{index_path} 不是 JSON 对象")
    return set(data.keys())


def resolve_data_path(raw_filepath: str, data_dir: Path) -> Path:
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
    records: list[dict[str, Any]] = []
    timestamp: int | None = None
    command_lines: list[str] = []
    with path.open("r", encoding="utf-8-sig", errors="replace") as handle:
        for raw_line in handle:
            text = raw_line.rstrip("\r\n")
            if BASH_TIMESTAMP_RE.fullmatch(text):
                if timestamp is not None:
                    records.append({"timestamp": timestamp, "command_lines": command_lines})
                else:
                    # Timestamped histories are indexed by marker, not by preamble line.
                    records.clear()
                timestamp = int(text[1:])
                command_lines = []
            elif timestamp is not None:
                command_lines.append(text)
            elif text.strip():
                records.append({"timestamp": None, "command_lines": [text]})
    if timestamp is not None:
        records.append({"timestamp": timestamp, "command_lines": command_lines})
    return records


def iter_raw_records_grouped(
    index_path: Path,
    data_dir: Path,
    *,
    only_ids: set[str] | None = None,
) -> Iterator[tuple[IndexedRef, dict[str, Any]]]:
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
                or Path(fp).name.lower() in _SYSLOG_BARE_NAMES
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
        try:
            data_path = resolve_data_path(raw_filepath, data_dir)
        except ValueError as err:
            logger.warning("跳过不安全路径 %s (%d 条索引): %s", raw_filepath, len(file_refs), err)
            continue
        if not data_path.is_file():
            logger.warning("跳过缺失数据文件 %s (%d 条索引)", data_path, len(file_refs))
            continue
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
            try:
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
            except OSError as err:
                logger.warning("读取 XML 文件失败 %s: %s", data_path, err)
                continue

            if matched_events < len(by_line):
                missing = sorted(ln for ln in by_line if ln > actual_events)
                logger.warning(
                    "跳过 %s 越界 Event 索引（total=%d, missing=%s, count=%d）",
                    data_path,
                    actual_events,
                    missing[:3],
                    len(missing),
                )

        elif is_bash_history_path(data_path):
            try:
                records = parse_bash_history_file(data_path)
            except OSError as err:
                logger.warning("读取 bash_history 文件失败 %s: %s", data_path, err)
                continue
            oob_lines: list[int] = []
            for ref in file_refs:
                if ref.linenumber > len(records):
                    oob_lines.append(ref.linenumber)
                    continue
                rec = records[ref.linenumber - 1]
                yield ref, {
                    "raw_text": "\n".join(rec["command_lines"]),
                    "timestamp": rec["timestamp"],
                }
            if oob_lines:
                logger.warning(
                    "跳过 %s 越界记录（total=%d, missing=%s, count=%d）",
                    data_path,
                    len(records),
                    sorted(oob_lines)[:3],
                    len(oob_lines),
                )
            del records

        else:
            by_line: dict[int, list[IndexedRef]] = defaultdict(list)
            max_line = 0
            for ref in file_refs:
                by_line[ref.linenumber].append(ref)
                if ref.linenumber > max_line:
                    max_line = ref.linenumber

            matched_lines = 0
            actual_lines = 0
            try:
                with data_path.open("r", encoding="utf-8-sig", errors="replace") as handle:
                    for idx, raw_line in enumerate(handle, start=1):
                        actual_lines = idx
                        targets = by_line.get(idx)
                        if targets is None:
                            if idx >= max_line:
                                break
                            continue
                        matched_lines += 1
                        stripped_line = raw_line.strip()
                        if suffix in {".json", ".jsonl", ".ndjson"} or (
                            suffix == ".log" and stripped_line.startswith("{") and stripped_line.endswith("}")
                        ):
                            if stripped_line:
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
            except OSError as err:
                logger.warning("读取日志文件失败 %s: %s", data_path, err)
                continue

            if matched_lines < len(by_line):
                missing = sorted(ln for ln in by_line if ln > actual_lines)
                logger.warning(
                    "跳过 %s 越界行号（file_lines=%d, missing=%s, count=%d）",
                    data_path,
                    actual_lines,
                    missing[:3],
                    len(missing),
                )
