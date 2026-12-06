from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from submission_agent.parsers.auditd import AuditdSequenceAssembler, parse_auditd_record
from submission_agent.parsers.common import normalize_host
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
    is_suricata_eve,
    parse_apache_error_record,
    parse_generic_jsonl_record,
    parse_iis_fields_header,
    parse_iis_w3c_record,
    parse_kv_text_record,
    parse_suricata_eve_record,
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
        "ftp",
        "http",
        "kerberos",
        "ldap",
        "ldap_search",
        "mysql",
        "notice",
        "ntlm",
        "ocsp",
        "pe",
        "rdp",
        "smb_files",
        "smb_mapping",
        "smtp",
        "socks",
        "ssh",
        "ssl",
        "tunnel",
        "weird",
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
    obj = raw
    if "raw_text" in raw and len(raw) == 1:
        try:
            parsed = json.loads(str(raw["raw_text"]))
            if isinstance(parsed, dict):
                obj = parsed
        except json.JSONDecodeError:
            pass
    if isinstance(obj, dict):
        if "ts" in obj and any(k in obj for k in _ZEEK_INDICATOR_KEYS):
            stream = _normalize_zeek_stream(stream_hint) or "unknown"
            return parse_zeek_record(ref, obj, zeek_stream=stream)
        if "rule" in obj and ("agent" in obj or "full_log" in obj or "manager" in obj):
            return parse_wazuh_json_record(ref, obj)
        if is_suricata_eve(obj):
            return parse_suricata_eve_record(ref, obj)
        if "object" in obj or "properties" in obj or "timestamp_ms" in obj:
            return parse_ecar_record(ref, obj)
        return parse_generic_jsonl_record(ref, obj)
    return parse_ecar_record(ref, obj)


_ZEEK_SET_FIELDS = frozenset(
    {
        "tx_hosts",
        "rx_hosts",
        "conn_uids",
        "orig_fuids",
        "resp_fuids",
        "san.dns",
        "san.ip",
        "proxied",
        "uids",
        "cert_chain_fuids",
        "fuids",
        "answers",
    }
)
_ZEEK_FLOAT_FIELDS = frozenset(
    {"ts", "duration", "certificate.not_valid_before", "certificate.not_valid_after"}
)
_ZEEK_INT_FIELDS = frozenset(
    {
        "id.orig_p",
        "id.resp_p",
        "orig_bytes",
        "resp_bytes",
        "orig_ip_bytes",
        "resp_ip_bytes",
        "request_body_len",
        "response_body_len",
        "seen_bytes",
        "total_bytes",
        "missed_bytes",
        "status_code",
        "trans_depth",
        "certificate.version",
    }
)


def _decode_zeek_sep(raw_sep: str, default: str) -> str:
    val = (raw_sep or "").strip()
    if not val:
        return default
    if "\\x" in val:
        parts = val.split("\\x")
        out = [parts[0]]
        for p in parts[1:]:
            if len(p) >= 2:
                try:
                    out.append(chr(int(p[:2], 16)) + p[2:])
                    continue
                except ValueError:
                    pass
            out.append("\\x" + p)
        return "".join(out)
    return val


@dataclass(slots=True)
class _ZeekTsvHeader:
    sep: str = "\t"
    set_sep: str = ","
    fields: list[str] | None = None
    types: list[str] | None = None
    stream: str = ""
    unset_field: str = "-"
    empty_field: str = "(empty)"

    def update(self, line: str) -> None:
        def value(directive: str) -> str:
            return line[len(directive):].removeprefix(self.sep).strip()

        if line.startswith("#separator"):
            self.sep = _decode_zeek_sep(value("#separator"), "\t")
        elif line.startswith("#set_separator"):
            self.set_sep = _decode_zeek_sep(value("#set_separator"), ",")
        elif line.startswith("#unset_field"):
            self.unset_field = _decode_zeek_sep(value("#unset_field"), "-")
        elif line.startswith("#empty_field"):
            self.empty_field = _decode_zeek_sep(value("#empty_field"), "(empty)")
        elif line.startswith("#path"):
            self.stream = _normalize_zeek_stream(value("#path")) or self.stream
        elif line.startswith(("#fields", "#types")):
            directive = "#fields" if line.startswith("#fields") else "#types"
            columns = [part.strip() for part in value(directive).split(None if self.sep == "\t" else self.sep) if part.strip()]
            if columns:
                if directive == "#fields":
                    self.fields = columns
                else:
                    self.types = columns

    def parse(self, ref: IndexedRef, raw: dict[str, Any]) -> NormalizedEvent:
        line = str(raw.get("raw_text", ""))
        if line.startswith("#"):
            self.update(line)
        return _parse_zeek_tsv_record(
            ref, raw, sep=self.sep, set_sep=self.set_sep, fields=self.fields, types=self.types,
            stream=self.stream, unset_field=self.unset_field, empty_field=self.empty_field,
        )


def _read_zeek_tsv_header(sample_lines: list[str], *, stream: str = "") -> _ZeekTsvHeader:
    header = _ZeekTsvHeader(stream=stream)
    for line in sample_lines:
        if line.startswith("#"):
            header.update(line)
        elif line.strip():
            break
    return header


def _parse_zeek_tsv_header(
    sample_lines: list[str],
) -> tuple[str, str, list[str] | None, list[str] | None, str]:
    header = _read_zeek_tsv_header(sample_lines)
    return header.sep, header.set_sep, header.fields, header.types, header.stream


def _coerce_zeek_tsv_value(
    col: str,
    raw_val: str,
    *,
    col_type: str = "",
    set_sep: str = ",",
    unset_field: str = "-",
    empty_field: str = "(empty)",
) -> Any:
    missing = ("", unset_field, empty_field)
    if raw_val in missing:
        return None
    low_t = col_type.strip().lower()
    if low_t.startswith(("set[", "vector[")) or col in _ZEEK_SET_FIELDS:
        items = [item for part in raw_val.split(set_sep) if (item := part.strip()) not in missing]
        return items or None
    if low_t in {"interval", "double", "time"} or col in _ZEEK_FLOAT_FIELDS:
        try:
            return float(raw_val)
        except ValueError:
            return raw_val
    if low_t in {"count", "int", "port"} or col in _ZEEK_INT_FIELDS:
        try:
            return int(raw_val)
        except ValueError:
            try:
                return float(raw_val)
            except ValueError:
                return raw_val
    if low_t == "bool":
        if raw_val in {"T", "true", "True"}:
            return True
        if raw_val in {"F", "false", "False"}:
            return False
    return raw_val


def _parse_zeek_tsv_record(
    ref: IndexedRef,
    raw: dict[str, Any],
    *,
    sep: str,
    fields: list[str] | None,
    stream: str,
    set_sep: str = ",",
    types: list[str] | None = None,
    unset_field: str = "-",
    empty_field: str = "(empty)",
) -> NormalizedEvent:
    line = str(raw.get("raw_text", "")).rstrip("\r\n")
    if not line or line.startswith("#") or not fields:
        return NormalizedEvent(
            physical_id=ref.physical_id,
            filepath=ref.filepath,
            linenumber=ref.linenumber,
            source_type=f"zeek_{stream or 'conn'}",
            host=normalize_host("", ref.filepath),
            event_type=f"zeek:{stream or 'comment'}",
            summary=line[:240],
        )
    parts = line.split(sep)
    obj: dict[str, Any] = {}
    for idx, col in enumerate(fields):
        if idx < len(parts):
            col_t = types[idx] if (types is not None and idx < len(types)) else ""
            coerced = _coerce_zeek_tsv_value(
                col, parts[idx], col_type=col_t, set_sep=set_sep, unset_field=unset_field, empty_field=empty_field,
            )
            if coerced is not None:
                obj[col] = coerced
    return parse_zeek_record(ref, obj, zeek_stream=stream or "conn")


def _sniff_file_head(raw_filepath: str, data_dir: Path, *, max_lines: int = 24) -> list[str]:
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
        if suffix in {".json", ".jsonl", ".ndjson"} and norm_zeek in ZEEK_STREAMS:
            return (lambda ref, raw, _s=norm_zeek: parse_zeek_record(ref, raw, zeek_stream=_s)), f"zeek_{norm_zeek}"
        if suffix == ".xml":
            if "sysmon" in name:
                return (lambda ref, raw: parse_windows_xml_record(ref, raw, source_type="sysmon")), "sysmon"
            if "security" in name:
                return (lambda ref, raw: parse_windows_xml_record(ref, raw, source_type="win_security")), "win_security"
            return (lambda ref, raw: parse_windows_xml_record(ref, raw, source_type="win_xml")), "win_xml"
        if is_bash_history_path(path):
            return parse_bash_history_record, "bash_history"
        if suffix in {".json", ".jsonl", ".ndjson"}:
            return (lambda ref, raw, _s=stem: _parse_json_auto(ref, raw, stream_hint=_s)), "json_auto"

        if sample_lines:
            sniffed = sniff_log_format(filepath, sample_lines)
            if sniffed == "auditd":
                return parse_auditd_record, "auditd"
            if sniffed == "iis_w3c":
                return parse_iis_w3c_record, "iis_w3c"
            if sniffed == "zeek_tsv":
                return _read_zeek_tsv_header(sample_lines, stream=norm_zeek).parse, "zeek_tsv"
            if sniffed == "suricata_fast":
                return parse_suricata_fast_record, "suricata_fast"
            if sniffed == "suricata_eve":
                return (lambda ref, raw, _s=stem: _parse_json_auto(ref, raw, stream_hint=_s)), "ids_alert"
            if sniffed == "wazuh_json":
                return parse_wazuh_json_record, "wazuh_json"
            if sniffed == "zeek_json":
                return (lambda ref, raw, _s=stem: _parse_json_auto(ref, raw, stream_hint=_s)), "json_auto"
            if sniffed == "ecar_json":
                return parse_ecar_record, "ecar"
            if sniffed == "apache_error":
                return parse_apache_error_record, "apache_error"
            if sniffed == "web_access":
                return parse_web_access_record, "web_access"
            if sniffed == "jsonl_generic":
                return (lambda ref, raw, _s=stem: _parse_json_auto(ref, raw, stream_hint=_s)), "jsonl_generic"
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
    year_votes: Counter[int] = Counter()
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
            elif format_tag == "zeek_tsv":
                event = parser(ref, raw)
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
                if event.timestamp is not None and len(year_votes) < 256:
                    try:
                        yr = datetime.fromtimestamp(event.timestamp, tz=UTC).year
                        if 2000 <= yr <= 2035:
                            year_votes[yr] += 1
                            inferred_year = year_votes.most_common(1)[0][0]
                            if anchor_ts is None:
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
