from __future__ import annotations

import array
import bisect
import re
import sys
from collections import Counter, defaultdict
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from submission_agent.parsers.index_loader import (
    _iter_xml_event_blocks,
    is_bash_history_path,
    parse_bash_history_file,
    resolve_data_path,
)
from submission_agent.parsers.registry import load_events_by_ids
from submission_agent.schema import NormalizedEvent, decode_ps_encoded_command, ip_class

_TOKEN_RE = re.compile(r"[a-z0-9_.:/@-]{3,}")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_TASK_EXEC_RE = re.compile(r"<(?:Command|Arguments)>([^<]+)</(?:Command|Arguments)>", re.IGNORECASE)
_XML_TAG_RE = re.compile(r"<[^>]+>")
_STOP_TOKENS = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "from",
        "windows",
        "system32",
        "program",
        "files",
        "users",
        "microsoft",
        "local",
        "example",
        "ecar",
        "sysmon",
        "winsec",
        "zeek",
        "process",
        "create",
        "terminate",
        "file",
        "read",
        "write",
        "open",
        "load",
        "module",
        "flow",
        "connect",
        "tcp",
        "udp",
        "http",
        "https",
        "true",
        "false",
        "null",
        "none",
        "root",
        "system",
        "nt",
        "authority",
        "exe",
        "dll",
        "com",
        "org",
        "net",
    }
)
_MAX_POSTING_LEN = 2400
_HIGH_VALUE_PERSIST_TYPES = frozenset(
    {
        "WinSec:4698",
        "WinSec:4697",
        "WinSys:7045",
        "WinWMI:5861",
        "Sysmon:4",
        "Sysmon:16",
        "Sysmon:19",
        "Sysmon:20",
        "Sysmon:21",
        "WinSec:4720",
        "WinSec:4728",
        "WinSec:4732",
        "WinSec:4756",
        "WinSec:1102",
        "WinSec:4662",
        "WinSec:4719",
        "WinSec:5136",
        "WinSec:4946",
        "WinSec:4947",
        "WinSec:4948",
        "WinSec:4950",
        "WinDef:1116",
        "WinDef:1117",
        "WinDef:5001",
        "WinDef:5007",
        "WinBits:59",
        "syslog:sudo",
        "syslog:su",
        "syslog:useradd",
        "syslog:usermod",
    }
)
_ROUTINE_PERSIST_TYPES = frozenset(
    {
        "Sysmon:12",
        "Sysmon:13",
        "Sysmon:14",
        "eCAR:REGISTRY:ADD",
        "eCAR:REGISTRY:MODIFY",
    }
)
_PERSIST_TYPES = _HIGH_VALUE_PERSIST_TYPES | _ROUTINE_PERSIST_TYPES
_INBOUND_EXT_SOURCES = frozenset({"web_access", "zeek_http", "zeek_smtp", "zeek_conn", "syslog"})
_INBOUND_EXT_TYPES = frozenset({"WinSec:4624", "WinSec:4625"})
_EXEC_TYPES = frozenset(
    {
        "eCAR:PROCESS:CREATE",
        "Sysmon:1",
        "WinSec:4688",
        "WinPS:4104",
        "bash_history",
        "auditd:SYSCALL",
        "auditd:EXECVE",
        "WinApp:1040",
        "WinApp:1042",
    }
)


def _extract_index_tokens(ev: NormalizedEvent) -> set[str]:
    tokens: set[str] = set()
    for ip in (ev.src_ip, ev.dst_ip):
        if ip:
            tokens.add(ip.lower())
    if ev.domain:
        dom = ev.domain.strip().lower().rstrip(".")
        if len(dom) >= 3:
            tokens.add(dom)
            parts = dom.split(".")
            if len(parts) >= 2:
                tokens.add(".".join(parts[-2:]))
    if ev.user:
        u = ev.user.strip().lower()
        if "\\" in u:
            u = u.rsplit("\\", 1)[-1]
        if len(u) >= 3 and u not in _STOP_TOKENS:
            tokens.add(u)
    if ev.dst_port:
        tokens.add(f"p:{ev.dst_port}")
    for path_val in (ev.image_path, ev.target_path):
        if path_val:
            norm = path_val.replace("\\", "/").strip().lower()
            if len(norm) >= 3 and norm not in _STOP_TOKENS:
                tokens.add(norm)
            base = norm.rsplit("/", 1)[-1]
            if len(base) >= 3 and base not in _STOP_TOKENS:
                tokens.add(base)
            segs = [s for s in norm.split("/") if len(s) >= 3 and s not in _STOP_TOKENS]
            for seg in segs[-2:]:
                tokens.add(seg)
    text_blob = " ".join(
        p
        for p in (
            ev.command_line[:240],
            ev.url[:160],
            str(ev.extra.get("TaskName") or ""),
            str(ev.extra.get("ServiceName") or ""),
            str(ev.extra.get("mailfrom") or ""),
            str(ev.extra.get("OriginalFileName") or ev.extra.get("original_file_name") or ""),
            str(ev.extra.get("Details") or ev.extra.get("registry_value") or "")[:160],
        )
        if p
    ).lower()
    if ev.command_line and ("-enc" in text_blob or "/enc" in text_blob or " -ec " in text_blob):
        decoded = decode_ps_encoded_command(ev.command_line)
        if decoded:
            text_blob = f"{text_blob} {decoded[:200].lower()}"
    if text_blob:
        for tok in _TOKEN_RE.findall(text_blob):
            if tok in _STOP_TOKENS:
                continue
            if "/" in tok:
                tail = tok.rsplit("/", 1)[-1]
                if len(tail) >= 3 and tail not in _STOP_TOKENS:
                    tokens.add(tail)
            if len(tok) <= 64:
                tokens.add(tok)
            if len(tokens) >= 24:
                break
    return tokens


def _compact_search_text(ev: NormalizedEvent) -> str:
    parts: list[str] = []
    if ev.command_line:
        parts.append(f"cmd={ev.command_line[:180]}")
        if "powershell" in ev.command_line.lower() or " -enc" in ev.command_line.lower() or " -ec " in ev.command_line.lower():
            dec = decode_ps_encoded_command(ev.command_line)
            if dec:
                parts.append(f"dec={dec[:100]}")
    if ev.image_path:
        parts.append(f"img={ev.image_path[:100]}")
    if ev.target_path:
        parts.append(f"tgt={ev.target_path[:120]}")
    if ev.src_ip or ev.dst_ip or ev.domain:
        net = ""
        if ev.src_ip:
            net += f"{ev.src_ip}->"
        if ev.domain:
            net += ev.domain
        if ev.dst_ip:
            net += f"({ev.dst_ip})" if ev.domain and ev.domain != ev.dst_ip else ev.dst_ip
        if ev.dst_port:
            net += f":{ev.dst_port}"
        parts.append(net)
    if ev.url:
        parts.append(f"url={ev.url[:120]}")
    if ev.user:
        parts.append(f"u={ev.user[:40]}")
    orig_fn = str(ev.extra.get("OriginalFileName") or ev.extra.get("original_file_name") or "").strip()
    if orig_fn:
        parts.append(f"orig={orig_fn[:60]}")
    mailfrom = str(ev.extra.get("mailfrom") or "").strip()
    if mailfrom:
        parts.append(f"mailfrom={mailfrom[:80]}")
    svc_name = str(ev.extra.get("ServiceName") or "").strip()
    if svc_name and svc_name.lower() not in (ev.target_path or "").lower():
        parts.append(f"svc={svc_name[:80]}")
    task_name = str(ev.extra.get("TaskName") or "").strip()
    if task_name and task_name.lower() not in (ev.target_path or "").lower():
        parts.append(f"task={task_name[:80]}")
    reg_val = str(ev.extra.get("Details") or ev.extra.get("registry_value") or "").strip()
    if reg_val:
        parts.append(f"val={reg_val[:120]}")
    task_content = str(ev.extra.get("TaskContent") or "").strip()
    if task_content:
        tc_cmds = _TASK_EXEC_RE.findall(task_content)
        tc_brief = (
            " ".join(" ".join(c.split()) for c in tc_cmds if c.strip())
            if tc_cmds
            else " ".join(_XML_TAG_RE.sub(" ", task_content).split())
        )
        if tc_brief:
            parts.append(f"tcmd={tc_brief[:120]}")
    if ev.summary:
        if not parts:
            parts.append(ev.summary[:360])
        else:
            cur_text = " | ".join(parts)
            rem = 360 - len(cur_text) - 7
            if rem >= 24:
                sum_clean = " ".join(ev.summary.split())
                if sum_clean:
                    cur_low = cur_text.lower()
                    if sum_clean[:40].lower() not in cur_low:
                        parts.append(f"msg={sum_clean[:rem]}")
                    elif len(sum_clean) > 40:
                        tail_part = sum_clean[-rem:].strip()
                        if tail_part and tail_part.lower() not in cur_low:
                            parts.append(f"msg={tail_part}")
    return " | ".join(parts)[:360]


class ScenarioTelemetryStore:
    def __init__(
        self,
        *,
        scenario_name: str,
        index_path: Path | None = None,
        data_dir: Path | None = None,
    ) -> None:
        self.scenario_name = scenario_name
        self.index_path = index_path
        self.data_dir = data_dir

        self.pids: list[str] = []
        self.pid_to_slot: dict[str, int] = {}
        self.timestamps: array.array[float] = array.array("d")
        self.host_ids: array.array[int] = array.array("H")
        self.source_ids: array.array[int] = array.array("B")
        self.etype_ids: array.array[int] = array.array("H")
        self.fp_ids: array.array[int] = array.array("H")
        self.linenumbers: array.array[int] = array.array("I")
        self.compact_lines: list[str] = []

        self.hosts: list[str] = []
        self._host_to_id: dict[str, int] = {}
        self.sources: list[str] = []
        self._source_to_id: dict[str, int] = {}
        self.etypes: list[str] = []
        self._etype_to_id: dict[str, int] = {}
        self.filepaths: list[str] = []
        self._fp_to_id: dict[str, int] = {}

        self.inverted: dict[str, array.array[int]] = {}
        self.overflow_tokens: set[str] = set()
        self.host_time_slots: dict[int, tuple[list[float], array.array[int]]] = {}
        self._pending_host_rows: dict[int, list[tuple[float, int]]] = defaultdict(list)

        self.image_counts: Counter[str] = Counter()
        self.image_sample_slot: dict[str, int] = {}
        self.cmd_counts: Counter[str] = Counter()
        self.cmd_sample_slot: dict[str, int] = {}
        self.ext_entity_counts: Counter[str] = Counter()
        self.ext_entity_sample_slot: dict[str, int] = {}
        self.persist_slots: list[int] = []
        self._high_persist_slots: list[int] = []
        self._routine_persist_slots: list[int] = []
        self._persist_type_host_counts: Counter[tuple[str, int]] = Counter()
        self._xml_event_offsets: dict[Path, list[tuple[int, int]]] = {}
        self._finalized = False

    def __len__(self) -> int:
        return len(self.pids)

    def _intern_table(self, table: list[str], mapping: dict[str, int], raw: str, max_cap: int) -> int:
        key = sys.intern(raw)
        idx = mapping.get(key)
        if idx is not None:
            return idx
        if len(table) >= max_cap:
            overflow_key = sys.intern("<overflow>")
            ov_idx = mapping.get(overflow_key)
            if ov_idx is not None:
                return ov_idx
            ov_idx = len(table)
            table.append(overflow_key)
            mapping[overflow_key] = ov_idx
            return ov_idx
        idx = len(table)
        table.append(key)
        mapping[key] = idx
        return idx

    def add_event(self, ev: NormalizedEvent) -> int:
        existing = self.pid_to_slot.get(ev.physical_id)
        if existing is not None:
            return existing
        slot = len(self.pids)
        self.pids.append(ev.physical_id)
        self.pid_to_slot[ev.physical_id] = slot
        ts = float(ev.timestamp) if ev.timestamp is not None else 0.0
        self.timestamps.append(ts)

        hid = self._intern_table(self.hosts, self._host_to_id, (ev.host or "").lower(), 65535)
        sid = self._intern_table(self.sources, self._source_to_id, (ev.source_type or "").lower(), 255)
        eid = self._intern_table(self.etypes, self._etype_to_id, ev.event_type or ev.source_type or "", 65535)
        fid = self._intern_table(self.filepaths, self._fp_to_id, ev.filepath or "", 65535)
        self.host_ids.append(hid)
        self.source_ids.append(sid)
        self.etype_ids.append(eid)
        self.fp_ids.append(fid)
        self.linenumbers.append(max(0, int(ev.linenumber)))

        cline = _compact_search_text(ev)
        self.compact_lines.append(cline)
        self._pending_host_rows[hid].append((ts, slot))

        for tok in _extract_index_tokens(ev):
            if tok in self.overflow_tokens:
                continue
            arr = self.inverted.get(tok)
            if arr is None:
                arr = array.array("I", [slot])
                self.inverted[tok] = arr
            elif len(arr) >= _MAX_POSTING_LEN:
                del self.inverted[tok]
                self.overflow_tokens.add(tok)
            else:
                arr.append(slot)

        if ev.event_type in _EXEC_TYPES:
            if ev.image_path:
                img_k = ev.image_path.replace("\\", "/").strip().lower()
                self.image_counts[img_k] += 1
                self.image_sample_slot.setdefault(img_k, slot)
            if ev.command_line:
                cmd_k = " ".join(ev.command_line.strip().split())[:160]
                if len(cmd_k) >= 6:
                    self.cmd_counts[cmd_k] += 1
                    self.cmd_sample_slot.setdefault(cmd_k, slot)

        if ev.event_type in _HIGH_VALUE_PERSIST_TYPES and len(self._high_persist_slots) < 300:
            pth_key = (ev.event_type, hid)
            if self._persist_type_host_counts[pth_key] < 40:
                self._persist_type_host_counts[pth_key] += 1
                self._high_persist_slots.append(slot)
                self.persist_slots = self._high_persist_slots + self._routine_persist_slots
        elif ev.event_type in _ROUTINE_PERSIST_TYPES and len(self._routine_persist_slots) < 250:
            pth_key = (ev.event_type, hid)
            if self._persist_type_host_counts[pth_key] < 30:
                self._persist_type_host_counts[pth_key] += 1
                self._routine_persist_slots.append(slot)
                self.persist_slots = self._high_persist_slots + self._routine_persist_slots

        if ev.dst_ip and ip_class(ev.dst_ip) == "ext":
            ent = ev.domain.lower() if ev.domain else ev.dst_ip
            self.ext_entity_counts[ent] += 1
            self.ext_entity_sample_slot.setdefault(ent, slot)
        elif (
            ev.src_ip
            and ip_class(ev.src_ip) == "ext"
            and (ev.source_type in _INBOUND_EXT_SOURCES or ev.event_type in _INBOUND_EXT_TYPES)
        ):
            ent = f"in:{ev.src_ip}"
            self.ext_entity_counts[ent] += 1
            self.ext_entity_sample_slot.setdefault(ent, slot)

        self._finalized = False
        return slot

    def finalize(self) -> None:
        if self._finalized:
            return
        self.host_time_slots.clear()
        for hid, rows in self._pending_host_rows.items():
            rows.sort(key=lambda item: (item[0], item[1]))
            self.host_time_slots[hid] = (
                [r[0] for r in rows],
                array.array("I", (r[1] for r in rows)),
            )
        self._pending_host_rows.clear()
        self._finalized = True

    def has_pid(self, pid: str) -> bool:
        return pid in self.pid_to_slot

    def format_slot_line(self, slot: int, *, alias: str | None = None) -> str:
        pid = self.pids[slot]
        ts = self.timestamps[slot]
        if ts > 0.0:
            try:
                ts_s = datetime.fromtimestamp(ts, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            except (OverflowError, OSError, ValueError):
                ts_s = "-"
        else:
            ts_s = "-"
        host = self.hosts[self.host_ids[slot]] or "-"
        etype = self.etypes[self.etype_ids[slot]] or "-"
        label = alias if alias is not None else f"id={pid}"
        body = self.compact_lines[slot]
        return f"{label} | {etype} | {host} | {ts_s} | {body}" if body else f"{label} | {etype} | {host} | {ts_s}"

    def _resolve_host_ids(self, host_query: str) -> set[int]:
        q = (host_query or "").strip().lower().split(".", 1)[0]
        if not q:
            return set()
        exact = self._host_to_id.get(q)
        if exact is not None:
            return {exact}
        return {hid for hid, h in enumerate(self.hosts) if q in h}

    def search_indicator(
        self,
        indicator: str,
        *,
        host: str = "",
        limit: int = 35,
    ) -> tuple[list[int], int]:
        if not self._finalized:
            self.finalize()
        q = (indicator or "").strip().lower()
        if len(q) < 3:
            return [], 0
        allowed_hids = self._resolve_host_ids(host) if host else None
        if host and not allowed_hids:
            return [], 0

        cand_cap = max(limit * 10, 500)
        matched: list[int] = []
        seen_slots: set[int] = set()

        inv_toks = [tok for tok in self.inverted if q in tok]
        if inv_toks:
            inv_toks.sort(key=lambda t: len(self.inverted[t]))
        else:
            sub_toks = [t for t in _TOKEN_RE.findall(q) if t not in self.overflow_tokens and t in self.inverted]
            if sub_toks:
                sub_toks.sort(key=lambda t: len(self.inverted[t]))
                inv_toks = [sub_toks[0]]

        for tok in inv_toks:
            for slot in self.inverted[tok]:
                if slot in seen_slots:
                    continue
                if allowed_hids is not None and self.host_ids[slot] not in allowed_hids:
                    continue
                if q in self.compact_lines[slot].lower() or q in self.etypes[self.etype_ids[slot]].lower():
                    seen_slots.add(slot)
                    matched.append(slot)
                    if len(matched) >= cand_cap:
                        break
            if len(matched) >= cand_cap:
                break

        overflow_sub = any(t in self.overflow_tokens for t in _TOKEN_RE.findall(q))
        need_supplement = (
            (not inv_toks and (len(q) >= 4 or overflow_sub))
            or (not matched and overflow_sub)
        )
        if need_supplement:
            scan_iter: Iterable[int]
            if allowed_hids is not None:
                scan_iter = (
                    slot
                    for hid in allowed_hids
                    for slot in self.host_time_slots.get(hid, ([], array.array("I")))[1]
                )
            else:
                scan_iter = range(len(self.pids))
            scanned = 0
            max_fallback_scan = 60000
            early_stop = max(limit * 2, 60)
            for slot in scan_iter:
                scanned += 1
                if scanned > max_fallback_scan:
                    break
                if slot in seen_slots:
                    continue
                if q in self.compact_lines[slot].lower() or q in self.etypes[self.etype_ids[slot]].lower():
                    seen_slots.add(slot)
                    matched.append(slot)
                    if len(matched) >= early_stop or len(matched) >= cand_cap:
                        break

        total = len(matched)
        matched.sort(key=lambda s: (self.timestamps[s] <= 0.0, self.timestamps[s], s))
        if total <= limit:
            return matched, total
        return matched[:limit], total

    def search_host_timeline(
        self,
        *,
        host: str,
        center_ts: float,
        window_seconds: int = 600,
        keyword: str = "",
        source_type: str = "",
        limit: int = 35,
    ) -> tuple[list[int], int]:
        if not self._finalized:
            self.finalize()
        hids = self._resolve_host_ids(host)
        if not hids:
            return [], 0
        win = max(10, min(3600, int(window_seconds)))
        k_q = (keyword or "").strip().lower()
        s_q = (source_type or "").strip().lower()

        matched: list[int] = []
        for hid in hids:
            pair = self.host_time_slots.get(hid)
            if pair is None:
                continue
            ts_list, slots = pair
            lo = bisect.bisect_left(ts_list, center_ts - win)
            hi = bisect.bisect_right(ts_list, center_ts + win)
            for idx in range(lo, hi):
                slot = slots[idx]
                if s_q and s_q not in self.sources[self.source_ids[slot]]:
                    continue
                if k_q and k_q not in self.compact_lines[slot].lower() and k_q not in self.etypes[self.etype_ids[slot]].lower():
                    continue
                matched.append(slot)

        total = len(matched)
        matched.sort(key=lambda s: (abs(self.timestamps[s] - center_ts), self.timestamps[s], s))
        chosen = sorted(matched[:limit], key=lambda s: (self.timestamps[s], s))
        return chosen, total

    def get_top_rare_entities(self, *, limit: int = 20) -> dict[str, list[dict[str, Any]]]:
        per_cat = max(4, limit // 4)
        rare_cmds = [
            {
                "value": cmd,
                "count": cnt,
                "slot": self.cmd_sample_slot[cmd],
                "pid": self.pids[self.cmd_sample_slot[cmd]],
                "line": self.format_slot_line(self.cmd_sample_slot[cmd]),
            }
            for cmd, cnt in sorted(self.cmd_counts.items(), key=lambda x: (x[1], -len(x[0]), x[0]))[:per_cat]
        ]
        rare_imgs = [
            {
                "value": img,
                "count": cnt,
                "slot": self.image_sample_slot[img],
                "pid": self.pids[self.image_sample_slot[img]],
                "line": self.format_slot_line(self.image_sample_slot[img]),
            }
            for img, cnt in sorted(self.image_counts.items(), key=lambda x: (x[1], x[0]))[:per_cat]
        ]
        rare_ext = [
            {
                "value": ent,
                "count": cnt,
                "slot": self.ext_entity_sample_slot[ent],
                "pid": self.pids[self.ext_entity_sample_slot[ent]],
                "line": self.format_slot_line(self.ext_entity_sample_slot[ent]),
            }
            for ent, cnt in sorted(self.ext_entity_counts.items(), key=lambda x: (x[1], x[0]))[:per_cat]
        ]
        picked_persist: list[int] = []
        seen_p_keys: set[tuple[int, int]] = set()
        ordered_persist = self._high_persist_slots + self._routine_persist_slots
        if not ordered_persist and self.persist_slots:
            ordered_persist = list(self.persist_slots)
        for s in ordered_persist:
            pk = (self.etype_ids[s], self.host_ids[s])
            if pk not in seen_p_keys:
                seen_p_keys.add(pk)
                picked_persist.append(s)
                if len(picked_persist) >= per_cat:
                    break
        if len(picked_persist) < per_cat:
            picked_set = set(picked_persist)
            for s in ordered_persist:
                if s not in picked_set:
                    picked_persist.append(s)
                    picked_set.add(s)
                    if len(picked_persist) >= per_cat:
                        break
        persist_items = [
            {
                "value": self.etypes[self.etype_ids[s]],
                "count": 1,
                "slot": s,
                "pid": self.pids[s],
                "line": self.format_slot_line(s),
            }
            for s in picked_persist
        ]
        return {
            "rare_commands": rare_cmds,
            "rare_images": rare_imgs,
            "rare_external": rare_ext,
            "persistence_and_auth": persist_items,
        }

    def hydrate_events(self, target_pids: Iterable[str]) -> dict[str, NormalizedEvent]:
        want = {pid for pid in target_pids if pid in self.pid_to_slot}
        if not want or self.index_path is None or self.data_dir is None:
            return {}
        if not self.index_path.is_file() or not self.data_dir.is_dir():
            return {}
        return load_events_by_ids(self.index_path, self.data_dir, want)

    def read_raw_record(self, pid: str, *, max_chars: int = 4000) -> str:
        slot = self.pid_to_slot.get(pid)
        if slot is None:
            return ""
        if self.data_dir is None or not self.data_dir.is_dir():
            return self.format_slot_line(slot)
        rel_fp = self.filepaths[self.fp_ids[slot]]
        ln = int(self.linenumbers[slot])
        if not rel_fp or ln < 1:
            return self.format_slot_line(slot)
        try:
            path = resolve_data_path(rel_fp, self.data_dir)
            if not path.is_file():
                return self.format_slot_line(slot)
            suffix = path.suffix.lower()
            if suffix == ".xml":
                checkpoints = self._xml_event_offsets.get(path)
                if checkpoints is None:
                    checkpoints = []
                    ev_idx = 0
                    buf_b = b""
                    base_off = 0
                    in_event = False
                    search_pos = 0
                    with path.open("rb") as fb:
                        while True:
                            chunk_b = fb.read(262144)
                            eof_b = not chunk_b
                            if chunk_b:
                                buf_b += chunk_b
                            while True:
                                if not in_event:
                                    idx_b = buf_b.find(b"<Event", search_pos)
                                    if idx_b == -1:
                                        if not eof_b:
                                            keep_b = max(search_pos, len(buf_b) - 6)
                                            base_off += keep_b
                                            buf_b = buf_b[keep_b:]
                                            search_pos = 0
                                        break
                                    next_ch = buf_b[idx_b + 6 : idx_b + 7]
                                    if next_ch and (next_ch.isalnum() or next_ch == b"_"):
                                        search_pos = idx_b + 6
                                        continue
                                    ev_idx += 1
                                    if ev_idx == 1 or (ev_idx - 1) % 256 == 0:
                                        checkpoints.append((ev_idx, base_off + idx_b))
                                    in_event = True
                                    search_pos = idx_b + 6
                                end_b = buf_b.find(b"</Event>", search_pos)
                                if end_b == -1:
                                    if search_pos > 0:
                                        keep_b = max(0, len(buf_b) - 8)
                                        if keep_b > 0:
                                            base_off += keep_b
                                            buf_b = buf_b[keep_b:]
                                            search_pos = 0
                                    break
                                in_event = False
                                search_pos = end_b + 8
                            if eof_b:
                                break
                    self._xml_event_offsets[path] = checkpoints
                if checkpoints:
                    cp_idx = bisect.bisect_right(checkpoints, (ln, float("inf"))) - 1
                    start_idx, byte_off = checkpoints[max(0, cp_idx)]
                    cur_idx = start_idx - 1
                    buf_s = b""
                    cur_pos = 0
                    cur_start = -1
                    with path.open("rb") as fb:
                        fb.seek(byte_off)
                        while True:
                            chunk_b = fb.read(65536)
                            eof_b = not chunk_b
                            if chunk_b:
                                buf_s += chunk_b
                            while True:
                                if cur_start < 0:
                                    s_pos = buf_s.find(b"<Event", cur_pos)
                                    if s_pos == -1:
                                        if not eof_b:
                                            keep_s = max(cur_pos, len(buf_s) - 6)
                                            buf_s = buf_s[keep_s:]
                                            cur_pos = 0
                                        break
                                    nxt = buf_s[s_pos + 6 : s_pos + 7]
                                    if nxt and (nxt.isalnum() or nxt == b"_"):
                                        cur_pos = s_pos + 6
                                        continue
                                    cur_start = s_pos
                                    cur_pos = s_pos + 6
                                e_pos = buf_s.find(b"</Event>", cur_pos)
                                if e_pos == -1:
                                    if cur_start > 0:
                                        buf_s = buf_s[cur_start:]
                                        cur_start = 0
                                    cur_pos = max(6, len(buf_s) - 7)
                                    break
                                cur_idx += 1
                                if cur_idx == ln:
                                    raw_block = buf_s[cur_start : e_pos + 8].decode("utf-8-sig", errors="replace")
                                    return raw_block[:max_chars]
                                cur_start = -1
                                cur_pos = e_pos + 8
                            if eof_b:
                                break
                for idx, block in enumerate(_iter_xml_event_blocks(path), start=1):
                    if idx == ln:
                        return block[:max_chars]
            elif is_bash_history_path(path):
                recs = parse_bash_history_file(path)
                if ln <= len(recs):
                    rec = recs[ln - 1]
                    body = "\n".join(rec["command_lines"])
                    ts_hdr = f"#{rec['timestamp']}\n" if rec.get("timestamp") is not None else ""
                    return (ts_hdr + body)[:max_chars]
            else:
                with path.open("r", encoding="utf-8-sig", errors="replace") as handle:
                    for idx, line in enumerate(handle, start=1):
                        if idx == ln:
                            return line.rstrip("\r\n")[:max_chars]
        except Exception:
            return self.format_slot_line(slot)
        return self.format_slot_line(slot)
