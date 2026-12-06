from __future__ import annotations

import re
from collections import OrderedDict
from collections.abc import Iterator
from typing import Any

from submission_agent.parsers.common import clean_str, normalize_host, normalize_ip, normalize_pid
from submission_agent.schema import IndexedRef, NormalizedEvent

_AUDIT_HEADER_RE = re.compile(
    r"^(?:node=(\S+)\s+)?type=([A-Z0-9_]+)\s+msg=audit\((\d+(?:\.\d+)?):(\d+)\):\s*(.*)$"
)
_AUDIT_KV_RE = re.compile(r"""([A-Za-z0-9_]+(?:\[\d+\])?)=(?:"([^"]*)"|'([^']*)'|([^\s\x1d]+))""")
_EXECVE_ARG_RE = re.compile(r"^a(\d+)(?:\[(\d+)\])?$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]{4,}$")
_HEX_PAIR_RE = re.compile(r"^[0-9a-fA-F]{2,}$")
_AUDIT_EXEC_TYPES = frozenset({"SYSCALL", "EXECVE", "PROCTITLE", "PATH", "CWD", "SOCKADDR", "USER_CMD"})


def is_auditd_line(line: str) -> bool:
    return bool(_AUDIT_HEADER_RE.match(line.strip()))


def decode_audit_hex(raw: str) -> str:
    text = (raw or "").strip()
    if not text or len(text) % 2 != 0 or not _HEX_RE.fullmatch(text):
        return text
    try:
        decoded_bytes = bytes.fromhex(text)
    except ValueError:
        return text
    parts: list[str] = []
    for chunk in decoded_bytes.split(b"\x00"):
        if not chunk:
            continue
        try:
            parts.append(chunk.decode("utf-8", errors="strict"))
        except UnicodeDecodeError:
            return text
    joined = " ".join(p.strip() for p in parts if p.strip())
    if not joined or "\ufffd" in joined:
        return text
    printable = sum(1 for c in joined if c.isprintable() or c.isspace())
    if printable / len(joined) >= 0.85:
        return joined
    return text


def _extract_audit_kv(body: str) -> tuple[dict[str, str], set[str]]:
    kv: dict[str, str] = {}
    quoted_keys: set[str] = set()

    def _scan(text: str, *, allow_nested_msg: bool, preserve_existing: bool) -> None:
        for match in _AUDIT_KV_RE.finditer(text):
            key = match.group(1)
            if match.group(2) is not None:
                if not (preserve_existing and kv.get(key)):
                    kv[key] = match.group(2)
                    quoted_keys.add(key)
            elif match.group(3) is not None:
                inner = match.group(3)
                if not (preserve_existing and kv.get(key)):
                    kv[key] = inner
                    quoted_keys.add(key)
                if allow_nested_msg and key == "msg" and "=" in inner:
                    _scan(inner, allow_nested_msg=False, preserve_existing=True)
            else:
                val = (match.group(4) or "").strip("'")
                if not (preserve_existing and kv.get(key)):
                    kv[key] = val
                    quoted_keys.discard(key)

    _scan(body, allow_nested_msg=True, preserve_existing=False)
    return kv, quoted_keys


def _decode_saddr(hex_saddr: str) -> tuple[str, str]:
    raw = (hex_saddr or "").strip()
    if len(raw) < 16 or not _HEX_RE.fullmatch(raw):
        return "", ""
    try:
        data = bytes.fromhex(raw)
    except ValueError:
        return "", ""
    if len(data) < 8:
        return "", ""
    family = int.from_bytes(data[0:2], "little")
    port = int.from_bytes(data[2:4], "big")
    port_str = str(port) if port > 0 else ""
    if family == 2:
        ip = ".".join(str(b) for b in data[4:8])
        return normalize_ip(ip), port_str
    if family == 10 and len(data) >= 24:
        addr_bytes = data[8:24]
        if addr_bytes[:12] == b"\x00" * 10 + b"\xff\xff":
            ip = ".".join(str(b) for b in addr_bytes[12:16])
            return normalize_ip(ip), port_str
        groups = [f"{int.from_bytes(addr_bytes[i : i + 2], 'big'):x}" for i in range(0, 16, 2)]
        return ":".join(groups), port_str
    return "", ""


def _decode_saddr_ipv4(hex_saddr: str) -> tuple[str, str]:
    return _decode_saddr(hex_saddr)


def parse_auditd_record(ref: IndexedRef, raw: dict[str, Any]) -> NormalizedEvent:
    line = str(raw.get("raw_text", "")).strip()
    host = normalize_host("", ref.filepath)
    m = _AUDIT_HEADER_RE.match(line)
    if not m:
        return NormalizedEvent(
            physical_id=ref.physical_id,
            filepath=ref.filepath,
            linenumber=ref.linenumber,
            source_type="auditd",
            host=host,
            event_type="auditd",
            summary=line[:320],
        )

    rec_node, rec_type, ts_str, seq, body = m.groups()
    if rec_node:
        host = normalize_host(rec_node, ref.filepath)
    try:
        timestamp: float | None = float(ts_str)
    except ValueError:
        timestamp = None

    kv, quoted_keys = _extract_audit_kv(body)
    pid = normalize_pid(kv.get("pid"))
    ppid = normalize_pid(kv.get("ppid"))
    user = clean_str(kv.get("UID") or kv.get("EUID") or kv.get("acct") or kv.get("uid"))
    image_path = clean_str(kv.get("exe"))
    comm = clean_str(kv.get("comm"))
    syscall_name = clean_str(kv.get("SYSCALL") or kv.get("syscall"))
    target_path = ""
    command_line = ""
    dst_ip = ""
    dst_port = ""
    src_ip = normalize_ip(kv.get("addr"))

    def _decode_if_unquoted(k: str) -> str:
        raw_v = kv.get(k, "")
        return raw_v if k in quoted_keys else decode_audit_hex(raw_v)

    if rec_type == "EXECVE":
        argc_limit: int | None = None
        if "argc" in kv:
            try:
                parsed_argc = int(kv["argc"])
                if parsed_argc >= 0:
                    argc_limit = parsed_argc
            except ValueError:
                argc_limit = None
        direct_args: dict[int, str] = {}
        frag_args: dict[int, list[tuple[int, str]]] = {}
        for k in kv:
            am = _EXECVE_ARG_RE.match(k)
            if not am:
                continue
            arg_idx = int(am.group(1))
            if argc_limit is not None and arg_idx >= argc_limit:
                continue
            if am.group(2) is None:
                direct_args[arg_idx] = k
            else:
                frag_args.setdefault(arg_idx, []).append((int(am.group(2)), k))
        argv: list[str] = []
        for arg_idx in sorted(set(direct_args) | set(frag_args)):
            if arg_idx in frag_args:
                ordered_keys = [k for _, k in sorted(frag_args[arg_idx])]
                if all(
                    k not in quoted_keys and len(kv[k]) % 2 == 0 and _HEX_PAIR_RE.fullmatch(kv[k])
                    for k in ordered_keys
                ):
                    arg_val = decode_audit_hex("".join(kv[k] for k in ordered_keys))
                else:
                    arg_val = "".join(_decode_if_unquoted(k) for k in ordered_keys)
                argv.append(arg_val)
            else:
                argv.append(_decode_if_unquoted(direct_args[arg_idx]))
        command_line = " ".join(a for a in argv if a).strip()
    elif rec_type == "PROCTITLE":
        command_line = _decode_if_unquoted("proctitle")
    elif rec_type == "USER_CMD":
        command_line = _decode_if_unquoted("cmd")
    elif rec_type == "PATH":
        target_path = _decode_if_unquoted("name")
    elif rec_type == "CWD":
        target_path = _decode_if_unquoted("cwd")
    elif rec_type == "SOCKADDR":
        dst_ip, dst_port = _decode_saddr(kv.get("saddr", ""))

    extra: dict[str, Any] = {"audit_type": rec_type, "audit_seq": seq}
    for key in ("key", "success", "exit", "ses", "tty", "auid", "AUID", "comm", "nametype", "op"):
        if kv.get(key):
            extra[key] = kv[key]
    res_val = clean_str(kv.get("res")).lower()
    if res_val:
        extra["res"] = res_val
    if syscall_name:
        extra["syscall"] = syscall_name
    if comm and not image_path:
        image_path = comm

    detail = command_line or target_path or (f"{dst_ip}:{dst_port}" if dst_ip else "") or body[:220]
    summary_parts = [p for p in (f"auditd:{rec_type}", image_path, detail) if p]

    return NormalizedEvent(
        physical_id=ref.physical_id,
        filepath=ref.filepath,
        linenumber=ref.linenumber,
        source_type="auditd",
        timestamp=timestamp,
        host=host,
        event_type=f"auditd:{rec_type}",
        action=syscall_name or rec_type,
        user=user,
        pid=pid,
        ppid=ppid,
        session_id=clean_str(kv.get("ses")),
        image_path=image_path,
        command_line=command_line,
        target_path=target_path,
        src_ip=src_ip,
        dst_ip=dst_ip,
        dst_port=dst_port,
        uid=f"audit:{seq}",
        summary=" | ".join(summary_parts)[:360],
        extra=extra,
    )


class AuditdSequenceAssembler:
    def __init__(self, *, max_pending: int = 64) -> None:
        self._max_pending = max(8, int(max_pending))
        self._groups: OrderedDict[tuple[str, str], list[NormalizedEvent]] = OrderedDict()

    def push(self, event: NormalizedEvent) -> Iterator[NormalizedEvent]:
        seq = str(event.extra.get("audit_seq") or "")
        if event.source_type != "auditd" or not seq:
            yield event
            return
        key = (event.host, seq)
        if key in self._groups:
            self._groups.move_to_end(key)
            self._groups[key].append(event)
        else:
            self._groups[key] = [event]
        while len(self._groups) > self._max_pending:
            _, oldest = self._groups.popitem(last=False)
            yield from self._emit_group(oldest)

    def flush(self) -> Iterator[NormalizedEvent]:
        while self._groups:
            _, items = self._groups.popitem(last=False)
            yield from self._emit_group(items)

    def _emit_group(self, items: list[NormalizedEvent]) -> Iterator[NormalizedEvent]:
        if len(items) == 1:
            yield items[0]
            return

        syscall_ev: NormalizedEvent | None = None
        execve_cmd = ""
        proctitle_cmd = ""
        cwd = ""
        paths: list[str] = []
        dst_ip = ""
        dst_port = ""
        for ev in items:
            atype = str(ev.extra.get("audit_type") or "")
            if atype == "SYSCALL" and syscall_ev is None:
                syscall_ev = ev
            elif atype == "EXECVE" and ev.command_line:
                execve_cmd = f"{execve_cmd} {ev.command_line}".strip() if execve_cmd else ev.command_line
            elif atype == "PROCTITLE" and ev.command_line:
                proctitle_cmd = ev.command_line
            elif atype == "CWD" and ev.target_path:
                cwd = ev.target_path
            elif atype == "PATH" and ev.target_path and ev.target_path not in paths:
                paths.append(ev.target_path)
            elif atype == "SOCKADDR" and ev.dst_ip:
                dst_ip, dst_port = ev.dst_ip, ev.dst_port

        full_cmd = execve_cmd or proctitle_cmd
        primary_path = next(
            (p for p in paths if not p.startswith(("/lib/", "/usr/lib/", "/etc/ld.so"))),
            paths[0] if paths else "",
        )
        host_img = syscall_ev.image_path if syscall_ev is not None else ""
        host_user = syscall_ev.user if syscall_ev is not None else ""
        host_pid = syscall_ev.pid if syscall_ev is not None else ""
        host_ppid = syscall_ev.ppid if syscall_ev is not None else ""

        for ev in items:
            if not ev.user and host_user:
                ev.user = host_user
            if not ev.pid and host_pid:
                ev.pid = host_pid
            if not ev.ppid and host_ppid:
                ev.ppid = host_ppid
            if not ev.image_path and host_img:
                ev.image_path = host_img
            if cwd:
                ev.extra["cwd"] = cwd
            if ev is syscall_ev:
                if full_cmd and not ev.command_line:
                    ev.command_line = full_cmd
                if primary_path and not ev.target_path:
                    ev.target_path = primary_path
                if dst_ip and not ev.dst_ip:
                    ev.dst_ip = dst_ip
                    ev.dst_port = dst_port
                if paths:
                    ev.extra["audit_paths"] = paths[:6]
                detail = ev.command_line or ev.target_path or (f"{ev.dst_ip}:{ev.dst_port}" if ev.dst_ip else "")
                if detail:
                    ev.summary = " | ".join(p for p in (ev.event_type, ev.image_path, detail) if p)[:360]
            yield ev
