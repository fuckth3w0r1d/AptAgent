from __future__ import annotations

import array
import bisect
import math
import re
import sys
from collections import Counter, defaultdict
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from submission_agent.env.templates import hash_template, normalize_text
from submission_agent.parsers.index_loader import (
    _is_plausible_event_end,
    _iter_xml_event_blocks,
    is_bash_history_path,
    parse_bash_history_file,
    resolve_data_path,
)
from submission_agent.parsers.registry import load_events_by_ids
from submission_agent.schema import (
    NormalizedEvent,
    decode_ps_encoded_command,
    ip_class,
    is_benign_infra_domain,
    path_basename,
)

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
        "syslog:crontab",
    }
)
_CRITICAL_PERSIST_TYPES = frozenset(
    {
        "WinSec:1102",
        "Sysmon:4",
        "Sysmon:16",
        "WinDef:5001",
        "WinDef:5007",
        "WinDef:1116",
        "WinDef:1117",
        "WinSec:4719",
    }
)
_HIGH_PERSIST_CREATE_TYPES = frozenset(
    {
        "WinSec:4698",
        "WinSec:4697",
        "WinSys:7045",
        "WinWMI:5861",
        "Sysmon:19",
        "Sysmon:20",
        "Sysmon:21",
        "WinSec:4720",
        "WinSec:4728",
        "WinSec:4732",
        "WinSec:4756",
        "WinSec:5136",
        "WinSec:4662",
        "WinBits:59",
        "syslog:useradd",
        "syslog:usermod",
        "syslog:crontab",
    }
)
_CMD_ENCODE_RE = re.compile(
    r"(?:-(?:enc|encodedcommand|ec)\b|frombase64string|base64\s+(?:-d|--decode)|invoke-expression|\biex\b|-w\s+hidden|-nop(?:rofile)?|-ep\s+bypass|\beval\s*\()",
    re.IGNORECASE,
)
_CMD_DOWNLOAD_RE = re.compile(
    r"(?:\b(?:curl|wget|bitsadmin|certutil|mshta|invoke-webrequest|iwr)\b|downloadstring|downloadfile|urlcache|/dev/tcp/|https?://|ftp://)",
    re.IGNORECASE,
)
_CMD_CRED_RE = re.compile(
    r"(?:mimikatz|sekurlsa|\blsass\b|procdump|comsvcs|minidump|ntdsutil|vssadmin|/etc/shadow|id_rsa|authorized_keys|secretsdump|hashdump|kerberoast|rubeus|impacket|reg\s+save\s+hklm)",
    re.IGNORECASE,
)
_CMD_PRIV_IMPAIR_RE = re.compile(
    r"(?:\b(?:wevtutil|auditpol|bcdedit|wbadmin|secedit|pkexec|runas|shred)\b|clear-eventlog|set-mppreference|add-mppreference|netsh\s+advfirewall|ufw\s+disable|iptables\s+-f|chmod\s+(?:\+x|777|u\+s)|chown\s+root|\bsudo\s+|sc\s+(?:stop|delete|config)|systemctl\s+(?:stop|disable)|taskkill\s+/f|rm\s+-rf)",
    re.IGNORECASE,
)
_CMD_PERSIST_LAT_RE = re.compile(
    r"(?:\b(?:schtasks|crontab|psexec|winrm|mstsc|xfreerdp|smbclient|useradd|usermod|passwd)\b|sc\s+create|reg\s+add|currentversion\\run|winlogon|enter-pssession|invoke-command|\bwmic\b|\bssh\s+|\bscp\s+|net\s+(?:use|user|localgroup))",
    re.IGNORECASE,
)
_CMD_SCRIPT_LOLBIN_RE = re.compile(
    r"(?:\b(?:powershell|pwsh|rundll32|regsvr32|wscript|cscript|python3?|perl|ruby|php|ncat|socat|nmap|masscan|whoami|nltest|dsquery|adfind|bloodhound|sharphound)\b|cmd(?:\.exe)?\s+/c|\b(?:bash|sh)\s+-c|\bnc\s+-|net\s+(?:group|view)|uname\s+-a)",
    re.IGNORECASE,
)
_SUSP_DROP_PATH_RE = re.compile(
    r"(?:/tmp/|/dev/shm/|/var/tmp/|/users/public/|/appdata/|/programdata/|/windows/temp/|/perflogs/|/downloads/|/temp/|\\users\\public\\|\\appdata\\|\\programdata\\|\\windows\\temp\\|\\perflogs\\|\\downloads\\|\\temp\\)",
    re.IGNORECASE,
)
_HIGH_RISK_IMG_DIRS = (
    "/tmp/",
    "/dev/shm/",
    "/var/tmp/",
    "/users/public/",
    "/perflogs/",
    "/windows/temp/",
    "/$recycle.bin/",
)
_WRITABLE_IMG_DIRS = (
    "/appdata/",
    "/programdata/",
    "/downloads/",
    "/desktop/",
    "/documents/",
    "/temp/",
    "/home/",
    "/root/",
    "/var/www/",
    "/inetpub/",
)
_STD_OS_IMG_DIRS = (
    "/windows/system32/",
    "/windows/syswow64/",
    "/usr/bin/",
    "/usr/sbin/",
    "/bin/",
    "/sbin/",
)
_ROUTINE_APP_IMG_DIRS = (
    "/program files/",
    "/program files (x86)/",
    "/windows/servicing/",
    "/windows/winsxs/",
    "/usr/lib/",
    "/lib/",
)
_LOLBIN_BASENAMES = frozenset(
    {
        "powershell.exe",
        "pwsh.exe",
        "pwsh",
        "cmd.exe",
        "mshta.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "certutil.exe",
        "bitsadmin.exe",
        "wmic.exe",
        "cscript.exe",
        "wscript.exe",
        "msiexec.exe",
        "wevtutil.exe",
        "vssadmin.exe",
        "ntdsutil.exe",
        "schtasks.exe",
        "sc.exe",
        "reg.exe",
        "net.exe",
        "net1.exe",
        "nltest.exe",
        "whoami.exe",
        "curl",
        "curl.exe",
        "wget",
        "nc",
        "ncat",
        "socat",
        "python",
        "python3",
        "python.exe",
        "perl",
        "bash",
        "sh",
        "crontab",
        "passwd",
        "useradd",
        "usermod",
        "chmod",
        "sudo",
        "su",
        "ssh",
        "scp",
    }
)
_OFFENSIVE_TOOL_RE = re.compile(
    r"(?:mimikatz|rubeus|psexec|procdump|chisel|frpc|frps|ligolo|ngrok|socat|nmap|masscan|hydra|sqlmap|linpeas|winpeas|beacon|implant|meterpreter|sliver|cobalt|sharphound|adfind|rclone|plink|putty)",
    re.IGNORECASE,
)
_SUSP_EXT_RE = re.compile(r"\.(?:ps1|vbs|vbe|hta|bat|cmd|sh|py|elf|bin|tmp|dat)$", re.IGNORECASE)
_SUSP_DOM_RE = re.compile(
    r"(?:\.(?:top|xyz|tk|ml|ga|cf|gq|pw|cc|ru|su|onion)$|ngrok|duckdns|no-ip|ddns|pastebin|transfer\.sh|raw\.githubusercontent|trycloudflare|workers\.dev|burpcollaborator|oastify|interact\.sh)",
    re.IGNORECASE,
)
_PORT_IN_LINE_RE = re.compile(r":(\d{1,5})\b")
_STD_EXT_PORTS = frozenset({"53", "80", "123", "443"})
_HIGH_RISK_EXT_PORTS = frozenset({"22", "445", "1337", "1433", "3306", "3389", "4444", "5555", "8080", "8443", "9001", "50050"})
_SENSITIVE_REG_LINE_RE = re.compile(
    r"(?:\\run(?:once)?\b|\\services\\|\\winlogon|\\appinit_dlls|image file execution|\\lsa\\|windows defender|\\exclusions|\\firewallpolicy|\\policies\\system|securityproviders|\\shell\\open\\command|userinitmprlogonscript)",
    re.IGNORECASE,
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


def _rarity_weight(count: int) -> float:
    return 2.0 / (1.0 + math.log2(max(1, count)))


def _has_ext_ipv4(text: str) -> bool:
    return any(ip_class(m.group(0)) == "ext" for m in _IPV4_RE.finditer(text))


def _score_command_primitives(text: str) -> float:
    score = 0.0
    if _CMD_CRED_RE.search(text):
        score += 3.8
    if _CMD_ENCODE_RE.search(text):
        score += 3.2
    if _CMD_PRIV_IMPAIR_RE.search(text):
        score += 3.2
    if _CMD_DOWNLOAD_RE.search(text):
        score += 2.8
    if _CMD_PERSIST_LAT_RE.search(text):
        score += 2.6
    if _CMD_SCRIPT_LOLBIN_RE.search(text):
        score += 1.6
    if _SUSP_DROP_PATH_RE.search(text):
        score += 1.8
    if _has_ext_ipv4(text):
        score += 2.2
    return min(score, 12.0)


def _is_plausible_xml_end_bytes(buf: bytes, end_pos: int, end_len: int, eof: bool) -> bool | None:
    n = len(buf)
    j = end_pos + end_len
    while j < n and buf[j] in (9, 10, 11, 12, 13, 32):
        j += 1
    if j >= n:
        return True if eof else None
    if buf.startswith(b"</Events", j) or (buf.startswith(b"<Event", j) and j + 6 < n):
        snippet = buf[end_pos : min(n, j + 16)].decode("utf-8", errors="replace")
        return _is_plausible_event_end(snippet, 0, end_len, eof)
    if n - j < 9 and not eof:
        return None
    next_end = buf.find(b"</Event>", j)
    if next_end != -1:
        snippet = buf[end_pos : min(n, next_end + end_len + 1)].decode("utf-8", errors="replace")
        return _is_plausible_event_end(snippet, 0, end_len, eof)
    snippet = buf[end_pos : min(n, j + 64)].decode("utf-8", errors="replace")
    return _is_plausible_event_end(snippet, 0, end_len, eof)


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
        self._persist_slots_cache: list[int] | None = None
        self._high_persist_slots: list[int] = []
        self._routine_persist_slots: list[int] = []
        self._persist_type_host_counts: Counter[tuple[str, int]] = Counter()
        self._xml_event_offsets: dict[Path, list[tuple[int, int]]] = {}
        self._finalized = False

    @property
    def persist_slots(self) -> list[int]:
        if self._persist_slots_cache is None:
            self._persist_slots_cache = self._high_persist_slots + self._routine_persist_slots
        return self._persist_slots_cache

    @persist_slots.setter
    def persist_slots(self, value: list[int]) -> None:
        self._persist_slots_cache = list(value)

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
                self._persist_slots_cache = None
        elif ev.event_type in _ROUTINE_PERSIST_TYPES and len(self._routine_persist_slots) < 250:
            pth_key = (ev.event_type, hid)
            if self._persist_type_host_counts[pth_key] < 30:
                self._persist_type_host_counts[pth_key] += 1
                self._routine_persist_slots.append(slot)
                self._persist_slots_cache = None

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
        elif ev.event_type in {"zeek:dns", "Sysmon:22"} and ev.domain:
            dom_ent = ev.domain.strip().lower().rstrip(".")
            if "." in dom_ent and ip_class(dom_ent) == "other" and not is_benign_infra_domain(dom_ent):
                self.ext_entity_counts[dom_ent] += 1
                self.ext_entity_sample_slot.setdefault(dom_ent, slot)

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
        self._persist_slots_cache = self._high_persist_slots + self._routine_persist_slots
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

        overflow_sub = q in self.overflow_tokens or any(t in self.overflow_tokens for t in _TOKEN_RE.findall(q))
        need_supplement = (
            (not inv_toks and (len(q) >= 4 or overflow_sub))
            or (overflow_sub and len(matched) < limit)
        )
        if need_supplement:
            compact_lines = self.compact_lines
            etypes = self.etypes
            etype_ids = self.etype_ids
            early_stop = min(cand_cap, max(limit * 4, 200))
            if allowed_hids is not None:
                for hid in allowed_hids:
                    for slot in self.host_time_slots.get(hid, ([], array.array("I")))[1]:
                        if slot in seen_slots:
                            continue
                        if q in compact_lines[slot].lower() or q in etypes[etype_ids[slot]].lower():
                            seen_slots.add(slot)
                            matched.append(slot)
                            if len(matched) >= early_stop:
                                break
                    if len(matched) >= early_stop:
                        break
            else:
                for slot, cline in enumerate(compact_lines):
                    if slot in seen_slots:
                        continue
                    if q in cline.lower() or q in etypes[etype_ids[slot]].lower():
                        seen_slots.add(slot)
                        matched.append(slot)
                        if len(matched) >= early_stop:
                            break

        total = len(matched)
        if total > 1:
            q_len = len(q)
            compact_lines = self.compact_lines
            etypes = self.etypes
            etype_ids = self.etype_ids
            timestamps = self.timestamps

            def _match_rank(s: int) -> tuple[float, bool, float, int]:
                line_low = compact_lines[s].lower()
                etype = etypes[etype_ids[s]]
                rel = 0.0
                pos = line_low.find(q)
                if pos != -1:
                    left_ok = pos == 0 or not line_low[pos - 1].isalnum()
                    end_pos = pos + q_len
                    right_ok = end_pos >= len(line_low) or not line_low[end_pos].isalnum()
                    if left_ok and right_ok:
                        rel += 2.0
                    elif left_ok or right_ok:
                        rel += 0.8
                    prefix = line_low[max(0, pos - 6) : pos]
                    if any(tok in prefix for tok in ("cmd=", "dec=", "tcmd=", "url=", "val=")):
                        rel += 1.0
                if etype in _HIGH_VALUE_PERSIST_TYPES:
                    rel += 1.8
                elif etype in _EXEC_TYPES:
                    rel += 1.5
                elif etype in _ROUTINE_PERSIST_TYPES:
                    rel += 0.8
                if etype.startswith(("suricata:alert", "wazuh:", "WinDef:")):
                    rel += 2.0
                ts = timestamps[s]
                return (-rel, ts <= 0.0, ts, s)

            matched.sort(key=_match_rank)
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

    def _baseline_image_bonus(self, img: str, baseline: Any | None, sc_name: str) -> float:
        if baseline is None:
            return 0.0
        norm_img = normalize_text(img, max_len=140)
        if not norm_img:
            return 0.0
        img_hash = hash_template(f"img|{norm_img}")
        prior_img_df = getattr(baseline, "prior_image_df", None)
        online_img_df = getattr(baseline, "online_image_df", None)
        per_sc_imgs = getattr(baseline, "per_scenario_images", None)
        if not isinstance(prior_img_df, dict) and not isinstance(online_img_df, dict):
            return 0.0
        num_online = int(getattr(baseline, "num_online_scenarios", 0) or 0)
        num_prior = int(getattr(baseline, "num_prior_scenarios", 0) or 0)
        if num_online + num_prior <= 0 and not prior_img_df and not online_img_df:
            return 0.0
        a_df = int(prior_img_df.get(img_hash, 0)) if isinstance(prior_img_df, dict) else 0
        sc_set = per_sc_imgs.get(sc_name) if isinstance(per_sc_imgs, dict) else None
        in_self = 1 if (sc_set is not None and img_hash in sc_set) else 0
        raw_online = int(online_img_df.get(img_hash, 0)) if isinstance(online_img_df, dict) else 0
        b_other = max(0, raw_online - in_self)
        other_df = a_df + b_other
        if other_df == 0:
            return 3.0
        if a_df >= 1:
            return -2.2
        if other_df == 1:
            return 0.6
        return -1.5

    def _baseline_ext_bonus(self, ent: str, slot: int, baseline: Any | None, sc_name: str) -> float:
        if baseline is None:
            return 0.0
        fn = getattr(baseline, "entity_other_df", None)
        if not callable(fn):
            return 0.0
        num_online = int(getattr(baseline, "num_online_scenarios", 0) or 0)
        online_ent_df = getattr(baseline, "online_entity_df", None)
        if num_online < 2 and not online_ent_df:
            return 0.0
        cand_keys: list[str] = []
        if ent.startswith("in:"):
            ip_val = ent[3:]
            src = self.sources[self.source_ids[slot]]
            etype = self.etypes[self.etype_ids[slot]]
            if src == "web_access":
                cand_keys.append(f"ent:web_src|{ip_val}")
            elif src == "syslog":
                cand_keys.append(f"ent:syslog_src|{ip_val}")
            elif etype in _INBOUND_EXT_TYPES:
                cand_keys.append(f"ent:auth_src|{ip_val}")
            else:
                cand_keys.append(f"ent:src_ip|{ip_val}")
        elif ip_class(ent) == "ext":
            cand_keys.append(f"ent:ip|{ent}")
        else:
            cand_keys.append(f"ent:dom|{ent}")
            cand_keys.append(f"ent:dns|{ent}")
        other_df = 0
        for ek in cand_keys:
            other_df += int(fn(sc_name, hash_template(ek)) or 0)
        if other_df == 0:
            return 3.0
        if other_df == 1:
            return 0.6
        return -1.8

    def get_top_rare_entities(
        self,
        limit: int = 24,
        *,
        baseline: Any | None = None,
        scenario_name: str = "",
    ) -> dict[str, list[dict[str, Any]]]:
        per_cat = max(4, limit // 4)
        sc_name = scenario_name or self.scenario_name

        scored_cmds: list[tuple[float, int, int, str]] = []
        for cmd, cnt in self.cmd_counts.items():
            slot = self.cmd_sample_slot[cmd]
            etype = self.etypes[self.etype_ids[slot]]
            score = _rarity_weight(cnt) + _score_command_primitives(cmd)
            if etype in {"WinPS:4104", "bash_history"}:
                score += 0.8
            scored_cmds.append((score, -cnt, -slot, cmd))
        scored_cmds.sort(key=lambda x: (x[0], x[1], x[2]), reverse=True)
        rare_cmds = [
            {
                "value": cmd,
                "count": self.cmd_counts[cmd],
                "slot": self.cmd_sample_slot[cmd],
                "pid": self.pids[self.cmd_sample_slot[cmd]],
                "line": self.format_slot_line(self.cmd_sample_slot[cmd]),
                "score": round(score, 3),
            }
            for score, _, _, cmd in scored_cmds[:per_cat]
        ]

        scored_imgs: list[tuple[float, int, int, str]] = []
        for img, cnt in self.image_counts.items():
            slot = self.image_sample_slot[img]
            base = path_basename(img)
            score = _rarity_weight(cnt) + self._baseline_image_bonus(img, baseline, sc_name)
            if any(tok in img for tok in _HIGH_RISK_IMG_DIRS):
                score += 4.0
            elif any(tok in img for tok in _WRITABLE_IMG_DIRS):
                score += 2.6
            elif any(tok in img for tok in _STD_OS_IMG_DIRS):
                score += 1.5 if base in _LOLBIN_BASENAMES else -0.8
            elif any(tok in img for tok in _ROUTINE_APP_IMG_DIRS):
                score -= 0.5
            else:
                score += 1.0
            if _OFFENSIVE_TOOL_RE.search(base):
                score += 4.0
            elif base in _LOLBIN_BASENAMES and not any(tok in img for tok in _STD_OS_IMG_DIRS):
                score += 1.8
            if _SUSP_EXT_RE.search(base):
                score += 1.6
            scored_imgs.append((score, -cnt, -slot, img))
        scored_imgs.sort(key=lambda x: (x[0], x[1], x[2]), reverse=True)
        rare_imgs = [
            {
                "value": img,
                "count": self.image_counts[img],
                "slot": self.image_sample_slot[img],
                "pid": self.pids[self.image_sample_slot[img]],
                "line": self.format_slot_line(self.image_sample_slot[img]),
                "score": round(score, 3),
            }
            for score, _, _, img in scored_imgs[:per_cat]
        ]

        scored_ext: list[tuple[float, int, int, str]] = []
        for ent, cnt in self.ext_entity_counts.items():
            is_inbound = ent.startswith("in:")
            raw_target = ent[3:] if is_inbound else ent
            is_ip_ent = ip_class(raw_target) == "ext"
            if not is_inbound and not is_ip_ent and is_benign_infra_domain(raw_target):
                continue
            slot = self.ext_entity_sample_slot[ent]
            cline = self.compact_lines[slot]
            src = self.sources[self.source_ids[slot]]
            etype = self.etypes[self.etype_ids[slot]]
            score = _rarity_weight(cnt) + self._baseline_ext_bonus(ent, slot, baseline, sc_name)
            if is_inbound:
                score += 2.4
            elif is_ip_ent:
                score += 2.2
            else:
                if _SUSP_DOM_RE.search(raw_target):
                    score += 2.6
                first_lbl = raw_target.split(".", 1)[0]
                if len(first_lbl) >= 18:
                    score += 1.4
            ports = _PORT_IN_LINE_RE.findall(cline)
            if any(p in _HIGH_RISK_EXT_PORTS for p in ports):
                score += 2.4
            elif any(p not in _STD_EXT_PORTS for p in ports):
                score += 1.8
            if etype in {"Sysmon:3", "eCAR:FLOW:CONNECT", "WinBits:59"} or src in {
                "ids_alert",
                "web_access",
                "zeek_http",
                "zeek_smtp",
            }:
                score += 0.8
            scored_ext.append((score, -cnt, -slot, ent))
        scored_ext.sort(key=lambda x: (x[0], x[1], x[2]), reverse=True)
        rare_ext = [
            {
                "value": ent,
                "count": self.ext_entity_counts[ent],
                "slot": self.ext_entity_sample_slot[ent],
                "pid": self.pids[self.ext_entity_sample_slot[ent]],
                "line": self.format_slot_line(self.ext_entity_sample_slot[ent]),
                "score": round(score, 3),
            }
            for score, _, _, ent in scored_ext[:per_cat]
        ]

        ordered_persist = self.persist_slots
        scored_persist: list[tuple[float, int]] = []
        for s in ordered_persist:
            etype = self.etypes[self.etype_ids[s]]
            hid = self.host_ids[s]
            cline = self.compact_lines[s]
            th_cnt = max(1, self._persist_type_host_counts.get((etype, hid), 1))
            score = 1.5 / (1.0 + math.log2(th_cnt))
            if etype in _CRITICAL_PERSIST_TYPES:
                score += 4.5
            elif etype in _HIGH_PERSIST_CREATE_TYPES:
                score += 3.8
            elif etype in _HIGH_VALUE_PERSIST_TYPES:
                score += 3.0
            else:
                score += 1.0
                if _SENSITIVE_REG_LINE_RE.search(cline):
                    score += 2.8
            cmd_sig = _score_command_primitives(cline)
            if cmd_sig > 0.0:
                score += min(2.4, cmd_sig * 0.5)
            scored_persist.append((score, s))
        scored_persist.sort(key=lambda x: (x[0], -x[1]), reverse=True)

        picked_persist: list[tuple[float, int]] = []
        seen_p_keys: set[tuple[int, int]] = set()
        for score, s in scored_persist:
            pk = (self.etype_ids[s], self.host_ids[s])
            if pk not in seen_p_keys:
                seen_p_keys.add(pk)
                picked_persist.append((score, s))
                if len(picked_persist) >= per_cat:
                    break
        if len(picked_persist) < per_cat:
            picked_set = {s for _, s in picked_persist}
            for score, s in scored_persist:
                if s not in picked_set:
                    picked_persist.append((score, s))
                    picked_set.add(s)
                    if len(picked_persist) >= per_cat:
                        break
        persist_items = [
            {
                "value": self.etypes[self.etype_ids[s]],
                "count": max(1, self._persist_type_host_counts.get((self.etypes[self.etype_ids[s]], self.host_ids[s]), 1)),
                "slot": s,
                "pid": self.pids[s],
                "line": self.format_slot_line(s),
                "score": round(score, 3),
            }
            for score, s in picked_persist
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
                                    if idx_b + 6 >= len(buf_b):
                                        if not eof_b:
                                            base_off += idx_b
                                            buf_b = buf_b[idx_b:]
                                            search_pos = 0
                                        break
                                    next_ch = buf_b[idx_b + 6 : idx_b + 7]
                                    if next_ch.isalnum() or next_ch == b"_":
                                        search_pos = idx_b + 6
                                        continue
                                    ev_idx += 1
                                    if ev_idx == 1 or (ev_idx - 1) % 256 == 0:
                                        checkpoints.append((ev_idx, base_off + idx_b))
                                    in_event = True
                                    search_pos = idx_b + 6
                                end_b = buf_b.find(b"</Event>", search_pos)
                                if end_b == -1:
                                    if not eof_b:
                                        keep_b = max(0, len(buf_b) - 7)
                                        if keep_b > 0:
                                            base_off += keep_b
                                            buf_b = buf_b[keep_b:]
                                            search_pos = 0
                                    break
                                plausible = _is_plausible_xml_end_bytes(buf_b, end_b, 8, eof_b)
                                if plausible is None:
                                    if end_b > 0:
                                        base_off += end_b
                                        buf_b = buf_b[end_b:]
                                    search_pos = 0
                                    break
                                if not plausible:
                                    search_pos = end_b + 8
                                    continue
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
                                    if s_pos + 6 >= len(buf_s):
                                        if not eof_b:
                                            buf_s = buf_s[s_pos:]
                                            cur_pos = 0
                                        break
                                    nxt = buf_s[s_pos + 6 : s_pos + 7]
                                    if nxt.isalnum() or nxt == b"_":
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
                                plausible = _is_plausible_xml_end_bytes(buf_s, e_pos, 8, eof_b)
                                if plausible is None:
                                    if cur_start > 0:
                                        buf_s = buf_s[cur_start:]
                                        e_pos -= cur_start
                                        cur_start = 0
                                    cur_pos = e_pos
                                    break
                                if not plausible:
                                    cur_pos = e_pos + 8
                                    continue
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
